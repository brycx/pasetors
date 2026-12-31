#![cfg_attr(docsrs, doc(cfg(feature = "v6")))]

use core::convert::TryFrom;
use core::marker::PhantomData;

use crate::common::{encode_b64, validate_footer_untrusted_token};
use crate::errors::Error;
use crate::keys::{
    AsymmetricKeyPair, AsymmetricPublicKey, AsymmetricSecretKey, Generate, SymmetricKey,
};
use crate::pae;
use crate::token::{Local, Public, TrustedToken, UntrustedToken};
use crate::version::private::Version;
use alloc::string::String;
use alloc::vec::Vec;
use blake2b::SecretKey as AuthKey;
use orion::hazardous::mac::blake2b;
use orion::hazardous::mac::blake2b::Blake2b;
use orion::hazardous::stream::xchacha20;
use xchacha20::Nonce as EncNonce;
use xchacha20::SecretKey as EncKey;

use orion::KP;
use orion::hazardous::dsa::mldsa44;
use zeroize::Zeroizing;

#[derive(Debug, PartialEq, Eq, Clone)]
/// Version 6 of the PASETO spec.
pub struct V6;

impl Version for V6 {
    const LOCAL_KEY: usize = 32;
    const SECRET_KEY: usize = 32;
    const PUBLIC_KEY: usize = 1312;
    const PUBLIC_SIG: usize = 2420;
    const LOCAL_NONCE: usize = 32;
    const LOCAL_TAG: usize = 32;
    const PUBLIC_HEADER: &'static str = "v6.public.";
    const LOCAL_HEADER: &'static str = "v6.local.";
    #[cfg(feature = "paserk")]
    const PASERK_ID: usize = 44;

    fn validate_local_key(key_bytes: &[u8]) -> Result<(), Error> {
        if key_bytes.len() != Self::LOCAL_KEY {
            return Err(Error::Key);
        }

        Ok(())
    }

    fn validate_secret_key(key_bytes: &[u8]) -> Result<(), Error> {
        if key_bytes.len() != Self::SECRET_KEY {
            return Err(Error::Key);
        }

        Ok(())
    }

    fn validate_public_key(key_bytes: &[u8]) -> Result<(), Error> {
        if key_bytes.len() != Self::PUBLIC_KEY {
            return Err(Error::Key);
        }

        Ok(())
    }
}

impl TryFrom<&AsymmetricSecretKey<V6>> for AsymmetricPublicKey<V6> {
    type Error = Error;

    fn try_from(value: &AsymmetricSecretKey<V6>) -> Result<Self, Self::Error> {
        let seed = mldsa44::Seed::try_from(value.as_bytes()).map_err(|_| Error::Key)?;
        let kp = mldsa44::KeyPair::new(seed).map_err(|_| Error::Key)?;

        AsymmetricPublicKey::<V6>::from(kp.public().as_ref())
    }
}

impl Generate<AsymmetricKeyPair<V6>, V6> for AsymmetricKeyPair<V6> {
    fn generate() -> Result<AsymmetricKeyPair<V6>, Error> {
        let mut rng_bytes = Zeroizing::new([0u8; V6::SECRET_KEY]);
        getrandom::fill(rng_bytes.as_mut())?;
        let seed = mldsa44::Seed::try_from(rng_bytes.as_ref()).map_err(|_| Error::Key)?;
        let kp = mldsa44::KeyPair::new(seed).map_err(|_| Error::Key)?;

        let secret = AsymmetricSecretKey::<V6>::from(kp.seed().unprotected_as_ref())
            .map_err(|_| Error::KeyGeneration)?;
        let public = AsymmetricPublicKey::<V6>::from(kp.public().as_ref())
            .map_err(|_| Error::KeyGeneration)?;

        Ok(Self { public, secret })
    }
}

impl Generate<SymmetricKey<V6>, V6> for SymmetricKey<V6> {
    fn generate() -> Result<SymmetricKey<V6>, Error> {
        let mut rng_bytes = vec![0u8; V6::LOCAL_KEY];
        V6::validate_local_key(&rng_bytes)?;
        getrandom::fill(&mut rng_bytes)?;

        Ok(Self {
            bytes: rng_bytes,
            phantom: PhantomData,
        })
    }
}

/// PASETO v6 public tokens.
pub struct PublicToken;

impl PublicToken {
    /// The header and purpose for the public token: `v6.public.`.
    pub const HEADER: &'static str = "v6.public.";

    /// Create a public token, using hedged (randomized) signing.
    ///
    /// This is the recommended approach, and the same as [`Self::sign_hedged`].
    /// Use [`Self::sign_deterministic`] if deterministic signatures are required.
    pub fn sign(
        secret_key: &AsymmetricSecretKey<V6>,
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        Self::sign_hedged(secret_key, message, footer, implicit_assert)
    }

    /// Create a public token, using deterministic signing.
    ///
    /// Prefer [`Self::sign`] (hedged) unless deterministic signatures are required.
    pub fn sign_deterministic(
        secret_key: &AsymmetricSecretKey<V6>,
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        Self::sign_with_rnd(
            secret_key,
            message,
            footer,
            implicit_assert,
            &mldsa44::ExplicitRandom::deterministic(),
        )
    }

    /// Create a public token, using hedged signing. This is the recommended approach.
    pub fn sign_hedged(
        secret_key: &AsymmetricSecretKey<V6>,
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        let mut rnd_bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(rnd_bytes.as_mut())?;
        let rnd = mldsa44::ExplicitRandom::from(*rnd_bytes);

        Self::sign_with_rnd(secret_key, message, footer, implicit_assert, &rnd)
    }

    /// Sign using the supplied `rnd`. The all-zero value is deterministic signing.
    pub(crate) fn sign_with_rnd(
        secret_key: &AsymmetricSecretKey<V6>,
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
        rnd: &mldsa44::ExplicitRandom,
    ) -> Result<String, Error> {
        let message = message.as_bytes();
        if message.is_empty() {
            return Err(Error::EmptyPayload);
        }

        let seed = mldsa44::Seed::try_from(secret_key.as_bytes()).map_err(|_| Error::Key)?;
        let kp = mldsa44::KeyPair::new(seed).map_err(|_| Error::Key)?;
        debug_assert_eq!(kp.public().len(), V6::PUBLIC_KEY);

        let f = footer.unwrap_or(&[]);
        let i = implicit_assert.unwrap_or(&[]);
        let m2 = pae::pae(&[kp.public().as_ref(), Self::HEADER.as_bytes(), message, f, i])?;

        let sig = kp
            .private()
            .sign_with_rnd(&m2, &[], rnd)
            .map_err(|_| Error::Signing)?;
        debug_assert_eq!(sig.as_ref().len(), V6::PUBLIC_SIG);

        let mut m_sig: Vec<u8> = Vec::from(message);
        m_sig.extend_from_slice(sig.as_ref());
        let token_no_footer = format!("{}{}", Self::HEADER, encode_b64(m_sig)?);

        if f.is_empty() {
            Ok(token_no_footer)
        } else {
            Ok(format!("{}.{}", token_no_footer, encode_b64(f)?))
        }
    }

    /// Verify a public token.
    ///
    /// If `footer.is_none()`, then it will be validated but not compared to a known value.
    /// If `footer.is_some()`, then it will be validated AND compared to the known value.
    pub fn verify(
        public_key: &AsymmetricPublicKey<V6>,
        token: &UntrustedToken<Public, V6>,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<TrustedToken, Error> {
        validate_footer_untrusted_token(token, footer)?;

        let f = token.untrusted_footer();
        let i = implicit_assert.unwrap_or(&[]);
        let sm = token.untrusted_message();
        let m = token.untrusted_payload();
        let s = mldsa44::Signature::try_from(sm.get(m.len()..).ok_or(Error::TokenFormat)?)
            .map_err(|_| Error::TokenValidation)?;

        let m2 = pae::pae(&[public_key.as_bytes(), Self::HEADER.as_bytes(), m, f, i])?;

        let verifying_key =
            mldsa44::VerifyingKey::try_from(public_key.as_bytes()).map_err(|_| Error::Key)?;
        verifying_key
            .verify(&m2, &[], &s)
            .map_err(|_| Error::TokenValidation)?;

        TrustedToken::_new(Self::HEADER, m, f, i)
    }
}

/// PASETO v6 local tokens.
pub struct LocalToken;

impl LocalToken {
    /// The header and purpose for the local token: `v6.local.`.
    pub const HEADER: &'static str = "v6.local.";

    /// Domain separator for key-splitting the encryption key (21 in length as bytes).
    const DOMAIN_SEPARATOR_ENC: &'static str = "paseto-encryption-key";

    /// Domain separator for key-splitting the authentication key (24 in length as bytes).
    const DOMAIN_SEPARATOR_AUTH: &'static str = "paseto-auth-key-for-aead";

    const M1_LEN: usize = V6::LOCAL_NONCE + Self::DOMAIN_SEPARATOR_ENC.len();
    const M2_LEN: usize = V6::LOCAL_NONCE + Self::DOMAIN_SEPARATOR_AUTH.len();

    /// Split the user-provided secret key into keys used for encryption and authentication.
    fn key_split(sk: &[u8], n: &[u8]) -> Result<(EncKey, EncNonce, AuthKey), Error> {
        debug_assert_eq!(n.len(), V6::LOCAL_NONCE);
        debug_assert_eq!(sk.len(), V6::LOCAL_KEY);

        let mut m1 = [0u8; Self::M1_LEN];
        let (separator, nonce) = m1.split_at_mut(Self::DOMAIN_SEPARATOR_ENC.len());
        separator.copy_from_slice(Self::DOMAIN_SEPARATOR_ENC.as_bytes());
        nonce.copy_from_slice(n);

        let mut m2 = [0u8; Self::M2_LEN];
        let (separator, nonce) = m2.split_at_mut(Self::DOMAIN_SEPARATOR_AUTH.len());
        separator.copy_from_slice(Self::DOMAIN_SEPARATOR_AUTH.as_bytes());
        nonce.copy_from_slice(n);

        let sk = blake2b::SecretKey::try_from(sk).map_err(|_| Error::Key)?;
        let mut b2_ctx = Blake2b::new(&sk, 56).map_err(|_| Error::Encryption)?;
        b2_ctx.update(&m1).map_err(|_| Error::Encryption)?;
        let tmp = b2_ctx.finalize().map_err(|_| Error::Encryption)?;
        let (enc_key_bytes, nonce_bytes) = tmp
            .unprotected_as_ref()
            .split_at_checked(32)
            .ok_or(Error::Encryption)?;
        let enc_key = EncKey::try_from(enc_key_bytes).map_err(|_| Error::Encryption)?;
        let n2 = EncNonce::try_from(nonce_bytes).map_err(|_| Error::Encryption)?;

        b2_ctx = Blake2b::new(&sk, V6::LOCAL_TAG).map_err(|_| Error::Encryption)?;
        b2_ctx.update(&m2).map_err(|_| Error::Encryption)?;
        let auth_tag = b2_ctx.finalize().map_err(|_| Error::Encryption)?;
        let auth_key =
            AuthKey::try_from(auth_tag.unprotected_as_ref()).map_err(|_| Error::Encryption)?;

        Ok((enc_key, n2, auth_key))
    }

    /// Encrypt and authenticate a message using nonce directly.
    pub(crate) fn encrypt_with_nonce(
        secret_key: &SymmetricKey<V6>,
        nonce: &[u8],
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        let message = message.as_bytes();
        debug_assert_eq!(nonce.len(), V6::LOCAL_NONCE);
        let f = footer.unwrap_or(&[]);
        let i = implicit_assert.unwrap_or(&[]);

        let (enc_key, n2, auth_key) = Self::key_split(secret_key.as_bytes(), nonce)?;

        let mut ciphertext = message.to_vec();
        let mut ctx = xchacha20::XChaCha20::new(&enc_key, &n2);
        ctx.xor_keystream_into(&mut ciphertext)
            .map_err(|_| Error::Encryption)?;
        let pre_auth = pae::pae(&[Self::HEADER.as_bytes(), nonce, ciphertext.as_slice(), f, i])?;

        let mut b2_ctx = Blake2b::new(&auth_key, V6::LOCAL_TAG).map_err(|_| Error::Encryption)?;
        b2_ctx
            .update(pre_auth.as_slice())
            .map_err(|_| Error::Encryption)?;
        let tag = b2_ctx.finalize().map_err(|_| Error::Encryption)?;
        let concat = [nonce, ciphertext.as_slice(), tag.unprotected_as_ref()].concat();
        let token_no_footer = format!("{}{}", Self::HEADER, encode_b64(concat)?);

        if f.is_empty() {
            Ok(token_no_footer)
        } else {
            Ok(format!("{}.{}", token_no_footer, encode_b64(f)?))
        }
    }

    /// Create a local token.
    pub fn encrypt(
        secret_key: &SymmetricKey<V6>,
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        if message.is_empty() {
            return Err(Error::EmptyPayload);
        }

        let mut n = [0u8; V6::LOCAL_NONCE];
        getrandom::fill(&mut n)?;

        Self::encrypt_with_nonce(secret_key, &n, message, footer, implicit_assert)
    }

    #[allow(clippy::many_single_char_names)] // The single-char names match those in the spec
    /// Verify and decrypt a local token.
    ///
    /// If `footer.is_none()`, then it will be validated but not compared to a known value.
    /// If `footer.is_some()`, then it will be validated AND compared to the known value.
    pub fn decrypt(
        secret_key: &SymmetricKey<V6>,
        token: &UntrustedToken<Local, V6>,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<TrustedToken, Error> {
        validate_footer_untrusted_token(token, footer)?;

        let f = token.untrusted_footer();
        let i = implicit_assert.unwrap_or(&[]);
        let nc = token.untrusted_message();

        let n: [u8; V6::LOCAL_NONCE] = *nc.first_chunk().ok_or(Error::TokenFormat)?;
        let c = token.untrusted_payload();
        let t = nc
            .last_chunk::<{ V6::LOCAL_TAG }>()
            .ok_or(Error::TokenFormat)?
            .as_slice();

        let (enc_key, n2, auth_key) = Self::key_split(secret_key.as_bytes(), &n)?;

        let pre_auth = pae::pae(&[Self::HEADER.as_bytes(), n.as_ref(), c, f, i])?;
        let expected_tag = blake2b::Tag::try_from(t).map_err(|_| Error::TokenValidation)?;
        Blake2b::verify(&expected_tag, &auth_key, 32, pre_auth.as_slice())
            .map_err(|_| Error::TokenValidation)?;

        let mut out = c.to_vec();
        let mut ctx = xchacha20::XChaCha20::new(&enc_key, &n2);
        ctx.xor_keystream_into(&mut out)
            .map_err(|_| Error::TokenValidation)?;

        TrustedToken::_new(Self::HEADER, &out, f, i)
    }
}

#[cfg(test)]
#[cfg(feature = "std")]
mod test_vectors {
    crate::common::tests::test_vectors_local_public!(
        V6,
        "./test_vectors/v6.json",
        sign_deterministic
    );
}

#[cfg(test)]
mod test_tokens {
    use super::*;
    use crate::common::tests::{
        test_hedged_public_tokens, test_local_tokens, test_public_tokens, test_spec_conformance,
    };
    use mldsa44::ExplicitRandom;

    pub(crate) const TEST_LOCAL_SK_BYTES: [u8; 32] = [
        112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129,
        130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
    ];

    /// ML-DSA seed.
    pub(crate) const TEST_SK_BYTES: [u8; 32] = [
        180, 203, 251, 67, 223, 76, 226, 16, 114, 125, 149, 62, 74, 113, 51, 7, 250, 25, 187, 125,
        159, 133, 4, 20, 56, 217, 225, 27, 148, 42, 55, 116,
    ];

    /// Fixed nonce used to create a deterministic, valid local token.
    const TEST_NONCE: [u8; V6::LOCAL_NONCE] = [42u8; V6::LOCAL_NONCE];

    const MESSAGE: &str =
        "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const LOCAL_MESSAGE: &str = MESSAGE;
    const FOOTER: &str = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";

    fn test_local_sk() -> SymmetricKey<V6> {
        SymmetricKey::<V6>::from(&TEST_LOCAL_SK_BYTES).unwrap()
    }

    pub(crate) fn test_sk() -> AsymmetricSecretKey<V6> {
        AsymmetricSecretKey::<V6>::from(&TEST_SK_BYTES).unwrap()
    }

    pub(crate) fn test_pk() -> AsymmetricPublicKey<V6> {
        AsymmetricPublicKey::<V6>::try_from(&test_sk()).unwrap()
    }

    /// A well-formed public key which does not belong to `test_sk()`.
    fn bad_pk() -> AsymmetricPublicKey<V6> {
        let other = AsymmetricSecretKey::<V6>::from(&[0u8; V6::SECRET_KEY]).unwrap();
        AsymmetricPublicKey::<V6>::try_from(&other).unwrap()
    }

    fn valid_public_token() -> String {
        PublicToken::sign(&test_sk(), MESSAGE, Some(FOOTER.as_bytes()), None).unwrap()
    }

    fn valid_local_token() -> String {
        LocalToken::encrypt_with_nonce(
            &test_local_sk(),
            &TEST_NONCE,
            MESSAGE,
            Some(FOOTER.as_bytes()),
            None,
        )
        .unwrap()
    }

    test_public_tokens!(V6, deterministic = false);
    test_hedged_public_tokens!(V6);
    test_local_tokens!(V6);
    test_spec_conformance!(V6);

    #[test]
    fn non_utf8_payload_from_foreign_issuer_is_rejected() {
        let bad = [0xffu8, 0xfe, 0x7b, 0x7d];

        let sk = test_sk();
        let kp = mldsa44::KeyPair::new(mldsa44::Seed::try_from(sk.as_bytes()).unwrap()).unwrap();
        let m2 = pae::pae(&[
            kp.public().as_ref(),
            PublicToken::HEADER.as_bytes(),
            &bad,
            &[],
            &[],
        ])
        .unwrap();
        let sig = kp.private().sign_deterministic(&m2, &[]).unwrap();
        let mut body = bad.to_vec();
        body.extend_from_slice(sig.as_ref());
        let token = format!("{}{}", PublicToken::HEADER, encode_b64(body).unwrap());
        let ut = UntrustedToken::<Public, V6>::try_from(token.as_str()).unwrap();
        assert_eq!(
            PublicToken::verify(&test_pk(), &ut, None, None).unwrap_err(),
            Error::PayloadInvalidUtf8
        );

        let key = test_local_sk();
        let (enc_key, n2, auth_key) = LocalToken::key_split(key.as_bytes(), &TEST_NONCE).unwrap();
        let mut c = bad.to_vec();
        xchacha20::XChaCha20::new(&enc_key, &n2)
            .xor_keystream_into(&mut c)
            .unwrap();
        let pre = pae::pae(&[LocalToken::HEADER.as_bytes(), &TEST_NONCE, &c, &[], &[]]).unwrap();
        let mut mac = Blake2b::new(&auth_key, V6::LOCAL_TAG).unwrap();
        mac.update(&pre).unwrap();
        let tag = mac.finalize().unwrap();
        let mut body = TEST_NONCE.to_vec();
        body.extend_from_slice(&c);
        body.extend_from_slice(tag.unprotected_as_ref());
        let token = format!("{}{}", LocalToken::HEADER, encode_b64(body).unwrap());
        let ut = UntrustedToken::<Local, V6>::try_from(token.as_str()).unwrap();
        assert_eq!(
            LocalToken::decrypt(&key, &ut, None, None).unwrap_err(),
            Error::PayloadInvalidUtf8
        );
    }
}

#[cfg(test)]
mod test_keys {
    use super::*;
    use crate::common::tests::{test_asymmetric_keys, test_symmetric_keys};
    use crate::version6::test_tokens::{test_pk, test_sk};

    test_asymmetric_keys!(V6);
    test_symmetric_keys!(V6);
}
