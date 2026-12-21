#![cfg_attr(docsrs, doc(cfg(feature = "v5")))]

use crate::errors::Error;
use crate::keys::{
    AsymmetricKeyPair, AsymmetricPublicKey, AsymmetricSecretKey, Generate, SymmetricKey,
};
use crate::pae;
use crate::token::{Local, Public, TrustedToken, UntrustedToken};
use crate::version::private::Version;
use core::marker::PhantomData;

use crate::common::{encode_b64, validate_footer_untrusted_token};
use aes::cipher::{KeyIvInit, StreamCipher};

use alloc::string::String;
use alloc::vec::Vec;
use orion::KP;
use orion::hazardous::dsa::mldsa87;
use orion::hazardous::kdf::hkdf::{Hkdf, SHA384};
use orion::hazardous::mac::hmac::sha384::{HmacSha384, SecretKey as MacKey, Tag};
use zeroize::Zeroizing;

type Aes256Ctr128BE = ctr::Ctr128BE<aes::Aes256>;

#[derive(Debug, PartialEq, Eq, Clone)]
/// Version 5 of the PASETO spec.
pub struct V5;

impl Version for V5 {
    const LOCAL_KEY: usize = 32;
    const SECRET_KEY: usize = 32;
    const PUBLIC_KEY: usize = 2592;
    const PUBLIC_SIG: usize = 4627;
    const LOCAL_NONCE: usize = 32;
    const LOCAL_TAG: usize = 48;
    const PUBLIC_HEADER: &'static str = "v5.public.";
    const LOCAL_HEADER: &'static str = "v5.local.";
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

impl TryFrom<&AsymmetricSecretKey<V5>> for AsymmetricPublicKey<V5> {
    type Error = Error;

    fn try_from(value: &AsymmetricSecretKey<V5>) -> Result<Self, Self::Error> {
        let seed = mldsa87::Seed::try_from(value.as_bytes()).map_err(|_| Error::Key)?;
        let kp = mldsa87::KeyPair::new(seed).map_err(|_| Error::Key)?;

        AsymmetricPublicKey::<V5>::from(kp.public().as_ref())
    }
}

impl Generate<AsymmetricKeyPair<V5>, V5> for AsymmetricKeyPair<V5> {
    fn generate() -> Result<AsymmetricKeyPair<V5>, Error> {
        let mut rng_bytes = Zeroizing::new([0u8; V5::SECRET_KEY]);
        getrandom::fill(rng_bytes.as_mut())?;
        let seed = mldsa87::Seed::try_from(rng_bytes.as_ref()).map_err(|_| Error::Key)?;
        let kp = mldsa87::KeyPair::new(seed).map_err(|_| Error::Key)?;

        let secret = AsymmetricSecretKey::<V5>::from(kp.seed().unprotected_as_ref())
            .map_err(|_| Error::KeyGeneration)?;
        let public = AsymmetricPublicKey::<V5>::from(kp.public().as_ref())
            .map_err(|_| Error::KeyGeneration)?;

        Ok(Self { public, secret })
    }
}

impl Generate<SymmetricKey<V5>, V5> for SymmetricKey<V5> {
    fn generate() -> Result<SymmetricKey<V5>, Error> {
        let mut rng_bytes = vec![0u8; V5::LOCAL_KEY];
        V5::validate_local_key(&rng_bytes)?;
        getrandom::fill(&mut rng_bytes)?;

        Ok(Self {
            bytes: rng_bytes,
            phantom: PhantomData,
        })
    }
}

/// PASETO v5 public tokens.
pub struct PublicToken;

impl PublicToken {
    /// The header and purpose for the public token: `v5.public.`.
    pub const HEADER: &'static str = "v5.public.";

    /// Create a public token, using hedged (randomized) signing.
    ///
    /// This is the recommended approach, and the same as [`Self::sign_hedged`].
    /// Use [`Self::sign_deterministic`] if deterministic signatures are required.
    pub fn sign(
        secret_key: &AsymmetricSecretKey<V5>,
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
        secret_key: &AsymmetricSecretKey<V5>,
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        Self::sign_with_rnd(
            secret_key,
            message,
            footer,
            implicit_assert,
            &mldsa87::ExplicitRandom::deterministic(),
        )
    }

    /// Create a public token, using hedged signing. This is the recommended approach.
    pub fn sign_hedged(
        secret_key: &AsymmetricSecretKey<V5>,
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        let mut rnd_bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(rnd_bytes.as_mut())?;
        let rnd = mldsa87::ExplicitRandom::from(*rnd_bytes);

        Self::sign_with_rnd(secret_key, message, footer, implicit_assert, &rnd)
    }

    /// Sign using the supplied `rnd`. The all-zero value is deterministic signing.
    pub(crate) fn sign_with_rnd(
        secret_key: &AsymmetricSecretKey<V5>,
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
        rnd: &mldsa87::ExplicitRandom,
    ) -> Result<String, Error> {
        let message = message.as_bytes();
        if message.is_empty() {
            return Err(Error::EmptyPayload);
        }

        let seed = mldsa87::Seed::try_from(secret_key.as_bytes()).map_err(|_| Error::Key)?;
        let kp = mldsa87::KeyPair::new(seed).map_err(|_| Error::Key)?;
        debug_assert_eq!(kp.public().len(), V5::PUBLIC_KEY);

        let f = footer.unwrap_or(&[]);
        let i = implicit_assert.unwrap_or(&[]);
        let m2 = pae::pae(&[kp.public().as_ref(), Self::HEADER.as_bytes(), message, f, i])?;

        let sig = kp
            .private()
            .sign_with_rnd(&m2, &[], rnd)
            .map_err(|_| Error::Signing)?;
        debug_assert_eq!(sig.as_ref().len(), V5::PUBLIC_SIG);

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
        public_key: &AsymmetricPublicKey<V5>,
        token: &UntrustedToken<Public, V5>,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<TrustedToken, Error> {
        validate_footer_untrusted_token(token, footer)?;

        let f = token.untrusted_footer();
        let i = implicit_assert.unwrap_or(&[]);
        let sm = token.untrusted_message();
        let m = token.untrusted_payload();
        let s = mldsa87::Signature::try_from(sm[m.len()..m.len() + V5::PUBLIC_SIG].as_ref())
            .map_err(|_| Error::TokenValidation)?;

        let m2 = pae::pae(&[public_key.as_bytes(), Self::HEADER.as_bytes(), m, f, i])?;

        let verifying_key =
            mldsa87::VerifyingKey::try_from(public_key.as_bytes()).map_err(|_| Error::Key)?;
        verifying_key
            .verify(&m2, &[], &s)
            .map_err(|_| Error::TokenValidation)?;

        TrustedToken::_new(Self::HEADER, m, f, i)
    }
}

/// PASETO v5 local tokens.
pub struct LocalToken;

impl LocalToken {
    /// The header and purpose for the local token: `v5.local.`.
    pub const HEADER: &'static str = "v5.local.";

    /// Domain separator for key-splitting the encryption key (21 in length as bytes).
    const DOMAIN_SEPARATOR_ENC: &'static str = "paseto-encryption-key";

    /// Domain separator for key-splitting the authentication key (24 in length as bytes).
    const DOMAIN_SEPARATOR_AUTH: &'static str = "paseto-auth-key-for-aead";

    const M1_LEN: usize = V5::LOCAL_NONCE + Self::DOMAIN_SEPARATOR_ENC.len();
    const M2_LEN: usize = V5::LOCAL_NONCE + Self::DOMAIN_SEPARATOR_AUTH.len();

    /// Split the user-provided secret key into keys used for encryption and authentication.
    fn key_split(sk: &[u8], n: &[u8]) -> Result<(Aes256Ctr128BE, MacKey), Error> {
        debug_assert_eq!(n.len(), V5::LOCAL_NONCE);
        debug_assert_eq!(sk.len(), V5::LOCAL_KEY);

        let mut m1 = [0u8; Self::M1_LEN];
        m1[..21].copy_from_slice(Self::DOMAIN_SEPARATOR_ENC.as_bytes());
        m1[21..].copy_from_slice(n);

        let mut m2 = [0u8; Self::M2_LEN];
        m2[..24].copy_from_slice(Self::DOMAIN_SEPARATOR_AUTH.as_bytes());
        m2[24..].copy_from_slice(n);

        let mut okm_out = Zeroizing::new([0u8; 48]);
        let mut ek = Zeroizing::new([0u8; 32]);
        let mut n2 = Zeroizing::new([0u8; 16]);

        // NOTE: Should never panic with these hardcoded lengths.
        Hkdf::<SHA384>::derive_key(&[], sk, Some(&m1), okm_out.as_mut()).unwrap();
        ek.copy_from_slice(&okm_out[..32]);
        n2.copy_from_slice(&okm_out[32..48]);
        // NOTE: Should never panic with these hardcoded lengths.
        Hkdf::<SHA384>::derive_key(&[], sk, Some(&m2), okm_out.as_mut()).unwrap();

        let cipher = Aes256Ctr128BE::new(&(*ek).into(), &(*n2).into());
        // NOTE: Should never panic with these hardcoded lengths.
        let mk = MacKey::try_from(okm_out.as_ref()).unwrap();

        Ok((cipher, mk))
    }

    /// Encrypt and authenticate a message using nonce directly.
    pub(crate) fn encrypt_with_nonce(
        secret_key: &SymmetricKey<V5>,
        nonce: &[u8],
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        let message = message.as_bytes();
        debug_assert_eq!(nonce.len(), V5::LOCAL_NONCE);
        let f = footer.unwrap_or(&[]);
        let i = implicit_assert.unwrap_or(&[]);

        let (mut cipher_ctx, hmac_key) = Self::key_split(secret_key.as_bytes(), nonce)?;
        let mut ciphertext = vec![0u8; message.len()];
        cipher_ctx
            .try_apply_keystream_b2b(message, &mut ciphertext)
            .map_err(|_| Error::Encryption)?;

        let pre_auth = pae::pae(&[Self::HEADER.as_bytes(), nonce, ciphertext.as_slice(), f, i])?;
        let tag =
            HmacSha384::hmac(&hmac_key, pre_auth.as_slice()).map_err(|_| Error::Encryption)?;
        debug_assert_eq!(tag.len(), V5::LOCAL_TAG);

        // nonce and tag lengths are 32 and 48, so obviously safe to op::add
        let concat_len: usize = match (nonce.len() + tag.len()).checked_add(ciphertext.len()) {
            Some(len) => len,
            None => return Err(Error::Encryption),
        };
        let mut concat = vec![0u8; concat_len];
        concat[..32].copy_from_slice(nonce);
        concat[32..32 + ciphertext.len()].copy_from_slice(ciphertext.as_slice());
        concat[concat_len - V5::LOCAL_TAG..].copy_from_slice(tag.unprotected_as_ref());

        let token_no_footer = format!("{}{}", Self::HEADER, encode_b64(concat)?);

        if f.is_empty() {
            Ok(token_no_footer)
        } else {
            Ok(format!("{}.{}", token_no_footer, encode_b64(f)?))
        }
    }

    /// Create a local token.
    pub fn encrypt(
        secret_key: &SymmetricKey<V5>,
        message: &str,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        if message.is_empty() {
            return Err(Error::EmptyPayload);
        }

        let mut n = [0u8; V5::LOCAL_NONCE];
        getrandom::fill(&mut n)?;

        Self::encrypt_with_nonce(secret_key, &n, message, footer, implicit_assert)
    }

    #[allow(clippy::many_single_char_names)] // The single-char names match those in the spec
    /// Verify and decrypt a local token.
    ///
    /// If `footer.is_none()`, then it will be validated but not compared to a known value.
    /// If `footer.is_some()`, then it will be validated AND compared to the known value.
    pub fn decrypt(
        secret_key: &SymmetricKey<V5>,
        token: &UntrustedToken<Local, V5>,
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<TrustedToken, Error> {
        validate_footer_untrusted_token(token, footer)?;

        let f = token.untrusted_footer();
        let i = implicit_assert.unwrap_or(&[]);
        let nc = token.untrusted_message();

        let mut n: [u8; 32] = [0u8; V5::LOCAL_NONCE];
        n.copy_from_slice(nc[..V5::LOCAL_NONCE].as_ref());
        let c = token.untrusted_payload();
        let t = nc[nc.len() - V5::LOCAL_TAG..].as_ref();

        let (mut cipher_ctx, hmac_key) = Self::key_split(secret_key.as_bytes(), &n)?;

        let pre_auth = pae::pae(&[Self::HEADER.as_bytes(), n.as_ref(), c, f, i])?;
        let expected_tag = Tag::try_from(t).map_err(|_| Error::TokenValidation)?;
        HmacSha384::verify(&expected_tag, &hmac_key, pre_auth.as_slice())
            .map_err(|_| Error::TokenValidation)?;

        let mut out = vec![0u8; c.len()];
        cipher_ctx
            .try_apply_keystream_b2b(c, &mut out)
            .map_err(|_| Error::TokenValidation)?;

        TrustedToken::_new(Self::HEADER, &out, f, i)
    }
}

#[cfg(test)]
#[cfg(feature = "std")]
mod test_vectors {
    crate::common::tests::test_vectors_local_public!(
        V5,
        "./test_vectors/v5.json",
        sign_deterministic
    );
}

#[cfg(test)]
mod test_tokens {
    use super::*;
    use crate::common::tests::{
        test_hedged_public_tokens, test_local_tokens, test_public_tokens, test_spec_conformance,
    };
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use mldsa87::ExplicitRandom;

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
    const TEST_NONCE: [u8; V5::LOCAL_NONCE] = [42u8; V5::LOCAL_NONCE];

    const MESSAGE: &str =
        "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}";
    const LOCAL_MESSAGE: &str = MESSAGE;
    const FOOTER: &str = "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}";

    fn test_local_sk() -> SymmetricKey<V5> {
        SymmetricKey::<V5>::from(&TEST_LOCAL_SK_BYTES).unwrap()
    }

    pub(crate) fn test_sk() -> AsymmetricSecretKey<V5> {
        AsymmetricSecretKey::<V5>::from(&TEST_SK_BYTES).unwrap()
    }

    pub(crate) fn test_pk() -> AsymmetricPublicKey<V5> {
        AsymmetricPublicKey::<V5>::try_from(&test_sk()).unwrap()
    }

    /// A well-formed public key which does not belong to `test_sk()`.
    fn bad_pk() -> AsymmetricPublicKey<V5> {
        let other = AsymmetricSecretKey::<V5>::from(&[0u8; V5::SECRET_KEY]).unwrap();
        AsymmetricPublicKey::<V5>::try_from(&other).unwrap()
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

    test_public_tokens!(V5, deterministic = false);
    test_hedged_public_tokens!(V5);
    test_local_tokens!(V5);
    test_spec_conformance!(V5);

    #[test]
    fn non_utf8_payload_from_foreign_issuer_is_rejected() {
        let bad = [0xffu8, 0xfe, 0x7b, 0x7d];

        // public: sign raw bytes by hand.
        let sk = test_sk();
        let kp = mldsa87::KeyPair::new(mldsa87::Seed::try_from(sk.as_bytes()).unwrap()).unwrap();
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
        let ut = UntrustedToken::<Public, V5>::try_from(token.as_str()).unwrap();
        assert_eq!(
            PublicToken::verify(&test_pk(), &ut, None, None).unwrap_err(),
            Error::PayloadInvalidUtf8
        );
    }

    // Spec: Common.md "AES-256-CTR Counter Encoding". The nonce as initial counter block,
    // incremented as full 128-bit big-endian intege for a given block.
    fn keystream(key: &[u8; 32], iv: [u8; 16], blocks: usize) -> Vec<u8> {
        let mut c = Aes256Ctr128BE::new(&(*key).into(), &iv.into());
        let mut out = vec![0u8; blocks * 16];
        c.try_apply_keystream(&mut out).unwrap();
        out
    }

    /// Reference: AES-encrypt `iv`, `iv + 1`, ... with an independent big-endian increment.
    fn reference(key: &[u8; 32], iv: [u8; 16], blocks: usize) -> Vec<u8> {
        let aes = aes::Aes256::new(&(*key).into());
        let mut ctr = u128::from_be_bytes(iv);
        let mut out = Vec::new();
        for _ in 0..blocks {
            let mut b = ctr.to_be_bytes().into();
            aes.encrypt_block(&mut b);
            out.extend_from_slice(&b);
            ctr = ctr.wrapping_add(1);
        }
        out
    }

    #[test]
    fn carry_propagates_across_whole_counter() {
        let key = [0x42u8; 32];
        let hex16 = |s: &str| -> [u8; 16] { hex::decode(s).unwrap().try_into().unwrap() };
        for iv in [
            // The examples from the spec's table:
            "000000000000000000000000000000ff",
            "000000000000000000000000ffffffff",
            // Carry into the upper half, past 64 bits, and a full wrap-around:
            "0000000000000000ffffffffffffffff",
            "00ffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffff",
            "00000000000000000000000000000000",
        ] {
            let iv = hex16(iv);
            assert_eq!(keystream(&key, iv, 3), reference(&key, iv, 3), "{iv:02x?}");
        }
    }

    #[test]
    fn first_block_uses_unincremented_nonce() {
        let key = [1u8; 32];
        let iv = [9u8; 16];
        assert_eq!(keystream(&key, iv, 1), reference(&key, iv, 1));
    }

    #[test]
    fn local_roundtrip_spanning_many_blocks() {
        let sk = SymmetricKey::<V5>::from(&[3u8; 32]).unwrap();
        let msg = "x".repeat(16 * 1000 + 5);
        let t = LocalToken::encrypt(&sk, &msg, None, None).unwrap();
        let u = UntrustedToken::<Local, V5>::try_from(t.as_str()).unwrap();
        let d = LocalToken::decrypt(&sk, &u, None, None).unwrap();
        assert_eq!(d.payload(), msg);
    }
}

#[cfg(test)]
mod test_keys {
    use super::*;
    use crate::common::tests::{test_asymmetric_keys, test_symmetric_keys};
    use crate::version5::test_tokens::{test_pk, test_sk};

    test_asymmetric_keys!(V5);
    test_symmetric_keys!(V5);
}
