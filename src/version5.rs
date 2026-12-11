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

use orion::hazardous::kdf::hkdf::{Hkdf, SHA384};
use orion::hazardous::mac::hmac::sha384::{HmacSha384, SecretKey as MacKey, Tag};
use zeroize::Zeroizing;

use orion::KP;
use orion::hazardous::dsa::mldsa87;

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
    const PASERK_ID: usize = 44; // TODO!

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

        // TODO: Add Orion's key checks for FIPS here?

        Ok(())
    }

    fn validate_public_key(key_bytes: &[u8]) -> Result<(), Error> {
        if key_bytes.len() != Self::PUBLIC_KEY {
            return Err(Error::Key);
        }

        // TODO: Add Orion's key checks for FIPS here?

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
        let mut rng_bytes = vec![0u8; V5::SECRET_KEY];
        getrandom::fill(&mut rng_bytes)?;
        let seed = mldsa87::Seed::try_from(rng_bytes.as_slice()).map_err(|_| Error::Key)?;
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

    /// Create a public token.
    pub fn sign(
        secret_key: &AsymmetricSecretKey<V5>,
        message: &[u8],
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        if message.is_empty() {
            return Err(Error::EmptyPayload);
        }

        let seed = mldsa87::Seed::try_from(secret_key.as_bytes()).map_err(|_| Error::Key)?;
        let kp = mldsa87::KeyPair::new(seed).map_err(|_| Error::Key)?;
        debug_assert_eq!(kp.public().len(), V5::PUBLIC_KEY);

        let f = footer.unwrap_or(&[]);
        let i = implicit_assert.unwrap_or(&[]);
        let m2 = pae::pae(&[kp.public().as_ref(), Self::HEADER.as_bytes(), message, f, i])?;

        // TODO: According to spec both hedged/randomized and deterministic is allowed
        // Deterministic is probably needed for test vectors, but should the ehdged be preferred?
        let sig = kp
            .private()
            .sign_deterministic(&m2, &[])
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
        // TODO: Handle this requirement: https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version5.md#token-parsing-and-footer-handling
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
        let mut n2 = [0u8; 16];

        // NOTE: Should never panic with these hardcoded lengths.
        Hkdf::<SHA384>::derive_key(&[], sk, Some(&m1), okm_out.as_mut()).unwrap();
        ek.copy_from_slice(&okm_out[..32]);
        n2.copy_from_slice(&okm_out[32..48]);
        // NOTE: Should never panic with these hardcoded lengths.
        Hkdf::<SHA384>::derive_key(&[], sk, Some(&m2), okm_out.as_mut()).unwrap();

        let cipher = Aes256Ctr128BE::new(&(*ek).into(), &n2.into());
        // NOTE: Should never panic with these hardcoded lengths.
        let mk = MacKey::try_from(okm_out.as_ref()).unwrap();

        Ok((cipher, mk))
    }

    /// Encrypt and authenticate a message using nonce directly.
    pub(crate) fn encrypt_with_nonce(
        secret_key: &SymmetricKey<V5>,
        nonce: &[u8],
        message: &[u8],
        footer: Option<&[u8]>,
        implicit_assert: Option<&[u8]>,
    ) -> Result<String, Error> {
        debug_assert_eq!(nonce.len(), V5::LOCAL_NONCE);
        let f = footer.unwrap_or(&[]);
        let i = implicit_assert.unwrap_or(&[]);

        let (mut cipher_ctx, hmac_key) = Self::key_split(secret_key.as_bytes(), nonce)?;
        let mut ciphertext = vec![0u8; message.len()];
        cipher_ctx
            .apply_keystream_b2b(message, &mut ciphertext)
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
        message: &[u8],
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
            .apply_keystream_b2b(c, &mut out)
            .map_err(|_| Error::TokenValidation)?;

        TrustedToken::_new(Self::HEADER, &out, f, i)
    }
}

#[cfg(test)]
#[cfg(feature = "std")]
mod test_vectors {

    use hex;

    use super::*;
    use core::convert::TryFrom;
    use std::fs::File;
    use std::io::BufReader;

    use crate::claims::Claims;
    use crate::common::tests::*;

    fn test_local(test: &PasetoTest) {
        debug_assert!(test.nonce.is_some());
        debug_assert!(test.key.is_some());

        let sk =
            SymmetricKey::<V5>::from(&hex::decode(test.key.as_ref().unwrap()).unwrap()).unwrap();

        let nonce = hex::decode(test.nonce.as_ref().unwrap()).unwrap();
        let footer: Option<&[u8]> = if test.footer.is_empty() {
            None
        } else {
            Some(test.footer.as_bytes())
        };
        let implicit_assert = test.implicit_assertion.as_bytes();

        // TODO/NOTE(brycx): This assumption seems to have changed for these versions
        // as there are mulitple test-vectors where payload is null and the token should still
        // be valid.
        // payload is null when we expect failure
        // if test.expect_fail {
        //     if let Ok(ut) = UntrustedToken::<Local, V5>::try_from(&test.token) {
        //         assert!(LocalToken::decrypt(&sk, &ut, footer, Some(implicit_assert)).is_err());
        //     }

        //     return;
        // }

        // TODO/NOTE(brycx): Until https://github.com/paseto-standard/test-vectors/issues/23
        // has been clarified let's skip those that aren't valid JSON for now.
        if let Some(paseto_payload) = test.payload.as_ref() {
            if let Some(paseto_payload_str) = paseto_payload.as_str() {
                if paseto_payload_str.is_empty() {
                    return;
                }
                if serde_json::from_str::<Payload>(paseto_payload_str).is_err() {
                    return;
                }
            }
        } else {
            return;
        }

        let message = test.payload.as_ref().unwrap().as_str().unwrap();
        let actual = LocalToken::encrypt_with_nonce(
            &sk,
            &nonce,
            message.as_bytes(),
            footer,
            Some(implicit_assert),
        )
        .unwrap();
        assert_eq!(actual, test.token, "Failed {:?}", test.name);

        let ut = UntrustedToken::<Local, V5>::try_from(&test.token).unwrap();
        let trusted = LocalToken::decrypt(&sk, &ut, footer, Some(implicit_assert)).unwrap();
        assert_eq!(trusted.payload(), message, "Failed {:?}", test.name);
        assert_eq!(trusted.footer(), test.footer.as_bytes());
        assert_eq!(trusted.header(), LocalToken::HEADER);
        assert_eq!(trusted.implicit_assert(), implicit_assert);

        let parsed_claims = Claims::from_bytes(trusted.payload().as_bytes()).unwrap();
        let test_vector_claims = serde_json::from_str::<Payload>(message).unwrap();

        assert_eq!(
            parsed_claims.get_claim("data").unwrap().as_str().unwrap(),
            test_vector_claims.data,
        );
        assert_eq!(
            parsed_claims.get_claim("exp").unwrap().as_str().unwrap(),
            test_vector_claims.exp,
        );
    }

    fn test_public(test: &PasetoTest) {
        debug_assert!(test.public_key.is_some());
        debug_assert!(test.secret_key.is_some());

        let sk = AsymmetricSecretKey::<V5>::from(
            &hex::decode(test.secret_key.as_ref().unwrap()).unwrap(),
        )
        .unwrap();
        let pk = AsymmetricPublicKey::<V5>::from(
            &hex::decode(test.public_key.as_ref().unwrap()).unwrap(),
        )
        .unwrap();
        let footer: Option<&[u8]> = if test.footer.is_empty() {
            None
        } else {
            Some(test.footer.as_bytes())
        };
        let implicit_assert = test.implicit_assertion.as_bytes();
        if !test.expect_fail {
            assert_eq!(
                &AsymmetricPublicKey::<V5>::try_from(&sk).unwrap(),
                &pk,
                "Failed {:?}",
                test.name
            );
        }

        // TODO/NOTE(brycx): This assumption seems to have changed for these versions
        // as there are mulitple test-vectors where payload is null and the token should still
        // be valid.
        // payload is null when we expect failure
        // if test.expect_fail {
        //     if let Ok(ut) = UntrustedToken::<Public, V5>::try_from(&test.token) {
        //         assert!(PublicToken::verify(&pk, &ut, footer, Some(implicit_assert)).is_err());
        //     }

        //     return;
        // }

        // TODO/NOTE(brycx): Until https://github.com/paseto-standard/test-vectors/issues/23
        // has been clarified let's skip those that aren't valid JSON for now.
        if let Some(paseto_payload) = test.payload.as_ref() {
            if let Some(paseto_payload_str) = paseto_payload.as_str() {
                if paseto_payload_str.is_empty() {
                    return;
                }
                if serde_json::from_str::<Payload>(paseto_payload_str).is_err() {
                    return;
                }
            }
        } else {
            return;
        }

        let message = test.payload.as_ref().unwrap().as_str().unwrap();

        let actual =
            PublicToken::sign(&sk, message.as_bytes(), footer, Some(implicit_assert)).unwrap();
        assert_eq!(actual, test.token, "Failed {:?}", test.name);
        let ut = UntrustedToken::<Public, V5>::try_from(&test.token).unwrap();

        let trusted = PublicToken::verify(&pk, &ut, footer, Some(implicit_assert)).unwrap();
        assert_eq!(trusted.payload(), message);
        assert_eq!(trusted.footer(), test.footer.as_bytes());
        assert_eq!(trusted.header(), PublicToken::HEADER);
        assert_eq!(trusted.implicit_assert(), implicit_assert);
    }

    #[test]
    fn run_test_vectors() {
        let path = "./test_vectors/v5.json";
        let file = File::open(path).unwrap();
        let reader = BufReader::new(file);
        let tests: TestFile = serde_json::from_reader(reader).unwrap();

        for t in tests.tests {
            // v5.public
            if t.public_key.is_some() {
                test_public(&t);
            }
            // v5.local
            if t.nonce.is_some() {
                test_local(&t);
            }
        }
    }
}
