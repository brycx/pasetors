use crate::errors::Error;
use crate::token::UntrustedToken;
use crate::token::private::Purpose;
use crate::version::private::Version;
use alloc::string::String;
use alloc::vec::Vec;
use ct_codecs::{Base64UrlSafeNoPadding, Decoder, Encoder};
use subtle::ConstantTimeEq;

/// Encode bytes with Base64 URL-safe and no padding.
pub(crate) fn encode_b64<T: AsRef<[u8]>>(bytes: T) -> Result<String, Error> {
    let inlen = bytes.as_ref().len();
    let mut buf = vec![0u8; Base64UrlSafeNoPadding::encoded_len(inlen)?];

    let ret: String = Base64UrlSafeNoPadding::encode_to_str(&mut buf, bytes)?.into();

    Ok(ret)
}

/// Decode string with Base64 URL-safe and no padding.
pub(crate) fn decode_b64<T: AsRef<[u8]>>(encoded: T) -> Result<Vec<u8>, Error> {
    let inlen = encoded.as_ref().len();
    // We can use encoded len here, even if it returns more than needed,
    // because ct-codecs allows this.
    let mut buf = vec![0u8; Base64UrlSafeNoPadding::encoded_len(inlen)?];

    let ret: Vec<u8> = Base64UrlSafeNoPadding::decode(&mut buf, encoded, None)?.into();

    Ok(ret)
}

/// If expected footer is supplied, compare with the actual footer.
/// Actual footer is empty string if the token has none: e.g. header.payload
/// Thus, supplying Some(b"") here, only matches a token without a footer.
pub(crate) fn validate_footer_untrusted_token<T: Purpose<V>, V: Version>(
    token: &UntrustedToken<T, V>,
    footer: Option<&[u8]>,
) -> Result<(), Error> {
    // A known footer was supplied for comparison.
    if let Some(known_footer) = footer
        && !bool::from(known_footer.ct_eq(token.untrusted_footer()))
    {
        return Err(Error::TokenValidation);
    }

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    // Depending on enabled features,
    // not every version module invokes every test macro.
    #![allow(unused_macros, unused_imports, dead_code)]

    use alloc::string::String;
    use alloc::vec::Vec;
    use serde_derive::{Deserialize, Serialize};
    use serde_json::Value;

    #[allow(non_snake_case)]
    #[derive(Serialize, Deserialize, Debug)]
    pub(crate) struct TestFile {
        pub(crate) name: String,
        pub(crate) tests: Vec<PasetoTest>,
    }

    #[allow(non_snake_case)]
    #[derive(Serialize, Deserialize, Debug)]
    pub(crate) struct PasetoTest {
        pub(crate) name: String,
        #[serde(rename(deserialize = "expect-fail"))]
        pub(crate) expect_fail: bool,

        // .local
        pub(crate) key: Option<String>,
        pub(crate) nonce: Option<String>,

        // .public
        #[serde(rename(deserialize = "public-key"))]
        pub(crate) public_key: Option<String>,
        #[serde(rename(deserialize = "secret-key"))]
        pub(crate) secret_key: Option<String>,
        #[serde(rename(deserialize = "secret-key-seed"))]
        pub(crate) secret_key_seed: Option<String>,
        #[serde(rename(deserialize = "public-key-pem"))]
        pub(crate) public_key_pem: Option<String>,
        #[serde(rename(deserialize = "secret-key-pem"))]
        pub(crate) secret_key_pem: Option<String>,
        #[serde(rename(deserialize = "signing-randomness"))]
        pub(crate) signing_randomness: Option<String>,

        pub(crate) token: String,
        pub(crate) payload: Option<Value>,
        pub(crate) footer: String,
        #[serde(rename(deserialize = "implicit-assertion"))]
        pub(crate) implicit_assertion: String,
    }

    #[allow(non_snake_case)]
    #[derive(Serialize, Deserialize, Debug)]
    pub(crate) struct Payload {
        pub(crate) data: String,
        pub(crate) exp: String,
    }

    /// `$sign` is the `PublicToken` function that produces the DETERMINISTIC
    /// signatures in the test vectors.
    macro_rules! test_vectors_local_public {
        ($version:ident, $path:expr, $sign:ident) => {
            use super::*;
            use core::convert::TryFrom;
            use std::fs::File;
            use std::io::BufReader;

            use $crate::claims::Claims;
            use $crate::common::tests::*;

            fn assert_claims(message: &str, trusted: &TrustedToken) {
                let parsed_claims = Claims::from_bytes(trusted.payload().as_bytes()).unwrap();
                // Not all test vectors contain both `data` and `exp`.
                if let Ok(test_vector_claims) = serde_json::from_str::<Payload>(message) {
                    assert_eq!(
                        parsed_claims.get_claim("data").unwrap().as_str().unwrap(),
                        test_vector_claims.data,
                    );
                    assert_eq!(
                        parsed_claims.get_claim("exp").unwrap().as_str().unwrap(),
                        test_vector_claims.exp,
                    );
                }
            }

            fn footer_of(test: &PasetoTest) -> Option<&[u8]> {
                if test.footer.is_empty() {
                    None
                } else {
                    Some(test.footer.as_bytes())
                }
            }

            fn test_local(test: &PasetoTest) {
                debug_assert!(test.nonce.is_some());
                debug_assert!(test.key.is_some());

                let sk = SymmetricKey::<$version>::from(
                    &hex::decode(test.key.as_ref().unwrap()).unwrap(),
                )
                .unwrap();
                let nonce = hex::decode(test.nonce.as_ref().unwrap()).unwrap();
                let footer = footer_of(test);
                let implicit_assert = test.implicit_assertion.as_bytes();

                // payload is null when we expect failure
                if test.expect_fail {
                    if let Ok(ut) = UntrustedToken::<Local, $version>::try_from(&test.token) {
                        assert!(
                            LocalToken::decrypt(&sk, &ut, footer, Some(implicit_assert)).is_err(),
                            "Failed {:?}",
                            test.name
                        );
                        // Must also fail without an expected footer
                        assert!(
                            LocalToken::decrypt(&sk, &ut, None, Some(implicit_assert)).is_err(),
                            "Failed {:?} without expected footer",
                            test.name
                        );
                    }

                    return;
                }

                let message = test.payload.as_ref().unwrap().as_str().unwrap();
                let actual = LocalToken::encrypt_with_nonce(
                    &sk,
                    &nonce,
                    message,
                    footer,
                    Some(implicit_assert),
                )
                .unwrap();
                assert_eq!(actual, test.token, "Failed {:?}", test.name);

                let ut = UntrustedToken::<Local, $version>::try_from(&test.token).unwrap();
                let trusted = LocalToken::decrypt(&sk, &ut, footer, Some(implicit_assert)).unwrap();
                assert_eq!(trusted.payload(), message, "Failed {:?}", test.name);
                assert_eq!(trusted.footer(), test.footer.as_bytes());
                assert_eq!(trusted.header(), LocalToken::HEADER);
                assert_eq!(trusted.implicit_assert(), implicit_assert);
                assert_claims(message, &trusted);
            }

            fn test_public(test: &PasetoTest) {
                debug_assert!(test.public_key.is_some());
                debug_assert!(test.secret_key.is_some());

                let sk = AsymmetricSecretKey::<$version>::from(
                    &hex::decode(test.secret_key.as_ref().unwrap()).unwrap(),
                )
                .unwrap();
                let pk = AsymmetricPublicKey::<$version>::from(
                    &hex::decode(test.public_key.as_ref().unwrap()).unwrap(),
                )
                .unwrap();
                let footer = footer_of(test);
                let implicit_assert = test.implicit_assertion.as_bytes();

                // payload is null when we expect failure
                if test.expect_fail {
                    if let Ok(ut) = UntrustedToken::<Public, $version>::try_from(&test.token) {
                        assert!(
                            PublicToken::verify(&pk, &ut, footer, Some(implicit_assert)).is_err(),
                            "Failed {:?}",
                            test.name
                        );
                        // Must also fail without an expected footer
                        assert!(
                            PublicToken::verify(&pk, &ut, None, Some(implicit_assert)).is_err(),
                            "Failed {:?} without expected footer",
                            test.name
                        );
                    }

                    return;
                }

                assert_eq!(
                    AsymmetricPublicKey::<$version>::try_from(&sk).unwrap(),
                    pk,
                    "Failed {:?}",
                    test.name
                );

                let message = test.payload.as_ref().unwrap().as_str().unwrap();
                let actual =
                    PublicToken::$sign(&sk, message, footer, Some(implicit_assert)).unwrap();
                assert_eq!(actual, test.token, "Failed {:?}", test.name);

                let ut = UntrustedToken::<Public, $version>::try_from(&test.token).unwrap();
                let trusted = PublicToken::verify(&pk, &ut, footer, Some(implicit_assert)).unwrap();
                assert_eq!(trusted.payload(), message, "Failed {:?}", test.name);
                assert_eq!(trusted.footer(), test.footer.as_bytes());
                assert_eq!(trusted.header(), PublicToken::HEADER);
                assert_eq!(trusted.implicit_assert(), implicit_assert);
                assert_claims(message, &trusted);
            }

            #[test]
            fn run_test_vectors() {
                let file = File::open($path).unwrap();
                let reader = BufReader::new(file);
                let tests: TestFile = serde_json::from_reader(reader).unwrap();

                for t in tests.tests {
                    if t.public_key.is_some() {
                        test_public(&t);
                    }
                    if t.nonce.is_some() {
                        test_local(&t);
                    }
                }
            }
        };
    }
    pub(crate) use test_vectors_local_public;

    /// Needs:
    /// - `MESSAGE: &str`
    /// - `FOOTER: &str`
    /// - `fn test_sk() -> AsymmetricSecretKey<V>`
    /// - `fn test_pk() -> AsymmetricPublicKey<V>`
    /// - `fn bad_pk() -> AsymmetricPublicKey<V>`
    /// - `fn valid_public_token() -> String`,
    /// - `MESSAGE` signed with `test_sk()` and `FOOTER`
    ///
    /// `deterministic` when the signing is not hedged
    macro_rules! test_public_tokens {
        ($version:ident, deterministic = $deterministic:expr) => {
            #[test]
            fn test_gen_keypair() {
                let kp = AsymmetricKeyPair::<$version>::generate().unwrap();

                let token = PublicToken::sign(&kp.secret, MESSAGE, None, None).unwrap();

                let ut = UntrustedToken::<Public, $version>::try_from(&token).unwrap();
                assert!(PublicToken::verify(&kp.public, &ut, None, None).is_ok());
            }

            #[test]
            fn test_untrusted_token_usage_public() {
                let kp = AsymmetricKeyPair::<$version>::generate().unwrap();
                let token =
                    PublicToken::sign(&kp.secret, MESSAGE, Some(FOOTER.as_bytes()), None).unwrap();

                let untrusted_token =
                    UntrustedToken::<Public, $version>::try_from(token.as_str()).unwrap();
                assert!(
                    PublicToken::verify(
                        &kp.public,
                        &untrusted_token,
                        Some(untrusted_token.untrusted_footer()),
                        None
                    )
                    .is_ok()
                );
                assert!(
                    PublicToken::verify(
                        &kp.public,
                        &untrusted_token,
                        Some(FOOTER.as_bytes()),
                        None
                    )
                    .is_ok()
                );
            }

            #[test]
            fn test_roundtrip_public() {
                let token = PublicToken::sign(&test_sk(), MESSAGE, None, None).unwrap();
                let ut = UntrustedToken::<Public, $version>::try_from(&token).unwrap();

                assert!(PublicToken::verify(&test_pk(), &ut, None, None).is_ok());
            }

            #[test]
            fn test_valid_public_token() {
                let token = valid_public_token();
                let ut = UntrustedToken::<Public, $version>::try_from(&token).unwrap();
                let trusted =
                    PublicToken::verify(&test_pk(), &ut, Some(FOOTER.as_bytes()), None).unwrap();
                assert_eq!(trusted.payload(), MESSAGE);
                assert_eq!(trusted.footer(), FOOTER.as_bytes());

                if $deterministic {
                    let actual =
                        PublicToken::sign(&test_sk(), MESSAGE, Some(FOOTER.as_bytes()), None)
                            .unwrap();
                    assert_eq!(actual, token);
                }
            }

            #[test]
            fn footer_logic_public() {
                let test_sk = test_sk();
                let test_pk = test_pk();
                let message =
                    "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}";

                // We create a token with Some(footer) and with None
                let actual_some = UntrustedToken::<Public, $version>::try_from(
                    &PublicToken::sign(&test_sk, message, Some(FOOTER.as_bytes()), None).unwrap(),
                )
                .unwrap();
                let actual_none = UntrustedToken::<Public, $version>::try_from(
                    &PublicToken::sign(&test_sk, message, None, None).unwrap(),
                )
                .unwrap();

                // token = Some(footer) = validate and compare
                // token = None(footer) = validate only

                // We should be able to validate with None if created with Some() (excludes constant-time
                // comparison with known value)
                assert!(PublicToken::verify(&test_pk, &actual_some, None, None).is_ok());
                // We should be able to validate with Some() if created with Some()
                assert!(
                    PublicToken::verify(&test_pk, &actual_some, Some(FOOTER.as_bytes()), None)
                        .is_ok()
                );
                // We should NOT be able to validate with Some() if created with None
                assert!(
                    PublicToken::verify(&test_pk, &actual_none, Some(FOOTER.as_bytes()), None)
                        .is_err()
                );
            }

            #[test]
            fn implicit_none_some_empty_is_same_public() {
                let test_sk = test_sk();
                let test_pk = test_pk();
                let message =
                    "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}";
                let implicit = b"";

                let actual_some = UntrustedToken::<Public, $version>::try_from(
                    &PublicToken::sign(&test_sk, message, None, Some(implicit)).unwrap(),
                )
                .unwrap();
                let actual_none = UntrustedToken::<Public, $version>::try_from(
                    &PublicToken::sign(&test_sk, message, None, None).unwrap(),
                )
                .unwrap();
                if $deterministic {
                    assert_eq!(actual_some, actual_none);
                }

                assert!(PublicToken::verify(&test_pk, &actual_none, None, Some(implicit)).is_ok());
                assert!(PublicToken::verify(&test_pk, &actual_some, None, None).is_ok());
            }

            #[test]
            // NOTE: See https://github.com/paseto-standard/paseto-spec/issues/17
            fn empty_payload_public() {
                assert_eq!(
                    PublicToken::sign(&test_sk(), "", None, None).unwrap_err(),
                    Error::EmptyPayload
                );
            }

            #[test]
            fn err_on_modified_footer_public() {
                assert_eq!(
                    PublicToken::verify(
                        &test_pk(),
                        &UntrustedToken::<Public, $version>::try_from(&valid_public_token())
                            .unwrap(),
                        Some(FOOTER.replace("kid", "mid").as_bytes()),
                        None
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }

            #[test]
            fn err_on_wrong_implicit_assert_public() {
                let test_pk = test_pk();
                let ut =
                    UntrustedToken::<Public, $version>::try_from(&valid_public_token()).unwrap();
                assert!(PublicToken::verify(&test_pk, &ut, Some(FOOTER.as_bytes()), None).is_ok());
                assert_eq!(
                    PublicToken::verify(
                        &test_pk,
                        &ut,
                        Some(FOOTER.as_bytes()),
                        Some(b"WRONG IMPLICIT")
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }

            #[test]
            fn err_on_footer_in_token_none_supplied_public() {
                assert_eq!(
                    PublicToken::verify(
                        &test_pk(),
                        &UntrustedToken::<Public, $version>::try_from(&valid_public_token())
                            .unwrap(),
                        Some(b""),
                        None
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }

            #[test]
            fn err_on_no_footer_in_token_some_supplied_public() {
                let valid = valid_public_token();
                let split_public = valid.split('.').collect::<Vec<&str>>();
                let invalid_public: String = format!(
                    "{}.{}.{}",
                    split_public[0], split_public[1], split_public[2]
                );

                assert_eq!(
                    PublicToken::verify(
                        &test_pk(),
                        &UntrustedToken::<Public, $version>::try_from(&invalid_public).unwrap(),
                        Some(FOOTER.as_bytes()),
                        None
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }

            #[test]
            fn err_on_modified_signature() {
                let valid = valid_public_token();
                let mut split_public = valid.split('.').collect::<Vec<&str>>();
                let mut bad_sig = $crate::common::decode_b64(split_public[2]).unwrap();
                bad_sig.copy_within(0..32, 32);
                let tmp = $crate::common::encode_b64(bad_sig).unwrap();
                split_public[2] = &tmp;
                let invalid_public: String = format!(
                    "{}.{}.{}.{}",
                    split_public[0], split_public[1], split_public[2], split_public[3]
                );

                assert_eq!(
                    PublicToken::verify(
                        &test_pk(),
                        &UntrustedToken::<Public, $version>::try_from(&invalid_public).unwrap(),
                        Some(FOOTER.as_bytes()),
                        None
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }

            #[test]
            fn err_on_invalid_public_secret_key() {
                assert_eq!(
                    PublicToken::verify(
                        &bad_pk(),
                        &UntrustedToken::<Public, $version>::try_from(&valid_public_token())
                            .unwrap(),
                        Some(FOOTER.as_bytes()),
                        None
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }
        };
    }
    pub(crate) use test_public_tokens;

    macro_rules! test_hedged_public_tokens {
        ($version:ident) => {
            #[test]
            fn hedged_roundtrip_public() {
                for (footer, implicit) in [
                    (None, None),
                    (Some(FOOTER.as_bytes()), None),
                    (None, Some(&b"implicit"[..])),
                    (Some(FOOTER.as_bytes()), Some(&b"implicit"[..])),
                ] {
                    let token =
                        PublicToken::sign_hedged(&test_sk(), MESSAGE, footer, implicit).unwrap();
                    let ut = UntrustedToken::<Public, $version>::try_from(&token).unwrap();
                    let trusted = PublicToken::verify(&test_pk(), &ut, footer, implicit).unwrap();
                    assert_eq!(trusted.payload(), MESSAGE);
                    assert_eq!(trusted.footer(), footer.unwrap_or(&[]));
                    assert_eq!(trusted.implicit_assert(), implicit.unwrap_or(&[]));
                }
            }

            #[test]
            fn hedged_signatures_are_randomized() {
                let hedged1 = PublicToken::sign_hedged(&test_sk(), MESSAGE, None, None).unwrap();
                let hedged2 = PublicToken::sign_hedged(&test_sk(), MESSAGE, None, None).unwrap();
                let default1 = PublicToken::sign(&test_sk(), MESSAGE, None, None).unwrap();
                let default2 = PublicToken::sign(&test_sk(), MESSAGE, None, None).unwrap();
                let det1 =
                    PublicToken::sign_deterministic(&test_sk(), MESSAGE, None, None).unwrap();
                let det2 =
                    PublicToken::sign_deterministic(&test_sk(), MESSAGE, None, None).unwrap();

                assert_eq!(det1, det2);
                assert_ne!(hedged1, hedged2);
                // The default `sign()` is hedged.
                assert_ne!(default1, default2);
                assert_ne!(default1, det1);
                assert_ne!(hedged1, det1);
                assert_eq!(hedged1.split('.').count(), det1.split('.').count());
                for t in [&hedged1, &hedged2, &default1, &default2, &det1] {
                    let ut = UntrustedToken::<Public, $version>::try_from(t).unwrap();
                    assert!(PublicToken::verify(&test_pk(), &ut, None, None).is_ok());
                }
            }

            #[test]
            fn hedged_explicit_rnd_is_reproducible() {
                let rnd_a = ExplicitRandom::from([1u8; 32]);
                let rnd_b = ExplicitRandom::from([2u8; 32]);
                let sign =
                    |rnd| PublicToken::sign_with_rnd(&test_sk(), MESSAGE, None, None, rnd).unwrap();
                assert_eq!(sign(&rnd_a), sign(&rnd_a));
                assert_ne!(sign(&rnd_a), sign(&rnd_b));
                let ut = UntrustedToken::<Public, $version>::try_from(&sign(&rnd_a)).unwrap();
                assert!(PublicToken::verify(&test_pk(), &ut, None, None).is_ok());
            }

            #[test]
            fn hedged_err_on_wrong_inputs() {
                let token = PublicToken::sign_hedged(
                    &test_sk(),
                    MESSAGE,
                    Some(FOOTER.as_bytes()),
                    Some(b"i"),
                )
                .unwrap();
                let ut = UntrustedToken::<Public, $version>::try_from(&token).unwrap();
                assert!(
                    PublicToken::verify(&test_pk(), &ut, Some(FOOTER.as_bytes()), Some(b"i"))
                        .is_ok()
                );
                assert!(
                    PublicToken::verify(&test_pk(), &ut, Some(FOOTER.as_bytes()), Some(b"x"))
                        .is_err()
                );
                assert!(PublicToken::verify(&test_pk(), &ut, Some(b"other"), Some(b"i")).is_err());
                assert!(
                    PublicToken::verify(&bad_pk(), &ut, Some(FOOTER.as_bytes()), Some(b"i"))
                        .is_err()
                );
                assert_eq!(
                    PublicToken::sign_hedged(&test_sk(), "", None, None).unwrap_err(),
                    Error::EmptyPayload
                );
            }
        };
    }

    pub(crate) use test_hedged_public_tokens;

    /// Needs:
    /// - `MESSAGE: &str`
    /// - `LOCAL_MESSAGE: &str`
    /// -  `FOOTER: &str`
    /// - `fn test_local_sk() -> SymmetricKey<V>`
    /// - `fn valid_local_token() -> String`
    /// - `LOCAL_MESSAGE` encrypted with `test_local_sk()` and `FOOTER`
    macro_rules! test_local_tokens {
        ($version:ident) => {
            #[test]
            fn test_untrusted_token_usage_local() {
                let sk = SymmetricKey::<$version>::generate().unwrap();
                let token =
                    LocalToken::encrypt(&sk, MESSAGE, Some(FOOTER.as_bytes()), None).unwrap();

                let untrusted_token =
                    UntrustedToken::<Local, $version>::try_from(token.as_str()).unwrap();
                let _ = LocalToken::decrypt(
                    &sk,
                    &untrusted_token,
                    Some(untrusted_token.untrusted_footer()),
                    None,
                )
                .unwrap();
            }

            #[test]
            fn test_roundtrip_local() {
                let sk = SymmetricKey::<$version>::generate().unwrap();
                let message = "token payload";

                let token = LocalToken::encrypt(&sk, message, None, None).unwrap();
                let ut = UntrustedToken::<Local, $version>::try_from(&token).unwrap();
                let trusted_token = LocalToken::decrypt(&sk, &ut, None, None).unwrap();

                assert_eq!(trusted_token.payload(), message);
            }

            #[test]
            fn test_valid_local_token() {
                let ut = UntrustedToken::<Local, $version>::try_from(&valid_local_token()).unwrap();
                let trusted =
                    LocalToken::decrypt(&test_local_sk(), &ut, Some(FOOTER.as_bytes()), None)
                        .unwrap();
                assert_eq!(trusted.payload(), LOCAL_MESSAGE);
                assert_eq!(trusted.footer(), FOOTER.as_bytes());
            }

            #[test]
            fn footer_logic_local() {
                let test_local_sk = test_local_sk();
                let message =
                    "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}";

                let actual_some = UntrustedToken::<Local, $version>::try_from(
                    &LocalToken::encrypt(&test_local_sk, message, Some(FOOTER.as_bytes()), None)
                        .unwrap(),
                )
                .unwrap();
                let actual_none = UntrustedToken::<Local, $version>::try_from(
                    &LocalToken::encrypt(&test_local_sk, message, None, None).unwrap(),
                )
                .unwrap();

                // They don't equal because the nonce is random. So we only check decryption.
                assert!(LocalToken::decrypt(&test_local_sk, &actual_some, None, None).is_ok());
                assert!(
                    LocalToken::decrypt(
                        &test_local_sk,
                        &actual_some,
                        Some(FOOTER.as_bytes()),
                        None
                    )
                    .is_ok()
                );
                assert!(
                    LocalToken::decrypt(
                        &test_local_sk,
                        &actual_none,
                        Some(FOOTER.as_bytes()),
                        None
                    )
                    .is_err()
                );
            }

            #[test]
            fn implicit_none_some_empty_is_same_local() {
                let test_local_sk = test_local_sk();
                let message =
                    "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}";
                let implicit = b"";

                let actual_some = UntrustedToken::<Local, $version>::try_from(
                    &LocalToken::encrypt(&test_local_sk, message, None, Some(implicit)).unwrap(),
                )
                .unwrap();
                let actual_none = UntrustedToken::<Local, $version>::try_from(
                    &LocalToken::encrypt(&test_local_sk, message, None, None).unwrap(),
                )
                .unwrap();

                // They don't equal because the nonce is random. So we only check decryption.
                assert!(
                    LocalToken::decrypt(&test_local_sk, &actual_none, None, Some(implicit)).is_ok()
                );
                assert!(LocalToken::decrypt(&test_local_sk, &actual_some, None, None).is_ok());
            }

            #[test]
            // NOTE: See https://github.com/paseto-standard/paseto-spec/issues/17
            fn empty_payload_local() {
                assert_eq!(
                    LocalToken::encrypt(&test_local_sk(), "", None, None).unwrap_err(),
                    Error::EmptyPayload
                );
            }

            #[test]
            fn err_on_modified_footer_local() {
                assert_eq!(
                    LocalToken::decrypt(
                        &test_local_sk(),
                        &UntrustedToken::<Local, $version>::try_from(&valid_local_token()).unwrap(),
                        Some(FOOTER.replace("kid", "mid").as_bytes()),
                        None
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }

            #[test]
            fn err_on_wrong_implicit_assert_local() {
                let test_local_sk = test_local_sk();
                let ut = UntrustedToken::<Local, $version>::try_from(&valid_local_token()).unwrap();
                assert!(
                    LocalToken::decrypt(&test_local_sk, &ut, Some(FOOTER.as_bytes()), None).is_ok()
                );
                assert_eq!(
                    LocalToken::decrypt(
                        &test_local_sk,
                        &ut,
                        Some(FOOTER.as_bytes()),
                        Some(b"WRONG IMPLICIT")
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }

            #[test]
            fn err_on_footer_in_token_none_supplied_local() {
                assert_eq!(
                    LocalToken::decrypt(
                        &test_local_sk(),
                        &UntrustedToken::<Local, $version>::try_from(&valid_local_token()).unwrap(),
                        Some(b""),
                        None
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }

            #[test]
            fn err_on_no_footer_in_token_some_supplied_local() {
                let valid = valid_local_token();
                let split_local = valid.split('.').collect::<Vec<&str>>();
                let invalid_local: String =
                    format!("{}.{}.{}", split_local[0], split_local[1], split_local[2]);

                assert_eq!(
                    LocalToken::decrypt(
                        &test_local_sk(),
                        &UntrustedToken::<Local, $version>::try_from(&invalid_local).unwrap(),
                        Some(FOOTER.as_bytes()),
                        None
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }

            fn assert_modified_local_fails(modify: impl Fn(&mut Vec<u8>)) {
                let valid = valid_local_token();
                let mut split_local = valid.split('.').collect::<Vec<&str>>();
                let mut body = $crate::common::decode_b64(split_local[2]).unwrap();
                modify(&mut body);
                let tmp = $crate::common::encode_b64(body).unwrap();
                split_local[2] = &tmp;
                let invalid_local: String = format!(
                    "{}.{}.{}.{}",
                    split_local[0], split_local[1], split_local[2], split_local[3]
                );

                assert_eq!(
                    LocalToken::decrypt(
                        &test_local_sk(),
                        &UntrustedToken::<Local, $version>::try_from(&invalid_local).unwrap(),
                        Some(FOOTER.as_bytes()),
                        None
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }

            #[test]
            fn err_on_modified_tag() {
                assert_modified_local_fails(|bad_tag| {
                    let tlen = bad_tag.len();
                    bad_tag.copy_within(0..16, tlen - 16);
                });
            }

            #[test]
            fn err_on_modified_ciphertext() {
                assert_modified_local_fails(|bad_ct| {
                    let ctlen = bad_ct.len();
                    bad_ct.copy_within((ctlen - 16)..ctlen, 24);
                });
            }

            #[test]
            fn err_on_modified_nonce() {
                assert_modified_local_fails(|bad_nonce| {
                    let nlen = bad_nonce.len();
                    bad_nonce.copy_within((nlen - 24)..nlen, 0);
                });
            }

            #[test]
            fn err_on_invalid_shared_secret_key() {
                let bad_local_sk =
                    SymmetricKey::<$version>::from(&[0u8; $version::LOCAL_KEY]).unwrap();

                assert_eq!(
                    LocalToken::decrypt(
                        &bad_local_sk,
                        &UntrustedToken::<Local, $version>::try_from(&valid_local_token()).unwrap(),
                        Some(FOOTER.as_bytes()),
                        None
                    )
                    .unwrap_err(),
                    Error::TokenValidation
                );
            }
        };
    }
    pub(crate) use test_local_tokens;

    /// Needs:
    /// - `fn test_sk()`
    /// - `fn test_pk()`
    macro_rules! test_asymmetric_keys {
        ($version:ident) => {
            #[test]
            fn test_invalid_sizes_asymmetric() {
                let sk = test_sk();
                let sk_len = $version::SECRET_KEY;
                assert_eq!(sk.as_bytes().len(), sk_len);
                assert!(
                    AsymmetricSecretKey::<$version>::from(&sk.as_bytes()[..sk_len - 1]).is_err()
                );
                assert!(AsymmetricSecretKey::<$version>::from(sk.as_bytes()).is_ok());
                let mut too_long = sk.as_bytes().to_vec();
                too_long.push(1u8);
                assert!(AsymmetricSecretKey::<$version>::from(&too_long).is_err());

                let pk = test_pk();
                let pk_len = $version::PUBLIC_KEY;
                assert_eq!(pk.as_bytes().len(), pk_len);
                assert!(
                    AsymmetricPublicKey::<$version>::from(&pk.as_bytes()[..pk_len - 1]).is_err()
                );
                assert!(AsymmetricPublicKey::<$version>::from(pk.as_bytes()).is_ok());
                let mut too_long = pk.as_bytes().to_vec();
                too_long.push(1u8);
                assert!(AsymmetricPublicKey::<$version>::from(&too_long).is_err());
            }

            #[test]
            fn try_from_secret_to_public() {
                let kp = AsymmetricKeyPair::<$version>::generate().unwrap();
                let public = AsymmetricPublicKey::<$version>::try_from(&kp.secret).unwrap();
                assert_eq!(public.as_bytes(), kp.public.as_bytes());
                assert_eq!(public, kp.public);

                assert_eq!(
                    AsymmetricPublicKey::<$version>::try_from(&test_sk()).unwrap(),
                    test_pk()
                );
            }

            #[test]
            fn test_trait_impls_asymmetric() {
                let debug = format!(
                    "{:?}",
                    AsymmetricKeyPair::<$version>::generate().unwrap().secret
                );
                assert_eq!(debug, "AsymmetricSecretKey {***OMITTED***}");

                let random1 = AsymmetricKeyPair::<$version>::generate().unwrap();
                let random2 = AsymmetricKeyPair::<$version>::generate().unwrap();
                assert_ne!(random1.secret, random2.secret);
                assert_ne!(random1.public, random2.public);
            }

            #[test]
            fn test_clone_asymmetric() {
                let kp = AsymmetricKeyPair::<$version>::generate().unwrap();
                assert_eq!(kp.secret, kp.secret.clone());
                assert_eq!(kp.public, kp.public.clone());
            }
        };
    }
    pub(crate) use test_asymmetric_keys;

    macro_rules! test_symmetric_keys {
        ($version:ident) => {
            #[test]
            fn test_symmetric_gen() {
                let randomv = SymmetricKey::<$version>::generate().unwrap();
                assert_ne!(randomv.as_bytes(), &[0u8; $version::LOCAL_KEY]);
            }

            #[test]
            fn test_invalid_sizes_symmetric() {
                assert!(SymmetricKey::<$version>::from(&[0u8; $version::LOCAL_KEY - 1]).is_err());
                assert!(SymmetricKey::<$version>::from(&[0u8; $version::LOCAL_KEY]).is_ok());
                assert!(SymmetricKey::<$version>::from(&[0u8; $version::LOCAL_KEY + 1]).is_err());
            }

            #[test]
            fn test_trait_impls_symmetric() {
                let debug = format!("{:?}", SymmetricKey::<$version>::generate().unwrap());
                assert_eq!(debug, "SymmetricKey {***OMITTED***}");

                let randomv = SymmetricKey::<$version>::generate().unwrap();
                let zero = SymmetricKey::<$version>::from(&[0u8; $version::LOCAL_KEY]).unwrap();
                assert_ne!(randomv, zero);
            }

            #[test]
            fn test_clone_symmetric() {
                let sk = SymmetricKey::<$version>::generate().unwrap();
                assert_eq!(sk, sk.clone());
            }
        };
    }
    pub(crate) use test_symmetric_keys;

    /// src:
    /// - <https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version5.md#token-parsing-and-footer-handling>
    /// - <https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version6.md#token-parsing-and-footer-handling>
    /// - <https://github.com/paseto-standard/paseto-spec/blob/master/docs/02-Implementation-Guide/01-Payload-Processing.md>
    /// - <https://github.com/paseto-standard/paseto-spec/blob/master/docs/02-Implementation-Guide/04-Claims.md>
    ///
    /// Needs:
    /// - `fn test_local_sk() -> SymmetricKey<V>`
    /// - `fn test_sk() -> AsymmetricSecretKey<V>`
    /// - `fn test_pk() -> AsymmetricPublicKey<V>`
    macro_rules! test_spec_conformance {
        ($version:ident) => {
            fn spec_local_token(payload: &str, footer: Option<&[u8]>) -> String {
                LocalToken::encrypt(&test_local_sk(), payload, footer, None).unwrap()
            }

            fn spec_public_token(payload: &str, footer: Option<&[u8]>) -> String {
                PublicToken::sign(&test_sk(), payload, footer, None).unwrap()
            }

            fn spec_decrypt(token: &str, footer: Option<&[u8]>) -> Result<TrustedToken, Error> {
                let ut = UntrustedToken::<Local, $version>::try_from(token)?;
                LocalToken::decrypt(&test_local_sk(), &ut, footer, None)
            }

            fn spec_verify(token: &str, footer: Option<&[u8]>) -> Result<TrustedToken, Error> {
                let ut = UntrustedToken::<Public, $version>::try_from(token)?;
                PublicToken::verify(&test_pk(), &ut, footer, None)
            }

            const SPEC_PAYLOAD: &str = "{\"data\":\"spec\"}";

            // "If a footer component is present, it MUST NOT be empty."
            // src: https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version5.md#token-parsing-and-footer-handling
            #[test]
            fn spec_reject_empty_footer_component_local() {
                let token = spec_local_token(SPEC_PAYLOAD, None);
                assert!(spec_decrypt(&token, None).is_ok());

                let token = format!("{token}.");
                assert!(
                    UntrustedToken::<Local, $version>::try_from(token.as_str()).is_err(),
                    "token with an empty footer component was parsed"
                );
                assert!(spec_decrypt(&token, None).is_err());
            }

            #[test]
            fn spec_reject_empty_footer_component_public() {
                let token = spec_public_token(SPEC_PAYLOAD, None);
                assert!(spec_verify(&token, None).is_ok());

                let token = format!("{token}.");
                assert!(
                    UntrustedToken::<Public, $version>::try_from(token.as_str()).is_err(),
                    "token with an empty footer component was parsed"
                );
                assert!(spec_verify(&token, None).is_err());
            }

            // "If supplied, including an explicitly empty expected footer, it MUST be compared
            // with the actual footer using a constant-time comparison, and a mismatch MUST
            // cause rejection."
            // src: https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version5.md#token-parsing-and-footer-handling
            #[test]
            fn spec_explicit_empty_expected_footer_local() {
                let token = spec_local_token(SPEC_PAYLOAD, None);
                assert!(
                    spec_decrypt(&token, Some(b"")).is_ok(),
                    "explicitly empty expected footer did not match an absent footer"
                );

                // An empty expected footer must still mismatch a non-empty actual footer.
                let token = spec_local_token(SPEC_PAYLOAD, Some(b"footer"));
                assert!(spec_decrypt(&token, Some(b"")).is_err());
            }

            #[test]
            fn spec_explicit_empty_expected_footer_public() {
                let token = spec_public_token(SPEC_PAYLOAD, None);
                assert!(
                    spec_verify(&token, Some(b"")).is_ok(),
                    "explicitly empty expected footer did not match an absent footer"
                );

                let token = spec_public_token(SPEC_PAYLOAD, Some(b"footer"));
                assert!(spec_verify(&token, Some(b"")).is_err());
            }

            // "PASETO library implementors MUST ensure uniqueness of object key names."
            #[test]
            #[cfg(feature = "std")]
            fn spec_reject_duplicate_payload_keys() {
                let payload = r#"{"sub":"a","sub":"b"}"#;

                let local = spec_decrypt(&spec_local_token(payload, None), None).unwrap();
                assert!(
                    crate::claims::Claims::from_string(local.payload()).is_err(),
                    "local token payload with duplicate keys was accepted as claims"
                );

                let public = spec_verify(&spec_public_token(payload, None), None).unwrap();
                assert!(
                    crate::claims::Claims::from_string(public.payload()).is_err(),
                    "public token payload with duplicate keys was accepted as claims"
                );
            }

            #[test]
            #[cfg(feature = "std")]
            fn spec_reject_duplicate_footer_keys() {
                let footer = br#"{"kid":"a","kid":"b"}"#;

                let local =
                    spec_decrypt(&spec_local_token(SPEC_PAYLOAD, Some(footer)), None).unwrap();
                assert!(
                    crate::footer::Footer::try_from(&local).is_err(),
                    "local token footer with duplicate keys was accepted"
                );

                let public =
                    spec_verify(&spec_public_token(SPEC_PAYLOAD, Some(footer)), None).unwrap();
                assert!(
                    crate::footer::Footer::try_from(&public).is_err(),
                    "public token footer with duplicate keys was accepted"
                );
            }

            // "date and time MUST be separated with an uppercase "T", and "Z" MUST be
            // capitalized when used as a time offset."
            // src: https://github.com/paseto-standard/paseto-spec/blob/master/docs/02-Implementation-Guide/04-Claims.md#payload-claims
            #[test]
            #[cfg(feature = "std")]
            fn spec_reject_lowercase_datetime_claims() {
                for claim in ["exp", "nbf", "iat"] {
                    for datetime in ["2039-01-01t00:00:00Z", "2039-01-01T00:00:00z"] {
                        let payload = format!(r#"{{"{claim}":"{datetime}"}}"#);

                        let local = spec_decrypt(&spec_local_token(&payload, None), None).unwrap();
                        assert!(
                            crate::claims::Claims::from_string(local.payload()).is_err(),
                            "local token accepted {claim} = {datetime}"
                        );

                        let public = spec_verify(&spec_public_token(&payload, None), None).unwrap();
                        assert!(
                            crate::claims::Claims::from_string(public.payload()).is_err(),
                            "public token accepted {claim} = {datetime}"
                        );
                    }
                }

                // These are valid
                for datetime in ["2039-01-01T00:00:00Z", "2039-01-01T00:00:00.123Z"] {
                    let payload = format!(r#"{{"exp":"{datetime}"}}"#);
                    let local = spec_decrypt(&spec_local_token(&payload, None), None).unwrap();
                    assert!(crate::claims::Claims::from_string(local.payload()).is_ok());
                }
            }

            #[test]
            #[cfg(feature = "std")]
            fn spec_reject_lowercase_datetime_setters() {
                for datetime in ["2039-01-01t00:00:00Z", "2039-01-01T00:00:00z"] {
                    let mut claims = crate::claims::Claims::new().unwrap();
                    assert!(claims.expiration(datetime).is_err(), "exp = {datetime}");
                    assert!(claims.not_before(datetime).is_err(), "nbf = {datetime}");
                    assert!(claims.issued_at(datetime).is_err(), "iat = {datetime}");
                }
            }
        };
    }
    pub(crate) use test_spec_conformance;
}
