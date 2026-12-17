#![no_main]
extern crate ed25519_compact;
extern crate pasetors;
extern crate rand_chacha;
extern crate rand_core;

use libfuzzer_sys::fuzz_target;

use core::convert::TryFrom;
use ed25519_compact::{KeyPair, Seed};
use pasetors::claims::*;
use pasetors::keys::*;
use pasetors::token::UntrustedToken;
use pasetors::{
    Local, Public, version2::V2, version3::V3, version4::V4, version5::V5, version6::V6,
};
use pasetors::{version2, version3, version4, version5, version6};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

fn fuzztest_v2(data: &[u8], csprng: &mut ChaCha20Rng) {
    let mut seed_bytes = [0u8; 32];
    csprng.fill_bytes(&mut seed_bytes);
    let seed = Seed::from_slice(&seed_bytes).unwrap();
    let keypair: KeyPair = KeyPair::from_seed(seed);
    let sk = AsymmetricSecretKey::<V2>::from(keypair.sk.as_ref()).unwrap();
    let pk = AsymmetricPublicKey::<V2>::from(keypair.pk.as_ref()).unwrap();
    let mut key = [0u8; 32];
    csprng.fill_bytes(&mut key);
    let sk_local = SymmetricKey::<V2>::from(&key).unwrap();
    let message: String = String::from_utf8_lossy(data).into();
    if message.is_empty() {
        return;
    }

    // Public
    if let Ok(untrusted) = UntrustedToken::<Public, V2>::try_from(&message)
        && version2::PublicToken::verify(&pk, &untrusted, None).is_ok()
    {
        panic!("Invalid token was verified with version 2");
    }

    let public_token = UntrustedToken::<Public, V2>::try_from(
        &version2::PublicToken::sign(&sk, message.as_bytes(), None).unwrap(),
    )
    .unwrap();
    match version2::PublicToken::verify(&pk, &public_token, None) {
        Ok(trusted) => {
            assert_eq!(trusted.payload(), message);
            assert!(trusted.footer().is_empty());
            assert!(trusted.implicit_assert().is_empty());
        }
        Err(_) => panic!("Valid token was NOT verified with version 2"),
    };

    if let Ok(untrusted) = UntrustedToken::<Local, V2>::try_from(&message)
        && version2::LocalToken::decrypt(&sk_local, &untrusted, None).is_ok()
    {
        panic!("Invalid token was verified with version 2");
    }

    let local_token = UntrustedToken::<Local, V2>::try_from(
        &version2::LocalToken::encrypt(&sk_local, message.as_bytes(), None).unwrap(),
    )
    .unwrap();
    match version2::LocalToken::decrypt(&sk_local, &local_token, None) {
        Ok(trusted) => {
            assert_eq!(trusted.payload(), message);
            assert!(trusted.footer().is_empty());
            assert!(trusted.implicit_assert().is_empty());
        }
        Err(_) => panic!("Valid token was NOT verified with version 2"),
    };
}

fn fuzztest_v3(data: &[u8]) {
    let kp = AsymmetricKeyPair::<V3>::generate().unwrap();
    let message: String = String::from_utf8_lossy(data).into();
    if message.is_empty() {
        return;
    }

    if let Ok(untrusted) = UntrustedToken::<Public, V3>::try_from(&message)
        && version3::PublicToken::verify(&kp.public, &untrusted, None, None).is_ok()
    {
        panic!("Invalid token was verified with version 3");
    }

    let public_token = UntrustedToken::<Public, V3>::try_from(
        &version3::PublicToken::sign(&kp.secret, message.as_bytes(), None, None).unwrap(),
    )
    .unwrap();
    match version3::PublicToken::verify(&kp.public, &public_token, None, None) {
        Ok(trusted) => {
            assert_eq!(trusted.payload(), message);
            assert!(trusted.footer().is_empty());
            assert!(trusted.implicit_assert().is_empty());
        }
        Err(_) => panic!("Valid token was NOT verified with version 3"),
    };
}

macro_rules! fuzz_local_public {
    ($name:ident, $module:ident, $version:ident) => {
        fn $name(
            data: &[u8],
            sk: &AsymmetricSecretKey<$version>,
            pk: &AsymmetricPublicKey<$version>,
            sk_local: &SymmetricKey<$version>,
        ) {
            let message: String = String::from_utf8_lossy(data).into();
            if message.is_empty() {
                return;
            }
            let name = stringify!($version);

            if let Ok(untrusted) = UntrustedToken::<Public, $version>::try_from(&message)
                && $module::PublicToken::verify(pk, &untrusted, None, None).is_ok()
            {
                panic!("Invalid token was verified with {}", name);
            }

            for (footer, implicit) in [(None, None), (Some(data), Some(data))] {
                let token =
                    $module::PublicToken::sign(sk, message.as_bytes(), footer, implicit).unwrap();
                let untrusted = UntrustedToken::<Public, $version>::try_from(&token).unwrap();
                match $module::PublicToken::verify(pk, &untrusted, footer, implicit) {
                    Ok(trusted) => {
                        assert_eq!(trusted.payload(), message);
                        assert_eq!(trusted.footer(), footer.unwrap_or(&[]));
                        assert_eq!(trusted.implicit_assert(), implicit.unwrap_or(&[]));
                    }
                    Err(_) => panic!("Valid token was NOT verified with {}", name),
                };
                // Omitting the expected footer still authenticates the actual
                assert!($module::PublicToken::verify(pk, &untrusted, None, implicit).is_ok());
                if implicit.is_some() {
                    assert!($module::PublicToken::verify(pk, &untrusted, footer, None).is_err());
                }
                if footer.is_some() {
                    assert!(
                        $module::PublicToken::verify(pk, &untrusted, Some(b""), implicit).is_err()
                    );
                } else {
                    assert!(
                        $module::PublicToken::verify(pk, &untrusted, Some(b""), implicit).is_ok()
                    );
                }
            }

            if let Ok(untrusted) = UntrustedToken::<Local, $version>::try_from(&message)
                && $module::LocalToken::decrypt(sk_local, &untrusted, None, None).is_ok()
            {
                panic!("Invalid token was verified with {}", name);
            }

            for (footer, implicit) in [(None, None), (Some(data), Some(data))] {
                let token =
                    $module::LocalToken::encrypt(sk_local, message.as_bytes(), footer, implicit)
                        .unwrap();
                let untrusted = UntrustedToken::<Local, $version>::try_from(&token).unwrap();
                match $module::LocalToken::decrypt(sk_local, &untrusted, footer, implicit) {
                    Ok(trusted) => {
                        assert_eq!(trusted.payload(), message);
                        assert_eq!(trusted.footer(), footer.unwrap_or(&[]));
                        assert_eq!(trusted.implicit_assert(), implicit.unwrap_or(&[]));
                    }
                    Err(_) => panic!("Valid token was NOT verified with {}", name),
                };
                assert!($module::LocalToken::decrypt(sk_local, &untrusted, None, implicit).is_ok());
                if implicit.is_some() {
                    assert!(
                        $module::LocalToken::decrypt(sk_local, &untrusted, footer, None).is_err()
                    );
                }
                if footer.is_some() {
                    assert!(
                        $module::LocalToken::decrypt(sk_local, &untrusted, Some(b""), implicit)
                            .is_err()
                    );
                } else {
                    assert!(
                        $module::LocalToken::decrypt(sk_local, &untrusted, Some(b""), implicit)
                            .is_ok()
                    );
                }
            }
        }
    };
}

fuzz_local_public!(fuzztest_v4, version4, V4);
fuzz_local_public!(fuzztest_v5, version5, V5);
fuzz_local_public!(fuzztest_v6, version6, V6);

fn keys_v4(
    csprng: &mut ChaCha20Rng,
) -> (
    AsymmetricSecretKey<V4>,
    AsymmetricPublicKey<V4>,
    SymmetricKey<V4>,
) {
    let mut seed_bytes = [0u8; 32];
    csprng.fill_bytes(&mut seed_bytes);
    let seed = Seed::from_slice(&seed_bytes).unwrap();
    let keypair: KeyPair = KeyPair::from_seed(seed);
    let sk = AsymmetricSecretKey::<V4>::from(keypair.sk.as_ref()).unwrap();
    let pk = AsymmetricPublicKey::<V4>::from(keypair.pk.as_ref()).unwrap();
    let mut key = [0u8; 32];
    csprng.fill_bytes(&mut key);
    let sk_local = SymmetricKey::<V4>::from(&key).unwrap();

    (sk, pk, sk_local)
}

/// v5/v6 secret keys are 32-byte ML-DSA seeds, so they can be derived from the seeded RNG.
macro_rules! keys_mldsa {
    ($name:ident, $version:ident) => {
        fn $name(
            csprng: &mut ChaCha20Rng,
        ) -> (
            AsymmetricSecretKey<$version>,
            AsymmetricPublicKey<$version>,
            SymmetricKey<$version>,
        ) {
            let mut seed = [0u8; 32];
            csprng.fill_bytes(&mut seed);
            let sk = AsymmetricSecretKey::<$version>::from(&seed).unwrap();
            let pk = AsymmetricPublicKey::<$version>::try_from(&sk).unwrap();
            let mut key = [0u8; 32];
            csprng.fill_bytes(&mut key);
            let sk_local = SymmetricKey::<$version>::from(&key).unwrap();

            (sk, pk, sk_local)
        }
    };
}

keys_mldsa!(keys_v5, V5);
keys_mldsa!(keys_v6, V6);

/// The high-level `public`/`local` API, which uses the latest version (v6).
fn fuzz_highlevel(data: &[u8], csprng: &mut ChaCha20Rng) {
    let (sk, pk, sk_local) = keys_v6(csprng);
    let message: String = String::from_utf8_lossy(data).into();
    if message.is_empty() {
        return;
    }

    let mut claims = Claims::new().unwrap();
    claims.add_additional("data", message).unwrap();
    claims.subject("test").unwrap();
    let validation_rules = ClaimsValidationRules::new();

    let public_token = UntrustedToken::<Public, V6>::try_from(
        &pasetors::public::sign(&sk, &claims, None, None).unwrap(),
    )
    .unwrap();
    if let Ok(trusted_token) =
        pasetors::public::verify(&pk, &public_token, &validation_rules, None, None)
    {
        assert_eq!(&claims, trusted_token.payload_claims().unwrap());
    } else {
        panic!("(high-level API): Valid token was NOT verified with version 6");
    }

    let local_token = UntrustedToken::<Local, V6>::try_from(
        &pasetors::local::encrypt(&sk_local, &claims, None, None).unwrap(),
    )
    .unwrap();
    if let Ok(trusted_token) =
        pasetors::local::decrypt(&sk_local, &local_token, &validation_rules, None, None)
    {
        assert_eq!(&claims, trusted_token.payload_claims().unwrap());
    } else {
        panic!("(high-level API): Valid token was NOT verified with version 6");
    }
}

fuzz_target!(|data: &[u8]| {
    let mut csprng = rand_chacha::ChaCha20Rng::seed_from_u64(123456789u64);

    fuzztest_v2(data, &mut csprng);
    fuzztest_v3(data);
    let (sk, pk, sk_local) = keys_v4(&mut csprng);
    fuzztest_v4(data, &sk, &pk, &sk_local);
    let (sk, pk, sk_local) = keys_v5(&mut csprng);
    fuzztest_v5(data, &sk, &pk, &sk_local);
    let (sk, pk, sk_local) = keys_v6(&mut csprng);
    fuzztest_v6(data, &sk, &pk, &sk_local);
    fuzz_highlevel(data, &mut csprng);
});
