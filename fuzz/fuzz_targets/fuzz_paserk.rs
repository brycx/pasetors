#![no_main]
extern crate pasetors;

use core::convert::TryFrom;
use libfuzzer_sys::fuzz_target;
use pasetors::keys::*;
use pasetors::paserk::{FormatAsPaserk, Id};
use pasetors::{version2::V2, version3::V3, version4::V4, version5::V5, version6::V6};

macro_rules! paserk_roundtrip {
    ($data:expr, $key:ident, $version:ident) => {
        if let Ok(valid_paserk) = $key::<$version>::try_from($data.as_str()) {
            let mut buf = String::new();
            valid_paserk.fmt(&mut buf).unwrap();
            assert_eq!(&$data, &buf);
            let id_from_key = Id::from(&valid_paserk);
            let mut buf = String::new();
            id_from_key.fmt(&mut buf).unwrap();
            let id_from_string = Id::try_from(buf.as_str()).unwrap();
            assert_eq!(id_from_key, id_from_string);
        }
    };
}

fuzz_target!(|data: &[u8]| {
    let data: String = String::from_utf8_lossy(data).into();

    paserk_roundtrip!(data, AsymmetricSecretKey, V2);
    paserk_roundtrip!(data, AsymmetricSecretKey, V3);
    paserk_roundtrip!(data, AsymmetricSecretKey, V4);
    paserk_roundtrip!(data, AsymmetricSecretKey, V5);
    paserk_roundtrip!(data, AsymmetricSecretKey, V6);

    paserk_roundtrip!(data, AsymmetricPublicKey, V2);
    paserk_roundtrip!(data, AsymmetricPublicKey, V3);
    paserk_roundtrip!(data, AsymmetricPublicKey, V4);
    paserk_roundtrip!(data, AsymmetricPublicKey, V5);
    paserk_roundtrip!(data, AsymmetricPublicKey, V6);

    paserk_roundtrip!(data, SymmetricKey, V2);
    paserk_roundtrip!(data, SymmetricKey, V4);
    paserk_roundtrip!(data, SymmetricKey, V5);
    paserk_roundtrip!(data, SymmetricKey, V6);
});
