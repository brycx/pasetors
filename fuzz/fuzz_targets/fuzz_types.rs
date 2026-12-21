#![no_main]
extern crate pasetors;

use core::convert::TryFrom;
use libfuzzer_sys::fuzz_target;
use pasetors::claims::*;
use pasetors::footer::Footer;
use pasetors::token::UntrustedToken;
use pasetors::{
    Local, Public, version2::V2, version3::V3, version4::V4, version5::V5, version6::V6,
};

macro_rules! untrusted {
    ($message:expr, $purpose:ident, $version:ident) => {
        if let Ok(untrusted) = UntrustedToken::<$purpose, $version>::try_from($message) {
            assert!(!untrusted.untrusted_message().is_empty());
            assert!(!untrusted.untrusted_payload().is_empty());
            // A footer, when present, is never empty, and its absence means the
            // actual footer is the empty string.
            let parts = $message.split('.').count();
            assert!(parts == 3 || parts == 4);
            assert_eq!(parts == 4, !untrusted.untrusted_footer().is_empty());
        }
    };
}

fuzz_target!(|data: &[u8]| {
    if let Ok(parsed_claims) = Claims::from_bytes(data) {
        let serialized = parsed_claims.to_string().unwrap();
        let reparsed = Claims::from_string(&serialized).unwrap();
        for claim in serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&serialized)
            .unwrap()
            .keys()
        {
            assert!(reparsed.contains_claim(claim));
        }
    }

    let mut footer = Footer::new();
    if let Ok(()) = footer.parse_bytes(data) {
        let serialized = footer.to_string().unwrap();
        let mut reparsed = Footer::new();
        reparsed.parse_string(&serialized).unwrap();
        for claim in serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&serialized)
            .unwrap()
            .keys()
        {
            assert!(reparsed.contains_claim(claim));
        }
    }

    let message: String = String::from_utf8_lossy(data).into();
    let message = message.as_str();

    untrusted!(message, Public, V2);
    untrusted!(message, Local, V2);
    untrusted!(message, Public, V3);
    untrusted!(message, Local, V3);
    untrusted!(message, Public, V4);
    untrusted!(message, Local, V4);
    untrusted!(message, Public, V5);
    untrusted!(message, Local, V5);
    untrusted!(message, Public, V6);
    untrusted!(message, Local, V6);
});
