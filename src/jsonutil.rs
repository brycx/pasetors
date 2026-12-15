use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::collections::HashMap;

/// JSON parsing impl as normal but checking that maps have unique keys.
///
/// > "PASETO library implementors **MUST** ensure uniqueness of object key names."
///
/// src: <https://github.com/paseto-standard/paseto-spec/blob/master/docs/02-Implementation-Guide/01-Payload-Processing.md>
struct UniqueKeysValue(Value);

impl<'de> Deserialize<'de> for UniqueKeysValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_any(UniqueKeysVisitor)
            .map(UniqueKeysValue)
    }
}

struct UniqueKeysVisitor;

impl<'de> Visitor<'de> for UniqueKeysVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.into()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        UniqueKeysValue::deserialize(deserializer).map(|v| v.0)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(UniqueKeysValue(elem)) = seq.next_element()? {
            out.push(elem);
        }

        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate map key: {}", &key)));
            }
            let UniqueKeysValue(value) = map.next_value()?;
            out.insert(key, value);
        }

        Ok(Value::Object(out))
    }
}

/// Parse JSON as required by PASETO spec.
/// Returns None if:
/// - Invalid JSON
/// - Duplicate map keys are found
pub(crate) fn parse_object(json: &str) -> Option<HashMap<String, Value>> {
    match serde_json::from_str::<UniqueKeysValue>(json) {
        Ok(UniqueKeysValue(Value::Object(map))) => Some(map.into_iter().collect()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_keys_ok() {
        let parsed =
            parse_object(r#"{"a":1,"b":-2,"c":1.5,"d":"s","e":null,"f":true,"g":[1,{"h":2}]}"#)
                .unwrap();
        let expected: HashMap<String, Value> = serde_json::from_str(
            r#"{"a":1,"b":-2,"c":1.5,"d":"s","e":null,"f":true,"g":[1,{"h":2}]}"#,
        )
        .unwrap();
        assert_eq!(parsed, expected);
        assert!(parse_object("{}").unwrap().is_empty());
    }

    #[test]
    fn duplicate_keys_at_any_depth_err() {
        assert!(parse_object(r#"{"a":1,"a":2}"#).is_none());
        assert!(parse_object(r#"{"a":{"b":1,"b":1}}"#).is_none());
        assert!(parse_object(r#"{"a":[{"b":1},{"c":1,"c":2}]}"#).is_none());
        assert!(parse_object(r#"{"a":{"b":1},"c":{"b":1}}"#).is_some());
        assert!(parse_object(r#"{"a":1,"a":2}"#).is_none());
    }

    #[test]
    fn not_objects_err() {
        for input in [
            "",
            "[]",
            r#"["a"]"#,
            r#"[{"a":1}]"#,
            "1",
            r#""a""#,
            "null",
            "{0:1}",
        ] {
            assert!(parse_object(input).is_none(), "{input}");
        }
    }

    #[test]
    fn recursion_limit() {
        let deep = format!("{{\"a\":{}1{}}}", "[".repeat(200), "]".repeat(200));
        assert!(parse_object(&deep).is_none());
    }
}
