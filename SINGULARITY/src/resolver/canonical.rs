use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq)]
pub enum CanonicalValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array(Vec<CanonicalValue>),
    Object(BTreeMap<String, CanonicalValue>),
}

#[derive(Debug, Clone)]
pub struct CanonicalError(pub String);

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for CanonicalError {}

/// Parses strict JSON bytes, rejecting duplicate object keys at any nesting level,
/// trailing bytes, and non-finite numbers.
pub fn parse_strict_json(input: &[u8]) -> Result<CanonicalValue, CanonicalError> {
    let text = std::str::from_utf8(input)
        .map_err(|_| CanonicalError("request body must be valid UTF-8".to_string()))?;
    let mut de = serde_json::Deserializer::from_str(text);
    let value = CanonicalValue::deserialize(&mut de)
        .map_err(|e| CanonicalError(format!("invalid JSON: {e}")))?;
    de.end()
        .map_err(|e| CanonicalError(format!("trailing data after JSON value: {e}")))?;
    Ok(value)
}

impl<'de> Deserialize<'de> for CanonicalValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> serde::de::Visitor<'de> for StrictVisitor {
            type Value = CanonicalValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(CanonicalValue::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(CanonicalValue::Int(v))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(CanonicalValue::Uint(v))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if !v.is_finite() {
                    return Err(E::custom("non-finite floating point number is forbidden"));
                }
                Ok(CanonicalValue::Float(v))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(CanonicalValue::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(CanonicalValue::String(v))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(CanonicalValue::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<CanonicalValue>()? {
                    items.push(elem);
                }
                Ok(CanonicalValue::Array(items))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut out = BTreeMap::new();
                while let Some((key, val)) = map.next_entry::<String, CanonicalValue>()? {
                    if out.contains_key(&key) {
                        return Err(serde::de::Error::custom(format!(
                            "duplicate JSON key '{key}'"
                        )));
                    }
                    out.insert(key, val);
                }
                Ok(CanonicalValue::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

/// Converts a `serde_json::Value` into a `CanonicalValue` (keys sorted, array order preserved).
pub fn from_serde_json(value: &serde_json::Value) -> Result<CanonicalValue, CanonicalError> {
    match value {
        serde_json::Value::Null => Ok(CanonicalValue::Null),
        serde_json::Value::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(CanonicalValue::Int(i))
            } else if let Some(u) = n.as_u64() {
                Ok(CanonicalValue::Uint(u))
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(CanonicalError("non-finite float".to_string()));
                }
                Ok(CanonicalValue::Float(f))
            } else {
                Err(CanonicalError("unsupported JSON number".to_string()))
            }
        }
        serde_json::Value::String(s) => Ok(CanonicalValue::String(s.clone())),
        serde_json::Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(from_serde_json(item)?);
            }
            Ok(CanonicalValue::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), from_serde_json(v)?);
            }
            Ok(CanonicalValue::Object(out))
        }
    }
}

/// Serializes a `CanonicalValue` into compact canonical JSON:
/// - Object keys sorted lexicographically by UTF-8 byte order (`BTreeMap`).
/// - Arrays keep their exact input order.
/// - No insignificant whitespace.
pub fn to_canonical_json(value: &CanonicalValue) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &CanonicalValue, out: &mut String) {
    match value {
        CanonicalValue::Null => out.push_str("null"),
        CanonicalValue::Bool(true) => out.push_str("true"),
        CanonicalValue::Bool(false) => out.push_str("false"),
        CanonicalValue::Int(i) => out.push_str(&i.to_string()),
        CanonicalValue::Uint(u) => out.push_str(&u.to_string()),
        CanonicalValue::Float(f) => {
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            out.push_str(&normalized.to_string());
        }
        CanonicalValue::String(s) => {
            if let Ok(encoded) = serde_json::to_string(s) {
                out.push_str(&encoded);
            }
        }
        CanonicalValue::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        CanonicalValue::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Ok(encoded_key) = serde_json::to_string(k) {
                    out.push_str(&encoded_key);
                }
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
    }
}

/// Canonicalizes any serializable value into a deterministic JSON string.
pub fn serialize_canonical<T: Serialize>(value: &T) -> Result<String, CanonicalError> {
    let json_val =
        serde_json::to_value(value).map_err(|e| CanonicalError(format!("serialize error: {e}")))?;
    let canonical = from_serde_json(&json_val)?;
    Ok(to_canonical_json(&canonical))
}

/// Computes the domain-separated SHA-256 hash of a canonical request payload.
pub fn hash_request_payload(canonical_json: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"SINGULARITY-REQUEST-V1\0");
    hasher.update(canonical_json.as_bytes());
    hasher.finalize().into()
}

/// Parses strict JSON bytes into a typed struct while rejecting duplicate object keys.
pub fn deserialize_strict<T: serde::de::DeserializeOwned>(
    input: &[u8],
) -> Result<T, CanonicalError> {
    let canonical = parse_strict_json(input)?;
    let normalized = to_canonical_json(&canonical);
    serde_json::from_str(&normalized).map_err(|e| CanonicalError(format!("schema error: {e}")))
}
