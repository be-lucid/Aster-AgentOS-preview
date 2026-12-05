//! Byte validation precedes canonicalization; duplicate JSON keys are never lost.
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use std::fmt;

pub const MAX_FRAME: usize = 256 * 1024;

#[path = "utc_instant.rs"]
mod utc_instant;

pub(crate) fn utc_seconds(value: &str) -> Result<u64, String> {
    utc_instant::utc_seconds(value)
}

pub(crate) fn utc_millis(value: &str) -> Result<u64, String> {
    utc_instant::utc_millis(value)
}

pub(crate) fn utc_window_open(now: &str, issued: &str, until: &str, max_seconds: u64)
    -> Result<bool, String>
{
    utc_instant::utc_window_open(now, issued, until, max_seconds)
}

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Strict;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("unique-key JSON")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Strict, E> {
                if v.unsigned_abs() > 9_007_199_254_740_991 {
                    return Err(E::custom("unsafe integer"));
                }
                Ok(Strict(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
                if v > 9_007_199_254_740_991 {
                    return Err(E::custom("unsafe integer"));
                }
                Ok(Strict(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
                // Phase-1 public contracts use decimal strings, not JSON floats.
                let _ = v;
                Err(E::custom(
                    "floating JSON number is outside phase-1 contracts",
                ))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_none<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                let mut values = Vec::new();
                while let Some(v) = a.next_element::<Strict>()? {
                    values.push(v.0);
                }
                Ok(Strict(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                let mut values = Map::new();
                while let Some(k) = a.next_key::<String>()? {
                    if values.contains_key(&k) {
                        return Err(de::Error::custom("duplicate key"));
                    }
                    values.insert(k, a.next_value::<Strict>()?.0);
                }
                Ok(Strict(Value::Object(values)))
            }
        }
        d.deserialize_any(V)
    }
}

pub fn parse_strict(bytes: &[u8]) -> Result<Value, String> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err("INVALID_CONTRACT: frame length".into());
    }
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let value = Strict::deserialize(&mut d).map_err(|e| e.to_string())?;
    d.end().map_err(|e| e.to_string())?;
    Ok(value.0)
}

pub fn canonical(value: &Value) -> Result<Vec<u8>, String> {
    fn numbers(v: &Value) -> bool {
        match v {
            Value::Number(n) => n
                .as_i64()
                .is_some_and(|x| x.unsigned_abs() <= 9_007_199_254_740_991),
            Value::Array(a) => a.iter().all(numbers),
            Value::Object(o) => o.values().all(numbers),
            _ => true,
        }
    }
    if !numbers(value) {
        return Err("INVALID_CONTRACT: unsafe canonical number".into());
    }
    serde_jcs::to_vec(value).map_err(|e| e.to_string())
}

/// Internal quantity fields follow the same decimal-string rule as public Qty.
/// Only exact, safe legacy integer encodings can be imported from earlier drafts.
pub mod decimal_i64 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(value: &i64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&value.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
        let value = serde_json::Value::deserialize(d)?;
        match value {
            serde_json::Value::String(s) => super::quantity(&s).map_err(D::Error::custom),
            serde_json::Value::Number(n) => n
                .as_i64()
                .filter(|x| *x >= 0 && *x <= 9_007_199_254_740_991)
                .ok_or_else(|| D::Error::custom("unsafe legacy integer")),
            _ => Err(D::Error::custom("decimal string required")),
        }
    }
}
pub mod compatible_fence {
    pub use super::decimal_i64::deserialize;
    use serde::Serializer;
    pub fn serialize<S: Serializer>(value: &i64, s: S) -> Result<S::Ok, S::Error> {
        // Preserve existing D journal fingerprints for safe legacy fences.
        if *value >= 0 && *value <= 9_007_199_254_740_991 {
            s.serialize_i64(*value)
        } else {
            s.serialize_str(&value.to_string())
        }
    }
}

pub fn hash_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn typed_digest(kind: &str, value: &Value) -> Result<Value, String> {
    let bytes = canonical(&serde_json::json!({"kind":kind,"schemaVersion":"1","value":value}))?;
    Ok(digest(kind, &bytes))
}

fn digest(kind: &str, bytes: &[u8]) -> Value {
    serde_json::json!({"kind":kind,"schemaVersion":"1","algorithm":"SHA-256","hex":hash_bytes(bytes)})
}

pub fn command_fingerprint(c: &Value) -> Result<Value, String> {
    let t = &c["targetRef"];
    let mut p = serde_json::json!({"kind":"COMMAND_PAYLOAD","protocolVersion":c["protocolVersion"],
        "schemaVersion":c["schemaVersion"],"payloadType":c["payloadType"],
        "tenantId":t["tenantId"],"authorityDomain":t["authorityDomain"],"targetRef":t,
        "expectedVersions":c["expectedVersions"],"payload":c["payload"]});
    if let Some(extension) = c.get("extensionId") {
        p["extensionId"] = extension.clone();
    }
    let pd = digest("COMMAND_PAYLOAD", &canonical(&p)?);
    if pd != c["payloadDigest"] {
        return Err("INVALID_CONTRACT: payloadDigest".into());
    }
    let mut f = serde_json::json!({"kind":"COMMAND_FINGERPRINT","protocolVersion":c["protocolVersion"],
        "schemaVersion":c["schemaVersion"],"payloadDigest":pd,"deadline":c["deadline"]});
    if let Some(extension) = c.get("extensionId") {
        f["extensionId"] = extension.clone();
    }
    if let Some(r) = c.get("correlationRef") {
        if r.is_null() {
            return Err("INVALID_CONTRACT: null correlationRef".into());
        }
        f["correlationRef"] = r.clone();
    }
    Ok(digest("COMMAND_FINGERPRINT", &canonical(&f)?))
}

pub fn quantity(s: &str) -> Result<i64, String> {
    if s.is_empty()
        || s.len() > 19
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return Err("INVALID_CONTRACT: quantity".into());
    }
    s.parse::<i64>()
        .map_err(|_| "INVALID_CONTRACT: quantity range".into())
}

/// Server-owned opaque identities remain addressable at the protocol's 128-byte limit.
/// Multi-component names containing ':' use an unambiguous, domain-separated hash.
pub fn object_id(kind: &str, parts: &[&str]) -> String {
    let joined = parts.join(":");
    let human = if matches!(kind, "allocation" | "binding" | "reservation") {
        joined
    } else {
        format!("{kind}:{joined}")
    };
    if human.len() <= 128 && (parts.len() == 1 || parts.iter().all(|p| !p.contains(':'))) {
        human
    } else {
        let bytes = canonical(&serde_json::json!({"kind":kind,"parts":parts}))
            .expect("Rust strings are canonicalizable");
        format!("h.{kind}.{}", hash_bytes(&bytes))
    }
}

/// Raw artifact digest domain shared with runtime/artifacts.py.
pub fn artifact_content_digest(bytes: &[u8]) -> String {
    let mut input = b"agentos/1:ARTIFACT_CONTENT:1\0".to_vec();
    input.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    input.extend_from_slice(bytes);
    hash_bytes(&input)
}
