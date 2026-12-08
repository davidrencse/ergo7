use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_READ: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("unsupported {format} format: {reason}")]
    UnsupportedFormat {
        format: &'static str,
        reason: &'static str,
    },
    #[error("malformed {format} at file offset {offset:#x}: {reason}")]
    MalformedInput {
        format: &'static str,
        offset: u64,
        reason: &'static str,
    },
    #[error("unavailable memory at {address:#x}, length {length}")]
    Unavailable { address: u64, length: usize },
    #[error("resource budget exceeded: {0}")]
    Budget(&'static str),
    #[error("source identity changed")]
    IdentityChanged,
    #[error(
        "strict isolation is unavailable; developer mode is required for synthetic/approved inputs"
    )]
    Isolation,
    #[error("translation fault at {address:#x}: {reason}")]
    Translation { address: u64, reason: &'static str },
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PhysicalAddress(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VirtualAddress(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOffset(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSpan {
    pub physical_address: PhysicalAddress,
    pub file_offset: FileOffset,
    pub length: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadSpan {
    Available {
        evidence: EvidenceSpan,
        bytes: Vec<u8>,
    },
    Missing {
        address: PhysicalAddress,
        length: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadReport {
    pub spans: Vec<ReadSpan>,
}

impl ReadReport {
    pub fn exact(self) -> Result<(Vec<u8>, Vec<EvidenceSpan>)> {
        let mut bytes = Vec::new();
        let mut evidence = Vec::new();
        for span in self.spans {
            match span {
                ReadSpan::Available {
                    evidence: source,
                    bytes: data,
                } => {
                    if source.length != data.len()
                        || bytes.len().saturating_add(data.len()) > MAX_READ
                    {
                        return Err(Error::Invalid("invalid or oversized read report".into()));
                    }
                    bytes.extend(data);
                    evidence.push(source);
                }
                ReadSpan::Missing { address, length } => {
                    return Err(Error::Unavailable {
                        address: address.0,
                        length,
                    });
                }
            }
        }
        Ok((bytes, evidence))
    }
}

pub trait PhysicalRead: Send + Sync {
    fn read(&self, address: PhysicalAddress, length: usize) -> Result<ReadReport>;
}

pub fn checked_end(start: u64, length: u64) -> Result<u64> {
    start
        .checked_add(length)
        .ok_or_else(|| Error::Invalid("address interval overflow".into()))
}

pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// Bounded JSON with duplicate-key rejection. Used at untrusted metadata boundaries.
pub fn parse_json(bytes: &[u8]) -> Result<serde_json::Value> {
    use serde::de::{self, MapAccess, SeqAccess, Visitor};
    use serde_json::Value;
    use std::fmt;
    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct JsonVisitor;
            impl<'de> Visitor<'de> for JsonVisitor {
                type Value = Unique;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("bounded JSON with unique object keys")
                }
                fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
                    Ok(Unique(Value::Bool(v)))
                }
                fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                    if v.len() > 65536 {
                        return Err(E::custom("JSON string limit exceeded"));
                    }
                    Ok(Unique(Value::String(v.into())))
                }
                fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
                fn visit_seq<A: SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> std::result::Result<Unique, A::Error> {
                    let mut values = Vec::new();
                    while let Some(Unique(value)) = seq.next_element()? {
                        if values.len() >= 100_000 {
                            return Err(de::Error::custom("JSON array limit exceeded"));
                        }
                        values.push(value);
                    }
                    Ok(Unique(Value::Array(values)))
                }
                fn visit_map<A: MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<Unique, A::Error> {
                    let mut values = serde_json::Map::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if values.contains_key(&key) {
                            return Err(de::Error::custom("duplicate JSON key"));
                        }
                        if values.len() >= 100_000 || key.len() > 65536 {
                            return Err(de::Error::custom("JSON object limit exceeded"));
                        }
                        values.insert(key, map.next_value::<Unique>()?.0);
                    }
                    Ok(Unique(Value::Object(values)))
                }
            }
            d.deserialize_any(JsonVisitor)
        }
    }
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(Error::Budget("metadata bytes"));
    }
    serde_json::from_slice::<Unique>(bytes)
        .map(|v| v.0)
        .map_err(|e| Error::Invalid(format!("JSON: {e}")))
}

pub fn read_metadata(path: &std::path::Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Invalid("metadata must be a regular file".into()));
    }
    let limit = 16 * 1024 * 1024;
    if metadata.len() > limit {
        return Err(Error::Budget("metadata bytes"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(Error::Budget("metadata bytes"));
    }
    Ok(bytes)
}
