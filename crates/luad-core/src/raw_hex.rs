//! Compact, shareable storage for the encoded bytes behind an artifact.
//!
//! Machine output shows these bytes as lowercase hex. Keeping the hex text itself would cost
//! a heap allocation for every instruction, and every enclosing prototype would hold another
//! copy of the functions nested inside it. The bytes are kept instead: short runs inline, and
//! longer runs either as a range of the shared input or as one shared copy.

use std::borrow::Cow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;
use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Longest run stored without a heap allocation. This is what fits beside the length without
/// making the value larger than its shared form.
const INLINE_BYTES: usize = 22;

/// Encoded bytes, displayed and serialized as lowercase hex.
#[derive(Clone)]
pub struct RawHex(Repr);

#[derive(Clone)]
enum Repr {
    Inline {
        len: u8,
        buf: [u8; INLINE_BYTES],
    },
    Shared {
        data: Arc<[u8]>,
        start: usize,
        len: usize,
    },
}

impl RawHex {
    /// Keep a copy of `bytes`.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self::inline(bytes).unwrap_or_else(|| {
            Self(Repr::Shared {
                data: Arc::from(bytes),
                start: 0,
                len: bytes.len(),
            })
        })
    }

    /// Refer to `data[start..end]` without copying it, or `None` if the range is not inside
    /// `data`.
    #[must_use]
    pub fn shared(data: &Arc<[u8]>, start: usize, end: usize) -> Option<Self> {
        let bytes = data.get(start..end)?;
        Some(Self::inline(bytes).unwrap_or_else(|| {
            Self(Repr::Shared {
                data: Arc::clone(data),
                start,
                len: bytes.len(),
            })
        }))
    }

    fn inline(bytes: &[u8]) -> Option<Self> {
        let mut buf = [0; INLINE_BYTES];
        buf.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self(Repr::Inline {
            len: bytes.len() as u8,
            buf,
        }))
    }

    /// The encoded bytes themselves.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Repr::Inline { len, buf } => &buf[..usize::from(*len)],
            Repr::Shared { data, start, len } => &data[*start..*start + *len],
        }
    }
}

impl fmt::Display for RawHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Encode in pieces, so showing a large prototype does not build its whole text first.
        let mut text = [0u8; 512];
        for piece in self.as_bytes().chunks(text.len() / 2) {
            let text = &mut text[..piece.len() * 2];
            hex::encode_to_slice(piece, text).map_err(|_| fmt::Error)?;
            f.write_str(std::str::from_utf8(text).map_err(|_| fmt::Error)?)?;
        }
        Ok(())
    }
}

impl fmt::Debug for RawHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

impl PartialEq for RawHex {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for RawHex {}

impl Hash for RawHex {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl PartialEq<str> for RawHex {
    fn eq(&self, other: &str) -> bool {
        let bytes = self.as_bytes();
        other.len() == bytes.len() * 2
            && other
                .as_bytes()
                .chunks_exact(2)
                .zip(bytes)
                .all(|(text, byte)| {
                    let mut expected = [0; 2];
                    hex::encode_to_slice([*byte], &mut expected).is_ok() && text == expected
                })
    }
}

impl PartialEq<&str> for RawHex {
    fn eq(&self, other: &&str) -> bool {
        self == *other
    }
}

impl PartialEq<String> for RawHex {
    fn eq(&self, other: &String) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<RawHex> for String {
    fn eq(&self, other: &RawHex) -> bool {
        other == self
    }
}

impl FromStr for RawHex {
    type Err = hex::FromHexError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Ok(Self::new(&hex::decode(text)?))
    }
}

impl Serialize for RawHex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RawHex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Cow::<str>::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for RawHex {
    fn is_referenceable() -> bool {
        false
    }

    fn schema_name() -> String {
        String::schema_name()
    }

    fn json_schema(generator: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        String::json_schema(generator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_matches_a_whole_encoding_at_every_storage_boundary() {
        let data: Arc<[u8]> = (0..2000u32).map(|n| (n * 7) as u8).collect();
        for len in [
            0,
            1,
            4,
            INLINE_BYTES - 1,
            INLINE_BYTES,
            INLINE_BYTES + 1,
            255,
            256,
            257,
            1990,
        ] {
            let expected = hex::encode(&data[5..5 + len]);
            let shared = RawHex::shared(&data, 5, 5 + len).unwrap();
            let copied = RawHex::new(&data[5..5 + len]);
            assert_eq!(shared, copied);
            assert_eq!(shared.to_string(), expected);
            assert_eq!(shared, expected);
            let json = serde_json::to_string(&shared).unwrap();
            assert_eq!(json, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<RawHex>(&json).unwrap(), shared);
        }
    }

    #[test]
    fn different_bytes_and_bad_ranges_are_not_equal_or_accepted() {
        let data: Arc<[u8]> = Arc::from(&b"abcdefghijklmnopqrstuvwxyz"[..]);
        assert_ne!(RawHex::new(b"ab"), RawHex::new(b"ac"));
        assert_ne!(RawHex::new(b"ab"), "6163");
        assert_ne!(RawHex::new(b"ab"), "61");
        assert!(RawHex::shared(&data, 0, 27).is_none());
        assert!(RawHex::shared(&data, 3, 2).is_none());
        assert!("6".parse::<RawHex>().is_err());
        assert!("zz".parse::<RawHex>().is_err());
    }

    #[test]
    fn a_shared_range_does_not_copy_and_stays_small() {
        let data: Arc<[u8]> = vec![0; 4096].into();
        let ranges: Vec<_> = (0..100)
            .map(|start| RawHex::shared(&data, start, 4096).unwrap())
            .collect();
        assert_eq!(Arc::strong_count(&data), 101);
        assert_eq!(ranges.len(), 100);
        assert!(std::mem::size_of::<RawHex>() <= 32);
    }
}
