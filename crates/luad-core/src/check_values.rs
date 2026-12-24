//! The test numbers that end a Lua 5.3 or 5.4 header, and what OpenWrt writes instead.

use crate::diagnostic::{Diagnostic, Verdict};
use crate::model::Chunk;
use crate::reader::SafeReader;

/// How a header lets its reader check byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckValues {
    /// Stock Lua: `LUAC_INT` (0x5678), then `LUAC_NUM` (370.5), in the chunk's own types.
    Stock,
    /// OpenWrt's `archindependent-bytecode` patch: one byte, 0 for little-endian.
    ByteOrder(u8),
}

impl CheckValues {
    /// Tell the two apart from the bytes after the size fields.
    ///
    /// A 0 or 1 there could also be a damaged `LUAC_INT`, or that of a big-endian chunk.
    /// `LUAC_NUM` still in its stock place says so, unless `prefer_byte_order` is set: a
    /// source name can hold the same bytes there.
    #[must_use]
    pub fn detect(rest: &[u8], integer_size: u8, number_size: u8, prefer_byte_order: bool) -> Self {
        match rest.first() {
            Some(&order @ (0 | 1))
                if prefer_byte_order || stock_number(rest, integer_size, number_size).is_none() =>
            {
                Self::ByteOrder(order)
            }
            _ => Self::Stock,
        }
    }

    /// Run `decode`, whose second argument is `prefer_byte_order`, on a chunk whose check
    /// values start at `offset`, after its integer and number sizes.
    ///
    /// If the header fails as stock but could have a byte-order byte, a chunk that reads
    /// completely and validly that way is returned. Otherwise the stock error stands. Only
    /// a big-endian `LUAC_NUM` is given that chance: the little-endian one has zero bytes, so
    /// no file name contains it, and other data in its place is very unlikely to.
    pub fn decode_either(
        reader: &mut SafeReader,
        offset: usize,
        decode: impl Fn(&mut SafeReader, bool) -> Result<Chunk, Diagnostic>,
    ) -> Result<Chunk, Diagnostic> {
        let bytes = reader.raw_data();
        let base_offset = reader.position() - reader.cursor_offset();
        let mut retry =
            SafeReader::with_options(bytes, base_offset, reader.limits().clone(), reader.mode());
        let error = match decode(reader, false) {
            Err(error) => error,
            chunk => return chunk,
        };
        let could_be_byte_order = match (bytes.get(..offset), bytes.get(offset..)) {
            (Some([.., integer_size, number_size]), Some(rest)) => {
                matches!(rest.first(), Some(0 | 1))
                    && stock_number(rest, *integer_size, *number_size) == Some(Endian::Big)
            }
            _ => false,
        };
        if could_be_byte_order {
            if let Ok(chunk) = decode(&mut retry, true) {
                if chunk.verdict == Verdict::ValidForParser && chunk.trailing_bytes.is_none() {
                    *reader = retry;
                    return Ok(chunk);
                }
            }
        }
        Err(error)
    }
}

#[derive(PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

/// The byte order of a `LUAC_NUM` that is where stock Lua writes it.
fn stock_number(rest: &[u8], integer_size: u8, number_size: u8) -> Option<Endian> {
    let start = usize::from(integer_size);
    let bytes = rest.get(start..start + usize::from(number_size))?;
    let (little, big) = if number_size == 4 {
        (
            bytes == 370.5_f32.to_le_bytes(),
            bytes == 370.5_f32.to_be_bytes(),
        )
    } else {
        (
            bytes == 370.5_f64.to_le_bytes(),
            bytes == 370.5_f64.to_be_bytes(),
        )
    };
    match (little, big) {
        (true, _) => Some(Endian::Little),
        (_, true) => Some(Endian::Big),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::CheckValues;

    fn stock(int: [u8; 8], num: [u8; 8]) -> Vec<u8> {
        [int, num].concat()
    }

    #[test]
    fn stock_headers_are_not_taken_for_byte_order_headers() {
        let int = 0x5678_i64;
        let num = 370.5_f64;
        let mut damaged = int.to_le_bytes();
        damaged[0] = 0;
        for rest in [
            stock(int.to_le_bytes(), num.to_le_bytes()),
            stock(int.to_be_bytes(), num.to_be_bytes()),
            stock(damaged, num.to_le_bytes()),
        ] {
            assert_eq!(CheckValues::detect(&rest, 8, 8, false), CheckValues::Stock);
        }
    }

    #[test]
    fn a_lone_byte_gives_the_byte_order() {
        for order in [0, 1] {
            // One upvalue, no source name, then a function.
            let rest = [order, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 0, 0, 0];
            let expected = CheckValues::ByteOrder(order);
            assert_eq!(CheckValues::detect(&rest, 8, 8, false), expected);
            assert_eq!(CheckValues::detect(&rest[..1], 8, 8, false), expected);
        }
        assert_eq!(CheckValues::detect(&[], 8, 8, false), CheckValues::Stock);
        assert_eq!(
            CheckValues::detect(&[2, 1], 8, 8, false),
            CheckValues::Stock
        );
    }
}
