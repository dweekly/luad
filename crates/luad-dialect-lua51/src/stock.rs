//! Write a decoded Lua 5.1 chunk in the layout an unmodified 64-bit or 32-bit `luac` uses.
//!
//! This changes how a chunk is stored, not what it says: function order, instruction order,
//! registers, constant order and debug data are kept. It reconstructs no source.

use luad_core::model::{Chunk, ConstantValue, LocalVar, LuaString, Prototype};
use luad_core::reader::SafeReader;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::chunk::decode_chunk_lua51_with_profile;
use crate::header::{is_lua51_profile, Lua51Profile};
use crate::opcodes::RawInstruction51;
use crate::roles::{discover_roles_lua51, Lua51PhysicalRole};
use crate::stock_loader::stock_loader_fault;

/// Why a chunk has no faithful standard copy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StockCopyError {
    #[error("only Lua 5.1 chunks can be converted, not '{0}'")]
    UnsupportedDialect(String),
    #[error("numbers are stored as {0}, and the standard layout stores 8-byte floats")]
    UnsupportedNumbers(String),
    #[error("the standard layout has a size_t of 4 or 8 bytes, not {0}")]
    UnsupportedSizeT(u8),
    #[error("{0} has no equivalent in the standard layout")]
    Unrepresentable(String),
    #[error("standard Lua would refuse to load the copy ({0})")]
    Refused(String),
    #[error("the copy did not match the original: {0}")]
    Mismatch(String),
}

/// Encode `chunk` with 8-byte floating-point numbers and a `size_t` of 4 or 8 bytes, then read
/// the result back and require every function, instruction, constant and debug entry to match,
/// and stock Lua's loader to accept it.
///
/// The caller must have validated `chunk`, which is freed before the copy is read back.
pub fn write_stock_chunk_lua51(chunk: Chunk, size_t: u8) -> Result<Vec<u8>, StockCopyError> {
    let profile = match size_t {
        8 => Lua51Profile::Stock,
        4 => Lua51Profile::Stock32,
        other => return Err(StockCopyError::UnsupportedSizeT(other)),
    };
    if !is_lua51_profile(&chunk.dialect) {
        return Err(StockCopyError::UnsupportedDialect(chunk.dialect));
    }
    if chunk.header.lua_number_size != 8 {
        return Err(StockCopyError::UnsupportedNumbers(format!(
            "{}-byte values",
            chunk.header.lua_number_size
        )));
    }
    // Integer arithmetic divides and rounds differently, so storing its numbers as floats
    // would change what the instructions mean. OpenWrt's integers are only a storage form.
    let interpretation = chunk.interpretation.as_ref();
    let layout = interpretation.and_then(|i| i.validated_layout.as_deref());
    if layout.is_none_or(|layout| layout.ends_with("integral_flag=1")) {
        return Err(StockCopyError::UnsupportedNumbers("integers".into()));
    }
    let mut out = stock_header(size_t).to_vec();
    let source_size_t = usize::from(chunk.header.sizeof_sizet);
    let writer = Writer {
        size_t,
        source_size_t,
    };
    writer.function(&chunk.main_proto, None, &mut out)?;
    let mut original = Vec::new();
    fingerprint(&chunk.main_proto, None, source_size_t, &mut original);
    drop(chunk);
    checked_copy(out, profile, &original)
}

/// How many constants of an OpenWrt chunk are whole numbers stored as floats although they fit
/// its integers, as for `1.0`. A standard copy stores `1` and `1.0` alike. `-0.0` is left out,
/// because the copy keeps its sign.
pub fn whole_number_floats(chunk: &Chunk) -> usize {
    fn count(proto: &Prototype) -> usize {
        let is_whole = |value: &ConstantValue| {
            matches!(value, ConstantValue::Float { val, .. }
                if val.fract() == 0.0 && val.to_bits() != (-0.0f64).to_bits() && (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(val))
        };
        let here = proto.constants.iter().filter(|c| is_whole(&c.value));
        here.count() + proto.protos.iter().map(count).sum::<usize>()
    }
    let has_integers = [Lua51Profile::Lnum32, Lua51Profile::Lnum32Tplink]
        .iter()
        .any(|profile| profile.name() == chunk.dialect);
    if has_integers {
        count(&chunk.main_proto)
    } else {
        0
    }
}

/// The header that stock Lua compares with its own, byte for byte, before loading a chunk.
fn stock_header(size_t: u8) -> [u8; 12] {
    [0x1b, b'L', b'u', b'a', 0x51, 0, 1, 4, size_t, 4, 8, 0]
}

/// Reads `bytes` back and returns them only if the header is the stock one, every function
/// matches the `original` fingerprints, and stock Lua's loader accepts the code.
fn checked_copy(
    bytes: Vec<u8>,
    profile: Lua51Profile,
    original: &[[u8; 32]],
) -> Result<Vec<u8>, StockCopyError> {
    let size_t = match profile {
        Lua51Profile::Stock32 => 4,
        _ => 8,
    };
    if !bytes.starts_with(&stock_header(size_t)) {
        return Err(StockCopyError::Mismatch("the header is wrong".into()));
    }
    let mut reader = SafeReader::new(&bytes);
    let copy = decode_chunk_lua51_with_profile(&mut reader, profile)
        .map_err(|error| StockCopyError::Mismatch(error.message))?;
    if copy.trailing_bytes.is_some() {
        return Err(StockCopyError::Mismatch("bytes follow the chunk".into()));
    }
    let mut found = Vec::new();
    let size_t = usize::from(copy.header.sizeof_sizet);
    fingerprint(&copy.main_proto, None, size_t, &mut found);
    if found != original {
        let changed = found.iter().zip(original).position(|(a, b)| a != b);
        let changed = changed.unwrap_or(found.len().min(original.len()));
        return Err(StockCopyError::Mismatch(format!(
            "function number {changed} changed"
        )));
    }
    match stock_loader_fault(&copy.main_proto) {
        Some(problem) => Err(StockCopyError::Refused(problem)),
        None => Ok(bytes),
    }
}

/// The name stored for a local variable. The model shows `?` for one that was left out, which
/// only its stored length tells apart from a variable that is really called `?`.
fn local_name(local: &LocalVar, size_t: usize) -> Option<&LuaString> {
    const TWO_POSITIONS: usize = 8;
    (local.source.byte_length > size_t + TWO_POSITIONS).then_some(&local.name)
}

struct Writer {
    size_t: u8,
    /// The width in the file being copied.
    source_size_t: usize,
}

impl Writer {
    fn count(&self, value: usize, out: &mut Vec<u8>) -> Result<(), StockCopyError> {
        let value = i32::try_from(value)
            .map_err(|_| StockCopyError::Unrepresentable(format!("the count {value}")))?;
        out.extend(value.to_le_bytes());
        Ok(())
    }

    fn string(&self, value: Option<&LuaString>, out: &mut Vec<u8>) {
        let bytes = value.map(|s| &s.raw_bytes[..]);
        let size = bytes.map_or(0, |b| b.len() as u64 + 1);
        out.extend(&size.to_le_bytes()[..usize::from(self.size_t)]);
        if let Some(bytes) = bytes {
            out.extend(bytes);
            out.push(0);
        }
    }

    fn function(
        &self,
        proto: &Prototype,
        parent_source: Option<&LuaString>,
        out: &mut Vec<u8>,
    ) -> Result<(), StockCopyError> {
        // `luac` leaves the name out when it is the parent's, and so does the reader's model.
        let source = proto.source_name.as_ref();
        self.string(source.filter(|_| source != parent_source), out);
        for line in [proto.line_defined, proto.last_line_defined] {
            out.extend((line as u32).to_le_bytes());
        }
        let captures = u8::try_from(proto.upvalues.len())
            .map_err(|_| StockCopyError::Unrepresentable("the capture count".into()))?;
        out.extend([
            captures,
            proto.numparams,
            proto.is_vararg,
            proto.maxstacksize,
        ]);
        self.count(proto.instructions.len(), out)?;
        let roles = discover_roles_lua51(proto);
        for (pc, word) in proto.instructions.iter().enumerate() {
            // A SETLIST batch word is a plain number, not an instruction.
            let is_number = matches!(roles.get(pc), Lua51PhysicalRole::SetlistExtra { .. });
            let raw = match word.standard_opcode {
                Some(standard) if !is_number => word.raw_word & !0x3f | u32::from(standard),
                _ => word.raw_word,
            };
            out.extend(raw.to_le_bytes());
        }
        self.count(proto.constants.len(), out)?;
        for constant in &proto.constants {
            match &constant.value {
                ConstantValue::Nil => out.push(0),
                ConstantValue::Boolean(value) => out.extend([1, u8::from(*value)]),
                ConstantValue::Integer { val, .. } if val.unsigned_abs() <= 1 << 53 => {
                    out.push(3);
                    out.extend((*val as f64).to_le_bytes());
                }
                ConstantValue::Integer { val, .. } => {
                    return Err(StockCopyError::Unrepresentable(format!(
                        "the integer {val}"
                    )));
                }
                ConstantValue::Float { val, .. } => {
                    out.push(3);
                    out.extend(val.to_le_bytes());
                }
                ConstantValue::ShortString(value) | ConstantValue::LongString(value) => {
                    out.push(4);
                    self.string(Some(value), out);
                }
            }
        }
        self.count(proto.protos.len(), out)?;
        for child in &proto.protos {
            self.function(child, source, out)?;
        }
        self.count(proto.abs_line_info.len(), out)?;
        for entry in &proto.abs_line_info {
            out.extend((entry.line as u32).to_le_bytes());
        }
        self.count(proto.loc_vars.len(), out)?;
        for local in &proto.loc_vars {
            self.string(local_name(local, self.source_size_t), out);
            self.count(local.startpc, out)?;
            self.count(local.endpc, out)?;
        }
        self.count(proto.upvalue_names.len(), out)?;
        for name in &proto.upvalue_names {
            self.string(name.as_ref(), out);
        }
        Ok(())
    }
}

/// Adds one digest for each function, outermost first, of everything a copy must keep.
///
/// Digests stand in for the original so that both decoded files are never in memory together.
///
/// `parent_source` is the enclosing function's source name. Many functions can inherit a long
/// one, so it is only read again where it differs.
fn fingerprint(
    proto: &Prototype,
    parent_source: Option<&LuaString>,
    size_t: usize,
    digests: &mut Vec<[u8; 32]>,
) {
    let mut digest = Fields(Sha256::new());
    let source = proto.source_name.as_ref();
    let is_inherited = source == parent_source;
    digest.0.update([u8::from(is_inherited)]);
    digest.text(source.filter(|_| !is_inherited));
    digest.number(proto.line_defined);
    digest.number(proto.last_line_defined);
    digest.number(proto.upvalues.len());
    digest
        .0
        .update([proto.numparams, proto.is_vararg, proto.maxstacksize]);

    let roles = discover_roles_lua51(proto);
    digest.number(proto.instructions.len());
    for (pc, word) in proto.instructions.iter().enumerate() {
        let is_number = matches!(roles.get(pc), Lua51PhysicalRole::SetlistExtra { .. });
        let opcode = RawInstruction51::from_word(word).opcode;
        let meaning = match opcode {
            Some(opcode) if !is_number => word.raw_word & !0x3f | opcode as u32,
            _ => word.raw_word,
        };
        digest
            .0
            .update([u8::from(is_number), u8::from(opcode.is_some())]);
        digest.0.update(meaning.to_le_bytes());
    }

    digest.number(proto.constants.len());
    for constant in &proto.constants {
        match &constant.value {
            ConstantValue::Nil => digest.0.update([0]),
            ConstantValue::Boolean(value) => digest.0.update([1, u8::from(*value)]),
            ConstantValue::Integer { val, .. } => digest.float(*val as f64),
            ConstantValue::Float { val, .. } => digest.float(*val),
            ConstantValue::ShortString(value) | ConstantValue::LongString(value) => {
                digest.0.update([4]);
                digest.text(Some(value));
            }
        }
    }

    digest.number(proto.abs_line_info.len());
    for entry in &proto.abs_line_info {
        digest.number(entry.line);
    }
    digest.number(proto.loc_vars.len());
    for local in &proto.loc_vars {
        digest.text(local_name(local, size_t));
        digest.number(local.startpc);
        digest.number(local.endpc);
    }
    digest.number(proto.upvalue_names.len());
    for name in &proto.upvalue_names {
        digest.text(name.as_ref());
    }
    digest.number(proto.protos.len());
    digests.push(digest.0.finalize().into());
    for child in &proto.protos {
        fingerprint(child, source, size_t, digests);
    }
}

/// A digest of fields that cannot run into each other.
struct Fields(Sha256);

impl Fields {
    fn number(&mut self, value: usize) {
        self.0.update((value as u64).to_le_bytes());
    }

    fn float(&mut self, value: f64) {
        self.0.update([3]);
        self.0.update(value.to_bits().to_le_bytes());
    }

    fn text(&mut self, value: Option<&LuaString>) {
        self.0.update([u8::from(value.is_some())]);
        if let Some(value) = value {
            self.number(value.raw_bytes.len());
            self.0.update(&value.raw_bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENWRT_FILE: &[u8] = include_bytes!(
        "../../../tests/fixtures/authority/lua51-openwrt-lnum32/authority_lnum32.luac"
    );

    fn decode(bytes: &[u8], profile: Lua51Profile) -> Chunk {
        decode_chunk_lua51_with_profile(&mut SafeReader::new(bytes), profile).unwrap()
    }

    fn fingerprints(chunk: &Chunk) -> Vec<[u8; 32]> {
        let mut digests = Vec::new();
        let size_t = usize::from(chunk.header.sizeof_sizet);
        fingerprint(&chunk.main_proto, None, size_t, &mut digests);
        digests
    }

    /// Offsets of the zero bytes that end strings, found without luad's reader.
    struct Terminators<'a> {
        bytes: &'a [u8],
        size_t: usize,
        at: usize,
        found: Vec<usize>,
    }

    impl Terminators<'_> {
        fn count(&mut self, width: usize) -> usize {
            let field = &self.bytes[self.at..self.at + width];
            self.at += width;
            field
                .iter()
                .rev()
                .fold(0, |value, byte| value << 8 | usize::from(*byte))
        }

        fn string(&mut self) {
            let size = self.count(self.size_t);
            self.at += size;
            if size > 0 {
                self.found.push(self.at - 1);
            }
        }

        fn function(&mut self) {
            self.string();
            self.at += 12;
            self.at += 4 * self.count(4);
            for _ in 0..self.count(4) {
                match self.count(1) {
                    0 => {}
                    1 => self.at += 1,
                    3 => self.at += 8,
                    4 => self.string(),
                    tag => panic!("tag {tag}"),
                }
            }
            for _ in 0..self.count(4) {
                self.function();
            }
            self.at += 4 * self.count(4);
            for _ in 0..self.count(4) {
                self.string();
                self.at += 8;
            }
            for _ in 0..self.count(4) {
                self.string();
            }
        }
    }

    /// Without the readback check this would fail for nearly every byte.
    #[test]
    fn a_copy_with_any_byte_changed_is_rejected() {
        for (size_t, profile) in [(8, Lua51Profile::Stock), (4, Lua51Profile::Stock32)] {
            let original = decode(OPENWRT_FILE, Lua51Profile::Lnum32);
            let expected = fingerprints(&original);
            let copy = write_stock_chunk_lua51(original, size_t).unwrap();
            let accepts = |bytes: Vec<u8>| checked_copy(bytes, profile, &expected).is_ok();
            assert!(accepts(copy.clone()));

            let mut walk = Terminators {
                bytes: &copy,
                size_t: size_t.into(),
                at: 12,
                found: Vec::new(),
            };
            walk.function();
            assert_eq!(walk.at, copy.len());
            for at in 0..copy.len() {
                for bit in [1, 0x80] {
                    let mut damaged = copy.clone();
                    damaged[at] ^= bit;
                    // Lua drops the byte that ends a string without looking at it.
                    assert_eq!(accepts(damaged), walk.found.contains(&at), "byte {at}");
                }
                assert!(!accepts(copy[..at].to_vec()));
            }
            assert!(!accepts([&copy[..], &[0]].concat()));
        }
    }

    /// These headers describe chunks luad reads, with the same function in them, but the Lua
    /// that the copy is for would refuse each one.
    #[test]
    fn a_copy_with_another_valid_header_is_rejected() {
        /// A main function that only returns.
        fn minimal(size_t: u8, number_size: u8, integral: u8) -> Vec<u8> {
            let mut bytes = b"\x1bLua\x51\x00\x01\x04".to_vec();
            bytes.extend([size_t, 4, number_size, integral]);
            bytes.extend(vec![0; usize::from(size_t) + 8]);
            bytes.extend([0, 0, 2, 2]);
            bytes.extend(1_u32.to_le_bytes());
            bytes.extend((30_u32 | 1 << 23).to_le_bytes());
            bytes.extend([0; 5 * 4]);
            bytes
        }
        let expected = fingerprints(&decode(&minimal(8, 8, 0), Lua51Profile::Stock));
        for (size_t, profile) in [(8, Lua51Profile::Stock), (4, Lua51Profile::Stock32)] {
            let accepts = |bytes| checked_copy(bytes, profile, &expected).is_ok();
            assert!(accepts(minimal(size_t, 8, 0)));
            assert!(!accepts(minimal(12 - size_t, 8, 0)));
            assert!(!accepts(minimal(size_t, 8, 1)));
            assert!(!accepts(minimal(size_t, 4, 0)));
        }
    }

    /// The file format has 32 bits for a line, so this one can't be stored. The writer must
    /// report what its own check finds.
    #[test]
    fn a_value_that_does_not_survive_writing_is_an_error() {
        let mut chunk = decode(OPENWRT_FILE, Lua51Profile::Lnum32);
        chunk.main_proto.last_line_defined += 1 << 32;
        assert!(matches!(
            write_stock_chunk_lua51(chunk, 8),
            Err(StockCopyError::Mismatch(_))
        ));
    }

    #[test]
    fn a_size_t_that_lua_does_not_use_is_an_error() {
        for size_t in [0, 1, 5, 16, 255] {
            let chunk = decode(OPENWRT_FILE, Lua51Profile::Lnum32);
            assert_eq!(
                write_stock_chunk_lua51(chunk, size_t),
                Err(StockCopyError::UnsupportedSizeT(size_t))
            );
        }
    }
}
