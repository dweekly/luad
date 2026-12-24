//! Write a decoded Lua 5.1 chunk in the layout an unmodified 64-bit or 32-bit `luac` uses.
//!
//! This changes how a chunk is stored, not what it says: function order, instruction order,
//! registers, constant order and debug data are kept. It reconstructs no source.

use luad_core::model::{Chunk, ConstantValue, LuaString, Prototype};
use luad_core::reader::SafeReader;
use thiserror::Error;

use crate::chunk::decode_chunk_lua51_with_profile;
use crate::header::{is_lua51_profile, Lua51Profile};
use crate::opcodes::RawInstruction51;
use crate::roles::{discover_roles_lua51, Lua51PhysicalRole};

/// Why a chunk has no faithful standard copy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StockCopyError {
    #[error("only Lua 5.1 chunks can be converted, not '{0}'")]
    UnsupportedDialect(String),
    #[error("numbers are stored as {0}, and the standard layout stores 8-byte floats")]
    UnsupportedNumbers(String),
    #[error("{0} has no equivalent in the standard layout")]
    Unrepresentable(String),
    #[error("the copy did not match the original: {0}")]
    Mismatch(String),
}

/// Encode `chunk` with 8-byte floating-point numbers and the given `size_t` width, then read
/// the result back and require every function, instruction, constant and debug entry to match.
///
/// The caller must have validated `chunk`.
pub fn write_stock_chunk_lua51(chunk: &Chunk, size_t: u8) -> Result<Vec<u8>, StockCopyError> {
    if !is_lua51_profile(&chunk.dialect) {
        return Err(StockCopyError::UnsupportedDialect(chunk.dialect.clone()));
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
    let mut out = b"\x1bLua\x51\x00\x01\x04".to_vec();
    out.extend([size_t, 4, 8, 0]);
    let writer = Writer { size_t };
    writer.function(&chunk.main_proto, None, &mut out)?;

    let mut reader = SafeReader::new(&out);
    let profile = if size_t == 8 {
        Lua51Profile::Stock
    } else {
        Lua51Profile::Stock32
    };
    let copy = decode_chunk_lua51_with_profile(&mut reader, profile)
        .map_err(|error| StockCopyError::Mismatch(error.message))?;
    require_same(&chunk.main_proto, &copy.main_proto)?;
    Ok(out)
}

struct Writer {
    size_t: u8,
}

impl Writer {
    fn count(&self, value: usize, out: &mut Vec<u8>) -> Result<(), StockCopyError> {
        let value = i32::try_from(value)
            .map_err(|_| StockCopyError::Unrepresentable(format!("the count {value}")))?;
        out.extend(value.to_le_bytes());
        Ok(())
    }

    fn string(&self, value: Option<&LuaString>, out: &mut Vec<u8>) {
        let bytes = value.map(|s| s.raw_bytes.as_slice());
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
            self.string(Some(&local.name), out);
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

fn require_same(old: &Prototype, new: &Prototype) -> Result<(), StockCopyError> {
    let require = |same: bool, what: &str| {
        if same {
            Ok(())
        } else {
            Err(StockCopyError::Mismatch(format!("{what} of {}", old.id)))
        }
    };
    let declarations = |p: &Prototype| {
        (
            (p.source_name.clone(), p.line_defined, p.last_line_defined),
            (p.numparams, p.is_vararg, p.maxstacksize, p.upvalues.len()),
        )
    };
    require(declarations(old) == declarations(new), "the declarations")?;

    let roles = discover_roles_lua51(old);
    require(roles == discover_roles_lua51(new), "instruction roles")?;
    let words = old.instructions.iter().zip(&new.instructions);
    let same_words = words.enumerate().all(|(pc, (a, b))| {
        if matches!(roles.get(pc), Lua51PhysicalRole::SetlistExtra { .. }) {
            return a.raw_word == b.raw_word;
        }
        RawInstruction51::from_word(a).opcode == RawInstruction51::from_word(b).opcode
            && a.raw_word >> 6 == b.raw_word >> 6
    });
    require(
        same_words && old.instructions.len() == new.instructions.len(),
        "the instructions",
    )?;

    let same_constant = |a: &ConstantValue, b: &ConstantValue| match (a, b) {
        (ConstantValue::Integer { val: a, .. }, ConstantValue::Float { val: b, .. }) => {
            (*a as f64).to_bits() == b.to_bits()
        }
        (ConstantValue::Float { val: a, .. }, ConstantValue::Float { val: b, .. }) => {
            a.to_bits() == b.to_bits()
        }
        _ => a == b,
    };
    let mut constants = old.constants.iter().zip(&new.constants);
    require(
        old.constants.len() == new.constants.len()
            && constants.all(|(a, b)| same_constant(&a.value, &b.value)),
        "the constants",
    )?;

    let lines = |p: &Prototype| -> Vec<usize> { p.abs_line_info.iter().map(|l| l.line).collect() };
    let locals = |p: &Prototype| -> Vec<(LuaString, usize, usize)> {
        let locals = p.loc_vars.iter();
        locals
            .map(|l| (l.name.clone(), l.startpc, l.endpc))
            .collect()
    };
    require(
        lines(old) == lines(new)
            && locals(old) == locals(new)
            && old.upvalue_names == new.upvalue_names,
        "the debug data",
    )?;
    require(old.protos.len() == new.protos.len(), "the nested functions")?;
    old.protos
        .iter()
        .zip(&new.protos)
        .try_for_each(|(a, b)| require_same(a, b))
}
