//! Lossless AST model representing parsed Lua chunks, headers, prototypes, constants,
//! code, upvalues, and debug metadata.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::diagnostic::{Diagnostic, Verdict};
use crate::id::{ProtoPath, StableId};
use crate::provenance::SourceLocation;
use crate::scalar;

// Clones share both buffers. Every instruction that names a constant or an upvalue carries a
// clone, so owned buffers would let a small file with one long string use gigabytes. This is
// not a doc comment because doc comments become part of the published schema.
/// A lossless Lua string retaining exact byte contents along with escaped display representation.
#[derive(Debug, Clone, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LuaString {
    /// Raw byte sequence of the string.
    pub raw_bytes: Arc<[u8]>,
    /// Escaped ASCII/UTF-8 representation suitable for human inspection.
    pub display: Arc<str>,
    /// Whether the string is valid UTF-8.
    pub is_utf8: bool,
}

// The other fields follow from the bytes, and the escaped text can be four times as long.
impl PartialEq for LuaString {
    fn eq(&self, other: &Self) -> bool {
        self.is_copy_of(other) || self.raw_bytes == other.raw_bytes
    }
}

impl Ord for LuaString {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.is_copy_of(other) {
            return Ordering::Equal;
        }
        self.raw_bytes.cmp(&other.raw_bytes)
    }
}

impl PartialOrd for LuaString {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl LuaString {
    /// Whether both hold the same bytes in memory, and not just equal ones.
    #[must_use]
    pub fn is_copy_of(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.raw_bytes, &other.raw_bytes)
    }

    /// Create a LuaString from raw byte slice.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let is_utf8 = std::str::from_utf8(bytes).is_ok();
        let display = scalar::escape_bytes(bytes);
        Self {
            raw_bytes: Arc::from(bytes),
            display: Arc::from(display),
            is_utf8,
        }
    }

    /// Return the string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        if self.is_utf8 {
            std::str::from_utf8(&self.raw_bytes).unwrap_or(&self.display)
        } else {
            &self.display
        }
    }
}

impl AsRef<str> for LuaString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Constant value preserved without loss of floating-point or integer bit patterns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", content = "value", rename_all = "kebab-case")]
pub enum ConstantValue {
    /// `nil` constant.
    Nil,
    /// Boolean `false` or `true`.
    Boolean(bool),
    /// 64-bit signed integer with raw hex representation.
    Integer {
        /// Parsed 64-bit integer value.
        val: i64,
        /// Exact hex bytes.
        raw_hex: String,
    },
    /// Decoded Lua float with exact source bits preserved independently of its host value.
    Float {
        /// Decoded value: finite JSON number or canonical nan/inf/-inf class string.
        /// NaN payload and sign are available in raw_hex, not the decoded JSON class.
        #[serde(with = "crate::scalar::json_float")]
        #[schemars(schema_with = "crate::scalar::json_float::schema")]
        val: f64,
        /// Exact encoded float bytes (4 or 8), least significant first.
        raw_hex: String,
        /// Special float classifications.
        is_nan: bool,
        /// Positive or negative infinity.
        is_inf: bool,
    },
    /// Short string constant.
    ShortString(LuaString),
    /// Long string constant.
    LongString(LuaString),
}

impl ConstantValue {
    /// Original bytes of a short or long string constant.
    #[must_use]
    pub fn string_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::ShortString(s) | Self::LongString(s) => Some(&s.raw_bytes),
            _ => None,
        }
    }
}

/// A parsed constant in a prototype's constant vector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Constant {
    /// Deterministic stable ID (e.g. `proto:0:k:3`).
    pub id: StableId,
    /// 0-indexed position in constant table.
    pub index: usize,
    /// Preserved constant value.
    pub value: ConstantValue,
    /// Source byte location.
    pub source: SourceLocation,
}

/// Raw 32-bit instruction word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InstructionWord {
    /// Deterministic stable ID (e.g. `proto:0:pc:12`).
    pub id: StableId,
    /// 0-indexed program counter within prototype.
    pub pc: usize,
    /// Raw 32-bit instruction integer.
    pub raw_word: u32,
    /// Standard opcode number for the encoded one. Present only under a profile that
    /// renumbers opcodes; `raw_word` always keeps the bytes as stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard_opcode: Option<u8>,
    /// Hex representation.
    pub raw_hex: String,
    /// Source byte location.
    pub source: SourceLocation,
}

/// Upvalue descriptor within a prototype.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UpvalueDesc {
    /// Deterministic stable ID (e.g. `proto:0:upvalue:1`).
    pub id: StableId,
    /// 0-indexed position in upvalue vector.
    pub index: usize,
    /// Whether upvalue is in enclosing stack (1) or outer upvalue (0).
    pub instack: u8,
    /// Register or upvalue index in outer scope.
    pub idx: u8,
    /// Upvalue kind/tag (e.g. in Lua 5.4: 0 = regular, 1 = read-only/const, 2 = to-be-closed).
    pub kind: u8,
    /// Debug variable name if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<LuaString>,
    /// Source byte location.
    pub source: SourceLocation,
}

/// Local variable debug metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LocalVar {
    /// Deterministic stable ID (e.g. `proto:0:local:2`).
    pub id: StableId,
    /// 0-indexed local variable index.
    pub index: usize,
    /// Variable name.
    pub name: LuaString,
    /// Starting PC of active scope (inclusive).
    pub startpc: usize,
    /// Ending PC of active scope (exclusive/inclusive depending on version).
    pub endpc: usize,
    /// Source byte location.
    pub source: SourceLocation,
}

/// Absolute line information entry (Lua 5.4+).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AbsLineInfo {
    /// Program counter.
    pub pc: usize,
    /// Absolute source line number.
    pub line: usize,
    /// Source byte location.
    pub source: SourceLocation,
}

/// Lossless prototype representing a compiled Lua function body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Prototype {
    /// Deterministic stable ID (e.g. `proto:0/2`).
    pub id: StableId,
    /// Structural path.
    pub path: ProtoPath,
    /// Source file name if debug information is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<LuaString>,
    /// First line of source where function was defined.
    pub line_defined: usize,
    /// Last line of source where function was defined.
    pub last_line_defined: usize,
    /// Number of fixed parameters.
    pub numparams: u8,
    /// Vararg flags / boolean.
    pub is_vararg: u8,
    /// Maximum stack size (registers needed).
    pub maxstacksize: u8,
    /// Code vector of physical instruction words.
    pub instructions: Vec<InstructionWord>,
    /// Constant table.
    pub constants: Vec<Constant>,
    /// Upvalue table.
    pub upvalues: Vec<UpvalueDesc>,
    /// Nested child prototypes.
    pub protos: Vec<Prototype>,
    /// Debug line offset vector.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub line_info: Vec<u8>,
    /// Absolute line info records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub abs_line_info: Vec<AbsLineInfo>,
    /// Local variable debug records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loc_vars: Vec<LocalVar>,
    /// Upvalue debug names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upvalue_names: Vec<Option<LuaString>>,
    /// Source byte location of the prototype.
    pub source: SourceLocation,
}

impl Prototype {
    /// Describe a variable that `child` captures from this function although it doesn't
    /// exist here.
    ///
    /// Only for Lua 5.2 and later, where a child lists its captures itself.
    #[must_use]
    pub fn missing_capture(&self, child: &Prototype) -> Option<String> {
        child.upvalues.iter().find_map(|upvalue| {
            let (kind, count) = if upvalue.instack != 0 {
                ("register", usize::from(self.maxstacksize))
            } else {
                ("upvalue", self.upvalues.len())
            };
            (usize::from(upvalue.idx) >= count).then(|| {
                format!(
                    "The child function captures {kind} {}, but its parent has {count}",
                    upvalue.idx
                )
            })
        })
    }

    /// Describe an instruction that prepares or reads variable arguments where it can't.
    ///
    /// Only for Lua 5.4 and later. There a function with variable arguments starts with
    /// `VARARGPREP`, which moves the function to a new place on the stack. Anywhere else, the
    /// function would lose its registers.
    #[must_use]
    pub fn vararg_fault(&self, pc: usize, mnemonic: &str) -> Option<String> {
        let fault = match (pc, mnemonic, self.is_vararg != 0) {
            (_, "VARARGPREP" | "VARARG", false) => "in a function without variable arguments",
            (1.., "VARARGPREP", true) => "after the start of the function",
            (0, other, true) if other != "VARARGPREP" => {
                "where a function with variable arguments has to start with VARARGPREP"
            }
            _ => return None,
        };
        Some(format!("{mnemonic} {fault}"))
    }

    /// Reconstruct the source line number for a specific instruction PC.
    #[must_use]
    pub fn get_line_for_pc(&self, pc: usize) -> usize {
        if self.line_info.is_empty() && self.abs_line_info.is_empty() {
            return 0;
        }

        // If abs_line_info directly maps every PC (Lua 5.1..5.3):
        if self.abs_line_info.len() == self.instructions.len() {
            if let Some(entry) = self.abs_line_info.get(pc) {
                return entry.line;
            }
        }

        // For Lua 5.4 / 5.5: delta-line calculation from abslineinfo or linedefined
        if !self.line_info.is_empty() {
            let mut base_pc = 0;
            let mut base_line = self.line_defined;

            for abs in &self.abs_line_info {
                if abs.pc <= pc {
                    base_pc = abs.pc;
                    base_line = abs.line;
                } else {
                    break;
                }
            }

            let mut current_line = base_line as isize;
            for i in base_pc..=pc.min(self.line_info.len().saturating_sub(1)) {
                let delta = self.line_info[i] as i8;
                if delta == -128 {
                    if let Some(abs) = self.abs_line_info.iter().find(|a| a.pc == i) {
                        current_line = abs.line as isize;
                    }
                } else {
                    current_line += delta as isize;
                }
            }
            return current_line.max(0) as usize;
        }

        0
    }

    /// [`Self::get_line_for_pc`] for every instruction, in one pass over the line tables.
    #[must_use]
    pub fn line_numbers(&self) -> Vec<usize> {
        let count = self.instructions.len();
        if self.line_info.is_empty() || self.abs_line_info.len() == count {
            return (0..count).map(|pc| self.get_line_for_pc(pc)).collect();
        }
        let mut absolute = HashMap::with_capacity(self.abs_line_info.len());
        for entry in &self.abs_line_info {
            absolute.entry(entry.pc).or_insert(entry.line);
        }

        // `sums[pc]` adds up the deltas before `pc`. `marker` is the last PC so far whose line
        // the table states outright, which restarts the count from there.
        let mut sums = Vec::with_capacity(self.line_info.len() + 1);
        sums.push(0isize);
        let mut marker: Option<(usize, isize)> = None;
        let mut bases = self.abs_line_info.iter().peekable();
        let (mut base_pc, mut base_line) = (0, self.line_defined as isize);
        let mut lines = Vec::with_capacity(count);
        for pc in 0..count {
            if let Some(&delta) = self.line_info.get(pc) {
                let delta = delta as i8;
                let mut sum = sums[pc];
                if delta != -128 {
                    sum += delta as isize;
                } else if let Some(&line) = absolute.get(&pc) {
                    marker = Some((pc, line as isize));
                }
                sums.push(sum);
            }
            while let Some(entry) = bases.next_if(|entry| entry.pc <= pc) {
                (base_pc, base_line) = (entry.pc, entry.line as isize);
            }
            let end = sums.len() - 1;
            let line = match marker {
                Some((at, line)) if at >= base_pc => line + sums[end] - sums[at],
                _ => base_line + sums[end] - sums[base_pc.min(end)],
            };
            lines.push(line.max(0) as usize);
        }
        lines
    }
}

/// Serialized chunk header.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Header {
    /// Format signature (`\x1bLua`).
    pub signature: String,
    /// Version byte (e.g. 0x54 for Lua 5.4).
    pub version: u8,
    /// Format byte (0 for official stock Lua).
    pub format: u8,
    /// LUAC_DATA validation sequence.
    pub luac_data: String,
    /// Size of instruction in bytes (4).
    pub instruction_size: u8,
    /// Size of lua_Integer in bytes (8 on 64-bit, 4 on 32-bit).
    pub lua_integer_size: u8,
    /// Declared size_t width in bytes, or zero when unreported (including Lua 5.4 and 5.5).
    #[serde(default)]
    pub sizeof_sizet: u8,
    /// Declared size of lua_Number in bytes (4 or 8 for currently read layouts).
    pub lua_number_size: u8,
    /// LUAC_INT test integer (e.g. 0x5678), or 0 when the header has none.
    pub luac_int: i64,

    /// LUAC_NUM test float (e.g. 370.5), or 0.0 when the header has none.
    #[serde(with = "crate::scalar::json_float")]
    #[schemars(schema_with = "crate::scalar::json_float::schema")]
    pub luac_num: f64,
    /// Source byte location.
    pub source: SourceLocation,
}

/// A parsed Lua bytecode chunk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Chunk {
    /// SHA-256 hash of the input bytes.
    pub sha256: String,
    /// Total input byte length.
    pub byte_length: usize,
    /// Identified dialect (e.g. "lua5.4").
    pub dialect: String,
    /// Resolved dialect/profile interpretation if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpretation: Option<crate::dialect::ResolvedInterpretation>,
    /// Chunk header.
    pub header: Header,
    /// Main root prototype (`proto:0`).
    pub main_proto: Prototype,
    /// Trailing unparsed bytes if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailing_bytes: Option<String>,
    /// Diagnostics emitted during parsing and validation.
    pub diagnostics: Vec<Diagnostic>,
    /// Overall validation verdict.
    pub verdict: Verdict,
}
