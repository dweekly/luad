//! Lossless chunk and prototype undumper for Lua 5.2 bytecode chunks.

use sha2::{Digest, Sha256};

use luad_core::diagnostic::{Diagnostic, DiagnosticCategory, Verdict};
use luad_core::dialect::SelectionMode;
use luad_core::id::{ProtoPath, StableId};
use luad_core::model::{
    AbsLineInfo, Chunk, Constant, ConstantValue, InstructionWord, LocalVar, LuaString, Prototype,
    UpvalueDesc,
};
use luad_core::provenance::SourceLocation;
use luad_core::reader::SafeReader;

use crate::header::parse_header_lua52;
use crate::validator::validate_chunk_lua52;

/// Decode an entire Lua 5.2 binary chunk.
pub fn decode_chunk_lua52(reader: &mut SafeReader) -> Result<Chunk, Diagnostic> {
    let raw_input = reader.raw_data();
    let sha256 = hex::encode(Sha256::digest(raw_input));
    let byte_length = raw_input.len();

    let header = parse_header_lua52(reader)?;

    let mut tags = ConstantTags::default();
    let main_proto = load_proto_52(
        reader,
        &ProtoPath::root(),
        None,
        header.sizeof_sizet,
        &mut tags,
    )?;

    // Check for trailing unparsed bytes
    let trailing_bytes = if reader.has_remaining() {
        let trailing_pos = reader.position();
        let remaining = reader.remaining_bytes();
        let trailing_raw = remaining.to_vec();
        let _ = reader.read_exact(remaining.len())?;

        let diag = Diagnostic::warning(
            "L52-CHUNK-001",
            DiagnosticCategory::Structure,
            StableId::Chunk,
            format!(
                "Chunk contains {} unparsed trailing bytes at EOF",
                trailing_raw.len()
            ),
        )
        .with_source(SourceLocation::new(trailing_pos, &trailing_raw));
        reader.record_diagnostic(diag)?;

        Some(hex::encode(trailing_raw))
    } else {
        None
    };

    let diagnostics = reader.take_diagnostics();
    let verdict = if diagnostics
        .iter()
        .any(|d| d.severity == luad_core::diagnostic::Severity::Error)
    {
        Verdict::Invalid
    } else {
        Verdict::ValidForParser
    };

    let (selection_mode, tag_evidence) = match tags {
        ConstantTags::OpenTx => (
            SelectionMode::Inferred,
            "; constants carry OpenTX's type numbers, which stock Lua never writes",
        ),
        _ => (SelectionMode::Detected, ""),
    };
    let interpretation = luad_core::dialect::ResolvedInterpretation {
        base_dialect: "lua5.2".to_string(),
        patch_or_oracle_version: Some("5.2.4".to_string()),
        profile: "lua5.2".to_string(),
        profile_version_or_hash: None,
        validated_layout: Some(format!(
            "int=4,sizet={},inst=4,num=8,endian={},integral_flag=0{}",
            header.sizeof_sizet,
            reader.byte_order().header_byte(),
            tags.layout_note()
        )),
        parse_mode: match reader.mode() {
            luad_core::limits::ParseMode::Strict => "strict".to_string(),
            luad_core::limits::ParseMode::Permissive => "permissive".to_string(),
        },
        selection_mode,
        detection_evidence: format!(
            "Lua 5.2 signature matched (0x1bLua, version 0x52){tag_evidence}"
        ),
    };

    let mut chunk = Chunk {
        sha256,
        byte_length,
        dialect: "lua5.2".to_string(),
        interpretation: Some(interpretation),
        verdict,
        header,
        main_proto,
        diagnostics,
        trailing_bytes,
    };

    let (v, d) = validate_chunk_lua52(&chunk);
    chunk.verdict = v;
    chunk.diagnostics = d;

    Ok(chunk)
}

/// Which type numbers a chunk's number and string constants carry.
///
/// OpenTX inserts two types into `lua.h`, which moves `LUA_TNUMBER`
/// from 3 to 5 and `LUA_TSTRING` from 4 to 6. The header is the same either way. Stock Lua
/// never writes a constant tagged 5 or 6, so the first number or string decides, and a
/// chunk that mixes the two numberings is refused.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ConstantTags {
    #[default]
    Undecided,
    Stock,
    OpenTx,
}

impl ConstantTags {
    fn is_number(&mut self, tag: u8) -> bool {
        self.matches(tag, 3, 5)
    }

    fn is_string(&mut self, tag: u8) -> bool {
        self.matches(tag, 4, 6)
    }

    fn matches(&mut self, tag: u8, stock: u8, opentx: u8) -> bool {
        if *self == Self::Undecided {
            if tag == stock {
                *self = Self::Stock;
            } else if tag == opentx {
                *self = Self::OpenTx;
            }
        }
        match self {
            Self::Undecided => false,
            Self::Stock => tag == stock,
            Self::OpenTx => tag == opentx,
        }
    }

    fn layout_note(self) -> &'static str {
        match self {
            Self::OpenTx => ",number_tag=5,string_tag=6",
            _ => "",
        }
    }
}

/// `LUAI_MAXSHORTLEN` in `luaconf.h`.
const MAX_SHORT_STRING: usize = 40;

/// Read a string constant. The compiler never writes one without a value, and Lua would
/// follow a null pointer when it uses it.
fn load_constant_string_52(
    reader: &mut SafeReader,
    sizeof_sizet: u8,
    path: &ProtoPath,
    index: usize,
) -> Result<LuaString, Diagnostic> {
    let start = reader.cursor_offset();
    if let Some(text) = load_string_52(reader, sizeof_sizet)? {
        return Ok(text);
    }
    let diag = Diagnostic::error(
        "L52-CONST-004",
        DiagnosticCategory::Parse,
        StableId::constant(path.clone(), index),
        "String constant has no value",
    )
    .with_source(reader.source_since(start)?);
    reader.record_diagnostic(diag.clone())?;
    Err(diag)
}

fn load_string_52(
    reader: &mut SafeReader,
    sizeof_sizet: u8,
) -> Result<Option<LuaString>, Diagnostic> {
    let size_pos = reader.position();
    let size_cursor = reader.cursor_offset();
    let size = if sizeof_sizet == 4 {
        reader.read_u32()? as usize
    } else {
        reader.read_u64()? as usize
    };
    let size_raw = reader.slice_from_cursor(size_cursor)?;
    let size_loc = SourceLocation::new(size_pos, size_raw);
    if size == 0 {
        Ok(None)
    } else {
        let content_len = size.saturating_sub(1);
        reader.check_string_limit(content_len as u64, |target, message| {
            Diagnostic::error("L52-STR-001", DiagnosticCategory::Parse, target, message)
                .with_source(size_loc)
        })?;
        let bytes_with_null = reader.read_exact(size)?;
        let content = &bytes_with_null[..content_len];
        Ok(Some(reader.lua_string(content)?))
    }
}

/// Read `sizek` constants. Apart from the functions, so that nested ones need less stack.
fn load_constants(
    reader: &mut SafeReader,
    path: &ProtoPath,
    sizek: usize,
    sizeof_sizet: u8,
    tags: &mut ConstantTags,
) -> Result<Vec<Constant>, Diagnostic> {
    let mut constants = Vec::with_capacity(reader.safe_capacity(sizek, 1));
    for idx in 0..sizek {
        let const_pos = reader.position();
        let const_cursor = reader.cursor_offset();
        let tag = reader.read_u8()?;

        let val = match tag {
            0 => ConstantValue::Nil,
            1 => {
                let b = reader.read_u8()?;
                ConstantValue::Boolean(b != 0)
            }
            _ if tags.is_number(tag) => reader.read_float_constant(8)?,
            _ if tags.is_string(tag) => {
                let text = load_constant_string_52(reader, sizeof_sizet, path, idx)?;
                // One tag covers both kinds; the VM tells them apart by length.
                if text.raw_bytes.len() > MAX_SHORT_STRING {
                    ConstantValue::LongString(text)
                } else {
                    ConstantValue::ShortString(text)
                }
            }
            other => {
                let diag = Diagnostic::error(
                    "L52-CONST-003",
                    DiagnosticCategory::Parse,
                    StableId::constant(path.clone(), idx),
                    format!("Invalid constant tag {other}"),
                )
                .with_source(SourceLocation::new(const_pos, &[other]));
                reader.record_diagnostic(diag.clone())?;
                return Err(diag);
            }
        };

        let source = reader.source_of::<Constant>(const_cursor)?;
        constants.push(Constant {
            id: StableId::constant(path.clone(), idx),
            index: idx,
            value: val,
            source,
        });
    }
    Ok(constants)
}

fn load_proto_52(
    reader: &mut SafeReader,
    path: &ProtoPath,
    parent_source: Option<&LuaString>,
    sizeof_sizet: u8,
    tags: &mut ConstantTags,
) -> Result<Prototype, Diagnostic> {
    let start_cursor = reader.cursor_offset();

    // 1. Line definitions & stack
    let linedefined = reader.read_i32()? as usize;
    let lastlinedefined = reader.read_i32()? as usize;
    let numparams = reader.read_u8()?;
    let is_vararg = reader.read_u8()?;
    let maxstacksize = reader.read_u8()?;

    // 2. Instructions
    let sizecode_pos = reader.position();
    let sizecode_cursor = reader.cursor_offset();
    let sizecode = reader.read_i32()? as usize;
    let sizecode_raw = reader.slice_from_cursor(sizecode_cursor)?;
    let sizecode_loc = SourceLocation::new(sizecode_pos, sizecode_raw);
    if sizecode > reader.limits().max_instructions_per_proto {
        let diag = Diagnostic::error(
            "L52-CODE-001",
            DiagnosticCategory::Parse,
            StableId::proto(path.clone()),
            format!("Instruction count {sizecode} exceeds safety limit"),
        )
        .with_source(sizecode_loc);
        reader.record_diagnostic(diag.clone())?;
        return Err(diag);
    }
    reader.charge_instructions(sizecode, path, sizecode_loc.clone())?;
    let mut instructions = Vec::with_capacity(reader.safe_capacity(sizecode, 4));
    for pc in 0..sizecode {
        let inst_cursor = reader.cursor_offset();
        let raw_word = reader.read_u32()?;
        let raw_hex = reader.hex(&raw_word.to_le_bytes())?;
        let source = reader.source_of::<InstructionWord>(inst_cursor)?;
        instructions.push(InstructionWord {
            id: StableId::instruction(path.clone(), pc),
            pc,
            raw_word,
            standard_opcode: None,
            raw_hex,
            source,
        });
    }

    // 3. Constants
    let sizek_pos = reader.position();
    let sizek_cursor = reader.cursor_offset();
    let sizek = reader.read_i32()? as usize;
    let sizek_raw = reader.slice_from_cursor(sizek_cursor)?;
    let sizek_loc = SourceLocation::new(sizek_pos, sizek_raw);
    if sizek > reader.limits().max_constants_per_proto {
        let diag = Diagnostic::error(
            "L52-CONST-001",
            DiagnosticCategory::Parse,
            StableId::proto(path.clone()),
            format!("Constant count {sizek} exceeds safety limit"),
        )
        .with_source(sizek_loc);
        reader.record_diagnostic(diag.clone())?;
        return Err(diag);
    }
    let constants = load_constants(reader, path, sizek, sizeof_sizet, tags)?;

    // 4. Child Prototypes
    let sizep_pos = reader.position();
    let sizep_cursor = reader.cursor_offset();
    let sizep = reader.read_i32()? as usize;
    let sizep_raw = reader.slice_from_cursor(sizep_cursor)?;
    let sizep_loc = SourceLocation::new(sizep_pos, sizep_raw);
    if sizep > reader.limits().max_total_prototypes {
        let diag = Diagnostic::error(
            "L52-PROTO-001",
            DiagnosticCategory::Parse,
            StableId::proto(path.clone()),
            format!("Prototype count {sizep} exceeds safety limit"),
        )
        .with_source(sizep_loc);
        reader.record_diagnostic(diag.clone())?;
        return Err(diag);
    }
    let mut protos = Vec::with_capacity(reader.safe_capacity(sizep, 10));
    for child_idx in 0..sizep {
        let child_path = path.child(child_idx);
        let mut child_guard = reader.enter_proto(child_idx)?;
        let child_proto = load_proto_52(
            &mut child_guard,
            &child_path,
            parent_source,
            sizeof_sizet,
            tags,
        )?;
        protos.push(child_proto);
    }

    // 5. Upvalues
    let sizeupvalues_pos = reader.position();
    let sizeupvalues_cursor = reader.cursor_offset();
    let sizeupvalues = reader.read_i32()? as usize;
    let sizeupvalues_raw = reader.slice_from_cursor(sizeupvalues_cursor)?;
    let sizeupvalues_loc = SourceLocation::new(sizeupvalues_pos, sizeupvalues_raw);
    if sizeupvalues > reader.limits().max_upvalues_per_proto {
        let diag = Diagnostic::error(
            "L52-UPVAL-001",
            DiagnosticCategory::Parse,
            StableId::proto(path.clone()),
            format!("Upvalue count {sizeupvalues} exceeds safety limit"),
        )
        .with_source(sizeupvalues_loc);
        reader.record_diagnostic(diag.clone())?;
        return Err(diag);
    }
    let mut upvalues = Vec::with_capacity(reader.safe_capacity(sizeupvalues, 2));
    for idx in 0..sizeupvalues {
        let u_cursor = reader.cursor_offset();
        let instack = reader.read_u8()?;
        let u_idx = reader.read_u8()?;
        let source = reader.source_of::<UpvalueDesc>(u_cursor)?;

        upvalues.push(UpvalueDesc {
            id: StableId::upvalue(path.clone(), idx),
            index: idx,
            instack,
            idx: u_idx,
            kind: 0,
            name: None,
            source,
        });
    }

    // 6. Source Name
    let source_name_opt = load_string_52(reader, sizeof_sizet)?;
    let source_name = source_name_opt.or_else(|| parent_source.cloned());

    // 7. Debug line info (each entry is an i32)
    let sizelineinfo = reader.read_i32()? as usize;
    let mut line_info = Vec::with_capacity(reader.safe_capacity(sizelineinfo, 4) * 4);
    let mut abs_line_info = Vec::with_capacity(reader.safe_capacity(sizelineinfo, 4));
    for pc in 0..sizelineinfo {
        let line_cursor = reader.cursor_offset();
        let line = reader.read_i32()? as usize;
        reader.charge_memory(size_of::<u32>())?;
        line_info.extend_from_slice(&(line as u32).to_le_bytes());
        let source = reader.source_of::<AbsLineInfo>(line_cursor)?;
        abs_line_info.push(AbsLineInfo { pc, line, source });
    }

    // 8. Local variables
    let sizelocvars = reader.read_i32()? as usize;
    let mut loc_vars = Vec::with_capacity(reader.safe_capacity(sizelocvars, 8));
    for idx in 0..sizelocvars {
        let loc_cursor = reader.cursor_offset();
        let varname = match load_string_52(reader, sizeof_sizet)? {
            Some(name) => name,
            None => reader.lua_string(b"?")?,
        };
        let startpc = reader.read_i32()? as usize;
        let endpc = reader.read_i32()? as usize;
        let source = reader.source_of::<LocalVar>(loc_cursor)?;

        loc_vars.push(LocalVar {
            id: StableId::local(path.clone(), idx),
            index: idx,
            name: varname,
            startpc,
            endpc,
            source,
        });
    }

    // 9. Upvalue Names
    let sizeupvalnames = reader.read_i32()? as usize;
    let mut upvalue_names = Vec::with_capacity(reader.safe_capacity(sizeupvalnames, 1));
    for idx in 0..sizeupvalnames {
        let name = load_string_52(reader, sizeof_sizet)?;

        if let Some(upval) = upvalues.get_mut(idx) {
            upval.name = name.clone();
        }
        reader.charge_memory(size_of::<Option<LuaString>>())?;
        upvalue_names.push(name);
    }

    let source = reader.source_of::<Prototype>(start_cursor)?;

    Ok(Prototype {
        id: StableId::proto(path.clone()),
        path: path.clone(),
        source_name,
        line_defined: linedefined,
        last_line_defined: lastlinedefined,
        numparams,
        is_vararg,
        maxstacksize,
        instructions,
        constants,
        upvalues,
        protos,
        line_info,
        abs_line_info,
        loc_vars,
        upvalue_names,
        source,
    })
}
