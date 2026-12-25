//! Lossless chunk and prototype undumper for Lua 5.3 bytecode chunks.

use sha2::{Digest, Sha256};

use luad_core::check_values::CheckValues;
use luad_core::diagnostic::{Diagnostic, DiagnosticCategory, Verdict};
use luad_core::dialect::SelectionMode;
use luad_core::id::{ProtoPath, StableId};
use luad_core::model::{
    AbsLineInfo, Chunk, Constant, ConstantValue, InstructionWord, LocalVar, LuaString, Prototype,
    UpvalueDesc,
};
use luad_core::provenance::SourceLocation;
use luad_core::reader::SafeReader;

use crate::header::{parse_header_with, CHECK_VALUES_OFFSET};
use crate::validator::validate_chunk_lua53;

/// Decode an entire Lua 5.3 binary chunk.
pub fn decode_chunk_lua53(reader: &mut SafeReader) -> Result<Chunk, Diagnostic> {
    CheckValues::decode_either(reader, CHECK_VALUES_OFFSET, decode_with)
}

fn decode_with(reader: &mut SafeReader, prefer_byte_order: bool) -> Result<Chunk, Diagnostic> {
    let raw_input = reader.raw_data();
    let sha256 = hex::encode(Sha256::digest(raw_input));
    let byte_length = raw_input.len();

    let header = parse_header_with(reader, prefer_byte_order)?;
    let widths = Widths {
        size_t: header.sizeof_sizet,
        integer: header.lua_integer_size,
        number: header.lua_number_size,
    };

    let closure_upvalues = usize::from(reader.read_u8()?);
    let main_proto = load_proto_53(reader, &ProtoPath::root(), None, widths)?;
    if header.luac_int == 0 && !fits_byte_order_header(closure_upvalues, &main_proto) {
        let diag = Diagnostic::error(
            "L53-HEADER-010",
            DiagnosticCategory::Structure,
            StableId::Chunk,
            "Damaged header: it has no check values, and what follows is not a main function",
        )
        .with_source(header.source);
        reader.record_diagnostic(diag.clone())?;
        return Err(diag);
    }

    // Check for trailing unparsed bytes
    let trailing_bytes = if reader.has_remaining() {
        let trailing_pos = reader.position();
        let remaining = reader.remaining_bytes();
        let trailing_raw = remaining.to_vec();
        let _ = reader.read_exact(remaining.len())?;

        let diag = Diagnostic::warning(
            "L53-CHUNK-001",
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

    let mut layout = format!(
        "int=4,sizet={},inst=4,lua_int={},num={},endian={}",
        header.sizeof_sizet,
        header.lua_integer_size,
        header.lua_number_size,
        reader.byte_order().header_byte()
    );
    if header.luac_int == 0 {
        layout.push_str(",byte_order_byte=0");
    }
    let interpretation = luad_core::dialect::ResolvedInterpretation {
        base_dialect: "lua5.3".to_string(),
        patch_or_oracle_version: Some("5.3.6".to_string()),
        profile: "lua5.3".to_string(),
        profile_version_or_hash: None,
        validated_layout: Some(layout),
        parse_mode: match reader.mode() {
            luad_core::limits::ParseMode::Strict => "strict".to_string(),
            luad_core::limits::ParseMode::Permissive => "permissive".to_string(),
        },
        selection_mode: SelectionMode::Detected,
        detection_evidence: "Lua 5.3 signature matched (0x1bLua, version 0x53)".to_string(),
    };

    let mut chunk = Chunk {
        sha256,
        byte_length,
        dialect: "lua5.3".to_string(),
        interpretation: Some(interpretation),
        verdict,
        header,
        main_proto,
        diagnostics,
        trailing_bytes,
    };

    let (v, d) = validate_chunk_lua53(&chunk);
    chunk.verdict = v;
    chunk.diagnostics = d;

    Ok(chunk)
}

/// Byte widths that vary between Lua 5.3 builds.
#[derive(Clone, Copy)]
struct Widths {
    size_t: u8,
    integer: u8,
    number: u8,
}

/// Whether what follows a byte-order byte is a main function as Lua writes it.
///
/// Without the check values, this is what tells a vendor's header from a damaged one: the
/// upvalue count is stored twice, and a file name has no zero bytes.
fn fits_byte_order_header(closure_upvalues: usize, main: &Prototype) -> bool {
    let name = main.source_name.as_ref();
    closure_upvalues == main.upvalues.len() && !name.is_some_and(|n| n.raw_bytes.contains(&0))
}

/// Read a string constant. The compiler never writes one without a value, and Lua would
/// follow a null pointer when it uses it.
fn load_constant_string_53(
    reader: &mut SafeReader,
    sizeof_sizet: u8,
    path: &ProtoPath,
    index: usize,
) -> Result<LuaString, Diagnostic> {
    let start = reader.cursor_offset();
    if let Some(text) = load_string_53(reader, sizeof_sizet)? {
        return Ok(text);
    }
    let diag = Diagnostic::error(
        "L53-CONST-004",
        DiagnosticCategory::Parse,
        StableId::constant(path.clone(), index),
        "String constant has no value",
    )
    .with_source(reader.source_since(start)?);
    reader.record_diagnostic(diag.clone())?;
    Err(diag)
}

fn load_string_53(
    reader: &mut SafeReader,
    sizeof_sizet: u8,
) -> Result<Option<LuaString>, Diagnostic> {
    let size_pos = reader.position();
    let size_cursor = reader.cursor_offset();
    let size_byte = reader.read_u8()?;
    let size = if size_byte == 0xFF {
        if sizeof_sizet == 4 {
            reader.read_u32()? as usize
        } else {
            reader.read_u64()? as usize
        }
    } else {
        size_byte as usize
    };
    let size_raw = reader.slice_from_cursor(size_cursor)?;
    let size_loc = SourceLocation::new(size_pos, size_raw);

    if size == 0 {
        Ok(None)
    } else {
        let len = size - 1;
        reader.check_string_limit(len as u64, |target, message| {
            Diagnostic::error("L53-STR-001", DiagnosticCategory::Parse, target, message)
                .with_source(size_loc)
        })?;
        let bytes = reader.read_exact(len)?;
        Ok(Some(reader.lua_string(bytes)?))
    }
}

/// Read `sizek` constants. Apart from the functions, so that nested ones need less stack.
fn load_constants(
    reader: &mut SafeReader,
    path: &ProtoPath,
    sizek: usize,
    widths: Widths,
) -> Result<Vec<Constant>, Diagnostic> {
    let sizeof_sizet = widths.size_t;
    let mut constants = Vec::with_capacity(reader.safe_capacity(sizek, 2));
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
            3 => reader.read_float_constant(widths.number)?,
            19 => reader.read_integer_constant(widths.integer)?,
            4 => ConstantValue::ShortString(load_constant_string_53(
                reader,
                sizeof_sizet,
                path,
                idx,
            )?),
            20 => {
                ConstantValue::LongString(load_constant_string_53(reader, sizeof_sizet, path, idx)?)
            }
            other => {
                let diag = Diagnostic::error(
                    "L53-CONST-001",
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

fn load_proto_53(
    reader: &mut SafeReader,
    path: &ProtoPath,
    parent_source: Option<&LuaString>,
    widths: Widths,
) -> Result<Prototype, Diagnostic> {
    let sizeof_sizet = widths.size_t;
    let start_cursor = reader.cursor_offset();

    // 1. Source name
    let source_name_opt = load_string_53(reader, sizeof_sizet)?;
    let source_name = source_name_opt.or_else(|| parent_source.cloned());

    // 2. Lines & parameters
    let linedefined = reader.read_i32()? as usize;
    let lastlinedefined = reader.read_i32()? as usize;
    let numparams = reader.read_u8()?;
    let is_vararg = reader.read_u8()?;
    let maxstacksize = reader.read_u8()?;

    // 3. Instructions
    let sizecode_pos = reader.position();
    let sizecode_cursor = reader.cursor_offset();
    let sizecode = reader.read_i32()? as usize;
    let sizecode_raw = reader.slice_from_cursor(sizecode_cursor)?;
    let sizecode_loc = SourceLocation::new(sizecode_pos, sizecode_raw);
    if sizecode > reader.limits().max_instructions_per_proto {
        let diag = Diagnostic::error(
            "L53-CODE-001",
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
        let word = reader.read_u32()?;
        let source = reader.source_of::<InstructionWord>(inst_cursor)?;
        instructions.push(InstructionWord {
            id: StableId::instruction(path.clone(), pc),
            pc,
            raw_word: word,
            standard_opcode: None,
            raw_hex: reader.hex(&word.to_le_bytes())?,
            source,
        });
    }

    // 4. Constants
    let sizek_pos = reader.position();
    let sizek_cursor = reader.cursor_offset();
    let sizek = reader.read_i32()? as usize;
    let sizek_raw = reader.slice_from_cursor(sizek_cursor)?;
    let sizek_loc = SourceLocation::new(sizek_pos, sizek_raw);
    if sizek > reader.limits().max_constants_per_proto {
        let diag = Diagnostic::error(
            "L53-CONST-002",
            DiagnosticCategory::Parse,
            StableId::proto(path.clone()),
            format!("Constant count {sizek} exceeds safety limit"),
        )
        .with_source(sizek_loc);
        reader.record_diagnostic(diag.clone())?;
        return Err(diag);
    }
    let constants = load_constants(reader, path, sizek, widths)?;

    // 5. Upvalues
    let sizeupvalues_pos = reader.position();
    let sizeupvalues_cursor = reader.cursor_offset();
    let sizeupvalues = reader.read_i32()? as usize;
    let sizeupvalues_raw = reader.slice_from_cursor(sizeupvalues_cursor)?;
    let sizeupvalues_loc = SourceLocation::new(sizeupvalues_pos, sizeupvalues_raw);
    if sizeupvalues > reader.limits().max_upvalues_per_proto {
        let diag = Diagnostic::error(
            "L53-UPVAL-001",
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

    // 6. Child Prototypes
    let sizep_pos = reader.position();
    let sizep_cursor = reader.cursor_offset();
    let sizep = reader.read_i32()? as usize;
    let sizep_raw = reader.slice_from_cursor(sizep_cursor)?;
    let sizep_loc = SourceLocation::new(sizep_pos, sizep_raw);
    if sizep > reader.limits().max_total_prototypes {
        let diag = Diagnostic::error(
            "L53-PROTO-001",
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
        let child_proto =
            load_proto_53(&mut child_guard, &child_path, source_name.as_ref(), widths)?;
        protos.push(child_proto);
    }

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
        let varname = match load_string_53(reader, sizeof_sizet)? {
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
        let name = load_string_53(reader, sizeof_sizet)?;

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
