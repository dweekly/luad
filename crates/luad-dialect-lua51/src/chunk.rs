//! Lossless chunk and prototype undumper for Lua 5.1 bytecode chunks.

use sha2::{Digest, Sha256};

use luad_core::diagnostic::{Diagnostic, DiagnosticCategory, Severity, Verdict};
use luad_core::id::{ProtoPath, StableId};
use luad_core::model::{
    AbsLineInfo, Chunk, Constant, ConstantValue, InstructionWord, LocalVar, LuaString, Prototype,
    UpvalueDesc,
};
use luad_core::provenance::SourceLocation;
use luad_core::reader::SafeReader;

use crate::header::{parse_header_lua51, ChunkLayout, Lua51Profile};
use crate::validator::{validate_chunk_lua51, MAX_DIAGNOSTICS};

/// Decode an entire Lua 5.1 binary chunk using default stock profile.
pub fn decode_chunk_lua51(reader: &mut SafeReader) -> Result<Chunk, Diagnostic> {
    decode_chunk_lua51_with_profile(reader, Lua51Profile::Stock)
}

/// Decode an entire Lua 5.1 binary chunk with explicit profile selection.
pub fn decode_chunk_lua51_with_profile(
    reader: &mut SafeReader,
    profile: Lua51Profile,
) -> Result<Chunk, Diagnostic> {
    let raw_input = reader.raw_data();
    let sha256 = hex::encode(Sha256::digest(raw_input));
    let byte_length = raw_input.len();

    let (header, layout) = parse_header_lua51(reader, profile)?;

    let main_proto = load_proto_51(reader, &ProtoPath::root(), None, &layout)?;

    // Check for trailing unparsed bytes
    let trailing_bytes = if reader.has_remaining() {
        let trailing_pos = reader.position();
        let remaining = reader.remaining_bytes();
        let trailing_raw = remaining.to_vec();
        let _ = reader.read_exact(remaining.len())?;

        let diag = Diagnostic::warning(
            "L51-CHUNK-001",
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

    let dialect_name = profile.name();

    let interpretation = luad_core::dialect::ResolvedInterpretation {
        base_dialect: "lua5.1".to_string(),
        patch_or_oracle_version: match profile {
            Lua51Profile::Lnum32 => Some("lnum32".to_string()),
            Lua51Profile::Lnum32Tplink => Some("lnum32-tplink".to_string()),
            _ => None,
        },
        profile: dialect_name.to_string(),
        profile_version_or_hash: profile
            .opcode_map()
            .map(|map| format!("sha256:{}", hex::encode(Sha256::digest(map)))),
        validated_layout: Some(format!(
            "int={},sizet={},inst={},num={},endian={},integral_flag={}",
            layout.sizeof_int,
            layout.sizeof_sizet,
            layout.instruction_size,
            layout.lua_number_size,
            layout.endianness,
            layout.integral_flag,
        )),
        parse_mode: match reader.mode() {
            luad_core::limits::ParseMode::Strict => "strict".to_string(),
            luad_core::limits::ParseMode::Permissive => "permissive".to_string(),
        },
        // The header never identifies the TP-Link profile, so a caller must have named it.
        // For the others the caller knows whether it detected the profile or was given it.
        selection_mode: if profile == Lua51Profile::Lnum32Tplink {
            luad_core::dialect::SelectionMode::Explicit
        } else {
            luad_core::dialect::SelectionMode::Detected
        },
        detection_evidence: format!(
            "Lua 5.1 signature matched (version 0x51, format {}, profile {})",
            header.format, dialect_name
        ),
    };

    let mut chunk = Chunk {
        sha256,
        byte_length,
        dialect: dialect_name.to_string(),
        interpretation: Some(interpretation),
        verdict,
        header,
        main_proto,
        diagnostics,
        trailing_bytes,
    };

    let (v, d) = validate_chunk_lua51(&chunk);
    chunk.verdict = v;
    let parse_warnings = std::mem::replace(&mut chunk.diagnostics, d);
    if profile == Lua51Profile::Lnum32 && chunk.verdict == Verdict::Invalid {
        suggest_renumbered_profile(&mut chunk, parse_warnings);
    }

    Ok(chunk)
}

/// Point to the TP-Link profile when a chunk that is invalid as LNUM32 is valid under it, or
/// say that the check could not finish.
///
/// This decoder was asked for LNUM32, so the chunk keeps that reading and its failed verdict.
/// A caller that wasn't given a profile can decode again with the suggested one.
///
/// At most one profile can fit. Every function must end in RETURN, and the profiles that
/// share this header give RETURN different numbers. A profile that reuses a RETURN number
/// would need an ambiguous outcome here.
fn suggest_renumbered_profile(chunk: &mut Chunk, parse_warnings: Vec<Diagnostic>) {
    let candidate = Lua51Profile::Lnum32Tplink;
    let diagnostics = std::mem::replace(&mut chunk.diagnostics, parse_warnings);
    renumber_opcodes(&mut chunk.main_proto, candidate);
    let (verdict, _) = validate_chunk_lua51(chunk);
    renumber_opcodes(&mut chunk.main_proto, Lua51Profile::Lnum32);
    chunk.diagnostics = diagnostics;
    let fits = verdict == Verdict::ValidForParser;
    let mut message = match verdict {
        Verdict::ValidForParser => format!(
            "This chunk is invalid as 'lua5.1-lnum32' but valid as '{}', which has the same header",
            candidate.name()
        ),
        Verdict::Incomplete => format!(
            "This chunk is invalid as 'lua5.1-lnum32'. '{}' has the same header, but checking it stopped at the diagnostic limit",
            candidate.name()
        ),
        _ => return,
    };
    // Make room, so that the hint can't push the list past the diagnostic limit. Drop a
    // warning if there is one, and always keep the record that validation stopped early.
    if chunk.diagnostics.len() >= MAX_DIAGNOSTICS {
        let warning = chunk
            .diagnostics
            .iter()
            .rposition(|diagnostic| diagnostic.severity != Severity::Error);
        let position = warning.or_else(|| {
            chunk
                .diagnostics
                .iter()
                .rposition(|diagnostic| diagnostic.code != "CORE-LIMIT-003")
        });
        if let Some(position) = position {
            chunk.diagnostics.remove(position);
            message.push_str(". One other diagnostic was left out to stay within the limit");
        }
    }
    let mut hint = Diagnostic::warning(
        "L51-PROFILE-001",
        DiagnosticCategory::Structure,
        StableId::Chunk,
        message,
    );
    if fits {
        hint = hint.with_suggested_action(format!("Try --dialect {}", candidate.name()));
    }
    chunk.diagnostics.insert(0, hint);
}

fn renumber_opcodes(proto: &mut Prototype, profile: Lua51Profile) {
    for word in &mut proto.instructions {
        word.standard_opcode = profile.standard_opcode((word.raw_word & 0x3f) as u8);
    }
    for child in &mut proto.protos {
        renumber_opcodes(child, profile);
    }
}

fn load_string_51(
    reader: &mut SafeReader,
    sizeof_sizet: u8,
) -> Result<Option<LuaString>, Diagnostic> {
    // Lua 5.1 encodes a string's payload plus terminator in the header-declared size_t
    // width. The terminator is serialized data and is not part of the Lua string.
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
            Diagnostic::error("L51-STR-001", DiagnosticCategory::Parse, target, message)
                .with_source(size_loc.clone())
        })?;
        let bytes_with_null = reader.read_exact(size)?;
        let string = reader.lua_string(&bytes_with_null[..content_len])?;
        let terminator = bytes_with_null[content_len];
        if terminator != 0 {
            // The official loader drops the last byte without checking it.
            let diag = Diagnostic::warning(
                "L51-STR-002",
                DiagnosticCategory::Parse,
                StableId::Chunk,
                format!("String at offset {size_pos} ends with byte 0x{terminator:02x}, not zero; Lua drops that byte"),
            )
            .with_source(SourceLocation::new(
                size_loc.byte_offset + size_loc.byte_length + content_len,
                &[terminator],
            ));
            reader.record_diagnostic(diag)?;
        }
        Ok(Some(string))
    }
}

/// Read `sizek` constants. Apart from the functions, so that nested ones need less stack.
fn load_constants(
    reader: &mut SafeReader,
    path: &ProtoPath,
    sizek: usize,
    layout: &ChunkLayout,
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
                if b > 1 {
                    // The official loader reads any nonzero byte as true.
                    let diag = Diagnostic::warning(
                        "L51-CONST-009",
                        DiagnosticCategory::Parse,
                        StableId::constant(path.clone(), idx),
                        format!("Boolean constant is stored as {b}, which no Lua compiler writes; Lua reads it as true"),
                    )
                    .with_source(SourceLocation::new(const_pos, &[tag, b]));
                    reader.record_diagnostic(diag)?;
                }
                ConstantValue::Boolean(b != 0)
            }
            // LUA_TNUMBER carries one `lua_Number` of the declared width. The stock
            // header's integral flag (byte 11, `lundump.c`: `(lua_Number)0.5 == 0`)
            // says whether that type is an integer or a floating-point type, so the
            // same four or eight bytes decode as a two's-complement integer under
            // flag 1 and as IEEE-754 under flag 0. The LNUM32 profile keeps tag 3
            // floating-point and carries its integers in tag 9 below; its byte 11 is
            // `sizeof(lua_Integer)`, which `ChunkLayout::validate` pins to 4.
            3 => {
                if layout.integral_flag == 1 {
                    if layout.lua_number_size == 4 {
                        let i_val = reader.read_i32()?;
                        ConstantValue::Integer {
                            val: i64::from(i_val),
                            raw_hex: reader.hex(&i_val.to_le_bytes())?,
                        }
                    } else {
                        let i_val = reader.read_i64()?;
                        ConstantValue::Integer {
                            val: i_val,
                            raw_hex: reader.hex(&i_val.to_le_bytes())?,
                        }
                    }
                } else if layout.lua_number_size == 4 {
                    let raw_bits = reader.read_u32()?;
                    let f32_val = f32::from_bits(raw_bits);
                    let f_val = f64::from(f32_val);
                    ConstantValue::Float {
                        val: f_val,
                        raw_hex: reader.hex(&raw_bits.to_le_bytes())?,
                        is_nan: f_val.is_nan(),
                        is_inf: f_val.is_infinite(),
                    }
                } else {
                    let f_val = reader.read_f64()?;
                    ConstantValue::Float {
                        val: f_val,
                        raw_hex: reader.hex(&f_val.to_le_bytes())?,
                        is_nan: f_val.is_nan(),
                        is_inf: f_val.is_infinite(),
                    }
                }
            }
            4 => {
                let Some(string) = load_string_51(reader, layout.sizeof_sizet)? else {
                    let source = reader.source_since(const_cursor)?;
                    let diag = Diagnostic::error(
                        "L51-CONST-007",
                        DiagnosticCategory::Parse,
                        StableId::constant(path.clone(), idx),
                        "String constant has no string: its stored length is 0",
                    )
                    .with_source(source);
                    reader.record_diagnostic(diag.clone())?;
                    return Err(diag);
                };
                ConstantValue::ShortString(string)
            }
            // OpenWrt/eLua LNUM patch adds LUA_TINT = 9: a 4-byte signed integer
            // constant. Explicitly gated behind the LNUM32 profiles.
            9 => {
                if layout.profile.is_lnum32() {
                    let i_val = reader.read_i32()?;
                    ConstantValue::Integer {
                        val: i_val as i64,
                        raw_hex: reader.hex(&i_val.to_le_bytes())?,
                    }
                } else {
                    let diag = Diagnostic::error(
                        "L51-CONST-002",
                        DiagnosticCategory::Parse,
                        StableId::constant(path.clone(), idx),
                        "Invalid constant tag 9: tag 9 is an LNUM extension; use profile 'lua5.1-lnum32' to decode",
                    )
                    .with_source(SourceLocation::new(const_pos, &[tag]));
                    reader.record_diagnostic(diag.clone())?;
                    return Err(diag);
                }
            }
            other => {
                let diag = Diagnostic::error(
                    "L51-CONST-006",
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

fn load_proto_51(
    reader: &mut SafeReader,
    path: &ProtoPath,
    parent_source: Option<&LuaString>,
    layout: &ChunkLayout,
) -> Result<Prototype, Diagnostic> {
    let start_pos = reader.position();
    let start_cursor = reader.cursor_offset();

    // 1. Source name
    let source_name_opt = load_string_51(reader, layout.sizeof_sizet)?;

    let source_name = source_name_opt.or_else(|| parent_source.cloned());

    // 2. Lines & stack
    let linedefined = reader.read_i32()? as usize;
    let lastlinedefined = reader.read_i32()? as usize;
    let nups = reader.read_u8()? as usize;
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
            "L51-CODE-001",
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
            standard_opcode: layout.profile.standard_opcode((raw_word & 0x3f) as u8),
            raw_hex,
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
            "L51-CONST-001",
            DiagnosticCategory::Parse,
            StableId::proto(path.clone()),
            format!("Constant count {sizek} exceeds safety limit"),
        )
        .with_source(sizek_loc);
        reader.record_diagnostic(diag.clone())?;
        return Err(diag);
    }
    let constants = load_constants(reader, path, sizek, layout)?;

    // 5. Child Prototypes
    let sizep_pos = reader.position();
    let sizep_cursor = reader.cursor_offset();
    let sizep = reader.read_i32()? as usize;
    let sizep_raw = reader.slice_from_cursor(sizep_cursor)?;
    let sizep_loc = SourceLocation::new(sizep_pos, sizep_raw);
    if sizep > reader.limits().max_total_prototypes {
        let diag = Diagnostic::error(
            "L51-PROTO-001",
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
            load_proto_51(&mut child_guard, &child_path, source_name.as_ref(), layout)?;
        protos.push(child_proto);
    }

    // 6. Debug line info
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

    // 7. Local variables
    let sizelocvars = reader.read_i32()? as usize;
    let mut loc_vars = Vec::with_capacity(reader.safe_capacity(sizelocvars, 8));
    for idx in 0..sizelocvars {
        let loc_cursor = reader.cursor_offset();
        let varname = match load_string_51(reader, layout.sizeof_sizet)? {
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

    // 8. Upvalue Names
    let sizeupvalnames = reader.read_i32()? as usize;
    let mut upvalue_names = Vec::with_capacity(reader.safe_capacity(sizeupvalnames, 1));
    let mut upvalues = Vec::with_capacity(reader.safe_capacity(nups, 1));

    reader.charge_memory(nups.saturating_mul(size_of::<UpvalueDesc>()))?;
    for idx in 0..nups {
        upvalues.push(UpvalueDesc {
            id: StableId::upvalue(path.clone(), idx),
            index: idx,
            instack: 0,
            idx: 0,
            kind: 0,
            name: None,
            source: SourceLocation::new(start_pos, &[]),
        });
    }

    for idx in 0..sizeupvalnames {
        let name = load_string_51(reader, layout.sizeof_sizet)?;

        if let Some(upval) = upvalues.get_mut(idx) {
            upval.name = name.clone();
        }
        reader.charge_memory(size_of::<Option<LuaString>>())?;
        upvalue_names.push(name);
    }

    // Resolve capture metadata only from executable closure owners and their claimed
    // descriptors. Opcode-shaped companion data cannot rebind a child prototype.
    let role_map = crate::roles::discover_roles_from_parts_lua51(&instructions, &protos);
    for (pc, inst) in instructions.iter().enumerate() {
        if !role_map.is_executable(pc) {
            continue;
        }
        let raw = crate::opcodes::RawInstruction51::from_word(inst);
        if raw.opcode == Some(crate::opcodes::Opcode51::Closure) {
            let child_idx = raw.bx as usize;
            if let Some(child) = protos.get_mut(child_idx) {
                let nups_child = child.upvalues.len();
                for j in 0..nups_child {
                    let desc_pc = pc + 1 + j;
                    if desc_pc < instructions.len()
                        && matches!(
                            role_map.get(desc_pc),
                            crate::roles::Lua51PhysicalRole::ClosureBinding {
                                owner_pc,
                                upvalue_index,
                            } if owner_pc == pc && upvalue_index == j
                        )
                    {
                        let desc_raw =
                            crate::opcodes::RawInstruction51::from_word(&instructions[desc_pc]);
                        if let Some(u) = child.upvalues.get_mut(j) {
                            if desc_raw.opcode == Some(crate::opcodes::Opcode51::Move) {
                                u.instack = 1;
                                u.idx = desc_raw.b as u8;
                                u.source = instructions[desc_pc].source.clone();
                            } else if desc_raw.opcode == Some(crate::opcodes::Opcode51::GetUpval) {
                                u.instack = 0;
                                u.idx = desc_raw.b as u8;
                                u.source = instructions[desc_pc].source.clone();
                            }
                        }
                    }
                }
            }
        }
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
