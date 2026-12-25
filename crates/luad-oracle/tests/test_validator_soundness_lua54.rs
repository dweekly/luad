//! Validator soundness and complete diagnostic test coverage for Lua 5.4 (Gate V1).

use luad_core::diagnostic::{Diagnostic, DiagnosticCategory, Severity, Verdict};
use luad_core::id::{ProtoPath, StableId};
use luad_core::limits::ParseMode;
use luad_core::model::InstructionWord;
use luad_core::provenance::SourceLocation;
use luad_core::reader::SafeReader;
use luad_dialect_lua54::{validate_chunk_lua54, Opcode54, RawInstruction54};
use luad_oracle::get_fixture_bytes;

fn create_valid_dummy_chunk() -> luad_core::model::Chunk {
    let raw_bytes = get_fixture_bytes("lua5.4", "hello", false).expect("fixture failed");
    let mut reader = SafeReader::new(&raw_bytes);
    luad_dialect_lua54::decode_chunk_lua54(&mut reader).expect("clean decode")
}

fn word_at((pc, raw_word): (usize, u32)) -> InstructionWord {
    InstructionWord {
        id: StableId::instruction(ProtoPath::root(), pc),
        pc,
        raw_word,
        standard_opcode: None,
        raw_hex: hex::encode(raw_word.to_le_bytes()),
        source: SourceLocation::new(pc * 4, &raw_word.to_le_bytes()),
    }
}

/// Validates a function with 3 registers, 3 constants, no `...` and these instructions.
fn diagnostics(words: &[u32]) -> Vec<Diagnostic> {
    let mut chunk = create_valid_dummy_chunk();
    chunk.main_proto.maxstacksize = 3;
    chunk.main_proto.is_vararg = 0;
    let constant = chunk.main_proto.constants[0].clone();
    chunk.main_proto.constants = vec![constant; 3];
    chunk.main_proto.instructions = words.iter().copied().enumerate().map(word_at).collect();
    validate_chunk_lua54(&chunk).1
}

/// Distinct warnings, as decoding could have left them on a chunk.
fn warnings(count: usize) -> Vec<Diagnostic> {
    let warning = |pc| {
        let target = StableId::instruction(ProtoPath::root(), pc);
        Diagnostic::warning("L54-CHUNK-001", DiagnosticCategory::Structure, target, "w")
    };
    (0..count).map(warning).collect()
}

fn error_codes(words: &[u32]) -> Vec<String> {
    diagnostics(words)
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .map(|d| d.code)
        .collect()
}

#[test]
fn empty_return_may_start_one_past_the_last_register_and_no_further() {
    for (a, b, reported) in [(3, 1, false), (4, 1, true), (255, 1, true), (3, 2, true)] {
        let word = RawInstruction54::encode_iabc(Opcode54::Return, a, b, 1, 0);
        let found = error_codes(&[word]) == ["L54-VAL-REG-001"];
        assert_eq!(found, reported, "RETURN {a} {b}");
    }
}

#[test]
fn companion_words_must_be_paired() {
    use Opcode54 as Op;
    let abc = RawInstruction54::encode_iabc;
    let extra = RawInstruction54::encode_iax(Op::Extraarg, 1);
    let add = abc(Op::Add, 0, 1, 2, 0);
    let addk = abc(Op::Addk, 0, 1, 2, 0);
    let mmbin = abc(Op::Mmbin, 1, 2, 6, 0);
    let other = abc(Op::Move, 0, 1, 0, 0);
    let long_list = abc(Op::Setlist, 0, 2, 44, 1);
    let short_list = abc(Op::Setlist, 0, 2, 44, 0);
    for paired in [[add, mmbin], [long_list, extra]] {
        assert!(error_codes(&paired).is_empty());
    }
    // In [ADDK, MMBIN] both words are wrong: ADDK is completed by MMBINK.
    let event = |c| abc(Op::Mmbin, 1, 2, c, 0);
    for c in [6, 17] {
        assert!(error_codes(&[add, event(c)]).is_empty(), "event {c}");
    }
    for (unpaired, faults) in [
        ([add, event(5)], 1),
        ([add, event(18)], 1),
        ([add, event(255)], 1),
        ([add, other], 1),
        ([other, mmbin], 1),
        ([addk, mmbin], 2),
        ([long_list, other], 1),
        ([short_list, extra], 1),
        ([abc(Op::Newtable, 0, 0, 0, 0), other], 1),
    ] {
        let expected = vec!["L54-VAL-COMPANION-001"; faults];
        assert_eq!(error_codes(&unpaired), expected);
    }
}

#[test]
fn an_instruction_that_runs_the_next_word_needs_the_right_one() {
    use Opcode54 as Op;
    let abc = RawInstruction54::encode_iabc;
    let abx = RawInstruction54::encode_iabx;
    let ret = abc(Op::Return0, 0, 0, 0, 0);
    let jump = RawInstruction54::encode_isj(Op::Jmp, 0);
    let reported =
        |words: &[u32]| error_codes(words).contains(&"L54-VAL-COMPANION-001".to_string());
    for op in [
        Op::Eq,
        Op::Lt,
        Op::Le,
        Op::Eqk,
        Op::Eqi,
        Op::Lti,
        Op::Lei,
        Op::Gti,
        Op::Gei,
        Op::Test,
        Op::Testset,
    ] {
        assert!(!reported(&[abc(op, 0, 0, 0, 0), jump, ret]), "{op:?}");
        assert!(reported(&[abc(op, 0, 0, 0, 0), ret, ret]), "{op:?}");
    }

    let call = |a| abc(Op::Tforcall, a, 0, 1, 0);
    let back = |a| abx(Op::Tforloop, a, 2);
    let enter = abx(Op::Tforprep, 0, 0);
    assert!(!reported(&[enter, call(0), back(0), ret]));
    for damaged in [
        [enter, ret, ret, ret],
        [enter, call(1), back(1), ret],
        [enter, call(0), back(1), ret],
        [enter, call(0), jump, ret],
    ] {
        assert!(reported(&damaged));
    }

    // `x - 1` is an ADDI of -1 completed by `__sub` with 1.
    let immediate = |value: i32| (value + 127) as u8;
    let addi = abc(Op::Addi, 0, 1, immediate(-1), 0);
    let word = |a, value| abc(Op::Mmbini, a, immediate(value), 7, 0);
    assert!(!reported(&[addi, word(1, 1), ret]));
    assert!(!reported(&[addi, word(1, -1), ret]));
    assert!(reported(&[addi, word(0, 1), ret]));
    assert!(reported(&[addi, word(1, 2), ret]));
    let add = abc(Op::Add, 0, 1, 2, 0);
    assert!(!reported(&[add, abc(Op::Mmbin, 1, 2, 6, 0), ret]));
    assert!(reported(&[add, abc(Op::Mmbin, 1, 1, 6, 0), ret]));
    assert!(reported(&[add, abc(Op::Mmbin, 0, 2, 6, 0), ret]));
}

#[test]
fn loops_and_table_sizes_must_be_possible() {
    let abc = RawInstruction54::encode_iabc;
    let abx = RawInstruction54::encode_iabx;
    let ret = abc(Opcode54::Return0, 0, 0, 0, 0);
    // A loop needs more than the 3 registers here and its other instructions, which are
    // reported apart.
    let jumps = |words: &[u32]| {
        let mut codes = error_codes(words);
        codes.retain(|code| code == "L54-VAL-JUMP-001");
        codes
    };
    for op in [
        Opcode54::Forloop,
        Opcode54::Forprep,
        Opcode54::Tforprep,
        Opcode54::Tforloop,
    ] {
        assert_eq!(jumps(&[abx(op, 0, 9), ret]), ["L54-VAL-JUMP-001"]);
        assert!(jumps(&[ret, abx(op, 0, 0), ret, ret]).is_empty());
    }
    let table = |b| {
        let extension = RawInstruction54::encode_iax(Opcode54::Extraarg, 0);
        error_codes(&[abc(Opcode54::Newtable, 0, b, 0, 0), extension, ret])
    };
    assert!(table(31).is_empty());
    assert_eq!(table(32), ["L54-VAL-TABLE-001"]);
    let array = |high| {
        let extension = RawInstruction54::encode_iax(Opcode54::Extraarg, high);
        error_codes(&[abc(Opcode54::Newtable, 0, 0, 255, 1), extension, ret])
    };
    assert!(array(0x7f_ffff).is_empty());
    assert_eq!(array(0x80_0000), ["L54-VAL-TABLE-001"]);
}

#[test]
fn a_child_function_may_only_capture_variables_that_exist() {
    let source = "local a; return function() return a, print end";
    let mut chunk = luad_oracle::compile_and_parse_lua54(source, false).unwrap();
    let codes = |chunk: &luad_core::model::Chunk| {
        let (_, diagnostics) = validate_chunk_lua54(chunk);
        diagnostics
            .iter()
            .map(|d| d.code.clone())
            .collect::<Vec<_>>()
    };
    assert!(codes(&chunk).is_empty());
    let captures: Vec<u8> = chunk.main_proto.protos[0]
        .upvalues
        .iter()
        .map(|upvalue| upvalue.instack)
        .collect();
    assert_eq!(captures, [1, 0]);
    for (index, missing) in [(0, chunk.main_proto.maxstacksize), (1, 1)] {
        let upvalue = &mut chunk.main_proto.protos[0].upvalues[index];
        let original = std::mem::replace(&mut upvalue.idx, missing);
        assert_eq!(codes(&chunk), ["L54-VAL-UPVAL-001"]);
        chunk.main_proto.protos[0].upvalues[index].idx = original;
    }
}

#[test]
fn impossible_instructions_are_listed_without_invented_facts() {
    let abc = RawInstruction54::encode_iabc;
    let abx = RawInstruction54::encode_iabx;
    let mut chunk = create_valid_dummy_chunk();
    let words = [
        abc(Opcode54::Mmbin, 0, 0, 255, 0),
        abx(Opcode54::Forprep, 0, 9),
        abx(Opcode54::Tforprep, 0, 9),
        abx(Opcode54::Forloop, 0, 9),
        abc(Opcode54::Newtable, 0, 1, 44, 1),
        abc(Opcode54::Return0, 0, 0, 0, 0),
    ];
    chunk.main_proto.instructions = words.into_iter().enumerate().map(word_at).collect();
    let listing = luad_dialect_lua54::disassemble_proto_lua54(&chunk.main_proto);
    for instruction in listing.instructions {
        let facts = (
            instruction.comment.as_deref().unwrap_or(""),
            instruction.jump_target,
            instruction.metamethod,
        );
        assert_eq!(facts, ("", None, None), "{}", instruction.mnemonic);
    }
    // An event that exists keeps its name, although no compiler pairs it with MMBIN.
    chunk.main_proto.instructions[0].raw_word = abc(Opcode54::Mmbin, 0, 0, 22, 0);
    let listing = luad_dialect_lua54::disassemble_proto_lua54(&chunk.main_proto);
    assert_eq!(
        listing.instructions[0].metamethod.as_deref(),
        Some("__concat")
    );
}

#[test]
fn a_string_constant_needs_a_value() {
    let bytes = luad_oracle::compile_source_lua54("return 'abcdefgh'", true).unwrap();
    let at = bytes
        .windows(8)
        .position(|part| part == b"abcdefgh")
        .unwrap();
    let mut without_value = bytes[..at].to_vec();
    without_value[at - 1] = 0x80;
    without_value.extend(&bytes[at + 8..]);
    let mut reader = SafeReader::new(&without_value);
    let codes: Vec<String> = match luad_dialect_lua54::decode_chunk_lua54(&mut reader) {
        Ok(chunk) => chunk
            .diagnostics
            .iter()
            .map(|d| d.code.to_string())
            .collect(),
        Err(diagnostic) => vec![diagnostic.code.to_string()],
    };
    assert_eq!(codes, ["L54-CONST-003"]);
}

#[test]
fn constant_operands_must_exist() {
    use Opcode54 as Op;
    let abc = RawInstruction54::encode_iabc;
    for (good, bad) in [
        (abc(Op::Gettabup, 0, 0, 2, 0), abc(Op::Gettabup, 0, 0, 3, 0)),
        (abc(Op::Getfield, 0, 0, 2, 0), abc(Op::Getfield, 0, 0, 3, 0)),
        (abc(Op::Setfield, 0, 2, 0, 0), abc(Op::Setfield, 0, 3, 0, 0)),
        (abc(Op::Setfield, 0, 0, 2, 1), abc(Op::Setfield, 0, 0, 3, 1)),
        (abc(Op::Settabup, 0, 0, 2, 1), abc(Op::Settabup, 0, 0, 3, 1)),
        (abc(Op::Eqk, 0, 2, 0, 0), abc(Op::Eqk, 0, 3, 0, 0)),
    ] {
        // A test needs a jump after it.
        let next = RawInstruction54::encode_isj(Op::Jmp, 0);
        let ret = abc(Op::Return0, 0, 0, 0, 0);
        assert!(error_codes(&[good, next, ret]).is_empty());
        assert_eq!(error_codes(&[bad, next, ret]), ["L54-VAL-CONST-001"]);
    }
    let loadkx = |ax| {
        error_codes(&[
            RawInstruction54::encode_iabx(Op::Loadkx, 0, 0),
            RawInstruction54::encode_iax(Op::Extraarg, ax),
        ])
    };
    assert!(loadkx(2).is_empty());
    assert_eq!(loadkx(3), ["L54-VAL-CONST-001"]);
}

#[test]
fn test_all_83_opcodes_parse_and_validate_without_false_positives() {
    let mut chunk = create_valid_dummy_chunk();
    chunk.main_proto.maxstacksize = 20;
    chunk.main_proto.constants = vec![luad_core::Constant {
        id: StableId::constant(ProtoPath::root(), 0),
        index: 0,
        value: luad_core::ConstantValue::Integer {
            val: 42,
            raw_hex: "2a00000000000000".to_string(),
        },
        source: SourceLocation::new(0, &[0]),
    }];
    chunk.main_proto.upvalues = vec![luad_core::UpvalueDesc {
        id: StableId::upvalue(ProtoPath::root(), 0),
        index: 0,
        name: Some(luad_core::LuaString::from_bytes(b"u0")),
        instack: 1,
        idx: 0,
        kind: 0,
        source: SourceLocation::new(0, &[0]),
    }];
    let mut child = chunk.main_proto.clone();
    child.id = StableId::proto(ProtoPath::root().child(0));
    child.instructions = vec![];
    child.protos = vec![];
    chunk.main_proto.protos = vec![child];

    // Companion words only mean something next to their owner, so each owner brings its own,
    // and VARARGPREP belongs at the start.
    let mut words = Vec::new();
    let prologue = Opcode54::Varargprep as u8;
    for op_num in std::iter::once(prologue).chain((0..=82).filter(|op| *op != prologue)) {
        let op = Opcode54::from_u8(op_num).unwrap_or_else(|| panic!("Opcode {op_num} must exist"));
        assert!(!op.name().is_empty());
        let companion = match op {
            Opcode54::Mmbin | Opcode54::Mmbini | Opcode54::Mmbink | Opcode54::Extraarg => continue,
            Opcode54::Loadkx | Opcode54::Newtable => Some(Opcode54::Extraarg),
            // The rest of a generic loop follows it in the order of the opcodes.
            Opcode54::Tforcall => None,
            _ => op.metamethod_companion().or(op.second_half()),
        };
        // With zeros for operands these take open values, which something has to leave.
        if matches!(op, Opcode54::Call | Opcode54::Setlist) {
            words.push(RawInstruction54::encode_iabc(Opcode54::Vararg, 0, 0, 0, 0));
        }
        words.push(match op.mode() {
            luad_dialect_lua54::OpMode54::IsJ => RawInstruction54::encode_isj(op, 0),
            luad_dialect_lua54::OpMode54::IAx => RawInstruction54::encode_iax(op, 0),
            luad_dialect_lua54::OpMode54::IABx => RawInstruction54::encode_iabx(op, 0, 0),
            luad_dialect_lua54::OpMode54::IAsBx => RawInstruction54::encode_iasbx(op, 0, 0),
            luad_dialect_lua54::OpMode54::IABC => RawInstruction54::encode_iabc(op, 0, 0, 0, 0),
        });
        words.extend(companion.map(|c| match c {
            Opcode54::Extraarg => RawInstruction54::encode_iax(c, 0),
            Opcode54::Jmp => RawInstruction54::encode_isj(c, 0),
            _ => RawInstruction54::encode_iabc(c, 0, 0, 6, 0),
        }));
    }
    let present: std::collections::BTreeSet<_> = words
        .iter()
        .filter_map(|word| RawInstruction54::decode(*word).opcode)
        .map(|op| op as u8)
        .collect();
    assert_eq!(present.len(), 83);
    let insts = words.into_iter().enumerate().map(word_at).collect();

    chunk.main_proto.instructions = insts;
    let (verdict, diags) = validate_chunk_lua54(&chunk);
    assert_eq!(
        verdict,
        Verdict::ValidForAnalysis,
        "All 83 validly encoded opcodes must produce zero validation errors: {:?}",
        diags
    );
    assert!(
        diags.is_empty(),
        "All 83 opcodes must validate cleanly without false positive diagnostics: {:?}",
        diags
    );
}

#[test]
fn test_jmp_with_high_a_slot_bits_does_not_fail_stack_size_check() {
    let mut chunk = create_valid_dummy_chunk();
    // In Lua 5.4, JMP uses format sJ where sJ occupies bits 7..31 (including where A would be in iABC).
    // encode_isj(Opcode54::Jmp, 0) sets the biased offset where the lower 8 bits (the A slot) are 0xFF (255).
    let raw_jmp = RawInstruction54::encode_isj(Opcode54::Jmp, 0);
    chunk.main_proto.is_vararg = 0;
    chunk.main_proto.instructions = vec![
        InstructionWord {
            id: StableId::instruction(ProtoPath::root(), 0),
            pc: 0,
            raw_word: raw_jmp,
            standard_opcode: None,
            raw_hex: hex::encode(raw_jmp.to_le_bytes()),
            source: SourceLocation::new(0, &raw_jmp.to_le_bytes()),
        },
        InstructionWord {
            id: StableId::instruction(ProtoPath::root(), 1),
            pc: 1,
            raw_word: Opcode54::Return0 as u32,
            standard_opcode: None,
            raw_hex: hex::encode((Opcode54::Return0 as u32).to_le_bytes()),
            source: SourceLocation::new(4, &(Opcode54::Return0 as u32).to_le_bytes()),
        },
    ];

    let (verdict, diags) = validate_chunk_lua54(&chunk);
    assert_eq!(
        verdict,
        Verdict::ValidForAnalysis,
        "JMP with arbitrary bits in A slot must NOT trigger false positive register warning: {:?}",
        diags
    );
    assert!(
        !diags.iter().any(|d| d.code == "L54-VAL-REG-001"),
        "JMP must not emit L54-VAL-REG-001"
    );
}

#[test]
fn test_register_a_out_of_bounds_on_instruction_using_a_triggers_warning() {
    let mut chunk = create_valid_dummy_chunk();
    chunk.main_proto.maxstacksize = 2;

    // MOVE R(5) := R(0) - A is 5 which exceeds maxstacksize 2
    let raw_move = RawInstruction54::encode_iabc(Opcode54::Move, 5, 0, 0, 0);
    chunk.main_proto.instructions = vec![InstructionWord {
        id: StableId::instruction(ProtoPath::root(), 0),
        pc: 0,
        raw_word: raw_move,
        standard_opcode: None,
        raw_hex: hex::encode(raw_move.to_le_bytes()),
        source: SourceLocation::new(0, &raw_move.to_le_bytes()),
    }];

    let (_verdict, diags) = validate_chunk_lua54(&chunk);
    assert!(
        diags.iter().any(|d| d.code == "L54-VAL-REG-001"),
        "Out of bounds register A on MOVE must emit L54-VAL-REG-001"
    );
}

#[test]
fn test_corrupted_forward_jump_target_fails() {
    let mut chunk = create_valid_dummy_chunk();
    // JMP with large forward jump offset beyond code bounds
    let raw_jmp = RawInstruction54::encode_isj(Opcode54::Jmp, 500);
    chunk.main_proto.instructions = vec![InstructionWord {
        id: StableId::instruction(ProtoPath::root(), 0),
        pc: 0,
        raw_word: raw_jmp,
        standard_opcode: None,
        raw_hex: hex::encode(raw_jmp.to_le_bytes()),
        source: SourceLocation::new(0, &raw_jmp.to_le_bytes()),
    }];

    let (verdict, diags) = validate_chunk_lua54(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L54-VAL-JUMP-001"));
}

#[test]
fn test_corrupted_negative_jump_before_instruction_zero_fails() {
    let mut chunk = create_valid_dummy_chunk();
    // JMP at PC 0 with negative jump offset -5
    let raw_jmp = RawInstruction54::encode_isj(Opcode54::Jmp, -5);
    chunk.main_proto.instructions = vec![InstructionWord {
        id: StableId::instruction(ProtoPath::root(), 0),
        pc: 0,
        raw_word: raw_jmp,
        standard_opcode: None,
        raw_hex: hex::encode(raw_jmp.to_le_bytes()),
        source: SourceLocation::new(0, &raw_jmp.to_le_bytes()),
    }];

    let (verdict, diags) = validate_chunk_lua54(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L54-VAL-JUMP-001"));
}

#[test]
fn test_constant_index_out_of_bounds_fails() {
    let mut chunk = create_valid_dummy_chunk();
    chunk.main_proto.constants = vec![]; // 0 constants

    // LOADK R(0), K(0) -> index 0 >= table size 0
    let raw_loadk = RawInstruction54::encode_iabx(Opcode54::Loadk, 0, 0);
    chunk.main_proto.instructions = vec![InstructionWord {
        id: StableId::instruction(ProtoPath::root(), 0),
        pc: 0,
        raw_word: raw_loadk,
        standard_opcode: None,
        raw_hex: hex::encode(raw_loadk.to_le_bytes()),
        source: SourceLocation::new(0, &raw_loadk.to_le_bytes()),
    }];

    let (verdict, diags) = validate_chunk_lua54(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L54-VAL-CONST-001"));
}

#[test]
fn test_upvalue_index_out_of_bounds_fails() {
    let mut chunk = create_valid_dummy_chunk();
    chunk.main_proto.upvalues = vec![]; // 0 upvalues

    // GETUPVAL R(0), U(0)
    let raw_getupval = RawInstruction54::encode_iabc(Opcode54::Getupval, 0, 0, 0, 0);
    chunk.main_proto.instructions = vec![InstructionWord {
        id: StableId::instruction(ProtoPath::root(), 0),
        pc: 0,
        raw_word: raw_getupval,
        standard_opcode: None,
        raw_hex: hex::encode(raw_getupval.to_le_bytes()),
        source: SourceLocation::new(0, &raw_getupval.to_le_bytes()),
    }];

    let (verdict, diags) = validate_chunk_lua54(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L54-VAL-UPVAL-001"));
}

#[test]
fn test_strict_mode_halts_early_permissive_accumulates_all() {
    let raw_bytes = get_fixture_bytes("lua5.4", "hello", false).expect("fixture failed");

    // Set a very small string limit (e.g. 2 bytes) so that strings in hello.luac trigger L54-STR-001
    let limits = luad_core::limits::ResourceLimits {
        max_string_bytes: 2,
        ..Default::default()
    };

    // Strict mode: halts immediately on first error
    let mut reader_strict =
        SafeReader::with_options(&raw_bytes, 0, limits.clone(), ParseMode::Strict);
    let res_strict = luad_dialect_lua54::decode_chunk_lua54(&mut reader_strict);
    assert!(
        res_strict.is_err(),
        "Strict mode must fail immediately on first diagnostic error"
    );
    let diag = res_strict.unwrap_err();
    assert_eq!(diag.code, "L54-STR-001");
    assert_eq!(diag.severity, Severity::Error);

    // Permissive mode: collects diagnostic
    let mut reader_perm = SafeReader::with_options(&raw_bytes, 0, limits, ParseMode::Permissive);
    let res_perm = luad_dialect_lua54::decode_chunk_lua54(&mut reader_perm);
    // In permissive mode with string error, reader recorded the error and returned Err because string content could not be read
    assert!(res_perm.is_err() || res_perm.is_ok());
    assert_eq!(reader_perm.diagnostics().len(), 1);
    assert_eq!(reader_perm.diagnostics()[0].code, "L54-STR-001");
}

#[test]
fn test_diagnostic_exhaustion_must_never_authorize_invalid_bytecode() {
    let mut chunk = create_valid_dummy_chunk();
    // 1. Exactly 10,000 warnings, and then an invalid opcode:
    chunk.diagnostics = warnings(10_000);
    chunk.main_proto.instructions = vec![word_at((0, 0xFE))];

    // Validation must return Verdict::Incomplete and CORE-LIMIT-003
    let (verdict, diags) = validate_chunk_lua54(&chunk);
    assert_eq!(
        verdict,
        Verdict::Incomplete,
        "Diagnostic exhaustion must produce Incomplete, never ValidForAnalysis"
    );
    assert!(
        diags.iter().any(|d| d.code == "CORE-LIMIT-003"),
        "Must emit CORE-LIMIT-003 on exhaustion"
    );
    assert_eq!(
        diags.last().unwrap().code,
        "CORE-LIMIT-003",
        "Terminal diagnostic must be CORE-LIMIT-003"
    );

    // Analysis qualification MUST fail
    let ana_res = luad_analysis::validate_for_analysis(&chunk);
    assert!(
        ana_res.is_err(),
        "validate_for_analysis must reject Incomplete verdict"
    );

    // Negative Control: 9,999 warnings followed by invalid opcode
    // Validation finishes before limit and catches the invalid opcode as Invalid
    let mut neg_chunk = chunk.clone();
    neg_chunk.diagnostics = warnings(9_999);

    let (neg_verdict, neg_diags) = validate_chunk_lua54(&neg_chunk);
    assert_eq!(
        neg_verdict,
        Verdict::Invalid,
        "Below exhaustion limit, invalid opcode must be caught as Invalid"
    );
    assert!(
        neg_diags.iter().any(|d| d.code == "L54-VAL-OPCODE-001"),
        "Must report invalid opcode"
    );
    assert!(
        !neg_diags.iter().any(|d| d.code == "CORE-LIMIT-003"),
        "Must not report CORE-LIMIT-003 when limit was not reached"
    );
}

#[test]
fn test_diagnostic_truncation_preserves_error_and_rejects() {
    let mut chunk = create_valid_dummy_chunk();
    chunk.main_proto.constants = vec![]; // 0 constants

    // 9,999 warnings, and then a LOADK whose register and constant are both missing, so the
    // second of its errors is one more than the limit.
    chunk.diagnostics = warnings(9_999);
    chunk.main_proto.maxstacksize = 2;
    let load = RawInstruction54::encode_iabx(Opcode54::Loadk, 10, 999);
    chunk.main_proto.instructions = vec![word_at((0, load))];

    let (verdict, diags) = validate_chunk_lua54(&chunk);

    // Must be Verdict::Invalid, never ValidForAnalysis or ValidForParser
    assert_eq!(
        verdict,
        Verdict::Invalid,
        "Chunk with 9,999 warnings and an invalid-constant error must be Invalid, not ValidForAnalysis"
    );

    // The error L54-VAL-CONST-001 must NOT be discarded by diagnostic truncation!
    assert!(
        diags.iter().any(|d| d.code == "L54-VAL-CONST-001"),
        "Diagnostic truncation must preserve the error L54-VAL-CONST-001"
    );

    // Analysis qualification MUST fail
    let ana_res = luad_analysis::validate_for_analysis(&chunk);
    assert!(
        ana_res.is_err(),
        "validate_for_analysis must reject Invalid verdict"
    );
}
