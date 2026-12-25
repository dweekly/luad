//! Validator bounds and operand validation tests for Lua 5.5.

use luad_core::diagnostic::{Severity, Verdict};
use luad_core::id::{ProtoPath, StableId};
use luad_core::model::InstructionWord;
use luad_core::provenance::SourceLocation;
use luad_core::reader::SafeReader;
use luad_dialect_lua55::{validate_chunk_lua55, Opcode55, RawInstruction55};
use luad_oracle::get_fixture_bytes;

fn create_valid_chunk_55() -> luad_core::model::Chunk {
    let raw_bytes = get_fixture_bytes("lua5.5", "hello", false).expect("fixture failed");
    let mut reader = SafeReader::new(&raw_bytes);
    luad_dialect_lua55::decode_chunk_lua55(&mut reader).expect("clean decode")
}

fn make_inst(pc: usize, raw_word: u32) -> InstructionWord {
    InstructionWord {
        id: StableId::instruction(ProtoPath::root(), pc),
        pc,
        raw_word,
        standard_opcode: None,
        raw_hex: hex::encode(raw_word.to_le_bytes()),
        source: SourceLocation::new(pc * 4, &raw_word.to_le_bytes()),
    }
}

#[test]
fn test_lua55_clean_fixture_validates_as_valid_for_parser() {
    let chunk = create_valid_chunk_55();
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::ValidForParser);
    assert!(
        !diags.iter().any(|d| d.severity == Severity::Error),
        "Clean Lua 5.5 fixture must have no error diagnostics: {diags:?}"
    );
}

#[test]
fn test_lua55_accepts_the_largest_frame() {
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.maxstacksize = 255;
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::ValidForParser);
    assert!(diags.is_empty(), "{diags:?}");
}

#[test]
fn test_lua55_invalid_opcode() {
    let mut chunk = create_valid_chunk_55();
    let bad_word = 85; // opcode 85 exceeds 84
    chunk.main_proto.instructions = vec![make_inst(0, bad_word)];
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L55-OP-001"));
}

#[test]
fn test_lua55_companion_pairing() {
    // 1. LOADKX without EXTRAARG
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.maxstacksize = 10;
    let loadkx = RawInstruction55::encode_iabx(Opcode55::Loadkx, 0, 0);
    let ret = RawInstruction55::encode_iabc(Opcode55::Return0, 0, 0, 0, 0);
    chunk.main_proto.instructions = vec![make_inst(0, loadkx), make_inst(1, ret)];
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L55-COMPANION-001"));

    // 2. Standalone EXTRAARG without LOADKX
    let mut chunk2 = create_valid_chunk_55();
    chunk2.main_proto.maxstacksize = 10;
    let extra = RawInstruction55::encode_iax(Opcode55::Extraarg, 0);
    chunk2.main_proto.instructions = vec![make_inst(0, extra), make_inst(1, ret)];
    let (verdict2, diags2) = validate_chunk_lua55(&chunk2);
    assert_eq!(verdict2, Verdict::Invalid);
    assert!(diags2.iter().any(|d| d.code == "L55-COMPANION-001"));
}

#[test]
fn test_lua55_register_a_bounds() {
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.maxstacksize = 5;
    // MOVE R(5), R(0) exceeds maxstacksize 5
    let move_inst = RawInstruction55::encode_iabc(Opcode55::Move, 5, 0, 0, 0);
    chunk.main_proto.instructions = vec![make_inst(0, move_inst)];
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L55-REG-001"));
}

#[test]
fn test_lua55_register_b_bounds() {
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.maxstacksize = 5;
    // MOVE R(0), R(5) exceeds maxstacksize 5
    let move_inst = RawInstruction55::encode_iabc(Opcode55::Move, 0, 5, 0, 0);
    chunk.main_proto.instructions = vec![make_inst(0, move_inst)];
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L55-REG-002"));
}

#[test]
fn test_lua55_register_c_bounds() {
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.maxstacksize = 5;
    // ADD R(0), R(1), R(5) exceeds maxstacksize 5
    let add_inst = RawInstruction55::encode_iabc(Opcode55::Add, 0, 1, 5, 0);
    chunk.main_proto.instructions = vec![make_inst(0, add_inst)];
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L55-REG-003"));
}

#[test]
fn test_lua55_constant_bounds() {
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.maxstacksize = 10;
    chunk.main_proto.constants = vec![]; // 0 constants
                                         // LOADK R(0), K(0) when table size is 0
    let loadk = RawInstruction55::encode_iabx(Opcode55::Loadk, 0, 0);
    chunk.main_proto.instructions = vec![make_inst(0, loadk)];
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L55-CONST-002"));

    // ADDK with C constant index 5
    let mut chunk2 = create_valid_chunk_55();
    chunk2.main_proto.maxstacksize = 10;
    chunk2.main_proto.constants = vec![];
    let addk = RawInstruction55::encode_iabc(Opcode55::Addk, 0, 0, 5, 0);
    chunk2.main_proto.instructions = vec![make_inst(0, addk)];
    let (verdict2, diags2) = validate_chunk_lua55(&chunk2);
    assert_eq!(verdict2, Verdict::Invalid);
    assert!(diags2.iter().any(|d| d.code == "L55-CONST-002"));
}

#[test]
fn test_lua55_upvalue_bounds() {
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.maxstacksize = 10;
    chunk.main_proto.upvalues = vec![]; // 0 upvalues
    let getupval = RawInstruction55::encode_iabc(Opcode55::Getupval, 0, 0, 0, 0);
    chunk.main_proto.instructions = vec![make_inst(0, getupval)];
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L55-UPVAL-002"));

    // SETTABUP with A=0 (upvalue 0) when upvalues is empty
    let settabup = RawInstruction55::encode_iabc(Opcode55::Settabup, 0, 0, 0, 0);
    chunk.main_proto.instructions = vec![make_inst(0, settabup)];
    let (verdict2, diags2) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict2, Verdict::Invalid);
    assert!(diags2.iter().any(|d| d.code == "L55-UPVAL-002"));
}

#[test]
fn test_lua55_proto_bounds() {
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.maxstacksize = 10;
    chunk.main_proto.protos = vec![]; // 0 protos
    let closure = RawInstruction55::encode_iabx(Opcode55::Closure, 0, 0);
    chunk.main_proto.instructions = vec![make_inst(0, closure)];
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L55-PROTO-002"));
}

#[test]
fn test_lua55_jump_bounds() {
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.maxstacksize = 10;
    // JMP with offset +10 when total instructions is 1
    let jmp = RawInstruction55::encode_isj(Opcode55::Jmp, 10);
    chunk.main_proto.instructions = vec![make_inst(0, jmp)];
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L55-JMP-001"));
}

#[test]
fn test_lua55_register_spans() {
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.maxstacksize = 5;
    // LOADNIL A=3, B=2 -> sets R(3)..R(5), exceeds maxstacksize 5
    let loadnil = RawInstruction55::encode_iabc(Opcode55::Loadnil, 3, 2, 0, 0);
    chunk.main_proto.instructions = vec![make_inst(0, loadnil)];
    let (verdict, diags) = validate_chunk_lua55(&chunk);
    assert_eq!(verdict, Verdict::Invalid);
    assert!(diags.iter().any(|d| d.code == "L55-REG-SPAN-001"));

    // FORLOOP with A=3 (span R(3)..R(6)) exceeds maxstacksize 5
    let mut chunk2 = create_valid_chunk_55();
    chunk2.main_proto.maxstacksize = 5;
    let forloop = RawInstruction55::encode_iabx(Opcode55::Forloop, 3, 0);
    chunk2.main_proto.instructions = vec![make_inst(0, forloop)];
    let (verdict2, diags2) = validate_chunk_lua55(&chunk2);
    assert_eq!(verdict2, Verdict::Invalid);
    assert!(diags2.iter().any(|d| d.code == "L55-REG-SPAN-001"));
}

#[test]
fn limits_at_the_end_of_the_stack_are_exact() {
    let has = |raw_word: u32, code: &str| {
        let mut chunk = create_valid_chunk_55();
        chunk.main_proto.maxstacksize = 6;
        chunk.main_proto.instructions = vec![make_inst(0, raw_word)];
        let (_, diags) = validate_chunk_lua55(&chunk);
        diags.iter().any(|d| d.code == code)
    };

    // An empty RETURN may name the first register past the stack, and no other.
    let ret = |a, b| RawInstruction55::encode_iabc(Opcode55::Return, a, b, 1, 0);
    assert!(!has(ret(6, 1), "L55-REG-001"));
    for (a, b) in [(7, 1), (255, 1), (6, 2)] {
        assert!(has(ret(a, b), "L55-REG-001"), "RETURN {a} {b}");
    }

    // TFORCALL needs A+5 for the call, and A+2+C once that is further.
    let call = |a, c| RawInstruction55::encode_iabc(Opcode55::Tforcall, a, 0, c, 0);
    for (a, c, over) in [(0, 1, false), (1, 1, true), (0, 3, false), (0, 4, true)] {
        assert_eq!(
            has(call(a, c), "L55-REG-SPAN-001"),
            over,
            "TFORCALL {a} {c}"
        );
    }
}

/// Error codes for `code`, run in a function with one constant, ten registers and no `...`.
fn codes_for(code: &[u32]) -> Vec<String> {
    let mut chunk = create_valid_chunk_55();
    chunk.main_proto.is_vararg = 0;
    chunk.main_proto.maxstacksize = 10;
    chunk.main_proto.constants.truncate(1);
    chunk.main_proto.protos.clear();
    let ret = RawInstruction55::encode_iabc(Opcode55::Return0, 0, 0, 0, 0);
    chunk.main_proto.instructions = code
        .iter()
        .chain(&[ret])
        .enumerate()
        .map(|(pc, word)| make_inst(pc, *word))
        .collect();
    let (_, diagnostics) = validate_chunk_lua55(&chunk);
    diagnostics
        .into_iter()
        .map(|d| d.code.to_string())
        .collect()
}

#[test]
fn test_lua55_arithmetic_needs_its_own_metamethod_word() {
    let iabc = RawInstruction55::encode_iabc;
    let (add, addk) = (
        iabc(Opcode55::Add, 0, 1, 2, 0),
        iabc(Opcode55::Addk, 0, 1, 0, 0),
    );
    let (mmbin, mmbink) = (
        iabc(Opcode55::Mmbin, 1, 2, 6, 0),
        iabc(Opcode55::Mmbink, 1, 0, 6, 0),
    );
    assert!(codes_for(&[add, mmbin, addk, mmbink]).is_empty());
    for damaged in [
        vec![add],
        vec![mmbin],
        vec![add, mmbink],
        // Event 5 is `__eq`, which arithmetic never falls back to.
        vec![add, iabc(Opcode55::Mmbin, 1, 2, 5, 0)],
    ] {
        assert!(codes_for(&damaged).contains(&"L55-COMPANION-001".to_string()));
    }
}

#[test]
fn an_instruction_that_runs_the_next_word_needs_the_right_one() {
    use Opcode55 as Op;
    let abc = RawInstruction55::encode_iabc;
    let abx = RawInstruction55::encode_iabx;
    let ret = abc(Op::Return0, 0, 0, 0, 0);
    let jump = RawInstruction55::encode_isj(Op::Jmp, 0);
    let reported = |words: &[u32]| codes_for(words).contains(&"L55-COMPANION-001".to_string());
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
fn test_lua55_table_instructions_need_the_extension_they_declare() {
    let extra = RawInstruction55::encode_iax(Opcode55::Extraarg, 1);
    let table = |vb, k| RawInstruction55::encode_ivabc(Opcode55::Newtable, 0, vb, 0, k);
    let list = |k| RawInstruction55::encode_ivabc(Opcode55::Setlist, 0, 1, 0, k);
    assert!(codes_for(&[table(31, 1), extra, list(1), extra, list(0)]).is_empty());
    for damaged in [vec![table(0, 0)], vec![list(1)], vec![list(0), extra]] {
        assert!(codes_for(&damaged).contains(&"L55-COMPANION-001".to_string()));
    }
    let most = RawInstruction55::encode_iax(Opcode55::Extraarg, (1 << 21) + 1);
    for too_large in [[table(32, 0), extra], [table(0, 1), most]] {
        assert_eq!(codes_for(&too_large), ["L55-TABLE-001"]);
    }
}

#[test]
fn test_lua55_stored_constant_must_exist() {
    for op in [Opcode55::Setfield, Opcode55::Settabup, Opcode55::Seti] {
        let store = |c, k| RawInstruction55::encode_iabc(op, 0, 0, c, k);
        assert!(codes_for(&[store(0, 1), store(1, 0)]).is_empty(), "{op:?}");
        assert_eq!(codes_for(&[store(1, 1)]), ["L55-CONST-002"], "{op:?}");
    }
}

#[test]
fn test_lua55_captured_variable_must_exist() {
    let mut chunk = create_valid_chunk_55();
    let mut child = chunk.main_proto.clone();
    child.upvalues[0].instack = 1;
    child.upvalues[0].idx = 2;
    chunk.main_proto.maxstacksize = 2;
    chunk.main_proto.protos = vec![child];
    let closure = RawInstruction55::encode_iabx(Opcode55::Closure, 0, 0);
    let ret = RawInstruction55::encode_iabc(Opcode55::Return0, 0, 0, 0, 0);
    chunk.main_proto.instructions = vec![make_inst(0, closure), make_inst(1, ret)];
    let has_fault = |chunk: &luad_core::model::Chunk| {
        let (_, diagnostics) = validate_chunk_lua55(chunk);
        diagnostics.iter().any(|d| d.code == "L55-UPVAL-002")
    };
    assert!(has_fault(&chunk));
    chunk.main_proto.protos[0].upvalues[0].idx = 1;
    assert!(!has_fault(&chunk));
}

#[test]
fn test_string_constant_without_a_value_is_refused() {
    // The length bytes of the constant "print" in each version's `hello` fixture, and the
    // bytes that say "no value" in their place.
    let cases: [(&str, &[u8], &[u8], &str); 3] = [
        (
            "lua5.2",
            b"\x04\x06\0\0\0\0\0\0\0print\0",
            b"\x04\0\0\0\0\0\0\0\0",
            "L52-CONST-004",
        ),
        ("lua5.3", b"\x04\x06print", b"\x04\0", "L53-CONST-004"),
        ("lua5.5", b"\x04\x06print\0", b"\x04\0\0", "L55-CONST-004"),
    ];
    for (dialect, stored, without_value, code) in cases {
        let bytes = get_fixture_bytes(dialect, "hello", false).expect("fixture");
        let at = bytes
            .windows(stored.len())
            .position(|window| window == stored)
            .unwrap_or_else(|| panic!("{dialect} fixture holds the constant"));
        let damaged = [&bytes[..at], without_value, &bytes[at + stored.len()..]].concat();
        let mut reader = SafeReader::new(&damaged);
        let result = match dialect {
            "lua5.2" => luad_dialect_lua52::decode_chunk_lua52(&mut reader),
            "lua5.3" => luad_dialect_lua53::decode_chunk_lua53(&mut reader),
            _ => luad_dialect_lua55::decode_chunk_lua55(&mut reader),
        };
        assert_eq!(result.expect_err("refused").code, code);
    }
}

#[test]
fn setlist_and_vararg_must_fit_the_frame() {
    let source = "local a, b = ... ; local t = {a, b, a} ; for k, v in pairs(t) do f(k, v) end";
    let bytes = luad_oracle::compile_source_lua55(source, true).expect("compile");
    let decode = || {
        let mut reader = SafeReader::new(&bytes);
        luad_dialect_lua55::decode_chunk_lua55(&mut reader).expect("decode")
    };
    assert_ne!(validate_chunk_lua55(&decode()).0, Verdict::Invalid);
    // A + number of values for SETLIST, A + C - 2 for VARARG, A + 3 for the loop's fourth register.
    let last_register = |raw: &RawInstruction55| match raw.opcode? {
        Opcode55::Setlist => Some(raw.a + raw.vb),
        Opcode55::Vararg => Some(raw.a + raw.c - 2),
        Opcode55::Tforprep | Opcode55::Tforloop => Some(raw.a + 3),
        _ => None,
    };
    let mut checked = 0;
    for word in &decode().main_proto.instructions {
        let raw = RawInstruction55::decode(word.raw_word);
        let Some(last) = last_register(&raw) else {
            continue;
        };
        for (frame, refused) in [(last, true), (last + 1, false)] {
            let mut chunk = decode();
            chunk.main_proto.maxstacksize = frame;
            let (_, diags) = validate_chunk_lua55(&chunk);
            let found = diags
                .iter()
                .any(|d| d.code == "L55-REG-SPAN-001" && d.target == word.id);
            assert_eq!(found, refused, "{:?} with frame {frame}", raw.opcode);
        }
        checked += 1;
    }
    assert_eq!(checked, 4);
}
