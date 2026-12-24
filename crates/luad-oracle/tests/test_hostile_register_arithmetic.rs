//! Register-effect arithmetic in the semantic lifters must stay bounded when a chunk
//! encodes operands that no real Lua code generator would emit.
//!
//! Lua register indices are `u8`, and several effect ranges are derived as `A + n` or
//! `A + B - n`. A chunk decoded from hostile bytes can carry `A = 255`, so those
//! derivations must saturate rather than overflow. The chunk itself is still invalid;
//! the raw operands remain preserved beside the derived effects, and validation
//! reports the anomaly. Lifting must not panic on the way there.

use luad_analysis::{lift_proto_for_dialect, validate_for_analysis, ControlFlowGraph};
use luad_core::model::Prototype;
use luad_core::{Dialect, ParseMode, ResourceLimits, SafeReader};
use luad_dialect_lua51::{disassemble_proto_lua51, Lua51Dialect};
use luad_dialect_lua52::Lua52Dialect;
use luad_dialect_lua53::Lua53Dialect;
use luad_dialect_lua54::{disassemble_proto_lua54, Lua54Dialect};
use luad_dialect_lua55::Lua55Dialect;

/// Lua 5.1 word layout: OP[0..6) A[6..14) C[14..23) B[23..32).
fn word_51(op: u32, a: u32, b: u32, c: u32) -> u32 {
    (op & 0x3F) | ((a & 0xFF) << 6) | ((c & 0x1FF) << 14) | ((b & 0x1FF) << 23)
}

/// Lua 5.4 word layout: OP[0..7) A[7..15) k[15] B[16..24) C[24..32).
fn word_54(op: u32, a: u32, b: u32, c: u32, k: u32) -> u32 {
    (op & 0x7F) | ((a & 0xFF) << 7) | ((k & 1) << 15) | ((b & 0xFF) << 16) | ((c & 0xFF) << 24)
}

/// Replaces a decoded prototype's code with `words`, keeping every other field, so the
/// lifter runs against a real prototype rather than a hand-built one.
fn with_code(proto: &Prototype, words: &[u32]) -> Prototype {
    let template = proto
        .instructions
        .first()
        .expect("fixture prototype must carry at least one instruction")
        .clone();
    let mut hostile = proto.clone();
    hostile.instructions = words
        .iter()
        .enumerate()
        .map(|(pc, &raw_word)| {
            let mut inst = template.clone();
            inst.pc = pc;
            inst.raw_word = raw_word;
            inst.raw_hex = format!("{raw_word:08x}");
            inst
        })
        .collect();
    hostile.protos = Vec::new();
    hostile
}

#[test]
fn lua51_register_effects_saturate_on_maximal_operands() {
    let bytes = luad_oracle::load_precompiled_fixture("lua51", "control_flow", false)
        .expect("load maintained Lua 5.1 fixture");
    let mut reader =
        SafeReader::with_options(&bytes, 0, ResourceLimits::default(), ParseMode::Strict);
    let chunk = Lua51Dialect::default()
        .decode_chunk(&mut reader)
        .expect("maintained fixture must decode");

    // Sweep the whole Lua 5.1 opcode space with maximal operand fields so every
    // register-effect derivation is driven past the end of the register file.
    let words: Vec<u32> = (0..38).map(|op| word_51(op, 0xFF, 0x1FF, 0x1FF)).collect();
    let hostile = with_code(&chunk.main_proto, &words);

    let lifted = lift_proto_for_dialect("lua5.1", &hostile);
    assert_eq!(lifted.len(), words.len(), "every instruction must lift");
    let _ = ControlFlowGraph::build(&hostile, &lifted);
}

#[test]
fn lua54_register_effects_saturate_on_maximal_operands() {
    let bytes = luad_oracle::load_precompiled_fixture("lua54", "control_flow", false)
        .expect("load maintained Lua 5.4 fixture");
    let mut reader =
        SafeReader::with_options(&bytes, 0, ResourceLimits::default(), ParseMode::Strict);
    let chunk = Lua54Dialect
        .decode_chunk(&mut reader)
        .expect("maintained fixture must decode");

    let words: Vec<u32> = (0..83)
        .flat_map(|op| {
            [
                word_54(op, 0xFF, 0xFF, 0xFF, 0),
                word_54(op, 0xFF, 0xFF, 0xFF, 1),
            ]
        })
        .collect();
    let hostile = with_code(&chunk.main_proto, &words);

    let lifted = lift_proto_for_dialect("lua5.4", &hostile);
    assert_eq!(lifted.len(), words.len(), "every instruction must lift");
    let _ = ControlFlowGraph::build(&hostile, &lifted);
}

/// Every opcode number with every mix of smallest, small and largest operand fields, in a
/// function whose stack is as small, and as large, as the format allows. The sums that
/// describe a register span must hold in the lifter and in the validator's messages.
#[test]
fn every_lifter_and_validator_survives_extreme_operands() {
    let lua51 = Lua51Dialect::default();
    let profiles: [(&dyn Dialect, &str, u32); 5] = [
        (&lua51, "lua51", 6),
        (&Lua52Dialect, "lua52", 6),
        (&Lua53Dialect, "lua53", 6),
        (&Lua54Dialect, "lua54", 7),
        (&Lua55Dialect, "lua55", 7),
    ];
    for (dialect, folder, opcode_bits) in profiles {
        let profile = dialect.name();
        let bytes = luad_oracle::load_precompiled_fixture(folder, "control_flow", false)
            .expect("load maintained fixture");
        let mut reader =
            SafeReader::with_options(&bytes, 0, ResourceLimits::default(), ParseMode::Strict);
        let mut chunk = dialect
            .decode_chunk(&mut reader)
            .expect("maintained fixture must decode");

        // The bits above the opcode split into fields of 8 or 9 bits, so cutting them into
        // small pieces that are all zeros, all ones, or one reaches every field's extremes.
        let mut words = Vec::new();
        for opcode in 0..(1u32 << opcode_bits) {
            for a in [0, 1, 0x7F, 0xFF] {
                for rest in [
                    0, 1, 0x1FF, 0x3_FE00, 0x3_FFFF, 0x1_FFFF, 0x2_0000, 0x1_FF00, 0x1_FE00,
                    0x0_0101, 0x0_0202,
                ] {
                    words.push(opcode | (a << opcode_bits) | (rest << (opcode_bits + 8)));
                }
            }
        }

        for maxstacksize in [0, 2, 255] {
            // The validator stops after a fixed number of problems, so each word gets its
            // own function with a return after it.
            for &word in &words {
                let mut hostile = with_code(&chunk.main_proto, &[word, words[0]]);
                hostile.maxstacksize = maxstacksize;
                let lifted = lift_proto_for_dialect(profile, &hostile);
                assert_eq!(lifted.len(), 2, "{profile} {word:08x}");
                let _ = ControlFlowGraph::build(&hostile, &lifted);
                match profile {
                    "lua5.1" => drop(disassemble_proto_lua51(&hostile)),
                    "lua5.4" => drop(disassemble_proto_lua54(&hostile)),
                    _ => {}
                }
                chunk.main_proto = hostile;
                let _ = validate_for_analysis(&chunk);
            }
        }
    }
}

/// A range ends at its true last register, or at 255 when a damaged file goes past it. B and
/// C hold 9 bits in Lua 5.2 and 5.3, so their full value counts.
#[test]
fn register_ranges_end_where_the_operands_say() {
    use luad_core::ir::{EffectTarget, SemanticInstruction};
    use luad_dialect_lua52::Opcode52 as Op52;
    use luad_dialect_lua53::Opcode53 as Op53;
    use luad_dialect_lua55::Opcode55 as Op55;

    let lift = |profile: &str, folder: &str, dialect: &dyn Dialect, word: u32| {
        let bytes = luad_oracle::load_precompiled_fixture(folder, "control_flow", false)
            .expect("load maintained fixture");
        let mut reader =
            SafeReader::with_options(&bytes, 0, ResourceLimits::default(), ParseMode::Strict);
        let chunk = dialect.decode_chunk(&mut reader).expect("fixture decodes");
        lift_proto_for_dialect(profile, &with_code(&chunk.main_proto, &[word])).remove(0)
    };
    let ranges = |instruction: &SemanticInstruction| -> Vec<(u8, u8)> {
        let effects = instruction.reads.iter().chain(&instruction.writes);
        effects
            .filter_map(|effect| match effect {
                EffectTarget::RegisterRange { start, end } => Some((*start, *end)),
                _ => None,
            })
            .collect()
    };

    // Opcodes in 5.2 and 5.3, then A, B, C and the ranges read and written.
    type Case = (Op52, Op53, u32, u32, u32, &'static [(u8, u8)]);
    let cases: [Case; 17] = [
        (Op52::LoadNil, Op53::LoadNil, 3, 2, 0, &[(3, 5)]),
        (Op52::LoadNil, Op53::LoadNil, 0, 256, 0, &[(0, 255)]),
        (Op52::Return, Op53::Return, 3, 3, 0, &[(3, 4)]),
        (Op52::Return, Op53::Return, 254, 2, 0, &[(254, 254)]),
        (Op52::Return, Op53::Return, 255, 2, 0, &[(255, 255)]),
        (Op52::Return, Op53::Return, 0, 257, 0, &[(0, 255)]),
        (Op52::Call, Op53::Call, 1, 3, 3, &[(2, 3), (1, 2)]),
        (Op52::Call, Op53::Call, 1, 256, 1, &[(2, 255)]),
        (Op52::Call, Op53::Call, 254, 2, 2, &[(255, 255), (254, 254)]),
        (Op52::TailCall, Op53::TailCall, 1, 3, 0, &[(2, 3)]),
        (Op52::TailCall, Op53::TailCall, 254, 2, 0, &[(255, 255)]),
        (Op52::VarArg, Op53::VarArg, 3, 3, 0, &[(3, 4)]),
        (Op52::VarArg, Op53::VarArg, 254, 2, 0, &[(254, 254)]),
        (Op52::SetList, Op53::SetList, 3, 2, 1, &[(4, 5)]),
        (Op52::SetList, Op53::SetList, 1, 256, 1, &[(2, 255)]),
        (Op52::TForCall, Op53::TForCall, 3, 0, 2, &[(3, 5), (6, 7)]),
        (
            Op52::TForCall,
            Op53::TForCall,
            1,
            0,
            256,
            &[(1, 3), (4, 255)],
        ),
    ];
    for (op52, op53, a, b, c, expected) in cases {
        let name = format!("{op52:?} A={a} B={b} C={c}");
        let lifted = lift(
            "lua5.2",
            "lua52",
            &Lua52Dialect,
            word_51(op52 as u32, a, b, c),
        );
        assert_eq!(ranges(&lifted), expected, "5.2 {name}");
        let lifted = lift(
            "lua5.3",
            "lua53",
            &Lua53Dialect,
            word_51(op53 as u32, a, b, c),
        );
        assert_eq!(ranges(&lifted), expected, "5.3 {name}");
    }

    for (op, a, b, expected) in [
        (Op55::Loadnil, 3, 2, (3, 5)),
        (Op55::Loadnil, 254, 3, (254, 255)),
        (Op55::Concat, 3, 2, (3, 4)),
        (Op55::Concat, 254, 2, (254, 255)),
        (Op55::Concat, 255, 1, (255, 255)),
    ] {
        let lifted = lift(
            "lua5.5",
            "lua55",
            &Lua55Dialect,
            word_54(op as u32, a, b, 0, 0),
        );
        assert_eq!(ranges(&lifted), [expected], "5.5 {op:?} A={a} B={b}");
    }
}
