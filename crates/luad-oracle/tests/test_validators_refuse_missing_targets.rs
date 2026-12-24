//! Validation must refuse an instruction that uses something its function doesn't have.

use std::collections::BTreeMap;

use luad_core::diagnostic::{Diagnostic, Severity, Verdict};
use luad_core::ir::{EffectTarget, SemanticInstruction};
use luad_core::model::{Chunk, InstructionWord, Prototype};

/// Compiles on every version, and uses most instructions that name several registers.
const SOURCE: &str = r"
local a, b, c = ...
local t = {1, 2, 3, x = a, f(b)}
for i = 1, 10, c do t[i] = a .. i .. b end
for k, v, w in pairs(t) do f(k, v, w) end
local function g(...) local d, e = ... return d, e, ... end
local s = {...}
if a == b or a < b and not c then a, b = g(a, b, c) end
t.x.y = t:m(a, #t, -b)
do local z = a function h() z = z + 1 return z end end
return g(t, ...)
";

type Validate = fn(&Chunk) -> (Verdict, Vec<Diagnostic>);
type Lift = fn(&Prototype) -> Vec<SemanticInstruction>;

fn highest_register(inst: &SemanticInstruction) -> Option<usize> {
    let targets = inst.reads.iter().chain(&inst.writes);
    let registers = targets.filter_map(|target| match target {
        EffectTarget::Register { index } => Some(usize::from(*index)),
        EffectTarget::RegisterRange { start, end } => Some(usize::from(*start.max(end))),
        _ => None,
    });
    registers.max()
}

fn at<'a>(proto: &'a mut Prototype, path: &[usize]) -> &'a mut Prototype {
    path.iter()
        .fold(proto, |proto, child| &mut proto.protos[*child])
}

/// Changes the operands of one instruction at a time, and sizes the frame around the registers
/// it then uses. Returns, by opcode, an example of each instruction that is accepted with a
/// frame one register too small, or refused with one that is large enough.
fn wrong_limits(
    mut chunk: Chunk,
    opcode_bits: u32,
    validate: Validate,
    lift: Lift,
) -> BTreeMap<String, String> {
    // Small values of A, B, C and k.
    let operand_bits = match opcode_bits {
        6 => 0x001e_0f0f,
        _ => 0x001e_1f0f,
    };
    let mut wrong = BTreeMap::new();
    let mut random = 0x2545_f491_u32;
    for path in [vec![], vec![0], vec![1]] {
        for pc in 0..at(&mut chunk.main_proto, &path).instructions.len() {
            let original = at(&mut chunk.main_proto, &path).instructions[pc].raw_word;
            for round in 0..60 {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                let opcode = original & ((1 << opcode_bits) - 1);
                let word = match round {
                    0 => original,
                    _ => opcode | (random & operand_bits) << opcode_bits,
                };
                let proto = at(&mut chunk.main_proto, &path);
                proto.instructions[pc].raw_word = word;
                let inst = lift(proto).into_iter().find(|inst| inst.pc == pc);
                let Some(inst) = inst else { continue };
                let Some(last) = highest_register(&inst).filter(|last| *last < 200) else {
                    continue;
                };
                // Lua 5.5 effects still leave out some registers. Other versions leave out only
                // the scratch registers of a loop call.
                let enough = (chunk.dialect != "lua5.5").then_some((last + 7, true));
                for (frame, fits) in std::iter::once((last, false)).chain(enough) {
                    at(&mut chunk.main_proto, &path).maxstacksize = frame as u8;
                    let refused = validate(&chunk).1.iter().any(|diagnostic| {
                        diagnostic.severity == Severity::Error
                            && diagnostic.message.contains("maxstacksize")
                            && diagnostic.target == inst.id
                    });
                    if refused == fits {
                        let what = format!("frame {frame}, word {word:#010x}, {:?}", inst.operands);
                        wrong.entry(inst.mnemonic.clone()).or_insert(what);
                    }
                }
            }
            at(&mut chunk.main_proto, &path).instructions[pc].raw_word = original;
        }
    }
    wrong
}

/// Changes one instruction at a time, and lists those that are accepted although they name a
/// constant, upvalue, child function or destination that doesn't exist.
fn accepted_without_target(
    mut chunk: Chunk,
    opcode_bits: u32,
    validate: Validate,
    lift: Lift,
) -> BTreeMap<String, String> {
    let mut wrong = BTreeMap::new();
    let mut random = 0x2545_f491_u32;
    let mut accepted = 0;
    for path in [vec![], vec![0], vec![1]] {
        at(&mut chunk.main_proto, &path).maxstacksize = 250;
        for pc in 0..at(&mut chunk.main_proto, &path).instructions.len() {
            let InstructionWord {
                raw_word: original,
                id,
                ..
            } = at(&mut chunk.main_proto, &path).instructions[pc].clone();
            for round in 0..200 {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                let opcode = original & ((1 << opcode_bits) - 1);
                // Large and small values, and jumps a little forward or back.
                let fields = match round % 4 {
                    0 => random & 0x001e_1f0f,
                    1 => random & 0x0183_c10f,
                    2 => (original >> opcode_bits).wrapping_add((random % 64) << 8),
                    _ => (original >> opcode_bits).wrapping_sub((random % 64) << 8),
                };
                let proto = at(&mut chunk.main_proto, &path);
                proto.instructions[pc].raw_word = opcode | fields << opcode_bits;
                let refused = |chunk: &Chunk| {
                    let found = validate(chunk).1;
                    found
                        .iter()
                        .any(|d| d.severity == Severity::Error && d.target == id)
                };
                if refused(&chunk) {
                    continue;
                }
                let proto = at(&mut chunk.main_proto, &path);
                let inst = lift(proto).into_iter().find(|inst| inst.pc == pc);
                let Some(inst) = inst else { continue };
                accepted += 1;
                let missing = |target: &EffectTarget| match target {
                    EffectTarget::Constant { index } => *index >= proto.constants.len(),
                    EffectTarget::Upvalue { index, .. } => {
                        usize::from(*index) >= proto.upvalues.len()
                    }
                    EffectTarget::Prototype { index, .. } => *index >= proto.protos.len(),
                    EffectTarget::JumpTarget { pc } => *pc >= proto.instructions.len(),
                    _ => false,
                };
                let jumps_out =
                    |pc: Option<usize>| pc.is_some_and(|pc| pc >= proto.instructions.len());
                if inst.reads.iter().chain(&inst.writes).any(missing) || jumps_out(inst.jump_target)
                {
                    let what = format!("{:#010x} {:?}", inst.raw_word, inst.operands);
                    wrong.entry(inst.mnemonic.clone()).or_insert(what);
                }
            }
            at(&mut chunk.main_proto, &path).instructions[pc].raw_word = original;
        }
    }
    assert!(accepted > 1000, "only {accepted} changes were accepted");
    wrong
}

fn check(chunk: Chunk, opcode_bits: u32, validate: Validate, lift: Lift) {
    assert_ne!(validate(&chunk).0, Verdict::Invalid);
    let wrong = accepted_without_target(chunk.clone(), opcode_bits, validate, lift);
    assert!(wrong.is_empty(), "{wrong:#?}");
    let wrong = wrong_limits(chunk, opcode_bits, validate, lift);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn lua51() {
    let chunk = luad_oracle::compile_and_parse_lua51(SOURCE, true).expect("compile");
    check(
        chunk,
        6,
        luad_dialect_lua51::validate_chunk_lua51,
        luad_dialect_lua51::lift_proto_lua51,
    );
}

#[test]
fn lua52() {
    let chunk = luad_oracle::compile_and_parse_lua52(SOURCE, true).expect("compile");
    check(
        chunk,
        6,
        luad_dialect_lua52::validate_chunk_lua52,
        luad_dialect_lua52::lift_proto_lua52,
    );
}

#[test]
fn lua53() {
    let chunk = luad_oracle::compile_and_parse_lua53(SOURCE, true).expect("compile");
    check(
        chunk,
        6,
        luad_dialect_lua53::validate_chunk_lua53,
        luad_dialect_lua53::lift_proto_lua53,
    );
}

#[test]
fn lua54() {
    let chunk = luad_oracle::compile_and_parse_lua54(SOURCE, true).expect("compile");
    check(
        chunk,
        7,
        luad_dialect_lua54::validate_chunk_lua54,
        luad_dialect_lua54::lift_proto_lua54,
    );
}

#[test]
fn lua55() {
    let bytes = luad_oracle::compile_source_lua55(SOURCE, true).expect("compile");
    let mut reader = luad_core::reader::SafeReader::new(&bytes);
    let chunk = luad_dialect_lua55::decode_chunk_lua55(&mut reader).expect("decode");
    check(
        chunk,
        7,
        luad_dialect_lua55::validate_chunk_lua55,
        luad_dialect_lua55::lift_proto_lua55,
    );
}
