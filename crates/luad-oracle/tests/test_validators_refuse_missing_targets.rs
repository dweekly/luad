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

fn first_register(inst: &SemanticInstruction) -> usize {
    let targets = inst.reads.iter().filter_map(|target| match target {
        EffectTarget::Register { index } => Some(usize::from(*index)),
        EffectTarget::RegisterRange { start, .. } => Some(usize::from(*start)),
        _ => None,
    });
    targets.min().unwrap_or(0)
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
                // Effects leave out the scratch registers of a loop call, and some others on
                // Lua 5.5.
                let last_used = match inst.mnemonic.as_str() {
                    // Lua 5.1's own loader asks for the loop variable's register here too.
                    "FORPREP" if chunk.dialect == "lua5.1" => last.max(first_register(&inst) + 3),
                    "TFORCALL" if chunk.dialect == "lua5.4" => last.max(first_register(&inst) + 6),
                    "TFORCALL" => last.max(first_register(&inst) + 5),
                    _ => last,
                };
                let enough = (chunk.dialect != "lua5.5").then_some((last_used + 1, true));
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

type Check = (&'static str, fn(&str) -> Chunk, Validate);

/// Every version, with its compiler and its validation.
const CHECKS: [Check; 5] = [
    (
        "5.1",
        |source| luad_oracle::compile_and_parse_lua51(source, true).expect("compile"),
        |chunk| luad_dialect_lua51::validate_chunk_lua51(chunk),
    ),
    (
        "5.2",
        |source| luad_oracle::compile_and_parse_lua52(source, true).expect("compile"),
        |chunk| luad_dialect_lua52::validate_chunk_lua52(chunk),
    ),
    (
        "5.3",
        |source| luad_oracle::compile_and_parse_lua53(source, true).expect("compile"),
        |chunk| luad_dialect_lua53::validate_chunk_lua53(chunk),
    ),
    (
        "5.4",
        |source| luad_oracle::compile_and_parse_lua54(source, true).expect("compile"),
        |chunk| luad_dialect_lua54::validate_chunk_lua54(chunk),
    ),
    (
        "5.5",
        |source| {
            let bytes = luad_oracle::compile_source_lua55(source, true).expect("compile");
            let mut reader = luad_core::reader::SafeReader::new(&bytes);
            luad_dialect_lua55::decode_chunk_lua55(&mut reader).expect("decode")
        },
        |chunk| luad_dialect_lua55::validate_chunk_lua55(chunk),
    ),
];

/// The compiler sizes a frame to fit, so these use its last register, or name the one after it.
#[test]
fn compiled_functions_with_a_full_frame_are_valid() {
    let names = |count: usize| {
        let names: Vec<_> = (0..count).map(|n| format!("v{n}")).collect();
        names.join(", ")
    };
    let sources = [
        // Lua 5.4 writes a CLOSE at the label, for the register after the last local.
        (
            "5.2",
            "do local a; g(function() return a end) goto L end local x, y, z, w, v ::L::".into(),
        ),
        (
            "5.4",
            "do local a <close> = nil; goto L end local x, y ::L::".into(),
        ),
        ("5.1", "local a, b, c = ...".into()),
        ("5.1", "return function(a, b, c, ...) end".into()),
        ("5.1", "local a, b, c return".into()),
        ("5.1", "for a in f do end".into()),
        // Lua 5.1 and 5.2 allow fewer registers than later versions.
        ("5.1", format!("local {}; f({})", names(200), names(45))),
        ("5.3", format!("local {}; f({})", names(200), names(52))),
    ];
    for (since, source) in &sources {
        for (version, compile, validate) in CHECKS.iter().filter(|check| check.0 >= *since) {
            let (verdict, diagnostics) = validate(&compile(source));
            assert_ne!(
                verdict,
                Verdict::Invalid,
                "{version}: {source}: {diagnostics:?}"
            );
            assert!(
                diagnostics.is_empty(),
                "{version}: {source}: {diagnostics:?}"
            );
        }
    }
}

#[test]
fn varargprep_and_close_must_fit_the_frame() {
    let source = "local a, b = ...; do local c <close> = nil end";
    let mut chunk = luad_oracle::compile_and_parse_lua54(source, true).expect("compile");
    let frame = u32::from(chunk.main_proto.maxstacksize);
    for name in ["VARARGPREP", "CLOSE"] {
        let lifted = luad_dialect_lua54::lift_proto_lua54(&chunk.main_proto);
        let pc = lifted.iter().position(|inst| inst.mnemonic == name);
        let pc = pc.expect("instruction");
        let original = chunk.main_proto.instructions[pc].raw_word;
        for (a, refused) in [(frame, false), (frame + 1, true)] {
            chunk.main_proto.instructions[pc].raw_word = original & !(0xff << 7) | a << 7;
            if name == "VARARGPREP" {
                chunk.main_proto.numparams = u8::try_from(a).expect("parameters");
            }
            let result = luad_dialect_lua54::validate_chunk_lua54(&chunk);
            assert_eq!(
                result.0 == Verdict::Invalid,
                refused,
                "{name} {a}: {:?}",
                result.1
            );
        }
        chunk.main_proto.instructions[pc].raw_word = original;
        chunk.main_proto.numparams = 0;
    }
}

#[test]
fn variable_arguments_are_prepared_once_at_the_start() {
    let source = "local a, b = ...; sink(a, b)";
    let bytes = luad_oracle::compile_source_lua55(source, true).expect("5.5 compile");
    let mut reader = luad_core::reader::SafeReader::new(&bytes);
    let lua55 = luad_dialect_lua55::decode_chunk_lua55(&mut reader).expect("5.5 decode");
    type Case = (Chunk, Validate, &'static str);
    let cases: [Case; 2] = [
        (
            luad_oracle::compile_and_parse_lua54(source, true).expect("5.4 compile"),
            |chunk| luad_dialect_lua54::validate_chunk_lua54(chunk),
            "L54-VAL-VARARG-001",
        ),
        (
            lua55,
            |chunk| luad_dialect_lua55::validate_chunk_lua55(chunk),
            "L55-VARARG-001",
        ),
    ];
    for (chunk, validate, code) in cases {
        let refused = |chunk: &Chunk| {
            let (verdict, diagnostics) = validate(chunk);
            let named = diagnostics.iter().any(|found| found.code == code);
            assert_eq!(verdict == Verdict::Invalid, named, "{diagnostics:?}");
            named
        };
        assert!(!refused(&chunk), "{code}: as compiled");
        let words = |chunk: &mut Chunk, from: usize, to: usize| {
            let word = chunk.main_proto.instructions[from].raw_word;
            chunk.main_proto.instructions[to].raw_word = word;
        };
        // Again after the variables were set, so they would be lost.
        let mut again = chunk.clone();
        words(&mut again, 0, 2);
        assert!(refused(&again), "{code}: twice");
        let mut never = chunk.clone();
        words(&mut never, 1, 0);
        assert!(refused(&never), "{code}: never");
        let mut fixed = chunk;
        fixed.main_proto.is_vararg = 0;
        assert!(refused(&fixed), "{code}: without variable arguments");
    }
}

#[test]
fn an_open_count_needs_an_open_call_or_vararg_right_before_it() {
    // Each takes all results of the `...` or call before it.
    let sources = [
        ("CALL", "f(...)"),
        ("CALL", "f(g())"),
        ("RETURN", "return 1, ..."),
        ("RETURN", "return 1, g()"),
        ("SETLIST", "local t = {...}"),
        ("SETLIST", "local t = {1, g()}"),
        ("TAILCALL", "return f(...)"),
    ];
    for (taker, source) in sources {
        for (version, compile, validate) in CHECKS {
            let chunk = compile(source);
            let refused = |chunk: &Chunk| {
                let (verdict, diagnostics) = validate(chunk);
                let named = diagnostics
                    .iter()
                    .any(|found| found.code.ends_with("-OPEN-001"));
                assert!(!named || verdict == Verdict::Invalid, "{diagnostics:?}");
                named.then(|| format!("{diagnostics:?}"))
            };
            assert_eq!(refused(&chunk), None, "{version}: {source}");
            // Without the open one, by each instruction that could be in its place.
            let words = &chunk.main_proto.instructions;
            let mut named = 0;
            for pc in 1..words.len() {
                let mut changed = chunk.clone();
                changed.main_proto.instructions[pc - 1].raw_word = words[words.len() - 1].raw_word;
                if refused(&changed).is_some_and(|found| found.contains(taker)) {
                    named += 1;
                }
            }
            assert_eq!(named, 1, "{version}: {source}");
        }
    }
}

/// Arithmetic of Lua 5.4 and 5.5 leaves its result to the metamethod word after it.
#[test]
fn no_jump_goes_past_arithmetic_to_its_metamethod_word() {
    for (arithmetic, word) in [
        ("a + a", "MMBIN"),
        ("a + 1", "MMBINI"),
        ("a * 1.5", "MMBINK"),
    ] {
        // The JMP after the test goes past `h()`, to the arithmetic.
        let source = format!("local a = ... if a then h() end a = {arithmetic} f(a)");
        for (version, compile, validate) in CHECKS {
            if !matches!(version, "5.4" | "5.5") {
                continue;
            }
            let chunk = compile(&source);
            let is_refused = |chunk: &Chunk| {
                let (_, diagnostics) = validate(chunk);
                diagnostics.iter().any(|found| {
                    found.code.ends_with("-COMPANION-001")
                        && found.message.starts_with("JMP at PC")
                        && found.message.contains(&format!("the {word} at"))
                })
            };
            assert!(!is_refused(&chunk), "{version}");
            let refused = (0..chunk.main_proto.instructions.len()).filter(|&pc| {
                let mut changed = chunk.clone();
                let word = &mut changed.main_proto.instructions[pc].raw_word;
                *word = word.wrapping_add(1 << 7);
                is_refused(&changed)
            });
            assert_eq!(refused.count(), 1, "{version}: {source}");
        }
    }
}

/// Every version refuses a jump that skips what sets the stack top for the next instruction.
#[test]
fn no_jump_goes_past_what_leaves_open_values() {
    // The JMP after the test goes past `h()`, to the first word of `f(...)`.
    let source = "local a = ... if a then h() end f(...)";
    for (version, compile, validate) in CHECKS {
        let chunk = compile(source);
        let is_refused = |chunk: &Chunk| {
            let (_, diagnostics) = validate(chunk);
            let mut found = diagnostics.iter();
            found.any(|found| {
                found.code.ends_with("-OPEN-001") && found.message.contains("JMP at PC")
            })
        };
        assert!(!is_refused(&chunk), "{version}");
        // f, its open VARARG and the call itself are two words further on.
        let step = if matches!(version, "5.4" | "5.5") {
            7
        } else {
            14
        };
        let refused = (0..chunk.main_proto.instructions.len()).filter(|&pc| {
            let mut changed = chunk.clone();
            let word = &mut changed.main_proto.instructions[pc].raw_word;
            *word = word.wrapping_add(2 << step);
            is_refused(&changed)
        });
        assert_eq!(refused.count(), 1, "{version}");
    }
}
