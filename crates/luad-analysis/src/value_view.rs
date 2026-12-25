//! One vocabulary for the instructions that `callees` and `origins` follow values through.
//!
//! Lua 5.4 does what one Lua 5.1 instruction does with several, by where the operands are:
//! `GETTABLE`, `GETFIELD` and `GETI` all read a table held in a register. The analyses know the
//! Lua 5.1 names, and this gives a Lua 5.4 instruction the name and operands of its Lua 5.1
//! counterpart. One without a counterpart keeps its own. Instruction IDs, program counters and
//! register effects stay those of the file.

use luad_core::model::{ConstantValue, Prototype};
use luad_core::{EffectTarget, ImplicitEffect, SemanticInstruction, StableId, TypedOperand};

/// Whether the values of this dialect's files can be followed.
#[must_use]
pub fn follows_values(dialect: &str) -> bool {
    luad_dialect_lua51::is_lua51_profile(dialect) || globals_are_an_upvalue(dialect)
}

/// Whether the first upvalue of a file's main function is the table of globals.
///
/// Whatever that upvalue was when the file was compiled, `lua_load` stores the globals in it.
pub(crate) fn globals_are_an_upvalue(dialect: &str) -> bool {
    dialect == "lua5.4"
}

pub(crate) fn lift(dialect: &str, proto: &Prototype) -> Vec<SemanticInstruction> {
    let mut instructions = crate::lift_proto_for_dialect(dialect, proto);
    if dialect == "lua5.4" {
        instructions.iter_mut().for_each(translate_lua54);
        mark_calling_closes(&mut instructions);
        for (pc, instruction) in instructions.iter_mut().enumerate() {
            let word = |pc: usize| proto.instructions.get(pc).map(|inst| inst.raw_word);
            if let (Some(word), Some(next)) = (word(pc), word(pc + 1)) {
                restore_written_order(instruction, word, next);
                number_list_batch(instruction, word, next);
            }
        }
    }
    for instruction in &mut instructions {
        // Lua 5.1 copies the table to the next register before it reads a key from there.
        if let ("SELF", [TypedOperand::Register { index: method }, table, key]) =
            (instruction.mnemonic.as_str(), &mut instruction.operands[..])
        {
            let copied_to = method.checked_add(1);
            if dialect != "lua5.4"
                && matches!(key, TypedOperand::Register { index } if Some(*index) == copied_to)
            {
                *key = table.clone();
            }
        }
        // Lua joins the values where they are.
        if let (
            "CONCAT",
            [_, TypedOperand::Register { index: start }, TypedOperand::Register { index: end }],
        ) = (instruction.mnemonic.as_str(), &instruction.operands[..])
        {
            let (start, end) = (*start, *end);
            instruction
                .writes
                .push(EffectTarget::RegisterRange { start, end });
        }
    }
    instructions
}

/// Mark each `CLOSE` that ends the scope of a variable with a `__close` metamethod.
fn mark_calling_closes(instructions: &mut [SemanticInstruction]) {
    let first_register = |instruction: &SemanticInstruction| match instruction.operands.first() {
        Some(TypedOperand::Register { index }) => Some(*index),
        _ => None,
    };
    let highest = instructions
        .iter()
        .filter_map(|instruction| match instruction.mnemonic.as_str() {
            "TBC" => first_register(instruction),
            "TFORPREP" => first_register(instruction)?.checked_add(3),
            _ => None,
        })
        .max();
    for instruction in instructions {
        if instruction.mnemonic == "CLOSE" && first_register(instruction) <= highest {
            instruction.mnemonic = CLOSE_AND_CALL.to_string();
        }
    }
}

/// Whether a `FORPREP` or `FORLOOP` is that of Lua 5.4, which keeps a count of the rounds left
/// where 5.1 has the limit, and sets the loop's variable before the first round.
pub(crate) fn is_lua54_numeric_loop(instruction: &SemanticInstruction) -> bool {
    matches!(
        instruction.writes.first(),
        Some(EffectTarget::RegisterRange { .. })
    )
}

/// The position of the `FORLOOP` that belongs to a `FORPREP`.
pub(crate) fn end_of_numeric_loop(forprep: &SemanticInstruction) -> Option<usize> {
    // Lua 5.4 jumps past it, when the loop has no rounds.
    let past = usize::from(is_lua54_numeric_loop(forprep));
    forprep.jump_target?.checked_sub(past)
}

/// Whether the instruction ends the captures of the variables from its register on.
pub(crate) fn is_close(instruction: &SemanticInstruction) -> bool {
    instruction.mnemonic == "CLOSE" || runs_close_methods(instruction)
}

pub(crate) fn runs_close_methods(instruction: &SemanticInstruction) -> bool {
    instruction.mnemonic == CLOSE_AND_CALL
}

/// Undo what the compiler does to put a number last: it makes `x + -1` out of `x - 1` and
/// `x * 3` out of `3 * x`. The metamethod instruction after it has the operation as written.
fn restore_written_order(instruction: &mut SemanticInstruction, word: u32, next: u32) {
    use luad_dialect_lua54::{Opcode54, RawInstruction54};
    let (word, next) = (
        RawInstruction54::decode(word),
        RawInstruction54::decode(next),
    );
    let (Some(opcode), Some(companion)) = (word.opcode, next.opcode) else {
        return;
    };
    let [_, left, right] = &mut instruction.operands[..] else {
        return;
    };
    match (opcode, companion) {
        (Opcode54::Addi | Opcode54::Shri, Opcode54::Mmbini) if word.b == next.a => {
            // Events 6, 7 and 16 are `__add`, `__sub` and `__shl`.
            let opposite = match (opcode, next.c) {
                (Opcode54::Addi, 7) => Some("SUB"),
                (Opcode54::Shri, 16) => Some("SHL"),
                _ => None,
            };
            let (used, written) = (i64::from(word.sc), i64::from(next.sb));
            if let Some(opposite) = opposite.filter(|_| used == -written) {
                instruction.mnemonic = opposite.to_string();
                *right = TypedOperand::ImmediateInt { value: written };
            }
            // Lua only takes the number as the left operand of an addition.
            if next.k != 0 && (opcode, next.c) == (Opcode54::Addi, 6) {
                std::mem::swap(left, right);
            }
        }
        (
            Opcode54::Addk | Opcode54::Mulk | Opcode54::Bandk | Opcode54::Bork | Opcode54::Bxork,
            Opcode54::Mmbink,
        ) if word.b == next.a && next.k != 0 => std::mem::swap(left, right),
        _ => {}
    }
}

/// Say which batch of a list a `SETLIST` stores, as Lua 5.1 does: 1 for the first fifty entries.
/// Lua 5.4 has the number of entries before it. A number that is no batch becomes 0.
fn number_list_batch(instruction: &mut SemanticInstruction, word: u32, next: u32) {
    use luad_dialect_lua54::RawInstruction54;
    const ENTRIES: usize = 50;
    if instruction.mnemonic != "SETLIST" {
        return;
    }
    let word = RawInstruction54::decode(word);
    let mut before = usize::from(word.c);
    if word.k != 0 {
        before += RawInstruction54::decode(next).ax as usize * 256;
    }
    let batch = if before % ENTRIES == 0 {
        before / ENTRIES + 1
    } else {
        0
    };
    instruction.operands.push(TypedOperand::Count {
        value: batch,
        is_variable: false,
    });
}

fn translate_lua54(instruction: &mut SemanticInstruction) {
    let operands = &mut instruction.operands;
    let name = match instruction.mnemonic.as_str() {
        "LOADKX" => "LOADK",
        "LOADFALSE" | "LFALSESKIP" | "LOADTRUE" => "LOADBOOL",
        "GETFIELD" | "GETI" => "GETTABLE",
        "SETFIELD" | "SETI" => "SETTABLE",
        "ADDI" | "ADDK" => "ADD",
        "SUBK" => "SUB",
        "MULK" => "MUL",
        "MODK" => "MOD",
        "POWK" => "POW",
        "DIVK" => "DIV",
        "IDIVK" => "IDIV",
        "BANDK" => "BAND",
        "BORK" => "BOR",
        "BXORK" => "BXOR",
        "SHRI" => "SHR",
        "SHLI" => {
            // The only one that has the number on the left.
            if operands.len() == 3 {
                operands.swap(1, 2);
            }
            "SHL"
        }
        "CONCAT" => {
            if let [TypedOperand::Register { index }, TypedOperand::Count { value, .. }] =
                operands[..]
            {
                let last = usize::from(index) + value.saturating_sub(1);
                let last = u8::try_from(last).unwrap_or(u8::MAX);
                *operands = [index, index, last]
                    .map(|index| TypedOperand::Register { index })
                    .to_vec();
            }
            "CONCAT"
        }
        // Lua 5.1 operands hold the encoded count, which is one more.
        "CALL" | "TAILCALL" | "VARARG" => {
            for operand in operands {
                if let TypedOperand::Count { value, is_variable } = operand {
                    *value += usize::from(!*is_variable);
                }
            }
            return;
        }
        // Runs only if an operand has a metamethod, and those are not followed anywhere.
        "MMBIN" | "MMBINI" | "MMBINK" => {
            instruction.writes.clear();
            return;
        }
        _ => return,
    };
    instruction.mnemonic = name.to_string();
}

/// The name of the instruction as the file has it.
pub(crate) fn file_mnemonic(dialect: &str, proto: &Prototype, pc: usize) -> Option<String> {
    if dialect != "lua5.4" {
        return None;
    }
    let word = proto.instructions.get(pc)?.raw_word;
    let opcode = luad_dialect_lua54::RawInstruction54::decode(word).opcode?;
    Some(opcode.name().to_string())
}

/// Whether the instruction is one that a value analysis knows the effect of.
pub(crate) fn is_known(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "MOVE"
            | "LOADK"
            | "LOADBOOL"
            | "LOADNIL"
            | "GETUPVAL"
            | "GETGLOBAL"
            | "GETTABLE"
            | "SETGLOBAL"
            | "SETUPVAL"
            | "SETTABLE"
            | "NEWTABLE"
            | "SELF"
            | "ADD"
            | "SUB"
            | "MUL"
            | "DIV"
            | "MOD"
            | "POW"
            | "UNM"
            | "NOT"
            | "LEN"
            | "CONCAT"
            | "JMP"
            | "EQ"
            | "LT"
            | "LE"
            | "TEST"
            | "TESTSET"
            | "CALL"
            | "TAILCALL"
            | "RETURN"
            | "FORLOOP"
            | "FORPREP"
            | "TFORLOOP"
            | "SETLIST"
            | "CLOSE"
            | "CLOSURE"
            | "VARARG"
    ) || is_lua54_only(mnemonic)
}

/// The name here of a `CLOSE` that may run functions: the `__close` metamethods of variables
/// declared `<close>`, and that of the fourth value a generic `for` got.
const CLOSE_AND_CALL: &str = "CLOSE and call";

fn is_lua54_only(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        CLOSE_AND_CALL
            | "LOADI"
            | "LOADF"
            | "GETTABUP"
            | "SETTABUP"
            | "IDIV"
            | "BAND"
            | "BOR"
            | "BXOR"
            | "SHL"
            | "SHR"
            | "BNOT"
            | "MMBIN"
            | "MMBINI"
            | "MMBINK"
            | "TBC"
            | "EQK"
            | "EQI"
            | "LTI"
            | "LEI"
            | "GTI"
            | "GEI"
            | "RETURN0"
            | "RETURN1"
            | "TFORPREP"
            | "TFORCALL"
            | "VARARGPREP"
            | "EXTRAARG"
    )
}

/// The number that an operand holds itself, as the constant it stands for.
pub(crate) fn immediate_constant(operand: &TypedOperand) -> Option<ConstantValue> {
    match operand {
        TypedOperand::ImmediateInt { value } => Some(ConstantValue::Integer {
            val: *value,
            raw_hex: hex(value.to_le_bytes()),
        }),
        TypedOperand::ImmediateFloat { value } => Some(ConstantValue::Float {
            val: *value,
            raw_hex: hex(value.to_le_bytes()),
            is_nan: value.is_nan(),
            is_inf: value.is_infinite(),
        }),
        _ => None,
    }
}

/// The bytes of a number as constants keep them.
pub(crate) fn hex(bytes: [u8; 8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether this is a word after a Lua 5.1 `CLOSURE` that says what the closure captures.
pub(crate) fn is_closure_binding(instruction: &SemanticInstruction) -> bool {
    instruction.implicit_effects.iter().any(|effect| {
        matches!(
            effect,
            ImplicitEffect::CompanionPair { companion_role, .. }
                if companion_role == "closure_binding"
        )
    })
}

/// A variable that a `CLOSURE` captures: a register or an upvalue of the function it is in.
pub(crate) struct Captured<'a> {
    pub(crate) variable: &'a EffectTarget,
    /// The word that names the variable, in Lua 5.1. Later versions store it with the inner
    /// function.
    pub(crate) binding: Option<&'a StableId>,
}

/// What the `CLOSURE` at `pc` captures, one for each upvalue of the inner function in turn.
pub(crate) fn captured_variables(
    instructions: &[SemanticInstruction],
    pc: usize,
) -> impl Iterator<Item = Captured<'_>> {
    let following = instructions.get(pc + 1..).unwrap_or_default();
    let bindings = following
        .iter()
        .take_while(|instruction| is_closure_binding(instruction));
    let has_bindings = following.first().is_some_and(is_closure_binding);
    let own_reads = instructions
        .get(pc)
        .filter(|_| !has_bindings)
        .map_or(&[][..], |closure| &closure.reads);
    bindings
        .filter_map(|binding| {
            Some(Captured {
                variable: binding.reads.first()?,
                binding: Some(&binding.id),
            })
        })
        .chain(own_reads.iter().filter_map(|variable| {
            matches!(
                variable,
                EffectTarget::Register { .. } | EffectTarget::Upvalue { .. }
            )
            .then_some(Captured {
                variable,
                binding: None,
            })
        }))
}
