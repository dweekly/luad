//! The checks stock Lua 5.1.5 makes before it will load a compiled function.
//!
//! luad's own validator reports what an instruction could do wrong when it runs. Lua's loader
//! asks a different question and also refuses code that never runs, so a copy that is meant for
//! tools built on that loader needs this check as well. The rules follow `luaG_checkcode` in
//! `ldebug.c` and `LoadInt` in `lundump.c`; `test_convert.rs` compares the answers with `luac`.

use luad_core::model::{ConstantValue, Prototype};

use crate::opcodes::{OpMode51, Opcode51, RawInstruction51, BITRK_51};

/// `MAXSTACK` in `llimits.h`.
const MAX_STACK: u8 = 250;

const HAS_ARG: u8 = 1;
const IS_VARARG: u8 = 2;
const NEEDS_ARG: u8 = 4;

/// Why stock Lua would refuse to load this function or one inside it.
///
/// `proto` must hold standard opcode numbers. Nesting is not checked: luad's reader stops at a
/// lower depth than Lua's.
pub(crate) fn stock_loader_fault(proto: &Prototype) -> Option<String> {
    let mut pending = vec![proto];
    while let Some(proto) = pending.pop() {
        if let Err(problem) = check(proto) {
            return Some(format!("{}: {problem}", proto.id));
        }
        pending.extend(&proto.protos);
    }
    None
}

fn require(holds: bool, problem: &'static str) -> Result<(), String> {
    holds.then_some(()).ok_or_else(|| problem.to_owned())
}

fn check(proto: &Prototype) -> Result<(), String> {
    let locals = proto.loc_vars.iter().flat_map(|l| [l.startpc, l.endpc]);
    // Lua reads the line table without this check.
    let stored = [proto.line_defined, proto.last_line_defined]
        .into_iter()
        .chain(locals);
    for number in stored {
        require(
            i32::try_from(number).is_ok(),
            "a line or variable position is negative",
        )?;
    }

    let flags = proto.is_vararg;
    let code: Vec<_> = proto
        .instructions
        .iter()
        .map(|word| RawInstruction51::decode(word.raw_word))
        .collect();
    require(
        proto.maxstacksize <= MAX_STACK,
        "it declares more than 250 registers",
    )?;
    require(
        u16::from(proto.numparams) + u16::from(flags & HAS_ARG) <= proto.maxstacksize.into(),
        "it has more parameters than registers",
    )?;
    require(
        flags & NEEDS_ARG == 0 || flags & HAS_ARG != 0,
        "its vararg flags contradict each other",
    )?;
    require(
        proto.upvalue_names.len() <= proto.upvalues.len(),
        "it names more captures than it has",
    )?;
    require(
        proto.abs_line_info.is_empty() || proto.abs_line_info.len() == code.len(),
        "its line table has the wrong length",
    )?;
    require(
        code.last().and_then(|i| i.opcode) == Some(Opcode51::Return),
        "it does not end with RETURN",
    )?;

    // Lua counts back from a jump target over SETLISTs that take a batch word. After an odd
    // count, the target is a batch word itself.
    let mut after_odd_run = vec![false; code.len() + 1];
    for (pc, instruction) in code.iter().enumerate() {
        after_odd_run[pc + 1] = takes_batch_word(*instruction) && !after_odd_run[pc];
    }
    let mut pc = 0;
    while pc < code.len() {
        pc += check_instruction(proto, &code, &after_odd_run, pc)
            .map_err(|problem| format!("pc {pc}: {problem}"))?;
    }
    Ok(())
}

fn takes_batch_word(instruction: RawInstruction51) -> bool {
    instruction.opcode == Some(Opcode51::SetList) && instruction.c == 0
}

/// Checks one instruction and returns how many words it takes.
fn check_instruction(
    proto: &Prototype,
    code: &[RawInstruction51],
    after_odd_run: &[bool],
    pc: usize,
) -> Result<usize, String> {
    use Opcode51 as Op;
    let instruction = code[pc];
    let opcode = instruction.opcode.ok_or("the opcode does not exist")?;
    let (a, b, c) = (
        usize::from(instruction.a),
        usize::from(instruction.b),
        usize::from(instruction.c),
    );
    let bx = instruction.bx as usize;
    let register = |index: usize| {
        require(
            index < proto.maxstacksize.into(),
            "a register is out of range",
        )
    };
    let register_or_constant = |operand: usize| match operand.checked_sub(BITRK_51 as usize) {
        Some(index) => require(index < proto.constants.len(), "a constant is out of range"),
        None => register(operand),
    };
    // A call or `...` with an open result count must be followed by something that uses it.
    let open_results_are_used = || {
        let next = code.get(pc + 1);
        let used = next.is_some_and(|next| {
            let consumer = matches!(
                next.opcode,
                Some(Op::Call | Op::TailCall | Op::Return | Op::SetList)
            );
            consumer && next.b == 0
        });
        require(used, "an open result list is not used")
    };

    // Lua checks A even where the instruction ignores it.
    register(a)?;
    match opcode.mode() {
        OpMode51::IABC => {
            if opcode.b_is_fixed_register() || opcode == Op::Test {
                register(b)?;
            } else if opcode.b_is_rk() {
                register_or_constant(b)?;
            } else if matches!(opcode, Op::TForLoop | Op::Close) {
                require(b == 0, "an unused operand is not 0")?;
            }
            if opcode.c_is_fixed_register() {
                register(c)?;
            } else if opcode.c_is_rk() {
                register_or_constant(c)?;
            } else if matches!(
                opcode,
                Op::Move
                    | Op::LoadNil
                    | Op::GetUpval
                    | Op::SetUpval
                    | Op::Unm
                    | Op::Not
                    | Op::Len
                    | Op::Return
                    | Op::Close
                    | Op::VarArg
            ) {
                require(c == 0, "an unused operand is not 0")?;
            }
        }
        OpMode51::IABx => {
            if opcode != Op::Closure {
                require(bx < proto.constants.len(), "a constant is out of range")?;
            }
        }
        OpMode51::IAsBx => {
            let target = pc as i64 + 1 + i64::from(instruction.sbx);
            let target = usize::try_from(target).unwrap_or(usize::MAX);
            require(target < code.len(), "a jump leaves the function")?;
            require(!after_odd_run[target], "a jump lands on a SETLIST number")?;
        }
    }

    match opcode {
        Op::Eq | Op::Lt | Op::Le | Op::Test | Op::TestSet | Op::TForLoop => {
            require(
                pc + 2 < code.len() && code[pc + 1].opcode == Some(Op::Jmp),
                "a test is not followed by a jump",
            )?;
            if opcode == Op::TForLoop {
                require(c >= 1, "a loop has no variable")?;
                register(a + 2 + c)?;
            }
        }
        Op::LoadBool if c == 1 => require(
            pc + 2 < code.len() && !takes_batch_word(code[pc + 1]),
            "a skip lands in the wrong place",
        )?,
        Op::GetUpval | Op::SetUpval => {
            require(b < proto.upvalues.len(), "a capture is out of range")?;
        }
        Op::GetGlobal | Op::SetGlobal => require(
            matches!(
                proto.constants[bx].value,
                ConstantValue::ShortString(_) | ConstantValue::LongString(_)
            ),
            "a global's name is not a string",
        )?,
        Op::SelfOp => register(a + 1)?,
        Op::Concat => require(b < c, "a concatenation has fewer than two operands")?,
        Op::ForLoop | Op::ForPrep => register(a + 3)?,
        Op::Call | Op::TailCall => {
            if b != 0 {
                register(a + b - 1)?;
            }
            match c {
                0 => open_results_are_used()?,
                1 => {}
                _ => register(a + c - 2)?,
            }
        }
        Op::Return if b > 1 => register(a + b - 2)?,
        Op::SetList => {
            if b > 0 {
                register(a + b)?;
            }
            if c == 0 {
                require(pc + 2 < code.len(), "a SETLIST number is missing")?;
                return Ok(2);
            }
        }
        Op::Closure => {
            let child = proto.protos.get(bx).ok_or("a function is out of range")?;
            let captures = child.upvalues.len();
            require(pc + captures < code.len(), "a capture list is cut short")?;
            let list = &code[pc + 1..=pc + captures];
            require(
                list.iter()
                    .all(|i| matches!(i.opcode, Some(Op::GetUpval | Op::Move))),
                "a capture list holds another instruction",
            )?;
        }
        Op::VarArg => {
            let flags = proto.is_vararg;
            require(
                flags & IS_VARARG != 0 && flags & NEEDS_ARG == 0,
                "`...` is used in a function that does not take it",
            )?;
            match b {
                0 => open_results_are_used()?,
                1 => {}
                _ => register(a + b - 2)?,
            }
        }
        _ => {}
    }
    Ok(1)
}
