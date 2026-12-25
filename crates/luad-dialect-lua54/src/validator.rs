//! Structural and VM invariant validator for Lua 5.4 chunks.

use crate::disasm::{extended_c, loop_target};
use crate::opcodes::{Opcode54, RawInstruction54};
use luad_core::diagnostic::{
    truncate_and_dedup_diagnostics, Diagnostic, DiagnosticCategory, Severity, Verdict,
};
use luad_core::model::{Chunk, Prototype};

const MAX_DIAGNOSTICS: usize = 10_000;

/// Most captures that repeated `CLOSURE` instructions may add to a file's analysis.
const MAX_REPEATED_CAPTURES: usize = 100_000;

/// First and last binary arithmetic or bitwise events (`ltm.h`).
const TM_ADD: u8 = 6;
const TM_SHR: u8 = 17;

/// Validate Lua 5.4 chunk invariants.
pub fn validate_chunk_lua54(chunk: &Chunk) -> (Verdict, Vec<Diagnostic>) {
    let mut diagnostics = chunk.diagnostics.clone();

    // 1. Header validation checks
    if chunk.header.instruction_size != 4 {
        diagnostics.push(Diagnostic::error(
            "L54-VAL-HEADER-001",
            DiagnosticCategory::Structure,
            chunk.main_proto.id.clone(),
            format!(
                "Invalid instruction size {} (must be 4)",
                chunk.header.instruction_size
            ),
        ));
    }

    if chunk.header.lua_integer_size != 8 {
        diagnostics.push(Diagnostic::error(
            "L54-VAL-HEADER-002",
            DiagnosticCategory::Structure,
            chunk.main_proto.id.clone(),
            format!(
                "Invalid integer size {} (must be 8)",
                chunk.header.lua_integer_size
            ),
        ));
    }

    if chunk.header.lua_number_size != 8 {
        diagnostics.push(Diagnostic::error(
            "L54-VAL-HEADER-003",
            DiagnosticCategory::Structure,
            chunk.main_proto.id.clone(),
            format!(
                "Invalid number size {} (must be 8)",
                chunk.header.lua_number_size
            ),
        ));
    }

    // 2. Prototype validation
    let mut limit_reached = diagnostics.len() >= MAX_DIAGNOSTICS;
    if !limit_reached {
        validate_proto_lua54(&chunk.main_proto, &mut diagnostics, &mut limit_reached);
    }
    limit_reached = limit_reached || diagnostics.len() > MAX_DIAGNOSTICS;

    // Listing every capture of a repeated closure can take gigabytes for a small file.
    let repeated = repeated_captures(&chunk.main_proto);
    if repeated > MAX_REPEATED_CAPTURES {
        diagnostics.insert(
            0,
            Diagnostic::error(
                "CORE-LIMIT-005",
                DiagnosticCategory::Parse,
                chunk.main_proto.id.clone(),
                format!("Repeated CLOSURE instructions capture {repeated} variables, more than the limit of {MAX_REPEATED_CAPTURES}"),
            ),
        );
    }

    // Determine failure and completeness BEFORE truncating diagnostics
    let has_errors = diagnostics.iter().any(|d| d.severity == Severity::Error);
    let verdict = if has_errors {
        Verdict::Invalid
    } else if limit_reached {
        Verdict::Incomplete
    } else {
        Verdict::ValidForAnalysis
    };

    if limit_reached {
        diagnostics.push(Diagnostic::error(
            "CORE-LIMIT-003",
            DiagnosticCategory::Parse,
            chunk.main_proto.id.clone(),
            format!("Diagnostic collection limit ({MAX_DIAGNOSTICS}) exceeded; validation terminated early and is incomplete"),
        ));
    }

    let diagnostics = truncate_and_dedup_diagnostics(diagnostics, MAX_DIAGNOSTICS);

    (verdict, diagnostics)
}

fn uses_register_a(op: Opcode54) -> bool {
    !matches!(
        op,
        Opcode54::Jmp
            | Opcode54::Extraarg
            | Opcode54::Settabup
            | Opcode54::Return0
            | Opcode54::Varargprep
    )
}

/// The highest register the VM touches for an instruction, not counting open ranges.
fn last_register(op: Opcode54, raw: &RawInstruction54) -> Option<u16> {
    let (a, b, c) = (u16::from(raw.a), u16::from(raw.b), u16::from(raw.c));
    let from_a = match op {
        // An empty RETURN reads no register. The compiler then sets A to the first free one,
        // which is one past the end when every register holds a local.
        Opcode54::Return if raw.b == 1 => Some(a.saturating_sub(1)),
        // A is the number of registers to keep or copy, so it can be one past the end.
        Opcode54::Close | Opcode54::Varargprep => Some(a.saturating_sub(1)),
        Opcode54::Return => Some(a + b.saturating_sub(2)),
        Opcode54::Loadnil | Opcode54::Setlist => Some(a + b),
        Opcode54::Concat => Some(a + b.saturating_sub(1)),
        Opcode54::SelfOp => Some(a + 1),
        Opcode54::Call => Some(a + b.saturating_sub(1).max(c.saturating_sub(2))),
        Opcode54::Tailcall => Some(a + b.saturating_sub(1)),
        Opcode54::Vararg => Some(a + c.saturating_sub(2)),
        Opcode54::Forprep | Opcode54::Forloop | Opcode54::Tforprep => Some(a + 3),
        // The call's three values are copied to A+4 and up, where its C results land.
        Opcode54::Tforcall => Some(a + 3 + c.max(3)),
        Opcode54::Tforloop => Some(a + 4),
        _ => uses_register_a(op).then_some(a),
    };
    let in_b = match op {
        Opcode54::Move
        | Opcode54::Gettable
        | Opcode54::Geti
        | Opcode54::Getfield
        | Opcode54::Settable
        | Opcode54::SelfOp
        | Opcode54::Addi
        | Opcode54::Addk
        | Opcode54::Subk
        | Opcode54::Mulk
        | Opcode54::Modk
        | Opcode54::Powk
        | Opcode54::Divk
        | Opcode54::Idivk
        | Opcode54::Bandk
        | Opcode54::Bork
        | Opcode54::Bxork
        | Opcode54::Shri
        | Opcode54::Shli
        | Opcode54::Add
        | Opcode54::Sub
        | Opcode54::Mul
        | Opcode54::Mod
        | Opcode54::Pow
        | Opcode54::Div
        | Opcode54::Idiv
        | Opcode54::Band
        | Opcode54::Bor
        | Opcode54::Bxor
        | Opcode54::Shl
        | Opcode54::Shr
        | Opcode54::Mmbin
        | Opcode54::Unm
        | Opcode54::Bnot
        | Opcode54::Not
        | Opcode54::Len
        | Opcode54::Eq
        | Opcode54::Lt
        | Opcode54::Le
        | Opcode54::Testset => Some(b),
        _ => None,
    };
    let in_c = match op {
        Opcode54::Gettable
        | Opcode54::Add
        | Opcode54::Sub
        | Opcode54::Mul
        | Opcode54::Mod
        | Opcode54::Pow
        | Opcode54::Div
        | Opcode54::Idiv
        | Opcode54::Band
        | Opcode54::Bor
        | Opcode54::Bxor
        | Opcode54::Shl
        | Opcode54::Shr => Some(c),
        // These name a constant instead when k is set.
        Opcode54::SelfOp
        | Opcode54::Settabup
        | Opcode54::Settable
        | Opcode54::Seti
        | Opcode54::Setfield
            if raw.k == 0 =>
        {
            Some(c)
        }
        _ => None,
    };
    from_a.max(in_b).max(in_c)
}

/// Constant-table indices an instruction names in its B and C operands.
fn constant_operands(op: Opcode54, raw: &RawInstruction54) -> [Option<u8>; 2] {
    let c_if_k = (raw.k != 0).then_some(raw.c);
    match op {
        Opcode54::Gettabup
        | Opcode54::Getfield
        | Opcode54::Addk
        | Opcode54::Subk
        | Opcode54::Mulk
        | Opcode54::Modk
        | Opcode54::Powk
        | Opcode54::Divk
        | Opcode54::Idivk
        | Opcode54::Bandk
        | Opcode54::Bork
        | Opcode54::Bxork => [None, Some(raw.c)],
        Opcode54::Settabup | Opcode54::Setfield => [Some(raw.b), c_if_k],
        Opcode54::Settable | Opcode54::Seti | Opcode54::SelfOp => [None, c_if_k],
        Opcode54::Eqk | Opcode54::Mmbink => [Some(raw.b), None],
        _ => [None, None],
    }
}

/// The instruction that must follow this one and belongs to it, if any.
pub(crate) fn required_companion(raw: &RawInstruction54) -> Option<Opcode54> {
    match raw.opcode? {
        Opcode54::Loadkx | Opcode54::Newtable => Some(Opcode54::Extraarg),
        Opcode54::Setlist if raw.k != 0 => Some(Opcode54::Extraarg),
        op => op.metamethod_companion(),
    }
}

/// Whether a metamethod word names the operands of the arithmetic instruction before it.
///
/// Otherwise the instruction computes one thing for numbers and another for the rest. The
/// compiler writes `x - 1` as an `ADDI` of -1 completed by `__sub` with 1, and `x << 1` as a
/// `SHRI` of -1 completed by `__shl` with 1, so an immediate may have its sign changed.
fn completes(owner: &RawInstruction54, word: &RawInstruction54) -> bool {
    let second = if word.opcode == Some(Opcode54::Mmbini) {
        word.sb.abs() == owner.sc.abs()
    } else {
        word.b == owner.c
    };
    word.a == owner.b && second
}

/// Why the VM would not run a generic loop's instructions as one loop.
///
/// `TFORPREP` runs the word it jumps to as a `TFORCALL`, and that runs the next word as a
/// `TFORLOOP`, each on the registers of the word before.
fn generic_loop_fault(
    op: Opcode54,
    raw: &RawInstruction54,
    pc: usize,
    word_at: impl Fn(usize) -> Option<RawInstruction54>,
) -> Option<String> {
    let (place, expected, found) = match op {
        Opcode54::Tforprep => {
            let target = word_at(pc + 1 + raw.bx as usize);
            ("jump to", Opcode54::Tforcall, target)
        }
        Opcode54::Tforcall => ("be followed by", Opcode54::Tforloop, word_at(pc + 1)),
        _ => return None,
    };
    // A jump out of the function is reported as that.
    let found = found?;
    (found.opcode != Some(expected) || found.a != raw.a).then(|| {
        format!(
            "{} must {place} the {} of its own loop",
            op.name(),
            expected.name()
        )
    })
}

/// Explain why an instruction and its neighbors do not form the pair the VM expects.
///
/// Arithmetic that computes its own result skips the next word, `NEWTABLE` always skips
/// it, and `LOADKX`, `SETLIST`, the tests and `TFORCALL` read it, so none of them has its
/// usual meaning when that word is something else.
fn companion_fault(
    op: Opcode54,
    raw: &RawInstruction54,
    previous: Option<&RawInstruction54>,
    next: Option<&RawInstruction54>,
) -> Option<String> {
    if let Some(expected) = required_companion(raw).or(op.second_half()) {
        if next.and_then(|word| word.opcode) != Some(expected) {
            return Some(format!(
                "{} must be followed by {}",
                op.name(),
                expected.name()
            ));
        }
    }
    let follows_owner = previous.and_then(required_companion) == Some(op);
    match op {
        Opcode54::Mmbin | Opcode54::Mmbini | Opcode54::Mmbink if !follows_owner => Some(format!(
            "{} must follow the arithmetic instruction it completes",
            op.name()
        )),
        Opcode54::Mmbin | Opcode54::Mmbini | Opcode54::Mmbink
            if previous.is_some_and(|owner| !completes(owner, raw)) =>
        {
            Some(format!(
                "{} names other operands than the arithmetic instruction it completes",
                op.name()
            ))
        }
        // The compiler may pick another event than the instruction's own (`x - 1` is an ADDI
        // completed by `__sub`), but always a binary arithmetic or bitwise one.
        Opcode54::Mmbin | Opcode54::Mmbini | Opcode54::Mmbink
            if !(TM_ADD..=TM_SHR).contains(&raw.c) =>
        {
            Some(format!(
                "{} names event {}, which is not an arithmetic metamethod",
                op.name(),
                raw.c
            ))
        }
        Opcode54::Extraarg => (!follows_owner)
            .then(|| "EXTRAARG must follow LOADKX, NEWTABLE or an extended SETLIST".to_string()),
        _ => None,
    }
}

/// Largest B of `NEWTABLE`: a hash part of 2^30 entries, the most `ltable.c` accepts.
pub(crate) const MAX_TABLE_HASH_FIELD: u8 = 31;

/// Loop instructions whose jump leaves the function, with the destination.
fn loop_jump_fault(op: Opcode54, raw: &RawInstruction54, pc: usize, len: usize) -> Option<String> {
    let bx = raw.bx as usize;
    let target = match op {
        Opcode54::Forloop | Opcode54::Tforloop => loop_target(pc, raw),
        Opcode54::Forprep => Some(pc + 2 + bx),
        Opcode54::Tforprep => Some(pc + 1 + bx),
        _ => return None,
    };
    match target {
        Some(target) if target < len => None,
        Some(target) => Some(format!(
            "{} jumps to PC {target}, past the end of the code (0..{len})",
            op.name()
        )),
        None => Some(format!(
            "{} jumps back {bx}, before the first PC",
            op.name()
        )),
    }
}

/// Why the VM can't run the instruction as its fields describe, for a listing of effects.
pub(crate) fn pairing_and_operand_fault(
    proto: &Prototype,
    pc: usize,
    op: Opcode54,
    raw: &RawInstruction54,
) -> Option<String> {
    let word_at = |pc: usize| {
        proto
            .instructions
            .get(pc)
            .map(|word| RawInstruction54::decode(word.raw_word))
    };
    let missing = |kind: &str, index: usize| {
        Some(format!(
            "{} names {kind} {index}, which does not exist",
            op.name()
        ))
    };
    let previous = pc.checked_sub(1).and_then(word_at);
    let next = word_at(pc + 1);
    if let Some(fault) = companion_fault(op, raw, previous.as_ref(), next.as_ref())
        .or_else(|| generic_loop_fault(op, raw, pc, word_at))
    {
        return Some(fault);
    }
    let long_index = match op {
        Opcode54::Loadk => Some(raw.bx as usize),
        Opcode54::Loadkx => next.map(|word| word.ax as usize),
        _ => None,
    };
    let constant = constant_operands(op, raw)
        .into_iter()
        .flatten()
        .map(usize::from)
        .chain(long_index)
        .find(|index| *index >= proto.constants.len());
    if let Some(index) = constant {
        return missing("constant", index);
    }
    let upvalue = match op {
        Opcode54::Getupval | Opcode54::Setupval | Opcode54::Gettabup => Some(raw.b),
        Opcode54::Settabup => Some(raw.a),
        _ => None,
    };
    if let Some(index) = upvalue.filter(|index| usize::from(*index) >= proto.upvalues.len()) {
        return missing("upvalue", usize::from(index));
    }
    if op == Opcode54::Closure && raw.bx as usize >= proto.protos.len() {
        return missing("child function", raw.bx as usize);
    }
    if op == Opcode54::Closure {
        let child = &proto.protos[raw.bx as usize];
        if let Some(fault) = proto.missing_capture(child) {
            return Some(fault);
        }
    }
    if let Some(fault) = table_size_fault(proto, pc, op, raw) {
        return Some(fault);
    }
    if op == Opcode54::Jmp {
        let target = pc as i64 + 1 + i64::from(raw.sj);
        return (target < 0 || target >= proto.instructions.len() as i64)
            .then(|| format!("JMP goes to PC {target}, which does not exist"));
    }
    loop_jump_fault(op, raw, pc, proto.instructions.len())
}

/// Why Lua could not allocate the table that `NEWTABLE` describes.
fn table_size_fault(
    proto: &Prototype,
    pc: usize,
    op: Opcode54,
    raw: &RawInstruction54,
) -> Option<String> {
    if op != Opcode54::Newtable {
        return None;
    }
    if raw.b > MAX_TABLE_HASH_FIELD {
        return Some(format!(
            "NEWTABLE asks for a hash part of 2^{} entries, more than Lua accepts",
            raw.b - 1
        ));
    }
    // The VM adds the two parts of the array size up in an `int`.
    let size = extended_c(proto, pc, raw)?;
    (size > i32::MAX as usize)
        .then(|| format!("NEWTABLE asks for {size} array entries, more than Lua accepts"))
}

/// An upvalue name for a sentence, cut so that many uses of a long one stay small.
pub(crate) fn short_name(name: Option<&str>) -> String {
    const LONGEST: usize = 64;
    let Some(name) = name else {
        return "-".to_string();
    };
    match name.char_indices().nth(LONGEST) {
        Some((end, _)) => format!("{}...", &name[..end]),
        None => name.to_string(),
    }
}

/// Captures that `CLOSURE` instructions list again for a child instantiated before.
///
/// The compiler emits one `CLOSURE` per child, so ordinary files have none.
fn repeated_captures(proto: &Prototype) -> usize {
    let mut seen = vec![false; proto.protos.len()];
    let mut repeated = 0usize;
    for word in &proto.instructions {
        let raw = RawInstruction54::decode(word.raw_word);
        if raw.opcode != Some(Opcode54::Closure) {
            continue;
        }
        if let Some(child) = proto.protos.get(raw.bx as usize) {
            if std::mem::replace(&mut seen[raw.bx as usize], true) {
                repeated = repeated.saturating_add(child.upvalues.len());
            }
        }
    }
    proto.protos.iter().fold(repeated, |total, child| {
        total.saturating_add(repeated_captures(child))
    })
}

fn validate_proto_lua54(
    proto: &Prototype,
    diagnostics: &mut Vec<Diagnostic>,
    limit_reached: &mut bool,
) {
    if *limit_reached || diagnostics.len() >= MAX_DIAGNOSTICS {
        *limit_reached = true;
        return;
    }
    let _proto_id = proto.id.clone();
    let num_instructions = proto.instructions.len();
    let num_constants = proto.constants.len();
    let num_upvalues = proto.upvalues.len();
    let num_protos = proto.protos.len();

    // Validate instructions
    for (pc, inst) in proto.instructions.iter().enumerate() {
        if diagnostics.len() >= MAX_DIAGNOSTICS {
            *limit_reached = true;
            return;
        }
        let raw = RawInstruction54::decode(inst.raw_word);
        let inst_id = inst.id.clone();

        let Some(op) = raw.opcode else {
            diagnostics.push(
                Diagnostic::error(
                    "L54-VAL-OPCODE-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!("Invalid opcode number {} at PC {}", raw.opcode_num, inst.pc),
                )
                .with_source(inst.source.clone()),
            );
            continue;
        };

        if let Some(register) =
            last_register(op, &raw).filter(|last| *last >= u16::from(proto.maxstacksize))
        {
            diagnostics.push(
                Diagnostic::error(
                    "L54-VAL-REG-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!(
                        "Register R({register}) at PC {} exceeds maxstacksize {}",
                        inst.pc, proto.maxstacksize
                    ),
                )
                .with_source(inst.source.clone()),
            );
        }

        let word_at = |pc: usize| {
            proto
                .instructions
                .get(pc)
                .map(|i| RawInstruction54::decode(i.raw_word))
        };
        let previous = pc.checked_sub(1).and_then(word_at);
        if let Some(fault) = companion_fault(op, &raw, previous.as_ref(), word_at(pc + 1).as_ref())
            .or_else(|| generic_loop_fault(op, &raw, pc, word_at))
        {
            diagnostics.push(
                Diagnostic::error(
                    "L54-VAL-COMPANION-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!("{fault} at PC {pc}"),
                )
                .with_source(inst.source.clone()),
            );
        }

        // Without one, Lua counts up to wherever the last call left the top.
        if raw.takes_open_values() && !previous.is_some_and(|word| word.leaves_open_values()) {
            diagnostics.push(
                Diagnostic::error(
                    "L54-VAL-OPEN-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!(
                        "{} at PC {pc} takes every value up to the stack top, but no open call or VARARG right before it sets that top",
                        op.name()
                    ),
                )
                .with_source(inst.source.clone()),
            );
        }
        let target = raw.jump_target(pc);
        let reached = target.and_then(|target| proto.instructions.get(target));
        let reached = reached.map(|word| RawInstruction54::decode(word.raw_word));
        let is_metamethod_word =
            |op: &Opcode54| matches!(op, Opcode54::Mmbin | Opcode54::Mmbini | Opcode54::Mmbink);
        let word = reached
            .and_then(|word| word.opcode)
            .filter(is_metamethod_word);
        if let (Some(target), Some(word)) = (target, word) {
            diagnostics.push(
                Diagnostic::error(
                    "L54-VAL-COMPANION-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!(
                        "{} at PC {pc} goes to the {} at PC {target}, past the arithmetic instruction it completes",
                        op.name(),
                        word.name(),
                    ),
                )
                .with_source(inst.source.clone()),
            );
        }
        if let (Some(target), Some(taker)) = (target, reached.filter(|r| r.takes_open_values())) {
            diagnostics.push(
                Diagnostic::error(
                    "L54-VAL-OPEN-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!(
                        "{} at PC {pc} goes to the {} at PC {target}, which takes every value up to the stack top, without the instruction before it that sets that top",
                        op.name(),
                        taker.opcode.map_or("instruction", |op| op.name()),
                    ),
                )
                .with_source(inst.source.clone()),
            );
        }
        let vararg_fault = proto.vararg_fault(pc, op.name()).or_else(|| {
            let keeps_others = op == Opcode54::Varargprep && raw.a != proto.numparams;
            keeps_others.then(|| {
                format!(
                    "VARARGPREP keeps {} parameters, but the function has {}",
                    raw.a, proto.numparams
                )
            })
        });
        if let Some(fault) = vararg_fault {
            diagnostics.push(
                Diagnostic::error(
                    "L54-VAL-VARARG-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!("{fault} at PC {pc}"),
                )
                .with_source(inst.source.clone()),
            );
        }

        for index in constant_operands(op, &raw).into_iter().flatten() {
            if usize::from(index) >= num_constants {
                diagnostics.push(
                    Diagnostic::error(
                        "L54-VAL-CONST-001",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "{} names constant {index}, but there are {num_constants} at PC {pc}",
                            op.name()
                        ),
                    )
                    .with_source(inst.source.clone()),
                );
            }
        }

        if let Some(fault) = table_size_fault(proto, pc, op, &raw) {
            diagnostics.push(
                Diagnostic::error(
                    "L54-VAL-TABLE-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!("{fault} at PC {pc}"),
                )
                .with_source(inst.source.clone()),
            );
        }
        if let Some(fault) = loop_jump_fault(op, &raw, pc, num_instructions) {
            diagnostics.push(
                Diagnostic::error(
                    "L54-VAL-JUMP-001",
                    DiagnosticCategory::ControlFlow,
                    inst_id.clone(),
                    format!("{fault} at PC {pc}"),
                )
                .with_source(inst.source.clone()),
            );
        }

        // Opcode-specific operand bounds checks
        match op {
            Opcode54::Loadkx => {
                let extra = word_at(pc + 1).filter(|n| n.opcode == Some(Opcode54::Extraarg));
                if let Some(extra) = extra.filter(|n| n.ax as usize >= num_constants) {
                    diagnostics.push(
                        Diagnostic::error(
                            "L54-VAL-CONST-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "LOADKX names constant {}, but there are {num_constants} at PC {pc}",
                                extra.ax
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode54::Loadk => {
                if (raw.bx as usize) >= num_constants {
                    diagnostics.push(Diagnostic::error(
                        "L54-VAL-CONST-001",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "Constant index {} exceeds table size {} at PC {}",
                            raw.bx, num_constants, inst.pc
                        ),
                    ));
                }
            }
            Opcode54::Getupval | Opcode54::Setupval => {
                if (raw.b as usize) >= num_upvalues {
                    diagnostics.push(Diagnostic::error(
                        "L54-VAL-UPVAL-001",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "Upvalue index {} exceeds upvalue count {} at PC {}",
                            raw.b, num_upvalues, inst.pc
                        ),
                    ));
                }
            }
            Opcode54::Gettabup | Opcode54::Settabup => {
                let upval_idx = if op == Opcode54::Gettabup {
                    raw.b
                } else {
                    raw.a
                };
                if (upval_idx as usize) >= num_upvalues {
                    diagnostics.push(Diagnostic::error(
                        "L54-VAL-UPVAL-002",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "Table upvalue index {upval_idx} exceeds upvalue count {num_upvalues} at PC {}",
                            inst.pc
                        ),
                    ));
                }
            }
            Opcode54::Closure => {
                if (raw.bx as usize) >= num_protos {
                    diagnostics.push(Diagnostic::error(
                        "L54-VAL-PROTO-001",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "Prototype index {} exceeds sub-prototypes count {} at PC {}",
                            raw.bx, num_protos, inst.pc
                        ),
                    ));
                }
            }
            Opcode54::Jmp => {
                let target_pc = (inst.pc as i32) + 1 + raw.sj;
                if target_pc < 0 || (target_pc as usize) >= num_instructions {
                    diagnostics.push(Diagnostic::error(
                        "L54-VAL-JUMP-001",
                        DiagnosticCategory::ControlFlow,
                        inst_id.clone(),
                        format!(
                            "Jump destination PC {target_pc} is out of code bounds (0..{num_instructions}) at PC {}",
                            inst.pc
                        ),
                    ));
                }
            }
            _ => {}
        }
    }

    // Recursively validate child prototypes
    for child in &proto.protos {
        if *limit_reached || diagnostics.len() >= MAX_DIAGNOSTICS {
            *limit_reached = true;
            return;
        }
        if let Some(fault) = proto.missing_capture(child) {
            diagnostics.push(Diagnostic::error(
                "L54-VAL-UPVAL-001",
                DiagnosticCategory::Instruction,
                child.id.clone(),
                fault,
            ));
        }
        validate_proto_lua54(child, diagnostics, limit_reached);
    }
}
