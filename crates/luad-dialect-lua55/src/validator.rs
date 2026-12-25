//! Structural and VM invariant validator for Lua 5.5 bytecode chunks.

use luad_core::diagnostic::{
    truncate_and_dedup_diagnostics, Diagnostic, DiagnosticCategory, Severity, Verdict,
};
use luad_core::model::{Chunk, Prototype};

use crate::opcodes::{Opcode55, RawInstruction55};

/// First and last binary events of `ltm.h`, the ones arithmetic falls back to.
const TM_ADD: u8 = 6;
const TM_SHR: u8 = 17;

const MAX_DIAGNOSTICS: usize = 10_000;

/// Validate Lua 5.5 chunk invariants.
pub fn validate_chunk_lua55(chunk: &Chunk) -> (Verdict, Vec<Diagnostic>) {
    let mut diagnostics = chunk.diagnostics.clone();
    let mut limit_reached = diagnostics.len() >= MAX_DIAGNOSTICS;
    if !limit_reached {
        validate_proto(&chunk.main_proto, &mut diagnostics, &mut limit_reached);
    }
    limit_reached = limit_reached || diagnostics.len() > MAX_DIAGNOSTICS;

    // Determine failure and completeness BEFORE truncating diagnostics
    let has_errors = diagnostics.iter().any(|d| d.severity == Severity::Error);
    let verdict = if has_errors {
        Verdict::Invalid
    } else if limit_reached {
        Verdict::Incomplete
    } else {
        Verdict::ValidForParser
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

fn uses_register_a(op: Opcode55) -> bool {
    !matches!(
        op,
        Opcode55::Jmp
            | Opcode55::Extraarg
            | Opcode55::Settabup
            | Opcode55::Return0
            | Opcode55::Varargprep
    )
}

/// Whether a metamethod word names the operands of the arithmetic instruction before it.
///
/// Otherwise the instruction computes one thing for numbers and another for the rest. The
/// compiler writes `x - 1` as an `ADDI` of -1 completed by `__sub` with 1, and `x << 1` as a
/// `SHRI` of -1 completed by `__shl` with 1, so an immediate may have its sign changed.
fn completes(owner: &RawInstruction55, word: &RawInstruction55) -> bool {
    let second = if word.opcode == Some(Opcode55::Mmbini) {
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
    op: Opcode55,
    raw: &RawInstruction55,
    pc: usize,
    word_at: impl Fn(usize) -> Option<RawInstruction55>,
) -> Option<String> {
    let (place, expected, found) = match op {
        Opcode55::Tforprep => {
            let target = word_at(pc + 1 + raw.bx as usize);
            ("jump to", Opcode55::Tforcall, target)
        }
        Opcode55::Tforcall => ("be followed by", Opcode55::Tforloop, word_at(pc + 1)),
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
    op: Opcode55,
    raw: &RawInstruction55,
    previous: Option<&RawInstruction55>,
    next: Option<&RawInstruction55>,
) -> Option<String> {
    let expected = match op {
        Opcode55::Loadkx | Opcode55::Newtable => Some(Opcode55::Extraarg),
        Opcode55::Setlist if raw.k != 0 => Some(Opcode55::Extraarg),
        _ => op.metamethod_companion().or(op.second_half()),
    };
    if let Some(expected) = expected {
        if next.and_then(|word| word.opcode) != Some(expected) {
            return Some(format!(
                "{} must be followed by {}",
                op.name(),
                expected.name()
            ));
        }
    }
    let previous_op = previous.and_then(|word| word.opcode);
    match op {
        Opcode55::Mmbin | Opcode55::Mmbini | Opcode55::Mmbink
            if previous_op.and_then(Opcode55::metamethod_companion) != Some(op) =>
        {
            Some(format!(
                "{} must follow the arithmetic instruction it completes",
                op.name()
            ))
        }
        Opcode55::Mmbin | Opcode55::Mmbini | Opcode55::Mmbink
            if previous.is_some_and(|owner| !completes(owner, raw)) =>
        {
            Some(format!(
                "{} names other operands than the arithmetic instruction it completes",
                op.name()
            ))
        }
        // The compiler may pick another event than the instruction's own (`x - 1` is an ADDI
        // completed by `__sub`), but always a binary arithmetic or bitwise one.
        Opcode55::Mmbin | Opcode55::Mmbini | Opcode55::Mmbink
            if !(TM_ADD..=TM_SHR).contains(&raw.c) =>
        {
            Some(format!(
                "{} names event {}, which is not an arithmetic metamethod",
                op.name(),
                raw.c
            ))
        }
        Opcode55::Extraarg => {
            let owned = match previous_op {
                Some(Opcode55::Loadkx | Opcode55::Newtable) => true,
                Some(Opcode55::Setlist) => previous.is_some_and(|word| word.k != 0),
                _ => false,
            };
            (!owned)
                .then(|| "EXTRAARG must follow LOADKX, NEWTABLE or an extended SETLIST".to_string())
        }
        _ => None,
    }
}

/// Largest B of `NEWTABLE`: a hash part of 2^30 entries, the most `ltable.c` accepts.
const MAX_TABLE_HASH_FIELD: u8 = 31;

/// Largest array part that `ltable.c` accepts.
const MAX_TABLE_ARRAY: u64 = 1 << 31;

/// Why Lua could not allocate the table that `NEWTABLE` describes.
fn table_size_fault(
    op: Opcode55,
    raw: &RawInstruction55,
    next: Option<&RawInstruction55>,
) -> Option<String> {
    if op != Opcode55::Newtable {
        return None;
    }
    if raw.vb > MAX_TABLE_HASH_FIELD {
        return Some(format!(
            "NEWTABLE asks for a hash part of 2^{} entries, more than Lua accepts",
            raw.vb - 1
        ));
    }
    let extra = next.filter(|word| raw.k != 0 && word.opcode == Some(Opcode55::Extraarg));
    // Each unit of the extension stands for the 1,024 values of vC.
    let size = u64::from(raw.vc) + extra.map_or(0, |word| u64::from(word.ax) * 1024);
    (size > MAX_TABLE_ARRAY)
        .then(|| format!("NEWTABLE asks for {size} array entries, more than Lua accepts"))
}

fn validate_proto(proto: &Prototype, diags: &mut Vec<Diagnostic>, limit_reached: &mut bool) {
    if *limit_reached || diags.len() >= MAX_DIAGNOSTICS {
        *limit_reached = true;
        return;
    }
    let num_insts = proto.instructions.len();
    let num_constants = proto.constants.len();
    let num_upvalues = proto.upvalues.len();
    let num_protos = proto.protos.len();

    // Validate instructions
    for (pc, inst) in proto.instructions.iter().enumerate() {
        if diags.len() >= MAX_DIAGNOSTICS {
            *limit_reached = true;
            return;
        }
        let raw = RawInstruction55::decode(inst.raw_word);
        let inst_id = inst.id.clone();

        let Some(op) = raw.opcode else {
            let diag = Diagnostic::error(
                "L55-OP-001",
                DiagnosticCategory::Instruction,
                inst_id.clone(),
                format!("Invalid opcode 0x{:02x} at PC {pc}", raw.opcode_num),
            )
            .with_source(inst.source.clone())
            .with_suggested_action("Check dialect version or decompilation flags");
            diags.push(diag);
            continue;
        };

        let word_at = |pc: usize| {
            proto
                .instructions
                .get(pc)
                .map(|word| RawInstruction55::decode(word.raw_word))
        };
        let previous = pc.checked_sub(1).and_then(word_at);
        let next = word_at(pc + 1);

        // Companion pairing validation
        if let Some(fault) = companion_fault(op, &raw, previous.as_ref(), next.as_ref())
            .or_else(|| generic_loop_fault(op, &raw, pc, word_at))
        {
            diags.push(
                Diagnostic::error(
                    "L55-COMPANION-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!("{fault} (PC {pc})"),
                )
                .with_source(inst.source.clone()),
            );
        }
        // Without one, Lua counts up to wherever the last call left the top.
        if raw.takes_open_values() && !previous.is_some_and(|word| word.leaves_open_values()) {
            diags.push(
                Diagnostic::error(
                    "L55-OPEN-001",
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
        let reached = reached.map(|word| RawInstruction55::decode(word.raw_word));
        let is_metamethod_word =
            |op: &Opcode55| matches!(op, Opcode55::Mmbin | Opcode55::Mmbini | Opcode55::Mmbink);
        let word = reached
            .and_then(|word| word.opcode)
            .filter(is_metamethod_word);
        if let (Some(target), Some(word)) = (target, word) {
            diags.push(
                Diagnostic::error(
                    "L55-COMPANION-001",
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
            diags.push(
                Diagnostic::error(
                    "L55-OPEN-001",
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
        if let Some(fault) = proto.vararg_fault(pc, op.name()) {
            diags.push(
                Diagnostic::error(
                    "L55-VARARG-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!("{fault} (PC {pc})"),
                )
                .with_source(inst.source.clone()),
            );
        }
        if op == Opcode55::Extraarg
            && previous.is_some_and(|word| word.opcode == Some(Opcode55::Loadkx))
            && raw.ax as usize >= num_constants
        {
            diags.push(
                Diagnostic::error(
                    "L55-CONST-002",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!(
                        "EXTRAARG constant index {} exceeds constant count {num_constants} at PC {pc}",
                        raw.ax
                    ),
                )
                .with_source(inst.source.clone()),
            );
        }
        if let Some(fault) = table_size_fault(op, &raw, next.as_ref()) {
            diags.push(
                Diagnostic::error(
                    "L55-TABLE-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!("{fault} (PC {pc})"),
                )
                .with_source(inst.source.clone()),
            );
        }

        // Jump target bounds check
        match op {
            Opcode55::Jmp => {
                let dest_pc = (pc as i32 + 1) + raw.sj;
                if dest_pc < 0 || dest_pc as usize >= num_insts {
                    diags.push(
                        Diagnostic::error(
                            "L55-JMP-001",
                            DiagnosticCategory::ControlFlow,
                            inst_id.clone(),
                            format!("Jump destination PC {dest_pc} out of bounds (total instructions: {num_insts})"),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode55::Forprep | Opcode55::Tforprep => {
                // FORPREP leaves the loop past its FORLOOP; TFORPREP goes to its TFORCALL.
                let past_loop = usize::from(op == Opcode55::Forprep);
                let dest_pc = pc + 1 + raw.bx as usize + past_loop;
                if dest_pc >= num_insts {
                    diags.push(
                        Diagnostic::error(
                            "L55-JMP-001",
                            DiagnosticCategory::ControlFlow,
                            inst_id.clone(),
                            format!("Loop destination PC {dest_pc} out of bounds (total instructions: {num_insts})"),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode55::Forloop | Opcode55::Tforloop => {
                let dest_pc = (pc as i32 + 1) - (raw.bx as i32);
                if dest_pc < 0 || dest_pc as usize >= num_insts {
                    diags.push(
                        Diagnostic::error(
                            "L55-JMP-001",
                            DiagnosticCategory::ControlFlow,
                            inst_id.clone(),
                            format!("Loop destination PC {dest_pc} out of bounds (total instructions: {num_insts})"),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            _ => {}
        }

        // Register A bounds
        // An empty RETURN reads no register. The compiler then sets A to the first free one,
        // which is one past the end when every register holds a local.
        let register_limit =
            u16::from(proto.maxstacksize) + u16::from(op == Opcode55::Return && raw.b == 1);
        if uses_register_a(op) && u16::from(raw.a) >= register_limit {
            diags.push(
                Diagnostic::error(
                    "L55-REG-001",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!(
                        "Register R({}) at PC {pc} exceeds maxstacksize {}",
                        raw.a, proto.maxstacksize
                    ),
                )
                .with_source(inst.source.clone()),
            );
        }

        // Register B bounds
        match op {
            Opcode55::Move
            | Opcode55::Gettable
            | Opcode55::Geti
            | Opcode55::Getfield
            | Opcode55::Settable
            | Opcode55::SelfOp
            | Opcode55::Addi
            | Opcode55::Shli
            | Opcode55::Shri
            | Opcode55::Addk
            | Opcode55::Subk
            | Opcode55::Mulk
            | Opcode55::Modk
            | Opcode55::Powk
            | Opcode55::Divk
            | Opcode55::Idivk
            | Opcode55::Bandk
            | Opcode55::Bork
            | Opcode55::Bxork
            | Opcode55::Add
            | Opcode55::Sub
            | Opcode55::Mul
            | Opcode55::Mod
            | Opcode55::Pow
            | Opcode55::Div
            | Opcode55::Idiv
            | Opcode55::Band
            | Opcode55::Bor
            | Opcode55::Bxor
            | Opcode55::Shl
            | Opcode55::Shr
            | Opcode55::Mmbin
            | Opcode55::Unm
            | Opcode55::Bnot
            | Opcode55::Not
            | Opcode55::Len
            | Opcode55::Eq
            | Opcode55::Lt
            | Opcode55::Le
            | Opcode55::Testset
            | Opcode55::Getvarg
                if raw.b >= proto.maxstacksize =>
            {
                diags.push(
                    Diagnostic::error(
                        "L55-REG-002",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "Register R({}) at PC {pc} exceeds maxstacksize {}",
                            raw.b, proto.maxstacksize
                        ),
                    )
                    .with_source(inst.source.clone()),
                );
            }
            _ => {}
        }

        // Register C bounds
        match op {
            Opcode55::Gettable
            | Opcode55::Add
            | Opcode55::Sub
            | Opcode55::Mul
            | Opcode55::Mod
            | Opcode55::Pow
            | Opcode55::Div
            | Opcode55::Idiv
            | Opcode55::Band
            | Opcode55::Bor
            | Opcode55::Bxor
            | Opcode55::Shl
            | Opcode55::Shr
            | Opcode55::Getvarg
                if raw.c >= proto.maxstacksize =>
            {
                diags.push(
                    Diagnostic::error(
                        "L55-REG-003",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "Register R({}) at PC {pc} exceeds maxstacksize {}",
                            raw.c, proto.maxstacksize
                        ),
                    )
                    .with_source(inst.source.clone()),
                );
            }
            Opcode55::Settabup | Opcode55::Settable | Opcode55::Seti | Opcode55::Setfield
                if raw.k == 0 && raw.c >= proto.maxstacksize =>
            {
                diags.push(
                    Diagnostic::error(
                        "L55-REG-003",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "Register R({}) at PC {pc} exceeds maxstacksize {}",
                            raw.c, proto.maxstacksize
                        ),
                    )
                    .with_source(inst.source.clone()),
                );
            }
            _ => {}
        }

        // Constant bounds
        match op {
            Opcode55::Loadk => {
                if (raw.bx as usize) >= num_constants {
                    diags.push(
                        Diagnostic::error(
                            "L55-CONST-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "Constant index {} exceeds table size {num_constants} at PC {pc}",
                                raw.bx
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode55::Getfield | Opcode55::Gettabup | Opcode55::SelfOp => {
                if (raw.c as usize) >= num_constants {
                    diags.push(
                        Diagnostic::error(
                            "L55-CONST-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "Constant index {} exceeds table size {num_constants} at PC {pc}",
                                raw.c
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode55::Setfield | Opcode55::Settabup | Opcode55::Mmbink | Opcode55::Eqk => {
                if (raw.b as usize) >= num_constants {
                    diags.push(
                        Diagnostic::error(
                            "L55-CONST-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "Constant index {} exceeds table size {num_constants} at PC {pc}",
                                raw.b
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode55::Addk
            | Opcode55::Subk
            | Opcode55::Mulk
            | Opcode55::Modk
            | Opcode55::Powk
            | Opcode55::Divk
            | Opcode55::Idivk
            | Opcode55::Bandk
            | Opcode55::Bork
            | Opcode55::Bxork
                if raw.c as usize >= num_constants =>
            {
                diags.push(
                    Diagnostic::error(
                        "L55-CONST-002",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "Constant index {} exceeds table size {num_constants} at PC {pc}",
                            raw.c
                        ),
                    )
                    .with_source(inst.source.clone()),
                );
            }
            _ => {}
        }
        // These four store a constant when k is set, and a register otherwise.
        match op {
            Opcode55::Settabup | Opcode55::Settable | Opcode55::Seti | Opcode55::Setfield
                if raw.k != 0 && raw.c as usize >= num_constants =>
            {
                diags.push(
                    Diagnostic::error(
                        "L55-CONST-002",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "Constant index {} exceeds table size {num_constants} at PC {pc}",
                            raw.c
                        ),
                    )
                    .with_source(inst.source.clone()),
                );
            }
            Opcode55::Errnnil if raw.bx > 0 => {
                let k_idx = (raw.bx - 1) as usize;
                if k_idx >= num_constants {
                    diags.push(
                        Diagnostic::error(
                            "L55-CONST-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!("Constant index {k_idx} exceeds table size {num_constants} at PC {pc}"),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            _ => {}
        }

        // Upvalue bounds
        match op {
            Opcode55::Getupval | Opcode55::Setupval | Opcode55::Gettabup => {
                if (raw.b as usize) >= num_upvalues {
                    diags.push(
                        Diagnostic::error(
                            "L55-UPVAL-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "Upvalue index {} exceeds count {num_upvalues} at PC {pc}",
                                raw.b
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode55::Settabup if (raw.a as usize) >= num_upvalues => {
                diags.push(
                    Diagnostic::error(
                        "L55-UPVAL-002",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "Upvalue index {} exceeds count {num_upvalues} at PC {pc}",
                            raw.a
                        ),
                    )
                    .with_source(inst.source.clone()),
                );
            }
            _ => {}
        }

        // Prototype bounds
        if op == Opcode55::Closure && (raw.bx as usize) >= num_protos {
            diags.push(
                Diagnostic::error(
                    "L55-PROTO-002",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!(
                        "Child prototype index {} exceeds count {num_protos} at PC {pc}",
                        raw.bx
                    ),
                )
                .with_source(inst.source.clone()),
            );
        }

        if op == Opcode55::Closure {
            if let Some(fault) = proto
                .protos
                .get(raw.bx as usize)
                .and_then(|child| proto.missing_capture(child))
            {
                diags.push(
                    Diagnostic::error(
                        "L55-UPVAL-002",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!("{fault} (PC {pc})"),
                    )
                    .with_source(inst.source.clone()),
                );
            }
        }

        // Fixed register span checks
        match op {
            Opcode55::Loadnil => {
                let end_reg = raw.a as u16 + raw.b as u16;
                if end_reg >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L55-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "LOADNIL register span R({})..R({}) exceeds maxstacksize {} at PC {pc}",
                                raw.a, end_reg, proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode55::Concat => {
                if raw.b > 0 {
                    let end_reg = raw.a as u16 + raw.b as u16 - 1;
                    if end_reg >= proto.maxstacksize as u16 {
                        diags.push(
                            Diagnostic::error(
                                "L55-REG-SPAN-001",
                                DiagnosticCategory::Instruction,
                                inst_id.clone(),
                                format!(
                                    "CONCAT register span R({})..R({}) exceeds maxstacksize {} at PC {pc}",
                                    raw.a, end_reg, proto.maxstacksize
                                ),
                            )
                            .with_source(inst.source.clone()),
                        );
                    }
                }
            }
            Opcode55::SelfOp => {
                if (raw.a as u16 + 1) >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L55-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "SELF target register span R({})..R({}) exceeds maxstacksize {} at PC {pc}",
                                raw.a, raw.a as u16 + 1, proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode55::Call | Opcode55::Tailcall => {
                if raw.b > 1 {
                    let arg_end = raw.a as u16 + raw.b as u16 - 1;
                    if arg_end >= proto.maxstacksize as u16 {
                        diags.push(
                            Diagnostic::error(
                                "L55-REG-SPAN-001",
                                DiagnosticCategory::Instruction,
                                inst_id.clone(),
                                format!(
                                    "CALL argument register span R({})..R({}) exceeds maxstacksize {} at PC {pc}",
                                    raw.a as u16 + 1, arg_end, proto.maxstacksize
                                ),
                            )
                            .with_source(inst.source.clone()),
                        );
                    }
                }
                if op == Opcode55::Call && raw.c > 1 {
                    let ret_end = raw.a as u16 + raw.c as u16 - 2;
                    if ret_end >= proto.maxstacksize as u16 {
                        diags.push(
                            Diagnostic::error(
                                "L55-REG-SPAN-001",
                                DiagnosticCategory::Instruction,
                                inst_id.clone(),
                                format!(
                                    "CALL return register span R({})..R({}) exceeds maxstacksize {} at PC {pc}",
                                    raw.a, ret_end, proto.maxstacksize
                                ),
                            )
                            .with_source(inst.source.clone()),
                        );
                    }
                }
            }
            Opcode55::Return => {
                if raw.b > 1 {
                    let ret_end = raw.a as u16 + raw.b as u16 - 2;
                    if ret_end >= proto.maxstacksize as u16 {
                        diags.push(
                            Diagnostic::error(
                                "L55-REG-SPAN-001",
                                DiagnosticCategory::Instruction,
                                inst_id.clone(),
                                format!(
                                    "RETURN register span R({})..R({}) exceeds maxstacksize {} at PC {pc}",
                                    raw.a, ret_end, proto.maxstacksize
                                ),
                            )
                            .with_source(inst.source.clone()),
                        );
                    }
                }
            }
            Opcode55::Forloop | Opcode55::Forprep => {
                if (raw.a as u16 + 2) >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L55-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "FOR loop register span R({})..R({}) exceeds maxstacksize {} at PC {pc}",
                                raw.a, raw.a as u16 + 2, proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode55::Tforcall => {
                // The call frame is copied to A+3..=A+5; C results then land from A+3.
                let span_end = raw.a as u16 + (2 + raw.c as u16).max(5);
                if span_end >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L55-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "TFORCALL register span R({})..R({}) exceeds maxstacksize {} at PC {pc}",
                                raw.a, span_end, proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode55::Setlist | Opcode55::Vararg | Opcode55::Tforprep | Opcode55::Tforloop => {
                let a = u16::from(raw.a);
                let last = match op {
                    Opcode55::Setlist => a + u16::from(raw.vb),
                    // With k, B holds the vararg table.
                    Opcode55::Vararg if raw.k != 0 => {
                        u16::from(raw.b).max(a + u16::from(raw.c).saturating_sub(2))
                    }
                    Opcode55::Vararg => a + u16::from(raw.c).saturating_sub(2),
                    _ => a + 3,
                };
                if last >= u16::from(proto.maxstacksize) {
                    diags.push(
                        Diagnostic::error(
                            "L55-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "{} register span R({a})..R({last}) exceeds maxstacksize {}",
                                op.name(),
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            _ => {}
        }
    }

    for child in &proto.protos {
        if *limit_reached || diags.len() >= MAX_DIAGNOSTICS {
            *limit_reached = true;
            return;
        }
        validate_proto(child, diags, limit_reached);
    }
}
