//! Structural and VM invariant validator for Lua 5.2 bytecode chunks.

use luad_core::diagnostic::{
    truncate_and_dedup_diagnostics, Diagnostic, DiagnosticCategory, Severity, Verdict,
};
use luad_core::model::{Chunk, Prototype};
use luad_core::provenance::SourceLocation;

use crate::opcodes::{Opcode52, RawInstruction52};

const MAX_DIAGNOSTICS: usize = 10_000;

/// Validate Lua 5.2 chunk invariants.
pub fn validate_chunk_lua52(chunk: &Chunk) -> (Verdict, Vec<Diagnostic>) {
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

fn uses_register_a(op: Opcode52) -> bool {
    !matches!(
        op,
        Opcode52::ExtraArg
            | Opcode52::Jmp
            | Opcode52::SetTabUp
            | Opcode52::Eq
            | Opcode52::Lt
            | Opcode52::Le
    )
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

    // 1. Stack bounds check
    if proto.maxstacksize > 250 {
        let diag = Diagnostic::warning(
            "L52-STACK-001",
            DiagnosticCategory::Structure,
            proto.id.clone(),
            format!("Unusually large maxstacksize: {}", proto.maxstacksize),
        )
        // The start only: the whole source repeats the bytes of every nested function.
        .with_source(SourceLocation::new(proto.source.byte_offset, &[]));
        diags.push(diag);
    }

    // 2. Validate instructions
    for (pc, inst) in proto.instructions.iter().enumerate() {
        if diags.len() >= MAX_DIAGNOSTICS {
            *limit_reached = true;
            return;
        }
        let raw = RawInstruction52::decode(inst.raw_word);
        let inst_id = inst.id.clone();

        let Some(op) = raw.opcode else {
            let diag = Diagnostic::error(
                "L52-OP-001",
                DiagnosticCategory::Instruction,
                inst_id.clone(),
                format!("Invalid opcode 0x{:02x} at PC {pc}", raw.opcode_num),
            )
            .with_source(inst.source.clone())
            .with_suggested_action("Check dialect version or decompilation flags");
            diags.push(diag);
            continue;
        };

        // Without one, Lua counts up to wherever the last call left the top.
        let previous = pc
            .checked_sub(1)
            .map(|before| proto.instructions[before].raw_word);
        let previous = previous.map(RawInstruction52::decode);
        if raw.takes_open_values() && !previous.is_some_and(|word| word.leaves_open_values()) {
            diags.push(
                Diagnostic::error(
                    "L52-OPEN-001",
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
        let reached = reached.map(|word| RawInstruction52::decode(word.raw_word));
        if let (Some(target), Some(taker)) = (target, reached.filter(|r| r.takes_open_values())) {
            diags.push(
                Diagnostic::error(
                    "L52-OPEN-001",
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
        // Companion pairing validation
        match op {
            Opcode52::LoadKx | Opcode52::SetList if op == Opcode52::LoadKx || raw.c == 0 => {
                let next = proto.instructions.get(pc + 1);
                let has_extra = next.is_some_and(|word| {
                    RawInstruction52::decode(word.raw_word).opcode == Some(Opcode52::ExtraArg)
                });
                if !has_extra {
                    diags.push(
                        Diagnostic::error(
                            "L52-COMPANION-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "{} at PC {pc} must be followed immediately by EXTRAARG",
                                op.name()
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            // These run the next word as a jump or a loop, whatever opcode it has.
            Opcode52::Eq
            | Opcode52::Lt
            | Opcode52::Le
            | Opcode52::Test
            | Opcode52::TestSet
            | Opcode52::TForCall => {
                let expected = if op == Opcode52::TForCall {
                    Opcode52::TForLoop
                } else {
                    Opcode52::Jmp
                };
                let next = proto.instructions.get(pc + 1);
                if next.and_then(|word| RawInstruction52::decode(word.raw_word).opcode)
                    != Some(expected)
                {
                    diags.push(
                        Diagnostic::error(
                            "L52-COMPANION-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "{} at PC {pc} must be followed immediately by {}",
                                op.name(),
                                expected.name()
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::ExtraArg => {
                let preceded_by_kx = if pc > 0 {
                    let prev_raw = RawInstruction52::decode(proto.instructions[pc - 1].raw_word);
                    prev_raw.opcode == Some(Opcode52::LoadKx)
                        || (prev_raw.opcode == Some(Opcode52::SetList) && prev_raw.c == 0)
                } else {
                    false
                };
                if !preceded_by_kx {
                    diags.push(
                        Diagnostic::error(
                            "L52-COMPANION-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!("EXTRAARG at PC {pc} must be preceded by LOADKX or SETLIST with C=0"),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            _ => {}
        }

        // Jump target bounds check
        match op {
            Opcode52::Jmp => {
                let dest_pc = (pc as i32 + 1) + raw.sbx;
                if dest_pc < 0 || dest_pc as usize >= num_insts {
                    diags.push(
                        Diagnostic::error(
                            "L52-JMP-001",
                            DiagnosticCategory::ControlFlow,
                            inst_id.clone(),
                            format!("Jump destination PC {dest_pc} out of bounds (total instructions: {num_insts})"),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
                if raw.a != 0 && (raw.a - 1) >= proto.maxstacksize {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "JMP close register R({}) at PC {pc} exceeds maxstacksize {}",
                                raw.a - 1,
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::ForLoop | Opcode52::ForPrep | Opcode52::TForLoop => {
                let dest_pc = (pc as i32 + 1) + raw.sbx;
                if dest_pc < 0 || dest_pc as usize >= num_insts {
                    diags.push(
                        Diagnostic::error(
                            "L52-JMP-001",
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
        if uses_register_a(op) && raw.a >= proto.maxstacksize {
            diags.push(
                Diagnostic::error(
                    "L52-REG-001",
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

        // Register B and Constant bounds
        match op {
            // SETUPVAL's B is an upvalue index (checked below); its source register is A.
            Opcode52::Move | Opcode52::Unm | Opcode52::Not | Opcode52::Len | Opcode52::TestSet => {
                if raw.b >= u16::from(proto.maxstacksize) {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "Source register R({}) at PC {pc} exceeds maxstacksize {}",
                                raw.b, proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::GetTable | Opcode52::SelfOp => {
                if raw.b >= u16::from(proto.maxstacksize) {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "Table register R({}) at PC {pc} exceeds maxstacksize {}",
                                raw.b, proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::Concat => {
                if raw.b >= u16::from(proto.maxstacksize) {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "Concat start register R({}) at PC {pc} exceeds maxstacksize {}",
                                raw.b, proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
                if raw.c >= u16::from(proto.maxstacksize) {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-003",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "Concat end register R({}) at PC {pc} exceeds maxstacksize {}",
                                raw.c, proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
                if raw.b > raw.c {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "Concat range invalid (R({}) > R({})) at PC {pc}",
                                raw.b, raw.c
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::SetTabUp
            | Opcode52::SetTable
            | Opcode52::Add
            | Opcode52::Sub
            | Opcode52::Mul
            | Opcode52::Div
            | Opcode52::Mod
            | Opcode52::Pow
            | Opcode52::Eq
            | Opcode52::Lt
            | Opcode52::Le => {
                if raw.is_b_k() {
                    let k_idx = raw.b_index_k();
                    if k_idx >= num_constants {
                        diags.push(
                            Diagnostic::error(
                                "L52-CONST-002",
                                DiagnosticCategory::Instruction,
                                inst_id.clone(),
                                format!("RK(B) constant index {k_idx} exceeds table size {num_constants} at PC {pc}"),
                            )
                            .with_source(inst.source.clone()),
                        );
                    }
                } else if raw.b >= u16::from(proto.maxstacksize) {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "RK(B) register R({}) at PC {pc} exceeds maxstacksize {}",
                                raw.b, proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::LoadK => {
                if raw.bx as usize >= num_constants {
                    diags.push(
                        Diagnostic::error(
                            "L52-CONST-002",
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
            Opcode52::ExtraArg if pc > 0 => {
                let prev_raw = RawInstruction52::decode(proto.instructions[pc - 1].raw_word);
                if prev_raw.opcode == Some(Opcode52::LoadKx) && raw.ax as usize >= num_constants {
                    diags.push(
                        Diagnostic::error(
                            "L52-CONST-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "EXTRAARG constant index {} exceeds table size {num_constants} at PC {pc}",
                                raw.ax
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            _ => {}
        }

        // Register C and RK(C) bounds
        match op {
            Opcode52::GetTabUp
            | Opcode52::GetTable
            | Opcode52::SetTabUp
            | Opcode52::SetTable
            | Opcode52::SelfOp
            | Opcode52::Add
            | Opcode52::Sub
            | Opcode52::Mul
            | Opcode52::Div
            | Opcode52::Mod
            | Opcode52::Pow
            | Opcode52::Eq
            | Opcode52::Lt
            | Opcode52::Le => {
                if raw.is_c_k() {
                    let k_idx = raw.c_index_k();
                    if k_idx >= num_constants {
                        diags.push(
                            Diagnostic::error(
                                "L52-CONST-002",
                                DiagnosticCategory::Instruction,
                                inst_id.clone(),
                                format!("RK(C) constant index {k_idx} exceeds table size {num_constants} at PC {pc}"),
                            )
                            .with_source(inst.source.clone()),
                        );
                    }
                } else if raw.c >= u16::from(proto.maxstacksize) {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-003",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "RK(C) register R({}) at PC {pc} exceeds maxstacksize {}",
                                raw.c, proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            _ => {}
        }

        // Upvalue operand bounds
        match op {
            Opcode52::GetUpval | Opcode52::SetUpval | Opcode52::GetTabUp => {
                if raw.b as usize >= num_upvalues {
                    diags.push(
                        Diagnostic::error(
                            "L52-UPVAL-002",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!("Upvalue index {} exceeds declared upvalues count {num_upvalues} at PC {pc}", raw.b),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::SetTabUp if raw.a as usize >= num_upvalues => {
                diags.push(
                    Diagnostic::error(
                        "L52-UPVAL-002",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!("Table upvalue index {} exceeds declared upvalues count {num_upvalues} at PC {pc}", raw.a),
                    )
                    .with_source(inst.source.clone()),
                );
            }
            _ => {}
        }

        // Prototype operand bounds
        if op == Opcode52::Closure && raw.bx as usize >= num_protos {
            diags.push(
                Diagnostic::error(
                    "L52-PROTO-002",
                    DiagnosticCategory::Instruction,
                    inst_id.clone(),
                    format!("CLOSURE prototype index {} exceeds sub-prototypes count {num_protos} at PC {pc}", raw.bx),
                )
                .with_source(inst.source.clone()),
            );
        }

        if op == Opcode52::Closure {
            if let Some(fault) = proto
                .protos
                .get(raw.bx as usize)
                .and_then(|child| proto.missing_capture(child))
            {
                diags.push(
                    Diagnostic::error(
                        "L52-UPVAL-002",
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
            Opcode52::LoadNil => {
                if raw.a as u16 + raw.b >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "LOADNIL register span R({})..R({}) exceeds maxstacksize {}",
                                raw.a,
                                raw.a as u16 + raw.b,
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::SelfOp => {
                if raw.a as u16 + 1 >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "SELF target register window R({})..R({}) exceeds maxstacksize {}",
                                raw.a,
                                raw.a as u16 + 1,
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::Call => {
                if raw.b > 1 && (raw.a as u16 + raw.b - 1) >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "CALL argument register window exceeds maxstacksize {} at PC {pc}",
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
                if raw.c > 1 && (raw.a as u16 + raw.c - 2) >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "CALL return register window exceeds maxstacksize {} at PC {pc}",
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::TailCall => {
                if raw.b > 1 && (raw.a as u16 + raw.b - 1) >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!("TAILCALL argument register window exceeds maxstacksize {} at PC {pc}", proto.maxstacksize),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::Return => {
                if raw.b > 1 && (raw.a as u16 + raw.b - 2) >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "RETURN register window exceeds maxstacksize {} at PC {pc}",
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::ForLoop => {
                if raw.a as u16 + 3 >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "FORLOOP internal registers R({})..R({}) exceed maxstacksize {}",
                                raw.a,
                                raw.a as u16 + 3,
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::ForPrep => {
                if raw.a as u16 + 2 >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "FORPREP internal registers R({})..R({}) exceed maxstacksize {}",
                                raw.a,
                                raw.a as u16 + 2,
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::TForCall => {
                // The call's three values are copied to A+3 and up, where its C results land.
                if (raw.a as u16 + 2 + raw.c.max(3)) >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "TFORCALL return window exceeds maxstacksize {} at PC {pc}",
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::TForLoop => {
                if raw.a as u16 + 1 >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "TFORLOOP state registers exceed maxstacksize {} at PC {pc}",
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::SetList => {
                if raw.b > 0 && (raw.a as u16 + raw.b) >= proto.maxstacksize as u16 {
                    diags.push(
                        Diagnostic::error(
                            "L52-REG-SPAN-001",
                            DiagnosticCategory::Instruction,
                            inst_id.clone(),
                            format!(
                                "SETLIST values window exceeds maxstacksize {} at PC {pc}",
                                proto.maxstacksize
                            ),
                        )
                        .with_source(inst.source.clone()),
                    );
                }
            }
            Opcode52::VarArg
                if raw.b > 1 && (raw.a as u16 + raw.b - 2) >= proto.maxstacksize as u16 =>
            {
                diags.push(
                    Diagnostic::error(
                        "L52-REG-SPAN-001",
                        DiagnosticCategory::Instruction,
                        inst_id.clone(),
                        format!(
                            "VARARG destination register window exceeds maxstacksize {} at PC {pc}",
                            proto.maxstacksize
                        ),
                    )
                    .with_source(inst.source.clone()),
                );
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
