//! Production disassembly emitter for Lua 5.4 bytecode.

#![forbid(unsafe_code)]

use luad_core::diagnostic::{Diagnostic, DiagnosticCategory, Severity};
use luad_core::disasm::{
    DisassembledInstruction, DisassembledOperand, DisassembledPrototype, EncodedOperands,
    OperandKind, ResolvedFact,
};
use luad_core::id::StableId;
use luad_core::model::{ConstantValue, Prototype};
use luad_core::provenance::{Confidence, SourceLocation};
use luad_core::scalar::{render_byte_string, render_constant, BYTE_STRING_PREVIEW_BYTES};

use crate::opcodes::{Opcode54, RawInstruction54};

/// Produce structured, typed disassembly for a Lua 5.4 prototype and all child prototypes.
#[must_use]
pub fn disassemble_proto_lua54(proto: &Prototype) -> DisassembledPrototype {
    let source_name = proto.source_name.as_ref().map(|s| s.display.clone());
    let mut instructions = Vec::with_capacity(proto.instructions.len());
    let mut proto_diagnostics = Vec::new();

    for (pc, line) in proto.line_numbers().into_iter().enumerate() {
        if let Some(instruction) = disassemble_instruction_at_lua54(proto, pc, line) {
            proto_diagnostics.extend(instruction.diagnostics.clone());
            instructions.push(instruction);
        }
    }

    let mut child_protos = Vec::with_capacity(proto.protos.len());
    for child in &proto.protos {
        let child_disasm = disassemble_proto_lua54(child);
        proto_diagnostics.extend(child_disasm.diagnostics.clone());
        child_protos.push(child_disasm);
    }

    DisassembledPrototype {
        id: proto.id.clone(),
        source_name,
        line_defined: proto.line_defined,
        last_line_defined: proto.last_line_defined,
        numparams: proto.numparams,
        is_vararg: proto.is_vararg != 0,
        maxstacksize: proto.maxstacksize,
        instructions,
        diagnostics: proto_diagnostics,
        child_protos,
    }
}

/// The instruction at `pc` as it appears in the listing of its prototype: one that is
/// followed by a word that belongs to it points forward to that word.
///
/// `line` is this instruction's entry in [`Prototype::line_numbers`], zero when unknown.
///
/// `None` when `pc` is past the end of the code.
#[must_use]
pub fn disassemble_instruction_at_lua54(
    proto: &Prototype,
    pc: usize,
    line: usize,
) -> Option<DisassembledInstruction> {
    let word = proto.instructions.get(pc)?.raw_word;
    let mut instruction = disassemble_word(proto, pc, word, line);
    let next = proto.instructions.get(pc + 1);
    if next.is_some_and(|next| {
        matches!(
            RawInstruction54::decode(next.raw_word).opcode,
            Some(Opcode54::Mmbin | Opcode54::Mmbini | Opcode54::Mmbink | Opcode54::Extraarg)
        )
    }) {
        instruction.companion_pc = Some(pc + 1);
    }
    Some(instruction)
}

/// Disassemble a single Lua 5.4 instruction word within its owning prototype context.
#[must_use]
pub fn disassemble_instruction_lua54(
    proto: &Prototype,
    pc: usize,
    raw_word: u32,
) -> DisassembledInstruction {
    disassemble_word(proto, pc, raw_word, proto.get_line_for_pc(pc))
}

fn disassemble_word(
    proto: &Prototype,
    pc: usize,
    raw_word: u32,
    line: usize,
) -> DisassembledInstruction {
    let raw = RawInstruction54::decode(raw_word);
    let raw_hex = format!("0x{:08x}", raw_word);
    let inst_id = match &proto.id {
        StableId::Proto(path) => StableId::Instruction {
            proto: path.clone(),
            pc,
        },
        other => other.clone(),
    };

    let source = proto
        .instructions
        .get(pc)
        .map(|i| i.source.clone())
        .unwrap_or_else(|| SourceLocation::new(0, &raw_word.to_le_bytes()));

    let line = Some(line).filter(|&line| line > 0);

    let encoded_operands = EncodedOperands {
        a: raw.a,
        b: raw.b as u32,
        c: raw.c as u32,
        k: raw.k,
        bx: raw.bx,
        sbx: raw.sbx,
        ax: raw.ax,
        sb: raw.sb,
        sc: raw.sc,
        sj: raw.sj,
    };

    let mut diagnostics = Vec::new();

    let Some(op) = raw.opcode else {
        let diag = Diagnostic {
            code: "L54-INVALID-OPCODE".to_string(),
            category: DiagnosticCategory::Instruction,
            severity: Severity::Error,
            target: inst_id.clone(),
            message: format!("Unrecognized Lua 5.4 opcode byte 0x{:02x}", raw.opcode_num),
            source: Some(source.clone()),
            evidence: None,
            suggested_action: None,
            help_topic: None,
        };
        diagnostics.push(diag);

        return DisassembledInstruction {
            id: inst_id,
            pc,
            raw_word,
            raw_hex,
            mnemonic: format!("UNKNOWN_0x{:02x}", raw.opcode_num),
            opcode_num: raw.opcode_num,
            role: "instruction".to_string(),
            encoded_operands,
            line,
            operands: vec![],
            jump_target: None,
            companion_pc: None,
            metamethod: None,
            comment: None,
            confidence: Confidence::Unverified,
            source,
            diagnostics,
        };
    };

    let mnemonic = op.name().to_string();
    let opcode_num = raw.opcode_num;
    let mut operands = Vec::new();
    let mut jump_target = None;
    let mut companion_pc = None;
    let mut metamethod = None;
    let mut comment = None;
    let mut role = "instruction".to_string();

    match op {
        Opcode54::Move | Opcode54::Unm | Opcode54::Bnot | Opcode54::Not | Opcode54::Len => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
        }

        Opcode54::Loadnil => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("B", raw.b as u64));
            comment = Some(format!("{} out", u16::from(raw.b) + 1));
        }

        Opcode54::Concat => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("B", raw.b as u64));
        }

        Opcode54::Getupval | Opcode54::Setupval => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_upval("B", raw.b, proto));
            comment = upvalue_name(proto, raw.b);
        }

        Opcode54::Loadi | Opcode54::Loadf => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_signed("sBx", raw.sbx as i64));
        }

        Opcode54::Loadk => {
            operands.push(op_reg("A", raw.a));
            let bx = raw.bx as usize;
            let res = resolve_const(proto, bx, &inst_id, &source, &mut diagnostics);
            let prev = res.as_ref().map(|c| c.preview.clone());
            operands.push(op_const("Bx", raw.bx as u64, res));
            comment = prev;
        }

        Opcode54::Loadkx => {
            operands.push(op_reg("A", raw.a));
            if pc + 1 < proto.instructions.len() {
                companion_pc = Some(pc + 1);
                let next_raw = RawInstruction54::decode(proto.instructions[pc + 1].raw_word);
                if next_raw.opcode == Some(Opcode54::Extraarg) {
                    let ax = next_raw.ax as usize;
                    let res = resolve_const(proto, ax, &inst_id, &source, &mut diagnostics);
                    let prev = res.as_ref().map(|c| c.preview.clone());
                    operands.push(op_const("Ax", next_raw.ax as u64, res));
                    comment = prev;
                }
            }
        }

        Opcode54::Loadfalse => {
            if raw.k != 0 {
                operands.push(op_reg_tagged("A", raw.a, true));
            } else {
                operands.push(op_reg("A", raw.a));
            }
        }

        Opcode54::Lfalseskip | Opcode54::Loadtrue => {
            operands.push(op_reg("A", raw.a));
        }

        Opcode54::Gettabup => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_upval("B", raw.b, proto));
            let c_idx = raw.c as usize;
            let res = resolve_const(proto, c_idx, &inst_id, &source, &mut diagnostics);
            let upval_name = upvalue_name(proto, raw.b).unwrap_or_else(|| "-".to_string());
            let prev = res
                .as_ref()
                .map(|c| format!("{} {}", upval_name, c.preview));
            operands.push(op_const("C", raw.c as u64, res));
            comment = prev;
        }

        Opcode54::Gettable => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            operands.push(op_reg("C", raw.c));
        }

        Opcode54::Geti => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            operands.push(op_unsigned("C", raw.c as u64));
        }

        Opcode54::Getfield => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            let c_idx = raw.c as usize;
            let res = resolve_const(proto, c_idx, &inst_id, &source, &mut diagnostics);
            let prev = res.as_ref().map(|c| c.preview.clone());
            operands.push(op_const("C", raw.c as u64, res));
            comment = prev;
        }

        Opcode54::Settabup => {
            operands.push(op_upval("A", raw.a, proto));
            let b_idx = raw.b as usize;
            let res_b = resolve_const(proto, b_idx, &inst_id, &source, &mut diagnostics);
            let table = upvalue_name(proto, raw.a).unwrap_or_else(|| "-".to_string());
            let key = res_b.as_ref().map(|c| c.preview.clone());
            operands.push(op_const("B", raw.b as u64, res_b));
            let (op_c, value) = op_rk_c(proto, &raw, &inst_id, &source, &mut diagnostics);
            operands.push(op_c);
            comment = key.map(|key| match value {
                Some(value) => format!("{table} {key} {value}"),
                None => format!("{table} {key}"),
            });
        }

        Opcode54::Settable => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            let (op_c, value) = op_rk_c(proto, &raw, &inst_id, &source, &mut diagnostics);
            operands.push(op_c);
            comment = value;
        }

        Opcode54::Seti => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("B", raw.b as u64));
            let (op_c, value) = op_rk_c(proto, &raw, &inst_id, &source, &mut diagnostics);
            operands.push(op_c);
            comment = value;
        }

        Opcode54::Setfield => {
            operands.push(op_reg("A", raw.a));
            let b_idx = raw.b as usize;
            let res_b = resolve_const(proto, b_idx, &inst_id, &source, &mut diagnostics);
            let key = res_b.as_ref().map(|c| c.preview.clone());
            operands.push(op_const("B", raw.b as u64, res_b));
            let (op_c, value) = op_rk_c(proto, &raw, &inst_id, &source, &mut diagnostics);
            operands.push(op_c);
            comment = key.map(|key| match value {
                Some(value) => format!("{key} {value}"),
                None => key,
            });
        }

        Opcode54::Newtable => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("B", raw.b as u64));
            operands.push(op_unsigned("C", raw.c as u64));
            // The array size, as luac prints it. B encodes the hash size.
            comment = extended_c(proto, pc, &raw).map(|size| size.to_string());
        }

        Opcode54::SelfOp => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            let (op_c, key) = op_rk_c(proto, &raw, &inst_id, &source, &mut diagnostics);
            operands.push(op_c);
            comment = key;
        }

        Opcode54::Addi | Opcode54::Shri | Opcode54::Shli => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            operands.push(op_signed("sC", raw.sc as i64));
        }

        Opcode54::Addk
        | Opcode54::Subk
        | Opcode54::Mulk
        | Opcode54::Modk
        | Opcode54::Powk
        | Opcode54::Divk
        | Opcode54::Idivk
        | Opcode54::Bandk
        | Opcode54::Bork
        | Opcode54::Bxork => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            let c_idx = raw.c as usize;
            let res = resolve_const(proto, c_idx, &inst_id, &source, &mut diagnostics);
            let prev = res.as_ref().map(|c| c.preview.clone());
            operands.push(op_const("C", raw.c as u64, res));
            comment = prev;
        }

        Opcode54::Add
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
        | Opcode54::Shr => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            operands.push(op_reg("C", raw.c));
        }

        Opcode54::Mmbin => {
            role = "companion".to_string();
            if pc > 0 {
                companion_pc = Some(pc - 1);
            }
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            operands.push(op_unsigned("C", raw.c as u64));
            let tm = event_name(raw.c);
            metamethod = tm.map(str::to_string);
            comment = metamethod.clone();
        }

        Opcode54::Mmbini => {
            role = "companion".to_string();
            if pc > 0 {
                companion_pc = Some(pc - 1);
            }
            operands.push(op_reg("A", raw.a));
            operands.push(op_signed("sB", raw.sb as i64));
            operands.push(op_unsigned("C", raw.c as u64));
            operands.push(op_flag("k", raw.k));
            let tm = event_name(raw.c);
            metamethod = tm.map(str::to_string);
            let flip = if raw.k != 0 { " flip" } else { "" };
            comment = tm.map(|tm| format!("{tm}{flip}"));
        }

        Opcode54::Mmbink => {
            role = "companion".to_string();
            if pc > 0 {
                companion_pc = Some(pc - 1);
            }
            operands.push(op_reg("A", raw.a));
            let b_idx = raw.b as usize;
            let res = resolve_const(proto, b_idx, &inst_id, &source, &mut diagnostics);
            let prev = res.as_ref().map(|c| c.preview.clone());
            operands.push(op_const("B", raw.b as u64, res));
            operands.push(op_unsigned("C", raw.c as u64));
            operands.push(op_flag("k", raw.k));
            let tm = event_name(raw.c);
            metamethod = tm.map(str::to_string);
            let flip = if raw.k != 0 { " flip" } else { "" };
            comment = tm.map(|tm| match prev {
                Some(p) => format!("{tm} {p}{flip}"),
                None => format!("{tm}{flip}"),
            });
        }

        Opcode54::Close | Opcode54::Tbc => {
            operands.push(op_reg("A", raw.a));
        }

        Opcode54::Jmp => {
            operands.push(op_signed("sJ", raw.sj as i64));
            let target = (pc as i32 + 1 + raw.sj) as usize;
            jump_target = Some(target);
            comment = Some(format!("to {target}"));
        }

        Opcode54::Eq | Opcode54::Lt | Opcode54::Le => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            operands.push(op_flag("k", raw.k));
        }

        Opcode54::Eqk => {
            operands.push(op_reg("A", raw.a));
            let b_idx = raw.b as usize;
            let res = resolve_const(proto, b_idx, &inst_id, &source, &mut diagnostics);
            let prev = res.as_ref().map(|c| c.preview.clone());
            operands.push(op_const("B", raw.b as u64, res));
            operands.push(op_flag("k", raw.k));
            comment = prev;
        }

        Opcode54::Eqi | Opcode54::Lti | Opcode54::Lei | Opcode54::Gti | Opcode54::Gei => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_signed("sB", raw.sb as i64));
            operands.push(op_flag("k", raw.k));
        }

        Opcode54::Test => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_flag("k", raw.k));
        }

        Opcode54::Testset => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_reg("B", raw.b));
            operands.push(op_flag("k", raw.k));
        }

        Opcode54::Call => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("B", raw.b as u64));
            operands.push(op_unsigned("C", raw.c as u64));
            comment = Some(format!(
                "{} in {} out",
                count_or_all(raw.b),
                count_or_all(raw.c)
            ));
        }

        Opcode54::Tailcall => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("B", raw.b as u64));
            operands.push(op_unsigned_tagged("C", raw.c as u64, raw.k != 0));
            comment = Some(format!("{} in", count_or_all(raw.b)));
        }

        Opcode54::Return => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("B", raw.b as u64));
            operands.push(op_unsigned_tagged("C", raw.c as u64, raw.k != 0));
            comment = Some(format!("{} out", count_or_all(raw.b)));
        }

        Opcode54::Return0 => {}

        Opcode54::Return1 => {
            operands.push(op_reg("A", raw.a));
        }

        Opcode54::Forloop => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("Bx", raw.bx as u64));
            jump_target = loop_target(pc, &raw);
            comment = jump_target.map(|target| format!("to {target}"));
        }

        Opcode54::Forprep => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("Bx", raw.bx as u64));
            // Taken only when the loop runs zero times; skips the FORLOOP too.
            let target = pc + 2 + raw.bx as usize;
            jump_target = Some(target);
            comment = Some(format!("exit to {target}"));
        }

        Opcode54::Tforprep => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("Bx", raw.bx as u64));
            // Always jumps to the loop's TFORCALL.
            let target = pc + 1 + raw.bx as usize;
            jump_target = Some(target);
            comment = Some(format!("to {target}"));
        }

        Opcode54::Tforcall => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("C", raw.c as u64));
        }

        Opcode54::Tforloop => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("Bx", raw.bx as u64));
            jump_target = loop_target(pc, &raw);
            comment = jump_target.map(|target| format!("to {target}"));
        }

        Opcode54::Setlist => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned("B", raw.b as u64));
            operands.push(op_unsigned("C", raw.c as u64));
            if raw.k != 0 {
                comment = extended_c(proto, pc, &raw).map(|size| size.to_string());
            }
        }

        Opcode54::Closure => {
            operands.push(op_reg("A", raw.a));
            let bx = raw.bx as usize;
            let res_proto = if let Some(child) = proto.protos.get(bx) {
                Some(ResolvedFact::Prototype {
                    index: bx,
                    id: child.id.clone(),
                })
            } else {
                diagnostics.push(Diagnostic {
                    code: "L54-OOB-PROTO".to_string(),
                    category: DiagnosticCategory::Instruction,
                    severity: Severity::Error,
                    target: inst_id.clone(),
                    message: format!(
                        "Prototype index {bx} out of bounds (child proto table length {})",
                        proto.protos.len()
                    ),
                    source: Some(source.clone()),
                    evidence: None,
                    suggested_action: None,
                    help_topic: None,
                });
                None
            };
            operands.push(DisassembledOperand {
                name: "Bx".to_string(),
                kind: OperandKind::ImmediateUnsigned {
                    value: raw.bx as u64,
                },
                display: format!("{}", raw.bx),
                resolved: res_proto,
            });
        }

        Opcode54::Vararg => {
            operands.push(op_reg("A", raw.a));
            operands.push(op_unsigned_tagged("C", raw.c as u64, raw.k != 0));
            comment = Some(format!("{} out", count_or_all(raw.c)));
        }

        Opcode54::Varargprep => {
            operands.push(op_reg("A", raw.a));
        }

        Opcode54::Extraarg => {
            role = "extra_argument".to_string();
            if pc > 0 {
                companion_pc = Some(pc - 1);
            }
            operands.push(op_unsigned("Ax", raw.ax as u64));
        }
    }

    // A jump out of the function has no target, and its comment would only name one.
    if jump_target.is_some_and(|target| target >= proto.instructions.len()) {
        jump_target = None;
        comment = None;
    }

    DisassembledInstruction {
        id: inst_id,
        pc,
        raw_word,
        raw_hex,
        mnemonic,
        opcode_num,
        role,
        encoded_operands,
        line,
        operands,
        jump_target,
        companion_pc,
        metamethod,
        comment,
        confidence: Confidence::Fact,
        source,
        diagnostics,
    }
}

fn op_reg(name: &str, reg: u8) -> DisassembledOperand {
    DisassembledOperand {
        name: name.to_string(),
        kind: OperandKind::Register { index: reg },
        display: format!("{reg}"),
        resolved: None,
    }
}

fn op_reg_tagged(name: &str, reg: u8, is_k: bool) -> DisassembledOperand {
    let display = if is_k {
        format!("{reg}k")
    } else {
        format!("{reg}")
    };
    DisassembledOperand {
        name: name.to_string(),
        kind: OperandKind::Register { index: reg },
        display,
        resolved: None,
    }
}

fn op_unsigned(name: &str, val: u64) -> DisassembledOperand {
    DisassembledOperand {
        name: name.to_string(),
        kind: OperandKind::ImmediateUnsigned { value: val },
        display: format!("{val}"),
        resolved: None,
    }
}

fn op_unsigned_tagged(name: &str, val: u64, is_k: bool) -> DisassembledOperand {
    let display = if is_k {
        format!("{val}k")
    } else {
        format!("{val}")
    };
    DisassembledOperand {
        name: name.to_string(),
        kind: OperandKind::ImmediateUnsigned { value: val },
        display,
        resolved: None,
    }
}

fn op_signed(name: &str, val: i64) -> DisassembledOperand {
    DisassembledOperand {
        name: name.to_string(),
        kind: OperandKind::ImmediateSigned { value: val },
        display: format!("{val}"),
        resolved: None,
    }
}

fn op_flag(name: &str, val: u8) -> DisassembledOperand {
    DisassembledOperand {
        name: name.to_string(),
        kind: OperandKind::Flag { value: val },
        display: format!("{val}"),
        resolved: None,
    }
}

fn op_upval(name: &str, idx: u8, proto: &Prototype) -> DisassembledOperand {
    let upval_id = match &proto.id {
        StableId::Proto(path) => StableId::Upvalue {
            proto: path.clone(),
            index: idx as usize,
        },
        other => other.clone(),
    };
    DisassembledOperand {
        name: name.to_string(),
        kind: OperandKind::Register { index: idx },
        display: format!("{idx}"),
        resolved: proto
            .upvalues
            .get(idx as usize)
            .map(|upvalue| ResolvedFact::Upvalue {
                index: idx,
                id: upval_id,
                name: upvalue.name.as_ref().map(|name| name.display.clone()),
            }),
    }
}

/// A call, return or vararg count, which is encoded plus one with 0 meaning "up to the top".
fn count_or_all(encoded: u8) -> String {
    match encoded {
        0 => "all".to_string(),
        n => (n - 1).to_string(),
    }
}

/// Name of an upvalue for a comment, when the chunk still has one. A long name is cut, because
/// every use repeats it.
fn upvalue_name(proto: &Prototype, idx: u8) -> Option<String> {
    let name = proto.upvalues.get(idx as usize)?.name.as_ref()?;
    if name.raw_bytes.len() > BYTE_STRING_PREVIEW_BYTES {
        return Some(render_byte_string(&name.raw_bytes));
    }
    Some(name.display.to_string())
}

/// Operand C of instructions that read a constant when k is set and a register otherwise,
/// with the constant's preview.
fn op_rk_c(
    proto: &Prototype,
    raw: &RawInstruction54,
    inst_id: &StableId,
    source: &SourceLocation,
    diagnostics: &mut Vec<Diagnostic>,
) -> (DisassembledOperand, Option<String>) {
    if raw.k == 0 {
        return (op_reg("C", raw.c), None);
    }
    let res = resolve_const_tagged(proto, raw.c as usize, true, inst_id, source, diagnostics);
    let preview = res.as_ref().map(|c| c.preview.clone());
    (op_const("C", raw.c as u64, res), preview)
}

/// Operand C widened by the EXTRAARG word that follows, as NEWTABLE and SETLIST use it.
///
/// `None` when that word is missing, because its part of the number is then unknown.
pub(crate) fn extended_c(proto: &Prototype, pc: usize, raw: &RawInstruction54) -> Option<usize> {
    if raw.k == 0 {
        return Some(raw.c as usize);
    }
    let next = RawInstruction54::decode(proto.instructions.get(pc + 1)?.raw_word);
    (next.opcode == Some(Opcode54::Extraarg)).then(|| {
        (next.ax as usize)
            .saturating_mul(256)
            .saturating_add(raw.c as usize)
    })
}

/// Where `FORLOOP` and `TFORLOOP` jump back to, or `None` for a jump before the function.
pub(crate) fn loop_target(pc: usize, raw: &RawInstruction54) -> Option<usize> {
    (pc + 1).checked_sub(raw.bx as usize)
}

fn op_const(name: &str, idx: u64, res: Option<ResolvedConstInfo>) -> DisassembledOperand {
    let is_k_tagged = res.as_ref().map(|r| r.is_k).unwrap_or(false);
    let display = if is_k_tagged {
        format!("{idx}k")
    } else {
        format!("{idx}")
    };
    DisassembledOperand {
        name: name.to_string(),
        kind: OperandKind::ImmediateUnsigned { value: idx },
        display,
        resolved: res.map(|r| ResolvedFact::Constant {
            index: idx as usize,
            id: r.id,
            value: r.value,
            formatted_preview: r.preview,
        }),
    }
}

struct ResolvedConstInfo {
    id: StableId,
    value: ConstantValue,
    preview: String,
    is_k: bool,
}

fn resolve_const(
    proto: &Prototype,
    idx: usize,
    inst_id: &StableId,
    source: &SourceLocation,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<ResolvedConstInfo> {
    resolve_const_tagged(proto, idx, false, inst_id, source, diagnostics)
}

fn resolve_const_tagged(
    proto: &Prototype,
    idx: usize,
    is_k: bool,
    inst_id: &StableId,
    source: &SourceLocation,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<ResolvedConstInfo> {
    let Some(c) = proto.constants.get(idx) else {
        diagnostics.push(Diagnostic {
            code: "L54-OOB-CONSTANT".to_string(),
            category: DiagnosticCategory::Instruction,
            severity: Severity::Error,
            target: inst_id.clone(),
            message: format!(
                "Constant index {idx} out of bounds (constant table length {})",
                proto.constants.len()
            ),
            source: Some(source.clone()),
            evidence: None,
            suggested_action: None,
            help_topic: None,
        });
        return None;
    };

    let const_id = match &proto.id {
        StableId::Proto(path) => StableId::Constant {
            proto: path.clone(),
            index: idx,
        },
        other => other.clone(),
    };

    let preview = render_constant(&c.value);
    Some(ResolvedConstInfo {
        id: const_id,
        value: c.value.clone(),
        preview,
        is_k,
    })
}

/// The metamethod for an event number, in the order of `TMS` in `ltm.h`.
pub(crate) fn event_name(event: u8) -> Option<&'static str> {
    const NAMES: [&str; 25] = [
        "__index",
        "__newindex",
        "__gc",
        "__mode",
        "__len",
        "__eq",
        "__add",
        "__sub",
        "__mul",
        "__mod",
        "__pow",
        "__div",
        "__idiv",
        "__band",
        "__bor",
        "__bxor",
        "__shl",
        "__shr",
        "__unm",
        "__bnot",
        "__lt",
        "__le",
        "__concat",
        "__call",
        "__close",
    ];
    NAMES.get(usize::from(event)).copied()
}
