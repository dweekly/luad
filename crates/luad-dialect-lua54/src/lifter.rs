//! Semantic instruction lifting for Lua 5.4 bytecode operations.

use std::sync::Arc;

use luad_core::id::StableId;
use luad_core::ir::{EffectTarget, ImplicitEffect, SemanticInstruction, TypedOperand};
use luad_core::model::{ConstantValue, Prototype};
use luad_core::provenance::Confidence;
use luad_core::scalar::render_constant;

use crate::disasm::{event_name, extended_c, loop_target};
use crate::opcodes::{Opcode54, RawInstruction54};
use crate::validator::{pairing_and_operand_fault, short_name};

/// Lift all physical instructions of a Lua 5.4 prototype into normalized semantic IR.
pub fn lift_proto_lua54(proto: &Prototype) -> Vec<SemanticInstruction> {
    (0..proto.instructions.len())
        .filter_map(|pc| lift_instruction_lua54(proto, pc))
        .collect()
}

/// Lift one instruction within its owning prototype.
#[must_use]
pub fn lift_instruction_lua54(proto: &Prototype, pc: usize) -> Option<SemanticInstruction> {
    let raw_at = |pc: usize| {
        proto
            .instructions
            .get(pc)
            .map(|inst| RawInstruction54::decode(inst.raw_word))
    };
    Some(lift_instruction_54(
        proto,
        pc,
        proto.instructions.get(pc)?,
        raw_at(pc)?,
        raw_at(pc + 1),
        pc.checked_sub(1).and_then(raw_at),
    ))
}

/// Tried when an operand has no `__le`: `a <= b` becomes `not (b < a)`. This is the
/// `LUA_COMPAT_LT_LE` build option, which Lua 5.4's own makefile turns on.
const LE_COMPAT_EVENT: &str = "__lt";

fn lift_instruction_54(
    proto: &Prototype,
    pc: usize,
    inst: &luad_core::model::InstructionWord,
    raw: RawInstruction54,
    next: Option<RawInstruction54>,
    prev: Option<RawInstruction54>,
) -> SemanticInstruction {
    let id = StableId::instruction(proto.path.clone(), pc);
    let raw_word = inst.raw_word;
    let raw_hex = inst.raw_hex.clone();
    let source = inst.source.clone();

    let Some(op) = raw.opcode else {
        return SemanticInstruction {
            id,
            pc,
            raw_word,
            raw_hex,
            mnemonic: format!("UNKNOWN_0x{:02x}", raw.opcode_num),
            operands: vec![],
            reads: vec![],
            writes: vec![],
            implicit_effects: vec![],
            metamethod_fallbacks: vec![],
            jump_target: None,
            companion_pc: None,
            always_transfers: false,
            confidence: Confidence::Unverified,
            source_citations: vec![],

            explanation: format!("Unrecognized opcode index {}", raw.opcode_num),
            source,
        };
    };

    let mnemonic = op.name().to_string();
    let mut operands = Vec::new();
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    let mut implicit_effects = Vec::new();
    let mut metamethod_fallbacks = Vec::new();
    let mut jump_target = None;
    let mut always_transfers = false;
    let mut companion_pc = None;
    let mut confidence = Confidence::Reviewed;
    let explanation;

    // Helper closures
    let get_const_val = |idx: usize| -> ConstantValue {
        proto
            .constants
            .get(idx)
            .map(|c| c.value.clone())
            .unwrap_or(ConstantValue::Nil)
    };

    let get_upval_name = |idx: u8| -> Option<Arc<str>> {
        proto
            .upvalues
            .get(idx as usize)
            .and_then(|u| u.name.as_ref().map(|n| n.display.clone()))
    };

    match op {
        Opcode54::Move => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            reads.push(EffectTarget::Register { index: raw.b });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Copy value from R({}) into R({})", raw.b, raw.a);
        }
        Opcode54::Loadi => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::ImmediateInt {
                value: raw.sbx as i64,
            });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Load integer constant {} into R({})", raw.sbx, raw.a);
        }
        Opcode54::Loadf => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::ImmediateFloat {
                value: raw.sbx as f64,
            });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Load float constant {}.0 into R({})", raw.sbx, raw.a);
        }
        Opcode54::Loadk => {
            let k_idx = raw.bx as usize;
            let k_val = get_const_val(k_idx);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Constant {
                index: k_idx,
                value: k_val.clone(),
            });
            reads.push(EffectTarget::Constant { index: k_idx });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!(
                "Load constant K[{k_idx}] ({}) into R({})",
                render_constant(&k_val),
                raw.a
            );
        }
        Opcode54::Loadkx => {
            let extra_ax = next
                .filter(|n| n.opcode == Some(Opcode54::Extraarg))
                .map_or(usize::MAX, |n| n.ax as usize);
            let k_val = get_const_val(extra_ax);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Constant {
                index: extra_ax,
                value: k_val.clone(),
            });
            reads.push(EffectTarget::Constant { index: extra_ax });
            writes.push(EffectTarget::Register { index: raw.a });
            if extra_ax != usize::MAX {
                companion_pc = Some(pc + 1);
                implicit_effects.push(ImplicitEffect::CompanionPair {
                    companion_pc: pc + 1,
                    companion_role: "EXTRAARG (Ax constant index)".to_string(),
                });
            }
            explanation = format!("Load extended constant K[{extra_ax}] into R({})", raw.a);
        }
        Opcode54::Loadfalse => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Flag { value: false });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Set R({}) to false", raw.a);
        }
        Opcode54::Lfalseskip => {
            always_transfers = true;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Flag { value: false });
            writes.push(EffectTarget::Register { index: raw.a });
            let skip_pc = pc + 2;
            implicit_effects.push(ImplicitEffect::ConditionalSkip {
                skip_target_pc: skip_pc,
            });
            explanation = format!(
                "Set R({}) to false and skip next instruction (jump to PC {skip_pc})",
                raw.a
            );
        }
        Opcode54::Loadtrue => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Flag { value: true });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Set R({}) to true", raw.a);
        }
        Opcode54::Loadnil => {
            let end_reg = raw.a.saturating_add(raw.b);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: raw.b as usize + 1,
                is_variable: false,
            });
            writes.push(EffectTarget::RegisterRange {
                start: raw.a,
                end: end_reg,
            });
            explanation = format!("Set registers R({})..=R({end_reg}) to nil", raw.a);
        }
        Opcode54::Getupval => {
            let up_name = get_upval_name(raw.b);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Upvalue {
                index: raw.b,
                name: up_name.clone(),
            });
            reads.push(EffectTarget::Upvalue {
                index: raw.b,
                name: up_name.clone(),
            });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!(
                "Read upvalue [{}] ({}) into R({})",
                raw.b,
                short_name(up_name.as_deref()),
                raw.a
            );
        }
        Opcode54::Setupval => {
            let up_name = get_upval_name(raw.b);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Upvalue {
                index: raw.b,
                name: up_name.clone(),
            });
            reads.push(EffectTarget::Register { index: raw.a });
            writes.push(EffectTarget::Upvalue {
                index: raw.b,
                name: up_name.clone(),
            });
            explanation = format!(
                "Write R({}) into upvalue [{}] ({})",
                raw.a,
                raw.b,
                short_name(up_name.as_deref())
            );
        }
        Opcode54::Gettabup => {
            let up_name = get_upval_name(raw.b);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Upvalue {
                index: raw.b,
                name: up_name.clone(),
            });
            // The key is always a constant; k is not used.
            operands.push(TypedOperand::Constant {
                index: raw.c as usize,
                value: get_const_val(raw.c as usize),
            });
            reads.push(EffectTarget::Constant {
                index: raw.c as usize,
            });
            reads.push(EffectTarget::Upvalue {
                index: raw.b,
                name: up_name,
            });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethod_fallbacks.push("__index".to_string());
            explanation = format!(
                "R({}) := UpValue[{}][K[{}]] (fallback __index)",
                raw.a, raw.b, raw.c
            );
        }
        Opcode54::Gettable => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            operands.push(TypedOperand::Register { index: raw.c });
            reads.push(EffectTarget::Register { index: raw.b });
            reads.push(EffectTarget::Register { index: raw.c });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethod_fallbacks.push("__index".to_string());
            explanation = format!(
                "R({}) := R({})[R({})] (fallback __index)",
                raw.a, raw.b, raw.c
            );
        }
        Opcode54::Geti => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            operands.push(TypedOperand::ImmediateInt {
                value: raw.c as i64,
            });
            reads.push(EffectTarget::Register { index: raw.b });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethod_fallbacks.push("__index".to_string());
            explanation = format!("R({}) := R({})[{}] (fallback __index)", raw.a, raw.b, raw.c);
        }
        Opcode54::Getfield => {
            let k_val = get_const_val(raw.c as usize);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            operands.push(TypedOperand::Constant {
                index: raw.c as usize,
                value: k_val,
            });
            reads.push(EffectTarget::Register { index: raw.b });
            reads.push(EffectTarget::Constant {
                index: raw.c as usize,
            });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethod_fallbacks.push("__index".to_string());
            explanation = format!(
                "R({}) := R({})[K[{}]] (fallback __index)",
                raw.a, raw.b, raw.c
            );
        }
        Opcode54::Settabup => {
            let up_name = get_upval_name(raw.a);
            operands.push(TypedOperand::Upvalue {
                index: raw.a,
                name: up_name.clone(),
            });
            // The key is always a constant; k selects how the value operand C is read.
            operands.push(TypedOperand::Constant {
                index: raw.b as usize,
                value: get_const_val(raw.b as usize),
            });
            reads.push(EffectTarget::Constant {
                index: raw.b as usize,
            });
            let val_str = if raw.k != 0 {
                operands.push(TypedOperand::Constant {
                    index: raw.c as usize,
                    value: get_const_val(raw.c as usize),
                });
                reads.push(EffectTarget::Constant {
                    index: raw.c as usize,
                });
                format!("K[{}]", raw.c)
            } else {
                operands.push(TypedOperand::Register { index: raw.c });
                reads.push(EffectTarget::Register { index: raw.c });
                format!("R({})", raw.c)
            };
            // Storing a field reads the upvalue that holds the table; the upvalue itself
            // keeps its value.
            reads.push(EffectTarget::Upvalue {
                index: raw.a,
                name: up_name,
            });
            metamethod_fallbacks.push("__newindex".to_string());
            explanation = format!(
                "UpValue[{}][K[{}]] := {val_str} (fallback __newindex)",
                raw.a, raw.b
            );
        }
        Opcode54::Settable => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            let val_str = if raw.k != 0 {
                let k_val = get_const_val(raw.c as usize);
                operands.push(TypedOperand::Constant {
                    index: raw.c as usize,
                    value: k_val,
                });
                reads.push(EffectTarget::Constant {
                    index: raw.c as usize,
                });
                format!("K[{}]", raw.c)
            } else {
                operands.push(TypedOperand::Register { index: raw.c });
                reads.push(EffectTarget::Register { index: raw.c });
                format!("R({})", raw.c)
            };
            reads.push(EffectTarget::Register { index: raw.a });
            reads.push(EffectTarget::Register { index: raw.b });
            metamethod_fallbacks.push("__newindex".to_string());
            explanation = format!(
                "R({})[R({})] := {val_str} (fallback __newindex)",
                raw.a, raw.b
            );
        }
        Opcode54::Seti => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::ImmediateInt {
                value: raw.b as i64,
            });
            let val_str = if raw.k != 0 {
                let k_val = get_const_val(raw.c as usize);
                operands.push(TypedOperand::Constant {
                    index: raw.c as usize,
                    value: k_val,
                });
                reads.push(EffectTarget::Constant {
                    index: raw.c as usize,
                });
                format!("K[{}]", raw.c)
            } else {
                operands.push(TypedOperand::Register { index: raw.c });
                reads.push(EffectTarget::Register { index: raw.c });
                format!("R({})", raw.c)
            };
            reads.push(EffectTarget::Register { index: raw.a });
            metamethod_fallbacks.push("__newindex".to_string());
            explanation = format!("R({})[{}] := {val_str} (fallback __newindex)", raw.a, raw.b);
        }
        Opcode54::Setfield => {
            let k_key = get_const_val(raw.b as usize);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Constant {
                index: raw.b as usize,
                value: k_key,
            });
            let val_str = if raw.k != 0 {
                let k_val = get_const_val(raw.c as usize);
                operands.push(TypedOperand::Constant {
                    index: raw.c as usize,
                    value: k_val,
                });
                reads.push(EffectTarget::Constant {
                    index: raw.c as usize,
                });
                format!("K[{}]", raw.c)
            } else {
                operands.push(TypedOperand::Register { index: raw.c });
                reads.push(EffectTarget::Register { index: raw.c });
                format!("R({})", raw.c)
            };
            reads.push(EffectTarget::Register { index: raw.a });
            reads.push(EffectTarget::Constant {
                index: raw.b as usize,
            });
            metamethod_fallbacks.push("__newindex".to_string());
            explanation = format!(
                "R({})[K[{}]] := {val_str} (fallback __newindex)",
                raw.a, raw.b
            );
        }
        Opcode54::Newtable => {
            // B holds log2(hash size) + 1, and C the low part of the array size.
            let hash_size = match raw.b {
                0 => Some(0),
                b => (b <= crate::validator::MAX_TABLE_HASH_FIELD).then(|| 1usize << (b - 1)),
            };
            let extra = next.filter(|n| n.opcode == Some(Opcode54::Extraarg));
            let array_size = extended_c(proto, pc, &raw);
            operands.push(TypedOperand::Register { index: raw.a });
            for size in [hash_size, array_size].into_iter().flatten() {
                operands.push(TypedOperand::Count {
                    value: size,
                    is_variable: false,
                });
            }
            writes.push(EffectTarget::Register { index: raw.a });
            if extra.is_some() {
                companion_pc = Some(pc + 1);
                implicit_effects.push(ImplicitEffect::CompanionPair {
                    companion_pc: pc + 1,
                    companion_role: "EXTRAARG (Ax array size)".to_string(),
                });
            }
            explanation = format!(
                "Allocate new table in R({}) (hash size: {}, array size: {})",
                raw.a,
                hash_size.unwrap_or(0),
                array_size.unwrap_or(0)
            );
        }
        Opcode54::SelfOp => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            let key_str = if raw.k != 0 {
                let k_val = get_const_val(raw.c as usize);
                operands.push(TypedOperand::Constant {
                    index: raw.c as usize,
                    value: k_val,
                });
                reads.push(EffectTarget::Constant {
                    index: raw.c as usize,
                });
                format!("K[{}]", raw.c)
            } else {
                operands.push(TypedOperand::Register { index: raw.c });
                reads.push(EffectTarget::Register { index: raw.c });
                format!("R({})", raw.c)
            };
            reads.push(EffectTarget::Register { index: raw.b });
            writes.push(EffectTarget::Register { index: raw.a });
            writes.push(EffectTarget::Register {
                index: raw.a.saturating_add(1),
            });
            metamethod_fallbacks.push("__index".to_string());
            explanation = format!(
                "R({}) := R({})[{}]; R({}) := R({}) (method lookup)",
                raw.a,
                raw.b,
                key_str,
                raw.a.saturating_add(1),
                raw.b
            );
        }
        Opcode54::Addi | Opcode54::Shri | Opcode54::Shli => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            operands.push(TypedOperand::ImmediateInt {
                value: raw.sc as i64,
            });
            reads.push(EffectTarget::Register { index: raw.b });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = match op {
                Opcode54::Addi => format!("R({}) := R({}) + {}", raw.a, raw.b, raw.sc),
                Opcode54::Shri => format!("R({}) := R({}) >> {}", raw.a, raw.b, raw.sc),
                // SHLI shifts the immediate by the register.
                _ => format!("R({}) := {} << R({})", raw.a, raw.sc, raw.b),
            };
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
            let k_val = get_const_val(raw.c as usize);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            operands.push(TypedOperand::Constant {
                index: raw.c as usize,
                value: k_val,
            });
            reads.push(EffectTarget::Register { index: raw.b });
            reads.push(EffectTarget::Constant {
                index: raw.c as usize,
            });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("R({}) := R({}) {} K[{}]", raw.a, raw.b, op.name(), raw.c);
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
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            operands.push(TypedOperand::Register { index: raw.c });
            reads.push(EffectTarget::Register { index: raw.b });
            reads.push(EffectTarget::Register { index: raw.c });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("R({}) := R({}) {} R({})", raw.a, raw.b, op.name(), raw.c);
        }
        Opcode54::Mmbin | Opcode54::Mmbini | Opcode54::Mmbink => {
            let owner = prev
                .filter(|word| word.opcode.and_then(Opcode54::metamethod_companion) == Some(op));
            companion_pc = owner.map(|_| pc - 1);
            let event = event_name(raw.c);
            let tm = event.unwrap_or("(none)");
            metamethod_fallbacks.extend(event.map(str::to_string));
            operands.push(TypedOperand::Register { index: raw.a });
            reads.push(EffectTarget::Register { index: raw.a });
            match op {
                Opcode54::Mmbin => {
                    operands.push(TypedOperand::Register { index: raw.b });
                    reads.push(EffectTarget::Register { index: raw.b });
                }
                Opcode54::Mmbini => operands.push(TypedOperand::ImmediateInt {
                    value: raw.sb as i64,
                }),
                _ => {
                    operands.push(TypedOperand::Constant {
                        index: raw.b as usize,
                        value: get_const_val(raw.b as usize),
                    });
                    reads.push(EffectTarget::Constant {
                        index: raw.b as usize,
                    });
                }
            }
            operands.push(TypedOperand::ExtraArg {
                value: raw.c as u32,
            });
            if op != Opcode54::Mmbin {
                operands.push(TypedOperand::Flag { value: raw.k != 0 });
            }
            // The result goes to the destination of the arithmetic instruction, which skips
            // this one when it writes the result itself.
            if let Some(owner) = owner {
                writes.push(EffectTarget::Register { index: owner.a });
                implicit_effects.push(ImplicitEffect::CompanionPair {
                    companion_pc: pc - 1,
                    companion_role: format!("Metamethod fallback {tm}"),
                });
                explanation = format!(
                    "Call metamethod {tm} into R({}) if the arithmetic at PC {} couldn't use its operands directly; otherwise skipped",
                    owner.a,
                    pc - 1
                );
            } else {
                confidence = Confidence::Unverified;
                explanation = format!(
                    "Metamethod {tm} without the arithmetic instruction it must follow; its result has no destination"
                );
            }
        }

        Opcode54::Unm => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            reads.push(EffectTarget::Register { index: raw.b });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethod_fallbacks.push("__unm".to_string());
            explanation = format!(
                "R({}) := -R({}) (unary minus, fallback __unm)",
                raw.a, raw.b
            );
        }
        Opcode54::Bnot => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            reads.push(EffectTarget::Register { index: raw.b });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethod_fallbacks.push("__bnot".to_string());
            explanation = format!(
                "R({}) := ~R({}) (bitwise not, fallback __bnot)",
                raw.a, raw.b
            );
        }
        Opcode54::Not => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            reads.push(EffectTarget::Register { index: raw.b });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("R({}) := not R({}) (logical not)", raw.a, raw.b);
        }
        Opcode54::Len => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            reads.push(EffectTarget::Register { index: raw.b });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethod_fallbacks.push("__len".to_string());
            explanation = format!(
                "R({}) := #R({}) (length operator, fallback __len)",
                raw.a, raw.b
            );
        }
        Opcode54::Concat => {
            let end_reg = raw.a.saturating_add(raw.b).saturating_sub(1);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: raw.b as usize,
                is_variable: false,
            });
            reads.push(EffectTarget::RegisterRange {
                start: raw.a,
                end: end_reg,
            });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethod_fallbacks.push("__concat".to_string());
            explanation = format!(
                "R({}) := R({})....R({end_reg}) (string concatenation)",
                raw.a, raw.a
            );
        }
        Opcode54::Close => {
            operands.push(TypedOperand::Register { index: raw.a });
            implicit_effects.push(ImplicitEffect::CloseUpvalues {
                min_register: raw.a,
            });
            explanation = format!("Close all active upvalues at or above R({})", raw.a);
        }
        Opcode54::Tbc => {
            operands.push(TypedOperand::Register { index: raw.a });
            reads.push(EffectTarget::Register { index: raw.a });
            metamethod_fallbacks.push("__close".to_string());
            explanation = format!(
                "Mark R({}) as a to-be-closed variable (will invoke __close on scope exit)",
                raw.a
            );
        }
        Opcode54::Jmp => {
            let dest_pc = (pc as i32 + 1 + raw.sj) as usize;
            let dest_id = StableId::instruction(proto.path.clone(), dest_pc);
            operands.push(TypedOperand::Jump {
                offset: raw.sj,
                target_pc: dest_pc,
                target_id: dest_id,
            });
            jump_target = Some(dest_pc);
            reads.push(EffectTarget::JumpTarget { pc: dest_pc });
            explanation = format!("Unconditional jump by offset {} to PC {dest_pc}", raw.sj);
        }
        Opcode54::Eqi | Opcode54::Lti | Opcode54::Lei | Opcode54::Gti | Opcode54::Gei => {
            let skip_pc = pc + 2;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::ImmediateInt {
                value: raw.sb as i64,
            });
            operands.push(TypedOperand::Flag { value: raw.k != 0 });
            reads.push(EffectTarget::Register { index: raw.a });
            implicit_effects.push(ImplicitEffect::ConditionalSkip {
                skip_target_pc: skip_pc,
            });
            // `a > n` calls the same metamethod as `n < a`. EQI never calls one.
            let (op_sym, event) = match op {
                Opcode54::Lti => ("<", Some("__lt")),
                Opcode54::Lei => ("<=", Some("__le")),
                Opcode54::Gti => (">", Some("__lt")),
                Opcode54::Gei => (">=", Some("__le")),
                _ => ("==", None),
            };
            metamethod_fallbacks.extend(event.map(str::to_string));
            if event == Some("__le") {
                metamethod_fallbacks.push(LE_COMPAT_EVENT.to_string());
            }
            // C records that the source wrote the number as a float; a metamethod receives it so.
            let float_suffix = if raw.c != 0 { ".0" } else { "" };
            explanation = format!(
                "if ((R({}) {} {}{float_suffix}) != {}) then skip next instruction (jump to PC {skip_pc})",
                raw.a,
                op_sym,
                raw.sb,
                raw.k != 0
            );
        }
        Opcode54::Eq | Opcode54::Lt | Opcode54::Le | Opcode54::Eqk | Opcode54::Test => {
            let skip_pc = pc + 2;
            operands.push(TypedOperand::Register { index: raw.a });
            reads.push(EffectTarget::Register { index: raw.a });
            let condition = match op {
                Opcode54::Test => format!("not R({})", raw.a),
                Opcode54::Eqk => {
                    operands.push(TypedOperand::Constant {
                        index: raw.b as usize,
                        value: get_const_val(raw.b as usize),
                    });
                    reads.push(EffectTarget::Constant {
                        index: raw.b as usize,
                    });
                    // Compares without metamethods.
                    format!("(R({}) == K[{}])", raw.a, raw.b)
                }
                _ => {
                    operands.push(TypedOperand::Register { index: raw.b });
                    reads.push(EffectTarget::Register { index: raw.b });
                    let (symbol, event) = match op {
                        Opcode54::Eq => ("==", "__eq"),
                        Opcode54::Lt => ("<", "__lt"),
                        _ => ("<=", "__le"),
                    };
                    metamethod_fallbacks.push(event.to_string());
                    if op == Opcode54::Le {
                        metamethod_fallbacks.push(LE_COMPAT_EVENT.to_string());
                    }
                    format!("(R({}) {symbol} R({}))", raw.a, raw.b)
                }
            };
            operands.push(TypedOperand::Flag { value: raw.k != 0 });
            implicit_effects.push(ImplicitEffect::ConditionalSkip {
                skip_target_pc: skip_pc,
            });
            explanation = if op == Opcode54::Test {
                format!(
                    "if ({condition} == {}) then skip next instruction (jump to PC {skip_pc})",
                    raw.k != 0
                )
            } else {
                format!(
                    "if ({condition} != {}) then skip next instruction (jump to PC {skip_pc})",
                    raw.k != 0
                )
            };
        }
        Opcode54::Testset => {
            let skip_pc = pc + 2;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b });
            operands.push(TypedOperand::Flag { value: raw.k != 0 });
            reads.push(EffectTarget::Register { index: raw.b });
            writes.push(EffectTarget::Register { index: raw.a });
            implicit_effects.push(ImplicitEffect::ConditionalSkip {
                skip_target_pc: skip_pc,
            });
            explanation = format!(
                "if (not R({}) == {}) then skip next instruction (jump to PC {skip_pc}), else R({}) := R({})",
                raw.b,
                raw.k != 0,
                raw.a,
                raw.b
            );
        }

        Opcode54::Call => {
            let num_args = raw.b;
            let num_results = raw.c;

            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: if num_args > 0 {
                    (num_args - 1) as usize
                } else {
                    0
                },
                is_variable: num_args == 0,
            });
            operands.push(TypedOperand::Count {
                value: if num_results > 0 {
                    (num_results - 1) as usize
                } else {
                    0
                },
                is_variable: num_results == 0,
            });

            reads.push(EffectTarget::Register { index: raw.a });
            if num_args > 1 {
                reads.push(EffectTarget::RegisterRange {
                    start: raw.a.saturating_add(1),
                    end: raw.a.saturating_add(num_args).saturating_sub(1),
                });
            } else if num_args == 0 {
                reads.push(EffectTarget::RegisterRangeToTop {
                    start: raw.a.saturating_add(1),
                });
            }

            if num_results > 1 {
                writes.push(EffectTarget::RegisterRange {
                    start: raw.a,
                    end: raw.a.saturating_add(num_results).saturating_sub(2),
                });
            } else if num_results == 0 {
                writes.push(EffectTarget::RegisterRangeToTop { start: raw.a });
            }

            metamethod_fallbacks.push("__call".to_string());
            let args_str = if num_args == 0 {
                "top".to_string()
            } else {
                format!("{}", num_args - 1)
            };
            let rets_str = if num_results == 0 {
                "top".to_string()
            } else {
                format!("{}", num_results - 1)
            };
            explanation = format!(
                "Call function in R({}) with {args_str} arguments, expecting {rets_str} results",
                raw.a
            );
        }
        Opcode54::Tailcall => {
            let num_args = raw.b;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: usize::from(num_args.saturating_sub(1)),
                is_variable: num_args == 0,
            });
            reads.push(EffectTarget::Register { index: raw.a });
            if num_args > 1 {
                reads.push(EffectTarget::RegisterRange {
                    start: raw.a.saturating_add(1),
                    end: raw.a.saturating_add(num_args - 1),
                });
            } else if num_args == 0 {
                reads.push(EffectTarget::RegisterRangeToTop {
                    start: raw.a.saturating_add(1),
                });
            }
            if raw.k != 0 {
                implicit_effects.push(ImplicitEffect::CloseUpvalues { min_register: 0 });
            }
            metamethod_fallbacks.push("__call".to_string());
            explanation = format!("Tail-call function in R({})", raw.a);
        }
        Opcode54::Return => {
            let num_ret = raw.b;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: if num_ret > 0 {
                    (num_ret - 1) as usize
                } else {
                    0
                },
                is_variable: num_ret == 0,
            });
            if num_ret > 1 {
                reads.push(EffectTarget::RegisterRange {
                    start: raw.a,
                    end: raw.a.saturating_add(num_ret).saturating_sub(2),
                });
            } else if num_ret == 0 {
                reads.push(EffectTarget::RegisterRangeToTop { start: raw.a });
            }
            if raw.k != 0 {
                implicit_effects.push(ImplicitEffect::CloseUpvalues { min_register: 0 });
            }
            explanation = format!("Return values from R({})", raw.a);
        }
        Opcode54::Return0 => {
            explanation = "Return with 0 values".to_string();
        }
        Opcode54::Return1 => {
            operands.push(TypedOperand::Register { index: raw.a });
            reads.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Return single value in R({})", raw.a);
        }
        Opcode54::Forprep => {
            // An empty loop is skipped entirely: execution continues after the FORLOOP.
            let exit_pc = pc + 2 + raw.bx as usize;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Jump {
                offset: raw.bx as i32 + 1,
                target_pc: exit_pc,
                target_id: StableId::instruction(proto.path.clone(), exit_pc),
            });
            jump_target = Some(exit_pc);
            reads.push(EffectTarget::RegisterRange {
                start: raw.a,
                end: raw.a.saturating_add(2),
            });
            // Replaces the limit with an iteration count and sets the control variable.
            writes.push(EffectTarget::RegisterRange {
                start: raw.a,
                end: raw.a.saturating_add(3),
            });
            explanation = format!(
                "Prepare numeric for-loop at R({}); if it runs zero times jump to PC {exit_pc}",
                raw.a
            );
        }
        Opcode54::Forloop => {
            let loop_dest = loop_target(pc, &raw).unwrap_or(usize::MAX);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Jump {
                offset: -(raw.bx as i32),
                target_pc: loop_dest,
                target_id: StableId::instruction(proto.path.clone(), loop_dest),
            });
            jump_target = Some(loop_dest);
            reads.push(EffectTarget::RegisterRange {
                start: raw.a,
                end: raw.a.saturating_add(2),
            });
            writes.push(EffectTarget::RegisterRange {
                start: raw.a,
                end: raw.a.saturating_add(1),
            });
            writes.push(EffectTarget::Register {
                index: raw.a.saturating_add(3),
            });
            explanation = format!(
                "Step numeric for-loop at R({}); if it runs again jump back to PC {loop_dest}",
                raw.a
            );
        }
        Opcode54::Tforprep => {
            always_transfers = true;
            let jump_dest = pc + 1 + raw.bx as usize;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Jump {
                offset: raw.bx as i32,
                target_pc: jump_dest,
                target_id: StableId::instruction(proto.path.clone(), jump_dest),
            });
            jump_target = Some(jump_dest);
            reads.push(EffectTarget::Register {
                index: raw.a.saturating_add(3),
            });
            metamethod_fallbacks.push("__close".to_string());
            explanation = format!(
                "Initialize generic for-loop at R({}) and jump to PC {jump_dest}",
                raw.a
            );
        }
        Opcode54::Tforcall => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::ImmediateInt {
                value: raw.c as i64,
            });
            reads.push(EffectTarget::RegisterRange {
                start: raw.a,
                end: raw.a.saturating_add(2),
            });
            // The call itself is built in A+4..=A+6, whatever the number of results.
            writes.push(EffectTarget::RegisterRange {
                start: raw.a.saturating_add(4),
                end: raw.a.saturating_add(3).saturating_add(raw.c.max(3)),
            });
            metamethod_fallbacks.push("__call".to_string());
            explanation = format!(
                "Call iterator function R({}): return {} results into R({})..R({})",
                raw.a,
                raw.c,
                raw.a.saturating_add(4),
                raw.a.saturating_add(3).saturating_add(raw.c)
            );
        }
        Opcode54::Tforloop => {
            let loop_dest = loop_target(pc, &raw).unwrap_or(usize::MAX);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Jump {
                offset: -(raw.bx as i32),
                target_pc: loop_dest,
                target_id: StableId::instruction(proto.path.clone(), loop_dest),
            });
            jump_target = Some(loop_dest);
            let result = raw.a.saturating_add(4);
            let control = raw.a.saturating_add(2);
            reads.push(EffectTarget::Register { index: result });
            writes.push(EffectTarget::Register { index: control });
            explanation = format!(
                "if (R({result}) != nil) then R({control}) := R({result}) and jump back to PC {loop_dest}"
            );
        }

        Opcode54::Setlist => {
            let count = raw.b;
            let first_index = extended_c(proto, pc, &raw).map(|offset| offset.saturating_add(1));
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: count as usize,
                is_variable: count == 0,
            });
            reads.push(EffectTarget::Register { index: raw.a });
            if count == 0 {
                reads.push(EffectTarget::RegisterRangeToTop {
                    start: raw.a.saturating_add(1),
                });
            } else {
                reads.push(EffectTarget::RegisterRange {
                    start: raw.a.saturating_add(1),
                    end: raw.a.saturating_add(count),
                });
                if let Some(first_index) = first_index {
                    implicit_effects.push(ImplicitEffect::SetListBatch {
                        start_index: first_index,
                        count: count as usize,
                    });
                }
            }
            if raw.k != 0 && first_index.is_some() {
                companion_pc = Some(pc + 1);
                implicit_effects.push(ImplicitEffect::CompanionPair {
                    companion_pc: pc + 1,
                    companion_role: "EXTRAARG (Ax list index)".to_string(),
                });
            }
            explanation = format!(
                "Set list elements into table in R({}), starting at index {}",
                raw.a,
                first_index.unwrap_or(0)
            );
        }
        Opcode54::Closure => {
            let child_path = proto.path.child(raw.bx as usize);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Prototype {
                index: raw.bx as usize,
                path: child_path.clone(),
            });
            reads.push(EffectTarget::Prototype {
                index: raw.bx as usize,
                path: child_path,
            });
            let captures = proto.protos.get(raw.bx as usize).map(|p| &p.upvalues);
            for capture in captures.into_iter().flatten() {
                if capture.instack != 0 {
                    reads.push(EffectTarget::Register { index: capture.idx });
                    implicit_effects.push(ImplicitEffect::CaptureUpvalue {
                        register: capture.idx,
                    });
                } else {
                    reads.push(EffectTarget::Upvalue {
                        index: capture.idx,
                        name: None,
                    });
                }
            }
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!(
                "Instantiate closure for child prototype {} into R({})",
                raw.bx, raw.a
            );
        }
        Opcode54::Vararg => {
            let num_results = raw.c;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: if num_results > 0 {
                    (num_results - 1) as usize
                } else {
                    0
                },
                is_variable: num_results == 0,
            });
            if num_results > 1 {
                writes.push(EffectTarget::RegisterRange {
                    start: raw.a,
                    end: raw.a.saturating_add(num_results - 2),
                });
            } else if num_results == 0 {
                writes.push(EffectTarget::RegisterRangeToTop { start: raw.a });
            }
            explanation = format!("Load vararg values into R({})", raw.a);
        }
        Opcode54::Varargprep => {
            operands.push(TypedOperand::Count {
                value: raw.a as usize,
                is_variable: false,
            });
            explanation = format!(
                "Adjust stack frame for vararg function (fixed parameters: {})",
                raw.a
            );
        }
        Opcode54::Extraarg => {
            operands.push(TypedOperand::ExtraArg { value: raw.ax });
            companion_pc = prev.map(|_| pc - 1);
            explanation = format!(
                "Extra argument container (Ax = {}) for previous instruction at PC {}",
                raw.ax,
                pc.saturating_sub(1)
            );
        }
    }

    // Operands that name nothing have no value to show, and the rest of an instruction the
    // VM can't run as described is only what its fields say.
    let explanation = if let Some(fault) = pairing_and_operand_fault(proto, pc, op, &raw) {
        confidence = Confidence::Unverified;
        operands.retain(|operand| match operand {
            TypedOperand::Constant { index, .. } => *index < proto.constants.len(),
            TypedOperand::Upvalue { index, .. } => usize::from(*index) < proto.upvalues.len(),
            TypedOperand::Jump { target_pc, .. } => *target_pc < proto.instructions.len(),
            _ => true,
        });
        let exists = |effect: &EffectTarget| match effect {
            EffectTarget::Constant { index } => *index < proto.constants.len(),
            EffectTarget::Upvalue { index, .. } => usize::from(*index) < proto.upvalues.len(),
            EffectTarget::JumpTarget { pc } => *pc < proto.instructions.len(),
            _ => true,
        };
        reads.retain(exists);
        writes.retain(exists);
        jump_target = jump_target.filter(|target| *target < proto.instructions.len());
        fault
    } else {
        explanation
    };

    SemanticInstruction {
        id,
        pc,
        raw_word,
        raw_hex,
        mnemonic,
        operands,
        reads,
        writes,
        implicit_effects,
        metamethod_fallbacks,
        jump_target,
        companion_pc,
        always_transfers,
        confidence,
        source_citations: vec![format!("lua-5.4.8:src/lvm.c:OP_{}", op.name())],

        explanation,
        source,
    }
}
