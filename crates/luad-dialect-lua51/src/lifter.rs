//! Semantic lifter for Lua 5.1 bytecode.

use luad_core::id::StableId;
use luad_core::ir::{EffectTarget, ImplicitEffect, SemanticInstruction, TypedOperand};
use luad_core::model::{ConstantValue, Prototype};
use luad_core::provenance::Confidence;

use crate::opcodes::{Opcode51, RawInstruction51};
use crate::roles::{discover_roles_lua51, Lua51PhysicalRole, Lua51RoleMap};

/// Lift an entire prototype's instructions into normalized semantic IR.
#[must_use]
pub fn lift_proto_lua51(proto: &Prototype) -> Vec<SemanticInstruction> {
    let role_map = discover_roles_lua51(proto);
    (0..proto.instructions.len())
        .filter_map(|pc| lift_instruction_lua51(proto, pc, &role_map))
        .collect()
}

/// Lift one instruction, given the roles found for its whole prototype.
#[must_use]
pub fn lift_instruction_lua51(
    proto: &Prototype,
    pc: usize,
    roles: &Lua51RoleMap,
) -> Option<SemanticInstruction> {
    let inst = proto.instructions.get(pc)?;
    let raw_at = |pc: usize| proto.instructions.get(pc).map(RawInstruction51::from_word);
    Some(lift_instruction_51(
        proto,
        pc,
        inst,
        RawInstruction51::from_word(inst),
        raw_at(pc + 1),
        pc.checked_sub(1).and_then(raw_at),
        roles.get(pc),
    ))
}

fn lift_instruction_51(
    proto: &Prototype,
    pc: usize,
    inst: &luad_core::model::InstructionWord,
    raw: RawInstruction51,
    _next: Option<RawInstruction51>,
    _prev: Option<RawInstruction51>,
    role: Lua51PhysicalRole,
) -> SemanticInstruction {
    let id = StableId::instruction(proto.path.clone(), pc);

    let raw_word = inst.raw_word;
    let raw_hex = inst.raw_hex.clone();
    let source = inst.source.clone();

    if let Lua51PhysicalRole::SetlistExtra { owner_pc } = role {
        return SemanticInstruction {
            id,
            pc,
            raw_word,
            raw_hex,
            mnemonic: "setlist_extra".to_string(),
            explanation: format!(
                "Extra list-batch argument {raw_word} for SETLIST at PC {owner_pc}"
            ),
            operands: vec![TypedOperand::ExtraArg { value: raw_word }],
            reads: vec![],
            writes: vec![],
            metamethod_fallbacks: vec![],
            implicit_effects: vec![ImplicitEffect::CompanionPair {
                companion_pc: owner_pc,
                companion_role: "setlist_extra".to_string(),
            }],
            jump_target: None,
            companion_pc: Some(owner_pc),
            always_transfers: false,
            confidence: Confidence::Reviewed,
            source_citations: vec!["lua-5.1.5:src/lvm.c:OP_SETLIST".to_string()],
            source,
        };
    }

    if let Lua51PhysicalRole::ClosureBinding {
        owner_pc,
        upvalue_index,
    } = role
    {
        let is_move = raw.opcode == Some(Opcode51::Move);
        let capture_kind = if is_move { "local register" } else { "upvalue" };
        let mut desc_reads = Vec::new();
        if is_move {
            desc_reads.push(EffectTarget::Register { index: raw.b as u8 });
        } else {
            desc_reads.push(EffectTarget::Upvalue {
                index: raw.b as u8,
                name: None,
            });
        }
        let mnemonic = match raw.opcode {
            Some(op) => format!("{} (binding descriptor)", op.name()),
            None => format!("UNKNOWN_0x{:02x} (binding descriptor)", raw.opcode_num),
        };

        return SemanticInstruction {
            id,
            pc,
            raw_word,
            raw_hex,
            mnemonic,
            explanation: format!(
                "Closure-binding descriptor for closure at PC {owner_pc}: captures {capture_kind} {} into child upvalue {upvalue_index}",
                raw.b
            ),
            operands: vec![
                TypedOperand::Register { index: raw.b as u8 },
                TypedOperand::Count {
                    value: upvalue_index,
                    is_variable: false,
                },
            ],
            reads: desc_reads,
            writes: vec![],
            metamethod_fallbacks: vec![],
            implicit_effects: vec![ImplicitEffect::CompanionPair {
                companion_pc: owner_pc,
                companion_role: "closure_binding".to_string(),
            }],
            jump_target: None,
            companion_pc: Some(owner_pc),
            always_transfers: false,
            confidence: Confidence::Reviewed,
            source_citations: vec!["lua-5.1.5:src/lvm.c:OP_CLOSURE".to_string()],
            source,
        };
    }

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

    let mut reads = Vec::new();
    let mut writes = Vec::new();
    let mut metamethods = Vec::new();
    let mut implicit_effects = Vec::new();
    let mut operands = Vec::new();
    let mut jump_target = None;
    let mut always_transfers = false;
    let mut companion_pc = None;
    let explanation;

    let get_k_val = |idx: usize| -> ConstantValue {
        proto
            .constants
            .get(idx)
            .map(|c| c.value.clone())
            .unwrap_or(ConstantValue::Nil)
    };

    let parse_rk =
        |is_k: bool, idx: usize, reads: &mut Vec<EffectTarget>, ops: &mut Vec<TypedOperand>| {
            if is_k {
                reads.push(EffectTarget::Constant { index: idx });
                ops.push(TypedOperand::Constant {
                    index: idx,
                    value: get_k_val(idx),
                });
            } else {
                reads.push(EffectTarget::Register { index: idx as u8 });
                ops.push(TypedOperand::Register { index: idx as u8 });
            }
        };

    match op {
        Opcode51::Move => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b as u8 });
            reads.push(EffectTarget::Register { index: raw.b as u8 });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Copy R({}) := R({})", raw.a, raw.b);
        }
        Opcode51::LoadK => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Constant {
                index: raw.bx as usize,
                value: get_k_val(raw.bx as usize),
            });
            reads.push(EffectTarget::Constant {
                index: raw.bx as usize,
            });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Load constant K[{}] into R({})", raw.bx, raw.a);
        }
        Opcode51::LoadBool => {
            always_transfers = raw.c != 0;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Flag { value: raw.b != 0 });
            operands.push(TypedOperand::Flag { value: raw.c != 0 });
            writes.push(EffectTarget::Register { index: raw.a });
            let val = raw.b != 0;
            explanation = if raw.c != 0 {
                implicit_effects.push(ImplicitEffect::ConditionalSkip {
                    skip_target_pc: pc + 2,
                });
                format!(
                    "Load boolean {} into R({}) and skip next instruction",
                    val, raw.a
                )
            } else {
                format!("Load boolean {} into R({})", val, raw.a)
            };
        }
        Opcode51::LoadNil => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: raw.b as usize,
                is_variable: false,
            });
            // Lua goes down from B and tests for A only after a write, so it sets B even below A.
            let end = raw.b as u8;
            let start = raw.a.min(end);
            writes.push(EffectTarget::RegisterRange { start, end });
            explanation = format!("Set nil into R({start}..{end})");
        }
        Opcode51::GetUpval => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Upvalue {
                index: raw.b as u8,
                name: proto
                    .upvalues
                    .get(raw.b as usize)
                    .and_then(|u| u.name.as_ref().map(|s| s.display.clone())),
            });
            reads.push(EffectTarget::Upvalue {
                index: raw.b as u8,
                name: proto
                    .upvalues
                    .get(raw.b as usize)
                    .and_then(|u| u.name.as_ref().map(|s| s.display.clone())),
            });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Load Upvalue[{}] into R({})", raw.b, raw.a);
        }
        Opcode51::GetGlobal => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Constant {
                index: raw.bx as usize,
                value: get_k_val(raw.bx as usize),
            });
            reads.push(EffectTarget::Constant {
                index: raw.bx as usize,
            });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethods.push("__index".to_string());
            explanation = format!("Get global K[{}] into R({})", raw.bx, raw.a);
        }
        Opcode51::GetTable => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b as u8 });
            reads.push(EffectTarget::Register { index: raw.b as u8 });
            parse_rk(raw.is_c_k(), raw.c_index_k(), &mut reads, &mut operands);
            writes.push(EffectTarget::Register { index: raw.a });
            metamethods.push("__index".to_string());
            explanation = format!("Load table field R({})[C] into R({})", raw.b, raw.a);
        }
        Opcode51::SetGlobal => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Constant {
                index: raw.bx as usize,
                value: get_k_val(raw.bx as usize),
            });
            reads.push(EffectTarget::Register { index: raw.a });
            reads.push(EffectTarget::Constant {
                index: raw.bx as usize,
            });
            metamethods.push("__newindex".to_string());
            explanation = format!("Set global K[{}] := R({})", raw.bx, raw.a);
        }
        Opcode51::SetUpval => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Upvalue {
                index: raw.b as u8,
                name: proto
                    .upvalues
                    .get(raw.b as usize)
                    .and_then(|u| u.name.as_ref().map(|s| s.display.clone())),
            });
            reads.push(EffectTarget::Register { index: raw.a });
            writes.push(EffectTarget::Upvalue {
                index: raw.b as u8,
                name: proto
                    .upvalues
                    .get(raw.b as usize)
                    .and_then(|u| u.name.as_ref().map(|s| s.display.clone())),
            });
            explanation = format!("Store R({}) into Upvalue[{}]", raw.a, raw.b);
        }
        Opcode51::SetTable => {
            operands.push(TypedOperand::Register { index: raw.a });
            reads.push(EffectTarget::Register { index: raw.a });
            parse_rk(raw.is_b_k(), raw.b_index_k(), &mut reads, &mut operands);
            parse_rk(raw.is_c_k(), raw.c_index_k(), &mut reads, &mut operands);
            metamethods.push("__newindex".to_string());
            explanation = format!("Store into table R({})[B] := C", raw.a);
        }
        Opcode51::NewTable => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: raw.b as usize,
                is_variable: false,
            });
            operands.push(TypedOperand::Count {
                value: raw.c as usize,
                is_variable: false,
            });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Create new table in R({})", raw.a);
        }
        Opcode51::SelfOp => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b as u8 });
            reads.push(EffectTarget::Register { index: raw.b as u8 });
            parse_rk(raw.is_c_k(), raw.c_index_k(), &mut reads, &mut operands);
            writes.push(EffectTarget::Register {
                index: raw.a.saturating_add(1),
            });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethods.push("__index".to_string());
            explanation = format!(
                "Method lookup: R({}+1) := R({}), R({}) := R({})[C]",
                raw.a, raw.b, raw.a, raw.b
            );
        }
        Opcode51::Add
        | Opcode51::Sub
        | Opcode51::Mul
        | Opcode51::Div
        | Opcode51::Mod
        | Opcode51::Pow => {
            operands.push(TypedOperand::Register { index: raw.a });
            parse_rk(raw.is_b_k(), raw.b_index_k(), &mut reads, &mut operands);
            parse_rk(raw.is_c_k(), raw.c_index_k(), &mut reads, &mut operands);
            writes.push(EffectTarget::Register { index: raw.a });
            let mm = match op {
                Opcode51::Add => "__add",
                Opcode51::Sub => "__sub",
                Opcode51::Mul => "__mul",
                Opcode51::Div => "__div",
                Opcode51::Mod => "__mod",
                Opcode51::Pow => "__pow",
                _ => "__add",
            };
            metamethods.push(mm.to_string());
            explanation = format!("Binary op {}: R({}) := B op C", op.name(), raw.a);
        }
        Opcode51::Unm | Opcode51::Not | Opcode51::Len => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b as u8 });
            reads.push(EffectTarget::Register { index: raw.b as u8 });
            writes.push(EffectTarget::Register { index: raw.a });
            match op {
                Opcode51::Unm => metamethods.push("__unm".to_string()),
                // Lua 5.1 never calls `__len` for a table, but does for other values.
                Opcode51::Len => metamethods.push("__len".to_string()),
                _ => {}
            }
            explanation = format!("Unary op {}: R({}) := op R({})", op.name(), raw.a, raw.b);
        }
        Opcode51::Concat => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b as u8 });
            operands.push(TypedOperand::Register { index: raw.c as u8 });
            reads.push(EffectTarget::RegisterRange {
                start: raw.b as u8,
                end: raw.c as u8,
            });
            writes.push(EffectTarget::Register { index: raw.a });
            metamethods.push("__concat".to_string());
            explanation = format!("Concatenate R({}..{}) into R({})", raw.b, raw.c, raw.a);
        }
        Opcode51::Jmp => {
            let target = (pc as i32 + 1 + raw.sbx) as usize;
            operands.push(TypedOperand::Jump {
                offset: raw.sbx,
                target_pc: target,
                target_id: StableId::instruction(proto.path.clone(), target),
            });
            jump_target = Some(target);
            explanation = format!("Jump to PC {target}");
        }
        Opcode51::Eq | Opcode51::Lt | Opcode51::Le => {
            operands.push(TypedOperand::Flag { value: raw.a != 0 });
            parse_rk(raw.is_b_k(), raw.b_index_k(), &mut reads, &mut operands);
            parse_rk(raw.is_c_k(), raw.c_index_k(), &mut reads, &mut operands);
            let skip_pc = pc + 2;
            implicit_effects.push(ImplicitEffect::ConditionalSkip {
                skip_target_pc: skip_pc,
            });
            // Both operands must have the same type for a metamethod to be called. `__eq` is only
            // for tables and userdata, and the VM orders numbers and strings itself. That leaves
            // nil and booleans, which can have a metatable from `debug.setmetatable`.
            let constant = |is_constant: bool, index: usize| {
                is_constant.then(|| proto.constants.get(index).map(|constant| &constant.value))
            };
            let compared = [
                constant(raw.is_b_k(), raw.b_index_k()),
                constant(raw.is_c_k(), raw.c_index_k()),
            ];
            let mut constants = compared.iter().flatten();
            let all_nil = constants
                .clone()
                .all(|value| matches!(value, Some(ConstantValue::Nil)));
            let all_boolean =
                constants.all(|value| matches!(value, Some(ConstantValue::Boolean(_))));
            let may_call = match op {
                Opcode51::Eq => compared == [None, None],
                _ => all_nil || all_boolean,
            };
            if may_call {
                metamethods.extend(
                    match op {
                        Opcode51::Eq => &["__eq"][..],
                        Opcode51::Lt => &["__lt"],
                        // Without `__le`, Lua 5.1 tries `not (C < B)`.
                        _ => &["__le", "__lt"],
                    }
                    .iter()
                    .map(ToString::to_string),
                );
            }
            explanation = format!(
                "Comparison {}: if (B op C) != {} skip next instruction",
                op.name(),
                raw.a
            );
        }
        Opcode51::Test => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Flag { value: raw.c != 0 });
            reads.push(EffectTarget::Register { index: raw.a });
            let skip_pc = pc + 2;
            implicit_effects.push(ImplicitEffect::ConditionalSkip {
                skip_target_pc: skip_pc,
            });
            explanation = format!("Test boolean R({}) <=> {}", raw.a, raw.c);
        }
        Opcode51::TestSet => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Register { index: raw.b as u8 });
            operands.push(TypedOperand::Flag { value: raw.c != 0 });
            reads.push(EffectTarget::Register { index: raw.b as u8 });
            writes.push(EffectTarget::Register { index: raw.a });
            let skip_pc = pc + 2;
            implicit_effects.push(ImplicitEffect::ConditionalSkip {
                skip_target_pc: skip_pc,
            });
            explanation = format!("Test R({}) <=> {} and copy to R({})", raw.b, raw.c, raw.a);
        }
        Opcode51::Call => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: raw.b as usize,
                is_variable: raw.b == 0,
            });
            operands.push(TypedOperand::Count {
                value: raw.c as usize,
                is_variable: raw.c == 0,
            });
            reads.push(EffectTarget::Register { index: raw.a });
            if raw.b > 1 {
                reads.push(EffectTarget::RegisterRange {
                    start: raw.a.saturating_add(1),
                    end: raw.a.saturating_add(raw.b as u8).saturating_sub(1),
                });
            } else if raw.b == 0 {
                reads.push(EffectTarget::RegisterRangeToTop {
                    start: raw.a.saturating_add(1),
                });
            }
            if raw.c > 1 {
                writes.push(EffectTarget::RegisterRange {
                    start: raw.a,
                    end: raw.a.saturating_add(raw.c as u8).saturating_sub(2),
                });
            } else if raw.c == 0 {
                writes.push(EffectTarget::RegisterRangeToTop { start: raw.a });
            }
            metamethods.push("__call".to_string());
            explanation = format!("Call function in R({})", raw.a);
        }
        Opcode51::TailCall => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: raw.b as usize,
                is_variable: raw.b == 0,
            });
            reads.push(EffectTarget::Register { index: raw.a });
            if raw.b > 1 {
                reads.push(EffectTarget::RegisterRange {
                    start: raw.a.saturating_add(1),
                    end: raw.a.saturating_add(raw.b as u8).saturating_sub(1),
                });
            } else if raw.b == 0 {
                reads.push(EffectTarget::RegisterRangeToTop {
                    start: raw.a.saturating_add(1),
                });
            }
            metamethods.push("__call".to_string());
            explanation = format!("Tail call function in R({})", raw.a);
        }
        Opcode51::Return => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: raw.b as usize,
                is_variable: raw.b == 0,
            });
            if raw.b > 1 {
                reads.push(EffectTarget::RegisterRange {
                    start: raw.a,
                    end: raw.a.saturating_add(raw.b as u8).saturating_sub(2),
                });
            } else if raw.b == 0 {
                reads.push(EffectTarget::RegisterRangeToTop { start: raw.a });
            }
            explanation = format!("Return values starting from R({})", raw.a);
        }
        Opcode51::ForLoop => {
            let target = (pc as i32 + 1 + raw.sbx) as usize;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Jump {
                offset: raw.sbx,
                target_pc: target,
                target_id: StableId::instruction(proto.path.clone(), target),
            });
            jump_target = Some(target);
            reads.push(EffectTarget::RegisterRange {
                start: raw.a,
                end: raw.a.saturating_add(2),
            });
            writes.push(EffectTarget::Register { index: raw.a });
            writes.push(EffectTarget::Register {
                index: raw.a.saturating_add(3),
            });
            explanation = format!("Numeric for-loop step; if not limit, jump to PC {target}");
        }
        Opcode51::ForPrep => {
            always_transfers = true;
            let target = (pc as i32 + 1 + raw.sbx) as usize;
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Jump {
                offset: raw.sbx,
                target_pc: target,
                target_id: StableId::instruction(proto.path.clone(), target),
            });
            jump_target = Some(target);
            reads.push(EffectTarget::RegisterRange {
                start: raw.a,
                end: raw.a.saturating_add(2),
            });
            writes.push(EffectTarget::Register { index: raw.a });
            explanation = format!("Prepare numeric for-loop and jump to PC {target}");
        }
        Opcode51::TForLoop => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: raw.c as usize,
                is_variable: false,
            });
            reads.push(EffectTarget::RegisterRange {
                start: raw.a,
                end: raw.a.saturating_add(2),
            });
            // The first result also becomes the control variable, R(A+2), unless it is nil.
            writes.push(EffectTarget::RegisterRange {
                start: raw.a.saturating_add(2),
                end: raw.a.saturating_add(2).saturating_add(raw.c as u8),
            });
            implicit_effects.push(ImplicitEffect::ConditionalSkip {
                skip_target_pc: pc + 2,
            });
            metamethods.push("__call".to_string());
            explanation = format!("Generic for-loop call iterator in R({})", raw.a);
        }
        Opcode51::SetList => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: raw.b as usize,
                is_variable: raw.b == 0,
            });
            operands.push(TypedOperand::Count {
                value: raw.c as usize,
                is_variable: false,
            });
            // The elements go into the table that R(A) refers to; R(A) itself stays the same.
            reads.push(EffectTarget::Register { index: raw.a });
            let start = raw.a.saturating_add(1);
            reads.push(if raw.b == 0 {
                EffectTarget::RegisterRangeToTop { start }
            } else {
                EffectTarget::RegisterRange {
                    start,
                    end: raw.a.saturating_add(raw.b as u8),
                }
            });
            if raw.c == 0 && pc + 1 < proto.instructions.len() {
                companion_pc = Some(pc + 1);
                implicit_effects.push(ImplicitEffect::CompanionPair {
                    companion_pc: pc + 1,
                    companion_role: "setlist_extra".to_string(),
                });
            }
            explanation = format!("Set list elements into table R({})", raw.a);
        }
        Opcode51::Close => {
            operands.push(TypedOperand::Register { index: raw.a });
            implicit_effects.push(ImplicitEffect::CloseUpvalues {
                min_register: raw.a,
            });
            explanation = format!("Close upvalues up to R({})", raw.a);
        }
        Opcode51::Closure => {
            let child_bx = raw.bx as usize;
            let child_path = proto.path.child(child_bx);
            let nups = proto
                .protos
                .get(child_bx)
                .map(|p| p.upvalues.len())
                .unwrap_or(0);
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Prototype {
                index: child_bx,
                path: child_path.clone(),
            });
            writes.push(EffectTarget::Register { index: raw.a });

            // Capture facts from following binding descriptor instructions
            for j in 0..nups {
                let desc_pc = pc + 1 + j;
                if let Some(desc_inst) = proto.instructions.get(desc_pc) {
                    let desc_raw = RawInstruction51::from_word(desc_inst);
                    if desc_raw.opcode == Some(Opcode51::Move) {
                        reads.push(EffectTarget::Register {
                            index: desc_raw.b as u8,
                        });
                        implicit_effects.push(ImplicitEffect::CaptureUpvalue {
                            register: desc_raw.b as u8,
                        });
                    } else if desc_raw.opcode == Some(Opcode51::GetUpval) {
                        reads.push(EffectTarget::Upvalue {
                            index: desc_raw.b as u8,
                            name: None,
                        });
                    }
                }
            }

            explanation = format!(
                "Instantiate closure proto:{child_path} into R({}) with {nups} upvalue capture(s)",
                raw.a
            );
        }
        Opcode51::VarArg => {
            operands.push(TypedOperand::Register { index: raw.a });
            operands.push(TypedOperand::Count {
                value: raw.b as usize,
                is_variable: raw.b == 0,
            });
            if raw.b > 1 {
                writes.push(EffectTarget::RegisterRange {
                    start: raw.a,
                    end: raw.a.saturating_add(raw.b as u8).saturating_sub(2),
                });
            } else if raw.b == 0 {
                writes.push(EffectTarget::RegisterRangeToTop { start: raw.a });
            }
            explanation = format!("Load vararg into R({})", raw.a);
        }
    }

    SemanticInstruction {
        id,
        pc,
        raw_word,
        raw_hex,
        mnemonic: op.name().to_string(),
        explanation,
        operands,
        reads,
        writes,
        metamethod_fallbacks: metamethods,
        implicit_effects,
        jump_target,
        companion_pc,
        always_transfers,
        source_citations: vec![format!("lua-5.1.5:src/lvm.c:OP_{}", op.name())],
        confidence: Confidence::Reviewed,
        source,
    }
}
