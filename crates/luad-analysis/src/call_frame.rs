//! Analysis lifetime invalidation, separate from encoded instruction result writes.

use luad_core::{SemanticInstruction, TypedOperand};

use crate::ControlFlowGraph;

/// First register whose pre-instruction value cannot be retained across this call.
///
/// Lua/C callees reuse the stack starting at their caller's function slot. Fixed
/// result counts only describe returned values, not preservation of the remaining
/// temporary slots. Transfer must invalidate this tail before establishing results.
/// This assumes the ordinary VM ABI, without arbitrary reflective/C stack mutation.
///
/// Lua 5.1 TFORLOOP calls from A+3 and conditionally replaces the control at A+2.
/// Joining its two outcomes therefore invalidates from A+2. Its count operand
/// distinguishes that combined iterator operation from Lua 5.4's jump-only TFORLOOP.
/// Raw words, operand roles and the lifter's encoded writes are not modified.
pub(crate) fn invalidation_start(instruction: &SemanticInstruction) -> Option<u8> {
    let TypedOperand::Register { index: base } = instruction.operands.first()? else {
        return None;
    };
    match instruction.mnemonic.as_str() {
        "CALL" | "TAILCALL" => Some(*base),
        "TFORLOOP"
            if matches!(
                instruction.operands.get(1),
                Some(TypedOperand::Count { .. })
            ) =>
        {
            base.checked_add(2)
        }
        _ => None,
    }
}

/// The registers, first and last, that an instruction changes besides the results it lists.
/// `CONCAT` joins its operands in place, and `FORPREP` turns a limit and step that are strings
/// into numbers.
pub(crate) fn changed_in_place(instruction: &SemanticInstruction) -> Option<(u8, u8)> {
    let register = |position: usize| match instruction.operands.get(position) {
        Some(TypedOperand::Register { index }) => Some(*index),
        _ => None,
    };
    match instruction.mnemonic.as_str() {
        "CONCAT" => Some((register(1)?, register(2)?)),
        "FORPREP" => {
            let base = register(0)?;
            Some((base.checked_add(1)?, base.saturating_add(2)))
        }
        _ => None,
    }
}

/// Whether a function can go on with less stack than its registers need, so that anything it
/// calls later, also a metamethod, overwrites registers that no instruction names.
///
/// Lua 5.1 always runs `TAILCALL` for all results, whatever its C operand says, and a C function
/// that returns few of them leaves the top of the stack there. With C = 0 the bytecode check
/// makes the next instruction restore it. The compiler never writes another value.
pub(crate) fn can_lose_stack_top(
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
) -> bool {
    let reachable = cfg.blocks.iter().filter(|block| block.is_reachable);
    reachable
        .flat_map(|block| &block.instruction_pcs)
        .filter_map(|&pc| instructions.get(pc))
        .any(|instruction| {
            instruction.mnemonic == "TAILCALL" && instruction.raw_word >> 14 & 0x1ff != 0
        })
}
