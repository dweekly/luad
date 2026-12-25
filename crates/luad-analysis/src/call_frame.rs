//! Analysis lifetime invalidation, separate from encoded instruction result writes.

use luad_core::{SemanticInstruction, TypedOperand};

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
/// Lua 5.4 splits off the call as TFORCALL, which leaves the control alone.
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
        // Lua 5.2 and later copy the iterator and its two arguments to A+4 first.
        "TFORCALL" => base.checked_add(4),
        _ => None,
    }
}

/// First register whose value is gone after this instruction ran some function.
///
/// Besides the calls, that is a `CLOSE` with a `__close` metamethod to run. It clobbers nothing
/// below, and the variables from its register on are out of scope.
pub(crate) fn runs_functions_from(instruction: &SemanticInstruction) -> Option<u8> {
    if crate::value_view::runs_close_methods(instruction) {
        return match instruction.operands.first()? {
            TypedOperand::Register { index } => Some(*index),
            _ => None,
        };
    }
    invalidation_start(instruction)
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
