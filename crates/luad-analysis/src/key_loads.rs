//! Table lookups whose key an instruction couldn't name.

use std::collections::BTreeMap;

use luad_core::model::ConstantValue;
use luad_core::{SemanticInstruction, StableId, TypedOperand};

use crate::ControlFlowGraph;

/// The constant that a `LOADK` directly before a `GETTABLE` or `SELF` loads as its key.
///
/// An instruction can name only the first 256 constants of a Lua 5.1 function. For a later one
/// the compiler loads the key into a register first. Nothing can change it between the two
/// instructions, and only the first leads to the second.
#[derive(Default)]
pub(crate) struct KeyLoads {
    at_lookup: BTreeMap<usize, (ConstantValue, StableId)>,
}

impl KeyLoads {
    pub(crate) fn new(instructions: &[SemanticInstruction], cfg: &ControlFlowGraph) -> Self {
        let pairs = cfg
            .blocks
            .iter()
            .flat_map(|block| block.instruction_pcs.windows(2));
        let at_lookup = pairs.filter_map(|pair| {
            let (load, lookup) = (instructions.get(pair[0])?, instructions.get(pair[1])?);
            loaded_key(load, lookup).map(|key| (lookup.pc, (key.clone(), load.id.clone())))
        });
        Self {
            at_lookup: at_lookup.collect(),
        }
    }

    /// The key of the lookup at `pc`, and the instruction that loaded it.
    pub(crate) fn at(&self, pc: usize) -> Option<&(ConstantValue, StableId)> {
        self.at_lookup.get(&pc)
    }
}

fn loaded_key<'a>(
    load: &'a SemanticInstruction,
    lookup: &SemanticInstruction,
) -> Option<&'a ConstantValue> {
    let (
        "LOADK",
        [TypedOperand::Register { index: loaded }, TypedOperand::Constant { value, .. }, ..],
    ) = (load.mnemonic.as_str(), load.operands.as_slice())
    else {
        return None;
    };
    let [TypedOperand::Register { index: target }, _, TypedOperand::Register { index: key }, ..] =
        lookup.operands.as_slice()
    else {
        return None;
    };
    let reads_it = match lookup.mnemonic.as_str() {
        "GETTABLE" => key == loaded,
        // `SELF` writes its receiver to R(A+1) before it reads the key.
        "SELF" => key == loaded && target.checked_add(1) != Some(*key),
        _ => false,
    };
    reads_it.then_some(value)
}
