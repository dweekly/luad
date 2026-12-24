//! Shared postorder capture-mutation analysis and deterministic budget tracking.

use std::collections::{BTreeMap, BTreeSet};

use luad_core::ir::{EffectTarget, SemanticInstruction};
use luad_core::model::{Chunk, Prototype};
use luad_core::ProtoPath;
use luad_dialect_lua51::{discover_roles_lua51, Lua51PhysicalRole, Opcode51, RawInstruction51};

use crate::cfg::ControlFlowGraph;
use crate::index_set::IndexSet;

/// Most ranges of captured registers added to one call. A call with more has its last range
/// widened to cover the rest, so a file full of calls cannot multiply its own size by 128.
const MAX_CAPTURED_RANGES: usize = 16;

type CanonicalCell = (ProtoPath, SharedCell);

/// Identification of a shared variable cell in an owning prototype.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SharedCell {
    /// Local register in the owning prototype.
    Local(u8),
    /// Upvalue slot in the owning prototype.
    Upvalue(u8),
}

/// Whole-tree capture mutation summary for a Lua 5.1 chunk.
#[derive(Debug, Clone, Default)]
pub struct CaptureMutationSummary {
    /// Set of shared cells that are mutated by any closure or instruction in the prototype tree.
    pub mutated_cells: BTreeSet<(ProtoPath, SharedCell)>,
    /// Map from a prototype upvalue slot to every canonical shared cell that can feed it.
    pub upvalue_to_cells: BTreeMap<(ProtoPath, u8), BTreeSet<CanonicalCell>>,
    /// Upvalue slots each prototype writes, itself or through a closure nested in it.
    pub(crate) written_upvalues: BTreeMap<ProtoPath, IndexSet>,
    /// Whether analysis budget was exhausted during summary construction.
    pub exhausted: bool,
}

impl CaptureMutationSummary {
    /// Build a bounded capture-mutation summary for the entire prototype tree of a chunk.
    pub fn build(chunk: &Chunk, budget: usize) -> Self {
        if !luad_dialect_lua51::is_lua51_profile(&chunk.dialect) {
            return Self::default();
        }

        let mut summary = Self::default();
        let mut remaining_budget = budget;

        // 1. Map upvalues to their canonical root shared cells top-down.
        map_prototype_upvalues(
            &chunk.main_proto,
            &ProtoPath::root(),
            &mut summary,
            &mut remaining_budget,
        );
        if summary.exhausted {
            return summary;
        }

        // 2. Postorder traversal of prototype tree to collect directly mutated upvalues and propagate to cells.
        collect_mutations_postorder(
            &chunk.main_proto,
            &ProtoPath::root(),
            &mut summary,
            &mut remaining_budget,
        );

        summary
    }

    /// Record that a call may write a caller's own locals through closures over them.
    ///
    /// A closure shares the register of each local it captures until that local's block
    /// ends with `CLOSE`, so while such a closure can exist, any call may run it. Each
    /// call therefore gains a write of every captured register that a closure created on
    /// some path to it writes. A metamethod could run the closure too; those implicit
    /// effects are outside this analysis.
    pub(crate) fn add_captured_local_writes(
        &self,
        proto: &Prototype,
        cfg: &ControlFlowGraph,
        instructions: &mut [SemanticInstruction],
    ) {
        let captured = self.registers_written_by_closures(proto);
        if captured.is_empty() {
            return;
        }
        let transfer = |pc: usize, live: &mut IndexSet| {
            if let Some(registers) = captured.get(&pc) {
                *live = live.union(*registers);
            }
            if let Some(raw) = proto.instructions.get(pc).map(RawInstruction51::from_word) {
                if raw.opcode == Some(Opcode51::Close) {
                    live.remove_from(raw.a);
                }
            }
        };

        // The live set only grows across iterations, so this reaches a fixed point.
        let mut entering = vec![IndexSet::default(); cfg.blocks.len()];
        let mut worklist: BTreeSet<usize> = cfg
            .blocks
            .iter()
            .filter(|block| {
                block
                    .instruction_pcs
                    .iter()
                    .any(|pc| captured.contains_key(pc))
            })
            .map(|block| block.index)
            .collect();
        while let Some(index) = worklist.pop_first() {
            let mut live = entering[index];
            for &pc in &cfg.blocks[index].instruction_pcs {
                transfer(pc, &mut live);
            }
            for edge in &cfg.blocks[index].successors {
                let target = &mut entering[edge.to_block];
                let merged = target.union(live);
                if merged != *target {
                    *target = merged;
                    worklist.insert(edge.to_block);
                }
            }
        }

        for block in &cfg.blocks {
            let mut live = entering[block.index];
            for &pc in &block.instruction_pcs {
                if let Some(instruction) = instructions.get_mut(pc) {
                    if crate::call_frame::invalidation_start(instruction).is_some() {
                        instruction.writes.extend(
                            live.covering_ranges(MAX_CAPTURED_RANGES)
                                .into_iter()
                                .map(|(start, end)| EffectTarget::RegisterRange { start, end }),
                        );
                    }
                }
                transfer(pc, &mut live);
            }
        }
    }

    /// Registers that each `CLOSURE` in `proto` shares with a closure that writes them.
    fn registers_written_by_closures(&self, proto: &Prototype) -> BTreeMap<usize, IndexSet> {
        let mut result = BTreeMap::new();
        if proto.protos.is_empty() {
            return result;
        }
        for (pc, slot, child, descriptor) in closure_bindings(proto) {
            if descriptor.opcode == Some(Opcode51::Move)
                && self.is_upvalue_written_within(&proto.path.child(child), slot)
            {
                result
                    .entry(pc)
                    .or_insert_with(IndexSet::default)
                    .insert(descriptor.b as u8);
            }
        }
        result
    }

    fn is_upvalue_written_within(&self, path: &ProtoPath, slot: u8) -> bool {
        self.exhausted
            || self
                .written_upvalues
                .get(path)
                .is_some_and(|slots| slots.contains(slot))
    }

    /// Check whether a child prototype's upvalue slot is mutable anywhere in the chunk.
    pub fn is_child_slot_mutated(&self, child_path: &ProtoPath, slot: u8) -> bool {
        if self.exhausted {
            return true;
        }
        if let Some(cells) = self.upvalue_to_cells.get(&(child_path.clone(), slot)) {
            cells.iter().any(|cell| self.mutated_cells.contains(cell))
        } else {
            false
        }
    }

    /// Check whether a prototype's local register is captured and mutated by any closure.
    pub fn is_local_register_mutated(&self, owner_path: &ProtoPath, register: u8) -> bool {
        if self.exhausted {
            return true;
        }
        self.mutated_cells
            .contains(&(owner_path.clone(), SharedCell::Local(register)))
    }

    /// Check whether a prototype's upvalue slot is mutated by any closure.
    pub fn is_upvalue_slot_mutated(&self, owner_path: &ProtoPath, slot: u8) -> bool {
        if self.exhausted {
            return true;
        }
        if let Some(cells) = self.upvalue_to_cells.get(&(owner_path.clone(), slot)) {
            cells.iter().any(|cell| self.mutated_cells.contains(cell))
        } else {
            self.mutated_cells
                .contains(&(owner_path.clone(), SharedCell::Upvalue(slot)))
        }
    }
}

/// `(closure pc, upvalue slot, child index, binding word)` for each binding in `proto`.
fn closure_bindings(proto: &Prototype) -> Vec<(usize, u8, usize, RawInstruction51)> {
    let roles = discover_roles_lua51(proto);
    let mut bindings = Vec::new();
    for (pc, instruction) in proto.instructions.iter().enumerate() {
        if let Lua51PhysicalRole::ClosureBinding {
            owner_pc,
            upvalue_index,
        } = roles.get(pc)
        {
            if let Some(owner) = proto.instructions.get(owner_pc) {
                bindings.push((
                    owner_pc,
                    upvalue_index as u8,
                    RawInstruction51::from_word(owner).bx as usize,
                    RawInstruction51::from_word(instruction),
                ));
            }
        }
    }
    bindings
}

fn map_prototype_upvalues(
    proto: &Prototype,
    path: &ProtoPath,
    summary: &mut CaptureMutationSummary,
    remaining_budget: &mut usize,
) {
    if path.depth() == 0 {
        for slot in 0..proto.upvalues.len() {
            summary.upvalue_to_cells.insert(
                (path.clone(), slot as u8),
                [(path.clone(), SharedCell::Upvalue(slot as u8))]
                    .into_iter()
                    .collect(),
            );
        }
    }

    let role_map = discover_roles_lua51(proto);
    for (pc, instruction) in proto.instructions.iter().enumerate() {
        if !role_map.is_executable(pc) {
            continue;
        }
        let raw = RawInstruction51::from_word(instruction);
        if raw.opcode != Some(Opcode51::Closure) {
            continue;
        }
        let child_idx = raw.bx as usize;
        let Some(child) = proto.protos.get(child_idx) else {
            continue;
        };
        let child_path = path.child(child_idx);
        for slot in 0..child.upvalues.len() {
            if *remaining_budget == 0 {
                summary.exhausted = true;
                return;
            }
            *remaining_budget -= 1;

            let desc_pc = pc + 1 + slot;
            if !matches!(
                role_map.get(desc_pc),
                Lua51PhysicalRole::ClosureBinding {
                    owner_pc,
                    upvalue_index,
                } if owner_pc == pc && upvalue_index == slot
            ) {
                continue;
            }
            let Some(descriptor) = proto.instructions.get(desc_pc) else {
                continue;
            };
            let desc_raw = RawInstruction51::from_word(descriptor);
            let cells: BTreeSet<CanonicalCell> = match desc_raw.opcode {
                Some(Opcode51::Move) => [(path.clone(), SharedCell::Local(desc_raw.b as u8))]
                    .into_iter()
                    .collect(),
                Some(Opcode51::GetUpval) => summary
                    .upvalue_to_cells
                    .get(&(path.clone(), desc_raw.b as u8))
                    .cloned()
                    .unwrap_or_else(|| {
                        [(path.clone(), SharedCell::Upvalue(desc_raw.b as u8))]
                            .into_iter()
                            .collect()
                    }),
                _ => BTreeSet::new(),
            };
            summary
                .upvalue_to_cells
                .entry((child_path.clone(), slot as u8))
                .or_default()
                .extend(cells);
        }
    }

    for (child_idx, child) in proto.protos.iter().enumerate() {
        let child_path = path.child(child_idx);
        map_prototype_upvalues(child, &child_path, summary, remaining_budget);
        if summary.exhausted {
            return;
        }
    }
}

fn collect_mutations_postorder(
    proto: &Prototype,
    path: &ProtoPath,
    summary: &mut CaptureMutationSummary,
    remaining_budget: &mut usize,
) {
    for (child_idx, child) in proto.protos.iter().enumerate() {
        let child_path = path.child(child_idx);
        collect_mutations_postorder(child, &child_path, summary, remaining_budget);
        if summary.exhausted {
            return;
        }
    }

    if *remaining_budget == 0 {
        summary.exhausted = true;
        return;
    }
    *remaining_budget -= 1;

    let mut written = IndexSet::default();
    if !proto.protos.is_empty() {
        for (_, slot, child, descriptor) in closure_bindings(proto) {
            if descriptor.opcode == Some(Opcode51::GetUpval)
                && summary.is_upvalue_written_within(&path.child(child), slot)
            {
                written.insert(descriptor.b as u8);
            }
        }
    }

    let roles = discover_roles_lua51(proto);
    for (pc, instruction) in proto.instructions.iter().enumerate() {
        let raw = RawInstruction51::from_word(instruction);
        if raw.opcode != Some(Opcode51::SetUpval) || !roles.is_executable(pc) {
            continue;
        }
        let slot = raw.b as u8;
        written.insert(slot);
        let cells = summary
            .upvalue_to_cells
            .get(&(path.clone(), slot))
            .cloned()
            .unwrap_or_else(|| {
                [(path.clone(), SharedCell::Upvalue(slot))]
                    .into_iter()
                    .collect()
            });
        summary.mutated_cells.extend(cells);
    }
    summary.written_upvalues.insert(path.clone(), written);
}
