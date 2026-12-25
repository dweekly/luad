//! Shared postorder capture-mutation analysis and deterministic budget tracking.

use std::collections::{BTreeMap, BTreeSet};

use luad_core::model::{Chunk, Prototype};
use luad_core::ProtoPath;
use luad_dialect_lua51::{discover_roles_lua51, Lua51PhysicalRole, Opcode51, RawInstruction51};
use luad_dialect_lua54::{Opcode54, RawInstruction54};

use crate::origins::MAX_UPVALUES;

type CanonicalCell = (ProtoPath, SharedCell);

/// Identification of a shared variable cell in an owning prototype.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SharedCell {
    /// Local register in the owning prototype.
    Local(u8),
    /// Upvalue slot in the owning prototype.
    Upvalue(u8),
}

/// Whole-tree capture mutation summary for a chunk.
#[derive(Debug, Clone, Default)]
pub struct CaptureMutationSummary {
    /// Set of shared cells that are mutated by any closure or instruction in the prototype tree.
    pub mutated_cells: BTreeSet<(ProtoPath, SharedCell)>,
    /// Map from a prototype upvalue slot to every canonical shared cell that can feed it.
    pub upvalue_to_cells: BTreeMap<(ProtoPath, u8), BTreeSet<CanonicalCell>>,
    /// Upvalue slots that the prototype, or one nested in it, assigns through that very slot.
    written_slots: BTreeSet<(ProtoPath, u8)>,
    /// Whether analysis budget was exhausted during summary construction.
    pub exhausted: bool,
}

impl CaptureMutationSummary {
    /// Build a bounded capture-mutation summary for the entire prototype tree of a chunk.
    pub fn build(chunk: &Chunk, budget: usize) -> Self {
        let read: fn(&Prototype) -> Captures = match chunk.dialect.as_str() {
            "lua5.4" => captures_lua54,
            profile if luad_dialect_lua51::is_lua51_profile(profile) => captures_lua51,
            _ => return Self::default(),
        };

        let mut summary = Self::default();
        let mut remaining_budget = budget;

        // 1. Map upvalues to their canonical root shared cells top-down.
        map_prototype_upvalues(
            &chunk.main_proto,
            read,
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
            read,
            &ProtoPath::root(),
            &mut summary,
            &mut remaining_budget,
        );

        summary
    }

    /// The variables that an upvalue slot may stand for, or the slot itself if none is known.
    fn cells_behind(&self, path: &ProtoPath, slot: u8) -> BTreeSet<CanonicalCell> {
        self.upvalue_to_cells
            .get(&(path.clone(), slot))
            .cloned()
            .unwrap_or_else(|| {
                [(path.clone(), SharedCell::Upvalue(slot))]
                    .into_iter()
                    .collect()
            })
    }

    /// Whether an upvalue slot is always the main function's first, which nothing assigns to.
    ///
    /// Not affected by the budget: a slot that was not reached is simply not known to be it.
    pub(crate) fn is_first_upvalue(&self, path: &ProtoPath, slot: u8) -> bool {
        let first = (ProtoPath::root(), SharedCell::Upvalue(0));
        !self.exhausted
            && !self.mutated_cells.contains(&first)
            && self
                .upvalue_to_cells
                .get(&(path.clone(), slot))
                .is_some_and(|cells| cells.iter().eq([&first]))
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

    /// Check whether running a prototype may assign to one of its upvalue slots.
    ///
    /// Other closures that share the variable are not counted.
    pub(crate) fn assigns_slot(&self, path: &ProtoPath, slot: u8) -> bool {
        self.exhausted || self.written_slots.contains(&(path.clone(), slot))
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

/// The captures and assignments in the instructions of one function.
#[derive(Default)]
struct Captures {
    /// Each closure it creates: the inner function's index, and the variable of this function
    /// behind each of its upvalues, or `None` where the file does not say.
    closures: Vec<(usize, Vec<Option<SharedCell>>)>,
    /// The upvalues it assigns to.
    assigned: Vec<u8>,
}

fn captures_lua51(proto: &Prototype) -> Captures {
    let roles = discover_roles_lua51(proto);
    let mut found = Captures::default();
    for (pc, instruction) in proto.instructions.iter().enumerate() {
        if !roles.is_executable(pc) {
            continue;
        }
        let raw = RawInstruction51::from_word(instruction);
        match raw.opcode {
            Some(Opcode51::SetUpval) => found.assigned.push(raw.b as u8),
            Some(Opcode51::Closure) => {
                let index = raw.bx as usize;
                let Some(child) = proto.protos.get(index) else {
                    continue;
                };
                let captured = (0..child.upvalues.len()).map(|slot| {
                    let binding_pc = pc + 1 + slot;
                    let is_binding = matches!(
                        roles.get(binding_pc),
                        Lua51PhysicalRole::ClosureBinding {
                            owner_pc,
                            upvalue_index,
                        } if owner_pc == pc && upvalue_index == slot
                    );
                    let word = proto.instructions.get(binding_pc).filter(|_| is_binding)?;
                    let binding = RawInstruction51::from_word(word);
                    match binding.opcode? {
                        Opcode51::Move => Some(SharedCell::Local(binding.b as u8)),
                        Opcode51::GetUpval => Some(SharedCell::Upvalue(binding.b as u8)),
                        _ => None,
                    }
                });
                found.closures.push((index, captured.collect()));
            }
            _ => {}
        }
    }
    found
}

fn captures_lua54(proto: &Prototype) -> Captures {
    let mut found = Captures::default();
    for instruction in &proto.instructions {
        let raw = RawInstruction54::decode(instruction.raw_word);
        match raw.opcode {
            Some(Opcode54::Setupval) => found.assigned.push(raw.b),
            Some(Opcode54::Closure) => {
                let index = raw.bx as usize;
                let Some(child) = proto.protos.get(index) else {
                    continue;
                };
                let captured = child.upvalues.iter().map(|upvalue| {
                    Some(if upvalue.instack != 0 {
                        SharedCell::Local(upvalue.idx)
                    } else {
                        SharedCell::Upvalue(upvalue.idx)
                    })
                });
                found.closures.push((index, captured.collect()));
            }
            _ => {}
        }
    }
    found
}

fn map_prototype_upvalues(
    proto: &Prototype,
    read: fn(&Prototype) -> Captures,
    path: &ProtoPath,
    summary: &mut CaptureMutationSummary,
    remaining_budget: &mut usize,
) {
    if path.depth() == 0 {
        for slot in 0..proto.upvalues.len().min(MAX_UPVALUES) {
            summary.upvalue_to_cells.insert(
                (path.clone(), slot as u8),
                [(path.clone(), SharedCell::Upvalue(slot as u8))]
                    .into_iter()
                    .collect(),
            );
        }
    }

    for (child_index, captured) in read(proto).closures {
        let child_path = path.child(child_index);
        for (slot, variable) in captured.into_iter().take(MAX_UPVALUES).enumerate() {
            if *remaining_budget == 0 {
                summary.exhausted = true;
                return;
            }
            *remaining_budget -= 1;

            let cells = match variable {
                Some(SharedCell::Upvalue(slot)) => summary.cells_behind(path, slot),
                Some(local) => [(path.clone(), local)].into_iter().collect(),
                None => continue,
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
        map_prototype_upvalues(child, read, &child_path, summary, remaining_budget);
        if summary.exhausted {
            return;
        }
    }
}

fn collect_mutations_postorder(
    proto: &Prototype,
    read: fn(&Prototype) -> Captures,
    path: &ProtoPath,
    summary: &mut CaptureMutationSummary,
    remaining_budget: &mut usize,
) {
    for (child_idx, child) in proto.protos.iter().enumerate() {
        let child_path = path.child(child_idx);
        collect_mutations_postorder(child, read, &child_path, summary, remaining_budget);
        if summary.exhausted {
            return;
        }
    }

    if *remaining_budget == 0 {
        summary.exhausted = true;
        return;
    }
    *remaining_budget -= 1;

    let captures = read(proto);
    // A nested function assigns through this slot if it captured it and assigns to its own.
    for (child_index, captured) in captures.closures {
        let child_path = path.child(child_index);
        for (slot, variable) in captured.into_iter().take(MAX_UPVALUES).enumerate() {
            if let Some(SharedCell::Upvalue(own)) = variable {
                if summary
                    .written_slots
                    .contains(&(child_path.clone(), slot as u8))
                {
                    summary.written_slots.insert((path.clone(), own));
                }
            }
        }
    }
    for slot in captures.assigned {
        summary.written_slots.insert((path.clone(), slot));
        let cells = summary.cells_behind(path, slot);
        summary.mutated_cells.extend(cells);
    }
}
