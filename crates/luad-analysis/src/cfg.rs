//! Control-flow graph construction, basic block partitioning, and immediate dominator computation.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use luad_core::id::StableId;
use luad_core::ir::SemanticInstruction;
use luad_core::model::Prototype;

/// Classification of control-flow edges.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum CfgEdgeKind {
    /// Normal straight-line execution into subsequent basic block.
    Fallthrough,
    /// Edge taken when a conditional test evaluates to true.
    ConditionalTrue,
    /// Edge taken when a conditional test evaluates to false.
    ConditionalFalse,
    /// Direct unconditional jump.
    UnconditionalJump,
    /// Backward loop branch edge.
    LoopBack,
    /// Skipped single instruction outcome.
    ConditionalSkip,
    /// Function call return continuation.
    ReturnContinuation,
}

/// A directed edge in the control-flow graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CfgEdge {
    /// Source basic block index.
    pub from_block: usize,
    /// Destination basic block index.
    pub to_block: usize,
    /// Edge classification.
    pub kind: CfgEdgeKind,
}

/// A basic block of contiguous, non-branching instructions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BasicBlock {
    /// Stable block identifier (e.g. `proto:0:block:3`).
    pub id: StableId,
    /// 0-indexed block index within prototype.
    pub index: usize,
    /// Starting program counter (inclusive).
    pub start_pc: usize,
    /// Ending program counter (inclusive).
    pub end_pc: usize,
    /// Sequence of instruction PCs contained in this block.
    pub instruction_pcs: Vec<usize>,
    /// Predecessor block indices.
    pub predecessors: Vec<usize>,
    /// Outgoing control-flow edges.
    pub successors: Vec<CfgEdge>,
    /// Whether this block is the function entry point.
    pub is_entry: bool,
    /// Whether this block contains a function return or exit.
    pub is_exit: bool,
    /// Whether this block is reachable from the entry point.
    pub is_reachable: bool,
    /// Immediate dominator block index (if reachable and computed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub immediate_dominator: Option<usize>,
}

/// Control-flow graph for a prototype.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControlFlowGraph {
    /// Target prototype stable ID.
    pub proto_id: StableId,
    /// Sequence of all basic blocks.
    pub blocks: Vec<BasicBlock>,
    /// Total instruction count.
    pub instruction_count: usize,
}

fn is_companion(inst: &SemanticInstruction) -> bool {
    inst.companion_pc.is_some_and(|owner_pc| owner_pc < inst.pc)
        && inst.implicit_effects.iter().any(|effect| {
            matches!(
                effect,
                luad_core::ir::ImplicitEffect::CompanionPair { companion_role, .. }
                    if companion_role == "closure_binding" || companion_role == "setlist_extra"
            )
        })
}

fn next_executable_pc(instructions: &[SemanticInstruction], from_pc: usize) -> Option<usize> {
    (from_pc..instructions.len()).find(|&pc| !is_companion(&instructions[pc]))
}

impl ControlFlowGraph {
    /// Build a control-flow graph from lifted semantic instructions of a prototype.
    #[must_use]
    #[allow(clippy::needless_range_loop)]
    pub fn build(proto: &Prototype, instructions: &[SemanticInstruction]) -> Self {
        if instructions.is_empty() {
            return Self {
                proto_id: proto.id.clone(),
                blocks: vec![],
                instruction_count: 0,
            };
        }

        let num_insts = instructions.len();

        // 1. Identify block leaders (entry PCs of basic blocks)
        let mut leaders = BTreeSet::new();
        if let Some(first_pc) = next_executable_pc(instructions, 0) {
            leaders.insert(first_pc);
        }

        for (pc, inst) in instructions.iter().enumerate() {
            if is_companion(inst) {
                continue;
            }

            // If instruction branches or jumps, target is a leader and fallthrough PC is a leader
            if let Some(target_pc) = inst.jump_target {
                if target_pc < num_insts && !is_companion(&instructions[target_pc]) {
                    leaders.insert(target_pc);
                }
                if let Some(next_exec) = next_executable_pc(instructions, pc + 1) {
                    leaders.insert(next_exec);
                }
            }

            // If instruction conditionally skips (e.g. TEST, LFALSESKIP)
            for effect in &inst.implicit_effects {
                if let luad_core::ImplicitEffect::ConditionalSkip { skip_target_pc } = effect {
                    if *skip_target_pc < num_insts && !is_companion(&instructions[*skip_target_pc])
                    {
                        leaders.insert(*skip_target_pc);
                    }
                    if let Some(next_exec) = next_executable_pc(instructions, pc + 1) {
                        leaders.insert(next_exec);
                    }
                }
            }

            // Return instructions terminate blocks
            if inst.mnemonic.starts_with("RETURN") {
                if let Some(next_exec) = next_executable_pc(instructions, pc + 1) {
                    leaders.insert(next_exec);
                }
            }
        }

        let leader_vec: Vec<usize> = leaders.into_iter().collect();
        let mut pc_to_block = BTreeMap::new();
        let mut blocks = Vec::with_capacity(leader_vec.len());

        // 2. Partition into BasicBlocks
        for (b_idx, &start_pc) in leader_vec.iter().enumerate() {
            let end_pc = if b_idx + 1 < leader_vec.len() {
                leader_vec[b_idx + 1] - 1
            } else {
                num_insts - 1
            };

            let mut pcs = Vec::new();
            for pc in start_pc..=end_pc {
                pc_to_block.insert(pc, b_idx);
                if !is_companion(&instructions[pc]) {
                    pcs.push(pc);
                }
            }

            let term_inst = pcs.last().map(|&pc| &instructions[pc]);
            let is_exit = term_inst
                .map(|i| i.mnemonic.starts_with("RETURN"))
                .unwrap_or(false);

            blocks.push(BasicBlock {
                id: StableId::block(proto.path.clone(), b_idx),
                index: b_idx,
                start_pc,
                end_pc,
                instruction_pcs: pcs,
                predecessors: Vec::new(),
                successors: Vec::new(),
                is_entry: b_idx == 0,
                is_exit,
                is_reachable: false,
                immediate_dominator: None,
            });
        }

        // 3. Connect control-flow edges
        for b_idx in 0..blocks.len() {
            let term_inst = blocks[b_idx]
                .instruction_pcs
                .last()
                .map(|&pc| &instructions[pc]);

            let Some(last_inst) = term_inst else {
                continue;
            };

            // A. Jump instruction
            if let Some(target_pc) = last_inst.jump_target {
                if let Some(&dest_b_idx) = pc_to_block.get(&target_pc) {
                    let edge_kind = if target_pc <= blocks[b_idx].end_pc {
                        CfgEdgeKind::LoopBack
                    } else if last_inst.mnemonic == "JMP" || last_inst.always_transfers {
                        CfgEdgeKind::UnconditionalJump
                    } else {
                        CfgEdgeKind::ConditionalTrue
                    };

                    blocks[b_idx].successors.push(CfgEdge {
                        from_block: b_idx,
                        to_block: dest_b_idx,
                        kind: edge_kind,
                    });
                }
            }

            // B. Conditional skip instructions
            for effect in &last_inst.implicit_effects {
                if let luad_core::ImplicitEffect::ConditionalSkip { skip_target_pc } = effect {
                    if let Some(&skip_b_idx) = pc_to_block.get(skip_target_pc) {
                        blocks[b_idx].successors.push(CfgEdge {
                            from_block: b_idx,
                            to_block: skip_b_idx,
                            kind: if last_inst.always_transfers {
                                CfgEdgeKind::UnconditionalJump
                            } else {
                                CfgEdgeKind::ConditionalSkip
                            },
                        });
                    }
                }
            }

            // C. Fallthrough to next block (unless control always goes elsewhere)
            if !last_inst.mnemonic.starts_with("RETURN")
                && last_inst.mnemonic != "JMP"
                && !last_inst.always_transfers
            {
                let next_pc = blocks[b_idx].end_pc + 1;
                if let Some(&next_b_idx) = pc_to_block.get(&next_pc) {
                    if next_b_idx != b_idx
                        && !blocks[b_idx]
                            .successors
                            .iter()
                            .any(|e| e.to_block == next_b_idx)
                    {
                        blocks[b_idx].successors.push(CfgEdge {
                            from_block: b_idx,
                            to_block: next_b_idx,
                            kind: CfgEdgeKind::Fallthrough,
                        });
                    }
                }
            }
        }

        // 4. Fill predecessors from successors
        let mut preds_map: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for block in &blocks {
            for edge in &block.successors {
                preds_map
                    .entry(edge.to_block)
                    .or_default()
                    .push(block.index);
            }
        }
        for block in &mut blocks {
            if let Some(preds) = preds_map.get(&block.index) {
                block.predecessors = preds.clone();
            }
        }

        // 5. Compute reachability via BFS from entry block (0)
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        queue.push_back(0);
        visited.insert(0);

        while let Some(curr) = queue.pop_front() {
            blocks[curr].is_reachable = true;
            for edge in &blocks[curr].successors {
                if visited.insert(edge.to_block) {
                    queue.push_back(edge.to_block);
                }
            }
        }

        // 6. Compute Immediate Dominators for reachable blocks
        compute_immediate_dominators(&mut blocks);

        Self {
            proto_id: proto.id.clone(),
            blocks,
            instruction_count: num_insts,
        }
    }

    /// Construct a synthetic ControlFlowGraph from an adjacency list for pure graph-level testing.
    #[must_use]
    pub fn from_adjacency_list(num_blocks: usize, edges: &[(usize, usize)]) -> Self {
        let mut blocks = Vec::with_capacity(num_blocks);
        for i in 0..num_blocks {
            blocks.push(BasicBlock {
                id: StableId::block(luad_core::id::ProtoPath::root(), i),
                index: i,
                start_pc: i,
                end_pc: i,
                instruction_pcs: vec![i],
                predecessors: Vec::new(),
                successors: Vec::new(),
                is_entry: i == 0,
                is_exit: false,
                is_reachable: false,
                immediate_dominator: None,
            });
        }

        for &(from, to) in edges {
            if from < num_blocks && to < num_blocks {
                blocks[from].successors.push(CfgEdge {
                    from_block: from,
                    to_block: to,
                    kind: CfgEdgeKind::Fallthrough,
                });
                blocks[to].predecessors.push(from);
            }
        }

        // BFS Reachability
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        if num_blocks > 0 {
            queue.push_back(0);
            visited.insert(0);
            while let Some(curr) = queue.pop_front() {
                blocks[curr].is_reachable = true;
                for edge in &blocks[curr].successors {
                    if visited.insert(edge.to_block) {
                        queue.push_back(edge.to_block);
                    }
                }
            }
        }

        compute_immediate_dominators(&mut blocks);

        Self {
            proto_id: StableId::proto(luad_core::id::ProtoPath::root()),

            blocks,
            instruction_count: num_blocks,
        }
    }

    /// Render graph in Graphviz DOT format.
    #[must_use]
    pub fn to_dot(&self) -> String {
        let mut dot = String::new();
        dot.push_str(&format!("digraph \"{}\" {{\n", self.proto_id));
        dot.push_str("  node [shape=box, fontname=\"Courier\", style=\"rounded,filled\", fillcolor=\"#f8f9fa\"];\n");
        dot.push_str("  edge [fontname=\"Helvetica\", fontsize=10];\n\n");

        for block in &self.blocks {
            let fill = if !block.is_reachable {
                "#ffebee" // light red for unreachable
            } else if block.is_entry {
                "#e8f5e9" // light green for entry
            } else if block.is_exit {
                "#ede7f6" // light purple for exit
            } else {
                "#f8f9fa"
            };

            let label = format!(
                "Block {} (PC {}..{})\\n{} instructions",
                block.index,
                block.start_pc,
                block.end_pc,
                block.instruction_pcs.len()
            );

            dot.push_str(&format!(
                "  b{} [label=\"{}\", fillcolor=\"{}\"];\n",
                block.index, label, fill
            ));

            for edge in &block.successors {
                let (color, style) = match edge.kind {
                    CfgEdgeKind::Fallthrough => ("#9e9e9e", "solid"),
                    CfgEdgeKind::ConditionalTrue => ("#2e7d32", "bold"),
                    CfgEdgeKind::ConditionalFalse => ("#c62828", "bold"),
                    CfgEdgeKind::UnconditionalJump => ("#1565c0", "solid"),
                    CfgEdgeKind::LoopBack => ("#e65100", "dashed"),
                    CfgEdgeKind::ConditionalSkip => ("#6a1b9a", "dotted"),
                    CfgEdgeKind::ReturnContinuation => ("#424242", "dotted"),
                };

                dot.push_str(&format!(
                    "  b{} -> b{} [label=\"{:?}\", color=\"{}\", style=\"{}\"];\n",
                    block.index, edge.to_block, edge.kind, color, style
                ));
            }
        }

        dot.push_str("}\n");
        dot
    }

    /// Compute dominance frontiers for all reachable basic blocks.
    #[must_use]
    pub fn dominance_frontiers(&self) -> BTreeMap<usize, BTreeSet<usize>> {
        let mut df: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for b in &self.blocks {
            if b.is_reachable {
                df.insert(b.index, BTreeSet::new());
            }
        }

        for b in &self.blocks {
            if !b.is_reachable {
                continue;
            }
            if b.predecessors.len() >= 2 {
                for &p in &b.predecessors {
                    let mut runner = p;
                    while let Some(runner_block) = self.blocks.get(runner) {
                        if !runner_block.is_reachable {
                            break;
                        }
                        if Some(runner) == b.immediate_dominator {
                            break;
                        }
                        if let Some(entry) = df.get_mut(&runner) {
                            entry.insert(b.index);
                        }
                        if let Some(idom) = runner_block.immediate_dominator {
                            if idom == runner {
                                break;
                            }
                            runner = idom;
                        } else {
                            break;
                        }
                    }
                }
            }
        }
        df
    }
}

/// Compute immediate dominators for all reachable blocks in place.
///
/// This is Lengauer and Tarjan's algorithm with path compression ("A Fast Algorithm for Finding
/// Dominators in a Flowgraph", 1979): memory grows with the number of blocks, and time with the
/// number of edges times its logarithm. A hostile function can have a block for every
/// instruction, so keeping each block's full set of dominators is not an option.
fn compute_immediate_dominators(blocks: &mut [BasicBlock]) {
    const NONE: usize = usize::MAX;
    if blocks.first().is_none_or(|entry| !entry.is_reachable) {
        return;
    }

    // Number the reachable blocks in depth-first order. From here on, vertices are these
    // numbers, and the entry is 0.
    let mut number = vec![NONE; blocks.len()];
    let mut vertex = vec![0];
    let mut parent = vec![0];
    number[0] = 0;
    let mut path = vec![(0, 0)];
    while let Some((block, next)) = path.last_mut() {
        let from = number[*block];
        let Some(edge) = blocks[*block].successors.get(*next) else {
            path.pop();
            continue;
        };
        *next += 1;
        let to = edge.to_block;
        if number[to] == NONE {
            number[to] = vertex.len();
            vertex.push(to);
            parent.push(from);
            path.push((to, 0));
        }
    }

    let count = vertex.len();
    let mut semi: Vec<usize> = (0..count).collect();
    let mut best: Vec<usize> = (0..count).collect();
    let mut ancestor = vec![NONE; count];
    let mut idom = vec![0; count];
    let mut bucket: Vec<Vec<usize>> = vec![Vec::new(); count];
    let mut trail = Vec::new();
    for w in (1..count).rev() {
        for &predecessor in &blocks[vertex[w]].predecessors {
            let v = number[predecessor];
            if v != NONE {
                let u = lowest_semidominator(v, &mut ancestor, &mut best, &semi, &mut trail);
                semi[w] = semi[w].min(semi[u]);
            }
        }
        bucket[semi[w]].push(w);
        ancestor[w] = parent[w];
        for v in std::mem::take(&mut bucket[parent[w]]) {
            let u = lowest_semidominator(v, &mut ancestor, &mut best, &semi, &mut trail);
            idom[v] = if semi[u] < semi[v] { u } else { parent[w] };
        }
    }
    for w in 1..count {
        if idom[w] != semi[w] {
            idom[w] = idom[idom[w]];
        }
        blocks[vertex[w]].immediate_dominator = Some(vertex[idom[w]]);
    }
}

/// The vertex with the lowest semidominator on the path from `v` up to, but not including, the
/// root of its tree in the forest `ancestor` describes. Shortens the path as it goes.
fn lowest_semidominator(
    v: usize,
    ancestor: &mut [usize],
    best: &mut [usize],
    semi: &[usize],
    trail: &mut Vec<usize>,
) -> usize {
    if ancestor[v] == usize::MAX {
        return v;
    }
    let mut at = v;
    while ancestor[ancestor[at]] != usize::MAX {
        trail.push(at);
        at = ancestor[at];
    }
    while let Some(below) = trail.pop() {
        let above = ancestor[below];
        if semi[best[above]] < semi[best[below]] {
            best[below] = best[above];
        }
        ancestor[below] = ancestor[above];
    }
    best[v]
}

/// Blocks reachable from the entry, each before the blocks it leads to except along back edges.
///
/// Keeps its own stack: a hostile function can chain enough blocks to overflow the call stack.
pub(crate) fn reverse_postorder(cfg: &ControlFlowGraph) -> Vec<usize> {
    let sorted_successors = |block: usize| {
        let mut successors: Vec<_> = cfg.blocks[block]
            .successors
            .iter()
            .map(|edge| edge.to_block)
            .collect();
        successors.sort_unstable();
        successors.dedup();
        successors.into_iter()
    };
    let mut order = Vec::new();
    let mut seen = vec![false; cfg.blocks.len()];
    let mut path = Vec::new();
    if let Some(entry) = cfg.blocks.iter().position(|block| block.is_entry) {
        seen[entry] = true;
        path.push((entry, sorted_successors(entry)));
    }
    while let Some((block, successors)) = path.last_mut() {
        match successors.next() {
            Some(next) => {
                if !std::mem::replace(&mut seen[next], true) {
                    path.push((next, sorted_successors(next)));
                }
            }
            None => {
                order.push(*block);
                path.pop();
            }
        }
    }
    order.reverse();
    order
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dominators straight from the definition: `d` dominates `b` when removing `d` makes `b`
    /// unreachable. The immediate dominator is the strict dominator that all others dominate.
    fn dominators_by_removal(count: usize, edges: &[(usize, usize)]) -> Vec<Option<usize>> {
        let reach = |removed: Option<usize>| {
            let mut seen = vec![false; count];
            let mut pending = vec![0];
            while let Some(at) = pending.pop() {
                if Some(at) != removed && !std::mem::replace(&mut seen[at], true) {
                    pending.extend(edges.iter().filter(|e| e.0 == at).map(|e| e.1));
                }
            }
            seen
        };
        let reachable = reach(None);
        let without: Vec<_> = (0..count).map(|d| reach(Some(d))).collect();
        let dominates = |d: usize, b: usize| reachable[b] && !without[d][b];
        (0..count)
            .map(|b| {
                let strict: Vec<_> = (0..count).filter(|&d| d != b && dominates(d, b)).collect();
                strict
                    .iter()
                    .copied()
                    .find(|&d| strict.iter().all(|&other| dominates(other, d)))
            })
            .collect()
    }

    #[test]
    fn dominators_match_their_definition_on_random_graphs() {
        let mut state = 0x243f_6a88_85a3_08d3_u64;
        let mut next = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % bound as u64) as usize
        };
        let mut nontrivial = 0;
        for _ in 0..3000 {
            let count = 1 + next(12);
            let edges: Vec<_> = (0..next(count * 3))
                .map(|_| (next(count), next(count)))
                .collect();
            let cfg = ControlFlowGraph::from_adjacency_list(count, &edges);
            let found: Vec<_> = cfg.blocks.iter().map(|b| b.immediate_dominator).collect();
            assert_eq!(found, dominators_by_removal(count, &edges), "{edges:?}");
            nontrivial += usize::from(found.iter().flatten().any(|&d| d != 0));
        }
        assert!(nontrivial > 1000, "too few graphs had inner dominators");
    }

    #[test]
    fn a_long_chain_of_blocks_needs_neither_deep_recursion_nor_quadratic_memory() {
        let count = 200_000;
        let edges: Vec<_> = (1..count).flat_map(|b| [(b - 1, b), (b, b / 2)]).collect();
        let cfg = ControlFlowGraph::from_adjacency_list(count, &edges);
        assert_eq!(cfg.blocks[count - 1].immediate_dominator, Some(count - 2));
        assert_eq!(reverse_postorder(&cfg), (0..count).collect::<Vec<_>>());
    }
}
