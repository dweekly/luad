//! Structured disassembly produced one instruction at a time.
//!
//! A structured instruction takes about a kilobyte for every four bytes of code, and carries
//! its own text for each constant it uses. Building the listing of a whole chunk before
//! writing it would let a small file use gigabytes, so only its diagnostics are collected
//! first and each instruction is built when it is written.

use std::ops::Range;

use luad_core::diagnostic::{Diagnostic, DiagnosticCategory, Severity};
use luad_core::model::Prototype;
use luad_core::{DisassembledInstruction, SemanticInstruction, StableId};
use luad_dialect_lua51::Lua51RoleMap;
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Serialize, Serializer};

/// Most diagnostics repeated outside the instructions they belong to. The listing of every
/// enclosing prototype repeats them, so without a limit the output would grow with the
/// nesting depth times the number of damaged instructions.
const MAX_COLLECTED_DIAGNOSTICS: usize = 10_000;

/// One prototype's instructions, without its children.
pub struct ProtoListing<'a> {
    proto: &'a Prototype,
    /// Present for Lua 5.1, whose companion words need the whole function to recognize.
    roles: Option<Lua51RoleMap>,
    /// Present for Lua 5.4, whose line table can only be read from its start.
    lines: Vec<usize>,
}

impl<'a> ProtoListing<'a> {
    /// `None` when `dialect` has no structured disassembly.
    pub fn new(dialect: &str, proto: &'a Prototype) -> Option<Self> {
        let (roles, lines) = if luad_dialect_lua51::is_lua51_profile(dialect) {
            let roles = luad_dialect_lua51::discover_roles_lua51(proto);
            (Some(roles), Vec::new())
        } else if dialect == "lua5.4" {
            (None, proto.line_numbers())
        } else {
            return None;
        };
        Some(Self {
            proto,
            roles,
            lines,
        })
    }

    pub fn instruction(&self, pc: usize) -> Option<DisassembledInstruction> {
        match &self.roles {
            Some(roles) => {
                let word = self.proto.instructions.get(pc)?.raw_word;
                Some(luad_dialect_lua51::disasm::disassemble_instruction_lua51(
                    self.proto,
                    pc,
                    word,
                    roles.get(pc),
                ))
            }
            None => luad_dialect_lua54::disassemble_instruction_at_lua54(
                self.proto,
                pc,
                *self.lines.get(pc)?,
            ),
        }
    }

    /// The meaning of one instruction: what it reads, writes and may trigger.
    pub fn semantic(&self, pc: usize) -> Option<SemanticInstruction> {
        match &self.roles {
            Some(roles) => luad_dialect_lua51::lift_instruction_lua51(self.proto, pc, roles),
            None => luad_dialect_lua54::lift_instruction_lua54(self.proto, pc),
        }
    }

    pub fn instructions(&self) -> impl Iterator<Item = DisassembledInstruction> + '_ {
        (0..self.proto.instructions.len()).filter_map(|pc| self.instruction(pc))
    }
}

impl Serialize for ProtoListing<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut rows = serializer.serialize_seq(Some(self.proto.instructions.len()))?;
        for instruction in self.instructions() {
            rows.serialize_element(&instruction)?;
        }
        rows.end()
    }
}

/// The listing of a prototype and everything nested in it.
///
/// Serializes exactly as `luad_core::DisassembledPrototype`.
pub struct TreeListing<'a> {
    dialect: &'a str,
    root: Node<'a>,
    collected: Collected,
}

/// The instructions' diagnostics: a bounded list, and exact counts.
#[derive(Default)]
struct Collected {
    list: Vec<Diagnostic>,
    /// Diagnostics that did not fit in `list`.
    dropped: usize,
    /// Errors, whether or not they fit.
    errors: usize,
}

impl Collected {
    fn push(&mut self, diagnostic: Diagnostic, instruction: &StableId) {
        self.errors += usize::from(diagnostic.severity == Severity::Error);
        if self.list.len() < MAX_COLLECTED_DIAGNOSTICS {
            self.list.push(diagnostic);
            return;
        }
        if self.dropped == 0 {
            self.list.push(limit_diagnostic(instruction.clone()));
        }
        self.dropped += 1;
    }
}

struct Node<'a> {
    proto: &'a Prototype,
    /// This prototype's diagnostics followed by those of its children: a run of the shared
    /// list, because both are in the same depth-first order.
    diagnostics: Range<usize>,
    children: Vec<Node<'a>>,
}

impl<'a> TreeListing<'a> {
    /// `None` when `dialect` has no structured disassembly.
    pub fn new(dialect: &'a str, proto: &'a Prototype) -> Option<Self> {
        let mut collected = Collected::default();
        let root = collect(dialect, proto, &mut collected)?;
        Some(Self {
            dialect,
            root,
            collected,
        })
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.collected.list
    }

    /// How many diagnostics [`Self::diagnostics`] leaves out, besides the one that says so.
    pub fn dropped_diagnostics(&self) -> usize {
        self.collected.dropped.saturating_sub(1)
    }

    pub fn error_count(&self) -> usize {
        self.collected.errors
    }
}

fn collect<'a>(dialect: &str, proto: &'a Prototype, collected: &mut Collected) -> Option<Node<'a>> {
    let start = collected.list.len();
    let listing = ProtoListing::new(dialect, proto)?;
    for instruction in listing.instructions() {
        for diagnostic in instruction.diagnostics {
            collected.push(diagnostic, &instruction.id);
        }
    }
    let children = proto
        .protos
        .iter()
        .map(|child| collect(dialect, child, collected))
        .collect::<Option<Vec<_>>>()?;
    Some(Node {
        proto,
        diagnostics: start..collected.list.len(),
        children,
    })
}

fn limit_diagnostic(target: StableId) -> Diagnostic {
    Diagnostic::error(
        "CORE-LIMIT-003",
        DiagnosticCategory::Parse,
        target,
        format!(
            "Diagnostic collection limit ({MAX_COLLECTED_DIAGNOSTICS}) exceeded; later problems are listed only on their own instructions"
        ),
    )
}

impl Serialize for TreeListing<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        NodeRef {
            tree: self,
            node: &self.root,
        }
        .serialize(serializer)
    }
}

struct NodeRef<'t, 'a> {
    tree: &'t TreeListing<'a>,
    node: &'t Node<'a>,
}

impl Serialize for NodeRef<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let proto = self.node.proto;
        let diagnostics = &self.tree.diagnostics()[self.node.diagnostics.clone()];
        let listing = ProtoListing::new(self.tree.dialect, proto).ok_or_else(|| {
            serde::ser::Error::custom("no structured disassembly for this dialect")
        })?;
        let fields = 7
            + usize::from(proto.source_name.is_some())
            + usize::from(!diagnostics.is_empty())
            + usize::from(!self.node.children.is_empty());
        let mut out = serializer.serialize_struct("DisassembledPrototype", fields)?;
        out.serialize_field("id", &proto.id)?;
        if let Some(name) = &proto.source_name {
            out.serialize_field("source_name", &name.display)?;
        }
        out.serialize_field("line_defined", &proto.line_defined)?;
        out.serialize_field("last_line_defined", &proto.last_line_defined)?;
        out.serialize_field("numparams", &proto.numparams)?;
        out.serialize_field("is_vararg", &(proto.is_vararg != 0))?;
        out.serialize_field("maxstacksize", &proto.maxstacksize)?;
        out.serialize_field("instructions", &listing)?;
        if !diagnostics.is_empty() {
            out.serialize_field("diagnostics", diagnostics)?;
        }
        if !self.node.children.is_empty() {
            out.serialize_field(
                "child_protos",
                &Children {
                    tree: self.tree,
                    nodes: &self.node.children,
                },
            )?;
        }
        out.end()
    }
}

struct Children<'t, 'a> {
    tree: &'t TreeListing<'a>,
    nodes: &'t [Node<'a>],
}

impl Serialize for Children<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.nodes.iter().map(|node| NodeRef {
            tree: self.tree,
            node,
        }))
    }
}
