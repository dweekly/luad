//! Structured disassembly produced one instruction at a time.
//!
//! A structured instruction takes about a kilobyte for every four bytes of code, and carries
//! its own text for each constant it uses. Building the listing of a whole chunk before
//! writing it would let a small file use gigabytes, so only its diagnostics are collected
//! first and each instruction is built when it is written.

use std::ops::Range;

use luad_core::diagnostic::{Diagnostic, DiagnosticCategory};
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
}

impl<'a> ProtoListing<'a> {
    /// `None` when `dialect` has no structured disassembly.
    pub fn new(dialect: &str, proto: &'a Prototype) -> Option<Self> {
        let roles = if luad_dialect_lua51::is_lua51_profile(dialect) {
            Some(luad_dialect_lua51::discover_roles_lua51(proto))
        } else if dialect == "lua5.4" {
            None
        } else {
            return None;
        };
        Some(Self { proto, roles })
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
            None => luad_dialect_lua54::disassemble_instruction_at_lua54(self.proto, pc),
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
    diagnostics: Vec<Diagnostic>,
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
        let mut diagnostics = Vec::new();
        let root = collect(dialect, proto, &mut diagnostics)?;
        Some(Self {
            dialect,
            root,
            diagnostics,
        })
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }
}

fn collect<'a>(
    dialect: &str,
    proto: &'a Prototype,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Node<'a>> {
    let start = diagnostics.len();
    let listing = ProtoListing::new(dialect, proto)?;
    for pc in 0..proto.instructions.len() {
        if diagnostics.len() > MAX_COLLECTED_DIAGNOSTICS {
            break;
        }
        let Some(instruction) = listing.instruction(pc) else {
            continue;
        };
        for diagnostic in instruction.diagnostics {
            if diagnostics.len() < MAX_COLLECTED_DIAGNOSTICS {
                diagnostics.push(diagnostic);
            } else if diagnostics.len() == MAX_COLLECTED_DIAGNOSTICS {
                diagnostics.push(limit_diagnostic(instruction.id.clone()));
            }
        }
    }
    let children = proto
        .protos
        .iter()
        .map(|child| collect(dialect, child, diagnostics))
        .collect::<Option<Vec<_>>>()?;
    Some(Node {
        proto,
        diagnostics: start..diagnostics.len(),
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
        let diagnostics = &self.tree.diagnostics[self.node.diagnostics.clone()];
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
