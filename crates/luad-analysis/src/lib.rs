//! Analysis engine for CFG, Dominators, Xrefs, Query, Chunk Diffing, and Callee Resolution.

pub mod call_comparison;
mod call_frame;
pub mod callees;
pub mod callers;
pub mod callgraph;
pub mod calls;
pub mod capture_mutation;
pub mod cfg;
mod closure_writes;
pub mod diff;
mod escaped_tables;
mod key_loads;
mod later_writes;
pub mod linking;
mod merge_tree;
pub mod origins;
pub mod prototype_identity;
pub mod query;
mod trusted_init;
mod value_view;
pub mod xrefs;

pub use call_comparison::{compare_calls, CallComparison, UnmatchedCall};
pub use callees::{
    analyze_callees, analyze_chunk_callees, analyze_chunk_callees_with_mutation_budget,
    CalleeAnalysis, CalleeFact, CalleeLookupKind, CalleeResolution, CalleeUnresolvedReason,
    CaptureEnvironment, CaptureValue, ChunkCalleeAnalysis, SymbolicPathBasis,
};
pub use callers::{
    attach_argument_windows, attribute_file_callers, AttributedCaller, CallSiteCounts, CallerBasis,
    CallerFileFacts, CallerSite, FileCallerAttribution, SiteClass,
};
pub use callgraph::{
    analyze_chunk_call_relations, analyze_chunk_callees_and_relations, CallRelationAnalysis,
    CallRelationBasis, CallRelationFact, CallRelationResolution, CallRelationUnresolvedReason,
    ChunkCallRelationAnalysis,
};
pub use calls::{
    list_calls, visit_calls, CallFilter, CallListing, CallNameMatch, ListedCall, MAX_CALL_NAME,
};
pub use cfg::{BasicBlock, CfgEdge, CfgEdgeKind, ControlFlowGraph};
pub use diff::{diff_chunks, ChunkDiff, InstructionDiff, ProtoDiff};
pub use linking::{
    analyze_corpus_links, analyze_corpus_links_detailed, build_module_export_index,
    build_module_export_index_bounded, index_chunk_module_exports,
    index_chunk_module_exports_bounded, resolve_chunk_links, resolve_chunk_links_bounded,
    resolve_chunk_links_with_callees, ChunkLinkResult, CrossChunkLinkFact, ExportDefinition,
    LinkConvention, LinkStatus, ModuleExportIndex, MAX_INDEXED_EXPORTS, MAX_LINK_FACTS,
    TRUSTED_INIT_ASSUMPTION,
};
pub use origins::{
    analyze_chunk_origins, has_unknown, CallArgumentWindow, CallOriginFact, ChunkOriginAnalysis,
    FixedArgumentOrigin, LoopKind, OriginAnalysis, OriginExpression, OriginExpressionKind,
    OriginLiteral, OriginUnknownReason, ParameterFieldAccess, ParameterFieldFact,
    TableLiteralField,
};
pub use prototype_identity::{
    analyze_chunk_prototype_identities, analyze_chunk_prototype_identities_v1,
    ChunkPrototypeIdentityAnalysis, PrototypeIdentityError, PrototypeIdentityFact,
    PROTOTYPE_IDENTITY_SCHEME_V1, PROTOTYPE_IDENTITY_SCHEME_V2,
};
pub use query::{
    execute_query, execute_query_with_total, QueryError, QueryExpr, QueryField, QueryMatch,
    QueryOp, QueryResponse,
};
pub use value_view::follows_values;
pub use xrefs::{find_proto, validate_target, XrefEntry, XrefIndex, XrefRelation, XrefResponse};

/// Validate chunk for analysis preconditions.
pub fn validate_for_analysis(
    chunk: &luad_core::model::Chunk,
) -> Result<(), Vec<luad_core::diagnostic::Diagnostic>> {
    // Validating an already failed chunk again would count its diagnostics twice against
    // the diagnostic limit.
    if matches!(
        chunk.verdict,
        luad_core::diagnostic::Verdict::Invalid | luad_core::diagnostic::Verdict::Incomplete
    ) {
        return Err(chunk.diagnostics.clone());
    }
    let (verdict, mut diagnostics) = match chunk.dialect.as_str() {
        "lua5.5" => luad_dialect_lua55::validate_chunk_lua55(chunk),
        "lua5.4" => luad_dialect_lua54::validate_chunk_lua54(chunk),
        "lua5.3" => luad_dialect_lua53::validate_chunk_lua53(chunk),
        "lua5.2" => luad_dialect_lua52::validate_chunk_lua52(chunk),
        profile if luad_dialect_lua51::is_lua51_profile(profile) => {
            luad_dialect_lua51::validate_chunk_lua51(chunk)
        }
        _ => (chunk.verdict, chunk.diagnostics.clone()),
    };

    let has_errors = verdict == luad_core::diagnostic::Verdict::Invalid
        || verdict == luad_core::diagnostic::Verdict::Incomplete
        || diagnostics
            .iter()
            .any(|d| d.severity == luad_core::diagnostic::Severity::Error);

    if has_errors {
        return Err(diagnostics);
    }

    // Explicit analysis qualification: only recognized Lua 5.1 profiles and Lua 5.4 are qualified for semantic analysis.
    let is_qualified =
        luad_dialect_lua51::is_lua51_profile(&chunk.dialect) || chunk.dialect == "lua5.4";
    if !is_qualified {
        diagnostics.push(
            luad_core::diagnostic::Diagnostic::error(
                "ANA-PRECOND-001",
                luad_core::diagnostic::DiagnosticCategory::Analysis,
                luad_core::id::StableId::Chunk,
                format!(
                    "Semantic analysis is not qualified for dialect '{}' in this release.",
                    chunk.dialect
                ),
            )
            .with_suggested_action(luad_core::diagnostic_catalog::STRUCTURAL_INSPECTION_ACTION),
        );
        return Err(diagnostics);
    }

    Ok(())
}

/// Lift prototype instructions into semantic IR using the appropriate dialect lifter.
#[must_use]
pub fn lift_proto_for_dialect(
    dialect: &str,
    proto: &luad_core::model::Prototype,
) -> Vec<luad_core::SemanticInstruction> {
    match dialect {
        "lua5.5" => luad_dialect_lua55::lift_proto_lua55(proto),
        "lua5.4" => luad_dialect_lua54::lift_proto_lua54(proto),
        "lua5.3" => luad_dialect_lua53::lift_proto_lua53(proto),
        "lua5.2" => luad_dialect_lua52::lift_proto_lua52(proto),
        profile if luad_dialect_lua51::is_lua51_profile(profile) => {
            luad_dialect_lua51::lift_proto_lua51(proto)
        }
        _ => Vec::new(),
    }
}
