//! Public, mutation-sensitive evidence for bounded Lua 5.1 call-argument origins.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::Command;

use luad_analysis::{
    analyze_chunk_origins, CallArgumentWindow, CallOriginFact, ChunkOriginAnalysis,
    FixedArgumentOrigin, OriginExpression, OriginExpressionKind, OriginLiteral,
    OriginUnknownReason, ParameterFieldAccess,
};
use luad_core::envelope::{JsonlDataRecord, MachineDocument};
use luad_core::model::LuaString;
use luad_core::{ProtoPath, TypedOperand};

fn fixture_source() -> String {
    let root = luad_oracle::find_workspace_root();
    std::fs::read_to_string(root.join("tests/fixtures/origins.lua")).expect("read origins.lua")
}

fn fixture_chunk() -> luad_core::Chunk {
    let _ = luad_oracle::require_luac51();
    luad_oracle::compile_and_parse_lua51(&fixture_source(), false).expect("compile fixture")
}

fn compiled_fixture_file() -> tempfile::NamedTempFile {
    let bytes = luad_oracle::compile_source_lua51(&fixture_source(), false)
        .expect("compile origins fixture");
    let mut file = tempfile::NamedTempFile::new().expect("temp fixture");
    file.write_all(&bytes).expect("write fixture");
    file
}

fn get_luad_bin() -> String {
    luad_oracle::luad_binary_path().display().to_string()
}

fn all_facts(analysis: &ChunkOriginAnalysis) -> Vec<&CallOriginFact> {
    analysis
        .prototypes
        .iter()
        .flat_map(|prototype| &prototype.calls)
        .collect()
}

fn fixed_origins(analysis: &ChunkOriginAnalysis) -> Vec<&OriginExpression> {
    all_facts(analysis)
        .into_iter()
        .flat_map(|fact| match &fact.argument_window {
            CallArgumentWindow::Fixed { arguments } => {
                arguments.iter().map(|argument| &argument.origin).collect()
            }
            CallArgumentWindow::Open { .. } => vec![],
        })
        .collect()
}

fn root_kind(expression: &OriginExpression) -> &'static str {
    match expression.kind {
        OriginExpressionKind::Literal { .. } => "literal",
        OriginExpressionKind::Parameter { .. } => "parameter",
        OriginExpressionKind::Upvalue { .. } => "upvalue",
        OriginExpressionKind::Prototype { .. } => "prototype",
        OriginExpressionKind::Global { .. } => "global",
        OriginExpressionKind::Field { .. } => "field",
        OriginExpressionKind::CallResult { .. } => "call-result",
        OriginExpressionKind::LoopVariable { .. } => "loop-variable",
        OriginExpressionKind::Concat { .. } => "concat",
        OriginExpressionKind::Table { .. } => "table",
        OriginExpressionKind::TableLiteral { .. } => "table-literal",
        OriginExpressionKind::Unary { .. } => "unary",
        OriginExpressionKind::Binary { .. } => "binary",
        OriginExpressionKind::Alternatives { .. } => "alternatives",
        OriginExpressionKind::Unknown { .. } => "unknown",
    }
}

fn has_string_literal(expression: &OriginExpression, expected: &str) -> bool {
    matches!(
        &expression.kind,
        OriginExpressionKind::Literal {
            value: OriginLiteral::String { value },
            ..
        } if value.as_str() == expected
    )
}

fn assert_evidence_tree(expression: &OriginExpression) {
    assert!(
        !expression.evidence.is_empty(),
        "every expression node must retain evidence: {expression:?}"
    );
    assert!(
        expression.evidence.windows(2).all(|pair| pair[0] < pair[1]),
        "evidence must be sorted and unique"
    );
    match &expression.kind {
        OriginExpressionKind::Field { base, .. }
        | OriginExpressionKind::Unary { operand: base, .. } => assert_evidence_tree(base),
        OriginExpressionKind::Binary { left, right, .. } => {
            assert_evidence_tree(left);
            assert_evidence_tree(right);
        }
        OriginExpressionKind::Concat { parts }
        | OriginExpressionKind::LoopVariable { over: parts, .. } => {
            parts.iter().for_each(assert_evidence_tree);
        }
        OriginExpressionKind::Table { entries } => {
            entries.iter().for_each(assert_evidence_tree);
        }
        OriginExpressionKind::TableLiteral { fields, .. } => {
            for field in fields {
                assert!(
                    !field.evidence.is_empty(),
                    "field write evidence must not be empty"
                );
                assert!(
                    field.evidence.windows(2).all(|pair| pair[0] < pair[1]),
                    "field evidence must be sorted and unique"
                );
                assert_evidence_tree(&field.value);
            }
        }
        OriginExpressionKind::Alternatives { options } => {
            for option in options {
                assert_evidence_tree(option);
            }
        }
        _ => {}
    }
}

#[test]
fn test_origin_matrix_histogram_and_cardinality_are_pinned() {
    let analysis = analyze_chunk_origins(&fixture_chunk());
    let facts = all_facts(&analysis);
    assert_eq!(facts.len(), 35);
    assert_eq!(
        facts
            .iter()
            .filter(|fact| matches!(fact.argument_window, CallArgumentWindow::Open { .. }))
            .count(),
        1
    );
    let origins = fixed_origins(&analysis);
    assert_eq!(origins.len(), 52);
    let mut histogram = BTreeMap::new();
    for origin in origins {
        *histogram.entry(root_kind(origin)).or_insert(0usize) += 1;
        assert_evidence_tree(origin);
    }
    assert_eq!(
        histogram,
        BTreeMap::from([
            ("alternatives", 4),
            ("binary", 7),
            ("call-result", 2),
            ("concat", 1),
            ("field", 2),
            ("literal", 13),
            ("parameter", 6),
            ("prototype", 1),
            ("table-literal", 6),
            ("unary", 3),
            // One is `dynamic_table`: `[parameter]` may have replaced its only known field.
            ("unknown", 7),
        ])
    );
}

#[test]
fn test_origins_preserve_concat_mod_captures_and_explicit_stops() {
    let analysis = analyze_chunk_origins(&fixture_chunk());
    let origins = fixed_origins(&analysis);

    let concat = origins
        .iter()
        .find(|origin| matches!(origin.kind, OriginExpressionKind::Concat { .. }))
        .expect("concat origin");
    let OriginExpressionKind::Concat { parts } = &concat.kind else {
        unreachable!()
    };
    assert_eq!(parts.len(), 3);
    assert!(has_string_literal(&parts[0], "prefix:"));
    assert!(matches!(
        parts[1].kind,
        OriginExpressionKind::Parameter { index: 0, .. }
    ));
    assert!(has_string_literal(&parts[2], ":suffix"));

    let formatting = origins
        .iter()
        .find(|origin| {
            matches!(
                &origin.kind,
                OriginExpressionKind::Binary { operator, left, .. }
                    if operator == "MOD" && has_string_literal(left, "value=%s")
            )
        })
        .expect("LuCI formatting-shaped MOD");
    let OriginExpressionKind::Binary { right, .. } = &formatting.kind else {
        unreachable!()
    };
    let OriginExpressionKind::Table { entries } = &right.kind else {
        panic!("MOD right operand must retain table construction")
    };
    assert!(matches!(
        entries.as_slice(),
        [OriginExpression {
            kind: OriginExpressionKind::Parameter { index: 0, .. },
            ..
        }]
    ));

    let nested = all_facts(&analysis)
        .into_iter()
        .find(|fact| fact.proto_path == "0/2/0/0".parse::<ProtoPath>().expect("path"))
        .expect("grandchild call");
    let CallArgumentWindow::Fixed { arguments } = &nested.argument_window else {
        panic!("fixed nested arguments")
    };
    let owners: Vec<_> = arguments
        .iter()
        .filter_map(|argument| match &argument.origin.kind {
            OriginExpressionKind::Parameter { owner, .. } => Some(owner.to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(owners, ["0/2", "0/2/0", "0/2/0/0"]);

    let proto_origin = origins
        .iter()
        .find(|origin| matches!(origin.kind, OriginExpressionKind::Prototype { .. }))
        .expect("prototype origin");
    assert_eq!(
        proto_origin.kind,
        OriginExpressionKind::Prototype {
            prototype: "0/3/0".parse().expect("child proto path")
        }
    );
    assert!(!proto_origin.evidence.is_empty());

    // `ControlFlowConflict` is deliberately absent here. Every join in this fixture is
    // bounded on at least one side, so each one now reports an `Alternatives` set that keeps
    // the unresolved option's own reason; the conflict is reserved for the genuinely unbounded
    // loop-carried case, which `origins_loop_widening.lua` owns.
    for reason in [
        OriginUnknownReason::DynamicKey,
        OriginUnknownReason::VarargValue,
        OriginUnknownReason::UnsupportedValue,
        OriginUnknownReason::ExpressionDepthLimit,
        OriginUnknownReason::Unreachable,
    ] {
        assert!(origins.iter().any(|origin| {
            matches!(origin.kind, OriginExpressionKind::Unknown { reason: actual } if actual == reason)
        }));
    }
    assert!(all_facts(&analysis).iter().any(|fact| matches!(
        fact.argument_window,
        CallArgumentWindow::Open {
            reason: OriginUnknownReason::OpenArgumentWindow,
            ..
        }
    )));
}

#[test]
fn test_sibling_closure_mutation_prevents_stale_capture_origin() {
    let source = r#"
local sink = function(...) return ... end
local function outer(parameter)
  local shared = parameter
  local function reader() sink(shared) end
  local function writer() shared = "changed" end
  reader()
  writer()
end
outer("value")
"#;
    let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile sibling case");
    let analysis = analyze_chunk_origins(&chunk);
    assert!(fixed_origins(&analysis).iter().any(|origin| matches!(
        origin.kind,
        OriginExpressionKind::Unknown {
            reason: OriginUnknownReason::MutableCapture
        }
    )));
}

/// Compile `source` and describe the first argument of each `sink` call, in program order.
fn sink_arguments(source: &str) -> Vec<String> {
    let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile sink case");
    let callees = luad_analysis::analyze_chunk_callees(&chunk);
    let sinks: BTreeSet<_> = callees
        .prototypes
        .iter()
        .flat_map(|prototype| &prototype.calls)
        .filter(|call| format!("{:?}", call.resolution).contains("sink"))
        .map(|call| call.call_id.clone())
        .collect();
    let analysis = analyze_chunk_origins(&chunk);
    all_facts(&analysis)
        .into_iter()
        .filter(|fact| sinks.contains(&fact.call_id))
        .map(|fact| match &fact.argument_window {
            CallArgumentWindow::Fixed { arguments } => match &arguments[0].origin.kind {
                OriginExpressionKind::Literal {
                    value: OriginLiteral::String { value },
                    ..
                } => String::from_utf8_lossy(&value.raw_bytes).into_owned(),
                OriginExpressionKind::Unknown { reason } => format!("{reason:?}"),
                other => format!("{other:?}"),
            },
            CallArgumentWindow::Open { .. } => "open".to_string(),
        })
        .collect()
}

/// Lua joins the values in their own registers, so none of them is what it was before.
#[test]
fn a_concatenation_leaves_none_of_its_operands_as_they_were() {
    let source = "local joined = nil; joined = 7 .. 8 .. 9; sink(joined)";
    let mut chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
    let words = &mut chunk.main_proto.instructions;
    let argument = words.iter().rposition(|word| word.raw_word & 63 == 0);
    let argument = argument.expect("the MOVE of the argument");
    // The call takes register 1 for `sink`.
    for register in [0, 2, 3] {
        // MOVE names its source in B, the top nine bits.
        let word = &mut chunk.main_proto.instructions[argument];
        word.raw_word = word.raw_word & 0x007F_FFFF | register << 23;
        let analysis = analyze_chunk_origins(&chunk);
        let [fact] = all_facts(&analysis)[..] else {
            panic!("one call");
        };
        let CallArgumentWindow::Fixed { arguments } = &fact.argument_window else {
            panic!("one argument");
        };
        let kind = &arguments[0].origin.kind;
        if register == 0 {
            assert!(matches!(kind, OriginExpressionKind::Concat { .. }));
        } else {
            let reason = OriginUnknownReason::Overwritten;
            assert_eq!(*kind, OriginExpressionKind::Unknown { reason });
        }
    }
}

#[test]
fn a_call_forgets_a_local_that_a_closure_can_change() {
    // The closure is called by name, passed on, and called by code that was given it before.
    for call in ["set()", "pcall(set)", "register(set) run()"] {
        let source = format!(
            r#"
local function outer(parameter)
  local command = "old"
  local function set() command = parameter end
  sink(command)
  {call}
  sink(command)
  command = "new"
  sink(command)
  sink(command)
end
"#
        );
        // `sink` may itself run a closure it was given, so it counts as such a call too.
        assert_eq!(
            sink_arguments(&source),
            ["old", "MutableCapture", "new", "MutableCapture"],
            "{call}"
        );
    }
}

#[test]
fn a_call_forgets_a_local_that_a_nested_closure_can_change() {
    let source = r#"
local command = "old"
local function outer()
  return function() command = "changed" end
end
outer()()
sink(command)
"#;
    assert_eq!(sink_arguments(source), ["MutableCapture"]);
}

#[test]
fn a_call_keeps_locals_that_no_open_closure_can_change() {
    // `read` only reads its variable. The block that `set` belongs to has ended, and what
    // follows reuses its register. Before `set` exists, nothing can change `late`.
    let source = r#"
local kept = "kept"
local function read() return kept end
read()
sink(kept)
do
  local command = "old"
  local function set() command = "changed" end
end
local reused = "reused"
helper()
sink(reused)
local late = "late"
helper()
sink(late)
local function set() late = "changed" end
"#;
    assert_eq!(sink_arguments(source), ["kept", "reused", "late"]);
}

#[test]
fn a_loop_carries_a_closure_to_the_calls_before_it() {
    let source = r#"
local command = "old"
while more() do
  sink(command)
  register(function() command = "changed" end)
end
sink(command)
for index = 1, 3 do
  local each = "each"
  sink(each)
  register(function() each = "changed" end)
end
"#;
    let found = sink_arguments(source);
    assert_eq!(found.len(), 3);
    assert_ne!(found[0], "old");
    assert_ne!(found[1], "old");
    // Every pass has its own `each`.
    assert_eq!(found[2], "each");
}

#[test]
fn test_every_call_and_fixed_argument_slot_has_exactly_one_fact() {
    fn collect_expected(
        dialect: &str,
        proto: &luad_core::Prototype,
        output: &mut BTreeMap<String, Option<usize>>,
    ) {
        for instruction in luad_analysis::lift_proto_for_dialect(dialect, proto) {
            if !matches!(instruction.mnemonic.as_str(), "CALL" | "TAILCALL") {
                continue;
            }
            let count = instruction
                .operands
                .iter()
                .find_map(|operand| match operand {
                    TypedOperand::Count { value, is_variable } => Some((*value, *is_variable)),
                    _ => None,
                })
                .and_then(|(value, is_variable)| (!is_variable).then_some(value.saturating_sub(1)));
            output.insert(instruction.id.to_string(), count);
        }
        for child in &proto.protos {
            collect_expected(dialect, child, output);
        }
    }

    let chunk = fixture_chunk();
    let analysis = analyze_chunk_origins(&chunk);
    let mut expected = BTreeMap::new();
    collect_expected(&chunk.dialect, &chunk.main_proto, &mut expected);
    let facts = all_facts(&analysis);
    assert_eq!(facts.len(), expected.len());
    assert_eq!(
        facts
            .iter()
            .map(|fact| fact.call_id.to_string())
            .collect::<BTreeSet<_>>()
            .len(),
        facts.len()
    );
    for fact in facts {
        match (expected[&fact.call_id.to_string()], &fact.argument_window) {
            (Some(count), CallArgumentWindow::Fixed { arguments }) => {
                assert_eq!(arguments.len(), count);
                for (index, argument) in arguments.iter().enumerate() {
                    assert_eq!(argument.argument_index, index);
                    assert_eq!(argument.register, fact.callee_register + 1 + index as u8);
                }
            }
            (None, CallArgumentWindow::Open { .. }) => {}
            other => panic!("argument-window mismatch: {other:?}"),
        }
    }
}

#[test]
fn test_origin_killer_mutations_are_rejected() {
    fn reject(expected: &ChunkOriginAnalysis, mutation: ChunkOriginAnalysis) {
        assert_ne!(
            &mutation, expected,
            "mutated origin output must be rejected"
        );
    }

    let expected = analyze_chunk_origins(&fixture_chunk());

    let mut missing_argument = expected.clone();
    let arguments = missing_argument
        .prototypes
        .iter_mut()
        .flat_map(|prototype| &mut prototype.calls)
        .find_map(|fact| match &mut fact.argument_window {
            CallArgumentWindow::Fixed { arguments } if arguments.len() > 1 => Some(arguments),
            _ => None,
        })
        .expect("multi-argument call");
    arguments.pop();
    reject(&expected, missing_argument);

    let mut missing_concat_part = expected.clone();
    let OriginExpressionKind::Concat { parts } =
        &mut fixed_origin_mut(&mut missing_concat_part, |origin| {
            matches!(origin.kind, OriginExpressionKind::Concat { .. })
        })
        .kind
    else {
        unreachable!()
    };
    parts.pop();
    reject(&expected, missing_concat_part);

    let mut relabeled_mod = expected.clone();
    let OriginExpressionKind::Binary { operator, .. } =
        &mut fixed_origin_mut(&mut relabeled_mod, |origin| {
            matches!(&origin.kind, OriginExpressionKind::Binary { operator, left, .. }
                if operator == "MOD" && has_string_literal(left, "value=%s"))
        })
        .kind
    else {
        unreachable!()
    };
    *operator = "FORMAT".to_string();
    reject(&expected, relabeled_mod);

    // An unresolved option inside an `Alternatives` set must not be silently replaceable by a
    // resolved value. This is where a partly resolved join can now lose its unknown, so the
    // mutation targets the option rather than a collapsed top-level conflict.
    let mut erased_unknown_option = expected.clone();
    let OriginExpressionKind::Alternatives { options } =
        &mut fixed_origin_mut(&mut erased_unknown_option, |origin| {
            matches!(&origin.kind, OriginExpressionKind::Alternatives { options }
                if options.iter().any(luad_analysis::has_unknown))
        })
        .kind
    else {
        unreachable!("selected an alternatives origin")
    };
    let unknown_option = options
        .iter_mut()
        .find(|option| luad_analysis::has_unknown(option))
        .expect("an unknown option");
    unknown_option.kind = OriginExpressionKind::Parameter {
        owner: ProtoPath::root(),
        index: 0,
    };
    reject(&expected, erased_unknown_option);

    let mut erased_cutoff = expected.clone();
    fixed_origin_mut(&mut erased_cutoff, |origin| {
        matches!(
            origin.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::ExpressionDepthLimit
            }
        )
    })
    .kind = OriginExpressionKind::Unknown {
        reason: OriginUnknownReason::Overwritten,
    };
    reject(&expected, erased_cutoff);

    let mut mutated_prototype_origin = expected.clone();
    fixed_origin_mut(&mut mutated_prototype_origin, |origin| {
        matches!(origin.kind, OriginExpressionKind::Prototype { .. })
    })
    .kind = OriginExpressionKind::Prototype {
        prototype: "0/999".parse::<ProtoPath>().expect("path"),
    };
    reject(&expected, mutated_prototype_origin);

    let mut mutated_prototype_evidence = expected.clone();
    fixed_origin_mut(&mut mutated_prototype_evidence, |origin| {
        matches!(origin.kind, OriginExpressionKind::Prototype { .. })
    })
    .evidence
    .clear();
    reject(&expected, mutated_prototype_evidence);

    let mut omitted_table_field = expected.clone();
    let OriginExpressionKind::TableLiteral { fields, .. } =
        &mut fixed_origin_mut(&mut omitted_table_field, |origin| {
            matches!(&origin.kind, OriginExpressionKind::TableLiteral { fields, .. } if fields.len() > 1)
        })
        .kind
    else {
        unreachable!()
    };
    fields.pop();
    reject(&expected, omitted_table_field);

    let mut substituted_table_field_key = expected.clone();
    let OriginExpressionKind::TableLiteral { fields, .. } =
        &mut fixed_origin_mut(&mut substituted_table_field_key, |origin| {
            matches!(&origin.kind, OriginExpressionKind::TableLiteral { fields, .. } if !fields.is_empty())
        })
        .kind
    else {
        unreachable!()
    };
    fields[0].key = OriginLiteral::String {
        value: LuaString::from_bytes(b"mutated_key"),
    };
    reject(&expected, substituted_table_field_key);

    let mut substituted_table_field_value = expected.clone();
    let OriginExpressionKind::TableLiteral { fields, .. } =
        &mut fixed_origin_mut(&mut substituted_table_field_value, |origin| {
            matches!(&origin.kind, OriginExpressionKind::TableLiteral { fields, .. } if !fields.is_empty())
        })
        .kind
    else {
        unreachable!()
    };
    fields[0].value.kind = OriginExpressionKind::Unknown {
        reason: OriginUnknownReason::DynamicKey,
    };
    reject(&expected, substituted_table_field_value);

    let mut toggled_table_incomplete = expected.clone();
    let OriginExpressionKind::TableLiteral { incomplete, .. } =
        &mut fixed_origin_mut(&mut toggled_table_incomplete, |origin| {
            matches!(
                &origin.kind,
                OriginExpressionKind::TableLiteral {
                    incomplete: false,
                    ..
                }
            )
        })
        .kind
    else {
        unreachable!()
    };
    *incomplete = true;
    reject(&expected, toggled_table_incomplete);

    let mut mutated_table_evidence = expected.clone();
    fixed_origin_mut(&mut mutated_table_evidence, |origin| {
        matches!(origin.kind, OriginExpressionKind::TableLiteral { .. })
    })
    .evidence
    .clear();
    reject(&expected, mutated_table_evidence);

    let mut omitted_alternative_option = expected.clone();
    let OriginExpressionKind::Alternatives { options } =
        &mut fixed_origin_mut(&mut omitted_alternative_option, |origin| {
            matches!(&origin.kind, OriginExpressionKind::Alternatives { options } if options.len() > 1)
        })
        .kind
    else {
        unreachable!()
    };
    options.pop();
    reject(&expected, omitted_alternative_option);

    let mut substituted_alternative_option = expected.clone();
    let OriginExpressionKind::Alternatives { options } =
        &mut fixed_origin_mut(&mut substituted_alternative_option, |origin| {
            matches!(&origin.kind, OriginExpressionKind::Alternatives { options } if !options.is_empty())
        })
        .kind
    else {
        unreachable!()
    };
    options[0] = OriginExpression {
        kind: OriginExpressionKind::Literal {
            constant_id: None,
            value: OriginLiteral::String {
                value: LuaString::from_bytes(b"corrupted"),
            },
        },
        evidence: options[0].evidence.clone(),
    };
    reject(&expected, substituted_alternative_option);

    let mut dropped_alternative_evidence = expected.clone();
    let OriginExpressionKind::Alternatives { options } =
        &mut fixed_origin_mut(&mut dropped_alternative_evidence, |origin| {
            matches!(&origin.kind, OriginExpressionKind::Alternatives { options } if !options.is_empty())
        })
        .kind
    else {
        unreachable!()
    };
    options[0].evidence.clear();
    reject(&expected, dropped_alternative_evidence);
}

#[test]
fn test_constant_key_table_literal_origins_emit_table_literal_expression() {
    let analysis = analyze_chunk_origins(&fixture_chunk());
    let origins = fixed_origins(&analysis);

    let table_literals: Vec<_> = origins
        .iter()
        .filter(|origin| matches!(origin.kind, OriginExpressionKind::TableLiteral { .. }))
        .collect();
    assert!(!table_literals.is_empty(), "must find table literals");

    // 1. Complete table: fields [a, b], incomplete: false
    let complete = table_literals
        .iter()
        .find(|origin| match &origin.kind {
            OriginExpressionKind::TableLiteral { fields, incomplete } => {
                !incomplete
                    && fields.len() == 2
                    && matches!(&fields[0].key, OriginLiteral::String { value } if value.as_str() == "a")
                    && matches!(&fields[1].key, OriginLiteral::String { value } if value.as_str() == "b")
            }
            _ => false,
        })
        .expect("complete table literal");
    let OriginExpressionKind::TableLiteral { fields, incomplete } = &complete.kind else {
        unreachable!()
    };
    assert!(!incomplete);
    assert_eq!(fields.len(), 2);
    assert_eq!(
        fields[0].key,
        OriginLiteral::String {
            value: LuaString::from_bytes(b"a")
        }
    );
    assert!(matches!(
        &fields[0].value.kind,
        OriginExpressionKind::Literal {
            value: OriginLiteral::String { value },
            ..
        } if value.as_str() == "x"
    ));
    assert!(!fields[0].evidence.is_empty());
    assert_eq!(
        fields[1].key,
        OriginLiteral::String {
            value: LuaString::from_bytes(b"b")
        }
    );
    assert!(matches!(
        &fields[1].value.kind,
        OriginExpressionKind::Parameter { index: 0, .. }
    ));
    assert!(!fields[1].evidence.is_empty());
    assert!(!complete.evidence.is_empty());

    // 2. Dynamic key table: incomplete: true, field "a" retained
    let dynamic = table_literals
        .iter()
        .find(|origin| match &origin.kind {
            OriginExpressionKind::TableLiteral { fields, incomplete } => {
                *incomplete
                    && fields.len() == 1
                    && matches!(&fields[0].key, OriginLiteral::String { value } if value.as_str() == "a")
            }
            _ => false,
        })
        .expect("dynamic key table literal");
    assert!(matches!(
        dynamic.kind,
        OriginExpressionKind::TableLiteral {
            incomplete: true,
            ..
        }
    ));

    // 3. Post-construction escape: incomplete: true, field [b] only.
    //
    // The fixture writes `a` before `producer(escaped_table)` and `b` after it. Once the
    // callee holds the table it may write any key, so `a = "x"` is not a fact at the sink
    // and must not be reported as one; `b = "y"` is the last write to its key and is. The
    // dropped field is what `incomplete` reports. Reporting both with `incomplete: true`
    // reads as "these two are known, others may be missing", which is the one wrong answer
    // a later reader cannot detect.
    let escaped = table_literals
        .iter()
        .find(|origin| match &origin.kind {
            OriginExpressionKind::TableLiteral { fields, incomplete } => {
                *incomplete
                    && fields.len() == 1
                    && matches!(&fields[0].key, OriginLiteral::String { value } if value.as_str() == "b")
            }
            _ => false,
        })
        .expect("escaped table literal keeping only the field written after the escape");
    let OriginExpressionKind::TableLiteral { fields, .. } = &escaped.kind else {
        unreachable!("filtered above")
    };
    assert!(matches!(
        &fields[0].value.kind,
        OriginExpressionKind::Literal {
            value: OriginLiteral::String { value },
            ..
        } if value.as_str() == "y"
    ));

    // 4. Aliased table: fields [a, b], incomplete: false
    let aliased = table_literals
        .iter()
        .filter(|origin| match &origin.kind {
            OriginExpressionKind::TableLiteral { fields, incomplete } => {
                !incomplete
                    && fields.len() == 2
                    && matches!(
                        &fields[1].value.kind,
                        OriginExpressionKind::Literal {
                            value: OriginLiteral::String { value },
                            ..
                        } if value.as_str() == "y"
                    )
            }
            _ => false,
        })
        .count();
    assert!(aliased >= 1, "must find aliased table literal");

    // 5. Overwrite / conflicting writes: incomplete: true, field "a" = "second"
    let overwrite = table_literals
        .iter()
        .find(|origin| match &origin.kind {
            OriginExpressionKind::TableLiteral { fields, incomplete } => {
                *incomplete
                    && fields.len() == 1
                    && matches!(
                        &fields[0].value.kind,
                        OriginExpressionKind::Literal {
                            value: OriginLiteral::String { value },
                            ..
                        } if value.as_str() == "second"
                    )
            }
            _ => false,
        })
        .expect("overwrite table literal");
    assert!(matches!(
        overwrite.kind,
        OriginExpressionKind::TableLiteral {
            incomplete: true,
            ..
        }
    ));
}

#[test]
fn test_cfg_alternatives_emit_alternatives_expression() {
    let analysis = analyze_chunk_origins(&fixture_chunk());
    let origins = fixed_origins(&analysis);

    // 1. Two literals over if: conflict ("left" | "right")
    let conflict = origins
        .iter()
        .find(|origin| match &origin.kind {
            OriginExpressionKind::Alternatives { options } => {
                options.len() == 2
                    && has_string_literal(&options[0], "left")
                    && has_string_literal(&options[1], "right")
            }
            _ => false,
        })
        .expect("conflict alternatives origin");
    let OriginExpressionKind::Alternatives {
        options: conflict_opts,
    } = &conflict.kind
    else {
        unreachable!()
    };
    assert_eq!(conflict_opts.len(), 2);
    assert!(!conflict.evidence.is_empty());
    // Verify outer evidence contains union of option evidences
    for opt in conflict_opts {
        assert!(!opt.evidence.is_empty());
        for ev in &opt.evidence {
            assert!(conflict.evidence.contains(ev));
        }
    }

    // 2. Literal vs parameter: alt_param ("literal_val" | parameter[0])
    let alt_param = origins
        .iter()
        .find(|origin| match &origin.kind {
            OriginExpressionKind::Alternatives { options } => {
                options.len() == 2
                    && has_string_literal(&options[0], "literal_val")
                    && matches!(
                        options[1].kind,
                        OriginExpressionKind::Parameter { index: 0, .. }
                    )
            }
            _ => false,
        })
        .expect("alt_param alternatives origin");
    assert!(!alt_param.evidence.is_empty());

    // 3. Equivalent predecessors: same ("same"), single origin not alternatives
    let same = origins
        .iter()
        .find(|origin| has_string_literal(origin, "same"))
        .expect("same origin");
    assert!(matches!(same.kind, OriginExpressionKind::Literal { .. }));
    // Evidence from both branches is retained
    assert!(same.evidence.len() >= 2);

    // 4. Loop / back edge: loop_val ("init" | "iter")
    let loop_val = origins
        .iter()
        .find(|origin| match &origin.kind {
            OriginExpressionKind::Alternatives { options } => {
                options.len() == 2
                    && has_string_literal(&options[0], "init")
                    && has_string_literal(&options[1], "iter")
            }
            _ => false,
        })
        .expect("loop_val alternatives origin");
    assert!(!loop_val.evidence.is_empty());

    // 5. Unresolved predecessor: unresolved_alt is `"defined"` on one branch and the dynamic
    //    key `math[parameter]` on the other. The set keeps both, and the unresolved option
    //    keeps its own `dynamic-key` reason rather than being flattened into a conflict, so a
    //    consumer can see which branch resolved and why the other did not. Asserted by that
    //    specific reason, not merely by the option being unknown.
    let partly_unresolved = origins
        .iter()
        .find(|origin| match &origin.kind {
            OriginExpressionKind::Alternatives { options } => {
                options.len() == 2 && has_string_literal(&options[0], "defined")
            }
            _ => false,
        })
        .expect("partly unresolved alternatives origin");
    let OriginExpressionKind::Alternatives {
        options: partly_unresolved_opts,
    } = &partly_unresolved.kind
    else {
        unreachable!("filtered above")
    };
    assert_eq!(
        partly_unresolved_opts[1].kind,
        OriginExpressionKind::Unknown {
            reason: OriginUnknownReason::DynamicKey
        },
        "the unresolved option must keep its own reason, got {:?}",
        partly_unresolved_opts[1].kind
    );
    assert!(
        luad_analysis::has_unknown(partly_unresolved),
        "a consumer must still be able to derive the conservative reading from the set"
    );

    // 6. Option overflow: overflow_alt (AnalysisLimit)
    assert!(origins.iter().any(|origin| matches!(
        origin.kind,
        OriginExpressionKind::Unknown {
            reason: OriginUnknownReason::AnalysisLimit
        }
    )));

    // Text rendering: check formatted text contains alternatives("left" | "right")
    let luad = get_luad_bin();
    let fixture = compiled_fixture_file();
    let path = fixture.path().to_str().expect("path");
    let text = Command::new(&luad)
        .args(["origins", path, "--format", "text"])
        .output()
        .expect("origins text");
    assert!(text.status.success());
    let text_output = String::from_utf8_lossy(&text.stdout);
    assert!(
        text_output.contains("alternatives(\"left\" | \"right\")"),
        "text output must contain formatted alternatives: {text_output}"
    );

    // Query: query origin.kind == 'alternatives'
    let query = Command::new(&luad)
        .args([
            "query",
            path,
            "--where",
            "origin.kind == 'alternatives'",
            "--format",
            "json",
        ])
        .output()
        .expect("query alternatives");
    assert!(query.status.success());
    let query_output = String::from_utf8_lossy(&query.stdout);
    let query_val: serde_json::Value = serde_json::from_str(&query_output).expect("valid json");
    assert_eq!(query_val["data"]["count"], 4);
}

fn fixed_origin_mut(
    analysis: &mut ChunkOriginAnalysis,
    predicate: impl Fn(&OriginExpression) -> bool,
) -> &mut OriginExpression {
    analysis
        .prototypes
        .iter_mut()
        .flat_map(|prototype| &mut prototype.calls)
        .find_map(|fact| match &mut fact.argument_window {
            CallArgumentWindow::Fixed { arguments } => arguments
                .iter_mut()
                .map(|argument| &mut argument.origin)
                .find(|origin| predicate(origin)),
            CallArgumentWindow::Open { .. } => None,
        })
        .expect("matching origin")
}

#[test]
fn test_public_origins_json_jsonl_and_text_agree() {
    let luad = get_luad_bin();
    let fixture = compiled_fixture_file();
    let path = fixture.path().to_str().expect("path");
    let json = Command::new(&luad)
        .args(["origins", path, "--format", "json"])
        .output()
        .expect("origins json");
    assert!(json.status.success());
    let document: MachineDocument<ChunkOriginAnalysis> =
        serde_json::from_slice(&json.stdout).expect("typed origins document");
    let expected: Vec<_> = all_facts(&document.data).into_iter().cloned().collect();

    let jsonl = Command::new(&luad)
        .args(["origins", path, "--format", "jsonl"])
        .output()
        .expect("origins jsonl");
    assert!(jsonl.status.success());
    let records: Vec<serde_json::Value> = jsonl
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).expect("jsonl record"))
        .collect();
    let actual: Vec<CallOriginFact> = records
        .iter()
        .filter(|record| record["record_type"] == "origin")
        .map(|record| {
            let typed: JsonlDataRecord<CallOriginFact> =
                serde_json::from_value(record.clone()).expect("typed origin record");
            assert_eq!(
                typed
                    .context
                    .input_identity
                    .as_ref()
                    .expect("successful identity")
                    .sha256,
                document.input_identity.sha256
            );
            typed.data
        })
        .collect();
    assert_eq!(actual, expected);

    let text = Command::new(&luad)
        .args(["origins", path, "--format", "text"])
        .output()
        .expect("origins text");
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).expect("utf8 text");
    assert!(text.contains("CONCAT(\"prefix:\""));
    assert!(text.contains("MOD(\"value=%s\", table(proto:0/3:parameter[0]))"));
    assert!(text.contains("unknown:ExpressionDepthLimit"));
    assert!(text.contains("prototype 0/3/0"));
    assert!(!text.contains("taint"));
    assert!(!text.contains("safe"));
}

#[test]
fn test_export_origin_records_equal_direct_command() {
    let luad = get_luad_bin();
    let fixture = compiled_fixture_file();
    let path = fixture.path().to_str().expect("path");
    let direct = Command::new(&luad)
        .args(["origins", path, "--format", "json"])
        .output()
        .expect("origins");
    let document: MachineDocument<ChunkOriginAnalysis> =
        serde_json::from_slice(&direct.stdout).expect("origin document");
    let expected: Vec<_> = all_facts(&document.data).into_iter().cloned().collect();

    let export = Command::new(&luad)
        .args(["export", path, "--format", "jsonl"])
        .output()
        .expect("export");
    assert!(export.status.success());
    let actual: Vec<CallOriginFact> = export
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<serde_json::Value>(line).expect("jsonl"))
        .filter(|record| record["record_type"] == "origin")
        .map(|record| serde_json::from_value(record["data"].clone()).expect("origin data"))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn test_origins_schema_capability_and_lnum_profile_are_public() {
    let luad = get_luad_bin();
    let schema = Command::new(&luad)
        .args(["schema", "origins"])
        .output()
        .expect("schema");
    assert!(schema.status.success());
    let schema: serde_json::Value = serde_json::from_slice(&schema.stdout).expect("schema json");
    assert!(schema["definitions"]["OriginExpression"].is_object());
    assert!(schema["definitions"]["OriginUnknownReason"].is_object());
    let schema_text = serde_json::to_string(&schema).expect("schema text");
    assert!(schema_text.contains("expression-depth-limit"));
    assert!(schema_text.contains("call-result"));

    let capabilities = Command::new(&luad)
        .args(["capabilities", "--format", "json"])
        .output()
        .expect("capabilities");
    let manifest: serde_json::Value =
        serde_json::from_slice(&capabilities.stdout).expect("capabilities json");
    let lua51 = manifest["dialects"]
        .as_array()
        .expect("dialects")
        .iter()
        .find(|dialect| dialect["id"] == "lua5.1")
        .expect("lua5.1");
    assert!(lua51["features"]
        .as_array()
        .expect("features")
        .iter()
        .any(|feature| feature == "call-argument origins (experimental)"));

    let root = luad_oracle::find_workspace_root();
    let lnum = root.join("tests/fixtures/precompiled/lua51_lnum32/hello.luac");
    let output = Command::new(&luad)
        .args(["origins", lnum.to_str().expect("lnum"), "--format", "json"])
        .output()
        .expect("lnum origins");
    assert!(output.status.success());
    let document: MachineDocument<ChunkOriginAnalysis> =
        serde_json::from_slice(&output.stdout).expect("lnum document");
    assert_eq!(document.interpretation.profile, "lua5.1-lnum32");
}

#[test]
fn test_closure_argument_origin_emits_prototype_expression() {
    let source = r#"
local sink = function(...) return ... end
sink(function() end)
"#;
    let chunk = luad_oracle::compile_and_parse_lua51(source, false)
        .expect("compile closure callback fixture");
    let analysis = analyze_chunk_origins(&chunk);
    let facts = all_facts(&analysis);
    assert_eq!(facts.len(), 1);
    let fact = facts[0];
    let CallArgumentWindow::Fixed { arguments } = &fact.argument_window else {
        panic!("expected fixed argument window");
    };
    assert_eq!(arguments.len(), 1);
    let arg = &arguments[0];
    assert_eq!(arg.argument_index, 0);
    assert_eq!(arg.register, 2);
    assert_eq!(
        arg.origin.kind,
        OriginExpressionKind::Prototype {
            prototype: "0/1".parse().expect("child proto path")
        }
    );
    assert_eq!(arg.origin.evidence.len(), 1);
    assert_eq!(
        arg.origin.evidence[0],
        luad_core::StableId::instruction("0".parse().unwrap(), 2)
    );

    let val = serde_json::to_value(&arg.origin).expect("json");
    assert_eq!(val["kind"], "prototype");
    assert_eq!(val["prototype"], "0/1");
    assert_eq!(val["evidence"], serde_json::json!(["proto:0:pc:2"]));
}

fn table_alias_chunk() -> luad_core::Chunk {
    let _ = luad_oracle::require_luac51();
    let root = luad_oracle::find_workspace_root();
    let source = std::fs::read_to_string(root.join("tests/fixtures/origins_table_alias.lua"))
        .expect("read origins_table_alias.lua");
    luad_oracle::compile_and_parse_lua51(&source, false).expect("compile table alias fixture")
}

#[test]
fn test_aliased_table_option_is_invalidated_by_a_later_write() {
    let analysis = analyze_chunk_origins(&table_alias_chunk());
    let origins = fixed_origins(&analysis);

    // The join is partly resolved, so it stays a set rather than collapsing to one reason.
    let joined = origins
        .iter()
        .find(|origin| matches!(&origin.kind, OriginExpressionKind::Alternatives { .. }))
        .expect("the sink argument must report an alternatives set");
    let OriginExpressionKind::Alternatives { options } = &joined.kind else {
        unreachable!("filtered above")
    };
    assert_eq!(options.len(), 2);

    // Preserving the resolved side of a join must not preserve a table whose contents a
    // later write through an alias has changed. `t[1] = "new"` happens after the join, so
    // reporting the table with "old" in it would be a resolved candidate that is wrong.
    for option in options {
        assert!(
            !matches!(
                option.kind,
                OriginExpressionKind::Table { .. } | OriginExpressionKind::TableLiteral { .. }
            ),
            "an aliased table survived a later write as a resolved option: {option:?}"
        );
    }
    assert!(
        options.iter().any(|option| matches!(
            option.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::UnsupportedValue
            }
        )),
        "the invalidated option must say why it is unknown, got {options:?}"
    );

    // The other option keeps its own reason, so the invalidation is targeted at the alias
    // rather than collapsing the whole set.
    assert!(
        options.iter().any(|option| matches!(
            option.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::DynamicKey
            }
        )),
        "the unaliased option must keep its reason, got {options:?}"
    );
}

fn alias_origins_in(analysis: &ChunkOriginAnalysis, proto_suffix: &str) -> Vec<OriginExpression> {
    analysis
        .prototypes
        .iter()
        .filter(|prototype| prototype.proto_id.to_string().ends_with(proto_suffix))
        .flat_map(|prototype| &prototype.calls)
        .flat_map(|fact| match &fact.argument_window {
            CallArgumentWindow::Fixed { arguments } => arguments
                .iter()
                .map(|argument| argument.origin.clone())
                .collect::<Vec<_>>(),
            CallArgumentWindow::Open { .. } => vec![],
        })
        .collect()
}

fn sole_alternatives(origins: &[OriginExpression]) -> Vec<OriginExpression> {
    let found = origins
        .iter()
        .find(|origin| matches!(&origin.kind, OriginExpressionKind::Alternatives { .. }))
        .expect("an alternatives origin");
    let OriginExpressionKind::Alternatives { options } = &found.kind else {
        unreachable!("filtered above")
    };
    options.clone()
}

#[test]
fn test_aliased_table_is_invalidated_when_the_mutated_register_is_itself_a_join() {
    let analysis = analyze_chunk_origins(&table_alias_chunk());

    // `b` holds a set over `t` and `other`, and the write goes through it, so the option
    // holding `t` must not keep the contents it had before the write.
    let joined_base = sole_alternatives(&alias_origins_in(&analysis, "0/2"));
    for option in &joined_base {
        assert!(
            !matches!(
                option.kind,
                OriginExpressionKind::Table { .. } | OriginExpressionKind::TableLiteral { .. }
            ),
            "a table aliased through a joined base survived the write: {option:?}"
        );
    }

    // Precision in the other direction: `third` is never an alias of `b`, so its option
    // must survive. Blanket invalidation on any write would lose it.
    let two_sets = sole_alternatives(&alias_origins_in(&analysis, "0/3"));
    assert!(
        two_sets.iter().any(|option| matches!(
            option.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::UnsupportedValue
            }
        )),
        "the aliased option must be invalidated, got {two_sets:?}"
    );
    assert!(
        two_sets
            .iter()
            .any(|option| matches!(option.kind, OriginExpressionKind::Table { .. })),
        "a table that is not an alias of the mutated register must survive, got {two_sets:?}"
    );
}

fn loop_widening_chunk() -> luad_core::Chunk {
    let _ = luad_oracle::require_luac51();
    let root = luad_oracle::find_workspace_root();
    let source = std::fs::read_to_string(root.join("tests/fixtures/origins_loop_widening.lua"))
        .expect("read origins_loop_widening.lua");
    luad_oracle::compile_and_parse_lua51(&source, false).expect("compile loop widening fixture")
}

#[test]
fn test_loop_carried_values_widen_rather_than_growing_without_bound() {
    let analysis = analyze_chunk_origins(&loop_widening_chunk());
    let origins = fixed_origins(&analysis);
    assert!(!origins.is_empty(), "fixture must produce fixed arguments");

    // The loop-carried accumulator cannot be bounded, so it must be widened to the top of
    // the lattice at the loop head. Reaching `ExpressionDepthLimit` instead means the
    // merge kept nesting `ADD(Alternatives[..], 1)` one level per iteration until the
    // expression bounds truncated it, which is the unbounded-height behaviour widening
    // exists to prevent; on a prototype with enough blocks that same growth exhausts the
    // worklist step budget and reports every call as `analysis-limit`.
    let widened = origins.iter().any(|origin| {
        matches!(
            &origin.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::ControlFlowConflict
            }
        )
    });
    let ground_out = origins.iter().any(|origin| {
        matches!(
            &origin.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::ExpressionDepthLimit
            }
        )
    });
    assert!(
        widened && !ground_out,
        "loop-carried value must widen to control-flow-conflict, not grow to a depth limit"
    );

    // No argument may be reported as `analysis-limit`.
    for origin in &origins {
        assert!(
            !matches!(
                &origin.kind,
                OriginExpressionKind::Unknown {
                    reason: OriginUnknownReason::AnalysisLimit
                }
            ),
            "an argument reported analysis-limit; the worklist ran out of steps"
        );
    }

    // An argument that is not loop-carried keeps its exact expression.
    let concat = origins
        .iter()
        .find(|origin| matches!(&origin.kind, OriginExpressionKind::Concat { .. }))
        .expect("the post-loop sink argument must resolve to a concat");
    let OriginExpressionKind::Concat { parts } = &concat.kind else {
        unreachable!("filtered above")
    };
    assert_eq!(parts.len(), 3, "expected two literals and one field read");
    assert!(
        matches!(&parts[2].kind, OriginExpressionKind::Field { base, .. }
            if matches!(&base.kind, OriginExpressionKind::Parameter { .. })),
        "the third part must be a field read off the parameter, got {:?}",
        parts[2].kind
    );
}

fn testset_chunk() -> luad_core::Chunk {
    let _ = luad_oracle::require_luac51();
    let root = luad_oracle::find_workspace_root();
    let source = std::fs::read_to_string(root.join("tests/fixtures/origins_testset.lua"))
        .expect("read origins_testset.lua");
    luad_oracle::compile_and_parse_lua51(&source, false).expect("compile testset fixture")
}

/// Parameter indices appearing as options of the sole alternatives set in a prototype.
fn parameter_options_in(analysis: &ChunkOriginAnalysis, proto_suffix: &str) -> Vec<u8> {
    let options = sole_alternatives(&alias_origins_in(analysis, proto_suffix));
    let mut indices: Vec<u8> = options
        .iter()
        .filter_map(|option| match &option.kind {
            OriginExpressionKind::Parameter { index, .. } => Some(*index),
            _ => None,
        })
        .collect();
    indices.sort_unstable();
    indices
}

#[test]
fn test_testset_branch_value_resolves_instead_of_reporting_overwritten() {
    let analysis = analyze_chunk_origins(&testset_chunk());

    // `local chosen = primary or secondary` compiles to TESTSET, whose write one outgoing
    // edge skips. Both reaching definitions are bounded parameters, so the set must name
    // both: the tested branch previously fell through to the unmodeled-write default and
    // the whole option read `unknown:overwritten`.
    let either = sole_alternatives(&alias_origins_in(&analysis, "0/0"));
    assert_eq!(
        either.len(),
        2,
        "both reaching definitions must be options, got {either:?}"
    );
    assert_eq!(parameter_options_in(&analysis, "0/0"), vec![0, 1]);

    // `local chosen = flag and "enabled"` is the same instruction with a literal on the
    // other side.
    let guarded = sole_alternatives(&alias_origins_in(&analysis, "0/1"));
    assert_eq!(guarded.len(), 2);
    assert!(
        guarded
            .iter()
            .any(|option| matches!(option.kind, OriginExpressionKind::Literal { .. })),
        "the literal branch must survive: {guarded:?}"
    );
    assert_eq!(parameter_options_in(&analysis, "0/1"), vec![0]);

    // A chained `a or b or c` is two TESTSETs feeding one join, so one hole previously
    // swallowed two parameters rather than one.
    let chained = sole_alternatives(&alias_origins_in(&analysis, "0/3"));
    assert_eq!(
        chained.len(),
        3,
        "each link of the chain is a separate reaching definition, got {chained:?}"
    );
    assert_eq!(parameter_options_in(&analysis, "0/3"), vec![0, 1, 2]);

    // None of these four is unresolved any more. Asserted as a whole-expression property
    // rather than per option, so an unknown nested inside one also fails.
    for suffix in ["0/0", "0/1", "0/2", "0/3"] {
        for origin in alias_origins_in(&analysis, suffix) {
            assert!(
                !luad_analysis::has_unknown(&origin),
                "{suffix} must be fully resolved, got {origin:?}"
            );
        }
    }
}

#[test]
fn test_testset_skip_edge_does_not_reach_the_edge_that_assigns() {
    let analysis = analyze_chunk_origins(&testset_chunk());

    // The retained value only reaches the successor on the `ConditionalSkip` edge. Folding
    // both outcomes into one out-state instead puts it on the assigning edge too, where it
    // cannot occur, and it arrives at the join as a third option reading
    // `nil`, because nothing had written the destination yet. Pinning the option count and the
    // absence of that value is what distinguishes the
    // edge-sensitive model from the cheaper unsound one.
    for (suffix, expected) in [("0/0", 2usize), ("0/1", 2), ("0/3", 3)] {
        let options = sole_alternatives(&alias_origins_in(&analysis, suffix));
        assert_eq!(
            options.len(),
            expected,
            "{suffix} gained an option that no execution can produce: {options:?}"
        );
        for option in &options {
            assert!(
                !matches!(
                    option.kind,
                    OriginExpressionKind::Literal {
                        value: OriginLiteral::Nil,
                        ..
                    }
                ),
                "{suffix} carries the retained value onto the assigning edge: {options:?}"
            );
        }
    }
}

#[test]
fn test_testset_inside_a_concat_keeps_term_order_and_separators() {
    let analysis = analyze_chunk_origins(&testset_chunk());

    // `sink("mkdir -p " .. (params.dir or fallback) .. "/sub")`. The structural facts a
    // reader needs to judge a constructed string are term order and the literals framing
    // each term, so the resolved set must sit in position between them rather than the
    // whole concat degrading to one term.
    let origins = alias_origins_in(&analysis, "0/2");
    let concat = origins
        .iter()
        .find(|origin| matches!(&origin.kind, OriginExpressionKind::Concat { .. }))
        .expect("the sink argument must report a concat");
    let OriginExpressionKind::Concat { parts } = &concat.kind else {
        unreachable!("filtered above")
    };
    assert_eq!(parts.len(), 3, "term order must survive: {parts:?}");
    assert!(matches!(
        parts[0].kind,
        OriginExpressionKind::Literal { .. }
    ));
    assert!(matches!(
        parts[1].kind,
        OriginExpressionKind::Alternatives { .. }
    ));
    assert!(matches!(
        parts[2].kind,
        OriginExpressionKind::Literal { .. }
    ));
    assert!(
        !luad_analysis::has_unknown(concat),
        "no hole remains in the constructed string: {concat:?}"
    );
}

fn open_window_chunk() -> luad_core::Chunk {
    let _ = luad_oracle::require_luac51();
    let root = luad_oracle::find_workspace_root();
    let source = std::fs::read_to_string(root.join("tests/fixtures/origins_open_window.lua"))
        .expect("read origins_open_window.lua");
    luad_oracle::compile_and_parse_lua51(&source, false).expect("compile open window fixture")
}

/// The sole open-window fact in a prototype, with its determinable prefix.
fn open_window_in(
    analysis: &ChunkOriginAnalysis,
    proto_suffix: &str,
) -> (OriginUnknownReason, Vec<FixedArgumentOrigin>, u8) {
    let fact = analysis
        .prototypes
        .iter()
        .filter(|prototype| prototype.proto_id.to_string().ends_with(proto_suffix))
        .flat_map(|prototype| &prototype.calls)
        .find(|fact| matches!(fact.argument_window, CallArgumentWindow::Open { .. }))
        .unwrap_or_else(|| panic!("{proto_suffix} must have an open argument window"));
    let CallArgumentWindow::Open {
        reason, arguments, ..
    } = &fact.argument_window
    else {
        unreachable!("filtered above")
    };
    (*reason, arguments.clone(), fact.callee_register)
}

#[test]
fn test_open_argument_window_reports_its_determinable_prefix() {
    let analysis = analyze_chunk_origins(&open_window_chunk());

    // `sink("rm -rf " .. params.dir, "flag", helper())`. Only the tail is top-dependent;
    // the first two arguments sit at fixed registers and were previously discarded with
    // them, which for a shell-shaped call throws away the command string itself.
    let (reason, prefix, _) = open_window_in(&analysis, "0/0");
    assert_eq!(reason, OriginUnknownReason::OpenArgumentWindow);
    assert_eq!(prefix.len(), 2, "got {prefix:?}");
    assert!(matches!(
        prefix[0].origin.kind,
        OriginExpressionKind::Concat { .. }
    ));
    assert!(!luad_analysis::has_unknown(&prefix[0].origin));
    assert!(matches!(
        prefix[1].origin.kind,
        OriginExpressionKind::Literal { .. }
    ));

    // A `TAILCALL` carries the same window shape.
    let (_, tail_prefix, _) = open_window_in(&analysis, "0/3");
    assert_eq!(tail_prefix.len(), 1);
    assert!(!luad_analysis::has_unknown(&tail_prefix[0].origin));
}

#[test]
fn test_open_window_with_no_determinable_prefix_reports_none() {
    let analysis = analyze_chunk_origins(&open_window_chunk());

    // `sink(unpack(params))` is top-dependent from its first argument. An empty prefix is
    // the honest answer and has to stay distinguishable from a prefix that happens to
    // resolve, so that "nothing is determinable here" and "everything is" cannot look
    // alike. The separate case of a frame carrying no open-result marker at all is not
    // reachable from compiler output and is covered by a unit test on the scan instead.
    let (reason, prefix, _) = open_window_in(&analysis, "0/1");
    assert_eq!(reason, OriginUnknownReason::OpenArgumentWindow);
    assert!(
        prefix.is_empty(),
        "an all-open window must claim no arguments, got {prefix:?}"
    );
}

#[test]
fn test_open_window_prefix_keeps_positions_rather_than_only_what_resolved() {
    let analysis = analyze_chunk_origins(&open_window_chunk());

    // `sink(params[compute()], "literal", helper())`. The prefix is every determinable
    // position, not every resolved one: dropping the unresolved first argument would shift
    // the literal into index 0 and misreport which argument a reader is looking at.
    let (_, prefix, _) = open_window_in(&analysis, "0/2");
    assert_eq!(prefix.len(), 2, "got {prefix:?}");
    assert!(matches!(
        prefix[0].origin.kind,
        OriginExpressionKind::Unknown {
            reason: OriginUnknownReason::DynamicKey
        }
    ));
    assert!(matches!(
        prefix[1].origin.kind,
        OriginExpressionKind::Literal { .. }
    ));

    // Across every open window in the fixture, indices are dense from zero and registers
    // are contiguous from the callee, so a prefix entry cannot name the wrong slot.
    for suffix in ["0/0", "0/1", "0/2", "0/3"] {
        let (_, prefix, callee_register) = open_window_in(&analysis, suffix);
        for (position, argument) in prefix.iter().enumerate() {
            assert_eq!(argument.argument_index, position, "{suffix}");
            assert_eq!(
                argument.register,
                callee_register + 1 + position as u8,
                "{suffix}"
            );
        }
    }
}

fn register_key_chunk() -> luad_core::Chunk {
    let _ = luad_oracle::require_luac51();
    let root = luad_oracle::find_workspace_root();
    let source = std::fs::read_to_string(root.join("tests/fixtures/origins_register_key.lua"))
        .expect("read origins_register_key.lua");
    luad_oracle::compile_and_parse_lua51(&source, false).expect("compile register key fixture")
}

/// The string key of a `Field` expression, for comparing a reconstructed access by name.
fn field_key_display(origin: &OriginExpression) -> String {
    match &origin.kind {
        OriginExpressionKind::Field { key, .. } => format!("{key:?}"),
        other => panic!("expected a field, got {other:?}"),
    }
}

#[test]
fn test_register_key_resolves_when_the_key_register_holds_a_literal() {
    let analysis = analyze_chunk_origins(&register_key_chunk());

    // `local k = "dir"; sink(params[k])`. The key is not this instruction's constant
    // operand, but it is a literal reaching the key register, so the access is nameable
    // and previously reported `dynamic-key` for the whole argument.
    let single = alias_origins_in(&analysis, "0/0");
    assert_eq!(single.len(), 1);
    assert!(field_key_display(&single[0]).contains("dir"));
    assert!(!luad_analysis::has_unknown(&single[0]));

    // A key chosen by a branch is a bounded set of keys, so it is a bounded set of fields.
    let branched = sole_alternatives(&alias_origins_in(&analysis, "0/1"));
    assert_eq!(branched.len(), 2, "got {branched:?}");
    let mut keys: Vec<String> = branched.iter().map(field_key_display).collect();
    keys.sort();
    assert!(keys[0].contains("dir"), "got {keys:?}");
    assert!(keys[1].contains("path"), "got {keys:?}");
    for field in &branched {
        assert!(!luad_analysis::has_unknown(field));
    }
}

#[test]
fn test_a_key_that_is_not_determinable_still_reports_dynamic_key() {
    let analysis = analyze_chunk_origins(&register_key_chunk());

    // `sink(params[compute()])` -- the key is a call result, so the field cannot be named.
    // Naming a field requires naming its key, and an access reported with a guessed or
    // omitted key would read as resolved. This is the control that separates "the key
    // resolved to nothing" from "the key did not resolve".
    for origin in alias_origins_in(&analysis, "0/2") {
        assert!(
            matches!(
                origin.kind,
                OriginExpressionKind::Unknown {
                    reason: OriginUnknownReason::DynamicKey
                }
            ),
            "a computed key must stay dynamic, got {origin:?}"
        );
    }

    // `for i = 1, n do out = params[i] end` -- the key is the loop variable, which is
    // loop-carried and so not a bounded set either.
    let looped = alias_origins_in(&analysis, "0/3");
    assert!(
        looped.iter().all(luad_analysis::has_unknown),
        "a loop-carried key must stay unresolved, got {looped:?}"
    );
    assert!(
        looped
            .iter()
            .any(|origin| format!("{origin:?}").contains("DynamicKey")),
        "the reason must survive inside the expression, got {looped:?}"
    );
}

fn table_escape_chunk() -> luad_core::Chunk {
    let _ = luad_oracle::require_luac51();
    let root = luad_oracle::find_workspace_root();
    let source = std::fs::read_to_string(root.join("tests/fixtures/origins_table_escape.lua"))
        .expect("read origins_table_escape.lua");
    luad_oracle::compile_and_parse_lua51(&source, false).expect("compile table escape fixture")
}

/// The origin of the last call's first argument in a prototype, which in this fixture is
/// always the `sink` whose argument the escape is being judged against.
fn last_argument_in(analysis: &ChunkOriginAnalysis, proto_suffix: &str) -> OriginExpression {
    alias_origins_in(analysis, proto_suffix)
        .pop()
        .unwrap_or_else(|| panic!("{proto_suffix} must report an argument"))
}

#[test]
fn test_a_table_whose_fields_predate_an_escape_reports_no_contents() {
    let analysis = analyze_chunk_origins(&table_escape_chunk());

    // `local t = { dir = "/etc" }; mutate(t); sink(t)`. The callee holds the table and may
    // write any key, so `dir = "/etc"` is not a fact at the sink. Reporting it with
    // `incomplete: true` would read as "dir is known, other fields may be missing", which
    // is the one class of wrong answer a later reader cannot detect.
    let escaped = last_argument_in(&analysis, "0/0");
    assert!(
        matches!(
            escaped.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::UnsupportedValue
            }
        ),
        "an escaped table must not advertise contents, got {escaped:?}"
    );

    // A store to a global is an escape for the same reason as an argument.
    let global = last_argument_in(&analysis, "0/4");
    assert!(
        matches!(
            global.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::UnsupportedValue
            }
        ),
        "a table stored to a global must not advertise contents, got {global:?}"
    );
}

#[test]
fn test_a_field_written_after_an_escape_is_still_reported() {
    let analysis = analyze_chunk_origins(&table_escape_chunk());

    // `mutate(t); t.mode = "0755"; sink(t)`. The write happens after the callee could have
    // touched the table, so it is the last write to its key and remains a fact. Dropping it
    // too would make the escape rule blanket rather than exact.
    let partial = last_argument_in(&analysis, "0/1");
    let OriginExpressionKind::TableLiteral { fields, incomplete } = &partial.kind else {
        panic!("expected a table literal, got {partial:?}");
    };
    assert!(
        *incomplete,
        "a dropped field is an unreconstructed field: {partial:?}"
    );
    assert_eq!(fields.len(), 1, "got {fields:?}");
    assert!(
        matches!(&fields[0].key, OriginLiteral::String { value } if value.as_str() == "mode"),
        "only the post-escape write survives, got {fields:?}"
    );
}

#[test]
fn test_a_call_that_cannot_reach_the_table_leaves_it_alone() {
    let analysis = analyze_chunk_origins(&table_escape_chunk());

    // `log("starting"); sink(t)` -- `log` never receives `t`, so nothing outside the
    // prototype can hold it and its contents stand. This is the precision control: without
    // it the rule could be satisfied by invalidating a table on every call, which is what
    // the dataflow already does and what the reconstruction exists to improve on.
    let intact = last_argument_in(&analysis, "0/3");
    let OriginExpressionKind::TableLiteral { fields, incomplete } = &intact.kind else {
        panic!("expected a table literal, got {intact:?}");
    };
    assert!(!incomplete, "nothing was lost here: {intact:?}");
    assert_eq!(fields.len(), 1);
    assert!(
        matches!(&fields[0].key, OriginLiteral::String { value } if value.as_str() == "dir"),
        "got {fields:?}"
    );
}

fn parameter_fields_chunk() -> luad_core::Chunk {
    let _ = luad_oracle::require_luac51();
    let root = luad_oracle::find_workspace_root();
    let source = std::fs::read_to_string(root.join("tests/fixtures/origins_parameter_fields.lua"))
        .expect("read origins_parameter_fields.lua");
    luad_oracle::compile_and_parse_lua51(&source, false).expect("compile parameter fields fixture")
}

/// Every parameter-rooted access in a prototype as `access parameter[i].path.key`.
fn parameter_contract_of(analysis: &ChunkOriginAnalysis, proto_suffix: &str) -> Vec<String> {
    analysis
        .prototypes
        .iter()
        .filter(|prototype| prototype.proto_id.to_string().ends_with(proto_suffix))
        .flat_map(|prototype| &prototype.parameter_fields)
        .map(|fact| {
            let key_of = |literal: &OriginLiteral| match literal {
                OriginLiteral::String { value } => value.as_str().to_string(),
                other => format!("{other:?}"),
            };
            let access = match fact.access {
                ParameterFieldAccess::Read => "read",
                ParameterFieldAccess::Write => "write",
            };
            let mut path = String::new();
            for segment in &fact.base_path {
                path.push('.');
                path.push_str(&key_of(segment));
            }
            format!(
                "{access} parameter[{}]{path}.{}",
                fact.parameter_index,
                key_of(&fact.key)
            )
        })
        .collect()
}

#[test]
fn test_parameter_field_accesses_report_a_prototypes_input_contract() {
    let analysis = analyze_chunk_origins(&parameter_fields_chunk());

    // The three keys this handler validates, which is the question a reader of a
    // dispatch-table codebase arrives with. Previously answerable only by reading a flat
    // constant dump and inferring the contract from adjacency.
    assert_eq!(
        parameter_contract_of(&analysis, "0/0"),
        vec![
            "read parameter[0].name",
            "read parameter[0].type",
            "read parameter[0].enable",
        ]
    );

    // A nested read carries the path from the parameter outward, and a write is reported
    // with its direction rather than folded in with the reads: `params.result = ...` is a
    // different fact about the contract than reading it.
    assert_eq!(
        parameter_contract_of(&analysis, "0/1"),
        vec![
            "read parameter[0].opts",
            "read parameter[0].opts.mode",
            "write parameter[0].result",
            "read parameter[0].result",
        ]
    );

    // `SELF` reads a method name off its base exactly as `GETTABLE` reads a key.
    assert_eq!(
        parameter_contract_of(&analysis, "0/4"),
        vec!["read parameter[0].render"]
    );
}

#[test]
fn test_a_key_read_off_a_non_parameter_base_is_not_a_parameter_field() {
    let analysis = analyze_chunk_origins(&parameter_fields_chunk());

    // `local other = { mode = "0755" }; return other.mode, os.time()`. Neither base is the
    // parameter, so neither key says anything about the parameter's contract. This is the
    // control that separates a resolved base from a key that merely appears nearby, which
    // is exactly what reading a flat constant dump cannot distinguish.
    assert!(
        parameter_contract_of(&analysis, "0/2").is_empty(),
        "got {:?}",
        parameter_contract_of(&analysis, "0/2")
    );

    // `params = { mode = "0755" }; return params.mode`. The register still holds what was
    // the parameter slot, but the parameter's value is gone, so the access is not a fact
    // about the caller's argument. Keying this off the register number instead of the
    // dataflow would report `mode` here and be wrong.
    assert!(
        parameter_contract_of(&analysis, "0/3").is_empty(),
        "got {:?}",
        parameter_contract_of(&analysis, "0/3")
    );
}

#[test]
fn test_lnum32_authority_chunk_pins_argument_level_origin_verdicts() {
    // Structural counts -- instructions, prototypes, call sites -- cannot catch a precision
    // regression: the 0.3.0 origins regression left all three identical while changing
    // answers on real firmware. What catches it is pinning specific
    // (prototype, pc, argument) verdicts, and nothing here did that for a non-stock layout.
    // This pins them on the committed OpenWrt-derived 32-bit LNUM authority chunk, whose
    // provenance is recorded in the AUTHORITY.json beside it.
    let luad = luad_oracle::luad_binary_path().display().to_string();
    let root = luad_oracle::find_workspace_root();
    let path = root.join("tests/fixtures/authority/lua51-openwrt-lnum32/authority_lnum32.luac");
    let output = Command::new(&luad)
        .args([
            "origins",
            path.to_str().expect("lnum32 path"),
            "--format",
            "json",
        ])
        .output()
        .expect("luad origins must run on the lnum32 authority chunk");
    assert_eq!(output.status.code(), Some(0));
    let document: MachineDocument<ChunkOriginAnalysis> =
        serde_json::from_slice(&output.stdout).expect("lnum32 origins document");
    assert_eq!(
        document.interpretation.profile, "lua5.1-lnum32",
        "the point of this fixture is the non-stock layout"
    );
    assert_eq!(
        document.interpretation.validated_layout.as_deref(),
        Some("int=4,sizet=4,inst=4,num=8,endian=1,integral_flag=4"),
        "a verdict pinned under the wrong layout proves nothing about that layout"
    );

    let facts = all_facts(&document.data);
    let verdicts: Vec<(String, usize, usize, &OriginExpression)> = facts
        .iter()
        .flat_map(|fact| match &fact.argument_window {
            CallArgumentWindow::Fixed { arguments } => arguments
                .iter()
                .map(|argument| {
                    (
                        fact.proto_path.to_string(),
                        fact.pc,
                        argument.argument_index,
                        &argument.origin,
                    )
                })
                .collect::<Vec<_>>(),
            CallArgumentWindow::Open { .. } => vec![],
        })
        .collect();
    assert_eq!(
        verdicts.len(),
        2,
        "the pinned set is exact, so a new call site cannot silently stand in for a \
         regressed one: {verdicts:?}"
    );

    // `math.floor(float_fraction)` where `float_fraction = 1.5`. Resolving this argument to
    // the preserved literal requires decoding the number under `num=8,integral_flag=4`, so
    // the verdict depends on the layout and not only on the dataflow. The preserved bytes
    // are what is pinned, not a re-rendered value.
    let (proto, pc, index, origin) = &verdicts[0];
    assert_eq!((proto.as_str(), *pc, *index), ("0", 20, 0));
    assert!(
        matches!(
            &origin.kind,
            OriginExpressionKind::Literal {
                value: OriginLiteral::Float {
                    raw_hex,
                    is_nan: false,
                    is_inf: false,
                },
                ..
            } if raw_hex == "000000000000f83f"
        ),
        "proto 0 pc 20 arg 0 must resolve to the preserved float literal: {origin:?}"
    );
    assert!(
        !origin.evidence.is_empty(),
        "a pinned verdict with no evidence cannot be traced back to an instruction"
    );

    // `pairs(values)` after `values` was written through and had reached a callee. The
    // conservative answer is the verdict here, and pinning it is what would catch it
    // silently becoming a reconstruction of contents a callee may have changed.
    let (proto, pc, index, origin) = &verdicts[1];
    assert_eq!((proto.as_str(), *pc, *index), ("0", 33, 0));
    assert!(
        matches!(
            origin.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::UnsupportedValue
            }
        ),
        "proto 0 pc 33 arg 0 must stay conservative: {origin:?}"
    );
}

#[test]
fn test_a_write_through_a_register_key_is_not_a_parameter_field() {
    let analysis = analyze_chunk_origins(&parameter_fields_chunk());

    // `params[key] = "0755"` compiles to `SETTABLE 0 1 -1`: the key is the register `key`
    // and the only constant in the instruction is the assigned value. Taking the first
    // constant anywhere in the instruction reports `write parameter[0]."0755"`, naming a key
    // the program never writes. Both the key and the value of a `SETTABLE` can be constants,
    // so the key has to be read by operand position.
    assert!(
        parameter_contract_of(&analysis, "0/5").is_empty(),
        "an unknown key must yield no fact, got {:?}",
        parameter_contract_of(&analysis, "0/5")
    );

    // The control: a constant key alongside a constant value still resolves, so reading by
    // position did not simply stop reporting writes.
    assert_eq!(
        parameter_contract_of(&analysis, "0/6"),
        vec!["write parameter[0].mode"]
    );
}

#[test]
fn test_an_escaped_table_is_incomplete_even_when_no_field_was_dropped() {
    let analysis = analyze_chunk_origins(&table_escape_chunk());

    // `local t = {}; mutate(t); t.mode = "0755"; sink(t)`. Every recorded field postdates the
    // escape, so the retention step drops nothing -- but the callee may have added a key this
    // prototype never writes, so the surviving fields are a subset of the table and not a
    // description of it. Keying `incomplete` off whether a field was dropped reports this as
    // a complete table, which is a stronger claim than was made before the retention step
    // existed.
    let partial = last_argument_in(&analysis, "0/2");
    let OriginExpressionKind::TableLiteral { fields, incomplete } = &partial.kind else {
        panic!("expected a table literal, got {partial:?}");
    };
    assert_eq!(fields.len(), 1, "got {fields:?}");
    assert!(
        matches!(&fields[0].key, OriginLiteral::String { value } if value.as_str() == "mode"),
        "got {fields:?}"
    );
    assert!(
        *incomplete,
        "the escape itself makes the contents incomplete: {partial:?}"
    );
}

#[test]
fn test_parameter_fields_survive_the_streaming_paths_with_no_calls() {
    // A prototype with a parameter contract and no calls is the case that separates the
    // document formats from the streaming ones: there are no `origin` facts to carry it
    // incidentally, so an emitter iterating only `calls` reports an empty, non-truncated
    // record set. `RECIPES.md` composes over `export`, so a fact absent there is absent from
    // the path the documentation is written against.
    let luad = luad_oracle::luad_binary_path().display().to_string();
    let dir = tempfile::tempdir().expect("tempdir");
    let source = dir.path().join("contract.lua");
    std::fs::write(&source, "return function(params) return params.name end\n")
        .expect("write source");
    let compiled = dir.path().join("contract.luac");
    let luac = luad_oracle::require_luac51();
    assert!(Command::new(&luac)
        .args([
            "-o",
            compiled.to_str().expect("out"),
            source.to_str().expect("src")
        ])
        .status()
        .expect("luac must run")
        .success());

    let path = compiled.to_str().expect("compiled path");

    // The document format reports it, which is the baseline the streaming paths must match.
    let json = Command::new(&luad)
        .args(["origins", path, "--format", "json"])
        .output()
        .expect("origins json");
    let document: MachineDocument<ChunkOriginAnalysis> =
        serde_json::from_slice(&json.stdout).expect("origins document");
    let document_fields: usize = document
        .data
        .prototypes
        .iter()
        .map(|prototype| prototype.parameter_fields.len())
        .sum();
    assert_eq!(document_fields, 1);
    assert!(
        document
            .data
            .prototypes
            .iter()
            .all(|prototype| prototype.calls.is_empty()),
        "the fixture must have no calls, or this proves nothing"
    );

    for (label, argv) in [
        ("origins jsonl", vec!["origins", path, "--format", "jsonl"]),
        ("export jsonl", vec!["export", path, "--format", "jsonl"]),
    ] {
        let output = Command::new(&luad)
            .args(&argv)
            .output()
            .unwrap_or_else(|error| panic!("{label} must run: {error}"));
        assert_eq!(output.status.code(), Some(0), "{label}");
        let text = String::from_utf8_lossy(&output.stdout);
        let records = text
            .lines()
            .filter(|line| line.contains(r#""record_type":"parameter_field""#))
            .count();
        assert_eq!(
            records, document_fields,
            "{label} must carry every parameter field the document format reports: {text}"
        );
        assert!(
            text.contains(r#""display":"name""#),
            "{label} must carry the key itself: {text}"
        );
        // A record set that is empty and not truncated is the shape that hid this.
        assert!(
            !text.contains(r#""total_records":0"#),
            "{label} reported an empty record set: {text}"
        );
    }
}

#[path = "common/call_frames.rs"]
mod call_frames;

#[test]
fn test_call_frame_origins_drop_stale_literals_and_keep_explicit_results() {
    use call_frames::*;
    for results in [0, 1, 2, 3] {
        let (_, chunk) = craft(|c| {
            let mut w = vec![literal(c, 0, "fixed"), literal(c, 7, "fixed")];
            w.extend(getenv(c, 1, results));
            w.extend([mov(8, 7), global(c, 7, "consume"), call(7, 2, 1), ret()]);
            w
        });
        let a = analyze_chunk_origins(&chunk);
        let CallArgumentWindow::Fixed { arguments } = &a.prototypes[0].calls[1].argument_window
        else {
            panic!("fixed")
        };
        assert!(
            matches!(
                arguments[0].origin.kind,
                OriginExpressionKind::Unknown { .. }
            ),
            "C={results}: stale literal {:?}",
            arguments[0]
        );
        let (_, chunk) = craft(|c| {
            let mut w = vec![literal(c, 0, "fixed")];
            w.extend(getenv(c, 1, results));
            w.extend([
                mov(5, 0),
                mov(6, 1),
                mov(7, 2),
                global(c, 4, "consume"),
                call(4, 4, 1),
                ret(),
            ]);
            w
        });
        let a = analyze_chunk_origins(&chunk);
        let CallArgumentWindow::Fixed { arguments } = &a.prototypes[0].calls[1].argument_window
        else {
            panic!("fixed")
        };
        assert!(
            has_string_literal(&arguments[0].origin, "fixed"),
            "below-base local"
        );
        for (i, argument) in arguments[1..].iter().enumerate() {
            if results > 1 && i < usize::from(results - 1) {
                assert!(
                    matches!(&argument.origin.kind, OriginExpressionKind::CallResult { call_id, result_index } if call_id == &a.prototypes[0].calls[0].call_id && *result_index == i),
                    "fixed result {i}: {:?}",
                    argument.origin
                );
            } else {
                assert!(
                    matches!(argument.origin.kind, OriginExpressionKind::Unknown { .. }),
                    "no old argument survives C={results}: {:?}",
                    argument.origin
                );
            }
        }
    }
    let (_, chunk) = craft(|c| {
        let mut w = getenv(c, 1, 1);
        w.extend([
            literal(c, 5, "fixed"),
            global(c, 4, "consume"),
            call(4, 2, 1),
            ret(),
        ]);
        w
    });
    let a = analyze_chunk_origins(&chunk);
    let CallArgumentWindow::Fixed { arguments } = &a.prototypes[0].calls[1].argument_window else {
        panic!("fixed")
    };
    assert!(
        has_string_literal(&arguments[0].origin, "fixed"),
        "fresh definition"
    );
}

#[test]
fn test_call_frame_capture_origins_refuse_reused_cells_and_preserve_live_locals() {
    for results in [0, 1, 2, 3] {
        for before in [false, true] {
            for overlaps in [false, true] {
                let chunk = call_frames::captured(results, overlaps, before, true, false);
                let a = analyze_chunk_origins(&chunk);
                let CallArgumentWindow::Fixed { arguments } =
                    &a.prototypes[1].calls[0].argument_window
                else {
                    panic!("fixed")
                };
                if overlaps {
                    assert!(
                        matches!(
                            arguments[0].origin.kind,
                            OriginExpressionKind::Unknown { .. }
                        ),
                        "stale captured literal C={results} before={before}"
                    );
                } else {
                    assert!(has_string_literal(&arguments[0].origin, "fixed"));
                }
            }
        }
    }
    let a = analyze_chunk_origins(&call_frames::captured(1, true, false, true, true));
    let CallArgumentWindow::Fixed { arguments } = &a.prototypes[1].calls[0].argument_window else {
        panic!("fixed")
    };
    assert!(matches!(
        arguments[0].origin.kind,
        OriginExpressionKind::Unknown { .. }
    ));
}

#[test]
fn test_call_frame_iterator_origins_and_nonexecuting_capture_controls() {
    use call_frames::*;
    use luad_dialect_lua51::{Opcode51 as Op, RawInstruction51 as Raw};
    for saved in [1, 2, 7] {
        let (_, chunk) = craft(|c| {
            vec![
                literal(c, saved, "fixed"),
                global(c, 0, "consume"),
                Raw::encode_iabc(Op::TForLoop, 0, 0, 1),
                Raw::encode_iasbx(Op::Jmp, 0, 0),
                mov(10, saved),
                global(c, 9, "consume"),
                call(9, 2, 1),
                ret(),
            ]
        });
        for chunk in [chunk, captured_iterator(saved, true)] {
            let a = analyze_chunk_origins(&chunk);
            let prototype = if a.prototypes[0].calls.is_empty() {
                &a.prototypes[1]
            } else {
                &a.prototypes[0]
            };
            let CallArgumentWindow::Fixed { arguments } = &prototype.calls[0].argument_window
            else {
                panic!("fixed")
            };
            if saved == 1 {
                assert!(has_string_literal(&arguments[0].origin, "fixed"));
            } else {
                assert!(
                    matches!(
                        arguments[0].origin.kind,
                        OriginExpressionKind::Unknown { .. }
                    ),
                    "iterator origin R{saved}"
                );
            }
        }
    }
    for chunk in [captured_companion(true), captured_unreachable(true)] {
        let a = analyze_chunk_origins(&chunk);
        let CallArgumentWindow::Fixed { arguments } = &a.prototypes[1].calls[0].argument_window
        else {
            panic!("fixed")
        };
        assert!(
            has_string_literal(&arguments[0].origin, "fixed"),
            "nonexecuting call words cannot mutate a capture"
        );
    }
}

#[test]
fn test_call_frame_table_reconstruction_cannot_restore_stale_aliases() {
    use call_frames::*;
    use luad_dialect_lua51::{Opcode51 as Op, RawInstruction51 as Raw};
    for results in [0, 1, 2, 3] {
        for live in [false, true] {
            let (_, chunk) = craft(|c| {
                let table = if live { 0 } else { 5 };
                let fixed = 256 + string_index(c, "fixed") as u16;
                let mut w = vec![
                    Raw::encode_iabc(Op::NewTable, table, 0, 0),
                    Raw::encode_iabc(Op::SetTable, table, fixed, fixed),
                ];
                w.extend(getenv(c, 1, results));
                if live {
                    w.push(mov(5, 0));
                }
                w.extend([global(c, 4, "consume"), call(4, 2, 1), ret()]);
                w
            });
            let a = analyze_chunk_origins(&chunk);
            let CallArgumentWindow::Fixed { arguments } = &a.prototypes[0].calls[1].argument_window
            else {
                panic!("fixed")
            };
            if live {
                let OriginExpressionKind::TableLiteral { fields, incomplete } =
                    &arguments[0].origin.kind
                else {
                    panic!("live table below call base")
                };
                assert!(!incomplete);
                assert_eq!(fields.len(), 1);
                assert!(has_string_literal(&fields[0].value, "fixed"));
            } else {
                assert!(
                    matches!(
                        arguments[0].origin.kind,
                        OriginExpressionKind::Unknown { .. }
                    ),
                    "reconstruction restored stale table C={results}: {:?}",
                    arguments[0].origin
                );
            }
        }
    }
    let (_, chunk) = craft(|c| {
        let fixed = 256 + string_index(c, "fixed") as u16;
        let other = 256 + string_index(c, "PATH") as u16;
        let mut w = vec![
            Raw::encode_iabc(Op::NewTable, 0, 0, 0),
            Raw::encode_iabc(Op::SetTable, 0, fixed, fixed),
            mov(5, 0),
        ];
        w.extend(getenv(c, 1, 1));
        w.extend([
            Raw::encode_iabc(Op::SetTable, 5, other, other),
            mov(5, 0),
            global(c, 4, "consume"),
            call(4, 2, 1),
            ret(),
        ]);
        w
    });
    let a = analyze_chunk_origins(&chunk);
    let CallArgumentWindow::Fixed { arguments } = &a.prototypes[0].calls[1].argument_window else {
        panic!("fixed")
    };
    // Lua 5.1.5 leaves the copy in R(5), because `os.getenv` never uses that register, and
    // passes `{fixed = "fixed", PATH = "PATH"}`. A Lua function there could have cleared it.
    assert!(
        matches!(
            arguments[0].origin.kind,
            OriginExpressionKind::Unknown { .. }
        ),
        "a write through a register the call may have left alone: {:?}",
        arguments[0].origin
    );
}

/// Source whose two locals are copied into each other until their history reaches the limit.
fn long_history(rest: &str) -> String {
    format!(
        "local x = 1; local y; {} {rest}",
        "y = x; x = y; ".repeat(1_500)
    )
}

#[test]
fn test_parameter_fields_missing_after_a_limit_are_reported() {
    let dir = tempfile::tempdir().expect("tempdir");
    let source = format!("return function(p) {} end", long_history("return p.opts"));
    let file = dir.path().join("limit.luac");
    std::fs::write(
        &file,
        luad_oracle::compile_source_lua51(&source, true).expect("compile"),
    )
    .expect("write chunk");
    let run = |args: &[&str]| {
        let output = Command::new(luad_oracle::luad_binary_path())
            .args(args)
            .arg(&file)
            .output()
            .expect("run luad");
        assert_eq!(output.status.code(), Some(5), "{args:?}");
        (
            String::from_utf8(output.stdout).expect("UTF-8 output"),
            String::from_utf8(output.stderr).expect("UTF-8 output"),
        )
    };

    let (json, _) = run(&["origins", "-f", "json"]);
    let document: serde_json::Value = serde_json::from_str(&json).expect("origins document");
    assert_eq!(document["diagnostics"][0]["code"], "ANA-LIMIT-003");
    assert_eq!(
        document["data"]["prototypes"][1]["parameter_fields_incomplete"],
        true
    );
    assert!(document["data"]["prototypes"][0]
        .get("parameter_fields_incomplete")
        .is_none());

    let (jsonl, _) = run(&["origins", "-f", "jsonl"]);
    let summary: serde_json::Value =
        serde_json::from_str(jsonl.lines().last().expect("summary")).expect("summary record");
    assert_eq!(summary["is_truncated"], true);
    assert_eq!(summary["diagnostic_count"], 1);

    let (export, _) = run(&["export", "--facts", "origin"]);
    assert!(export.contains("ANA-LIMIT-003"));
    let (_, warning) = run(&["origins"]);
    assert!(
        warning.contains("Parameter field accesses may be missing"),
        "{warning}"
    );
}

#[test]
fn test_calls_past_the_argument_limit_keep_their_number_of_arguments() {
    let source = format!(
        "local x = 1; local y; {} {}",
        "y = x; x = y; ".repeat(500),
        "f(x); ".repeat(2_500)
    );
    let chunk = luad_oracle::compile_and_parse_lua51(&source, true).expect("chunk");
    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    let calls = &analysis.prototypes[0].calls;
    assert_eq!(calls.len(), 2_500);
    let mut limited = 0;
    for call in calls {
        let CallArgumentWindow::Fixed { arguments } = &call.argument_window else {
            panic!("PC {} lost its argument count", call.pc);
        };
        assert_eq!(arguments.len(), 1);
        limited += usize::from(matches!(
            arguments[0].origin.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::AnalysisLimit
            }
        ));
    }
    assert!(limited > 0 && limited < calls.len(), "{limited}");
}

#[test]
fn test_a_loop_that_sends_a_buffer_in_pieces_settles() {
    // Two locals are assigned from each other in the loop. Once both are widened the state
    // stops changing, and the analysis must stop with it instead of running into its limit.
    let source = "return function(p, c)\n\
                    local done, stop = 0, p.size\n\
                    send(done + 1, stop)\n\
                    done = stop\n\
                    while #c - done > p.size do\n\
                      stop = done + p.size\n\
                      send(c:sub(done + 1, stop))\n\
                      done = stop\n\
                    end\n\
                    p.buffer = c:sub(done + 1)\n\
                  end";
    let chunk = luad_oracle::compile_and_parse_lua51(source, true).expect("chunk");
    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    let function = &analysis.prototypes[1];
    assert!(!function.parameter_fields_incomplete);
    assert_eq!(function.parameter_fields.len(), 6);
    assert_eq!(function.calls.len(), 4);
    let CallArgumentWindow::Fixed { arguments } = &function.calls[0].argument_window else {
        panic!("the first call passes two arguments");
    };
    assert!(matches!(
        arguments[1].origin.kind,
        OriginExpressionKind::Field { .. }
    ));
    assert!(!serde_json::to_string(&function.calls)
        .expect("serialize")
        .contains("analysis-limit"));
}

#[test]
fn test_a_long_row_of_loops_is_analyzed_to_the_end() {
    let source = format!(
        "return function(p) local n = 0; {} use(p.last, n) end",
        "while f() do n = n + 1 end; ".repeat(600)
    );
    let chunk = luad_oracle::compile_and_parse_lua51(&source, true).expect("chunk");
    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    let function = &analysis.prototypes[1];
    assert!(!function.parameter_fields_incomplete);
    let CallArgumentWindow::Fixed { arguments } =
        &function.calls.last().expect("calls").argument_window
    else {
        panic!("the last call passes two arguments");
    };
    assert!(matches!(
        arguments[0].origin.kind,
        OriginExpressionKind::Field { .. }
    ));
    assert!(matches!(
        arguments[1].origin.kind,
        OriginExpressionKind::Unknown {
            reason: OriginUnknownReason::ControlFlowConflict
        }
    ));
}

/// Locals `v0` to `vN` that all start as `value` and pass it around in a loop.
fn rotation(count: usize, value: &str) -> String {
    let names: Vec<_> = (0..count).map(|index| format!("v{index}")).collect();
    let mut next = names.clone();
    next.rotate_left(1);
    let (names, next) = (names.join(","), next.join(","));
    let values = vec![value; count].join(",");
    format!("local {names} = {values} while more do {names} = {next} end ")
}

#[test]
fn a_value_passed_around_a_loop_is_still_known() {
    for count in [2, 3, 4, 5, 20, 100] {
        let source = format!(
            "return function(p) {} sink(v0) return v0.x end",
            rotation(count, "p")
        );
        let chunk = luad_oracle::compile_and_parse_lua51(&source, false).expect("compile");
        let analysis = analyze_chunk_origins(&chunk);
        let function = &analysis.prototypes[1];
        assert_eq!(function.parameter_fields.len(), 1, "{count}");
        let CallArgumentWindow::Fixed { arguments } = &function.calls[0].argument_window else {
            panic!("a fixed argument");
        };
        assert!(
            matches!(
                arguments[0].origin.kind,
                OriginExpressionKind::Parameter { index: 0, .. }
            ),
            "{count}: {:?}",
            arguments[0].origin
        );
        // Every pass may have moved the value into `v0`, so each of the moves is evidence.
        assert!(arguments[0].origin.evidence.len() >= count, "{count}");
    }
}

#[test]
fn a_table_changed_through_a_copy_passed_around_a_loop_is_not_known() {
    for count in [2, 3, 4, 5, 20] {
        let source = format!(
            "local t = {{'old'}} {} v0[1] = 'new' sink(t)",
            rotation(count, "t")
        );
        assert_eq!(kinds_at_sinks(&source), ["unknown"], "{count}");
        // A call makes the table unknown too, so only a program without the write shows that
        // the write did.
        let unchanged = source.replace("v0[1] = 'new'", "");
        assert_eq!(kinds_at_sinks(&unchanged), ["table"], "{count}");
        // The same write through a table that holds one of the copies.
        let source = format!(
            "local t = {{'old'}} {} local box = {{v0}} box[1][1] = 'new' sink(t)",
            rotation(count, "t")
        );
        let chunk = luad_oracle::compile_and_parse_lua51(&source, false).expect("compile");
        let analysis = analyze_chunk_origins(&chunk);
        assert_eq!(root_kind(fixed_origins(&analysis)[0]), "unknown", "{count}");
    }
    // Values that differ settle on nothing, and the table may be any of them.
    let source = "local t = {'old'} local a, b, c = t, t, t
        while more do a, b, c = b, c, a .. '' end
        a[1] = 'new' sink(t)";
    let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    assert_eq!(root_kind(fixed_origins(&analysis)[0]), "unknown");
}

#[test]
fn equal_values_from_separate_loops_keep_their_own_evidence() {
    let source = "local a, b, c, d, e, f = 'x', 'x', 'x', 'x', 'x', 'x'
        local g, h, i, j, k, l = 'x', 'x', 'x', 'x', 'x', 'x'
        for n = 1, 10 do
            a, b, c, d, e, f = b, c, d, e, f, a
            g, h, i, j, k, l = h, i, j, k, l, g
        end
        sink(a, g)";
    let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    let pcs: Vec<std::collections::BTreeSet<_>> = fixed_origins(&analysis)
        .into_iter()
        .map(|origin| {
            assert_eq!(root_kind(origin), "literal");
            let ids = origin.evidence.iter().map(ToString::to_string);
            ids.filter(|id| id.contains(":pc:")).collect()
        })
        .collect();
    // Each has its six loads and the moves of its own loop, and nothing of the other.
    assert_eq!(pcs.len(), 2);
    assert!(pcs[0].is_disjoint(&pcs[1]), "{pcs:?}");
    assert_eq!(pcs[0].len(), pcs[1].len());
    assert!(pcs[0].len() > 12, "{pcs:?}");
}

#[test]
fn a_change_to_a_table_leaves_what_was_computed_before() {
    let source = "local t = {'old'} local n = #t local m = t
        if more then m = 42 end
        other[1] = 'new' sink(n, m, t)
        helper() sink(n, m, t)";
    let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    let kinds: Vec<_> = fixed_origins(&analysis)
        .into_iter()
        .map(root_kind)
        .collect();
    let expected = ["unary", "alternatives", "unknown"];
    assert_eq!(kinds, [expected, expected].concat());
    // A set whose options all become unknown is one unknown value, not several.
    let source = "local t = {'a'} if more then t = {'b', 'c'} end helper() sink(t)";
    let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    let origins = fixed_origins(&analysis);
    assert_eq!(root_kind(origins[origins.len() - 1]), "unknown");
}

#[test]
fn a_loop_back_to_the_first_instruction_brings_its_values() {
    let source = "return function(p, q) while more do sink(p) sink(q) p = other end end";
    let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    let kinds: Vec<_> = fixed_origins(&analysis)
        .into_iter()
        .map(root_kind)
        .collect();
    // The first pass has the parameter `p`, the later ones have `other`.
    assert_eq!(kinds, ["alternatives", "parameter"]);
}

/// What `sink(t)` receives after `before`, as the keys and values known of the table.
fn table_at_sink(before: &str) -> (Vec<(String, &'static str)>, bool) {
    let source = format!("{before} sink(t)");
    let chunk = luad_oracle::compile_and_parse_lua51(&source, false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    let last = analysis.prototypes[0].calls.last().expect("sink");
    let CallArgumentWindow::Fixed { arguments } = &last.argument_window else {
        panic!("a fixed argument");
    };
    match &arguments[0].origin.kind {
        OriginExpressionKind::TableLiteral { fields, incomplete } => (
            fields
                .iter()
                .map(|field| (format!("{:?}", field.key), root_kind(&field.value)))
                .map(|(key, kind)| (key.split('"').nth(1).unwrap_or("?").to_string(), kind))
                .collect(),
            !incomplete,
        ),
        OriginExpressionKind::Table { entries } => {
            (vec![("entries".to_string(), "known"); entries.len()], true)
        }
        _ => (Vec::new(), false),
    }
}

#[test]
fn a_table_that_something_else_can_change_is_not_described_as_it_was() {
    for before in [
        // Through a closure, another table, a global, or a callee that kept it.
        "local t = {x = 1} local function set() t.x = 2 end set()",
        "local t = {x = 1} local other = {t} change(other)",
        "local t = {x = 1} local other = {inner = t} change(other)",
        "local t = {x = 1} local other = {t} other[1].x = 2",
        "local t = {x = 1} local other = {inner = t} other.inner.x = 2",
        "local t = {'a'} local other = {t} other[1].x = 2",
        "local t = {'a'} G = t G.x = 2",
        "keep(function() return t end) local t = {x = 1} G = t t.x = 3 change()",
        // Under a key that may be any of them.
        "local t = {x = 1} t[key] = 2",
    ] {
        let (fields, complete) = table_at_sink(before);
        assert!(fields.is_empty() && !complete, "{before}: {fields:?}");
    }
}

#[test]
fn a_field_that_holds_a_changed_table_is_unknown() {
    for (before, kind) in [
        ("local t = {x = {'a'}}", "table"),
        ("local t = {x = {'a'}, y = {b = 1}}", "table"),
        ("local t = {x = {'a'}} local u = {} u.y = 2", "table"),
        ("local u = {'a'} local t = {x = u} u.y = 2", "unknown"),
        ("local t = {x = {'a'}} t.x.y = 2", "unknown"),
        ("local t = {x = {'a'}} print()", "unknown"),
        ("local t = {} t.x = t", "unknown"),
    ] {
        let (fields, _) = table_at_sink(before);
        assert_eq!(fields[0], ("x".to_string(), kind), "{before}");
    }
}

#[test]
fn a_table_that_nothing_else_can_change_keeps_its_fields() {
    for before in [
        "local t = {x = 1} print()",
        "local t = {x = 1} self.x = 2",
        "local t = {x = 1} local other = {x = 2} other.x = 3 change(other)",
        "local u = G local t = {x = 1} u.x = 2",
    ] {
        let expected = (vec![("x".to_string(), "literal")], true);
        assert_eq!(table_at_sink(before), expected, "{before}");
    }
    // Written after the last moment that something else could have run.
    let (fields, complete) = table_at_sink("local t = {x = 1} G = t change() t.y = 2");
    assert_eq!(fields, [("y".to_string(), "literal")]);
    assert!(!complete);
}

#[test]
fn a_table_in_a_captured_variable_may_change_in_any_call() {
    // Each function is made before the table is put in the variable it captured.
    for source in [
        "local c local function f() c.x = 'new' end
            c = {} c.x = 'old' f() sink(c)",
        "local c local function f() c.x = 'new' end
            local t = {} t.x = 'old' c = t f() sink(t)",
        "local c local function f() return c end
            local t = {} t.x = 'old' c = t local u = f() u.x = 'new' sink(t)",
        "local c, d = 1, 2 local function f() c, d = d, c end
            c = {x = 'old'} d = 3 f() sink(c)",
    ] {
        let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
        let analysis = analyze_chunk_origins(&chunk);
        let CallArgumentWindow::Fixed { arguments } =
            &analysis.prototypes[0].calls[1].argument_window
        else {
            panic!("fixed window: {source}");
        };
        assert_eq!(root_kind(&arguments[0].origin), "unknown", "{source}");
    }
    // A variable that the function does not capture is out of its reach.
    let source = "local c = {} local function f() c.x = 'new' end
        local t = {} t.x = 'kept' f() sink(t)";
    let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    let CallArgumentWindow::Fixed { arguments } = &analysis.prototypes[0].calls[1].argument_window
    else {
        panic!("fixed window");
    };
    assert_eq!(root_kind(&arguments[0].origin), "table-literal");
}

/// Kinds of the first argument of every call to `sink`.
fn kinds_at_sinks(source: &str) -> Vec<&'static str> {
    let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
    let callees = luad_analysis::callees::analyze_chunk_callees(&chunk);
    let sinks: std::collections::BTreeSet<_> = callees
        .prototypes
        .iter()
        .flat_map(|prototype| &prototype.calls)
        .filter(|call| format!("{:?}", call.resolution).contains("\"sink\""))
        .map(|call| call.call_id.clone())
        .collect();
    let analysis = analyze_chunk_origins(&chunk);
    let calls = analysis.prototypes.iter().flat_map(|p| &p.calls);
    calls
        .filter(|call| sinks.contains(&call.call_id))
        .map(|call| match &call.argument_window {
            CallArgumentWindow::Fixed { arguments } => root_kind(&arguments[0].origin),
            CallArgumentWindow::Open { .. } => panic!("fixed window: {source}"),
        })
        .collect()
}

#[test]
fn an_iterator_a_method_or_a_holder_may_change_a_table() {
    for source in [
        // The loop calls `iter`, with the table spread over registers or in just one.
        "local t = {'old'} local function iter() t[1] = 'new' end
            for _ in iter do end sink(t)",
        "local t = {'old'} local a, b, c = t, t, t
            for j = 1, 2 do a, b, c = b, c, a end
            local function iter() a[1] = 'new' end
            for _ in iter do end sink(a)",
        "local t = {x = 'old', change = function(self) self.x = 'new' end}
            t:change() sink(t)",
        "local t = {x = 'old'} change({[t] = 1}) sink(t)",
    ] {
        assert_eq!(kinds_at_sinks(source), ["unknown"], "{source}");
    }
}

#[test]
fn a_change_to_a_table_leaves_other_fields_of_its_holder() {
    let fields = |source: &str| {
        let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
        let analysis = analyze_chunk_origins(&chunk);
        let OriginExpressionKind::TableLiteral { fields, .. } =
            &fixed_origins(&analysis).last().expect("an argument").kind
        else {
            panic!("table literal: {source}");
        };
        let kinds = fields.iter().map(|field| root_kind(&field.value));
        kinds.collect::<Vec<_>>()
    };
    let replaced = "local t = {'old'} local u = {} u.x = t u.x = 42 t[1] = 'new' sink(u)";
    assert_eq!(fields(replaced), ["literal"]);
    let computed = "local t = {'old'} local n = #t local u = {n = n, t = t} t[1] = 'new' sink(u)";
    assert_eq!(fields(computed), ["unary", "unknown"]);
}

#[test]
fn many_ways_into_a_block_join_like_a_few() {
    // The branches set the same value, two values, or more than a set of alternatives holds.
    for (values, expected) in [(1, "literal"), (2, "alternatives"), (20, "unknown")] {
        for count in [6, 7, 8, 9, 40, 2_000] {
            let branches: String = (1..count)
                .map(|index| format!("elseif a == {index} then r = {} ", index % values))
                .collect();
            let source = format!("local r if a == 0 then r = 0 {branches} else r = 0 end sink(r)");
            let expected = if values == 20 && count <= 8 {
                "alternatives"
            } else {
                expected
            };
            assert_eq!(kinds_at_sinks(&source), [expected], "{values} {count}");
        }
    }
}

#[test]
fn a_full_table_still_takes_a_new_value_for_a_known_field() {
    // One field more than luad describes, and then the first one again.
    let fields: String = (0..65).map(|key| format!("t.k{key} = {key} ")).collect();
    let source = format!("local t = {{}} {fields} t.k0 = p sink(t)");
    let chunk = luad_oracle::compile_and_parse_lua51(&source, false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    let OriginExpressionKind::TableLiteral { fields, incomplete } =
        &fixed_origins(&analysis)[0].kind
    else {
        panic!("table literal");
    };
    assert!(incomplete);
    assert_eq!(fields.len(), 64);
    let globals = fields
        .iter()
        .filter(|field| root_kind(&field.value) == "global");
    assert_eq!(globals.count(), 1);
}

#[test]
fn a_long_run_of_calls_does_not_reach_a_limit() {
    // Each call gets a value and a table from before the first call.
    let calls = "f(p, t) ".repeat(6_000);
    let source = format!("local f, p = ... local t = {{}} t.x = 'old' {calls}");
    let chunk = luad_oracle::compile_and_parse_lua51(&source, false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    let calls = &analysis.prototypes[0].calls;
    assert_eq!(calls.len(), 6_000);
    let kinds = |call: usize| match &calls[call].argument_window {
        CallArgumentWindow::Fixed { arguments } => {
            assert!(!format!("{arguments:?}").contains("Limit"), "{call}");
            root_kind(&arguments[1].origin)
        }
        CallArgumentWindow::Open { .. } => panic!("fixed window"),
    };
    assert_eq!(kinds(0), "table-literal");
    assert_eq!([kinds(1), kinds(5_999)], ["unknown", "unknown"]);
}

#[test]
fn a_loop_in_one_of_many_branches_decides_what_they_join_to() {
    let changed = "while w do r = r + 1 end";
    for count in [8, 16, 23, 24, 40] {
        for place in [0, count / 2, count - 1] {
            let branches: String = (0..count)
                .map(|index| {
                    let start = if index == 0 { "if" } else { "elseif" };
                    let set = format!("r = {index}");
                    let body = if index == place { changed } else { &set };
                    format!("{start} a == {index} then {body} ")
                })
                .collect();
            let source = format!("local r = 0 {branches} end sink(r + 1)");
            assert_eq!(kinds_at_sinks(&source), ["binary"], "{count} {place}");
        }
    }
}

#[test]
fn a_closure_keeps_a_table_after_its_variable_is_gone() {
    let source = "local t = {a = 'old'}
        do local u g = function() u.a = 'new' end u = t end
        f() sink(t)";
    assert_eq!(kinds_at_sinks(source), ["unknown"]);
    // The variable held another value when its scope ended.
    let source = "local t = {a = 'old'}
        do local u g = function() u.a = 'new' end u = t u = nil end
        f() sink(t)";
    assert_eq!(kinds_at_sinks(source), ["table-literal"]);
}

#[test]
fn a_table_that_holds_itself_is_not_described_inside_itself() {
    for source in [
        "local t = {} t.sub = {t} sink(t)",
        "local t = {} t.sub = {{t}} sink(t)",
        "local t = {} local u = {t} t.sub = u sink(t)",
    ] {
        let chunk = luad_oracle::compile_and_parse_lua51(source, false).expect("compile");
        let analysis = analyze_chunk_origins(&chunk);
        let origins = fixed_origins(&analysis);
        let OriginExpressionKind::TableLiteral { fields, incomplete } = &origins[0].kind else {
            panic!("table literal: {source}");
        };
        assert!(incomplete, "{source}");
        assert!(luad_analysis::has_unknown(&fields[0].value), "{source}");
    }
}

#[test]
fn a_local_without_a_value_is_nil_at_the_top_of_a_function() {
    // No instruction sets these.
    for source in [
        "local a sink(a)",
        "local a, b sink(b)",
        "local function f(x, ...) local a sink(a) return ... end",
    ] {
        assert_eq!(kinds_at_sinks(source)[0], "literal", "{source}");
    }
    // The register after the parameters holds `arg` in an old-style vararg function.
    let source = "local function f(x, ...) local a sink(arg) end";
    assert_eq!(kinds_at_sinks(source), ["unknown"]);
}

#[test]
fn a_table_filled_after_it_went_into_another_is_not_described_inside_it() {
    let start =
        "{'k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k',
        'k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k','k',
        'k','k','k','k','k','k'";
    for source in [
        "local a = {} local u = {a} a.x = 'new' sink(u)".to_string(),
        "local a = {} local u = {'k', a} a[1] = 'new' sink(u)".to_string(),
        "local a = {} local u = {a} a.sub = u sink(u)".to_string(),
        "local a = {} local u = {a} a.x = 'new' sink({u = u})".to_string(),
        "local a = {} local b = {} local u = {a} b.x = 'new' a.x = 'new' sink(u)".to_string(),
        // A longer table that looks like the first one halfway through its construction.
        format!(
            "local a = {start}}} local u = {{a}} local b = {start}, 'k'}} a[1] = 'new' sink(u)"
        ),
    ] {
        let chunk = luad_oracle::compile_and_parse_lua51(&source, false).expect("compile");
        let analysis = analyze_chunk_origins(&chunk);
        let origins = fixed_origins(&analysis);
        let holder = origins.last().expect("an argument");
        assert!(luad_analysis::has_unknown(holder), "{source}: {holder:?}");
    }
}

#[test]
fn filling_small_tables_beside_large_ones_costs_little_or_reaches_a_limit() {
    let names = |prefix: &str, count: usize| {
        let names: Vec<_> = (0..count).map(|i| format!("{prefix}{i}")).collect();
        names.join(",")
    };
    // 120 variables hold a table of 511 parts, and a loop of 61 passes fills small ones.
    let source = |body: &str| {
        format!(
            "local a = {{1, 2}} {} local {} = {} local {} local small, copy
            while w do {} = {}, 1 {} end sink(h)",
            "local b = {a, a} local c = {b, b} local d = {c, c} local e = {d, d}
            local f = {e, e} local g = {f, f} local h = {g, g}",
            names("r", 120),
            vec!["h"; 120].join(","),
            names("v", 60),
            names("v", 60),
            names("v", 60).trim_start_matches("v0,"),
            body.repeat(300)
        )
    };
    // Nothing else can hold these, so the large ones need no look.
    assert_eq!(kinds_at_sinks(&source("small = {1} ")), ["table"]);
    assert_eq!(
        kinds_at_sinks(&source("do local new = {1} new.x = 1 end ")),
        ["table"]
    );
    // This one has a copy, which could be in any of them.
    let copied = source("small = {1} copy = small small.x = 1 ");
    let chunk = luad_oracle::compile_and_parse_lua51(&copied, false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    assert!(matches!(
        fixed_origins(&analysis)[0].kind,
        OriginExpressionKind::Unknown {
            reason: OriginUnknownReason::AnalysisLimit
        }
    ));
}

#[test]
fn a_list_that_reached_a_limit_keeps_the_reason() {
    let list = |count| vec!["{1,2,3,4,5,6,7,8,9,10,11}"; count].join(",");
    for count in [50, 51, 120] {
        let source = format!("sink({{{}}})", list(count));
        let chunk = luad_oracle::compile_and_parse_lua51(&source, false).expect("compile");
        let analysis = analyze_chunk_origins(&chunk);
        assert!(
            matches!(
                fixed_origins(&analysis)[0].kind,
                OriginExpressionKind::Unknown {
                    reason: OriginUnknownReason::ExpressionNodeLimit
                }
            ),
            "{count}"
        );
    }
}

#[test]
fn loadnil_sets_its_last_register_even_below_the_first() {
    // Lua counts down from B and compares with A after each write. No compiler writes B below A.
    let source = "local a, b, c = 1, 2, 3; local d = nil; sink(a, b, c)";
    let mut chunk = luad_oracle::compile_and_parse_lua51(source, true).expect("official compile");
    let word = &mut chunk.main_proto.instructions[3].raw_word;
    assert_eq!(*word & 0x3f, 3, "LOADNIL");
    *word = (1 << 23) | (3 << 6) | 3;
    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    let CallArgumentWindow::Fixed { arguments, .. } =
        &analysis.prototypes[0].calls[0].argument_window
    else {
        panic!("fixed arguments");
    };
    let shown: Vec<_> = arguments
        .iter()
        .map(|argument| match &argument.origin.kind {
            OriginExpressionKind::Literal { value, .. } => value.render(),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(shown, ["1.0", "nil", "3.0"]);
}

#[test]
fn branches_that_leave_beside_large_tables_cost_little_or_reach_a_limit() {
    let source = |body: &str| {
        format!(
            "local a = {{1, 2}} local b = {{a, a}} local c = {{b, b}} local d = {{c, c}}
            local e = {{d, d}} local f = {{e, e}} local g = {{f, f}} local h = {{g, g}}
            local {} = {} {} sink(h)",
            (0..100)
                .map(|i| format!("r{i}"))
                .collect::<Vec<_>>()
                .join(","),
            vec!["h"; 100].join(","),
            format!("if q then {body} return end ").repeat(1_000)
        )
    };
    // Each of these reads or forgets the same tables, and then the function returns.
    for body in [
        "if h == g then x = 1 end",
        "f1()",
        "global.x = 1",
        "x = function() return h, g end",
    ] {
        assert_eq!(kinds_at_sinks(&source(body)), ["table"], "{body}");
    }
    // The result is too large to describe, but reading its parts is work all the same.
    let joined = format!(
        "x = {}",
        (0..100)
            .map(|i| format!("r{i}"))
            .collect::<Vec<_>>()
            .join("..")
    );
    let chunk = luad_oracle::compile_and_parse_lua51(&source(&joined), false).expect("compile");
    let analysis = analyze_chunk_origins(&chunk);
    assert!(matches!(
        fixed_origins(&analysis)[0].kind,
        OriginExpressionKind::Unknown {
            reason: OriginUnknownReason::AnalysisLimit
        }
    ));
}

#[test]
fn joins_of_many_large_values_reach_a_limit_and_many_writes_to_a_table_do_not() {
    let large = "local a = {1, 2} local b = {a, a} local c = {b, b} local d = {c, c}
        local e = {d, d} local f = {e, e} local g = {f, f}";
    // Each write to the table is followed once, however many calls take the table, and its
    // value is not copied.
    let fields = format!(
        "{large} local t = {{}} {} t.y = g {}",
        "t.x = g ".repeat(1_000),
        "sink(t) ".repeat(1_000)
    );
    // Paths meet with 80 registers that hold one of 17 tables, which differ only at the end.
    let names = (0..80)
        .map(|i| format!("r{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let set = |table: usize| format!("{names} = {}", vec![format!("t{table}"); 80].join(","));
    let mut joins = large.to_string();
    for table in 0..17 {
        joins += &format!(" local t{table} = {{g, {table}}}");
    }
    joins += &format!(" local {} if q == 0 then x = 0", set(16));
    for branch in 0..1_500 {
        let body = if branch < 16 {
            set(branch)
        } else {
            "x = 1".to_string()
        };
        joins += &format!(" elseif q == {branch} then {body}");
    }
    joins += " end sink(r0)";
    for (source, reaches_a_limit) in [(fields, false), (joins, true)] {
        let chunk = luad_oracle::compile_and_parse_lua51(&source, false).expect("compile");
        let analysis = analyze_chunk_origins(&chunk);
        let is_limited = matches!(
            fixed_origins(&analysis).last().expect("an argument").kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::AnalysisLimit
            }
        );
        assert_eq!(is_limited, reaches_a_limit);
    }
}
