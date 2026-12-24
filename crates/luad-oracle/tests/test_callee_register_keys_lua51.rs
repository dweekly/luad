//! Calls through a table field whose name sits in a register.
//!
//! `luac` loads the name into a register when the function has more than 256 constants, because
//! `GETTABLE` and `SELF` can't name a later one.

use luad_analysis::callees::{CalleeResolution, CalleeUnresolvedReason, SymbolicPathBasis};
use luad_analysis::origins::{
    CallArgumentWindow, OriginExpression, OriginExpressionKind, OriginLiteral,
};
use luad_core::model::ConstantValue;

fn main_calls(source: &str) -> Vec<CalleeResolution> {
    let chunk = luad_oracle::compile_and_parse_lua51(source, true).expect("official compile");
    let analysis = luad_analysis::analyze_chunk_callees(&chunk);
    let calls = analysis.prototypes[0].calls.iter();
    calls.map(|call| call.resolution.clone()).collect()
}

/// Uses up the constants that an instruction can name.
fn many_constants() -> String {
    let names: Vec<String> = (0..260).map(|i| format!("'k{i}'")).collect();
    format!("local filler = {{{}}}\n", names.join(","))
}

fn name(resolution: &CalleeResolution) -> String {
    match resolution {
        CalleeResolution::ResolvedPath {
            basis: SymbolicPathBasis::GlobalLabel,
            segments,
            ..
        } => segments.join("."),
        CalleeResolution::LookupLabel { key, .. } => format!("{key:?}"),
        other => format!("{other:?}"),
    }
}

#[test]
fn a_function_with_many_constants_names_its_calls() {
    let calls = "os.execute('reboot') local s = f() s:lower()";
    let few = main_calls(calls);
    let many = main_calls(&(many_constants() + calls));
    let names = |calls: &[CalleeResolution]| calls.iter().map(name).collect::<Vec<_>>();
    assert_eq!(names(&many), names(&few));
    assert_eq!(names(&many)[0], "os.execute");

    // The instruction that loaded the name is part of the proof.
    let evidence = |calls: &[CalleeResolution]| match &calls[0] {
        CalleeResolution::ResolvedPath { evidence, .. } => evidence.len(),
        other => panic!("{other:?}"),
    };
    assert_eq!(evidence(&many), evidence(&few) + 1);
}

#[test]
fn a_name_that_can_vary_stays_unresolved() {
    let many = many_constants();
    for source in [
        "local k = 'execute' if x then k = 'exit' end os[k]()".to_string(),
        "local k = 'execute' k = g() os[k]()".to_string(),
        "for _, k in pairs(t) do os[k]() end".to_string(),
        // A closure changes the variable, and nothing says so where it is used.
        "local k = 'a' local function f() k = 'b' end f() os[k]()".to_string(),
        // The lookup is also reached from the end of the loop, with the changed variable.
        "local o, k = os, 'a' repeat o[k]() local function f() k = 'b' end f() until z o[k]()"
            .to_string(),
        // Two paths load a name just before the lookup.
        format!("{many} f()[x and 'one' or 'two']()"),
    ] {
        let calls = main_calls(&source);
        let looked_up = calls.iter().filter(|call| {
            matches!(
                call,
                CalleeResolution::Unresolved {
                    reason: CalleeUnresolvedReason::DynamicKey
                }
            )
        });
        assert!(looked_up.count() > 0, "{source}: {calls:?}");
        let last = calls.last().unwrap();
        assert!(
            matches!(last, CalleeResolution::Unresolved { .. }),
            "{source}: {last:?}"
        );
    }
}

/// `SELF` copies its receiver to R(A+1) first, so a key held there is gone.
#[test]
fn a_method_name_that_the_lookup_overwrites_is_unknown() {
    let source = many_constants() + "local s = f() s:lower()";
    let mut chunk = luad_oracle::compile_and_parse_lua51(&source, true).expect("compile");
    let method_call = |chunk: &luad_core::model::Chunk| {
        let analysis = luad_analysis::analyze_chunk_callees(chunk);
        analysis.prototypes[0]
            .calls
            .last()
            .unwrap()
            .resolution
            .clone()
    };
    assert!(matches!(
        method_call(&chunk),
        CalleeResolution::LookupLabel { .. }
    ));

    let code = &mut chunk.main_proto.instructions;
    let at = code
        .iter()
        .position(|inst| inst.raw_word & 0x3f == 11)
        .expect("SELF");
    let (a, load) = ((code[at].raw_word >> 6) & 0xff, at - 1);
    assert_eq!(code[load].raw_word & 0x3f, 1, "LOADK");
    code[load].raw_word = code[load].raw_word & !(0xff << 6) | (a + 1) << 6;
    code[at].raw_word = code[at].raw_word & !(0x1ff << 14) | (a + 1) << 14;
    assert!(matches!(
        method_call(&chunk),
        CalleeResolution::Unresolved { .. }
    ));
}

/// A long name in a register is shared by its lookups, not copied for each.
#[test]
fn a_long_name_is_not_copied_for_each_lookup() {
    let name = "a".repeat(1 << 16);
    let source = format!("{}local t = f() t.{name}() t.{name}()", many_constants());
    let keys: Vec<_> = main_calls(&source)
        .into_iter()
        .filter_map(|call| match call {
            CalleeResolution::LookupLabel {
                key: ConstantValue::ShortString(key) | ConstantValue::LongString(key),
                ..
            } => Some(key),
            _ => None,
        })
        .collect();
    assert_eq!(keys.len(), 2);
    assert!(std::sync::Arc::ptr_eq(
        &keys[0].raw_bytes,
        &keys[1].raw_bytes
    ));
}

fn first_argument_of_last_call(source: &str) -> OriginExpression {
    let chunk = luad_oracle::compile_and_parse_lua51(source, true).expect("official compile");
    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    let call = analysis.prototypes[0].calls.last().expect("a call");
    match &call.argument_window {
        CallArgumentWindow::Fixed { arguments } => arguments[0].origin.clone(),
        other => panic!("{other:?}"),
    }
}

/// `SETTABLE` can't name a late constant either, so the field's name sits in a register too.
#[test]
fn a_function_with_many_constants_describes_its_table_arguments() {
    let shape = |source: &str| match first_argument_of_last_call(source).kind {
        OriginExpressionKind::TableLiteral { fields, incomplete } => {
            let fields = fields.into_iter().map(|field| {
                let OriginLiteral::String { value: key } = field.key else {
                    panic!("{:?}", field.key)
                };
                let value = match field.value.kind {
                    OriginExpressionKind::Literal { value, .. } => format!("{value:?}"),
                    OriginExpressionKind::Global { name, .. } => name.display.to_string(),
                    other => panic!("{other:?}"),
                };
                (key.display, value)
            });
            (fields.collect::<Vec<_>>(), incomplete)
        }
        other => panic!("{source}: {other:?}"),
    };
    let call = "f{name = 'eth0', up = true, on = g}";
    let (many, incomplete) = shape(&(many_constants() + call));
    assert_eq!((many.clone(), incomplete), shape(call));
    assert_eq!((many.len(), incomplete), (3, false));
}

#[test]
fn a_field_name_that_can_vary_leaves_the_table_unknown() {
    let source = many_constants() + "f{name = 'eth0', [x] = 'eth1'}";
    let kind = first_argument_of_last_call(&source).kind;
    assert!(
        !matches!(
            kind,
            OriginExpressionKind::TableLiteral {
                incomplete: false,
                ..
            }
        ),
        "{kind:?}"
    );
}
