//! Argument origins must not outlive writes made through a closure or a shared table.
//!
//! Each program was run under the reference VM to confirm the value named in its comment.

use luad_analysis::origins::{
    analyze_chunk_origins, CallArgumentWindow, OriginExpression, OriginExpressionKind,
    OriginLiteral,
};
use luad_analysis::{analyze_chunk_callees, CalleeResolution};
use luad_oracle::compile_and_parse_lua51;

/// Origin of the first argument of the last call in the main function.
fn last_argument(source: &str) -> OriginExpression {
    let chunk = compile_and_parse_lua51(source, false).expect("official Lua 5.1 compile");
    let analysis = analyze_chunk_origins(&chunk);
    let call = analysis.prototypes[0].calls.last().expect("a call");
    match &call.argument_window {
        CallArgumentWindow::Fixed { arguments } => arguments[0].origin.clone(),
        CallArgumentWindow::Open { .. } => panic!("fixed argument window expected"),
    }
}

#[test]
fn a_local_written_by_a_called_closure_loses_its_literal() {
    for source in [
        // Passes 5.
        "local x = 1; local function set() x = 5 end; set(); sink(x)",
        // The write is two closures deep.
        "local x = 1; local function set() return function() x = 5 end end; set()(); sink(x)",
        // The closure escapes, so any call may run it.
        "local x = 1; g = function() x = 5 end; other(); sink(x)",
        // A generic for calls its iterator.
        "local x = 1; for _ in function() x = x + 1; if x < 5 then return x end end do end; sink(x)",
    ] {
        let origin = last_argument(source);
        assert!(
            luad_analysis::origins::has_unknown(&origin),
            "{source}: {origin:?}"
        );
    }
}

#[test]
fn a_captured_local_keeps_its_literal_when_nothing_can_write_it() {
    for source in [
        // The closure only reads.
        "local x = 1; local function get() return x end; get(); sink(x)",
        // The closure exists but nothing has run since the assignment.
        "local x = 1; local function set() x = 5 end; set(); x = 2; sink(x)",
        // CLOSE ends the sharing, and the register is reused.
        "do local x = 1; local function set() x = 5 end; set() end; local y = 2; other(); sink(y)",
    ] {
        let origin = last_argument(source);
        assert!(
            matches!(origin.kind, OriginExpressionKind::Literal { .. }),
            "{source}: {origin:?}"
        );
    }
}

#[test]
fn a_local_function_replaced_by_a_closure_is_not_a_resolved_callee() {
    let source = "local f = function() end; local function swap() f = other end; swap(); f()";
    let chunk = compile_and_parse_lua51(source, false).expect("official Lua 5.1 compile");
    let calls = analyze_chunk_callees(&chunk).prototypes[0].calls.clone();
    assert_eq!(calls.len(), 2);
    assert!(matches!(
        calls[0].resolution,
        CalleeResolution::ResolvedPrototype { .. }
    ));
    assert!(
        matches!(calls[1].resolution, CalleeResolution::Unresolved { .. }),
        "{:?}",
        calls[1].resolution
    );
}

#[test]
fn a_table_field_is_not_a_fact_once_another_holder_may_have_written_it() {
    for source in [
        // A method receives the table as its receiver.
        "local t = {}; t.x = 1; t:clear(); sink(t)",
        // A closure captured the table.
        "local t = {}; t.x = 1; local function f() t.x = 2 end; f(); sink(t)",
        // A global holds the table while an unrelated function runs.
        "local t = {}; g = t; t.x = 1; other(); sink(t)",
        // The write goes through a second reference.
        "local t = {}; t.x = 1; local o = {}; o.t = t; o.t.x = 2; sink(t)",
        // An array holds the table while a function that got the array runs.
        "local t = {x = 1}; local o = {t}; f(o); sink(t)",
        // The key may be any of them.
        "local t = {x = 1}; t[k] = 2; sink(t)",
        // The table is reachable through its own field.
        "local t = {x = 1}; t.me = t; t.me.x = 2; sink(t)",
    ] {
        let origin = last_argument(source);
        assert!(
            matches!(origin.kind, OriginExpressionKind::Unknown { .. }),
            "{source}: {origin:?}"
        );
    }
}

/// The value of field `name` of the table passed to the last call.
fn last_table_field(source: &str, name: &str) -> OriginExpression {
    let origin = last_argument(source);
    let OriginExpressionKind::TableLiteral { fields, .. } = origin.kind else {
        panic!("{source}: {origin:?}");
    };
    let field = fields.into_iter().find(
        |field| matches!(&field.key, OriginLiteral::String { value } if value.raw_bytes[..] == *name.as_bytes()),
    );
    field.expect("the field").value
}

#[test]
fn a_nested_table_is_not_a_fact_once_something_may_have_changed_it() {
    for source in [
        // A global holds the inner table while a function runs.
        "local i = {'old'}; g = i; sink({k = i, b = f()})",
        // The inner table is written through its own local.
        "local i = {'old'}; local t = {k = i}; i[1] = 'new'; sink(t)",
        // It is read back from the field and written.
        "local t = {k = {'old'}}; t.k[1] = 'new'; sink(t)",
        // It is read back, and a call may run anything that holds it.
        "local t = {k = {'old'}}; g = t.k; f(); sink(t)",
    ] {
        let value = last_table_field(source, "k");
        assert!(
            matches!(value.kind, OriginExpressionKind::Unknown { .. }),
            "{source}: {value:?}"
        );
    }
}

#[test]
fn a_nested_table_built_in_place_survives_unrelated_calls_and_writes() {
    for source in [
        "sink({k = {'x'}, b = f()})",
        "local t = {k = {'x'}}; f(); sink(t)",
        "local t = {k = {'x'}}; g.y = 1; t.z = 2; sink(t)",
    ] {
        let value = last_table_field(source, "k");
        assert!(
            matches!(value.kind, OriginExpressionKind::Table { .. }),
            "{source}: {value:?}"
        );
    }
}
