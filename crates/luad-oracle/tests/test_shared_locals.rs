//! Calls through a local variable that a closure shares with the function around it: one that is
//! declared first and given its function later, or one whose register another variable had.

use luad_analysis::callees::CalleeResolution;
use luad_analysis::origins::{CallArgumentWindow, OriginExpressionKind};
use luad_core::model::Chunk;

fn both(source: &str) -> [Chunk; 2] {
    [
        luad_oracle::compile_and_parse_lua51(source, false).expect("official 5.1 compile"),
        luad_oracle::compile_and_parse_lua54(source, false).expect("official 5.4 compile"),
    ]
}

/// The targets of the calls in the function at `path`, on both Lua versions.
fn targets(source: &str, path: &str) -> Vec<String> {
    let [old, new] = both(source).map(|chunk| {
        luad_analysis::analyze_chunk_callees(&chunk)
            .prototypes
            .iter()
            .flat_map(|proto| &proto.calls)
            .filter(|call| call.proto_path.to_string() == path)
            .map(|call| match &call.resolution {
                CalleeResolution::ResolvedPath { segments, .. } => segments.join("."),
                CalleeResolution::ResolvedPrototype { prototype, .. } => prototype.to_string(),
                CalleeResolution::LookupLabel { .. } => "lookup".to_string(),
                CalleeResolution::Unresolved { reason } => format!("{reason:?}"),
            })
            .collect::<Vec<_>>()
    });
    assert_eq!(old, new, "Lua 5.1 and 5.4 differ on {source}");
    old
}

#[test]
fn a_local_declared_before_its_function_is_named() {
    let two = "local even, odd
        function even(n) return odd(n) end
        function odd(n) return even(n) end";
    assert_eq!(targets(two, "0/0"), ["0/1"]);
    assert_eq!(targets(two, "0/1"), ["0/0"]);

    let explicit = "local x = 1; local run = nil
        KEEP = function() run() end
        run = os.execute";
    assert_eq!(targets(explicit, "0/0"), ["os.execute"]);

    let again = "local run = os.execute; KEEP = function() run() end; run = os.execute";
    assert_eq!(targets(again, "0/0"), ["os.execute"]);

    let nested = "local run
        KEEP = function() return function() run() end end
        run = os.execute";
    assert_eq!(targets(nested, "0/0/0"), ["os.execute"]);
}

#[test]
fn a_recursive_local_function_names_itself() {
    for source in [
        "local function walk(t) walk(t.next); KEEP(walk) end",
        "local walk; walk = function(t) walk(t.next); KEEP(walk) end",
        "local walk = print; walk = function(t) walk(t.next); KEEP(walk) end",
        "for i = 1, 2 do local walk; walk = function(t) walk(t.next); KEEP(walk) end end",
    ] {
        for kept in kept(source) {
            assert!(
                matches!(&kept, OriginExpressionKind::Prototype { prototype }
                    if prototype.to_string() == "0/0"),
                "{source}: {kept:?}"
            );
        }
    }
    for source in [
        "local walk; walk = function(t) walk(t.next); KEEP(walk) end; walk = print",
        "local walk; SET = function(g) walk = g end
         walk = function(t) walk(t.next); KEEP(walk) end",
        "local walk; walk = function(t) walk(t.next); KEEP(walk); walk = nil end",
    ] {
        for kept in kept(source) {
            assert!(
                matches!(&kept, OriginExpressionKind::Unknown { .. }),
                "{source}: {kept:?}"
            );
        }
    }
    let source = "local function walk(t) walk(t.next); KEEP(walk) end";
    assert_eq!(targets(source, "0/0"), ["0/0", "KEEP"]);
}

/// The argument of the call to `KEEP`, on both Lua versions.
fn kept(source: &str) -> [OriginExpressionKind; 2] {
    both(source).map(|chunk| {
        let origins = luad_analysis::analyze_chunk_origins(&chunk);
        let calls = &origins.prototypes.last().expect("a function").calls;
        let kept = &calls[1].argument_window;
        let CallArgumentWindow::Fixed { arguments, .. } = kept else {
            panic!("{kept:?}");
        };
        arguments[0].origin.kind.clone()
    })
}

#[test]
fn a_constant_that_is_stored_twice_is_one_value() {
    // Lua 5.4 forgets where a string is stored when a function inside uses the string too.
    let source = "local v
        if G then v = P .. '/timer'; KEEP(function() return '/timer' end)
        else v = P .. '/timer' end
        sink(v)";
    let chunk = luad_oracle::compile_and_parse_lua54(source, false).expect("5.4 compile");
    let shown = format!("{:?}", chunk.main_proto.constants);
    assert_eq!(shown.matches("\"/timer\"").count(), 2, "{shown}");
    let origins = luad_analysis::analyze_chunk_origins(&chunk);
    let sink = &origins.prototypes[0].calls[1].argument_window;
    let CallArgumentWindow::Fixed { arguments, .. } = sink else {
        panic!("{sink:?}");
    };
    let value = &arguments[0].origin.kind;
    assert!(
        matches!(value, OriginExpressionKind::Concat { .. }),
        "{value:?}"
    );
}

#[test]
fn a_local_with_two_functions_stays_unknown() {
    for (source, path) in [
        ("local f = print; KEEP = function() f() end; f = os.execute", "0/0"),
        ("local f; KEEP = function() f() end; f = print; f = os.execute", "0/0"),
        ("local f; KEEP = function() f() end; if G then f = print else f = os.execute end", "0/0"),
        ("local function f() f() end f = print", "0/0"),
        ("local f = print; KEEP = function() f() end; SET = function(g) f = g end", "0/0"),
        ("local f = print; SET = function(g) f = g end; KEEP = function() f() end", "0/1"),
        ("local f = print; SET = function() return function(g) f = g end end; KEEP = function() f() end", "0/1"),
        ("for i = 1, 2 do local f = print; KEEP = function() f() end; f = os.execute end", "0/0"),
    ] {
        assert_eq!(targets(source, path), ["MutableCapture"], "{source}");
    }
}

#[test]
fn a_variable_in_the_same_register_does_not_matter() {
    let source = "do local run = os.execute; KEEP = function() run() end end
        do local other = 1; SET = function() other = 2 end end
        do local run = io.popen; KEEP = function() run() end end";
    assert_eq!(targets(source, "0/0"), ["os.execute"]);
    assert_eq!(targets(source, "0/2"), ["io.popen"]);
}

#[test]
fn nil_or_a_boolean_is_not_an_alternative_to_a_function() {
    assert_eq!(
        targets("local f; if G then f = os.execute end; f()", "0"),
        ["os.execute"]
    );
    let source = "local f = false; if G then f = os end; f.execute()";
    assert_eq!(targets(source, "0"), ["os.execute"]);
    let two = "local f; if G then f = print elseif H then f = os.execute end; f()";
    assert_eq!(targets(two, "0"), ["ControlFlowConflict"]);
    // A parameter can hold anything, so it is one.
    let parameter = "function F(f) if G then f = os.execute end; f() end";
    assert_eq!(targets(parameter, "0/0"), ["ControlFlowConflict"]);
}
