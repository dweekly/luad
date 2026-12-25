//! Calls of a function that another call returned.

use luad_analysis::callees::{CalleeResolution, CalleeUnresolvedReason};

fn unresolved(source: &str, prototype: usize) -> Vec<Option<CalleeUnresolvedReason>> {
    let chunk = luad_oracle::compile_and_parse_lua51(source, true).expect("official compile");
    let analysis = luad_analysis::analyze_chunk_callees(&chunk);
    let calls = analysis.prototypes[prototype].calls.iter();
    calls
        .map(|call| match call.resolution {
            CalleeResolution::Unresolved { reason } => Some(reason),
            _ => None,
        })
        .collect()
}

#[test]
fn a_called_result_is_reported_as_one() {
    let result = Some(CalleeUnresolvedReason::CallResult);
    assert_eq!(unresolved("f()(2)", 0), [None, result]);
    assert_eq!(unresolved("local a, b = f() b()", 0), [None, result]);
    let captured = "local log = f() function g() log('x') end";
    assert_eq!(unresolved(captured, 1), [result]);
}

#[test]
fn a_called_loop_variable_is_not_a_call_result() {
    let source = "for _, f in pairs(t) do f() end";
    let overwritten = Some(CalleeUnresolvedReason::Overwritten);
    assert_eq!(unresolved(source, 0), [None, overwritten]);
}
