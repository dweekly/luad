//! Closures over a local variable whose register holds another variable afterwards.

use luad_analysis::callees::{CalleeResolution, SymbolicPathBasis};

/// The name of every call in the first function inside the script.
fn names_in_closure(source: &str) -> Vec<Option<String>> {
    let chunk = luad_oracle::compile_and_parse_lua51(source, true).expect("official compile");
    let analysis = luad_analysis::analyze_chunk_callees(&chunk);
    let calls = analysis.prototypes[1].calls.iter();
    calls
        .map(|call| match &call.resolution {
            CalleeResolution::ResolvedPath {
                basis: SymbolicPathBasis::GlobalLabel,
                segments,
                ..
            } => Some(segments.join(".")),
            _ => None,
        })
        .collect()
}

#[test]
fn a_variable_keeps_its_value_when_its_register_is_used_again() {
    for source in [
        "do local run = os.execute function f() run() end end local other = 1",
        "while x do local run = os.execute function f() run() end end",
        "for i = 1, 3 do local run = os.execute function f() run() end end",
        "repeat local run = os.execute function f() run() end until run",
        "for i = 1, 3 do local run = os.execute function f() run() end if x then break end end \
         local other = 1",
    ] {
        let names = names_in_closure(source);
        assert_eq!(names, [Some("os.execute".to_string())], "{source}");
    }
}

#[test]
fn a_variable_that_changes_after_the_closure_stays_unknown() {
    for source in [
        "local run = os.execute function f() run() end run = os.exit",
        "while x do local run = os.execute function f() run() end run = os.exit end",
        "local run = os.execute while x do function f() run() end run = os.exit end",
        // The inner block ends only the capture of `inner`.
        "local run = os.execute do local inner function f() run(inner) end end run = os.exit",
        // Another closure changes the variable.
        "do local run = os.execute function f() run() end function g() run = os.exit end end",
    ] {
        assert_eq!(names_in_closure(source), [None], "{source}");
    }
}
