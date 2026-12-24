//! Calls through a table field whose name sits in a register.
//!
//! `luac` loads the name into a register when the function has more than 256 constants, because
//! `GETTABLE` and `SELF` can't name a later one.

use luad_analysis::callees::{CalleeResolution, SymbolicPathBasis};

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
    for source in [
        "local k = 'execute' if x then k = 'exit' end os[k]()",
        "local k = 'execute' k = g() os[k]()",
        "for _, k in pairs(t) do os[k]() end",
        // The displayed text of this name has a backslash, so its bytes are not certain.
        "local k = 'a\\\\b' f()[k]()",
    ] {
        let last = main_calls(source).pop().unwrap();
        assert!(
            matches!(last, CalleeResolution::Unresolved { .. }),
            "{source}: {last:?}"
        );
    }
    let fixed = main_calls("local k = 'execute' if x then k = 'execute' end os[k]()");
    assert_eq!(name(&fixed[0]), "os.execute");
}
