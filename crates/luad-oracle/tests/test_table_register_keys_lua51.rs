//! Table fields whose key sits in a register when they are written.

use luad_analysis::origins::{CallArgumentWindow, OriginExpressionKind, OriginLiteral};

/// Field names and completeness of the table that the last call receives.
fn last_table(source: &str) -> Option<(Vec<String>, bool)> {
    let chunk = luad_oracle::compile_and_parse_lua51(source, true).expect("official compile");
    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    let call = analysis.prototypes[0].calls.last().expect("a call");
    let CallArgumentWindow::Fixed { arguments } = &call.argument_window else {
        panic!("open window");
    };
    match &arguments[0].origin.kind {
        OriginExpressionKind::TableLiteral { fields, incomplete } => {
            let names = fields.iter().map(|field| match &field.key {
                OriginLiteral::String { value } => value.display.to_string(),
                other => format!("{other:?}"),
            });
            Some((names.collect(), *incomplete))
        }
        _ => None,
    }
}

#[test]
fn a_function_with_many_constants_describes_its_tables() {
    let names: Vec<String> = (0..260).map(|i| format!("'k{i}'")).collect();
    let many = format!("local filler = {{{}}}\n", names.join(","));
    let table = "f({host = h, port = 80})";
    let expected = Some((vec!["host".to_string(), "port".to_string()], false));
    assert_eq!(last_table(table), expected);
    assert_eq!(last_table(&(many + table)), expected);
}

#[test]
fn a_write_under_an_unknown_key_drops_the_fields_before_it() {
    let table = "local k = g() local t = {a = 1, b = 2} ";
    assert_eq!(
        last_table(&format!("{table} t[k] = 3 f(t)")),
        Some((vec![], true))
    );
    assert_eq!(
        last_table(&format!("{table} t[k] = 3 t.c = 4 f(t)")),
        Some((vec!["c".to_string()], true))
    );
}
