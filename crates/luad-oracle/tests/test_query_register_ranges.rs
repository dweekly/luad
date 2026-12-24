//! `query` register filters must find every register that an instruction's reported
//! effects cover, including those inside a range.

use std::collections::BTreeSet;
use std::process::Command;

use serde_json::Value;

const FILES: [&str; 6] = [
    "lua51/closures.luac",
    "lua51/control_flow.luac",
    "lua51/tables.luac",
    "lua54/closures.luac",
    "lua54/control_flow.luac",
    "lua54/tables.luac",
];

fn run(args: &[&str]) -> Value {
    let output = Command::new(luad_oracle::luad_binary_path())
        .args(args)
        .output()
        .expect("run luad");
    assert!(output.status.success(), "{args:?}: {output:?}");
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

fn covers(effect: &Value, register: u64) -> bool {
    let number = |key: &str| effect[key].as_u64().expect("register number");
    match effect["kind"].as_str().expect("effect kind") {
        "register" => number("index") == register,
        "register-range" => (number("start")..=number("end")).contains(&register),
        "register-range-to-top" => number("start") <= register,
        _ => false,
    }
}

/// Collects the ID of every instruction in a `disasm` document.
fn instruction_ids(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(fields) => {
            if let (Some(Value::String(id)), true) = (fields.get("id"), fields.contains_key("pc")) {
                found.push(id.clone());
            }
            fields.values().for_each(|v| instruction_ids(v, found));
        }
        Value::Array(items) => items.iter().for_each(|v| instruction_ids(v, found)),
        _ => {}
    }
}

#[test]
fn register_filters_agree_with_the_reported_effects() {
    let root = luad_oracle::find_workspace_root().join("tests/fixtures/precompiled");
    let mut kinds = BTreeSet::new();
    for file in FILES {
        let path = root.join(file);
        let path = path.to_str().expect("UTF-8 path");
        let mut ids = Vec::new();
        instruction_ids(&run(&["disasm", path, "--format", "json"]), &mut ids);
        assert!(!ids.is_empty(), "{file} has no instructions");
        let explained: Vec<Value> = ids
            .iter()
            .map(|id| run(&["explain", path, id, "--format", "json"]))
            .collect();
        for (field, key) in [
            ("effect.read.register", "reads"),
            ("effect.write.register", "writes"),
        ] {
            let instructions: Vec<(String, Vec<Value>)> = ids
                .iter()
                .zip(&explained)
                .map(|(id, answer)| (id.clone(), answer[key].as_array().expect(key).clone()))
                .collect();
            for register in 0..=12 {
                for operator in ["==", "!="] {
                    let expected: BTreeSet<String> = instructions
                        .iter()
                        .filter(|(_, targets)| {
                            targets.iter().any(|t| covers(t, register)) == (operator == "==")
                        })
                        .map(|(id, _)| id.clone())
                        .collect();
                    let filter = format!("{field} {operator} {register}");
                    let answer = run(&[
                        "query", path, "--where", &filter, "--limit", "10000", "--format", "json",
                    ]);
                    let actual: BTreeSet<String> = answer["data"]["matches"]
                        .as_array()
                        .expect("matches")
                        .iter()
                        .map(|m| m["id"].as_str().expect("ID").to_string())
                        .collect();
                    assert_eq!(actual, expected, "{file}: {filter}");
                }
                kinds.extend(
                    instructions
                        .iter()
                        .flat_map(|(_, targets)| targets)
                        .filter(|t| covers(t, register))
                        .map(|t| t["kind"].as_str().expect("effect kind").to_string()),
                );
            }
        }
    }
    assert!(
        kinds.contains("register-range") && kinds.contains("register-range-to-top"),
        "the files must use both kinds of range, not only {kinds:?}"
    );
}
