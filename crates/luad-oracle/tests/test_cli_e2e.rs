//! End-to-end CLI command and exit code verification test suite.

use luad_oracle::{compile_source_lua54, find_luac54};
use std::process::Command;

fn get_luad_bin() -> String {
    luad_oracle::luad_binary_path().display().to_string()
}

#[test]
fn test_cli_capabilities() {
    let luad = get_luad_bin();
    let output = Command::new(&luad)
        .arg("capabilities")
        .output()
        .expect("luad capabilities must run");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("lua5.5"));
    assert!(stdout.contains("lua5.4"));
    assert!(stdout.contains("lua5.3"));
    assert!(stdout.contains("lua5.2"));
    assert!(stdout.contains("lua5.1"));
    assert!(stdout.contains("[experimental]"));
    // LuaJIT is a separate bytecode system outside the product, so the dialect matrix
    // must not advertise it, and no dialect may sit in the planned tier.
    assert!(!stdout.contains("luajit"));
    assert!(!stdout.contains("[planned]"));

    // JSON capabilities
    let json_output = Command::new(&luad)
        .args(["capabilities", "--format", "json"])
        .output()
        .expect("luad capabilities --format json must run");
    assert_eq!(json_output.status.code(), Some(0));
    let json_val: serde_json::Value =
        serde_json::from_slice(&json_output.stdout).expect("Valid JSON");
    let supported = json_val["supported_dialects"]
        .as_array()
        .expect("supported_dialects array");
    let supp_strings: Vec<&str> = supported.iter().filter_map(|v| v.as_str()).collect();
    assert!(
        supp_strings.is_empty(),
        "supported_dialects must remain empty without promoted release evidence"
    );

    let experimental = json_val["experimental_dialects"]
        .as_array()
        .expect("experimental_dialects array");
    let exp_strings: Vec<&str> = experimental.iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(
        exp_strings,
        vec!["lua5.1", "lua5.2", "lua5.3", "lua5.4", "lua5.5"]
    );

    let planned = json_val["planned_dialects"]
        .as_array()
        .expect("planned_dialects array");
    let planned_strings: Vec<&str> = planned.iter().filter_map(|v| v.as_str()).collect();
    assert!(
        planned_strings.is_empty(),
        "no dialect occupies the planned tier, found {planned_strings:?}"
    );
}

#[test]
fn test_no_dialect_occupies_the_planned_tier() {
    // LuaJIT and Luau are separate bytecode systems outside the product. The manifest
    // must not advertise a tier for a dialect the product will never build, so this
    // reads the JSON a consumer reads rather than the library value behind it.
    let luad = get_luad_bin();
    let output = Command::new(&luad)
        .args(["capabilities", "--format", "json"])
        .output()
        .expect("luad capabilities must run");
    assert_eq!(output.status.code(), Some(0));

    let manifest: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("capabilities JSON must parse");

    let planned = manifest["planned_dialects"]
        .as_array()
        .expect("planned_dialects array");
    assert!(
        planned.is_empty(),
        "planned_dialects must be empty, found {planned:?}"
    );

    let dialects = manifest["dialects"].as_array().expect("dialects array");
    for dialect in dialects {
        let id = dialect["id"].as_str().unwrap_or_default();
        let status = dialect["status"].as_str().unwrap_or_default();
        assert_ne!(
            status, "planned",
            "dialect '{id}' occupies the planned tier"
        );
        assert!(
            !id.contains("luajit") && !id.contains("luau"),
            "manifest advertises out-of-scope dialect '{id}'"
        );
    }
}

#[test]
fn test_capabilities_readme_status_consistency() {
    let manifest = luad_core::capabilities::get_canonical_capabilities("0.1.0");
    let root = luad_oracle::find_workspace_root();
    let readme_content =
        std::fs::read_to_string(root.join("README.md")).expect("README.md must be readable");

    // Verify each dialect in manifest matches README claims
    for dialect in &manifest.dialects {
        match dialect.status {
            luad_core::capabilities::SupportTier::Experimental => {
                assert!(
                    readme_content.contains(&format!("{} |", dialect.id))
                        || readme_content.contains(&format!("{} ", dialect.id))
                        || readme_content.contains("Experimental"),
                    "README must reflect Experimental status for {}",
                    dialect.id
                );
            }
            luad_core::capabilities::SupportTier::Planned => {
                assert!(
                    readme_content.contains("Planned"),
                    "README must reflect Planned status for {}",
                    dialect.id
                );
            }
            luad_core::capabilities::SupportTier::Supported => {
                assert!(
                    readme_content.contains("Supported (Lua 5.4.8)"),
                    "README must reflect Supported status for {}",
                    dialect.id
                );
            }
        }
    }
}

#[test]
fn test_cli_schema_export() {
    let luad = get_luad_bin();
    for schema_name in &[
        "chunk",
        "diagnostic",
        "instruction",
        "cfg",
        "xrefs",
        "query",
        "diff",
    ] {
        let output = Command::new(&luad)
            .args(["schema", schema_name, "--schema-version", "1"])
            .output()
            .expect("luad schema must run");

        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let parsed: serde_json::Value =
            serde_json::from_str(&stdout).expect("Schema output must be valid JSON");
        assert!(parsed.get("$schema").is_some() || parsed.get("title").is_some());
    }

    for schema_name in ["capabilities", "export"] {
        let output = Command::new(&luad)
            .args(["schema", schema_name, "--schema-version", "2"])
            .output()
            .expect("luad schema major 2 must run");
        assert_eq!(output.status.code(), Some(0));
        let parsed: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("Schema output must be valid JSON");
        assert!(parsed.get("$schema").is_some() || parsed.get("title").is_some());
    }

    // Invalid schema version -> Exit code 2 (UsageError)
    let bad_version = Command::new(&luad)
        .args(["schema", "chunk", "--schema-version", "99"])
        .output()
        .expect("luad schema must run");
    assert_eq!(bad_version.status.code(), Some(2));
}

#[test]
fn test_cli_completions() {
    let luad = get_luad_bin();
    for shell in &["bash", "zsh", "fish"] {
        let output = Command::new(&luad)
            .args(["completions", shell])
            .output()
            .expect("luad completions must run");

        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.is_empty());
        assert!(stdout.contains("luad"));
    }
}

#[test]
fn test_cli_exit_codes_contract() {
    let luad = get_luad_bin();

    // 1. Missing file -> Exit code 3 (IoError)
    let missing = Command::new(&luad)
        .args(["inspect", "non_existent_file_12345.luac"])
        .output()
        .expect("luad inspect must run");
    assert_eq!(missing.status.code(), Some(3));

    // 2. Corrupt / invalid non-Lua file -> Exit code 4 (UnsupportedFormat)
    let temp_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(temp_file.path(), b"NOT_A_LUA_CHUNK").unwrap();
    let unsupported = Command::new(&luad)
        .args(["inspect", temp_file.path().to_str().unwrap()])
        .output()
        .expect("luad inspect must run");
    assert_eq!(unsupported.status.code(), Some(4));

    // 3. Removed compile command is an unknown-command usage error.
    let compile_run = Command::new(&luad)
        .args(["compile", temp_file.path().to_str().unwrap()])
        .output()
        .expect("luad compile must run");
    assert_eq!(compile_run.status.code(), Some(2));
    assert!(compile_run.stdout.is_empty());

    // 4. Invalid prototype selector -> Exit code 2 (UsageError)
    let raw_54 = luad_oracle::get_fixture_bytes("lua5.4", "hello", false).unwrap();
    let fixture_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(fixture_file.path(), &raw_54).unwrap();
    let bad_proto = Command::new(&luad)
        .args([
            "disasm",
            "--proto",
            "proto:0:child:9999",
            fixture_file.path().to_str().unwrap(),
        ])
        .output()
        .expect("luad disasm must run");
    assert_eq!(bad_proto.status.code(), Some(2));

    // 5. Validate on all 5 dialect fixtures
    for dialect in &["lua5.1", "lua5.2", "lua5.3", "lua5.4", "lua5.5"] {
        let fixture_raw = luad_oracle::get_fixture_bytes(dialect, "hello", false).unwrap();
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), &fixture_raw).unwrap();

        let val_run = Command::new(&luad)
            .args(["validate", f.path().to_str().unwrap()])
            .output()
            .expect("luad validate must run");
        assert_eq!(
            val_run.status.code(),
            Some(0),
            "Validate failed for dialect {dialect}"
        );
    }
}

#[test]
fn test_cli_inspect_and_disasm() {
    if find_luac54().is_none() {
        return;
    }

    let luad = get_luad_bin();
    let bytes = compile_source_lua54("local x = 10; return x * 2", false).unwrap();
    let temp_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(temp_file.path(), &bytes).unwrap();
    let path = temp_file.path().to_str().unwrap();

    // Inspect JSON
    let inspect_out = Command::new(&luad)
        .args(["inspect", "--format", "json", path])
        .output()
        .unwrap();
    assert_eq!(inspect_out.status.code(), Some(0));
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(inspect_json["schema_version"], 1);
    assert_eq!(inspect_json["data"]["dialect"], "lua5.4");
    assert_eq!(inspect_json["data"]["verdict"], "valid-for-parser");

    // Disasm Text
    let disasm_out = Command::new(&luad)
        .args(["disasm", "--effects", path])
        .output()
        .unwrap();
    assert_eq!(disasm_out.status.code(), Some(0));
    let disasm_text = String::from_utf8_lossy(&disasm_out.stdout);
    assert!(disasm_text.contains("LOADI") || disasm_text.contains("MOVE"));

    // Explain
    let explain_out = Command::new(&luad)
        .args(["explain", path, "proto:0:pc:0"])
        .output()
        .unwrap();
    assert_eq!(explain_out.status.code(), Some(0));
    let explain_text = String::from_utf8_lossy(&explain_out.stdout);
    assert!(explain_text.contains("Instruction Explanation"));

    // CFG DOT
    let cfg_out = Command::new(&luad)
        .args(["cfg", "--proto", "proto:0", "--format", "dot", path])
        .output()
        .unwrap();
    assert_eq!(cfg_out.status.code(), Some(0));
    let dot_text = String::from_utf8_lossy(&cfg_out.stdout);
    assert!(dot_text.starts_with("digraph"));

    // Query
    let query_out = Command::new(&luad)
        .args(["query", "--format", "json", path])
        .output()
        .unwrap();
    assert_eq!(query_out.status.code(), Some(0));
    let query_json: serde_json::Value = serde_json::from_slice(&query_out.stdout).unwrap();
    assert!(query_json["data"]["count"].as_u64().unwrap() > 0);
}

#[test]
fn test_unknown_subcommand_names_the_command_for_each_question() {
    let luad = get_luad_bin();
    // `decompile` is the verb a reader guesses when they have bytecode and want to read it, and
    // it is a capability this tool does not have. The failure has to distinguish that from a
    // misspelling, so it carries the intent map and says the decompiler is absent.
    let output = Command::new(&luad)
        .arg("decompile")
        .output()
        .expect("luad with an unknown subcommand must run");

    assert_eq!(
        output.status.code(),
        Some(2),
        "an unknown subcommand is a usage error"
    );
    assert!(
        output.stdout.is_empty(),
        "machine stdout must stay empty on a usage error, got {:?}",
        String::from_utf8_lossy(&output.stdout)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unrecognized subcommand 'decompile'"));
    assert!(
        stderr.contains("has no decompiler"),
        "the absent capability must be stated, not implied by omission: {stderr}"
    );
    assert!(stderr.contains("docs/examples/RECIPES.md"));
    // Each question-shaped line must name a verb that actually exists.
    for verb in [
        "luad inspect",
        "luad disasm",
        "luad callees",
        "luad origins",
        "luad callgraph",
        "luad query",
        "luad cfg",
        "luad explain",
        "luad export",
    ] {
        assert!(stderr.contains(verb), "intent map must offer {verb}");
    }

    // The same map is reachable from the route the error recommends.
    let help = Command::new(&luad)
        .arg("--help")
        .output()
        .expect("luad --help must run");
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("Which command answers which question"));
    assert!(help_text.contains("has no decompiler"));
}

#[test]
fn an_unknown_file_is_named_for_what_it_looks_like() {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("input");
    // A character of three bytes crosses the 256th byte, where the check stops reading.
    let long_text = format!("local s = '{}'", "\u{6587}".repeat(100));
    for (bytes, expected) in [
        (&b""[..], "the file is empty"),
        (b"\x1bLJ\x02\x00", "LuaJIT"),
        (b"print('hi')\n", "plain text"),
        (b"-- caf\xe9 in Latin-1\n", "plain text"),
        (long_text.as_bytes(), "plain text"),
        (b"\x7fELF\x01\x01\x01\x00\x00", "header did not match"),
        (b"\x1bXYZ", "header did not match"),
        (b"abc\xe6\x96", "header did not match"),
    ] {
        std::fs::write(&file, bytes).unwrap();
        let output = std::process::Command::new(luad_oracle::luad_binary_path())
            .arg("inspect")
            .arg(&file)
            .output()
            .unwrap();
        let message = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(4), "{message}");
        assert!(message.contains(expected), "{bytes:?}: {message}");
    }
}
