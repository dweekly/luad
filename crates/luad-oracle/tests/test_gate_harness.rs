//! Gate R1: Proof harness and gate execution verification tests.
//!
//! Verifies the shared gate harness and its required adversarial probes.

use luad_oracle::find_workspace_root;
use luad_oracle::gate_runner::{
    assemble_release_manifest, execute_gate_spec, verify_gate_result, verify_release_manifest,
    CompilerHashRequirement, CompilerHashSet, CompilerReproduction, FixtureRequirement, GateResult,
    GateRunnerError, GateSpec,
};
use std::collections::BTreeMap;
use std::fs;
use tempfile::NamedTempFile;

fn mock_valid_spec(gate_id: &str) -> GateSpec {
    GateSpec {
        schema_version: 1,
        gate_id: gate_id.to_string(),
        command_argv: vec!["cargo".to_string(), "test".to_string()],
        expected_tests: vec!["test_sample".to_string()],
        required_compiler_version: None,
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    }
}

fn mock_valid_result(gate_id: &str) -> GateResult {
    let spec = mock_valid_spec(gate_id);
    GateResult {
        schema_version: 1,
        gate_id: gate_id.to_string(),
        spec_hash: spec.compute_hash(),
        command_argv: spec.command_argv,
        exit_code: 0,
        success: true,
        enumerated_tests: vec!["test_sample".to_string()],
        passed_count: 1,
        failed_count: 0,
        ignored_count: 0,
        missing_expected_tests: vec![],
        git_commit: "feedface00000000000000000000000000000000".to_string(),
        dirty: false,
        compiler_path: None,
        compiler_version: None,
        compiler_sha256: None,
        profile: None,
        compiler_reproductions: vec![],
        fixture_hashes: vec![],
        platform: "macos".to_string(),
        arch: "aarch64".to_string(),
        start_timestamp: "2026-08-22T12:00:00Z".to_string(),
        end_timestamp: "2026-08-22T12:00:01Z".to_string(),
        stdout_sha256: "abc".to_string(),
        stderr_sha256: "def".to_string(),
    }
}

#[test]
fn test_probe_1_zero_tests_executed_rejected() {
    let root = find_workspace_root();
    let tmp = NamedTempFile::new().unwrap();
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        command_argv: vec!["echo".to_string(), "success".to_string()],
        expected_tests: vec![],
        required_compiler_version: None,
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    let res = execute_gate_spec(&spec, tmp.path(), &root, None);
    assert!(
        matches!(
            res,
            Err(GateRunnerError::UntrustedRunner(..)) | Err(GateRunnerError::ZeroTestsExecuted(..))
        ),
        "Echo command must be rejected by trusted runner adapter: got {res:?}"
    );
}

#[test]
fn test_probe_2_nonexistent_test_filter_rejected() {
    let root = find_workspace_root();
    let tmp = NamedTempFile::new().unwrap();
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        command_argv: vec![
            "cargo".to_string(),
            "test".to_string(),
            "-p".to_string(),
            "luad-core".to_string(),
            "--".to_string(),
            "nonexistent_test_filter_xyz_12345".to_string(),
        ],
        expected_tests: vec!["expected_test_name".to_string()],
        required_compiler_version: None,
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    let res = execute_gate_spec(&spec, tmp.path(), &root, None);
    assert!(res.is_err(), "Nonexistent test filter must fail execution");
}

#[test]
fn test_probe_3_ignored_test_rejected() {
    let spec = mock_valid_spec("probe-3-ignored");
    let mut fake_res = mock_valid_result("probe-3-ignored");
    fake_res.ignored_count = 1;
    fake_res.spec_hash = spec.compute_hash();
    fake_res.success = false;
    let res = verify_gate_result(&fake_res, &spec, None, false);
    match res {
        Err(GateRunnerError::SkippedTests(skipped, id)) => {
            assert_eq!(skipped, 1);
            assert_eq!(id, "probe-3-ignored");
        }
        other => panic!("Expected SkippedTests error, got {other:?}"),
    }
}

#[test]
fn test_probe_4_stale_git_commit_rejected() {
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        command_argv: vec!["cargo".to_string(), "test".to_string()],
        expected_tests: vec!["test_one".to_string()],
        required_compiler_version: None,
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    let result = GateResult {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        spec_hash: spec.compute_hash(),
        command_argv: spec.command_argv.clone(),
        exit_code: 0,
        success: true,
        enumerated_tests: vec!["test_one".to_string()],
        passed_count: 1,
        failed_count: 0,
        ignored_count: 0,
        missing_expected_tests: vec![],
        git_commit: "1111111111111111111111111111111111111111".to_string(),
        dirty: false,
        compiler_path: None,
        compiler_version: None,
        compiler_sha256: None,
        profile: None,
        compiler_reproductions: vec![],
        fixture_hashes: vec![],
        platform: "macos".to_string(),
        arch: "arm64".to_string(),
        start_timestamp: "0".to_string(),
        end_timestamp: "1".to_string(),
        stdout_sha256: "abc".to_string(),
        stderr_sha256: "def".to_string(),
    };

    let verified = verify_gate_result(
        &result,
        &spec,
        Some("2222222222222222222222222222222222222222"),
        false,
    );
    match verified {
        Err(GateRunnerError::StaleRevision { expected, actual }) => {
            assert_eq!(expected, "2222222222222222222222222222222222222222");
            assert_eq!(actual, "1111111111111111111111111111111111111111");
        }
        other => panic!("Expected StaleRevision error, got {other:?}"),
    }
}

#[test]
fn test_probe_5_dirty_result_rejected_for_promotion() {
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        command_argv: vec!["cargo".to_string(), "test".to_string()],
        expected_tests: vec!["test_one".to_string()],
        required_compiler_version: None,
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    let dirty_result = GateResult {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        spec_hash: spec.compute_hash(),
        command_argv: spec.command_argv.clone(),
        exit_code: 0,
        success: true,
        enumerated_tests: vec!["test_one".to_string()],
        passed_count: 1,
        failed_count: 0,
        ignored_count: 0,
        missing_expected_tests: vec![],
        git_commit: "1111111111111111111111111111111111111111".to_string(),
        dirty: true,
        compiler_path: None,
        compiler_version: None,
        compiler_sha256: None,
        profile: None,
        compiler_reproductions: vec![],
        fixture_hashes: vec![],
        platform: "macos".to_string(),
        arch: "arm64".to_string(),
        start_timestamp: "0".to_string(),
        end_timestamp: "1".to_string(),
        stdout_sha256: "abc".to_string(),
        stderr_sha256: "def".to_string(),
    };

    let verified = verify_gate_result(
        &dirty_result,
        &spec,
        Some("1111111111111111111111111111111111111111"),
        true, // require_clean = true
    );
    assert_eq!(
        verified.unwrap_err(),
        GateRunnerError::DirtyPromotionArtifact
    );
}

#[test]
fn test_probe_6_wrong_compiler_binary_sha256_rejected() {
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        command_argv: vec!["cargo".to_string(), "test".to_string()],
        expected_tests: vec!["test_one".to_string()],
        required_compiler_version: Some("Lua 5.4.8".to_string()),
        required_compiler_sha256: Some(CompilerHashRequirement::Single(
            "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        )),
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    let result = GateResult {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        spec_hash: spec.compute_hash(),
        command_argv: spec.command_argv.clone(),
        exit_code: 0,
        success: true,
        enumerated_tests: vec!["test_one".to_string()],
        passed_count: 1,
        failed_count: 0,
        ignored_count: 0,
        missing_expected_tests: vec![],
        git_commit: "1111".to_string(),
        dirty: false,
        compiler_path: Some("/usr/bin/luac".to_string()),
        compiler_version: Some("Lua 5.4.8".to_string()),
        compiler_sha256: Some(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string(),
        ),
        profile: None,
        compiler_reproductions: vec![],
        fixture_hashes: vec![],

        platform: "macos".to_string(),
        arch: "arm64".to_string(),
        start_timestamp: "0".to_string(),
        end_timestamp: "1".to_string(),
        stdout_sha256: "abc".to_string(),
        stderr_sha256: "def".to_string(),
    };

    let verified = verify_gate_result(&result, &spec, None, false);
    match verified {
        Err(GateRunnerError::WrongCompilerBinary { expected, actual }) => {
            assert_eq!(
                expected,
                "0000000000000000000000000000000000000000000000000000000000000000"
            );
            assert_eq!(
                actual,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            );
        }
        other => panic!("Expected WrongCompilerBinary error, got {other:?}"),
    }
}

#[test]
fn test_platform_compiler_hash_contract_is_recorded_and_fail_closed() {
    let mut spec = mock_valid_spec("platform-compiler-hash");
    spec.schema_version = 2;
    spec.required_compiler_version = Some("Lua 5.1.5".to_string());
    spec.required_compiler_sha256 = Some(CompilerHashRequirement::ByPlatform(BTreeMap::from([(
        "macos-aarch64".to_string(),
        CompilerHashSet::AnyOf(vec![
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        ]),
    )])));

    let mut result = mock_valid_result("platform-compiler-hash");
    result.spec_hash = spec.compute_hash();
    result.compiler_version = Some("Lua 5.1.5".to_string());
    result.compiler_sha256 =
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
    result.platform = "macos".to_string();
    result.arch = "aarch64".to_string();
    verify_gate_result(&result, &spec, None, false).expect("recorded platform member accepted");

    let mut alternate = result.clone();
    alternate.compiler_sha256 =
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
    verify_gate_result(&alternate, &spec, None, false)
        .expect("alternate recorded platform member accepted");

    let mut wrong_hash = result.clone();
    wrong_hash.compiler_sha256 =
        Some("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string());
    assert!(matches!(
        verify_gate_result(&wrong_hash, &spec, None, false),
        Err(GateRunnerError::WrongCompilerBinary { .. })
    ));

    let mut unlisted = result.clone();
    unlisted.platform = "linux".to_string();
    unlisted.arch = "x86_64".to_string();
    assert_eq!(
        verify_gate_result(&unlisted, &spec, None, false).unwrap_err(),
        GateRunnerError::CompilerHashUnpinned {
            platform: "linux".to_string(),
            arch: "x86_64".to_string(),
        }
    );

    let mut missing_hash = result;
    missing_hash.compiler_sha256 = None;
    assert!(matches!(
        verify_gate_result(&missing_hash, &spec, None, false),
        Err(GateRunnerError::CompilerMissing(_))
    ));
}

#[test]
fn test_platform_compiler_hash_contract_rejects_schema_substitution_and_missing_compiler() {
    let root = find_workspace_root();
    let tmp = NamedTempFile::new().unwrap();
    let map = CompilerHashRequirement::ByPlatform(BTreeMap::from([(
        format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        CompilerHashSet::One(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        ),
    )]));

    let mut version_one = mock_valid_spec("platform-map-v1");
    version_one.required_compiler_sha256 = Some(map.clone());
    let result = mock_valid_result("platform-map-v1");
    assert!(matches!(
        verify_gate_result(&result, &version_one, None, false),
        Err(GateRunnerError::TamperDetected(_, _))
    ));

    let mut version_two_scalar = mock_valid_spec("platform-scalar-v2");
    version_two_scalar.schema_version = 2;
    version_two_scalar.required_compiler_sha256 = Some(CompilerHashRequirement::Single(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
    ));
    let result = mock_valid_result("platform-scalar-v2");
    assert!(matches!(
        verify_gate_result(&result, &version_two_scalar, None, false),
        Err(GateRunnerError::TamperDetected(_, _))
    ));

    let mut missing_compiler = mock_valid_spec("platform-missing-compiler");
    missing_compiler.schema_version = 2;
    missing_compiler.required_compiler_sha256 = Some(map);
    assert!(matches!(
        execute_gate_spec(&missing_compiler, tmp.path(), &root, None),
        Err(GateRunnerError::CompilerMissing(_))
    ));

    let mut empty_allowlist = mock_valid_spec("platform-empty-allowlist");
    empty_allowlist.schema_version = 2;
    empty_allowlist.required_compiler_sha256 =
        Some(CompilerHashRequirement::ByPlatform(BTreeMap::from([(
            format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            CompilerHashSet::AnyOf(vec![]),
        )])));
    assert!(matches!(
        verify_gate_result(
            &mock_valid_result("platform-empty-allowlist"),
            &empty_allowlist,
            None,
            false
        ),
        Err(GateRunnerError::TamperDetected(_, _))
    ));
}

#[test]
fn test_version_one_gate_spec_hash_remains_stable() {
    let spec = mock_valid_spec("stable-v1");
    assert_eq!(
        spec.compute_hash(),
        "ff9f5d0c320bf45c9e5451eb4a95aa86c35ba739996b0a4dbf120915ea5d7617"
    );
}

/// The ten reference compilations a version-3 spec pins for one stock dialect, read
/// from the committed fixture files rather than from the spec under test.
fn committed_reproductions(dialect: &str) -> Vec<CompilerReproduction> {
    let root = find_workspace_root();
    let digest = |path: &str| sha256_hex(&fs::read(root.join(path)).expect("read fixture"));
    let mut out = Vec::new();
    for name in ["hello", "control_flow", "closures", "tables", "numerics"] {
        for strip in [false, true] {
            let source = format!("tests/fixtures/{name}.lua");
            let suffix = if strip { "_stripped" } else { "" };
            let output = format!("tests/fixtures/precompiled/{dialect}/{name}{suffix}.luac");
            out.push(CompilerReproduction {
                source_sha256: digest(&source),
                source,
                strip,
                output_sha256: digest(&output),
            });
        }
    }
    out
}

/// The OpenWrt LNUM32 authority compiler's references: its own frozen source, compiled
/// with and without debug information.
fn lnum32_reproductions() -> Vec<CompilerReproduction> {
    let root = find_workspace_root();
    let dir = "tests/fixtures/authority/lua51-openwrt-lnum32";
    let digest = |path: &str| sha256_hex(&fs::read(root.join(path)).expect("read fixture"));
    let source = format!("{dir}/authority_lnum32.lua");
    [false, true]
        .into_iter()
        .map(|strip| CompilerReproduction {
            source: source.clone(),
            source_sha256: digest(&source),
            strip,
            output_sha256: digest(&format!(
                "{dir}/authority_lnum32{}.luac",
                if strip { "_stripped" } else { "" }
            )),
        })
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

fn reproduction_spec(gate_id: &str, version: &str, dialect: &str) -> GateSpec {
    let mut spec = mock_valid_spec(gate_id);
    spec.schema_version = 3;
    // An untrusted runner is refused only after every compiler check has passed, so
    // reaching that refusal proves the reproductions were accepted.
    spec.command_argv = vec!["printf".to_string(), "ok".to_string()];
    spec.required_compiler_version = Some(version.to_string());
    spec.required_compiler_reproductions = committed_reproductions(dialect);
    spec
}

#[test]
fn test_compiler_reproduction_accepts_official_compilers_by_output() {
    let root = find_workspace_root();
    let tmp = NamedTempFile::new().unwrap();
    for (version, dialect, compiler) in [
        ("Lua 5.1.5", "lua51", luad_oracle::require_luac51()),
        ("Lua 5.4.8", "lua54", luad_oracle::require_luac54()),
    ] {
        let spec = reproduction_spec("reproduction-accepted", version, dialect);
        match execute_gate_spec(&spec, tmp.path(), &root, Some(&compiler)) {
            Err(GateRunnerError::UntrustedRunner(_)) => {}
            other => panic!("{version}: expected reproductions to pass, got {other:?}"),
        }
    }
}

#[test]
fn test_compiler_reproduction_rejects_wrong_output_and_source() {
    let root = find_workspace_root();
    let tmp = NamedTempFile::new().unwrap();
    let compiler = luad_oracle::require_luac51();

    let mut wrong_output = reproduction_spec("reproduction-output", "Lua 5.1.5", "lua51");
    wrong_output.required_compiler_reproductions[3].output_sha256 = "0".repeat(64);
    match execute_gate_spec(&wrong_output, tmp.path(), &root, Some(&compiler)) {
        Err(GateRunnerError::CompilerReproductionMismatch {
            source_path, strip, ..
        }) => {
            assert_eq!(source_path, "tests/fixtures/control_flow.lua");
            assert!(strip);
        }
        other => panic!("expected CompilerReproductionMismatch, got {other:?}"),
    }

    // The 5.4 references cannot be reproduced by a 5.1 compiler that passes the banner
    // check only because the spec under test names 5.1.
    let mut cross_dialect = reproduction_spec("reproduction-dialect", "Lua 5.1.5", "lua54");
    cross_dialect.required_compiler_reproductions.truncate(1);
    assert!(matches!(
        execute_gate_spec(&cross_dialect, tmp.path(), &root, Some(&compiler)),
        Err(GateRunnerError::CompilerReproductionMismatch { .. })
    ));

    let mut wrong_source = reproduction_spec("reproduction-source", "Lua 5.1.5", "lua51");
    wrong_source.required_compiler_reproductions[0].source_sha256 = "0".repeat(64);
    assert!(matches!(
        execute_gate_spec(&wrong_source, tmp.path(), &root, Some(&compiler)),
        Err(GateRunnerError::FixtureCorrupted { .. })
    ));
}

#[test]
fn test_compiler_reproduction_rejects_impostor_with_correct_banner() {
    use std::os::unix::fs::PermissionsExt;
    let root = find_workspace_root();
    let tmp = NamedTempFile::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let real = luad_oracle::require_luac51();
    let banner = String::from_utf8(
        std::process::Command::new(&real)
            .arg("-v")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();

    // Reports the pinned banner and delegates to the real compiler, then changes one
    // byte of the chunk it wrote: the shape a patched compiler would have.
    let wrapper = |tamper: &str| {
        format!(
            r#"#!/bin/sh
if [ "$1" = -v ]; then printf '%s\n' '{banner}'; exit 0; fi
'{real}' "$@" || exit 1
o=; prev=
for a in "$@"; do [ "$prev" = -o ] && o=$a; prev=$a; done
{tamper}
"#,
            banner = banner.trim(),
            real = real.display(),
        )
    };
    let impostor = dir.path().join("luac");
    fs::write(
        &impostor,
        wrapper(r#"printf '\377' | dd of="$o" bs=1 seek=40 conv=notrunc 2>/dev/null"#),
    )
    .unwrap();
    fs::set_permissions(&impostor, fs::Permissions::from_mode(0o755)).unwrap();
    wait_until_runnable(&impostor);

    let spec = reproduction_spec("reproduction-impostor", "Lua 5.1.5", "lua51");
    let outcome = execute_gate_spec(&spec, tmp.path(), &root, Some(&impostor));
    assert!(
        matches!(
            outcome,
            Err(GateRunnerError::CompilerReproductionMismatch { .. })
        ),
        "{outcome:?}"
    );

    // Control: the same wrapper without the byte change is accepted, so the refusal
    // above comes from the output, not from the wrapper being a different executable.
    let faithful = dir.path().join("luac-faithful");
    fs::write(&faithful, wrapper(":")).unwrap();
    fs::set_permissions(&faithful, fs::Permissions::from_mode(0o755)).unwrap();
    wait_until_runnable(&faithful);
    let outcome = execute_gate_spec(&spec, tmp.path(), &root, Some(&faithful));
    assert!(
        matches!(outcome, Err(GateRunnerError::UntrustedRunner(_))),
        "{outcome:?}"
    );
}

/// Wait out Linux's ETXTBSY race on a script this process just wrote.
///
/// Another test thread can fork while the script's write descriptor is open; until that
/// child execs, the inherited descriptor makes exec of the script fail with "Text file
/// busy". Running it here until it starts keeps that race out of the gate under test.
fn wait_until_runnable(path: &std::path::Path) {
    for _ in 0..200 {
        match std::process::Command::new(path).arg("-v").output() {
            Ok(_) => return,
            Err(e) if e.raw_os_error() == Some(26) => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => panic!("cannot run {path:?}: {e}"),
        }
    }
    panic!("{path:?} stayed busy");
}

#[test]
fn test_compiler_reproduction_contract_rejects_schema_substitution() {
    let reproductions = committed_reproductions("lua51");
    let result = mock_valid_result("reproduction-schema");

    let mut with_hash = reproduction_spec("reproduction-schema", "Lua 5.1.5", "lua51");
    with_hash.required_compiler_sha256 = Some(CompilerHashRequirement::Single("a".repeat(64)));
    let mut without_version = reproduction_spec("reproduction-schema", "Lua 5.1.5", "lua51");
    without_version.required_compiler_version = None;
    let mut empty = reproduction_spec("reproduction-schema", "Lua 5.1.5", "lua51");
    empty.required_compiler_reproductions.clear();
    let mut version_two = mock_valid_spec("reproduction-schema");
    version_two.schema_version = 2;
    version_two.required_compiler_sha256 =
        Some(CompilerHashRequirement::ByPlatform(BTreeMap::from([(
            "macos-aarch64".to_string(),
            CompilerHashSet::One("a".repeat(64)),
        )])));
    version_two.required_compiler_reproductions = reproductions.clone();
    let mut version_one = mock_valid_spec("reproduction-schema");
    version_one.required_compiler_reproductions = reproductions;
    let mut escaping = reproduction_spec("reproduction-schema", "Lua 5.1.5", "lua51");
    escaping.required_compiler_reproductions[0].source = "../outside.lua".to_string();
    let mut absolute = reproduction_spec("reproduction-schema", "Lua 5.1.5", "lua51");
    absolute.required_compiler_reproductions[0].source = "/etc/hosts".to_string();

    for (label, spec) in [
        ("v3 with executable hash", with_hash),
        ("v3 without version", without_version),
        ("v3 without reproductions", empty),
        ("v2 with reproductions", version_two),
        ("v1 with reproductions", version_one),
        ("source outside the workspace", escaping),
        ("absolute source", absolute),
    ] {
        match verify_gate_result(&result, &spec, None, false) {
            Err(GateRunnerError::TamperDetected(_, message)) => {
                assert!(
                    message.contains("compiler identity contract"),
                    "{label}: {message}"
                );
            }
            other => panic!("{label}: expected schema refusal, got {other:?}"),
        }
    }
}

#[test]
fn test_compiler_reproduction_is_verified_from_the_recorded_result() {
    let spec = reproduction_spec("reproduction-record", "Lua 5.1.5", "lua51");
    let mut result = mock_valid_result("reproduction-record");
    result.spec_hash = spec.compute_hash();
    result.command_argv = spec.command_argv.clone();
    result.compiler_version = Some("Lua 5.1.5  Copyright (C) 1994-2012 Lua.org, PUC-Rio".into());
    result.compiler_reproductions = spec.required_compiler_reproductions.clone();
    verify_gate_result(&result, &spec, None, false).expect("recorded reproductions accepted");

    let mut missing = result.clone();
    missing.compiler_reproductions.pop();
    match verify_gate_result(&missing, &spec, None, false) {
        Err(GateRunnerError::TamperDetected(_, message)) => {
            assert!(message.contains("compiler reproductions"), "{message}");
        }
        other => panic!("expected reproduction count refusal, got {other:?}"),
    }

    let mut changed = result.clone();
    changed.compiler_reproductions[5].output_sha256 = "f".repeat(64);
    assert!(matches!(
        verify_gate_result(&changed, &spec, None, false),
        Err(GateRunnerError::CompilerReproductionMismatch { .. })
    ));

    let mut reordered = result;
    reordered.compiler_reproductions.swap(0, 1);
    assert!(matches!(
        verify_gate_result(&reordered, &spec, None, false),
        Err(GateRunnerError::CompilerReproductionMismatch { .. })
    ));
}

#[test]
fn test_earlier_results_serialize_without_reproduction_field() {
    // Results recorded before version 3 must keep their bytes, and so their hashes.
    let json = serde_json::to_string(&mock_valid_result("earlier")).unwrap();
    assert!(!json.contains("compiler_reproductions"), "{json}");
    let json = serde_json::to_string(&mock_valid_spec("earlier")).unwrap();
    assert!(!json.contains("required_compiler_reproductions"), "{json}");
}

#[test]
fn test_version_three_specs_pin_committed_reference_output() {
    let root = find_workspace_root();
    let mut checked = 0;
    for entry in fs::read_dir(root.join("tests/gates")).unwrap() {
        let path = entry.unwrap().path();
        let spec: GateSpec = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        if spec.schema_version != 3 {
            assert!(spec.required_compiler_reproductions.is_empty(), "{path:?}");
            continue;
        }
        let expected = match (
            spec.required_compiler_version.as_deref(),
            spec.required_profile.as_deref(),
        ) {
            (Some("Lua 5.1.5"), Some("lua5.1-lnum32")) => lnum32_reproductions(),
            (Some("Lua 5.1.5"), _) => committed_reproductions("lua51"),
            (Some("Lua 5.4.8"), _) => committed_reproductions("lua54"),
            other => panic!("{path:?}: unexpected compiler requirement {other:?}"),
        };
        assert_eq!(spec.required_compiler_sha256, None, "{path:?}");
        assert_eq!(spec.required_compiler_reproductions, expected, "{path:?}");
        checked += 1;
    }
    assert_eq!(checked, 26, "version-3 gate count");
}

#[test]
fn test_probe_7_wrong_compiler_version_rejected() {
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        command_argv: vec!["cargo".to_string(), "test".to_string()],
        expected_tests: vec!["test_one".to_string()],
        required_compiler_version: Some("Lua 5.4.8".to_string()),
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    let result = GateResult {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        spec_hash: spec.compute_hash(),
        command_argv: spec.command_argv.clone(),
        exit_code: 0,
        success: true,
        enumerated_tests: vec!["test_one".to_string()],
        passed_count: 1,
        failed_count: 0,
        ignored_count: 0,
        missing_expected_tests: vec![],
        git_commit: "1111".to_string(),
        dirty: false,
        compiler_path: Some("/usr/bin/luac".to_string()),
        compiler_version: Some("Lua 5.4.7".to_string()),
        compiler_sha256: None,
        profile: None,
        compiler_reproductions: vec![],
        fixture_hashes: vec![],
        platform: "macos".to_string(),
        arch: "arm64".to_string(),
        start_timestamp: "0".to_string(),
        end_timestamp: "1".to_string(),
        stdout_sha256: "abc".to_string(),
        stderr_sha256: "def".to_string(),
    };

    let verified = verify_gate_result(&result, &spec, None, false);
    match verified {
        Err(GateRunnerError::WrongCompilerVersion { expected, actual }) => {
            assert_eq!(expected, "Lua 5.4.8");
            assert_eq!(actual, "Lua 5.4.7");
        }
        other => panic!("Expected WrongCompilerVersion error, got {other:?}"),
    }
}

#[test]
fn test_probe_8_missing_compiler_rejected_before_tests() {
    let root = find_workspace_root();
    let tmp = NamedTempFile::new().unwrap();
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        command_argv: vec!["echo".to_string(), "success".to_string()],
        expected_tests: vec![],
        required_compiler_version: Some("Lua 5.4.8".to_string()),
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    let missing_path = std::path::Path::new("/nonexistent/bin/luac5.4");
    let res = execute_gate_spec(&spec, tmp.path(), &root, Some(missing_path));
    match res {
        Err(GateRunnerError::CompilerMissing(p)) => {
            assert_eq!(p, "/nonexistent/bin/luac5.4");
        }
        other => panic!("Expected CompilerMissing error, got {other:?}"),
    }
}

#[test]
fn test_probe_9_mutated_fixture_rejected_before_evaluation() {
    let root = find_workspace_root();
    let tmp = NamedTempFile::new().unwrap();
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        command_argv: vec!["echo".to_string(), "success".to_string()],
        expected_tests: vec![],
        required_compiler_version: None,
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![FixtureRequirement {
            path: "README.md".to_string(),
            sha256: "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        }],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    let res = execute_gate_spec(&spec, tmp.path(), &root, None);
    match res {
        Err(GateRunnerError::FixtureCorrupted {
            path,
            expected,
            actual: _,
        }) => {
            assert_eq!(path, "README.md");
            assert_eq!(
                expected,
                "0000000000000000000000000000000000000000000000000000000000000000"
            );
        }
        other => panic!("Expected FixtureCorrupted error, got {other:?}"),
    }
}

#[test]
fn test_probe_10_mutated_result_after_manifest_assembly_rejected() {
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        command_argv: vec!["cargo".to_string(), "test".to_string()],
        expected_tests: vec!["test_one".to_string()],
        required_compiler_version: None,
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    let mut result = GateResult {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        spec_hash: spec.compute_hash(),
        command_argv: spec.command_argv.clone(),
        exit_code: 0,
        success: true,
        enumerated_tests: vec!["test_one".to_string()],
        passed_count: 1,
        failed_count: 0,
        ignored_count: 0,
        missing_expected_tests: vec![],
        git_commit: "1111".to_string(),
        dirty: false,
        compiler_path: None,
        compiler_version: None,
        compiler_sha256: None,
        profile: None,
        compiler_reproductions: vec![],
        fixture_hashes: vec![],
        platform: "macos".to_string(),
        arch: "arm64".to_string(),
        start_timestamp: "0".to_string(),
        end_timestamp: "1".to_string(),
        stdout_sha256: "abc".to_string(),
        stderr_sha256: "def".to_string(),
    };

    let manifest = assemble_release_manifest(
        "rel-1",
        "lua5.4",
        "Lua 5.4.8",
        None,
        None,
        "1111",
        true,
        &[(result.clone(), spec.clone())],
    )
    .expect("Clean assembly");

    // Mutate result after assembly (e.g. change exit code or platform)
    result.platform = "linux".to_string();

    let verified = verify_release_manifest(&manifest, "1111", &[(result, spec)]);
    assert!(
        matches!(verified, Err(GateRunnerError::TamperDetected(..))),
        "Mutated result must fail manifest verification"
    );
}

#[test]
fn test_probe_11_success_boolean_flip_rejected() {
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        command_argv: vec!["cargo".to_string(), "test".to_string()],
        expected_tests: vec!["test_one".to_string()],
        required_compiler_version: None,
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    // Fraudulent result: exit_code is 1, but success is claimed to be true
    let flipped_result = GateResult {
        schema_version: 1,
        gate_id: "test-gate".to_string(),
        spec_hash: spec.compute_hash(),
        command_argv: spec.command_argv.clone(),
        exit_code: 1,
        success: true, // FLIPPED
        enumerated_tests: vec!["test_one".to_string()],
        passed_count: 1,
        failed_count: 0,
        ignored_count: 0,
        missing_expected_tests: vec![],
        git_commit: "1111".to_string(),
        dirty: false,
        compiler_path: None,
        compiler_version: None,
        compiler_sha256: None,
        profile: None,
        compiler_reproductions: vec![],
        fixture_hashes: vec![],
        platform: "macos".to_string(),
        arch: "arm64".to_string(),
        start_timestamp: "0".to_string(),
        end_timestamp: "1".to_string(),
        stdout_sha256: "abc".to_string(),
        stderr_sha256: "def".to_string(),
    };

    let verified = verify_gate_result(&flipped_result, &spec, None, false);
    assert!(
        matches!(
            verified,
            Err(GateRunnerError::TamperDetected(..))
                | Err(GateRunnerError::NonzeroExitCode(..))
                | Err(GateRunnerError::FailedTests(..))
        ),
        "Flipped success boolean must be rejected by verifier: got {verified:?}"
    );
}

#[test]
fn test_probe_12_printf_spoofed_libtest_output_rejected() {
    let root = find_workspace_root();
    let tmp = NamedTempFile::new().unwrap();
    let spec = GateSpec {
        schema_version: 1,
        gate_id: "probe-12-printf-spoof".to_string(),
        command_argv: vec![
            "printf".to_string(),
            "test fake_required_test ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
                .to_string(),
        ],
        expected_tests: vec!["fake_required_test".to_string()],
        required_compiler_version: None,
        required_compiler_sha256: None,
        required_compiler_reproductions: vec![],
        required_fixtures: vec![],
        required_profile: None,
        prerequisite_gates: vec![],
        allowed_capability_mutations: vec![],
    };

    let res = execute_gate_spec(&spec, tmp.path(), &root, None);
    assert!(
        matches!(res, Err(GateRunnerError::UntrustedRunner(..))),
        "Printf spoofing libtest output must be rejected by trusted runner adapter: got {res:?}"
    );
}

#[test]
fn test_fixture_manifest_records_complete_provenance() {
    let root = find_workspace_root();
    let manifest_path = root
        .join("tests")
        .join("fixtures")
        .join("precompiled")
        .join("MANIFEST.json");
    assert!(
        manifest_path.exists(),
        "MANIFEST.json must exist at tests/fixtures/precompiled/MANIFEST.json"
    );

    let content = fs::read_to_string(&manifest_path).expect("Failed to read provenance manifest");
    let json: serde_json::Value =
        serde_json::from_str(&content).expect("Valid JSON provenance manifest");

    let fixtures = json["fixtures"].as_array().expect("fixtures array");
    assert_eq!(fixtures.len(), 63, "Must record all 63 fixtures");

    let empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    for f in fixtures {
        assert!(f["dialect"].as_str().is_some(), "dialect must be present");
        assert!(
            f["fixture_name"].as_str().is_some(),
            "fixture_name must be present"
        );

        let src_path = f["source_path"].as_str().expect("source_path string");
        assert!(
            root.join(src_path).exists(),
            "source_path file must exist on disk"
        );

        let bin_path = f["binary_path"].as_str().expect("binary_path string");
        assert!(
            root.join(bin_path).exists(),
            "binary_path file must exist on disk"
        );

        let src_sha = f["source_sha256"].as_str().expect("source_sha256 string");
        assert_ne!(src_sha, empty_hash, "source_sha256 must not be empty hash");

        let bin_sha = f["binary_sha256"].as_str().expect("binary_sha256 string");
        assert_ne!(bin_sha, empty_hash, "binary_sha256 must not be empty hash");

        let byte_len = f["byte_length"].as_u64().expect("byte_length number");
        assert!(byte_len > 0, "byte_length must be > 0");

        assert!(
            f["is_stripped"].as_bool().is_some(),
            "is_stripped must be boolean"
        );

        let arc_url = f["source_archive_url"]
            .as_str()
            .expect("source_archive_url string");
        assert!(
            arc_url.starts_with("https://www.lua.org/"),
            "source_archive_url must be official lua.org URL"
        );

        let arc_sha = f["source_archive_sha256"]
            .as_str()
            .expect("source_archive_sha256 string");
        let dialect = f["dialect"].as_str().expect("dialect string");
        let expected_archive_sha = match dialect {
            "lua51" | "lua51_big_endian" => {
                "2640fc56a795f29d28ef15e13c34a47e223960b0240e8cb0a82d9b0738695333"
            }
            "lua52" | "lua52_big_endian" => {
                "b9e2e4aad6789b3b63a056d442f7b39f0ecfca3ae0f1fc0ae4e9614401b69f4b"
            }
            "lua53" | "lua53_32bit" | "lua53_big_endian" => {
                "fc5fd69bb8736323f026672b1b7235da613d7177e72558893a0bdcd320466d60"
            }
            "lua54" | "lua54_big_endian" => {
                "4f18ddae154e793e46eeab727c59ef1c0c0c2b744e7b94219710d76f530629ae"
            }
            "lua55" | "lua55_big_endian" => {
                "1c4b4068d67061f2a2231ad2b5422e77acea1487ea9890f6320af614f4373dce"
            }
            other => panic!("Unknown dialect in fixture manifest: {other}"),
        };
        assert_eq!(
            arc_sha, expected_archive_sha,
            "source_archive_sha256 for {dialect} must match authoritative official lua.org release hash"
        );

        let comp_sha = f["compiler_binary_sha256"]
            .as_str()
            .expect("compiler_binary_sha256 string");
        let expected_compiler_sha = match dialect {
            "lua51" => "eb8251b1f15553447f0978e5b783d69667863b7acfd929c9521dad21d13c9239",
            "lua52" => "f9c391541b15f620a50bf07f729e3c72dd63aa5af0bad3722a939673588d6c0b",
            "lua53" => "f78a04d412ca144c8aefe0275f74c5cde4dc83225996a71575be66ce581cfaa1",
            "lua53_32bit" => "7add827c53141cf44eeef7e7e18fe89966e5df7dcd90fd09635099c4e4b3b806",
            "lua54" => "5a1fb31d912159030a60894276606914f51a186a69aecc1cd92d6619bb2fa80f",
            "lua55" => "2e916949110e641c3aee9922e79d4d4f8e48e0fcfcc42cc5316721bed2cb34e0",
            "lua51_big_endian" => {
                "8599541d2545d5310447501165be4751f6c444dc6ac493bdc61261d198d6e91e"
            }
            "lua52_big_endian" => {
                "ee46cad8d22760205dcc54d723c4319b77fb79686acc61ca330ba29e00df9dba"
            }
            "lua53_big_endian" => {
                "29c45fde48d8f37302f8aa6e5168fa1f7a95c37f15193440d66c52b59fd38ca7"
            }
            "lua54_big_endian" => {
                "7ecc61aa7b48683a946e202c05f1c272729465307311708c8a6f60fd83f139a0"
            }
            "lua55_big_endian" => {
                "c81a4b8d4c8b341fe9678113f4b0d263b130342b776115bddbbeb8b771f57004"
            }
            other => panic!("Unknown dialect in fixture manifest: {other}"),
        };
        assert_eq!(
            comp_sha, expected_compiler_sha,
            "compiler_binary_sha256 for {dialect} must match genuine compiler binary hash"
        );

        let comp_ver = f["compiler_version"]
            .as_str()
            .expect("compiler_version string");
        assert!(
            comp_ver.starts_with("Lua 5."),
            "compiler_version must be official version string"
        );

        assert!(
            f["target_layout"].as_str().is_some(),
            "target_layout must be present"
        );
        assert!(
            f["generator_revision"].as_str().is_some(),
            "generator_revision must be present"
        );
        assert!(
            f["generation_command"].as_str().is_some(),
            "generation_command must be present"
        );
    }
}

#[test]
fn test_all_canonical_gate_scripts_and_specs_consistency() {
    let root = find_workspace_root();
    let scripts_dir = root.join("scripts").join("gates");
    let specs_dir = root.join("tests").join("gates");

    assert!(scripts_dir.exists(), "scripts/gates directory must exist");
    assert!(specs_dir.exists(), "tests/gates directory must exist");

    let mut script_gates = std::collections::BTreeSet::new();
    for entry in fs::read_dir(&scripts_dir).expect("Read scripts/gates") {
        let entry = entry.expect("Valid entry");
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("sh") {
            let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
            script_gates.insert(stem);
        }
    }

    let mut spec_gates = std::collections::BTreeSet::new();
    let mut all_specs = Vec::new();
    for entry in fs::read_dir(&specs_dir).expect("Read tests/gates") {
        let entry = entry.expect("Valid entry");
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
            let content = fs::read_to_string(&path).expect("Read spec file");
            let spec: GateSpec = serde_json::from_str(&content)
                .unwrap_or_else(|e| panic!("Failed to parse {stem}.json: {e}"));
            assert_eq!(
                spec.gate_id, stem,
                "gate_id inside {stem}.json must match filename stem"
            );
            assert!(
                (1..=3).contains(&spec.schema_version),
                "schema_version in {stem}.json must be supported"
            );
            assert!(
                !spec.expected_tests.is_empty(),
                "expected_tests in {stem}.json must not be empty"
            );
            spec_gates.insert(stem);
            all_specs.push(spec);
        }
    }

    // Exact 1-to-1 matching
    assert_eq!(
        script_gates, spec_gates,
        "scripts/gates and tests/gates must have exact 1-to-1 matching gate sets"
    );

    // Verify prerequisite gate integrity
    for spec in &all_specs {
        for prereq in &spec.prerequisite_gates {
            assert!(
                spec_gates.contains(prereq),
                "Prerequisite gate '{prereq}' referenced in '{}' does not exist in canonical gate set",
                spec.gate_id
            );
        }
    }

    // Verify required plan probes appear in each specification
    for spec in &all_specs {
        match spec.gate_id.as_str() {
            "gate-proof-harness" => {
                let required_probes = [
                    "test_probe_1_zero_tests_executed_rejected",
                    "test_probe_2_nonexistent_test_filter_rejected",
                    "test_probe_3_ignored_test_rejected",
                    "test_probe_4_stale_git_commit_rejected",
                    "test_probe_5_dirty_result_rejected_for_promotion",
                    "test_probe_6_wrong_compiler_binary_sha256_rejected",
                    "test_probe_7_wrong_compiler_version_rejected",
                    "test_probe_8_missing_compiler_rejected_before_tests",
                    "test_probe_9_mutated_fixture_rejected_before_evaluation",
                    "test_probe_10_mutated_result_after_manifest_assembly_rejected",
                    "test_probe_11_success_boolean_flip_rejected",
                    "test_probe_12_printf_spoofed_libtest_output_rejected",
                    "test_fixture_manifest_records_complete_provenance",
                    "test_all_canonical_gate_scripts_and_specs_consistency",
                ];
                for probe in required_probes {
                    assert!(
                        spec.expected_tests.contains(&probe.to_string()),
                        "gate-proof-harness spec missing required probe '{probe}'"
                    );
                }
            }
            "gate-facts-lua54-8" => {
                let required_probes = [
                    "test_all_10_fixtures_lua54_against_differential_oracle",
                    "test_negative_control_signed_immediate_offset_sb",
                    "test_negative_control_bit15_b_decoder_bug",
                    "test_negative_control_jmp_comment_changed_to_arbitrary_text_rejected",
                    "test_negative_control_jmp_comment_changed_to_wrong_target_rejected",
                    "test_negative_control_malformed_zero_valued_field_rejected",
                    "test_negative_control_recognized_unconsumed_field_sweep",
                    "test_negative_control_string_constant_exact_formatting_required",
                    "test_negative_control_signed_zero_float_exact",
                    "test_negative_control_missing_constant_tag_rejected",
                    "test_negative_control_missing_upvalue_columns_rejected",
                ];
                for probe in required_probes {
                    assert!(
                        spec.expected_tests.contains(&probe.to_string()),
                        "gate-facts-lua54-8 spec missing required probe '{probe}'"
                    );
                }
            }
            "gate-public-disasm-lua54-8" => {
                let required_probes = [
                    "test_three_way_agreement_on_all_10_fixtures",
                    "test_exact_signed_immediate_and_control_flow_goldens",
                    "test_killer_probe_signed_operand_mutation_rejected_by_comparator",
                    "test_killer_probe_independent_decoder_mutation_rejected_by_comparator",
                    "test_killer_probe_missing_jump_target_rejected_by_comparator",
                    "test_killer_probe_missing_source_line_rejected_by_comparator",
                    "test_killer_probe_missing_k_flag_rejected_by_comparator",
                    "test_killer_probe_missing_resolved_constant_rejected_by_comparator",
                    "test_killer_probe_json_mutation_rejected_by_comparator",
                    "test_killer_probe_text_renderer_mutation_rejected_by_golden",
                    "test_killer_probe_unknown_opcode_produces_structured_diagnostic",
                    "test_killer_probe_oob_constant_reference_emits_diagnostic",
                    "test_loadkx_extraarg_companion_and_constant_resolution",
                    "test_public_disasm_schema_major_and_hash_pinned",
                    "test_cli_disasm_json_and_text_goldens",
                    "test_cli_explain_never_reports_static_effects_as_fact",
                ];
                for probe in required_probes {
                    assert!(
                        spec.expected_tests.contains(&probe.to_string()),
                        "gate-public-disasm-lua54-8 spec missing required probe '{probe}'"
                    );
                }
            }

            "gate-analysis-r3" => {
                let required_probes = [
                    "test_analysis_refuses_invalid_chunks",
                    "test_cfg_block_partitioning_and_reachability",
                    "test_cfg_comparison_fallthrough_edges",
                    "test_cfg_dominance_frontiers",
                    "test_cfg_dominator_tree_golden_topologies",
                    "test_cfg_irreducible_graph_dominators",
                    "test_cfg_metamethod_companion_edges",
                    "test_cfg_rejects_invalid_chunk_preconditions",
                    "test_chunk_diffing",
                    "test_cli_cfg_dot_golden",
                    "test_killer_probe_diamond_and_nested_diamond_idoms",
                    "test_killer_probe_linear_chain_idoms",
                    "test_killer_probe_loop_and_unreachable_idoms",
                    "test_structured_query_engine",
                    "test_xrefs_indexing_and_query",
                ];
                for probe in required_probes {
                    assert!(
                        spec.expected_tests.contains(&probe.to_string()),
                        "gate-analysis-r3 spec missing required probe '{probe}'"
                    );
                }
            }
            "gate-release-lua54-8" => {
                let required_probes = [
                    "test_killer_probe_dirty_result_rejects_promotion",
                    "test_killer_probe_unqualified_dialect_string_rejected",
                    "test_killer_probe_tampered_success_flag_rejects_verification",
                    "test_killer_probe_missing_prerequisite_result_rejects_verification",
                    "test_supported_dialects_empty_without_promoted_release_evidence",
                    "test_unproven_dialects_remain_experimental",
                ];
                for probe in required_probes {
                    assert!(
                        spec.expected_tests.contains(&probe.to_string()),
                        "gate-release-lua54-8 spec missing required probe '{probe}'"
                    );
                }
            }
            _ => (),
        }
    }
}
