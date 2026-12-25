//! `luad` command-line interface entry point.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::sync::Arc;

use clap::{CommandFactory, Parser};
use colored::Colorize;
use schemars::schema_for;
use sha2::{Digest, Sha256};

/// The standard `eprintln!` panics when nothing reads stderr, as after `2>&1 | head`, and
/// takes the command's work and exit code with it. Every message here is commentary, so a
/// message that can't be written is dropped. Defined before the modules so they use it too.
macro_rules! eprintln {
    ($($message:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr(), $($message)*);
    }};
}

mod args;
mod callers;
mod calls;
mod convert;
mod exit_codes;
mod folder;
mod listing;
mod render;

use args::{
    CalleesArgs, CallgraphArgs, CapabilitiesArgs, CfgArgs, Cli, Commands, CompletionsArgs,
    ConvertArgs, DiagnosticsArgs, DiffArgs, DisasmArgs, ExplainArgs, ExportArgs, InspectArgs,
    OriginsArgs, OutputFormat, QueryArgs, SchemaArgs, ValidateArgs, XrefsArgs,
};
use exit_codes::ExitCode;
use listing::{ProtoListing, TreeListing};
use luad_analysis::{
    execute_query, validate_for_analysis, validate_target, ControlFlowGraph, QueryResponse,
    XrefIndex, XrefResponse,
};
use luad_core::diagnostic::{Diagnostic, DiagnosticCategory, Severity, Verdict};
use luad_core::dialect::{ResolvedInterpretation, SelectionMode};
use luad_core::envelope::{
    AnalysisConfiguration, ExportEndRecord, ExportStartRecord, FileEndRecord, FileStartRecord,
    InputIdentity, JsonlDataRecord, JsonlMetadataRecord, JsonlRecordContext, JsonlSummaryRecord,
    MachineDocument, QueryEndRecord, QueryStartRecord, ValidationResponse, JSONL_SCHEMA_VERSION,
};
use luad_core::export::{ExportFactFamily, EXPORT_FACT_FAMILIES, SORTED_FACT_FAMILY_NAMES};
use luad_core::id::{ProtoPath, StableId};
use luad_core::limits::{ParseMode, ResourceLimits};
use luad_core::model::{Chunk, Prototype};
use luad_core::reader::SafeReader;
use luad_core::Dialect;
use luad_dialect_lua54::Lua54Dialect;

fn read_input_bytes(file_path: &str) -> Result<Vec<u8>, ExitCode> {
    read_input_bytes_with_reporting(file_path, true)
}

fn read_input_bytes_with_reporting(
    file_path: &str,
    report_errors: bool,
) -> Result<Vec<u8>, ExitCode> {
    let max_bytes = ResourceLimits::default().max_input_bytes;

    if file_path == "-" {
        let mut buffer = Vec::new();
        let mut reader = io::stdin().take((max_bytes + 1) as u64);
        reader.read_to_end(&mut buffer).map_err(|e| {
            if report_errors {
                eprintln!("{}: Failed to read from stdin: {e}", "error".red().bold());
            }
            ExitCode::IoError
        })?;
        if buffer.len() > max_bytes {
            if report_errors {
                eprintln!(
                    "{}: Stdin input exceeds safety limit of {max_bytes} bytes",
                    "error".red().bold()
                );
            }
            return Err(ExitCode::LimitExceeded);
        }
        Ok(buffer)
    } else {
        let path = Path::new(file_path);
        if !path.exists() {
            if report_errors {
                eprintln!("{}: File not found: '{}'", "error".red().bold(), file_path);
            }
            return Err(ExitCode::IoError);
        }
        let metadata = fs::metadata(path).map_err(|e| {
            if report_errors {
                eprintln!(
                    "{}: Failed to inspect metadata for '{}': {e}",
                    "error".red().bold(),
                    file_path
                );
            }
            ExitCode::IoError
        })?;
        if metadata.len() > max_bytes as u64 {
            if report_errors {
                eprintln!(
                    "{}: File '{}' size ({} bytes) exceeds safety limit of {max_bytes} bytes",
                    "error".red().bold(),
                    file_path,
                    metadata.len()
                );
            }
            return Err(ExitCode::LimitExceeded);
        }
        let file = fs::File::open(path).map_err(|e| {
            if report_errors {
                eprintln!(
                    "{}: Failed to open file '{}': {e}",
                    "error".red().bold(),
                    file_path
                );
            }
            ExitCode::IoError
        })?;
        let mut buffer = Vec::new();
        let mut reader = io::BufReader::new(file).take((max_bytes + 1) as u64);
        reader.read_to_end(&mut buffer).map_err(|e| {
            if report_errors {
                eprintln!(
                    "{}: Failed to read file '{}': {e}",
                    "error".red().bold(),
                    file_path
                );
            }
            ExitCode::IoError
        })?;
        if buffer.len() > max_bytes {
            if report_errors {
                eprintln!(
                    "{}: File '{}' size ({} bytes) exceeds safety limit of {max_bytes} bytes",
                    "error".red().bold(),
                    file_path,
                    buffer.len()
                );
            }
            return Err(ExitCode::LimitExceeded);
        }
        Ok(buffer)
    }
}

fn parse_input_list(list_file: &str) -> Result<Vec<String>, (String, ExitCode)> {
    let mut file_paths = Vec::new();
    let max_files = 1_000_000;
    let max_bytes = ResourceLimits::default().max_input_bytes;

    if list_file == "-" {
        let stdin = io::stdin();
        let mut total_bytes = 0;
        for l in stdin.lock().lines().map_while(Result::ok) {
            total_bytes += l.len() + 1;
            if total_bytes > max_bytes {
                return Err((
                    format!("stdin input list exceeds safety limit of {max_bytes} bytes"),
                    ExitCode::LimitExceeded,
                ));
            }
            let trimmed = l.trim();
            if !trimmed.is_empty() {
                if file_paths.len() >= max_files {
                    return Err((
                        format!("input list exceeds safety limit of {max_files} files"),
                        ExitCode::LimitExceeded,
                    ));
                }
                file_paths.push(trimmed.to_string());
            }
        }
    } else {
        let path = Path::new(list_file);
        let metadata = fs::metadata(path).map_err(|e| {
            (
                format!("Failed to inspect metadata for '{list_file}': {e}"),
                ExitCode::IoError,
            )
        })?;
        if metadata.len() > max_bytes as u64 {
            return Err((
                format!(
                    "Input list '{list_file}' size ({} bytes) exceeds safety limit of {max_bytes} bytes",
                    metadata.len()
                ),
                ExitCode::LimitExceeded,
            ));
        }
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                return Err((
                    format!("Failed to read input list '{list_file}': {e}"),
                    ExitCode::IoError,
                ));
            }
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if file_paths.len() >= max_files {
                    return Err((
                        format!("input list exceeds safety limit of {max_files} files"),
                        ExitCode::LimitExceeded,
                    ));
                }
                file_paths.push(trimmed.to_string());
            }
        }
    }
    Ok(file_paths)
}

pub fn classify_diagnostic(diag: &Diagnostic) -> ExitCode {
    if diag.code.starts_with("IO-") {
        return ExitCode::IoError;
    }
    if is_resource_limit_code(&diag.code)
        || diag.code.starts_with("CORE-LIMIT-")
        || diag.code.starts_with("ANA-LIMIT-")
        || diag.message.contains("exceeds configured safety limit")
        || diag.message.contains("exceeds safety limit of")
    {
        return ExitCode::LimitExceeded;
    }
    if diag.code == "ANA-PRECOND-001"
        || diag.code == "PARSE-SOURCE-001"
        || diag.code == "PARSE-UNKNOWN-001"
        || diag.code == "L51-CONST-002"
        || is_unsupported_format_or_layout_code(&diag.code)
    {
        return ExitCode::UnsupportedFormat;
    }
    ExitCode::InvalidInput
}

/// Typed classification of diagnostic codes representing resource exhaustion or safety limits.
fn is_resource_limit_code(code: &str) -> bool {
    matches!(
        code,
        "CORE-LIMIT-001"
            | "CORE-LIMIT-002"
            | "CORE-LIMIT-003"
            | "CORE-LIMIT-004"
            | "CORE-LIMIT-005"
            | "CORE-LIMIT-006"
            | "CORE-OVERFLOW-001"
            | "CORE-DEPTH-001"
            | "CORE-COUNT-001"
            | "ANA-LIMIT-001"
            | "ANA-LIMIT-002"
            | "ANA-LIMIT-003"
            | "ANA-LIMIT-004"
            | "ANA-LIMIT-005"
            | "L51-CODE-001"
            | "L51-CONST-001"
            | "L51-PROTO-001"
            | "L51-STR-001"
            | "L52-CODE-001"
            | "L52-CONST-001"
            | "L52-PROTO-001"
            | "L52-UPVAL-001"
            | "L52-STR-001"
            | "L53-CODE-001"
            | "L53-CONST-002"
            | "L53-PROTO-001"
            | "L53-UPVAL-001"
            | "L53-STR-001"
            | "L54-CODE-001"
            | "L54-CONST-001"
            | "L54-PROTO-001"
            | "L54-UPVAL-001"
            | "L54-STR-001"
            | "L54-SIZE-001"
            | "L55-CODE-001"
            | "L55-CONST-001"
            | "L55-PROTO-001"
            | "L55-UPVAL-001"
            | "L55-STR-002"
    )
}

/// Typed classification of diagnostic codes representing unsupported bytecode formats,
/// vendor dialects, version mismatches, or unsupported target architecture layouts.
fn is_unsupported_format_or_layout_code(code: &str) -> bool {
    matches!(
        code,
        "L51-HEADER-001"
            | "L51-HEADER-002"
            | "L51-HEADER-003"
            | "L52-HEADER-001"
            | "L52-HEADER-002"
            | "L52-HEADER-003"
            | "L52-HEADER-004"
            | "L52-HEADER-005"
            | "L52-HEADER-006"
            | "L52-HEADER-007"
            | "L52-HEADER-008"
            | "L52-HEADER-009"
            | "L53-HEADER-001"
            | "L53-HEADER-002"
            | "L53-HEADER-003"
            | "L53-HEADER-005"
            | "L53-HEADER-006"
            | "L53-HEADER-007"
            | "L53-HEADER-008"
            | "L53-HEADER-009"
            | "L53-HEADER-010"
            | "L53-HEADER-011"
            | "L54-HEADER-001"
            | "L54-HEADER-002"
            | "L54-HEADER-003"
            | "L54-HEADER-005"
            | "L54-HEADER-006"
            | "L54-HEADER-007"
            | "L54-HEADER-008"
            | "L54-HEADER-009"
            | "L54-VAL-HEADER-001"
            | "L54-VAL-HEADER-002"
            | "L54-VAL-HEADER-003"
            | "L55-HEADER-001"
            | "L55-HEADER-002"
            | "L55-HEADER-003"
            | "L55-HEADER-005"
            | "L55-HEADER-006"
            | "L55-HEADER-007"
            | "L55-HEADER-008"
            | "L55-HEADER-009"
            | "L55-HEADER-010"
            | "L55-HEADER-011"
            | "L55-HEADER-012"
    )
}

type ParsedChunkTuple = (
    Chunk,
    InputIdentity,
    AnalysisConfiguration,
    ResolvedInterpretation,
);
type ParseDetailedResult = Result<ParsedChunkTuple, (ExitCode, Option<Box<Diagnostic>>)>;

fn parse_chunk(
    file_path: &str,
    bytes: &[u8],
    strict: bool,
    dialect_override: Option<&str>,
) -> Result<ParsedChunkTuple, ExitCode> {
    parse_chunk_with_reporting(file_path, bytes, strict, dialect_override, true)
}

fn parse_chunk_with_reporting(
    file_path: &str,
    bytes: &[u8],
    strict: bool,
    dialect_override: Option<&str>,
    report_errors: bool,
) -> Result<ParsedChunkTuple, ExitCode> {
    parse_chunk_detailed(file_path, bytes, strict, dialect_override, report_errors)
        .map_err(|(code, _)| code)
}

/// Length of a leading script line (`#!/usr/bin/env lua`) that precedes a Lua signature.
///
/// The stock loader (`luaL_loadfilex`) skips a first line starting with `#`. Returns 0 when
/// there is no such line or when something other than a compiled chunk follows it.
fn script_line_length(bytes: &[u8]) -> usize {
    if bytes.first() != Some(&b'#') {
        return 0;
    }
    match bytes.iter().position(|&b| b == b'\n') {
        Some(end) if bytes[end + 1..].starts_with(b"\x1bLua") => end + 1,
        _ => 0,
    }
}

/// Whether unreadable input looks like text, such as Lua source, rather than a compiled chunk.
fn looks_like_text(bytes: &[u8]) -> bool {
    let bytes = &bytes[script_line_length(bytes)..];
    let start = &bytes[..bytes.len().min(256)];
    let is_text = match std::str::from_utf8(start) {
        Ok(_) => !start.is_empty(),
        // The cut at 256 bytes may split a character, which leaves the error without a length.
        Err(error) => error.error_len().is_none() && start.len() < bytes.len(),
    };
    !start.starts_with(b"\x1b") && (start.starts_with(b"--") || is_text && !start.contains(&0))
}

/// Whether this is LuaJIT bytecode, which can also follow a `#!` line.
fn is_luajit(bytes: &[u8]) -> bool {
    let mut code = bytes;
    if bytes.starts_with(b"#") {
        let line = bytes.iter().position(|&byte| byte == b'\n');
        code = line.map_or(&[], |end| &bytes[end + 1..]);
    }
    code.starts_with(b"\x1bLJ")
}

/// Why luad doesn't read a file that is neither text nor any kind of official bytecode, to
/// follow the file's name.
fn unread_reason(bytes: &[u8]) -> Option<&'static str> {
    if bytes.is_empty() {
        Some("is empty")
    } else if is_luajit(bytes) {
        Some("is LuaJIT bytecode, which luad doesn't read")
    } else {
        None
    }
}

/// Why a file in a batch could not be read, with what to do instead when it is a folder.
fn unreadable_reason(path: &str) -> &'static str {
    if std::path::Path::new(path).is_dir() {
        "is a folder; list the files in it for --input-list instead"
    } else {
        "failed to read input file"
    }
}

/// What a file with no known Lua header most likely is, to follow an error about its format.
fn unknown_format_hint(bytes: &[u8]) -> &'static str {
    if bytes.is_empty() {
        ": the file is empty"
    } else if is_luajit(bytes) {
        ": this is LuaJIT bytecode, which luad doesn't read"
    } else if looks_like_text(bytes) {
        ": this looks like plain text, such as Lua source, not compiled Lua"
    } else {
        " (header did not match known dialects)"
    }
}

/// Exit code for a decoded chunk that did not pass validation, or `None` if it did.
fn failed_validation_exit(chunk: &Chunk) -> Option<ExitCode> {
    let limit_reached = chunk
        .diagnostics
        .iter()
        .any(|d| classify_diagnostic(d) == ExitCode::LimitExceeded);
    match chunk.verdict {
        Verdict::Incomplete => Some(ExitCode::LimitExceeded),
        Verdict::Invalid if limit_reached => Some(ExitCode::LimitExceeded),
        Verdict::Invalid => Some(ExitCode::InvalidInput),
        _ => None,
    }
}

/// Most diagnostics a chunk keeps. A full list may have dropped some.
const DIAGNOSTIC_LIMIT: usize = 10_000;

/// The errors validation found, such as "3 errors", worded as a minimum if the list is full or was cut.
fn error_count_text(diagnostics: &[Diagnostic]) -> String {
    let errors = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error && d.code != "CORE-LIMIT-003")
        .count();
    let minimum = if diagnostics.len() >= DIAGNOSTIC_LIMIT
        || diagnostics.iter().any(|d| d.code == "CORE-LIMIT-003")
    {
        "at least "
    } else {
        ""
    };
    match errors {
        0 => "it stopped at its diagnostic limit".to_string(),
        1 => format!("{minimum}1 error"),
        _ => format!("{minimum}{errors} errors"),
    }
}

/// Names the opcode profile that would make a failed chunk valid, if one was found.
fn print_profile_hint(diagnostics: &[Diagnostic]) {
    if let Some(hint) = diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "L51-PROFILE-001")
    {
        eprintln!("{}: {}", "hint".yellow().bold(), hint.message);
        if let Some(action) = &hint.suggested_action {
            eprintln!("{}: {action}", "hint".yellow().bold());
        }
    }
}

/// Exit status for a command that has printed its result, reporting a chunk that failed
/// validation on stderr so that the printed decoding is not mistaken for a good one.
fn finish_with_validity(file_path: &str, chunk: &Chunk) -> ExitCode {
    let Some(code) = failed_validation_exit(chunk) else {
        return ExitCode::Success;
    };
    eprintln!(
        "{}: {file_path}: chunk failed validation as '{}' ({}); the output may be wrong. Run 'luad validate' for details",
        "error".red().bold(),
        chunk.dialect,
        error_count_text(&chunk.diagnostics)
    );
    print_profile_hint(&chunk.diagnostics);
    code
}

/// Decode a chunk with the dialect that its header suggests, or with another known profile that
/// has the same header if only that one fits.
///
/// The first decoding is dropped before the second, so that memory never holds both.
fn decode_with_fitting_profile<'a>(
    detected: &dyn Dialect,
    reader: impl Fn() -> SafeReader<'a>,
) -> Result<(Chunk, SelectionMode), Box<Diagnostic>> {
    let chunk = detected.decode_chunk(&mut reader())?;
    // The hint names an action only if the other profile's check finished and passed.
    let other_fits = chunk.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "L51-PROFILE-001" && diagnostic.suggested_action.is_some()
    });
    if !other_fits {
        return Ok((chunk, SelectionMode::Detected));
    }
    let evidence = format!(
        "; '{}' has the same header but fails validation with {}",
        chunk.dialect,
        error_count_text(&chunk.diagnostics)
    );
    drop(chunk);
    let candidate = luad_dialect_lua51::Lua51Dialect {
        profile: luad_dialect_lua51::Lua51Profile::Lnum32Tplink,
    };
    if let Ok(mut fitting) = candidate.decode_chunk(&mut reader()) {
        if fitting.verdict == Verdict::ValidForParser {
            if let Some(interpretation) = &mut fitting.interpretation {
                interpretation.detection_evidence.push_str(&evidence);
            }
            return Ok((fitting, SelectionMode::Inferred));
        }
    }
    let chunk = detected.decode_chunk(&mut reader())?;
    Ok((chunk, SelectionMode::Detected))
}

fn parse_chunk_detailed(
    file_path: &str,
    bytes: &[u8],
    strict: bool,
    dialect_override: Option<&str>,
    report_errors: bool,
) -> ParseDetailedResult {
    let mode = if strict {
        ParseMode::Strict
    } else {
        ParseMode::Permissive
    };

    let limits = ResourceLimits::default();
    if bytes.len() > limits.max_input_bytes {
        if report_errors {
            eprintln!(
                "{}: Input size ({} bytes) exceeds safety limit of {} bytes",
                "error".red().bold(),
                bytes.len(),
                limits.max_input_bytes
            );
        }
        return Err((ExitCode::LimitExceeded, None));
    }

    let input_identity = InputIdentity {
        path: file_path.to_string(),
        sha256: hex::encode(Sha256::digest(bytes)),
        byte_length: bytes.len(),
    };
    let script_line = script_line_length(bytes);
    let bytes = &bytes[script_line..];

    let analysis_config = AnalysisConfiguration {
        mode,
        limits: limits.clone(),
        dialect_override: dialect_override.map(ToString::to_string),
    };

    let lua55 = luad_dialect_lua55::Lua55Dialect;
    let lua54 = Lua54Dialect;
    let lua53 = luad_dialect_lua53::Lua53Dialect;
    let lua52 = luad_dialect_lua52::Lua52Dialect;
    let lua51 = luad_dialect_lua51::Lua51Dialect::default();
    let lua51_lnum = luad_dialect_lua51::Lua51Dialect {
        profile: luad_dialect_lua51::Lua51Profile::Lnum32,
    };
    let lua51_tplink = luad_dialect_lua51::Lua51Dialect {
        profile: luad_dialect_lua51::Lua51Profile::Lnum32Tplink,
    };
    let lua51_stock32 = luad_dialect_lua51::Lua51Dialect {
        profile: luad_dialect_lua51::Lua51Profile::Stock32,
    };

    let (selected_dialect, selection_mode): (&dyn Dialect, SelectionMode) = if let Some(d) =
        dialect_override
    {
        let dialect: &dyn Dialect = match d {
            "lua5.5" => &lua55,
            "lua5.4" => &lua54,
            "lua5.3" => &lua53,
            "lua5.2" => &lua52,
            "lua5.1" => &lua51,
            "lua5.1-stock32" => &lua51_stock32,
            "lua5.1-lnum32" => &lua51_lnum,
            "lua5.1-lnum32-tplink" => &lua51_tplink,
            "lua5.1-lnum" => {
                if report_errors {
                    eprintln!(
                        "{}: Ambiguous dialect 'lua5.1-lnum'. Please specify exact profile '--dialect lua5.1-lnum32'",
                        "error".red().bold()
                    );
                }
                return Err((ExitCode::UsageError, None));
            }
            other => {
                if report_errors {
                    eprintln!(
                        "{}: Dialect '{other}' is not yet supported in this build",
                        "error".red().bold()
                    );
                }
                return Err((ExitCode::UnsupportedFormat, None));
            }
        };
        (dialect, SelectionMode::Explicit)
    } else if lua55.detect(bytes).is_some() {
        (&lua55, SelectionMode::Detected)
    } else if lua54.detect(bytes).is_some() {
        (&lua54, SelectionMode::Detected)
    } else if lua53.detect(bytes).is_some() {
        (&lua53, SelectionMode::Detected)
    } else if lua52.detect(bytes).is_some() {
        (&lua52, SelectionMode::Detected)
    } else if lua51_lnum.detect(bytes).is_some() {
        (&lua51_lnum, SelectionMode::Detected)
    } else if lua51.detect(bytes).is_some() {
        (&lua51, SelectionMode::Detected)
    } else {
        if report_errors {
            eprintln!(
                "{}: Unknown or unsupported bytecode format{}",
                "error".red().bold(),
                unknown_format_hint(bytes)
            );
        }
        return Err((ExitCode::UnsupportedFormat, None));
    };

    let reader = || SafeReader::with_options(bytes, script_line, limits.clone(), mode);
    let decoded = if selection_mode == SelectionMode::Detected {
        decode_with_fitting_profile(selected_dialect, reader)
    } else {
        selected_dialect
            .decode_chunk(&mut reader())
            .map(|chunk| (chunk, selection_mode))
            .map_err(Box::new)
    };
    match decoded {
        Ok((mut chunk, selection_mode)) => {
            if selection_mode == SelectionMode::Inferred && report_errors {
                eprintln!(
                    "{}: {file_path}: read as '{}', the only known profile with this header that fits. Use --dialect to override",
                    "note".cyan().bold(),
                    chunk.dialect
                );
            }
            chunk.sha256.clone_from(&input_identity.sha256);
            chunk.byte_length = input_identity.byte_length;
            // The Lua 5.4 decoder reports only decoding errors. Fold in validation failures
            // so that every profile's verdict covers its instructions.
            if chunk.dialect == "lua5.4" {
                let (verdict, diagnostics) = luad_dialect_lua54::validate_chunk_lua54(&chunk);
                if matches!(verdict, Verdict::Invalid | Verdict::Incomplete) {
                    chunk.verdict = verdict;
                    chunk.diagnostics = diagnostics;
                }
            }
            if let Some(interp) = &mut chunk.interpretation {
                // Naming the dialect doesn't settle a layout that the decoder had to infer.
                if interp.selection_mode != SelectionMode::Inferred {
                    interp.selection_mode = selection_mode;
                }
                if script_line > 0 {
                    interp.detection_evidence.push_str(&format!(
                        "; skipped a {script_line}-byte leading script line"
                    ));
                }
            }
            let interpretation =
                chunk
                    .interpretation
                    .clone()
                    .unwrap_or_else(|| ResolvedInterpretation {
                        base_dialect: chunk.dialect.clone(),
                        patch_or_oracle_version: None,
                        profile: chunk.dialect.clone(),
                        profile_version_or_hash: None,
                        validated_layout: None,
                        parse_mode: match mode {
                            ParseMode::Strict => "strict".to_string(),
                            ParseMode::Permissive => "permissive".to_string(),
                        },
                        selection_mode,
                        detection_evidence: String::new(),
                    });
            Ok((chunk, input_identity, analysis_config, interpretation))
        }
        Err(diag) => {
            let exit_code = classify_diagnostic(&diag);
            if report_errors {
                if let Some(loc) = &diag.source {
                    eprintln!(
                        "{}: Parsing failed at offset {}: {}",
                        "error".red().bold(),
                        loc.byte_offset,
                        diag.message
                    );
                } else {
                    eprintln!("{}: Parsing failed: {}", "error".red().bold(), diag.message);
                }
            }
            Err((exit_code, Some(diag)))
        }
    }
}

fn wrap_document<T>(
    input_identity: InputIdentity,
    interpretation: ResolvedInterpretation,
    analysis_configuration: AnalysisConfiguration,
    data: T,
    diagnostics: Vec<Diagnostic>,
) -> MachineDocument<T> {
    MachineDocument {
        schema_version: 1,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        input_identity,
        interpretation,
        analysis_configuration,
        data,
        diagnostics,
    }
}

fn handle_write_error(err: &io::Error) -> ! {
    if err.kind() == io::ErrorKind::BrokenPipe {
        std::process::exit(0);
    }
    eprintln!("error: output I/O error: {err}");
    ExitCode::IoError.exit();
}

/// Parse argv, adding the intent map when the failure is an unknown subcommand.
///
/// Clap's own error names the verbs without saying which question each answers, so a reader who
/// guessed a verb `luad` does not have gets a list that cannot tell them they guessed a missing
/// capability rather than the wrong spelling. The map goes to stderr; machine stdout is unaffected.
fn parse_cli() -> Cli {
    match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            if err.kind() == clap::error::ErrorKind::InvalidSubcommand {
                let _ = err.print();
                eprintln!("\n{}", args::INTENT_MAP);
                ExitCode::UsageError.exit();
            }
            err.exit();
        }
    }
}

fn main() {
    let cli = parse_cli();
    let stdout = io::stdout();
    let mut writer = io::BufWriter::new(stdout.lock());

    let result = match cli.command {
        Commands::Inspect(args) => handle_inspect(args, &mut writer),
        Commands::Disasm(args) => handle_disasm(args, &mut writer),
        Commands::Validate(args) => handle_validate(args, &mut writer),
        Commands::Capabilities(args) => handle_capabilities(args, &mut writer),
        Commands::Diagnostics(args) => handle_diagnostics(args, &mut writer),
        Commands::Schema(args) => handle_schema(args, &mut writer),
        Commands::Completions(args) => handle_completions(args, &mut writer),
        Commands::Convert(args) => handle_convert(&args, &mut writer),
        Commands::Cfg(args) => handle_cfg(args, &mut writer),
        Commands::Callees(args) => handle_callees(args, &mut writer),
        Commands::Callgraph(args) => handle_callgraph(args, &mut writer),
        Commands::Calls(args) => calls::handle_calls(args, &mut writer),
        Commands::Callers(args) => callers::handle_callers(args, &mut writer),
        Commands::Origins(args) => handle_origins(args, &mut writer),
        Commands::Xrefs(args) => handle_xrefs(args, &mut writer),
        Commands::Explain(args) => handle_explain(args, &mut writer),
        Commands::Query(args) => handle_query(args, &mut writer),
        Commands::Diff(args) => handle_diff(args, &mut writer),
        Commands::Export(args) => handle_export(args, &mut writer),
    };

    match result {
        Ok(code) => {
            match writer.flush() {
                // A reader that stopped early doesn't hide that something failed.
                Err(err) if err.kind() != io::ErrorKind::BrokenPipe => handle_write_error(&err),
                _ => code.exit(),
            }
        }
        Err(err) => {
            handle_write_error(&err);
        }
    }
}

fn handle_inspect(args: InspectArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let bytes = match read_input_bytes(&args.file) {
        Ok(b) => b,
        Err(code) => return Ok(code),
    };

    let (chunk, identity, config, interp) =
        match parse_chunk(&args.file, &bytes, args.strict, args.dialect.as_deref()) {
            Ok(c) => c,
            Err(code) => return Ok(code),
        };

    match args.format {
        OutputFormat::Text => render::render_inspect(&chunk, args.summary, writer)?,
        OutputFormat::Json => {
            let doc = wrap_document(identity, interp, config, &chunk, chunk.diagnostics.clone());
            render::print_json(&doc, writer)?;
        }
        OutputFormat::Jsonl => {
            let meta = JsonlMetadataRecord {
                record_type: "metadata".to_string(),
                schema_version: JSONL_SCHEMA_VERSION,
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                input_identity: identity.clone(),
                interpretation: interp.clone(),
                analysis_configuration: config,
            };
            render::print_json_line(&meta, writer)?;
            let context = JsonlRecordContext::successful(identity, interp);
            let data_rec = JsonlDataRecord {
                record_type: "chunk".to_string(),
                context,
                data: &chunk,
            };
            render::print_json_line(&data_rec, writer)?;
            let summary = JsonlSummaryRecord {
                record_type: "summary".to_string(),
                total_records: 1,
                diagnostic_count: chunk.diagnostics.len(),
                is_truncated: false,
            };
            render::print_json_line(&summary, writer)?;
        }
        OutputFormat::Dot => {
            eprintln!("{}: DOT format not supported for inspect", "error".red());
            return Ok(ExitCode::UsageError);
        }
    }

    Ok(finish_with_validity(&args.file, &chunk))
}

fn has_structured_disassembly(dialect: &str) -> bool {
    luad_dialect_lua51::is_lua51_profile(dialect) || dialect == "lua5.4"
}

fn has_unverified_text_disassembly(dialect: &str) -> bool {
    matches!(dialect, "lua5.2" | "lua5.3" | "lua5.5")
}

fn unavailable_disassembly(chunk: &Chunk) -> Diagnostic {
    Diagnostic::error(
        "ANA-PRECOND-001",
        DiagnosticCategory::Analysis,
        StableId::Chunk,
        format!("Structured disassembly, instruction effects and explanation are unavailable for profile '{}'; use inspect for raw words or export --facts prototype,constant,upvalue", chunk.dialect),
    ).with_source(chunk.header.source.clone())
}

fn report_unavailable_disassembly(chunk: &Chunk) -> ExitCode {
    let diagnostic = unavailable_disassembly(chunk);
    eprintln!("error: {}: {}", diagnostic.code, diagnostic.message);
    ExitCode::UnsupportedFormat
}

/// Refuse a command that would hold the effects of every instruction of a function, when
/// repeated closures make that take gigabytes.
fn refuse_repeated_captures(chunk: &Chunk, command: &str) -> Option<ExitCode> {
    let diagnostic = chunk
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "CORE-LIMIT-005")?;
    eprintln!(
        "{}[{}]: {}; {command} is unavailable",
        "error".red(),
        diagnostic.code,
        diagnostic.message
    );
    Some(ExitCode::LimitExceeded)
}

fn handle_disasm(args: DisasmArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let bytes = match read_input_bytes(&args.file) {
        Ok(b) => b,
        Err(code) => return Ok(code),
    };

    let (chunk, identity, config, interp) =
        match parse_chunk(&args.file, &bytes, args.strict, args.dialect.as_deref()) {
            Ok(c) => c,
            Err(code) => return Ok(code),
        };

    if args.effects {
        if let Some(code) = refuse_repeated_captures(&chunk, "disasm --effects") {
            return Ok(code);
        }
    }

    let target_proto = if let Some(path_str) = &args.proto {
        let path: StableId = match path_str.parse() {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "{}: Invalid prototype selector '{path_str}': {e}",
                    "error".red()
                );
                return Ok(ExitCode::UsageError);
            }
        };
        let Some(proto) = find_proto_by_stable_id(&chunk.main_proto, &path) else {
            eprintln!("{}: Prototype '{path}' not found in chunk", "error".red());
            return Ok(ExitCode::UsageError);
        };
        proto
    } else {
        &chunk.main_proto
    };

    if args.format == OutputFormat::Text
        && failed_validation_exit(&chunk).is_some()
        && (has_structured_disassembly(&chunk.dialect) || !args.effects)
    {
        writeln!(
            writer,
            "; WARNING: this chunk failed validation as '{}' ({}), so this listing may be wrong. Run 'luad validate' for details.",
            chunk.dialect,
            error_count_text(&chunk.diagnostics)
        )?;
    }

    if args.format == OutputFormat::Text
        && !args.effects
        && has_unverified_text_disassembly(&chunk.dialect)
    {
        writeln!(writer, "; WARNING: unverified text listing for '{}'; use inspect for exact raw words. Structured disassembly and instruction effects are unavailable.", chunk.dialect)?;
        render::render_disasm(
            &chunk.dialect,
            target_proto,
            args.raw,
            args.debug_info,
            false,
            writer,
        )?;
        return Ok(finish_with_validity(&args.file, &chunk));
    }

    let Some(listing) = TreeListing::new(&chunk.dialect, target_proto) else {
        return Ok(report_unavailable_disassembly(&chunk));
    };

    let mut diagnostics = listing.diagnostics().to_vec();
    if failed_validation_exit(&chunk).is_some() {
        let present: std::collections::HashSet<&Diagnostic> =
            listing.diagnostics().iter().collect();
        diagnostics.extend(
            chunk
                .diagnostics
                .iter()
                .filter(|diagnostic| !present.contains(diagnostic))
                .cloned(),
        );
    }

    match args.format {
        OutputFormat::Text => {
            render::render_disasm(
                &chunk.dialect,
                target_proto,
                args.raw,
                args.debug_info,
                args.effects,
                writer,
            )?;
        }
        OutputFormat::Json => {
            let doc = wrap_document(identity, interp, config, &listing, diagnostics);
            render::print_json(&doc, writer)?;
        }
        OutputFormat::Jsonl => {
            let meta = JsonlMetadataRecord {
                record_type: "metadata".to_string(),
                schema_version: JSONL_SCHEMA_VERSION,
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                input_identity: identity.clone(),
                interpretation: interp.clone(),
                analysis_configuration: config,
            };
            render::print_json_line(&meta, writer)?;
            let context = JsonlRecordContext::successful(identity, interp);
            let rows = ProtoListing::new(&chunk.dialect, target_proto)
                .expect("the tree listing exists for this dialect");
            for inst in rows.instructions() {
                let rec = JsonlDataRecord {
                    record_type: "instruction".to_string(),
                    context: context.clone(),
                    data: inst,
                };
                render::print_json_line(&rec, writer)?;
            }
            let summary = JsonlSummaryRecord {
                record_type: "summary".to_string(),
                total_records: target_proto.instructions.len(),
                diagnostic_count: diagnostics.len() + listing.dropped_diagnostics(),
                is_truncated: false,
            };
            render::print_json_line(&summary, writer)?;
        }
        OutputFormat::Dot => {
            eprintln!(
                "{}: Use 'luad cfg --format dot' for graphviz output",
                "error".red()
            );
            return Ok(ExitCode::UsageError);
        }
    }

    let errors = listing.error_count();
    if failed_validation_exit(&chunk).is_none() && errors > 0 {
        eprintln!(
            "{}: {}: disassembly as '{}' found {errors} errors; the output may be wrong",
            "error".red().bold(),
            args.file,
            chunk.dialect
        );
        return Ok(ExitCode::InvalidInput);
    }
    Ok(finish_with_validity(&args.file, &chunk))
}

fn find_proto_by_stable_id<'a>(
    proto: &'a luad_core::model::Prototype,
    target_id: &StableId,
) -> Option<&'a luad_core::model::Prototype> {
    if &proto.id == target_id {
        return Some(proto);
    }
    for child in &proto.protos {
        if let Some(found) = find_proto_by_stable_id(child, target_id) {
            return Some(found);
        }
    }
    None
}

fn handle_validate(args: ValidateArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let bytes = match read_input_bytes(&args.file) {
        Ok(b) => b,
        Err(code) => return Ok(code),
    };

    let (chunk, identity, config, interp) =
        match parse_chunk(&args.file, &bytes, args.strict, args.dialect.as_deref()) {
            Ok(c) => c,
            Err(code) => return Ok(code),
        };

    let (verdict, diagnostics) = match chunk.dialect.as_str() {
        // Parsing already validated this chunk. Repeating it would count each diagnostic
        // twice against the diagnostic limit.
        _ if matches!(chunk.verdict, Verdict::Invalid | Verdict::Incomplete) => {
            (chunk.verdict, chunk.diagnostics.clone())
        }
        "lua5.5" => luad_dialect_lua55::validate_chunk_lua55(&chunk),
        "lua5.4" => luad_dialect_lua54::validate_chunk_lua54(&chunk),
        "lua5.3" => luad_dialect_lua53::validate_chunk_lua53(&chunk),
        "lua5.2" => luad_dialect_lua52::validate_chunk_lua52(&chunk),
        profile if luad_dialect_lua51::is_lua51_profile(profile) => {
            luad_dialect_lua51::validate_chunk_lua51(&chunk)
        }
        _ => (chunk.verdict, chunk.diagnostics.clone()),
    };

    let is_limit = verdict == Verdict::Incomplete
        || diagnostics
            .iter()
            .any(|d| classify_diagnostic(d) == ExitCode::LimitExceeded);
    let is_invalid = verdict == Verdict::Invalid
        || is_limit
        || (args.strict
            && (diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error || d.severity == Severity::Warning)));

    match args.format {
        OutputFormat::Text => render::render_validate(verdict, &diagnostics, writer)?,
        OutputFormat::Json => {
            let val_resp = ValidationResponse {
                verdict,
                diagnostic_count: diagnostics.len(),
                diagnostics: diagnostics.clone(),
            };
            let doc = wrap_document(identity, interp, config, val_resp, diagnostics);
            render::print_json(&doc, writer)?;
        }
        _ => {
            eprintln!("{}: Format not supported for validate", "error".red());
            return Ok(ExitCode::UsageError);
        }
    }

    if is_limit {
        Ok(ExitCode::LimitExceeded)
    } else if is_invalid {
        Ok(ExitCode::InvalidInput)
    } else {
        Ok(ExitCode::Success)
    }
}

fn handle_capabilities(
    args: CapabilitiesArgs,
    writer: &mut impl io::Write,
) -> io::Result<ExitCode> {
    let mut manifest = luad_core::get_canonical_capabilities(env!("CARGO_PKG_VERSION"));
    if !args.evidence {
        manifest.evidence.clear();
        for d in &mut manifest.dialects {
            d.evidence.clear();
        }
    }

    match args.format {
        OutputFormat::Text => render::render_capabilities(&manifest, args.evidence, writer)?,
        OutputFormat::Json => {
            render::print_json(&manifest, writer)?;
        }
        _ => {
            return Ok(ExitCode::UsageError);
        }
    }
    Ok(ExitCode::Success)
}

fn handle_diagnostics(args: DiagnosticsArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    if matches!(args.format, OutputFormat::Jsonl | OutputFormat::Dot) {
        return Ok(ExitCode::UsageError);
    }

    let descriptors = match args.code {
        Some(code) => match luad_core::lookup_diagnostic(&code) {
            Some(desc) => vec![desc],
            None => {
                eprintln!("error: Unknown diagnostic code '{code}'");
                return Ok(ExitCode::UsageError);
            }
        },
        None => luad_core::list_diagnostics(),
    };

    match args.format {
        OutputFormat::Text => {
            render::render_diagnostic_descriptors(&descriptors, writer)?;
        }
        OutputFormat::Json => {
            let response = luad_core::build_catalog_response(descriptors);
            render::print_json(&response, writer)?;
        }
        _ => {
            return Ok(ExitCode::UsageError);
        }
    }

    Ok(ExitCode::Success)
}

fn handle_schema(args: SchemaArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let current_version = match args.name.as_str() {
        "capabilities" | "manifest" | "export" | "calls" => 2,
        _ => 1,
    };
    if args
        .schema_version
        .is_some_and(|version| version != current_version)
    {
        eprintln!(
            "{}: Schema '{}' supports major version {} in this build",
            "error".red(),
            args.name,
            current_version
        );
        return Ok(ExitCode::UsageError);
    }

    match args.name.as_str() {
        "chunk" => {
            let schema = schema_for!(MachineDocument<Chunk>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "diagnostic" => {
            let schema = schema_for!(Diagnostic);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "diagnostics" => {
            let schema = schema_for!(luad_core::DiagnosticCatalogResponse);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "instruction" => {
            let schema = schema_for!(luad_core::SemanticInstruction);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "cfg" => {
            let schema = schema_for!(MachineDocument<ControlFlowGraph>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "callees" => {
            let schema = schema_for!(MachineDocument<luad_analysis::ChunkCalleeAnalysis>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "callgraph" => {
            let schema = schema_for!(MachineDocument<luad_analysis::ChunkCallRelationAnalysis>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "calls" => {
            let schema = schema_for!(calls::CallsRecord);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "callers" => {
            let schema = schema_for!(MachineDocument<callers::CallersAnswer>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "origins" => {
            let schema = schema_for!(MachineDocument<luad_analysis::ChunkOriginAnalysis>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "xrefs" => {
            let schema = schema_for!(MachineDocument<XrefResponse>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "query" | "analysis" => {
            let schema = schema_for!(MachineDocument<QueryResponse>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "diff" => {
            let schema = schema_for!(MachineDocument<luad_analysis::ChunkDiff>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "diff-calls" => {
            let schema = schema_for!(MachineDocument<luad_analysis::CallComparison>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "capabilities" | "manifest" => {
            let schema = schema_for!(luad_core::CapabilityManifest);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "disasm" => {
            let schema = schema_for!(MachineDocument<luad_core::DisassembledPrototype>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "validate" => {
            let schema = schema_for!(MachineDocument<ValidationResponse>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "export" => {
            let schema = schema_for!(ExportRecord);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        "link" => {
            let schema = schema_for!(JsonlDataRecord<luad_analysis::CrossChunkLinkFact>);
            writeln!(
                writer,
                "{}",
                serde_json::to_string_pretty(&schema).unwrap_or_default()
            )?;
        }
        other => {
            eprintln!(
                "{}: Unknown schema '{other}'. Supported: chunk, disasm, validate, diagnostic, diagnostics, instruction, cfg, callees, callgraph, callers, calls, origins, xrefs, query, analysis, diff, diff-calls, capabilities, manifest, export, link",
                "error".red()
            );
            return Ok(ExitCode::UsageError);
        }
    }

    Ok(ExitCode::Success)
}

fn handle_completions(args: CompletionsArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let mut cmd = Cli::command();
    // `clap_complete` writes with `.expect`, so a closed stdout -- `luad completions bash |
    // head -1` -- aborted the process with a panic and exit 101 instead of the quiet exit
    // every other command gives. Its fallible `try_generate` does not fix this: not every
    // shell's implementation is fallible to the bottom, and fish's panics in a helper. The
    // script is therefore rendered into memory, where a write cannot fail, and sent to the
    // real writer through the normal error path. Its size is fixed by this CLI's own
    // definition rather than by any input, so the buffer is bounded.
    let mut script = Vec::new();
    clap_complete::generate(args.shell, &mut cmd, "luad", &mut script);
    writer.write_all(&script)?;
    Ok(ExitCode::Success)
}

fn handle_explain(args: ExplainArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let bytes = match read_input_bytes(&args.file) {
        Ok(b) => b,
        Err(code) => return Ok(code),
    };

    let (chunk, _, _, _) = match parse_chunk(&args.file, &bytes, false, args.dialect.as_deref()) {
        Ok(c) => c,
        Err(code) => return Ok(code),
    };

    let target_id: StableId = match args.target.parse() {
        Ok(id) => id,
        Err(e) => {
            eprintln!(
                "{}: Invalid target StableId '{}': {e}",
                "error".red(),
                args.target
            );
            return Ok(ExitCode::UsageError);
        }
    };

    if let Some(code) = refuse_repeated_captures(&chunk, "explain") {
        return Ok(code);
    }
    if !has_structured_disassembly(&chunk.dialect) {
        return Ok(report_unavailable_disassembly(&chunk));
    }

    match target_id {
        StableId::Instruction { proto, pc } => {
            let proto_id = StableId::Proto(proto.clone());
            let Some(target_proto) = find_proto_by_stable_id(&chunk.main_proto, &proto_id) else {
                eprintln!(
                    "{}: Prototype '{}' not found in chunk",
                    "error".red(),
                    proto_id
                );
                return Ok(ExitCode::UsageError);
            };

            let Some(listing) = ProtoListing::new(&chunk.dialect, target_proto) else {
                return Ok(report_unavailable_disassembly(&chunk));
            };
            let (Some(sem_inst), Some(disasm_inst)) =
                (listing.semantic(pc), listing.instruction(pc))
            else {
                eprintln!(
                    "{}: Instruction at PC {} not found in prototype '{}' (size {})",
                    "error".red(),
                    pc,
                    proto_id,
                    target_proto.instructions.len()
                );
                return Ok(ExitCode::UsageError);
            };

            match args.format {
                OutputFormat::Text => {
                    render::render_explain_instruction(&sem_inst, Some(&disasm_inst), writer)?
                }
                OutputFormat::Json => render::print_json(&sem_inst, writer)?,
                OutputFormat::Jsonl => render::print_jsonl(&[sem_inst], writer)?,
                OutputFormat::Dot => {
                    eprintln!("{}: DOT format not applicable to explain", "error".red());
                    return Ok(ExitCode::UsageError);
                }
            }
        }
        _ => {
            eprintln!(
                "{}: Explanation currently supports instruction targets (e.g. 'proto:0:pc:3')",
                "error".red()
            );
            return Ok(ExitCode::UsageError);
        }
    }

    Ok(finish_with_validity(&args.file, &chunk))
}

fn handle_analysis_validation_failure(
    prefix: &str,
    diags: &[luad_core::diagnostic::Diagnostic],
) -> ExitCode {
    // Analysis reports an unsupported Lua version only for a file that validates.
    let reason = if diags.iter().any(|d| d.code == "ANA-PRECOND-001") {
        "uses a Lua version that this command doesn't support"
    } else {
        "failed validation checks"
    };
    eprintln!("{}: Analysis refused: {prefix} {reason}", "error".red());
    let mut is_unsupported_format = false;
    let mut is_limit_exceeded = false;
    for d in diags {
        if d.severity == Severity::Error {
            eprintln!("  - [{}] {}", d.code, d.message);
            if d.code == "ANA-PRECOND-001" {
                is_unsupported_format = true;
                if let Some(action) = &d.suggested_action {
                    eprintln!("    {action}");
                }
            }
            if classify_diagnostic(d) == ExitCode::LimitExceeded {
                is_limit_exceeded = true;
            }
        }
    }
    print_profile_hint(diags);
    if is_limit_exceeded {
        ExitCode::LimitExceeded
    } else if is_unsupported_format {
        ExitCode::UnsupportedFormat
    } else {
        ExitCode::InvalidInput
    }
}

fn handle_cfg(args: CfgArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let bytes = match read_input_bytes(&args.file) {
        Ok(b) => b,
        Err(code) => return Ok(code),
    };

    let (chunk, identity, config, interp) =
        match parse_chunk(&args.file, &bytes, false, args.dialect.as_deref()) {
            Ok(c) => c,
            Err(code) => return Ok(code),
        };

    if let Err(diags) = validate_for_analysis(&chunk) {
        return Ok(handle_analysis_validation_failure("chunk", &diags));
    }

    let target_id: StableId = match args.proto.parse() {
        Ok(id) => id,
        Err(e) => {
            eprintln!(
                "{}: Invalid prototype selector '{}': {e}",
                "error".red(),
                args.proto
            );
            return Ok(ExitCode::UsageError);
        }
    };

    let Some(target_proto) = find_proto_by_stable_id(&chunk.main_proto, &target_id) else {
        eprintln!(
            "{}: Prototype '{}' not found in chunk",
            "error".red(),
            target_id
        );
        return Ok(ExitCode::UsageError);
    };

    let lifted = luad_analysis::lift_proto_for_dialect(&chunk.dialect, target_proto);
    let cfg = ControlFlowGraph::build(target_proto, &lifted);

    match args.format {
        OutputFormat::Text => render::render_cfg(&cfg, writer)?,
        OutputFormat::Json => {
            let doc = wrap_document(
                identity,
                interp,
                config,
                cfg.clone(),
                chunk.diagnostics.clone(),
            );
            render::print_json(&doc, writer)?;
        }
        OutputFormat::Jsonl => {
            let meta = JsonlMetadataRecord {
                record_type: "metadata".to_string(),
                schema_version: JSONL_SCHEMA_VERSION,
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                input_identity: identity.clone(),
                interpretation: interp.clone(),
                analysis_configuration: config,
            };
            render::print_json_line(&meta, writer)?;
            let context = JsonlRecordContext::successful(identity, interp);
            for block in &cfg.blocks {
                let rec = JsonlDataRecord {
                    record_type: "basic_block".to_string(),
                    context: context.clone(),
                    data: block.clone(),
                };
                render::print_json_line(&rec, writer)?;
            }
            let summary = JsonlSummaryRecord {
                record_type: "summary".to_string(),
                total_records: cfg.blocks.len(),
                diagnostic_count: chunk.diagnostics.len(),
                is_truncated: false,
            };
            render::print_json_line(&summary, writer)?;
        }
        OutputFormat::Dot => write!(writer, "{}", cfg.to_dot())?,
    }

    Ok(ExitCode::Success)
}

fn handle_callees(args: CalleesArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let bytes = match read_input_bytes(&args.file) {
        Ok(bytes) => bytes,
        Err(code) => return Ok(code),
    };
    let (chunk, identity, config, interp) =
        match parse_chunk(&args.file, &bytes, false, args.dialect.as_deref()) {
            Ok(parsed) => parsed,
            Err(code) => return Ok(code),
        };
    if !luad_analysis::follows_values(&chunk.dialect) {
        eprintln!(
            "{}: Symbolic callee analysis currently requires Lua 5.1 or 5.4",
            "error".red()
        );
        return Ok(ExitCode::UnsupportedFormat);
    }
    if let Err(diags) = validate_for_analysis(&chunk) {
        return Ok(handle_analysis_validation_failure("chunk", &diags));
    }

    let analysis = luad_analysis::analyze_chunk_callees(&chunk);
    let total_calls: usize = analysis
        .prototypes
        .iter()
        .map(|prototype| prototype.calls.len())
        .sum();
    match args.format {
        OutputFormat::Text => render::render_callees(&analysis, writer)?,
        OutputFormat::Json => render::print_json(
            &wrap_document(
                identity,
                interp,
                config,
                analysis,
                chunk.diagnostics.clone(),
            ),
            writer,
        )?,
        OutputFormat::Jsonl => {
            let metadata = JsonlMetadataRecord {
                record_type: "metadata".to_string(),
                schema_version: JSONL_SCHEMA_VERSION,
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                input_identity: identity.clone(),
                interpretation: interp.clone(),
                analysis_configuration: config,
            };
            render::print_json_line(&metadata, writer)?;
            let context = JsonlRecordContext::successful(identity, interp);
            for fact in analysis
                .prototypes
                .iter()
                .flat_map(|prototype| &prototype.calls)
            {
                let record = JsonlDataRecord {
                    record_type: "callee".to_string(),
                    context: context.clone(),
                    data: fact,
                };
                render::print_json_line(&record, writer)?;
            }
            let summary = JsonlSummaryRecord {
                record_type: "summary".to_string(),
                total_records: total_calls,
                diagnostic_count: chunk.diagnostics.len(),
                is_truncated: false,
            };
            render::print_json_line(&summary, writer)?;
        }
        OutputFormat::Dot => {
            eprintln!("{}: DOT format not applicable to callees", "error".red());
            return Ok(ExitCode::UsageError);
        }
    }
    Ok(ExitCode::Success)
}

fn handle_callgraph(args: CallgraphArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let bytes = match read_input_bytes(&args.file) {
        Ok(bytes) => bytes,
        Err(code) => return Ok(code),
    };
    let (chunk, identity, config, interpretation) =
        match parse_chunk(&args.file, &bytes, false, args.dialect.as_deref()) {
            Ok(parsed) => parsed,
            Err(code) => return Ok(code),
        };
    if !luad_analysis::follows_values(&chunk.dialect) {
        eprintln!(
            "{}: Call-relation analysis currently requires Lua 5.1 or 5.4",
            "error".red()
        );
        return Ok(ExitCode::UnsupportedFormat);
    }
    if let Err(diagnostics) = validate_for_analysis(&chunk) {
        return Ok(handle_analysis_validation_failure("chunk", &diagnostics));
    }

    let analysis = luad_analysis::analyze_chunk_call_relations(&chunk);
    let total_calls: usize = analysis
        .prototypes
        .iter()
        .map(|prototype| prototype.calls.len())
        .sum();
    match args.format {
        OutputFormat::Text => render::render_callgraph(&analysis, writer)?,
        OutputFormat::Json => render::print_json(
            &wrap_document(
                identity,
                interpretation,
                config,
                analysis,
                chunk.diagnostics.clone(),
            ),
            writer,
        )?,
        OutputFormat::Jsonl => {
            let metadata = JsonlMetadataRecord {
                record_type: "metadata".to_string(),
                schema_version: JSONL_SCHEMA_VERSION,
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                input_identity: identity.clone(),
                interpretation: interpretation.clone(),
                analysis_configuration: config,
            };
            render::print_json_line(&metadata, writer)?;
            let context = JsonlRecordContext::successful(identity, interpretation);
            for fact in analysis
                .prototypes
                .iter()
                .flat_map(|prototype| &prototype.calls)
            {
                let record = JsonlDataRecord {
                    record_type: "call_relation".to_string(),
                    context: context.clone(),
                    data: fact,
                };
                render::print_json_line(&record, writer)?;
            }
            let summary = JsonlSummaryRecord {
                record_type: "summary".to_string(),
                total_records: total_calls,
                diagnostic_count: chunk.diagnostics.len(),
                is_truncated: false,
            };
            render::print_json_line(&summary, writer)?;
        }
        OutputFormat::Dot => {
            eprintln!("{}: DOT format not applicable to callgraph", "error".red());
            return Ok(ExitCode::UsageError);
        }
    }
    Ok(ExitCode::Success)
}

fn handle_origins(args: OriginsArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let bytes = match read_input_bytes(&args.file) {
        Ok(bytes) => bytes,
        Err(code) => return Ok(code),
    };
    let (chunk, identity, config, interpretation) =
        match parse_chunk(&args.file, &bytes, false, args.dialect.as_deref()) {
            Ok(parsed) => parsed,
            Err(code) => return Ok(code),
        };
    if !luad_analysis::follows_values(&chunk.dialect) {
        eprintln!(
            "{}: Call-argument origin analysis currently requires Lua 5.1 or 5.4",
            "error".red()
        );
        return Ok(ExitCode::UnsupportedFormat);
    }
    if let Err(diagnostics) = validate_for_analysis(&chunk) {
        return Ok(handle_analysis_validation_failure("chunk", &diagnostics));
    }

    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    // Both fact kinds this analysis emits are streamed, so a prototype with a parameter
    // contract and no calls is not an empty record set on the streaming paths while the
    // document formats report it.
    let total_calls: usize = analysis
        .prototypes
        .iter()
        .map(|prototype| prototype.calls.len() + prototype.parameter_fields.len())
        .sum();
    let limit = analysis.limit_diagnostic();
    warn_missing_facts(&args.file, limit.as_ref());
    let mut diagnostics = chunk.diagnostics.clone();
    diagnostics.extend(limit.clone());
    match args.format {
        OutputFormat::Text => render::render_origins(&analysis, writer)?,
        OutputFormat::Json => render::print_json(
            &wrap_document(identity, interpretation, config, analysis, diagnostics),
            writer,
        )?,
        OutputFormat::Jsonl => {
            let metadata = JsonlMetadataRecord {
                record_type: "metadata".to_string(),
                schema_version: JSONL_SCHEMA_VERSION,
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                input_identity: identity.clone(),
                interpretation: interpretation.clone(),
                analysis_configuration: config,
            };
            render::print_json_line(&metadata, writer)?;
            let context = JsonlRecordContext::successful(identity, interpretation);
            for fact in analysis
                .prototypes
                .iter()
                .flat_map(|prototype| &prototype.calls)
            {
                let record = JsonlDataRecord {
                    record_type: "origin".to_string(),
                    context: context.clone(),
                    data: fact,
                };
                render::print_json_line(&record, writer)?;
            }
            for fact in analysis
                .prototypes
                .iter()
                .flat_map(|prototype| &prototype.parameter_fields)
            {
                let record = JsonlDataRecord {
                    record_type: "parameter_field".to_string(),
                    context: context.clone(),
                    data: fact,
                };
                render::print_json_line(&record, writer)?;
            }
            let summary = JsonlSummaryRecord {
                record_type: "summary".to_string(),
                total_records: total_calls,
                diagnostic_count: diagnostics.len(),
                is_truncated: limit.is_some(),
            };
            render::print_json_line(&summary, writer)?;
        }
        OutputFormat::Dot => {
            eprintln!("{}: DOT format not applicable to origins", "error".red());
            return Ok(ExitCode::UsageError);
        }
    }
    Ok(limit_exit(limit.as_ref()))
}

/// Says on stderr that a limit left facts out of the output, which repeats it as a diagnostic.
fn warn_missing_facts<'a>(file: &str, limits: impl IntoIterator<Item = &'a Diagnostic>) {
    for diagnostic in limits {
        eprintln!(
            "{}: {file}: {}",
            "warning".yellow().bold(),
            diagnostic.message
        );
    }
}

fn limit_exit(limit: Option<&Diagnostic>) -> ExitCode {
    match limit {
        Some(_) => ExitCode::LimitExceeded,
        None => ExitCode::Success,
    }
}

fn collect_string_targets<'a>(
    proto: &'a Prototype,
    bytes: &[u8],
    targets: &mut std::collections::HashSet<&'a StableId>,
) {
    for constant in &proto.constants {
        if constant.value.string_bytes() == Some(bytes) {
            targets.insert(&constant.id);
        }
    }
    for child in &proto.protos {
        collect_string_targets(child, bytes, targets);
    }
}

fn handle_xrefs(args: XrefsArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let bytes = match read_input_bytes(&args.file) {
        Ok(b) => b,
        Err(code) => return Ok(code),
    };

    let (chunk, identity, config, interp) =
        match parse_chunk(&args.file, &bytes, false, args.dialect.as_deref()) {
            Ok(c) => c,
            Err(code) => return Ok(code),
        };

    if let Err(diags) = validate_for_analysis(&chunk) {
        return Ok(handle_analysis_validation_failure("chunk", &diags));
    }

    let relations = luad_analysis::follows_values(&chunk.dialect)
        .then(|| luad_analysis::analyze_chunk_call_relations(&chunk));
    let index = XrefIndex::build_with_call_relations(&chunk, relations.as_ref());

    let target_id = if let Some(to_str) = &args.to {
        let to_id: StableId = match to_str.parse() {
            Ok(id) => id,
            Err(e) => {
                eprintln!("{}: Invalid target ID '{to_str}': {e}", "error".red());
                return Ok(ExitCode::UsageError);
            }
        };
        if !validate_target(&chunk, &to_id) {
            eprintln!(
                "{}: Target '{}' does not exist in chunk",
                "error".red(),
                to_id
            );
            return Ok(ExitCode::UsageError);
        }
        Some(to_id)
    } else {
        None
    };

    let source_id = if let Some(from_str) = &args.from {
        let from_id: StableId = match from_str.parse() {
            Ok(id) => id,
            Err(e) => {
                eprintln!("{}: Invalid source ID '{from_str}': {e}", "error".red());
                return Ok(ExitCode::UsageError);
            }
        };
        if !validate_target(&chunk, &from_id) {
            eprintln!(
                "{}: Source target '{}' does not exist in chunk",
                "error".red(),
                from_id
            );
            return Ok(ExitCode::UsageError);
        }
        Some(from_id)
    } else {
        None
    };

    let string_targets = args.to_string.as_ref().map(|literal| {
        let mut targets = std::collections::HashSet::new();
        collect_string_targets(&chunk.main_proto, literal.as_bytes(), &mut targets);
        targets
    });
    let matching_refs: Vec<_> = index
        .entries
        .into_iter()
        .filter(|entry| {
            target_id.as_ref().is_none_or(|id| id == &entry.target)
                && source_id.as_ref().is_none_or(|id| id == &entry.source)
                && string_targets
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&entry.target))
        })
        .collect();
    let total_count = matching_refs.len();
    // Only a call refers to a prototype by calling it, and no call refers to a string.
    let wants_calls = string_targets.is_none()
        && target_id
            .as_ref()
            .is_none_or(|id| matches!(id, StableId::Proto(_)));
    let limit = relations
        .as_ref()
        .filter(|_| wants_calls)
        .and_then(|relations| match &source_id {
            None => relations.limit_diagnostic(),
            Some(source) => relations.limit_diagnostic_for(source),
        });
    warn_missing_facts(&args.file, limit.as_ref());
    let mut diagnostics = chunk.diagnostics.clone();
    diagnostics.extend(limit.clone());

    match args.format {
        OutputFormat::Text => {
            render::render_xrefs(&matching_refs.iter().collect::<Vec<_>>(), writer)?
        }
        OutputFormat::Json => {
            let doc = wrap_document(
                identity,
                interp,
                config,
                XrefResponse {
                    target: target_id,
                    target_string: args.to_string,
                    source: source_id,
                    entries: matching_refs,
                    total_count,
                },
                diagnostics,
            );
            render::print_json(&doc, writer)?;
        }
        OutputFormat::Jsonl => {
            let meta = JsonlMetadataRecord {
                record_type: "metadata".to_string(),
                schema_version: JSONL_SCHEMA_VERSION,
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                input_identity: identity.clone(),
                interpretation: interp.clone(),
                analysis_configuration: config,
            };
            render::print_json_line(&meta, writer)?;
            let context = JsonlRecordContext::successful(identity, interp);
            for entry in &matching_refs {
                let rec = JsonlDataRecord {
                    record_type: "xref".to_string(),
                    context: context.clone(),
                    data: entry.clone(),
                };
                render::print_json_line(&rec, writer)?;
            }
            let summary = JsonlSummaryRecord {
                record_type: "summary".to_string(),
                total_records: total_count,
                diagnostic_count: diagnostics.len(),
                is_truncated: limit.is_some(),
            };
            render::print_json_line(&summary, writer)?;
        }
        OutputFormat::Dot => {
            eprintln!("{}: DOT format not applicable to xrefs", "error".red());
            return Ok(ExitCode::UsageError);
        }
    }

    Ok(limit_exit(limit.as_ref()))
}

fn handle_query(args: QueryArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    let has_file = args.file.is_some();
    let has_input_list = args.input_list.is_some();
    match (has_file, has_input_list) {
        (true, false) => {
            let file = args.file.as_ref().unwrap();
            let format = args.format.unwrap_or(OutputFormat::Json);
            let bytes = match read_input_bytes(file) {
                Ok(b) => b,
                Err(code) => return Ok(code),
            };

            let (chunk, identity, config, interp) =
                match parse_chunk(file, &bytes, args.strict, args.dialect.as_deref()) {
                    Ok(c) => c,
                    Err(code) => return Ok(code),
                };

            if let Err(diags) = validate_for_analysis(&chunk) {
                return Ok(handle_analysis_validation_failure("chunk", &diags));
            }

            let response = match execute_query(
                &chunk,
                args.r#where.as_deref(),
                args.limit,
                args.cursor.as_deref(),
            ) {
                Ok(res) => res,
                Err(e) => {
                    eprintln!("{}: Query error: {e}", "error".red());
                    return Ok(ExitCode::UsageError);
                }
            };

            let limits = &response.limit_diagnostics;
            warn_missing_facts(file, limits);
            let mut diagnostics = chunk.diagnostics.clone();
            diagnostics.extend(limits.iter().cloned());

            match format {
                OutputFormat::Text => render::render_query(&response, writer)?,
                OutputFormat::Json => {
                    let doc =
                        wrap_document(identity, interp, config, response.clone(), diagnostics);
                    render::print_json(&doc, writer)?;
                }
                OutputFormat::Jsonl => {
                    let meta = JsonlMetadataRecord {
                        record_type: "metadata".to_string(),
                        schema_version: JSONL_SCHEMA_VERSION,
                        tool_version: env!("CARGO_PKG_VERSION").to_string(),
                        input_identity: identity.clone(),
                        interpretation: interp.clone(),
                        analysis_configuration: config,
                    };
                    render::print_json_line(&meta, writer)?;
                    let context = JsonlRecordContext::successful(identity, interp);
                    for m in &response.matches {
                        let rec = JsonlDataRecord {
                            record_type: "query_match".to_string(),
                            context: context.clone(),
                            data: m.clone(),
                        };
                        render::print_json_line(&rec, writer)?;
                    }
                    let summary = JsonlSummaryRecord {
                        record_type: "summary".to_string(),
                        total_records: response.matches.len(),
                        diagnostic_count: diagnostics.len(),
                        is_truncated: response.is_truncated,
                    };
                    render::print_json_line(&summary, writer)?;
                }
                OutputFormat::Dot => {
                    eprintln!("{}: DOT format not applicable to query", "error".red());
                    return Ok(ExitCode::UsageError);
                }
            }

            Ok(limit_exit(limits.first()))
        }
        (false, true) => {
            let input_list = args.input_list.clone().unwrap();
            handle_batch_query(args, &input_list, writer)
        }
        (true, true) => {
            eprintln!(
                "{}: Cannot specify both a file and --input-list",
                "error".red()
            );
            Ok(ExitCode::UsageError)
        }
        (false, false) => {
            eprintln!(
                "{}: Either a file or --input-list must be provided",
                "error".red()
            );
            Ok(ExitCode::UsageError)
        }
    }
}

fn handle_batch_query(
    args: QueryArgs,
    input_list: &str,
    writer: &mut impl io::Write,
) -> io::Result<ExitCode> {
    let format = args.format.unwrap_or(OutputFormat::Jsonl);
    if format != OutputFormat::Jsonl {
        eprintln!(
            "{}: Batch query requires JSONL format (--format jsonl)",
            "error".red()
        );
        return Ok(ExitCode::UsageError);
    }

    if args.cursor.is_some() {
        eprintln!(
            "{}: --cursor is not supported with --input-list",
            "error".red()
        );
        return Ok(ExitCode::UsageError);
    }

    if let Some(where_expr) = args.r#where.as_deref() {
        if let Err(err) = luad_analysis::QueryExpr::parse(where_expr) {
            eprintln!("{}: Query error: {err}", "error".red());
            return Ok(ExitCode::UsageError);
        }
    }

    let file_paths = match parse_input_list(input_list) {
        Ok(paths) => paths,
        Err((msg, code)) => {
            eprintln!("{}: {msg}", "error".red());
            return Ok(code);
        }
    };

    if file_paths.is_empty() {
        eprintln!("{}: No input files provided for query", "error".red());
        return Ok(ExitCode::UsageError);
    }

    let mut succeeded_count = 0;
    let mut skipped_count = 0;
    let mut failed_count = 0;
    let mut total_matches = 0;
    let mut any_limit_exceeded = false;

    render::print_json_line(
        &QueryStartRecord {
            record_type: "query_start".to_string(),
            schema_version: JSONL_SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            total_files: file_paths.len(),
            r#where: args.r#where.clone(),
            limit: args.limit,
        },
        writer,
    )?;

    for path_str in &file_paths {
        let bytes = match read_input_bytes_with_reporting(path_str, false) {
            Ok(b) => b,
            Err(_) => {
                failed_count += 1;
                let start_rec = FileStartRecord {
                    record_type: "file_start".to_string(),
                    path: path_str.clone(),
                    sha256: String::new(),
                    byte_length: 0,
                    interpretation: None,
                };
                render::print_json_line(&start_rec, writer)?;
                let diag = Diagnostic::error(
                    "IO-001",
                    DiagnosticCategory::Structure,
                    StableId::Chunk,
                    format!("Failed to read input file '{path_str}'"),
                );
                let diag_rec = JsonlDataRecord {
                    record_type: "diagnostic".to_string(),
                    context: JsonlRecordContext::failed_read(),
                    data: diag,
                };
                render::print_json_line(&diag_rec, writer)?;
                let end_rec = FileEndRecord {
                    record_type: "file_end".to_string(),
                    path: path_str.clone(),
                    status: "failed".to_string(),
                    error: Some(format!("Failed to read input file '{path_str}'")),
                    instruction_count: 0,
                    diagnostic_count: 1,
                    is_truncated: false,
                    emitted_fact_count: 0,
                    available_fact_count: 0,
                };
                render::print_json_line(&end_rec, writer)?;
                eprintln!("error: {path_str}: {}", unreadable_reason(path_str));
                continue;
            }
        };

        let parse_res = parse_chunk_detailed(
            path_str,
            &bytes,
            args.strict,
            args.dialect.as_deref(),
            false,
        );
        let (chunk, identity, _config, interp) = match parse_res {
            Ok(c) => c,
            Err((parse_code, parse_diag)) => {
                skipped_count += 1;
                let sha256 = hex::encode(sha2::Sha256::digest(&bytes));
                let start_rec = FileStartRecord {
                    record_type: "file_start".to_string(),
                    path: path_str.clone(),
                    sha256: sha256.clone(),
                    byte_length: bytes.len(),
                    interpretation: None,
                };
                render::print_json_line(&start_rec, writer)?;
                let is_source = looks_like_text(&bytes) && unread_reason(&bytes).is_none();
                let (diag, msg) = if is_source {
                    let msg = format!("'{path_str}' looks like plain text, such as Lua source, not compiled Lua; compile Lua source with luac first");
                    let diag = Diagnostic::error(
                        "PARSE-SOURCE-001",
                        DiagnosticCategory::Parse,
                        StableId::Chunk,
                        msg.clone(),
                    );
                    (diag, msg)
                } else if parse_code == ExitCode::UnsupportedFormat
                    || unread_reason(&bytes).is_some()
                {
                    let msg = match unread_reason(&bytes) {
                        Some(reason) => format!("'{path_str}' {reason}"),
                        None => format!("Unknown or unsupported bytecode format: '{path_str}'"),
                    };
                    let mut diag = Diagnostic::error(
                        "PARSE-UNKNOWN-001",
                        DiagnosticCategory::Parse,
                        StableId::Chunk,
                        msg.clone(),
                    );
                    if let Some(underlying) = &parse_diag {
                        if let Some(loc) = &underlying.source {
                            diag = diag.with_source(loc.clone());
                        }
                        diag.evidence =
                            Some(format!("{}: {}", underlying.code, underlying.message));
                    }
                    (diag, msg)
                } else {
                    let msg = format!("Failed to parse Lua bytecode chunk '{path_str}'");
                    let mut diag = Diagnostic::error(
                        "PARSE-001",
                        DiagnosticCategory::Parse,
                        StableId::Chunk,
                        msg.clone(),
                    );
                    if let Some(underlying) = &parse_diag {
                        if let Some(loc) = &underlying.source {
                            diag = diag.with_source(loc.clone());
                        }
                        diag.evidence =
                            Some(format!("{}: {}", underlying.code, underlying.message));
                    }
                    (diag, msg)
                };
                let stderr_reason = match diag.code.as_str() {
                    "PARSE-SOURCE-001" => {
                        "looks like plain text, such as Lua source, not compiled Lua"
                    }
                    "PARSE-UNKNOWN-001" => {
                        unread_reason(&bytes).unwrap_or("unknown or unsupported bytecode format")
                    }
                    _ if parse_code == ExitCode::LimitExceeded => {
                        "too large or complex: it reached a safety limit"
                    }
                    _ => "failed to parse Lua bytecode chunk",
                };
                let parse_identity = InputIdentity {
                    path: path_str.clone(),
                    sha256,
                    byte_length: bytes.len(),
                };
                let diag_rec = JsonlDataRecord {
                    record_type: "diagnostic".to_string(),
                    context: JsonlRecordContext::failed_parse(parse_identity),
                    data: diag,
                };
                render::print_json_line(&diag_rec, writer)?;
                let end_rec = FileEndRecord {
                    record_type: "file_end".to_string(),
                    path: path_str.clone(),
                    status: "skipped".to_string(),
                    error: Some(if let Some(underlying) = &parse_diag {
                        format!("{msg}: {}", underlying.message)
                    } else {
                        msg.clone()
                    }),
                    instruction_count: 0,
                    diagnostic_count: 1,
                    is_truncated: false,
                    emitted_fact_count: 0,
                    available_fact_count: 0,
                };
                render::print_json_line(&end_rec, writer)?;
                eprintln!("error: {path_str}: {stderr_reason}");
                continue;
            }
        };

        if let Err(diags) = validate_for_analysis(&chunk) {
            failed_count += 1;
            let start_rec = FileStartRecord {
                record_type: "file_start".to_string(),
                path: identity.path.clone(),
                sha256: identity.sha256.clone(),
                byte_length: identity.byte_length,
                interpretation: Some(interp.clone()),
            };
            render::print_json_line(&start_rec, writer)?;
            let context = JsonlRecordContext::successful(identity.clone(), interp.clone());
            for diag in &diags {
                let diag_rec = JsonlDataRecord {
                    record_type: "diagnostic".to_string(),
                    context: context.clone(),
                    data: diag,
                };
                render::print_json_line(&diag_rec, writer)?;
            }
            let end_rec = FileEndRecord {
                record_type: "file_end".to_string(),
                path: identity.path.clone(),
                status: "failed".to_string(),
                error: Some("Analysis validation failed".to_string()),
                instruction_count: 0,
                diagnostic_count: diags.len(),
                is_truncated: false,
                emitted_fact_count: 0,
                available_fact_count: 0,
            };
            render::print_json_line(&end_rec, writer)?;
            eprintln!("error: {path_str}: analysis validation failed");
            continue;
        }

        render::print_json_line(
            &FileStartRecord {
                record_type: "file_start".to_string(),
                path: identity.path.clone(),
                sha256: identity.sha256.clone(),
                byte_length: identity.byte_length,
                interpretation: Some(interp.clone()),
            },
            writer,
        )?;

        let query_result = luad_analysis::query::execute_query_with_total(
            &chunk,
            args.r#where.as_deref(),
            args.limit,
            None,
        );

        let (response, available_fact_count) = match query_result {
            Ok(res) => res,
            Err(e) => {
                failed_count += 1;
                let diagnostic = Diagnostic::error(
                    "INTERNAL-IDENTITY-001",
                    DiagnosticCategory::Analysis,
                    StableId::Chunk,
                    e.to_string(),
                );
                let context = JsonlRecordContext::successful(identity.clone(), interp);
                render::print_json_line(
                    &JsonlDataRecord {
                        record_type: "diagnostic".to_string(),
                        context,
                        data: diagnostic,
                    },
                    writer,
                )?;
                render::print_json_line(
                    &FileEndRecord {
                        record_type: "file_end".to_string(),
                        path: identity.path.clone(),
                        status: "failed".to_string(),
                        error: Some(e.to_string()),
                        instruction_count: 0,
                        diagnostic_count: 1,
                        is_truncated: false,
                        emitted_fact_count: 0,
                        available_fact_count: 0,
                    },
                    writer,
                )?;
                eprintln!("error: {path_str}: query execution failed");
                continue;
            }
        };

        let context = JsonlRecordContext::successful(identity.clone(), interp);
        for m in &response.matches {
            let rec = JsonlDataRecord {
                record_type: "query_match".to_string(),
                context: context.clone(),
                data: m.clone(),
            };
            render::print_json_line(&rec, writer)?;
        }

        any_limit_exceeded |= !response.limit_diagnostics.is_empty();
        for diag in chunk.diagnostics.iter().chain(&response.limit_diagnostics) {
            let rec = JsonlDataRecord {
                record_type: "diagnostic".to_string(),
                context: context.clone(),
                data: diag,
            };
            render::print_json_line(&rec, writer)?;
        }

        succeeded_count += 1;
        total_matches += response.matches.len();

        let end_rec = FileEndRecord {
            record_type: "file_end".to_string(),
            path: identity.path.clone(),
            status: "succeeded".to_string(),
            error: None,
            instruction_count: 0,
            diagnostic_count: chunk.diagnostics.len() + response.limit_diagnostics.len(),
            is_truncated: response.is_truncated,
            emitted_fact_count: response.matches.len(),
            available_fact_count,
        };
        render::print_json_line(&end_rec, writer)?;
    }

    render::print_json_line(
        &QueryEndRecord {
            record_type: "query_end".to_string(),
            files_processed: file_paths.len(),
            files_succeeded: succeeded_count,
            files_skipped: skipped_count,
            files_failed: failed_count,
            total_matches,
        },
        writer,
    )?;

    eprintln!(
        "{succeeded_count} queried, {skipped_count} skipped, {failed_count} failed ({total_matches} matches)"
    );

    if succeeded_count == 0 || (args.strict && (skipped_count > 0 || failed_count > 0)) {
        Ok(ExitCode::InvalidInput)
    } else if any_limit_exceeded {
        Ok(ExitCode::LimitExceeded)
    } else {
        Ok(ExitCode::Success)
    }
}

/// Creates `path` and writes `bytes` to it. Anything already at `path` is an error and stays
/// as it is. If writing fails, the unfinished file is removed.
fn write_new_file(path: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes).inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })
}

fn handle_convert(args: &ConvertArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    if !matches!(args.size_t, 4 | 8) {
        eprintln!("{}: --size-t must be 4 or 8", "error".red());
        return Ok(ExitCode::UsageError);
    }
    if std::path::Path::new(&args.file).is_dir() {
        return convert::convert_folder(args, writer);
    }
    let bytes = match read_input_bytes(&args.file) {
        Ok(bytes) => bytes,
        Err(code) => return Ok(code),
    };
    let (chunk, ..) = match parse_chunk(&args.file, &bytes, false, args.dialect.as_deref()) {
        Ok(parsed) => parsed,
        Err(code) => return Ok(code),
    };
    if let Err(diagnostics) = validate_for_analysis(&chunk) {
        return Ok(handle_analysis_validation_failure("chunk", &diagnostics));
    }
    let dialect = chunk.dialect.clone();
    let has_trailing_bytes = chunk.trailing_bytes.is_some();
    let whole_floats = luad_dialect_lua51::whole_number_floats(&chunk);
    let copy = match luad_dialect_lua51::write_stock_chunk_lua51(chunk, args.size_t) {
        Ok(copy) => copy,
        Err(error) => {
            eprintln!("{}: {error}", "error".red());
            return Ok(ExitCode::UnsupportedFormat);
        }
    };
    if let Err(error) = write_new_file(std::path::Path::new(&args.output), &copy) {
        eprintln!(
            "{}: could not write '{}': {error}",
            "error".red(),
            args.output
        );
        return Ok(ExitCode::IoError);
    }
    writeln!(
        writer,
        "Wrote {} ({} to lua5.1, {}-byte size_t). Instructions, constants and debug data match the original.",
        args.output, dialect, args.size_t
    )?;
    if has_trailing_bytes {
        writeln!(writer, "Left out the bytes after the end of the chunk.")?;
    }
    if whole_floats > 0 {
        writeln!(
            writer,
            "Whole numbers stored as floats though they fit an integer, like 1.0: {whole_floats}. A decompiler can leave out the .0, because stock Lua 5.1 stores 1 and 1.0 alike."
        )?;
    }
    Ok(ExitCode::Success)
}

fn handle_diff(args: DiffArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    if let Some(selector) = args.ignore.as_deref() {
        if selector != "debug" {
            eprintln!("error: unknown --ignore selector '{selector}'; expected debug");
            return Ok(ExitCode::UsageError);
        }
    }
    let old_bytes = match read_input_bytes(&args.old_file) {
        Ok(b) => b,
        Err(code) => return Ok(code),
    };
    let new_bytes = match read_input_bytes(&args.new_file) {
        Ok(b) => b,
        Err(code) => return Ok(code),
    };

    let (old_chunk, identity, config, interp) =
        match parse_chunk(&args.old_file, &old_bytes, false, args.dialect.as_deref()) {
            Ok(c) => c,
            Err(code) => return Ok(code),
        };
    let (new_chunk, _, _, _) =
        match parse_chunk(&args.new_file, &new_bytes, false, args.dialect.as_deref()) {
            Ok(c) => c,
            Err(code) => return Ok(code),
        };

    if let Err(diags) = validate_for_analysis(&old_chunk) {
        return Ok(handle_analysis_validation_failure("old chunk", &diags));
    }

    if let Err(diags) = validate_for_analysis(&new_chunk) {
        return Ok(handle_analysis_validation_failure("new chunk", &diags));
    }

    if args.calls {
        return diff_calls(&args, (&old_chunk, &new_chunk), writer, |comparison| {
            wrap_document(identity, interp, config, comparison, vec![])
        });
    }

    if old_chunk.dialect != new_chunk.dialect && !args.semantic {
        eprintln!(
            "{}: Cross-dialect diff between '{}' and '{}' requires --semantic flag",
            "error".red(),
            old_chunk.dialect,
            new_chunk.dialect
        );
        return Ok(ExitCode::UsageError);
    }

    let ignore_debug = args.ignore.as_deref() == Some("debug");
    let diff = luad_analysis::diff_chunks(&old_chunk, &new_chunk, args.semantic, ignore_debug);

    match args.format {
        OutputFormat::Text => render::render_diff(&diff, writer)?,
        OutputFormat::Json => {
            let doc = wrap_document(identity, interp, config, diff.clone(), vec![]);
            render::print_json(&doc, writer)?;
        }
        OutputFormat::Jsonl => {
            let meta = JsonlMetadataRecord {
                record_type: "metadata".to_string(),
                schema_version: JSONL_SCHEMA_VERSION,
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
                input_identity: identity.clone(),
                interpretation: interp.clone(),
                analysis_configuration: config,
            };
            render::print_json_line(&meta, writer)?;
            let context = JsonlRecordContext::successful(identity, interp);
            let mut record_count = 0;
            // The existing JSONL diff family carries chunk-wide changes in the
            // root record, so header-only changes cannot become an empty stream.
            let mut protos = diff.proto_diffs.clone();
            if !diff.header_diffs.is_empty() {
                if !protos.iter().any(|p| p.path == ProtoPath::root()) {
                    protos.insert(
                        0,
                        luad_analysis::ProtoDiff {
                            path: ProtoPath::root(),
                            header_diffs: vec![],
                            constant_diffs: vec![],
                            upvalue_diffs: vec![],
                            instruction_diffs: vec![],
                        },
                    );
                }
                let root = protos
                    .iter_mut()
                    .find(|p| p.path == ProtoPath::root())
                    .expect("root inserted");
                root.header_diffs
                    .extend(diff.header_diffs.iter().map(|d| format!("Chunk: {d}")));
            }
            for proto_diff in protos {
                let rec = JsonlDataRecord {
                    record_type: "diff_prototype".to_string(),
                    context: context.clone(),
                    data: proto_diff,
                };
                render::print_json_line(&rec, writer)?;
                record_count += 1;
            }
            let summary = JsonlSummaryRecord {
                record_type: "summary".to_string(),
                total_records: record_count,
                diagnostic_count: 0,
                is_truncated: false,
            };
            render::print_json_line(&summary, writer)?;
        }
        OutputFormat::Dot => {
            eprintln!("{}: DOT format not applicable to diff", "error".red());
            return Ok(ExitCode::UsageError);
        }
    }

    Ok(ExitCode::Success)
}

/// `luad diff --calls`: the calls that only one of two files makes.
fn diff_calls<D: serde::Serialize>(
    args: &DiffArgs,
    (old, new): (&Chunk, &Chunk),
    writer: &mut impl io::Write,
    document: impl FnOnce(luad_analysis::CallComparison) -> D,
) -> io::Result<ExitCode> {
    if !matches!(args.format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!(
            "{}: diff --calls supports --format text or json",
            "error".red()
        );
        return Ok(ExitCode::UsageError);
    }
    for (path, chunk) in [(&args.old_file, old), (&args.new_file, new)] {
        if !luad_analysis::follows_values(&chunk.dialect) {
            eprintln!(
                "{}: diff --calls needs Lua 5.1 or 5.4 files; {path} is {}",
                "error".red(),
                chunk.dialect
            );
            return Ok(ExitCode::UnsupportedFormat);
        }
    }
    let is_lua54 = |chunk: &Chunk| chunk.dialect == "lua5.4";
    if is_lua54(old) != is_lua54(new) {
        eprintln!(
            "{}: diff --calls needs two files for the same Lua version; these are {} and {}",
            "error".red(),
            old.dialect,
            new.dialect
        );
        return Ok(ExitCode::UsageError);
    }
    let comparison = luad_analysis::compare_calls(old, new);
    if comparison.is_limited {
        eprintln!(
            "{}: these files are too large to compare every call",
            "error".red()
        );
    }
    let code = if comparison.is_limited {
        ExitCode::LimitExceeded
    } else {
        ExitCode::Success
    };
    if args.format == OutputFormat::Json {
        render::print_json(&document(comparison), writer)?;
    } else if code == ExitCode::Success {
        render::render_call_comparison(&comparison, &args.old_file, &args.new_file, writer)?;
    }
    Ok(code)
}

fn export_family_available(dialect: &str, family: ExportFactFamily) -> bool {
    let known = luad_dialect_lua51::is_lua51_profile(dialect)
        || matches!(dialect, "lua5.2" | "lua5.3" | "lua5.4" | "lua5.5");
    if !known {
        return false;
    }
    match family {
        ExportFactFamily::Prototype | ExportFactFamily::Constant | ExportFactFamily::Upvalue => {
            true
        }
        ExportFactFamily::Instruction | ExportFactFamily::Xref => {
            has_structured_disassembly(dialect)
        }
        ExportFactFamily::Callee | ExportFactFamily::Origin | ExportFactFamily::CallRelation => {
            luad_analysis::follows_values(dialect)
        }
        ExportFactFamily::PrototypeIdentity => luad_dialect_lua51::is_lua51_profile(dialect),
    }
}

#[derive(Debug, Clone)]
struct ExportFactSelection {
    families: std::collections::BTreeSet<ExportFactFamily>,
    explicit: bool,
}

impl ExportFactSelection {
    fn parse(value: Option<&str>) -> Result<Self, String> {
        let Some(value) = value else {
            return Ok(Self {
                families: EXPORT_FACT_FAMILIES.into_iter().collect(),
                explicit: false,
            });
        };

        if value.is_empty() {
            return Err("--facts requires a non-empty comma-separated family list".to_string());
        }

        let mut families = std::collections::BTreeSet::new();
        for name in value.split(',') {
            let Some(family) = ExportFactFamily::parse(name) else {
                return Err(format!(
                    "unknown export fact family '{name}'. Valid families: {}",
                    SORTED_FACT_FAMILY_NAMES.join(", ")
                ));
            };
            if !families.insert(family) {
                return Err(format!("duplicate export fact family '{name}'"));
            }
        }

        Ok(Self {
            families,
            explicit: true,
        })
    }

    fn unavailable_for(&self, dialect: &str) -> Vec<ExportFactFamily> {
        if !self.explicit && has_structured_disassembly(dialect) {
            // The implicit selection leaves out what Lua 5.4 does not have.
            return vec![];
        }
        self.families
            .iter()
            .copied()
            .filter(|family| !export_family_available(dialect, *family))
            .collect()
    }

    /// Whether any selected family interprets instruction words. The remaining families
    /// copy length-delimited fields, so a wrong opcode reading cannot affect them.
    ///
    /// Lua 5.1 stores no capture descriptors. Its upvalue facts come from the MOVE and
    /// GETUPVAL words after each CLOSURE, so there they count as interpreted.
    fn interprets_instructions(&self, dialect: &str) -> bool {
        self.families.iter().any(|family| match family {
            ExportFactFamily::Prototype | ExportFactFamily::Constant => false,
            ExportFactFamily::Upvalue => luad_dialect_lua51::is_lua51_profile(dialect),
            _ => true,
        })
    }

    fn includes(&self, family: ExportFactFamily) -> bool {
        self.families.contains(&family)
    }

    fn includes_proto_tree_family(&self) -> bool {
        [
            ExportFactFamily::Prototype,
            ExportFactFamily::PrototypeIdentity,
            ExportFactFamily::Instruction,
            ExportFactFamily::Constant,
            ExportFactFamily::Upvalue,
        ]
        .into_iter()
        .any(|family| self.includes(family))
    }

    fn explicit_names(&self) -> Option<Vec<String>> {
        self.explicit.then(|| {
            EXPORT_FACT_FAMILIES
                .iter()
                .copied()
                .filter(|family| self.includes(*family))
                .map(|family| family.as_str().to_string())
                .collect()
        })
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
struct ExportProtoMeta {
    id: StableId,
    path: ProtoPath,
    source_name: Option<Arc<str>>,
    line_defined: usize,
    last_line_defined: usize,
    numparams: usize,
    is_vararg: bool,
    maxstacksize: usize,
    instructions_count: usize,
    constants_count: usize,
    upvalues_count: usize,
    protos_count: usize,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(tag = "record_type", rename_all = "snake_case")]
enum ExportRecord {
    ExportStart {
        schema_version: u32,
        tool_version: String,
        total_files: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        fact_families: Option<Vec<String>>,
    },
    FileStart {
        path: String,
        sha256: String,
        byte_length: usize,
        interpretation: Option<ResolvedInterpretation>,
    },
    Prototype {
        context: JsonlRecordContext,
        data: ExportProtoMeta,
    },
    Instruction {
        context: JsonlRecordContext,
        data: luad_core::DisassembledInstruction,
    },
    Constant {
        context: JsonlRecordContext,
        data: luad_core::model::Constant,
    },
    Upvalue {
        context: JsonlRecordContext,
        data: luad_core::model::UpvalueDesc,
    },
    Xref {
        context: JsonlRecordContext,
        data: luad_analysis::XrefEntry,
    },
    Callee {
        context: JsonlRecordContext,
        data: luad_analysis::CalleeFact,
    },
    CallRelation {
        context: JsonlRecordContext,
        data: luad_analysis::CallRelationFact,
    },
    PrototypeIdentity {
        context: JsonlRecordContext,
        data: luad_analysis::PrototypeIdentityFact,
    },
    ParameterField {
        context: JsonlRecordContext,
        data: luad_analysis::ParameterFieldFact,
    },
    Origin {
        context: JsonlRecordContext,
        data: luad_analysis::CallOriginFact,
    },
    CrossChunkLink {
        context: JsonlRecordContext,
        data: luad_analysis::CrossChunkLinkFact,
    },
    Diagnostic {
        context: JsonlRecordContext,
        data: luad_core::Diagnostic,
    },
    FileEnd {
        path: String,
        status: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        instruction_count: usize,
        diagnostic_count: usize,
        is_truncated: bool,
        emitted_fact_count: usize,
        available_fact_count: usize,
    },
    ExportEnd {
        files_processed: usize,
        files_succeeded: usize,
        files_skipped: usize,
        files_failed: usize,
        total_instructions: usize,
    },
}

struct FactEmitter<'a, W: io::Write> {
    writer: &'a mut W,
    context: JsonlRecordContext,
    max_facts: Option<usize>,
    emitted_count: usize,
    instruction_count: usize,
}

impl<'a, W: io::Write> FactEmitter<'a, W> {
    fn new(writer: &'a mut W, context: JsonlRecordContext, max_facts: Option<usize>) -> Self {
        Self {
            writer,
            context,
            max_facts,
            emitted_count: 0,
            instruction_count: 0,
        }
    }

    fn should_emit(&self) -> bool {
        match self.max_facts {
            Some(limit) => self.emitted_count < limit,
            None => true,
        }
    }

    fn emit_fact<T: serde::Serialize>(&mut self, record_type: &str, data: &T) -> io::Result<bool> {
        if !self.should_emit() {
            return Ok(false);
        }
        let rec = JsonlDataRecord {
            record_type: record_type.to_string(),
            context: self.context.clone(),
            data,
        };
        render::print_json_line(&rec, self.writer)?;
        self.emitted_count += 1;
        Ok(true)
    }

    fn emit_instruction(&mut self, inst: &luad_core::DisassembledInstruction) -> io::Result<bool> {
        if !self.should_emit() {
            return Ok(false);
        }
        let rec = JsonlDataRecord {
            record_type: "instruction".to_string(),
            context: self.context.clone(),
            data: inst,
        };
        render::print_json_line(&rec, self.writer)?;
        self.emitted_count += 1;
        self.instruction_count += 1;
        Ok(true)
    }
}

fn count_available_facts_proto_tree(proto: &Prototype, selection: &ExportFactSelection) -> usize {
    let mut count = 0;
    if selection.includes(ExportFactFamily::Prototype) {
        count += 1;
    }
    if selection.includes(ExportFactFamily::Instruction) {
        count += proto.instructions.len();
    }
    if selection.includes(ExportFactFamily::Constant) {
        count += proto.constants.len();
    }
    if selection.includes(ExportFactFamily::Upvalue) {
        count += proto.upvalues.len();
    }
    for child in &proto.protos {
        count += count_available_facts_proto_tree(child, selection);
    }
    count
}

fn emit_export_proto_tree<W: io::Write>(
    proto: &Prototype,
    dialect: &str,
    identities: &BTreeMap<StableId, luad_analysis::PrototypeIdentityFact>,
    selection: &ExportFactSelection,
    emitter: &mut FactEmitter<'_, W>,
) -> io::Result<()> {
    if !emitter.should_emit() {
        return Ok(());
    }

    if selection.includes(ExportFactFamily::Prototype) {
        let proto_meta = ExportProtoMeta {
            id: proto.id.clone(),
            path: proto.path.clone(),
            source_name: proto.source_name.as_ref().map(|s| s.display.clone()),
            line_defined: proto.line_defined,
            last_line_defined: proto.last_line_defined,
            numparams: proto.numparams as usize,
            is_vararg: proto.is_vararg != 0,
            maxstacksize: proto.maxstacksize as usize,
            instructions_count: proto.instructions.len(),
            constants_count: proto.constants.len(),
            upvalues_count: proto.upvalues.len(),
            protos_count: proto.protos.len(),
        };
        if !emitter.emit_fact("prototype", &proto_meta)? {
            return Ok(());
        }
    }

    if selection.includes(ExportFactFamily::PrototypeIdentity) {
        if let Some(identity) = identities.get(&proto.id) {
            if !emitter.emit_fact("prototype_identity", identity)? {
                return Ok(());
            }
        }
    }

    if selection.includes(ExportFactFamily::Instruction) {
        let listing = ProtoListing::new(dialect, proto)
            .expect("selected instruction facts require disassembly");
        for inst in listing.instructions() {
            if !emitter.emit_instruction(&inst)? {
                return Ok(());
            }
        }
    }

    if selection.includes(ExportFactFamily::Constant) {
        for c in &proto.constants {
            if !emitter.emit_fact("constant", c)? {
                return Ok(());
            }
        }
    }

    if selection.includes(ExportFactFamily::Upvalue) {
        for u in &proto.upvalues {
            if !emitter.emit_fact("upvalue", u)? {
                return Ok(());
            }
        }
    }

    for child in &proto.protos {
        if !emitter.should_emit() {
            return Ok(());
        }
        emit_export_proto_tree(child, dialect, identities, selection, emitter)?;
    }

    Ok(())
}

fn handle_export(args: ExportArgs, writer: &mut impl io::Write) -> io::Result<ExitCode> {
    if args.format != OutputFormat::Jsonl {
        eprintln!(
            "{}: Export command requires JSONL format (--format jsonl)",
            "error".red()
        );
        return Ok(ExitCode::UsageError);
    }

    let fact_selection = match ExportFactSelection::parse(args.facts.as_deref()) {
        Ok(selection) => selection,
        Err(error) => {
            eprintln!("{}: {error}", "error".red());
            return Ok(ExitCode::UsageError);
        }
    };

    let link_convention = match args.link_convention.as_deref() {
        Some(s) => match luad_analysis::LinkConvention::parse(s) {
            Some(conv) => Some(conv),
            None => {
                eprintln!(
                    "{}: unknown link convention '{s}'. Supported conventions: {}",
                    "error".red(),
                    luad_analysis::LinkConvention::all_names().join(", ")
                );
                return Ok(ExitCode::UsageError);
            }
        },
        None => None,
    };

    let mut file_paths = args.files;

    if let Some(list_file) = &args.input_list {
        match parse_input_list(list_file) {
            Ok(paths) => file_paths.extend(paths),
            Err((msg, code)) => {
                eprintln!("{}: {msg}", "error".red());
                return Ok(code);
            }
        }
    }

    if file_paths.is_empty() {
        eprintln!("{}: No input files provided for export", "error".red());
        return Ok(ExitCode::UsageError);
    }

    if link_convention.is_some() && file_paths.iter().any(|p| p == "-") {
        eprintln!("error: --link-convention requires replayable file inputs; bytecode stdin '-' cannot be indexed twice");
        return Ok(ExitCode::UsageError);
    }
    let mut module_export_index = luad_analysis::ModuleExportIndex::default();
    let mut any_limit_exceeded = false;
    if let Some(convention) = link_convention {
        let mut index_paths: Vec<_> = file_paths.iter().collect();
        index_paths.sort();
        index_paths.dedup();
        for path_str in index_paths {
            let mut indexed = false;
            if let Ok(bytes) = read_input_bytes_with_reporting(path_str, false) {
                if let Ok((chunk, identity, _config, _interp)) = parse_chunk_detailed(
                    path_str,
                    &bytes,
                    args.strict,
                    args.dialect.as_deref(),
                    false,
                ) {
                    luad_analysis::index_chunk_module_exports(
                        &identity,
                        &chunk,
                        convention,
                        &mut module_export_index,
                    );
                    indexed = true;
                }
            }
            if !indexed {
                // An unreadable/unparsed provider may conceal another definition.
                module_export_index
                    .dynamic_artifacts
                    .insert(path_str.clone());
            }
        }
        if module_export_index.export_limit_exceeded {
            any_limit_exceeded = true;
        }
    }

    let mut succeeded_count = 0;
    let mut skipped_count = 0;
    let mut failed_count = 0;
    let mut other_numbering: Option<(usize, String)> = None;
    let mut inferred: BTreeMap<String, usize> = BTreeMap::new();
    let mut inferred_opentx = 0usize;
    let (mut lnum32_fit, mut lnum32_unfit, mut lnum32_undecided) = (0_usize, 0_usize, 0_usize);
    let mut total_instructions = 0;

    render::print_json_line(
        &ExportStartRecord {
            record_type: "export_start".to_string(),
            schema_version: JSONL_SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            total_files: file_paths.len(),
            fact_families: fact_selection.explicit_names(),
        },
        writer,
    )?;

    for path_str in &file_paths {
        let bytes = match read_input_bytes_with_reporting(path_str, false) {
            Ok(b) => b,
            Err(_) => {
                failed_count += 1;
                let start_rec = FileStartRecord {
                    record_type: "file_start".to_string(),
                    path: path_str.clone(),
                    sha256: String::new(),
                    byte_length: 0,
                    interpretation: None,
                };
                render::print_json_line(&start_rec, writer)?;
                let diag = Diagnostic::error(
                    "IO-001",
                    DiagnosticCategory::Structure,
                    StableId::Chunk,
                    format!("Failed to read input file '{path_str}'"),
                );
                let diag_rec = JsonlDataRecord {
                    record_type: "diagnostic".to_string(),
                    context: JsonlRecordContext::failed_read(),
                    data: diag,
                };
                render::print_json_line(&diag_rec, writer)?;
                let end_rec = FileEndRecord {
                    record_type: "file_end".to_string(),
                    path: path_str.clone(),
                    status: "failed".to_string(),
                    error: Some(format!("Failed to read input file '{path_str}'")),
                    instruction_count: 0,
                    diagnostic_count: 1,
                    is_truncated: false,
                    emitted_fact_count: 0,
                    available_fact_count: 0,
                };
                render::print_json_line(&end_rec, writer)?;
                eprintln!("error: {path_str}: {}", unreadable_reason(path_str));
                continue;
            }
        };

        let parse_res = parse_chunk_detailed(
            path_str,
            &bytes,
            args.strict,
            args.dialect.as_deref(),
            false,
        );
        let (chunk, identity, _config, interp) = match parse_res {
            Ok(c) => c,
            Err((parse_code, parse_diag)) => {
                skipped_count += 1;
                let sha256 = hex::encode(sha2::Sha256::digest(&bytes));
                let start_rec = FileStartRecord {
                    record_type: "file_start".to_string(),
                    path: path_str.clone(),
                    sha256: sha256.clone(),
                    byte_length: bytes.len(),
                    interpretation: None,
                };
                render::print_json_line(&start_rec, writer)?;
                let is_source = looks_like_text(&bytes) && unread_reason(&bytes).is_none();
                let (diag, msg) = if is_source {
                    let msg = format!("'{path_str}' looks like plain text, such as Lua source, not compiled Lua; compile Lua source with luac first");
                    let diag = Diagnostic::error(
                        "PARSE-SOURCE-001",
                        DiagnosticCategory::Parse,
                        StableId::Chunk,
                        msg.clone(),
                    );
                    (diag, msg)
                } else if parse_code == ExitCode::UnsupportedFormat
                    || unread_reason(&bytes).is_some()
                {
                    let msg = match unread_reason(&bytes) {
                        Some(reason) => format!("'{path_str}' {reason}"),
                        None => format!("Unknown or unsupported bytecode format: '{path_str}'"),
                    };
                    let mut diag = Diagnostic::error(
                        "PARSE-UNKNOWN-001",
                        DiagnosticCategory::Parse,
                        StableId::Chunk,
                        msg.clone(),
                    );
                    if let Some(underlying) = &parse_diag {
                        if let Some(loc) = &underlying.source {
                            diag = diag.with_source(loc.clone());
                        }
                        diag.evidence =
                            Some(format!("{}: {}", underlying.code, underlying.message));
                    }
                    (diag, msg)
                } else {
                    let msg = format!("Failed to parse Lua bytecode chunk '{path_str}'");
                    let mut diag = Diagnostic::error(
                        "PARSE-001",
                        DiagnosticCategory::Parse,
                        StableId::Chunk,
                        msg.clone(),
                    );
                    if let Some(underlying) = &parse_diag {
                        if let Some(loc) = &underlying.source {
                            diag = diag.with_source(loc.clone());
                        }
                        diag.evidence =
                            Some(format!("{}: {}", underlying.code, underlying.message));
                    }
                    (diag, msg)
                };
                let stderr_reason = match diag.code.as_str() {
                    "PARSE-SOURCE-001" => {
                        "looks like plain text, such as Lua source, not compiled Lua"
                    }
                    "PARSE-UNKNOWN-001" => {
                        unread_reason(&bytes).unwrap_or("unknown or unsupported bytecode format")
                    }
                    _ if parse_code == ExitCode::LimitExceeded => {
                        "too large or complex: it reached a safety limit"
                    }
                    _ => "failed to parse Lua bytecode chunk",
                };
                let parse_identity = InputIdentity {
                    path: path_str.clone(),
                    sha256,
                    byte_length: bytes.len(),
                };
                let diag_rec = JsonlDataRecord {
                    record_type: "diagnostic".to_string(),
                    context: JsonlRecordContext::failed_parse(parse_identity),
                    data: diag,
                };
                render::print_json_line(&diag_rec, writer)?;
                let end_rec = FileEndRecord {
                    record_type: "file_end".to_string(),
                    path: path_str.clone(),
                    status: "skipped".to_string(),
                    error: Some(if let Some(underlying) = &parse_diag {
                        format!("{msg}: {}", underlying.message)
                    } else {
                        msg.clone()
                    }),
                    instruction_count: 0,
                    diagnostic_count: 1,
                    is_truncated: false,
                    emitted_fact_count: 0,
                    available_fact_count: 0,
                };
                render::print_json_line(&end_rec, writer)?;
                eprintln!("error: {path_str}: {stderr_reason}");
                continue;
            }
        };

        render::print_json_line(
            &FileStartRecord {
                record_type: "file_start".to_string(),
                path: identity.path.clone(),
                sha256: identity.sha256.clone(),
                byte_length: identity.byte_length,
                interpretation: Some(interp.clone()),
            },
            writer,
        )?;

        if interp.selection_mode == SelectionMode::Inferred {
            if chunk.dialect == "lua5.2" {
                inferred_opentx += 1;
            } else {
                *inferred.entry(chunk.dialect.clone()).or_default() += 1;
            }
        }
        // Under --dialect, a failure says nothing about the numberings that weren't tried.
        if args.dialect.is_none() && chunk.dialect.starts_with("lua5.1-lnum32") {
            let undecided = chunk
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "L51-PROFILE-001");
            match chunk.verdict {
                // Checking one of the numberings stopped at its limit, so it may still fit.
                Verdict::Incomplete => lnum32_undecided += 1,
                Verdict::Invalid if undecided => lnum32_undecided += 1,
                Verdict::Invalid => lnum32_unfit += 1,
                _ => lnum32_fit += 1,
            }
        }

        let unavailable = fact_selection.unavailable_for(&chunk.dialect);
        if !unavailable.is_empty() {
            failed_count += 1;
            let families = unavailable
                .iter()
                .map(|family| family.as_str())
                .collect::<Vec<_>>()
                .join(",");
            let diagnostic = Diagnostic::error(
                "ANA-PRECOND-001", DiagnosticCategory::Analysis, StableId::Chunk,
                format!("Export facts [{families}] are unavailable for profile '{}'; use inspect or export --facts prototype,constant,upvalue", chunk.dialect),
            ).with_source(chunk.header.source.clone());
            let message = diagnostic.message.clone();
            let context = JsonlRecordContext::successful(identity.clone(), interp);
            // Availability failure cannot conceal an earlier bounded parse cutoff.
            for item in chunk.diagnostics.iter().chain(std::iter::once(&diagnostic)) {
                if classify_diagnostic(item) == ExitCode::LimitExceeded {
                    any_limit_exceeded = true;
                }
                render::print_json_line(
                    &JsonlDataRecord {
                        record_type: "diagnostic".to_string(),
                        context: context.clone(),
                        data: item,
                    },
                    writer,
                )?;
            }
            render::print_json_line(
                &FileEndRecord {
                    record_type: "file_end".to_string(),
                    path: identity.path.clone(),
                    status: "failed".to_string(),
                    error: Some(message.clone()),
                    instruction_count: 0,
                    diagnostic_count: chunk.diagnostics.len() + 1,
                    is_truncated: false,
                    emitted_fact_count: 0,
                    available_fact_count: 0,
                },
                writer,
            )?;
            eprintln!("error: {}: {message}", identity.path);
            continue;
        }
        if failed_validation_exit(&chunk).is_some()
            && (link_convention.is_some() || fact_selection.interprets_instructions(&chunk.dialect))
        {
            failed_count += 1;
            let message = format!(
                "Chunk failed validation as '{}' ({}), so instruction-derived facts were not exported; run validate for details or export --facts {}{}",
                chunk.dialect,
                error_count_text(&chunk.diagnostics),
                if luad_dialect_lua51::is_lua51_profile(&chunk.dialect) {
                    "prototype,constant"
                } else {
                    "prototype,constant,upvalue"
                },
                if link_convention.is_some() {
                    " without --link-convention"
                } else {
                    ""
                }
            );
            let context = JsonlRecordContext::successful(identity.clone(), interp);
            for item in &chunk.diagnostics {
                if let ("L51-PROFILE-001", Some(action)) = (&*item.code, &item.suggested_action) {
                    other_numbering.get_or_insert_with(|| (0, action.clone())).0 += 1;
                }
                if classify_diagnostic(item) == ExitCode::LimitExceeded {
                    any_limit_exceeded = true;
                }
                render::print_json_line(
                    &JsonlDataRecord {
                        record_type: "diagnostic".to_string(),
                        context: context.clone(),
                        data: item,
                    },
                    writer,
                )?;
            }
            render::print_json_line(
                &FileEndRecord {
                    record_type: "file_end".to_string(),
                    path: identity.path.clone(),
                    status: "failed".to_string(),
                    error: Some(message.clone()),
                    instruction_count: 0,
                    diagnostic_count: chunk.diagnostics.len(),
                    is_truncated: false,
                    emitted_fact_count: 0,
                    available_fact_count: 0,
                },
                writer,
            )?;
            eprintln!("error: {}: {message}", identity.path);
            continue;
        }
        let is_lua51_profile = luad_dialect_lua51::is_lua51_profile(&chunk.dialect);
        let prototype_identity_analysis =
            if fact_selection.includes(ExportFactFamily::PrototypeIdentity) && is_lua51_profile {
                match luad_analysis::analyze_chunk_prototype_identities(&chunk) {
                    Ok(analysis) => Some(analysis),
                    Err(error) => {
                        failed_count += 1;
                        let diagnostic = Diagnostic::error(
                            "INTERNAL-IDENTITY-001",
                            DiagnosticCategory::Analysis,
                            StableId::Chunk,
                            error.to_string(),
                        );
                        let context = JsonlRecordContext::successful(identity.clone(), interp);
                        render::print_json_line(
                            &JsonlDataRecord {
                                record_type: "diagnostic".to_string(),
                                context,
                                data: diagnostic,
                            },
                            writer,
                        )?;
                        render::print_json_line(
                            &FileEndRecord {
                                record_type: "file_end".to_string(),
                                path: identity.path.clone(),
                                status: "failed".to_string(),
                                error: Some(error.to_string()),
                                instruction_count: 0,
                                diagnostic_count: 1,
                                is_truncated: false,
                                emitted_fact_count: 0,
                                available_fact_count: 0,
                            },
                            writer,
                        )?;
                        eprintln!("error: {path_str}: prototype identity analysis failed");
                        continue;
                    }
                }
            } else {
                None
            };
        let prototype_identities = prototype_identity_analysis
            .as_ref()
            .map(|analysis| {
                analysis
                    .prototypes
                    .iter()
                    .cloned()
                    .map(|fact| (fact.proto_id.clone(), fact))
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();
        let follows_values = luad_analysis::follows_values(&chunk.dialect);
        let selected = |family: ExportFactFamily| follows_values && fact_selection.includes(family);
        let needs_relations =
            selected(ExportFactFamily::Xref) || selected(ExportFactFamily::CallRelation);
        let (callee_analysis, call_relation_analysis) =
            match (selected(ExportFactFamily::Callee), needs_relations) {
                (true, true) => {
                    let (callees, relations) =
                        luad_analysis::analyze_chunk_callees_and_relations(&chunk);
                    (Some(callees), Some(relations))
                }
                (true, false) => (Some(luad_analysis::analyze_chunk_callees(&chunk)), None),
                (false, true) => (
                    None,
                    Some(luad_analysis::analyze_chunk_call_relations(&chunk)),
                ),
                (false, false) => (None, None),
            };
        let xref_index = fact_selection
            .includes(ExportFactFamily::Xref)
            .then(|| XrefIndex::build_with_call_relations(&chunk, call_relation_analysis.as_ref()));
        let xref_limit = call_relation_analysis
            .as_ref()
            .filter(|_| fact_selection.includes(ExportFactFamily::Xref))
            .and_then(luad_analysis::ChunkCallRelationAnalysis::limit_diagnostic);
        let call_relation_analysis = call_relation_analysis
            .filter(|_| fact_selection.includes(ExportFactFamily::CallRelation));
        let available_callee_count = callee_analysis
            .as_ref()
            .map(|analysis| {
                analysis
                    .prototypes
                    .iter()
                    .map(|prototype| prototype.calls.len())
                    .sum::<usize>()
            })
            .unwrap_or(0);
        let origin_analysis = selected(ExportFactFamily::Origin)
            .then(|| luad_analysis::analyze_chunk_origins(&chunk));
        let available_origin_count = origin_analysis
            .as_ref()
            .map(|analysis| {
                analysis
                    .prototypes
                    .iter()
                    .map(|prototype| prototype.calls.len() + prototype.parameter_fields.len())
                    .sum::<usize>()
            })
            .unwrap_or(0);
        let available_call_relation_count = call_relation_analysis
            .as_ref()
            .map(|analysis| {
                analysis
                    .prototypes
                    .iter()
                    .map(|prototype| prototype.calls.len())
                    .sum::<usize>()
            })
            .unwrap_or(0);
        let link_result = if let Some(convention) = link_convention {
            luad_analysis::resolve_chunk_links(&identity, &chunk, &module_export_index, convention)
        } else {
            luad_analysis::ChunkLinkResult::default()
        };
        let link_facts = link_result.facts;
        let link_diagnostics = link_result.diagnostics;
        let available_link_count = link_facts.len();
        let available_fact_count =
            count_available_facts_proto_tree(&chunk.main_proto, &fact_selection)
                + xref_index
                    .as_ref()
                    .map(|index| index.entries.len())
                    .unwrap_or(0)
                + available_callee_count
                + available_origin_count
                + available_call_relation_count
                + available_link_count
                + prototype_identities.len();

        let context = JsonlRecordContext::successful(identity.clone(), interp);
        let mut emitter = FactEmitter::new(writer, context.clone(), args.max_facts_per_file);
        if fact_selection.includes_proto_tree_family() {
            emit_export_proto_tree(
                &chunk.main_proto,
                &chunk.dialect,
                &prototype_identities,
                &fact_selection,
                &mut emitter,
            )?;
        }

        if let Some(index) = &xref_index {
            for entry in &index.entries {
                if !emitter.emit_fact("xref", entry)? {
                    break;
                }
            }
        }

        if let Some(analysis) = &callee_analysis {
            'callees: for prototype in &analysis.prototypes {
                for fact in &prototype.calls {
                    if !emitter.emit_fact("callee", fact)? {
                        break 'callees;
                    }
                }
            }
        }

        if let Some(analysis) = &origin_analysis {
            // The `origin` family covers both fact kinds this analysis emits. A prototype
            // with a parameter contract and no calls must not export as nothing, or the
            // contract is absent from the composition path that the recipes are written
            // against while the document formats report it.
            'origins: for prototype in &analysis.prototypes {
                for fact in &prototype.calls {
                    if !emitter.emit_fact("origin", fact)? {
                        break 'origins;
                    }
                }
                for fact in &prototype.parameter_fields {
                    if !emitter.emit_fact("parameter_field", fact)? {
                        break 'origins;
                    }
                }
            }
        }

        if let Some(analysis) = &call_relation_analysis {
            'call_relations: for prototype in &analysis.prototypes {
                for fact in &prototype.calls {
                    if !emitter.emit_fact("call_relation", fact)? {
                        break 'call_relations;
                    }
                }
            }
        }

        if !link_facts.is_empty() {
            'links: for link in &link_facts {
                if !emitter.emit_fact("cross_chunk_link", link)? {
                    break 'links;
                }
            }
        }

        let emitted_count = emitter.emitted_count;
        let instruction_count = emitter.instruction_count;
        drop(emitter);

        let mut file_diagnostics = chunk.diagnostics.clone();
        let limit = origin_analysis
            .as_ref()
            .and_then(luad_analysis::ChunkOriginAnalysis::limit_diagnostic);
        for diag in link_diagnostics.into_iter().chain(limit).chain(xref_limit) {
            if !file_diagnostics.iter().any(|d| d.code == diag.code) {
                file_diagnostics.push(diag);
            }
        }
        let facts_missing = file_diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code.starts_with("ANA-LIMIT-"));

        for diag in &file_diagnostics {
            if classify_diagnostic(diag) == ExitCode::LimitExceeded {
                any_limit_exceeded = true;
            }
            let rec = JsonlDataRecord {
                record_type: "diagnostic".to_string(),
                context: context.clone(),
                data: diag,
            };
            render::print_json_line(&rec, writer)?;
        }

        succeeded_count += 1;
        total_instructions += instruction_count;

        let is_truncated = facts_missing || emitted_count < available_fact_count;
        let end_rec = FileEndRecord {
            record_type: "file_end".to_string(),
            path: identity.path.clone(),
            status: "succeeded".to_string(),
            error: None,
            instruction_count,
            diagnostic_count: file_diagnostics.len(),
            is_truncated,
            emitted_fact_count: emitted_count,
            available_fact_count,
        };
        render::print_json_line(&end_rec, writer)?;
    }

    render::print_json_line(
        &ExportEndRecord {
            record_type: "export_end".to_string(),
            files_processed: file_paths.len(),
            files_succeeded: succeeded_count,
            files_skipped: skipped_count,
            files_failed: failed_count,
            total_instructions,
        },
        writer,
    )?;

    for (profile, count) in inferred {
        eprintln!(
            "{}: {count} files read as '{profile}', the only known profile with their header that fits",
            "note".cyan().bold()
        );
    }
    if inferred_opentx > 0 {
        eprintln!(
            "{}: {inferred_opentx} files read with OpenTX's constant type numbers, which their header does not show",
            "note".cyan().bold()
        );
    }
    if lnum32_fit > 0 && lnum32_unfit > 0 {
        eprintln!(
            "{}: {lnum32_unfit} of {} files with a Lua 5.1 LNUM32 header fit no known opcode numbering. If they use an unknown one, other files from the same firmware may be misread",
            "warning".yellow().bold(),
            lnum32_fit + lnum32_unfit + lnum32_undecided
        );
    }
    if let Some((count, action)) = other_numbering {
        eprintln!(
            "{}: {count} of the failed files are valid under another opcode numbering. {action}",
            "hint".yellow().bold()
        );
    }
    eprintln!("{succeeded_count} exported, {skipped_count} skipped, {failed_count} failed");

    if any_limit_exceeded {
        Ok(ExitCode::LimitExceeded)
    } else if succeeded_count == 0 || (args.strict && (skipped_count > 0 || failed_count > 0)) {
        Ok(ExitCode::InvalidInput)
    } else {
        Ok(ExitCode::Success)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_profiles_never_acquire_export_or_disassembly_availability() {
        for profile in ["", "lua5.6", "lua5.1-vendor", "lua5.4-vendor", "Lua5.1"] {
            assert!(!has_structured_disassembly(profile));
            assert!(!has_unverified_text_disassembly(profile));
            for family in EXPORT_FACT_FAMILIES {
                assert!(!export_family_available(profile, family));
            }
        }
    }

    /// A writer that accepts `budget` bytes and then reports a broken pipe, which is what a
    /// reader closing mid-script looks like to the process writing it.
    struct BrokenPipeAfter {
        remaining: usize,
    }

    impl io::Write for BrokenPipeAfter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"));
            }
            let accepted = buf.len().min(self.remaining);
            self.remaining -= accepted;
            Ok(accepted)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// `clap_complete`'s infallible `generate` panics when a write fails, which made
    /// `luad completions <shell> | head -1` abort with a panic and exit 101 instead of the
    /// quiet exit every other command gives on a closed pipe. Whether the panic happened
    /// depended on whether the whole script fit in the pipe buffer before the reader closed,
    /// so a test that drives a real pipe passes or fails by a race, which is why this one
    /// supplies the failure directly. Returning a `BrokenPipe` error is what lets `main` route
    /// it to `handle_write_error`; the shells are covered individually because each has its own
    /// generator with its own write sites.
    #[test]
    fn test_completions_report_a_broken_pipe_instead_of_panicking() {
        for shell in [
            clap_complete::Shell::Bash,
            clap_complete::Shell::Zsh,
            clap_complete::Shell::Fish,
            clap_complete::Shell::PowerShell,
            clap_complete::Shell::Elvish,
        ] {
            // Enough to emit a prefix of the script and then fail, so the error is raised
            // inside the generator rather than before it writes anything.
            let mut writer = BrokenPipeAfter { remaining: 64 };
            let result = handle_completions(CompletionsArgs { shell }, &mut writer);
            let err = result.expect_err(&format!("{shell} must report the closed pipe"));
            assert_eq!(
                err.kind(),
                io::ErrorKind::BrokenPipe,
                "{shell} must report the pipe closure as BrokenPipe so main exits quietly, got {err:?}"
            );
        }
    }

    #[test]
    fn test_fact_emitter_budget_and_counts() {
        let context = JsonlRecordContext::failed_parse(InputIdentity {
            path: "test.luac".to_string(),
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            byte_length: 32,
        });
        let mut buf = Vec::new();
        let mut emitter = FactEmitter::new(&mut buf, context, Some(2));
        assert!(emitter.should_emit());
        assert_eq!(emitter.emitted_count, 0);
        assert_eq!(emitter.instruction_count, 0);

        assert!(emitter.emit_fact("prototype", &"proto_data").unwrap());
        assert_eq!(emitter.emitted_count, 1);
        assert_eq!(emitter.instruction_count, 0);

        let dummy_inst = luad_core::DisassembledInstruction {
            id: StableId::instruction(luad_core::ProtoPath::root(), 0),
            pc: 0,
            raw_word: 0,
            raw_hex: "0x00000000".to_string(),
            mnemonic: "MOVE".to_string(),
            opcode_num: 0,
            role: "instruction".to_string(),
            encoded_operands: luad_core::EncodedOperands::default(),
            line: None,
            operands: vec![],
            jump_target: None,
            companion_pc: None,
            metamethod: None,
            comment: None,
            confidence: luad_core::Confidence::Fact,
            source: luad_core::SourceLocation {
                byte_offset: 0,
                byte_length: 4,
                raw_hex: "00000000".parse().unwrap(),
            },
            diagnostics: vec![],
        };

        assert!(emitter.emit_instruction(&dummy_inst).unwrap());
        assert_eq!(emitter.emitted_count, 2);
        assert_eq!(emitter.instruction_count, 1);

        assert!(!emitter.should_emit());
        assert!(!emitter.emit_fact("constant", &"const_data").unwrap());
        assert_eq!(emitter.emitted_count, 2);
    }

    #[test]
    fn test_fact_emitter_unbounded() {
        let context = JsonlRecordContext::failed_read();
        let mut buf = Vec::new();
        let mut emitter = FactEmitter::new(&mut buf, context, None);
        assert!(emitter.should_emit());
        assert!(emitter.emit_fact("prototype", &"proto_data").unwrap());
        assert!(emitter.emit_fact("constant", &"const_data").unwrap());
        assert!(emitter.emit_fact("upvalue", &"upvalue_data").unwrap());
        assert_eq!(emitter.emitted_count, 3);
    }

    #[test]
    fn test_export_fact_selection_gates_each_independent_family() {
        for selected in EXPORT_FACT_FAMILIES {
            let selection = ExportFactSelection::parse(Some(selected.as_str())).unwrap();
            for family in EXPORT_FACT_FAMILIES {
                assert_eq!(
                    selection.includes(family),
                    family == selected,
                    "{} selection must gate {} independently",
                    selected.as_str(),
                    family.as_str()
                );
            }
        }

        let default = ExportFactSelection::parse(None).unwrap();
        assert!(EXPORT_FACT_FAMILIES
            .iter()
            .all(|family| default.includes(*family)));
        assert_eq!(default.explicit_names(), None);

        let reordered = ExportFactSelection::parse(Some("instruction,prototype")).unwrap();
        assert_eq!(
            reordered.explicit_names(),
            Some(vec!["prototype".to_string(), "instruction".to_string()])
        );
    }

    #[test]
    fn test_classify_diagnostic_operand_vs_limits() {
        let dummy_id = StableId::proto(luad_core::id::ProtoPath::root());
        let make_item = |c: &str| {
            Diagnostic::new(
                c,
                DiagnosticCategory::Parse,
                Severity::Error,
                dummy_id.clone(),
                "test",
            )
        };

        // Operand bounds check failures must return InvalidInput (exit 1)
        for (code, expected) in [
            ("CORE-LIMIT-006", ExitCode::LimitExceeded),
            ("L55-STR-001", ExitCode::InvalidInput),
            ("L55-STR-002", ExitCode::LimitExceeded),
        ] {
            assert_eq!(classify_diagnostic(&make_item(code)), expected, "{code}");
        }

        assert_eq!(
            classify_diagnostic(&make_item("L54-VAL-CONST-001")),
            ExitCode::InvalidInput
        );
        assert_eq!(
            classify_diagnostic(&make_item("L54-VAL-UPVAL-001")),
            ExitCode::InvalidInput
        );

        // Resource count limits must return LimitExceeded (exit 5)
        assert_eq!(
            classify_diagnostic(&make_item("L54-CONST-001")),
            ExitCode::LimitExceeded
        );
        assert_eq!(
            classify_diagnostic(&make_item("CORE-LIMIT-003")),
            ExitCode::LimitExceeded
        );
        assert_eq!(
            classify_diagnostic(&make_item("ANA-LIMIT-001")),
            ExitCode::LimitExceeded
        );
        assert_eq!(
            classify_diagnostic(&make_item("ANA-LIMIT-002")),
            ExitCode::LimitExceeded
        );

        // Unsupported format/layout must return UnsupportedFormat (exit 4)
        assert_eq!(
            classify_diagnostic(&make_item("L52-HEADER-003")),
            ExitCode::UnsupportedFormat
        );
    }
}
