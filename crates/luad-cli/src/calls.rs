//! `luad calls`: calls by name across files and folders, with their arguments.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use colored::Colorize;
use luad_analysis::{list_calls, CallNameMatch, ListedCall};
use luad_core::envelope::JsonlRecordContext;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::args::{CallsArgs, OutputFormat};
use crate::exit_codes::ExitCode;

/// What reading one file produced. It follows the calls listed from that file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CallsFile {
    pub path: String,
    /// Why the file's calls could not be read. Absent on success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub calls_listed: usize,
    /// Every call instruction in the file.
    pub call_sites: usize,
    /// Calls whose function has no known name, by what is known instead.
    pub unnamed: BTreeMap<String, usize>,
}

/// Totals over every file. The last record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CallsSummary {
    pub requested_names: Vec<String>,
    pub files_read: usize,
    pub files_failed: usize,
    /// Files in the given folders that do not start like compiled Lua.
    pub other_files: usize,
    /// How many of those are named `.lua`, and so may be source text or another format.
    pub other_files_named_lua: usize,
    pub calls_listed: usize,
    pub call_sites: usize,
    /// Calls whose function has no known name. Any of them could be a requested one.
    pub unnamed_calls: usize,
}

/// One line of `--format jsonl` output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "record_type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum CallsRecord {
    Call {
        context: JsonlRecordContext,
        data: ListedCall,
    },
    File {
        context: JsonlRecordContext,
        data: CallsFile,
    },
    Summary {
        schema_version: u32,
        tool_version: String,
        data: CallsSummary,
    },
}

/// Whether a file starts like a compiled chunk, with or without a `#!` line before it.
fn starts_like_bytecode(path: &Path) -> bool {
    let mut start = Vec::new();
    let read = fs::File::open(path).and_then(|file| file.take(4096).read_to_end(&mut start));
    read.is_ok() && start[super::script_line_length(&start)..].starts_with(b"\x1bLua")
}

/// Add the compiled files below `folder` in name order. Links are not followed, because in
/// an unpacked firmware image they can point outside it.
fn collect(folder: &Path, paths: &mut Vec<String>, summary: &mut CallsSummary) {
    let mut pending: Vec<PathBuf> = vec![folder.to_path_buf()];
    while let Some(path) = pending.pop() {
        let Ok(kind) = fs::symlink_metadata(&path).map(|found| found.file_type()) else {
            unreadable(&path, summary);
            continue;
        };
        if kind.is_dir() {
            let entries = fs::read_dir(&path).and_then(|entries| {
                let paths = entries.map(|entry| entry.map(|entry| entry.path()));
                paths.collect::<io::Result<Vec<_>>>()
            });
            let Ok(mut entries) = entries else {
                unreadable(&path, summary);
                continue;
            };
            entries.sort_unstable_by(|a, b| b.cmp(a));
            pending.extend(entries);
        } else if kind.is_file() {
            if starts_like_bytecode(&path) {
                paths.push(path.to_string_lossy().into_owned());
            } else {
                summary.other_files += 1;
                summary.other_files_named_lua +=
                    usize::from(path.extension().is_some_and(|extension| extension == "lua"));
            }
        }
    }
}

fn unreadable(path: &Path, summary: &mut CallsSummary) {
    eprintln!("{}: {}: could not be read", "error".red(), path.display());
    summary.files_failed += 1;
}

pub(crate) fn handle_calls(args: CallsArgs, writer: &mut impl Write) -> io::Result<ExitCode> {
    let jsonl = match args.format {
        OutputFormat::Text => false,
        OutputFormat::Jsonl => true,
        OutputFormat::Json | OutputFormat::Dot => {
            eprintln!("{}: calls supports --format text or jsonl", "error".red());
            return Ok(ExitCode::UsageError);
        }
    };
    if args.to.iter().any(|name| name.is_empty()) {
        eprintln!("{}: --to needs a name such as os.execute", "error".red());
        return Ok(ExitCode::UsageError);
    }
    let mut inputs = args.paths;
    if let Some(list) = &args.input_list {
        match super::parse_input_list(list) {
            Ok(listed) => inputs.extend(listed),
            Err((message, code)) => {
                eprintln!("{}: {message}", "error".red());
                return Ok(code);
            }
        }
    }
    if inputs.is_empty() {
        eprintln!("{}: give at least one file or folder", "error".red());
        return Ok(ExitCode::UsageError);
    }

    let mut summary = CallsSummary {
        requested_names: args.to.clone(),
        ..CallsSummary::default()
    };
    let mut paths = Vec::new();
    for input in inputs {
        if Path::new(&input).is_dir() {
            collect(Path::new(&input), &mut paths, &mut summary);
        } else {
            paths.push(input);
        }
    }

    let mut first_failure = (summary.files_failed > 0).then_some(ExitCode::IoError);
    for path in paths {
        let mut file = CallsFile {
            path: path.clone(),
            error: None,
            calls_listed: 0,
            call_sites: 0,
            unnamed: BTreeMap::new(),
        };
        let context = match read(&path, args.dialect.as_deref()) {
            Ok((chunk, context)) => {
                let listing = list_calls(&chunk, &args.to, args.unnamed);
                file.call_sites = listing.call_sites;
                file.unnamed = listing.unnamed;
                for call in listing.calls {
                    if args.computed && call.constant_arguments {
                        continue;
                    }
                    file.calls_listed += 1;
                    if jsonl {
                        let context = context.clone();
                        record(
                            writer,
                            &CallsRecord::Call {
                                context,
                                data: call,
                            },
                        )?;
                    } else {
                        let doubt = match call.matched {
                            Some(CallNameMatch::LastPart) => {
                                "  [only the last part of the name matches]"
                            }
                            Some(CallNameMatch::OneOf) => "  [one of several functions]",
                            Some(CallNameMatch::Argument) => "  [passed as an argument]",
                            Some(CallNameMatch::Unnamed) => "  [function not known]",
                            Some(CallNameMatch::Name) | None => "",
                        };
                        writeln!(writer, "{path} {} {}{doubt}", call.call_id, call.expression)?;
                    }
                }
                summary.files_read += 1;
                context
            }
            Err((code, message, context)) => {
                eprintln!("{}: {path}: {message}", "error".red());
                file.error = Some(message);
                first_failure.get_or_insert(code);
                summary.files_failed += 1;
                *context
            }
        };
        summary.calls_listed += file.calls_listed;
        summary.call_sites += file.call_sites;
        summary.unnamed_calls += file.unnamed.values().sum::<usize>();
        if jsonl {
            record(
                writer,
                &CallsRecord::File {
                    context,
                    data: file,
                },
            )?;
        }
    }

    let code = match first_failure {
        Some(code) if summary.files_read == 0 => code,
        _ => ExitCode::Success,
    };
    if jsonl {
        let summary = CallsRecord::Summary {
            schema_version: luad_core::envelope::JSONL_SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            data: summary,
        };
        record(writer, &summary)?;
        return Ok(code);
    }
    writeln!(
        writer,
        "Listed {} of {} calls in {} files.",
        summary.calls_listed, summary.call_sites, summary.files_read
    )?;
    if !args.to.is_empty() && !args.unnamed {
        writeln!(
            writer,
            "{} calls have no known function name and could match too. Add --unnamed to list them.",
            summary.unnamed_calls
        )?;
    }
    if summary.files_failed > 0 {
        writeln!(writer, "{} files could not be read.", summary.files_failed)?;
    }
    if summary.other_files > 0 {
        writeln!(
            writer,
            "Skipped {} files that aren't compiled Lua, {} of them named .lua.",
            summary.other_files, summary.other_files_named_lua
        )?;
    }
    Ok(code)
}

type Failure = (ExitCode, String, Box<JsonlRecordContext>);

fn read(
    path: &str,
    dialect: Option<&str>,
) -> Result<(luad_core::model::Chunk, JsonlRecordContext), Failure> {
    let bytes = super::read_input_bytes_with_reporting(path, false).map_err(|code| {
        let context = Box::new(JsonlRecordContext::failed_read());
        (code, "could not be read".to_string(), context)
    })?;
    let (chunk, identity, _, interpretation) = super::parse_chunk_detailed(
        path, &bytes, false, dialect, false,
    )
    .map_err(|(code, diagnostic)| {
        let message = match diagnostic {
            Some(diagnostic) => diagnostic.message,
            None => "not a compiled Lua file luad can read".to_string(),
        };
        (code, message, Box::new(JsonlRecordContext::failed_read()))
    })?;
    let context = JsonlRecordContext::successful(identity, interpretation);
    if !luad_dialect_lua51::is_lua51_profile(&chunk.dialect) {
        let message = format!("calls needs a Lua 5.1 file; this is {}", chunk.dialect);
        return Err((ExitCode::UnsupportedFormat, message, Box::new(context)));
    }
    if luad_analysis::validate_for_analysis(&chunk).is_err() {
        let message = format!("failed validation as {}; run luad validate", chunk.dialect);
        return Err((ExitCode::InvalidInput, message, Box::new(context)));
    }
    Ok((chunk, context))
}

fn record(writer: &mut impl Write, record: &CallsRecord) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, record)?;
    writeln!(writer)
}
