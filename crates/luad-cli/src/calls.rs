//! `luad calls`: calls by name across files and folders, with their arguments.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use colored::Colorize;
use luad_analysis::{list_calls, CallNameMatch, ListedCall, MAX_CALL_NAME};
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

/// Most files and folders that one run looks at, as for `--input-list`.
const MAX_PATHS: usize = 1_000_000;

/// Something to read, or a path that could not be opened to find out what it is.
enum Input {
    /// A path from the command line or an input list. `-` is standard input.
    Named(String),
    Found(PathBuf),
    Unreadable(PathBuf, String),
}

/// Whether a file starts like a compiled chunk, with or without a `#!` line before it.
fn starts_like_bytecode(path: &Path) -> io::Result<bool> {
    let mut start = Vec::new();
    fs::File::open(path)?.take(4096).read_to_end(&mut start)?;
    Ok(start[super::script_line_length(&start)..].starts_with(b"\x1bLua"))
}

/// What a folder holds, in reverse name order. Takes as many entries as there is `room` for,
/// and one more to show that there were too many.
fn entries(folder: &Path, room: usize) -> io::Result<Vec<PathBuf>> {
    let mut entries = fs::read_dir(folder)?
        .take(room + 1)
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort_unstable_by(|a, b| b.cmp(a));
    Ok(entries)
}

/// Add the compiled files below `folder` in name order. Links inside it are not followed,
/// because in an unpacked firmware image they can point outside it. `room` is how many more
/// paths this run may look at.
///
/// Returns whether everything was looked at.
fn collect(
    folder: &Path,
    room: &mut usize,
    inputs: &mut Vec<Input>,
    summary: &mut CallsSummary,
) -> bool {
    let mut pending = match entries(folder, *room) {
        Ok(entries) => entries,
        Err(error) => {
            inputs.push(Input::Unreadable(folder.to_path_buf(), error.to_string()));
            return true;
        }
    };
    let mut added = pending.len();
    loop {
        match room.checked_sub(added) {
            Some(left) => *room = left,
            None => return false,
        }
        added = 0;
        let Some(path) = pending.pop() else {
            return true;
        };
        let found = fs::symlink_metadata(&path).and_then(|found| {
            let kind = found.file_type();
            if kind.is_dir() {
                let inside = entries(&path, *room)?;
                added = inside.len();
                pending.extend(inside);
            } else if kind.is_file() && starts_like_bytecode(&path)? {
                inputs.push(Input::Found(path.clone()));
            } else if kind.is_file() {
                summary.other_files += 1;
                summary.other_files_named_lua +=
                    usize::from(path.extension().is_some_and(|extension| extension == "lua"));
            }
            Ok(())
        });
        if let Err(error) = found {
            inputs.push(Input::Unreadable(path, error.to_string()));
        }
    }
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
    if args.to.iter().any(|name| name.len() > MAX_CALL_NAME) {
        let limit = format!("--to takes names of up to {MAX_CALL_NAME} bytes");
        eprintln!("{}: {limit}", "error".red());
        return Ok(ExitCode::UsageError);
    }
    if let Some(dialect) = args.dialect.as_deref() {
        // `calls` only reads Lua 5.1 and 5.4, so any other name is a mistake in the command.
        if !luad_analysis::follows_values(dialect) {
            let (code, problem) = match dialect {
                "lua5.1-lnum" => (
                    ExitCode::UsageError,
                    "Ambiguous dialect 'lua5.1-lnum'; use 'lua5.1-lnum32'".to_string(),
                ),
                _ => (
                    ExitCode::UnsupportedFormat,
                    format!("calls reads Lua 5.1 and 5.4 files, not '{dialect}'"),
                ),
            };
            eprintln!("{}: {problem}", "error".red());
            return Ok(code);
        }
    }
    let mut named = args.paths;
    if let Some(list) = &args.input_list {
        match super::parse_input_list(list) {
            Ok(listed) => named.extend(listed),
            Err((message, code)) => {
                eprintln!("{}: {message}", "error".red());
                return Ok(code);
            }
        }
    }
    if named.is_empty() {
        eprintln!("{}: give at least one file or folder", "error".red());
        return Ok(ExitCode::UsageError);
    }

    let mut summary = CallsSummary {
        requested_names: args.to.clone(),
        ..CallsSummary::default()
    };
    let mut inputs = Vec::new();
    let mut room = MAX_PATHS;
    for input in named {
        if !Path::new(&input).is_dir() {
            inputs.push(Input::Named(input));
        } else if !collect(Path::new(&input), &mut room, &mut inputs, &mut summary) {
            eprintln!(
                "{}: {input} holds more than {MAX_PATHS} files and folders",
                "error".red()
            );
            return Ok(ExitCode::LimitExceeded);
        }
    }

    let mut first_failure = None;
    for input in inputs {
        let (path, read) = match input {
            Input::Named(path) => {
                let read = read(&path, None, args.dialect.as_deref());
                (path, read)
            }
            Input::Found(path) => {
                let shown = path.to_string_lossy().into_owned();
                let read = read(&shown, Some(&path), args.dialect.as_deref());
                (shown, read)
            }
            Input::Unreadable(path, error) => {
                (path.to_string_lossy().into_owned(), Err(unreadable(&error)))
            }
        };
        let mut file = CallsFile {
            path: path.clone(),
            error: None,
            calls_listed: 0,
            call_sites: 0,
            unnamed: BTreeMap::new(),
        };
        let context = match read {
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

fn unreadable(error: &str) -> Failure {
    let context = Box::new(JsonlRecordContext::failed_read());
    (
        ExitCode::IoError,
        format!("could not be read: {error}"),
        context,
    )
}

/// Read `found`, or what `path` names when it was given by the user.
fn read(
    path: &str,
    found: Option<&Path>,
    dialect: Option<&str>,
) -> Result<(luad_core::model::Chunk, JsonlRecordContext), Failure> {
    let max_bytes = luad_core::limits::ResourceLimits::default().max_input_bytes;
    let failed = || Box::new(JsonlRecordContext::failed_read());
    let bytes = match found {
        // The shown path can differ from the real one when a name is not UTF-8.
        Some(found) => {
            let mut bytes = Vec::new();
            fs::File::open(found)
                .and_then(|file| file.take(max_bytes as u64 + 1).read_to_end(&mut bytes))
                .map_err(|error| unreadable(&error.to_string()))?;
            bytes
        }
        None => super::read_input_bytes_with_reporting(path, false).map_err(|code| match code {
            ExitCode::LimitExceeded => (code, "is too large".to_string(), failed()),
            _ => (code, "could not be read".to_string(), failed()),
        })?,
    };
    let (chunk, identity, _, interpretation) = super::parse_chunk_detailed(
        path, &bytes, false, dialect, false,
    )
    .map_err(|(code, diagnostic)| {
        let message = match (diagnostic, code) {
            (Some(diagnostic), _) => diagnostic.message,
            (None, ExitCode::LimitExceeded) => "is too large".to_string(),
            (None, _) => "not a compiled Lua file luad can read".to_string(),
        };
        (code, message, failed())
    })?;
    let context = JsonlRecordContext::successful(identity, interpretation);
    if !luad_analysis::follows_values(&chunk.dialect) {
        let message = format!(
            "calls needs a Lua 5.1 or 5.4 file; this is {}",
            chunk.dialect
        );
        return Err((ExitCode::UnsupportedFormat, message, Box::new(context)));
    }
    if let Err(diagnostics) = luad_analysis::validate_for_analysis(&chunk) {
        let limit = diagnostics
            .iter()
            .any(|d| super::classify_diagnostic(d) == ExitCode::LimitExceeded);
        let (code, problem) = if limit {
            (ExitCode::LimitExceeded, "reached a limit in validation")
        } else {
            (ExitCode::InvalidInput, "failed validation")
        };
        let message = format!("{problem} as {}; run luad validate", chunk.dialect);
        return Err((code, message, Box::new(context)));
    }
    Ok((chunk, context))
}

fn record(writer: &mut impl Write, record: &CallsRecord) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, record)?;
    writeln!(writer)
}
