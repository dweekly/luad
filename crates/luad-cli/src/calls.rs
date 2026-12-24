//! `luad calls`: calls by name across files and folders, with their arguments.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::Path;

use colored::Colorize;
use luad_analysis::{list_calls, CallNameMatch, ListedCall, MAX_CALL_NAME};
use luad_core::envelope::JsonlRecordContext;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::args::{CallsArgs, OutputFormat};
use crate::exit_codes::ExitCode;
use crate::folder::{collect, read, report, unreadable, Input, OtherFiles, MAX_PATHS};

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
        // `calls` only reads Lua 5.1, so any other name is a mistake in the command.
        if !luad_dialect_lua51::is_lua51_profile(dialect) {
            let (code, problem) = match dialect {
                "lua5.1-lnum" => (
                    ExitCode::UsageError,
                    "Ambiguous dialect 'lua5.1-lnum'; use 'lua5.1-lnum32'".to_string(),
                ),
                _ => (
                    ExitCode::UnsupportedFormat,
                    format!("calls reads Lua 5.1 files, not '{dialect}'"),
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
    let mut others = OtherFiles::default();
    let mut room = MAX_PATHS;
    for input in named {
        if !Path::new(&input).is_dir() {
            inputs.push(Input::Named(input));
        } else if !collect(Path::new(&input), &mut room, &mut inputs, &mut others) {
            eprintln!(
                "{}: {input} holds more than {MAX_PATHS} files and folders",
                "error".red()
            );
            return Ok(ExitCode::LimitExceeded);
        }
    }

    summary.other_files = others.count;
    summary.other_files_named_lua = others.named_lua;

    let mut first_failure = None;
    for input in inputs {
        let (path, read) = match input {
            Input::Named(path) => {
                let read = read(&path, None, args.dialect.as_deref(), "calls");
                (path, read)
            }
            Input::Found(path) => {
                let shown = path.to_string_lossy().into_owned();
                let read = read(&shown, Some(&path), args.dialect.as_deref(), "calls");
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
                report(format_args!("{path}: {message}"));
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

fn record(writer: &mut impl Write, record: &CallsRecord) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, record)?;
    writeln!(writer)
}
