//! CLI argument parser definition using Clap.

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Format for CLI output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
    Jsonl,
    Dot,
}

/// Root command-line options for `luad`.
/// Maps a reader's question to the command that answers it.
///
/// The subcommand list names mechanisms, which does not tell a first-time reader which verb
/// answers their question; this is shown in `--help` and again when a subcommand is not
/// recognized, where an absent verb is the likeliest reason someone is reading at all.
pub const INTENT_MAP: &str = "\
Which command answers which question:
  What is this file, and what layout?            luad inspect
  What are the instructions and the constants,
    labelled per prototype in pool order?        luad disasm
  What does this call, by name?                  luad callees
  What values reach a call's arguments?          luad origins
  Which prototypes call which?                   luad callgraph
  Who calls this function, with what arguments?  luad callers
  Where is os.execute called, and with what?     luad calls --to os.execute FOLDER
  Which instructions use this exact string?      luad xrefs FILE --to-string TEXT
  Which constants contain a fragment?            luad query FILE --where 'string contains \"Usage\"'
  What are the branches and blocks?              luad cfg
  What does this instruction do?                 luad explain
  Facts for a whole firmware tree, as JSONL?     luad export
  How do I decompile this router's Lua?          luad convert FILE -o COPY, then unluac COPY

`luad` has no decompiler and reconstructs no source. `luad convert` writes a copy of a vendor
Lua 5.1 chunk that decompilers such as unluac can read. Worked fact-consumption chains are in docs/examples/RECIPES.md.";

#[derive(Parser, Debug)]
#[command(
    name = "luad",
    about = "Explainable Lua bytecode laboratory for inspection, validation, and analysis",
    version,
    propagate_version = true,
    after_help = INTENT_MAP
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Identify and summarize a compiled Lua chunk.
    Inspect(InspectArgs),

    /// Produce a faithful disassembly and metadata listing.
    Disasm(DisasmArgs),

    /// Validate chunk structure and VM invariants.
    Validate(ValidateArgs),

    /// List or export control-flow graphs.
    Cfg(CfgArgs),

    /// Resolve symbolic labels for every call instruction.
    Callees(CalleesArgs),

    /// Resolve bytecode-local caller-to-prototype relations.
    Callgraph(CallgraphArgs),

    /// List observed one-hop callers of one prototype with argument origins and coverage.
    Callers(CallersArgs),

    /// List calls by function name across files and folders, with their arguments.
    Calls(CallsArgs),

    /// Trace bounded value-expression origins for call arguments.
    Origins(OriginsArgs),

    /// Query cross-references to and from an artifact.
    Xrefs(XrefsArgs),

    /// Explain an instruction by stable ID.
    Explain(ExplainArgs),

    /// Run a bounded structured query over the bytecode.
    Query(QueryArgs),

    /// Compare two chunks structurally and semantically.
    Diff(DiffArgs),

    /// Write a standard Lua 5.1 copy of a firmware chunk, for decompilers and stock luac.
    Convert(ConvertArgs),

    /// Deterministic batch export of firmware artifacts in streaming JSONL format.
    Export(ExportArgs),

    /// Describe commands, dialects, features, limits, and schemas.
    Capabilities(CapabilitiesArgs),

    /// Browse or query the public diagnostic code catalog.
    Diagnostics(DiagnosticsArgs),

    /// Print a selected JSON Schema.
    Schema(SchemaArgs),

    /// Generate shell completions.
    Completions(CompletionsArgs),
}

#[derive(Args, Debug)]
pub struct InspectArgs {
    /// Path to compiled Lua bytecode file (or '-' for standard input).
    pub file: String,

    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Emit a compact bounded summary.
    #[arg(short, long)]
    pub summary: bool,

    /// Explicit dialect override (e.g. 'lua5.1', 'lua5.1-lnum32', 'lua5.1-lnum32-tplink', 'lua5.4', 'lua5.5').
    #[arg(short, long)]
    pub dialect: Option<String>,

    /// Fail immediately at the first invalid byte or invariant violation.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Args, Debug)]
pub struct DisasmArgs {
    /// Path to compiled Lua bytecode file.
    pub file: String,

    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Filter output to a specific prototype path (e.g. 'proto:0/2').
    #[arg(short, long)]
    pub proto: Option<String>,

    /// Explicit dialect override (e.g. 'lua5.1', 'lua5.1-lnum32', 'lua5.1-lnum32-tplink', 'lua5.4').
    #[arg(short, long)]
    pub dialect: Option<String>,

    /// Include raw instruction words in hex and untruncated string constants.
    #[arg(long)]
    pub raw: bool,

    /// Include debug lines, locals, and upvalue names.
    #[arg(long)]
    pub debug_info: bool,

    /// Include register use/def effects.
    #[arg(long)]
    pub effects: bool,

    /// Fail immediately on invalid instructions or structure.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Args, Debug)]
pub struct ValidateArgs {
    /// Path to compiled Lua bytecode file.
    pub file: String,

    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Explicit dialect override (e.g. 'lua5.1', 'lua5.1-lnum32', 'lua5.1-lnum32-tplink', 'lua5.4').
    #[arg(short, long)]
    pub dialect: Option<String>,

    /// Strict mode: exit with code 1 on any warning or structural flaw.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Args, Debug)]
pub struct CfgArgs {
    /// Path to compiled Lua bytecode file.
    pub file: String,

    /// Output format (text, json, or dot).
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Target prototype path (e.g. 'proto:0').
    #[arg(short, long, default_value = "proto:0")]
    pub proto: String,

    /// Explicit dialect override.
    #[arg(short, long)]
    pub dialect: Option<String>,
}

#[derive(Args, Debug)]
pub struct CalleesArgs {
    /// Path to compiled Lua bytecode file.
    pub file: String,

    /// Output format (text, json, or jsonl).
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Explicit dialect override (e.g. 'lua5.1', 'lua5.1-lnum32', 'lua5.1-lnum32-tplink', 'lua5.4').
    #[arg(short, long)]
    pub dialect: Option<String>,
}

#[derive(Args, Debug)]
pub struct CallgraphArgs {
    /// Path to compiled Lua bytecode file.
    pub file: String,

    /// Output format (text, json, or jsonl).
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Explicit dialect override (e.g. 'lua5.1', 'lua5.1-lnum32', 'lua5.1-lnum32-tplink', 'lua5.4').
    #[arg(short, long)]
    pub dialect: Option<String>,
}

#[derive(Args, Debug)]
pub struct CallsArgs {
    /// Compiled Lua 5.1 or 5.4 files, or folders searched for them.
    pub paths: Vec<String>,

    /// Only list calls to this name, e.g. 'os.execute'. 'exec' also finds 'luci.sys.exec'.
    /// Repeat it for more names.
    #[arg(long, value_name = "NAME")]
    pub to: Vec<String>,

    /// Also list calls whose function has no known name, which could be to anything.
    #[arg(long, requires = "to")]
    pub unnamed: bool,

    /// Only list calls with at least one argument that isn't a constant.
    #[arg(long)]
    pub computed: bool,

    /// File listing further paths, one per line.
    #[arg(long)]
    pub input_list: Option<String>,

    /// Output format (text or jsonl).
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Explicit dialect override (e.g. 'lua5.1', 'lua5.1-lnum32', 'lua5.1-lnum32-tplink', 'lua5.4').
    #[arg(short, long)]
    pub dialect: Option<String>,
}

#[derive(Args, Debug)]
pub struct CallersArgs {
    /// Compiled Lua 5.1 artifact that defines the target prototype.
    pub target: String,

    /// Target prototype path, e.g. '0/1' or 'proto:0/1'.
    #[arg(long)]
    pub proto: String,

    /// Further corpus files searched for cross-artifact callers (requires --link-convention).
    pub corpus: Vec<String>,

    /// File listing further corpus paths, one per line.
    #[arg(long)]
    pub input_list: Option<String>,

    /// Cross-artifact linking convention ('luci-module-setglobal' or 'luci-module-trusted-init').
    #[arg(long)]
    pub link_convention: Option<String>,

    /// Output format (text, json, or jsonl).
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Maximum caller records to emit; reaching it exits 5 with the answer truncated.
    #[arg(long, default_value_t = 10_000)]
    pub max_callers: usize,

    /// Explicit Lua 5.1 dialect/profile override.
    #[arg(short, long)]
    pub dialect: Option<String>,

    /// Strict fail-fast parsing mode.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Args, Debug)]
pub struct OriginsArgs {
    /// Path to compiled Lua bytecode file.
    pub file: String,

    /// Output format (text, json, or jsonl).
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Explicit dialect override (e.g. 'lua5.1', 'lua5.1-lnum32', 'lua5.1-lnum32-tplink', 'lua5.4').
    #[arg(short, long)]
    pub dialect: Option<String>,
}

#[derive(Args, Debug)]
pub struct XrefsArgs {
    /// Path to compiled Lua bytecode file.
    pub file: String,

    /// Target stable ID to find references to (e.g. 'proto:0:k:3').
    #[arg(long)]
    pub to: Option<String>,

    /// Find references to every string constant whose bytes equal this UTF-8 argument.
    #[arg(long, conflicts_with = "to")]
    pub to_string: Option<String>,

    /// Source stable ID to find references from. Intersects with either target filter.
    #[arg(long)]
    pub from: Option<String>,

    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Explicit dialect override.
    #[arg(short, long)]
    pub dialect: Option<String>,
}

#[derive(Args, Debug)]
pub struct ExplainArgs {
    /// Path to compiled Lua bytecode file.
    pub file: String,

    /// Target stable ID (e.g. 'proto:0:pc:12').
    pub target: String,

    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Explicit dialect override.
    #[arg(short, long)]
    pub dialect: Option<String>,
}

#[derive(Args, Debug)]
pub struct QueryArgs {
    /// Path to compiled Lua bytecode file.
    pub file: Option<String>,

    /// Path to file containing list of input files (or '-' for standard input).
    #[arg(long)]
    pub input_list: Option<String>,

    /// Filter expression, e.g. string contains 'Usage' or effect.write.upvalue == 2.
    #[arg(long, rename_all = "kebab-case")]
    pub r#where: Option<String>,

    /// Maximum number of results to return.
    #[arg(long, default_value_t = 100)]
    pub limit: usize,

    /// Continuation cursor from a previous query response.
    #[arg(long)]
    pub cursor: Option<String>,

    /// Output format.
    #[arg(short, long, value_enum)]
    pub format: Option<OutputFormat>,

    /// Explicit dialect override.
    #[arg(short, long)]
    pub dialect: Option<String>,

    /// Strict fail-fast parsing mode.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Args, Debug)]
pub struct DiffArgs {
    /// Path to first (old) Lua bytecode file.
    pub old_file: String,

    /// Path to second (new) Lua bytecode file.
    pub new_file: String,

    /// Compare only which calls the files make, with their arguments, as after decompiling and
    /// compiling again. Ignores their order and place, and says when a call is in fewer places.
    /// Lua 5.1 and 5.4.
    #[arg(long, conflicts_with_all = ["semantic", "ignore"])]
    pub calls: bool,

    /// Show decoded instruction fields and roles; retains physical bits, not behavioral equivalence.
    #[arg(long)]
    pub semantic: bool,

    /// Ignore specific aspects during comparison (e.g. 'debug').
    #[arg(long)]
    pub ignore: Option<String>,

    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Explicit dialect override for both files (e.g. 'lua5.1-lnum32-tplink').
    #[arg(short, long)]
    pub dialect: Option<String>,
}

#[derive(Args, Debug)]
pub struct ExportArgs {
    /// Input bytecode files to batch export.
    pub files: Vec<String>,

    /// Path to file containing list of input files (or '-' for standard input).
    #[arg(long)]
    pub input_list: Option<String>,

    /// Output format (jsonl is canonical).
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Jsonl)]
    pub format: OutputFormat,

    /// Maximum counted facts to emit per input file, including prototype identities and analysis records.
    #[arg(long)]
    pub max_facts_per_file: Option<usize>,

    /// Comma-separated counted fact families to emit (call_relation, callee, constant, instruction, origin, prototype, prototype_identity, upvalue, xref).
    #[arg(long)]
    pub facts: Option<String>,

    /// Explicit dialect override.
    #[arg(short, long)]
    pub dialect: Option<String>,

    /// Strict fail-fast parsing mode.
    #[arg(long)]
    pub strict: bool,

    /// Optional cross-chunk linking convention ('luci-module-setglobal' or 'luci-module-trusted-init').
    #[arg(long)]
    pub link_convention: Option<String>,
}

#[derive(Args, Debug)]
pub struct CapabilitiesArgs {
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Include full proof and evidence manifest.
    #[arg(long)]
    pub evidence: bool,
}

#[derive(Args, Debug)]
pub struct DiagnosticsArgs {
    /// Optional diagnostic code to lookup (e.g. 'L51-REG-SPAN-001').
    pub code: Option<String>,

    /// Output format (text or json).
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,
}

#[derive(Args, Debug)]
#[command(disable_version_flag = true)]
pub struct SchemaArgs {
    /// Schema name (e.g. 'chunk', 'disasm', 'validate', 'callees', 'origins', 'xrefs', 'query', 'cfg', 'diff', 'capabilities', 'export').
    #[arg(default_value = "chunk")]
    pub name: String,

    /// Schema major version.
    #[arg(long = "schema-version", short = 's')]
    pub schema_version: Option<u32>,
}

#[derive(Args, Debug)]
pub struct CompletionsArgs {
    /// Target shell to generate completions for.
    pub shell: clap_complete::Shell,
}

#[derive(Args, Debug)]
pub struct ConvertArgs {
    /// Lua 5.1 bytecode file, or a folder to convert every compiled Lua 5.1 file in.
    pub file: String,

    /// File or folder to write. It must not exist yet.
    #[arg(short, long)]
    pub output: String,

    /// Pointer width of the copy, in bytes. A 64-bit luac needs 8.
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u8).range(4..=8))]
    pub size_t: u8,

    /// Explicit Lua 5.1 dialect/profile override.
    #[arg(short, long)]
    pub dialect: Option<String>,
}
