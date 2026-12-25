# `luad` machine interface

## Stability warning

`luad` is pre-1.0. JSON shapes are schema-governed, but semantic correctness and compatibility are not production guarantees. Every stock dialect remains experimental.

Lua 5.4.8 public disassembly has normalized typed agreement with the official
listing and an independent decoder. JSON command responses use a versioned envelope
with input identity, resolved interpretation, analysis configuration, typed data, and
diagnostics. Lua 5.1 stock and LNUM32 parsing, disassembly, constants, and closure
captures have public-boundary experimental evidence; no Lua dialect is promoted to
the supported tier.

The future [version-1 release boundary](RELEASING.md#frozen-version-1-boundary) keeps
enveloped command JSON and the other major-1 JSON families at schema major 1,
capabilities JSON and streaming JSONL/export at major 2, and the exit-code meanings
below for the 1.x line. This freezes numeric compatibility slots, not every command or
fact currently occupying them. Existing symbolic-callee,
value-origin, call-relation, and related derived-analysis records remain experimental
until the public automation-contract milestone qualifies an exact stable surface.

See the [product roadmap](../ROADMAP.md), [active sprint](NEXT-SPRINT.md), and
[embedded-firmware requirements](EMBEDDED-FIRMWARE-REQUIREMENTS.md).

## Discovery

Callers should discover the live interface rather than scrape documentation:

```console
luad --help
luad <command> --help
luad capabilities --format json
luad diagnostics --format json
luad schema capabilities
luad schema diagnostics
luad schema callees
luad schema callgraph
luad schema diff-calls
luad schema origins
luad schema export
luad schema link
```

Available schema names are:

- `chunk`
- `diagnostic`
- `diagnostics`
- `instruction`
- `disasm`
- `validate`
- `cfg`
- `callees`
- `callgraph`
- `callers`
- `calls`
- `origins`
- `xrefs`
- `query`
- `analysis`
- `diff`
- `diff-calls`
- `capabilities`
- `manifest`
- `export`
- `link`

Each schema family advances independently. Enveloped command JSON and the other
major-1 JSON families remain at major 1; capabilities JSON and streaming JSONL/export
use major 2. Omitting `--schema-version` selects the current major for the requested
schema. An explicit unsupported major fails with a usage error.

Those numeric majors are reserved for the future 1.x contract. Before 1.0, a command or
fact family remains experimental unless its own qualification closes; sharing a major
does not promote its semantics.

Within a schema major, object structure and tagged-union discriminants are closed:
consumers must reject an unknown required structure or variant rather than guessing its
meaning. Fields documented as labels, names, IDs, hashes, schemes, mnemonics, or other
open vocabularies remain strings and must be preserved even when the consumer does not
recognize the value. Typed reason, status, relation, basis, and expression-kind enums are
closed. The published JSON Schema is the authority for which rule applies to a field.

## Output formats

- `text`: human-oriented; not a stable parsing interface.
- `json`: one complete structured response.
- `jsonl`: streaming records where supported.
- `dot`: Graphviz output where supported, principally CFGs.

Machine consumers should use JSON or JSONL. Human diagnostics are written to stderr. Successful JSON/JSONL stdout should contain no commentary or ANSI styling.

Output ordering is intended to be deterministic for identical input bytes, options, tool version, and parse interpretation. Treat any nondeterminism as a defect.

### Floating values

Decoded floating fields use a JSON number when finite, including `-0.0`. Nonfinite
classes use the exact strings `nan`, `inf`, `-inf`; null, other spellings and numeric
strings are refused by the typed codec. This applies to constant `val`, header
`luac_num`, and semantic IR immediate-float `value`. Rust field types remain `f64`.
Finite numbers follow f64 conversion/range semantics; JSON Schema's mathematical
`number` type does not itself enforce those numeric range or precision constraints.
The Rust JSON dependency enables exact finite producer-to-reader float round trips.

`nan` records the decoded class. It does not promise the payload, sign or signaling
state of a host f64 after a width conversion or JSON round trip. Use `raw_hex` and
source provenance with the selected layout's declared number width/order for those
facts. Four- and eight-byte source patterns remain distinct even when both decoded
classes are `nan`. Infinity signs and finite/signed-zero values retain their meanings.
Schema checks scalar shape; it does not validate cross-field consistency in manually
constructed JSON. Source-generated controls verify the producer's raw/class facts.

This experimental representation extends previously schema-invalid nonfinite null
output; finite output bytes and envelope/JSONL versions remain unchanged. Generated
clients must consume the updated number/string union from the current schema. No
compatibility promise follows before the version-1 automation contract is qualified.
Lua 5.3-5.5 LUAC_NUM sentinels must equal their fixed format-check value, so a nonfinite
header is refused even though a nonfinite constant remains readable.

### Stream lifecycle and early termination

Output writes to stdout are checked across all CLI output formats (incremental text, JSON, streaming JSONL, Graphviz DOT, schema dumps, diagnostic catalogs, and shell completions). When downstream consumers close the receiving pipe early (e.g. `head -n 1`, `grep -q`, or an early-exiting subscriber process), `luad` handles `io::ErrorKind::BrokenPipe` (`EPIPE`) by terminating quietly with exit code 0 (`ExitCode::Success`) without printing backtraces or diagnostics to stderr. The exception is a command that had finished its work and had only buffered output left to write: it exits with the code for its result. `convert` finishes its work first, so its exit code always says whether a file failed. Non-pipe output write errors (such as disk full or permission errors) return exit code 3 (`ExitCode::IoError`).

Callers consuming streaming JSONL output (e.g. `luad export --format jsonl`) must note that an early-closed or abandoned stream will lack its terminal completion records (`file_end` and/or `export_end`), even if the process exited 0. Consumers that require complete batch verification must assert the presence of terminal records in the stream.

Structured disassembly, instruction effects and explanation are available only for the
known Lua 5.1 profiles and Lua 5.4. On Lua 5.2/5.3/5.5, plain text disassembly without
`--effects` remains available and begins with an explicit unverified marker. Its scalar
listing uses the shared scalar authority; instruction annotations are unqualified and
text is not a machine contract. JSON/JSONL disassembly, effects and explanation return
exit 4, no stdout and an `ANA-PRECOND-001` diagnostic. Use `inspect` for raw words and
child structure. This is an availability boundary, not a supported-tier promotion.

A [small export reference consumer](../examples/export_reader/README.md) demonstrates
bounded capture and schema/context/completion checks with a recorded input inventory
and executable hash. Its successful verification means a consistent complete stream,
not successful processing of every file or complete VM analysis. Inspect its separate
file-status, truncation and producer-exit fields. Hashes are not attestations; keep the
corpus immutable during capture.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Command completed successfully, or downstream consumer closed the output pipe before the command had finished |
| 1 | Input was parsed but failed the requested validity condition |
| 2 | Usage, selector, schema, or option error |
| 3 | Input/output failure (file read failure, storage write failure, permission, etc.; non-pipe I/O) |
| 4 | Unsupported or ambiguous format |
| 5 | Configured resource limit reached |
| 6 | Internal error |

These numeric meanings are the future 1.x exit-code contract. Command-specific outcome
rules must remain consistent with them before a command enters the stable surface.

Do not infer validity from the presence of output alone; inspect both the exit code and structured verdict/diagnostics.

The following outcome rules apply at the process boundary:

| Outcome | Exit | Stdout |
|---|---:|---|
| Successful command, including a query with zero matches | 0 | Complete output in the requested format |
| Downstream closed output pipe before the command had finished (`BrokenPipe`) | 0 | Truncated output up to pipe close point; no stderr commentary |
| Parsed input with validation findings | 1 | Complete validation result |
| `inspect`, `disasm` or `explain` on a chunk that fails validation | 1 | Complete output, which may be wrong; one explanatory line on stderr |
| Parse failure after a format has been recognized, such as a truncated chunk body | 1 | Empty for single-input analysis commands |
| Invalid predicate, selector, option, schema major, or command | 2 | Empty |
| Input/output failure | 3 | Empty, except a framed batch export described below |
| Unsupported, unrecognized, or ambiguous input format | 4 | Empty, except a framed batch export described below |
| Analysis limit that may have left something out (`ANA-LIMIT-003` to `ANA-LIMIT-005`) | 5 | Complete output of what was found, with a warning on stderr |
| Resource ceiling reached | 5 | Empty, except a bounded export that reports truncation, and `inspect`, `disasm`, `explain` or `validate` when only validation hit its diagnostic limit. After `CORE-LIMIT-005`, `explain` and `disasm --effects` print nothing. `export` and `query --input-list` skip a file that is too large to read and exit 1 if no other file succeeds |
| Internal defect | 6 | No result may be trusted |

A chunk fails validation when it has an error-severity diagnostic. `inspect`, `disasm` and
`explain` still print what they decoded, because a damaged file is often worth looking at,
but they exit 1, or 5 if a limit stopped validation. JSON
`inspect` and `disasm` documents carry the errors in `diagnostics`, and text disassembly
opens with a `; WARNING:` line. A common cause is vendor firmware that renumbers opcodes
behind an ordinary header: the constants are right and the instructions are not.
Validation can't detect every such change. Swapping two opcodes that take the same
operands, such as ADD and SUB, leaves a valid chunk, so exit 0 doesn't prove that the
opcode numbering is standard.

One such numbering has a profile, `lua5.1-lnum32-tplink`, for
[TP-Link Archer files](TPLINK-ARCHER-PROFILE.md). Its files have the same header as
`lua5.1-lnum32`, so `luad` uses validation to choose:

- A file that is valid as `lua5.1-lnum32` is read that way.
- A file that is invalid as `lua5.1-lnum32` but valid as `lua5.1-lnum32-tplink` is read as
  the latter and exits 0. `interpretation.selection_mode` is `inferred`,
  `detection_evidence` says what was ruled out, and stderr has a note.
- A file that fits neither fails as `lua5.1-lnum32`.
- `--dialect` always wins. A file that is invalid under an explicit `lua5.1-lnum32` but fits
  the other profile fails, with the warning `L51-PROFILE-001` naming it.

`luad` only tries profiles it already knows and never works out an unknown numbering. A file
with an unknown numbering can fit a known profile by chance, most likely when it uses few
different opcodes. If exit 0 must not depend on inference, check `selection_mode` or pass
`--dialect`. `export` chooses for each file separately. It warns on stderr
when some files with an LNUM32 header fit no known profile and others do, because files from
the same firmware that do fit may then be misread. That warning needs automatic selection,
so it never appears with `--dialect`.

Not every output says that a profile was inferred. `explain` and `callers` text output, and
all `explain` JSON, leave out the interpretation, and `diff` JSON gives only the first file's.
Those commands print the stderr note for each file named directly. `query --input-list` and
the extra files of `callers` print no note: read `selection_mode` in their JSON records. To
rule inference out in any of these commands, pass `--dialect`.

A Lua 5.1 file is refused with exit 4 unless its header has format byte 0 and a 4-byte `int`,
the only values the decoder reads. A boolean stored as something other than 0 or 1
(`L51-CONST-009`) and a string that doesn't end in a zero byte (`L51-STR-002`) are warnings,
because Lua loads both; luad reports the values Lua would use.

Lua 5.2 to 5.4 files in a vendor's layout keep the stock dialect and profile names, because
their instructions are stock. `interpretation.validated_layout` records what differs:

| In `validated_layout` | Meaning | Seen in |
|---|---|---|
| `lua_int=4,num=4` | 4-byte integers and floats (`LUA_32BITS`), 5.3 only | EdgeTX |
| `number_tag=5,string_tag=6` | Constants use OpenTX's type numbers, 5.2 only | OpenTX |
| `byte_order_byte=0` | One byte replaces `LUAC_INT` and `LUAC_NUM`, which read as 0 in `header`; 5.3 and 5.4 | GL.iNet |

OpenTX's header doesn't show its type numbers, so `selection_mode` is `inferred` for those
files, even with `--dialect lua5.2`, and `detection_evidence` says why. Stock Lua never writes
those numbers and would load such a constant as nil, but a damaged stock file can look like
an OpenTX one.

EdgeTX's desktop compiler declares a 4-byte `size_t` but writes 8-byte lengths for strings of
254 bytes or more. luad reads the width that the header declares, so it normally refuses a
file with such a string. In rare cases the bytes also fit the declared width, and luad then
reports wrong constants. Files compiled on the radio aren't affected.

Big-endian files are read like little-endian ones, and `validated_layout` says `endian=0`
instead of `endian=1`. The two builds of one program decode to the same content:
`raw_word` is the instruction as a number, `disasm` repeats that number in hexadecimal as the
instruction's `raw_hex`, and every other `raw_hex` of an instruction or constant lists the bytes
least significant first. A `source` holds the bytes as they are in the file. The one big-endian
form that is refused is a header with a byte-order byte of 1.

A 4-byte float decodes to the exact value it stores, so 0.1 prints as `0.10000000149011612`.

Under `lua5.1-lnum32-tplink`, `raw_word`, `raw_hex` and `opcode_num` keep the stored values,
instruction words in chunk JSON add `standard_opcode`, and
`interpretation.profile_version_or_hash` identifies the mapping.

Operational diagnostics use stderr. A mixed `export` follows its separately documented
aggregate rule and emits a terminal record for every requested input.

## Input and parse modes

A first line starting with `#`, such as `#!/usr/bin/env lua`, is skipped when a Lua
signature follows it directly, as the official loader does. Hashes, lengths and byte
offsets still describe the whole file, and `detection_evidence` records the skipped length.

`inspect` documents `-` for stdin; the shared input path may accept it elsewhere, but callers should rely only on command help until stdin support is made a uniform contract.

`--strict` requests fail-fast parsing or stricter validation where exposed. Without `--strict`, parsing is permissive where recovery is implemented. Strict and permissive interpretations can produce different object trees; persistent references must therefore include parse interpretation, not only input SHA-256.

Default resource ceilings are part of `ResourceLimits` and may evolve before 1.0. Limit failures return exit code 5 rather than attempting an unbounded allocation or traversal; `export` and `query --input-list` skip a file that reaches one while it is read, and go on with the next. Besides per-prototype bounds, `max_total_instructions` (default 2,000,000) charges every prototype's declared code size to one chunk-wide budget before allocation; crossing it is `CORE-LIMIT-004`. The functions, instructions, constants, upvalues and debug entries of one file may need about 1 GB of memory together; past that it is `CORE-LIMIT-006`. On Lua 5.4, repeated `CLOSURE` instructions may add at most 100,000 captures to the analysis of one file; past that it is `CORE-LIMIT-005`.

## Stable IDs

Current IDs identify objects within one parsed artifact:

```text
chunk
proto:0
proto:0/2
proto:0/2:pc:37
proto:0/2:block:5
proto:0/2:k:7
proto:0/2:upvalue:1
proto:0/2:local:0
diagnostic:<code>:<target-id>
```

A `StableId` is not globally stable and does not imply equivalence across recompilation.
External persistence must pair it with the exact input hash and resolved interpretation.
Every JSONL fact carries that context directly.

Invalid or absent targets should fail closed. Report any command that silently falls back to another object.

## Lua 5.1 prototype subtree identity

Successful Lua 5.1 export emits one `prototype_identity` fact per prototype in
structural preorder:

```json
{"proto_id":"proto:0/2","scheme":"luad-prototype-v2","digest":"sha256:<64 lowercase hex>"}
```

The digest commits to decoded subtree content, not source identity or behavioral
equivalence. Equal digests under the same scheme mean that the two records have equal
canonical preimages. Unequal digests do not prove different runtime behavior.
Artifact-local `proto_id` remains the navigation key.

The current scheme is `luad-prototype-v2`. Its canonical instruction stream uses the
shared Lua 5.1 physical-role classification: ordinary executable words use
`instruction`, closure capture descriptors use `closure_binding`, and the raw word
following executable `SETLIST C == 0` uses `setlist_extra`. The extra word is encoded
with mnemonic `setlist_extra`, one raw `value` operand containing the complete `u32`,
and no opcode semantics. This prevents opcode-shaped list data from aliasing executable
prototype content.

The v2 preimage starts with ASCII `luad-prototype-v2` and a zero byte. The remaining
encoding, record tags, field order, and exclusions are the common contract specified
below. The normative empty-prototype preimage is 68 bytes:

```text
6c7561642d70726f746f747970652d7632000100000000000000066c7561352e310000020000000000000000000000000000000000000000000000000000000000000000
```

Its identity is:

```text
sha256:a4f418350f217b5477b6dc79e956e7b7b8ba248466fd720955d8324c0f0b0573
```

`luad-prototype-v1` is a compatibility scheme with a frozen encoder and normative
vector. Its role vocabulary is exactly `instruction` and `closure_binding`; a physical
word after `SETLIST C == 0` is encoded according to its low six bits. Consumers that
require the current physical-role semantics use v2.

Integers use
big-endian fixed widths; collection counts and byte-string lengths use `u64`. The tagged
prototype record contains, in order: length-prefixed base dialect `lua5.1`, `numparams`,
the exact Lua 5.1 vararg byte, `maxstacksize`, physical-PC-ordered typed disassembly
records, ordered constants, upvalue count, and ordered tagged raw child digests. Each
instruction contains its role, mnemonic, and ordered typed operands. Resolutions retain
only owner-local indices, target PCs, or metamethod bytes. Lua 5.1 closure capture
descriptors use the `closure_binding` role; synthesized generic upvalue descriptor fields
are not encoded.

The base executable mnemonic vocabulary is exactly:

```text
MOVE LOADK LOADBOOL LOADNIL GETUPVAL GETGLOBAL GETTABLE SETGLOBAL
SETUPVAL SETTABLE NEWTABLE SELF ADD SUB MUL DIV MOD POW UNM NOT LEN
CONCAT JMP EQ LT LE TEST TESTSET CALL TAILCALL RETURN FORLOOP FORPREP
TFORLOOP SETLIST CLOSE CLOSURE VARARG
```

An unknown six-bit opcode uses `OP_UNKNOWN_0xNN`, where `NN` is exactly two lowercase
hexadecimal digits. A closure-binding record appends the exact ASCII suffix
` (binding descriptor)` to its decoded base mnemonic. These strings are digest input,
not display aliases; changing any spelling requires a new identity scheme.

| Tag | Record or variant | Payload |
|---:|---|---|
| `0x01` | prototype | fixed ordered prototype fields |
| `0x02` | instruction | role, mnemonic, operands |
| `0x03` | operand | operand kind, resolution |
| `0x04` | child digest | 32 raw SHA-256 bytes |
| `0x10` | nil constant | none |
| `0x11` | boolean constant | `u8` |
| `0x12` | integer constant | length and exact chunk bytes |
| `0x13` | float constant | length and exact chunk bytes |
| `0x14` | short string | parsed payload bytes |
| `0x15` | long string | parsed payload bytes |
| `0x20` | register operand | `u8` index |
| `0x21` | unsigned immediate | `u64` |
| `0x22` | signed immediate | `i64` two's complement |
| `0x23` | flag operand | `u8` |
| `0x24` | raw operand | `u64` |
| `0x30` | no resolution | none |
| `0x31` | constant resolution | `u64` owner-local index |
| `0x32` | upvalue resolution | `u8` owner-local index |
| `0x33` | local resolution | `u64` owner-local index |
| `0x34` | prototype resolution | `u64` owner-local index |
| `0x35` | jump resolution | `u64` target PC |
| `0x36` | metamethod resolution | length-prefixed name bytes |

String payloads exclude Lua's serialized trailing zero because parsing has already
removed it. Numeric variants and byte widths remain distinct; no value coercion occurs,
so integer and float representations, signed zero, and NaN payloads remain different.
The preimage excludes artifact identity, structural paths, stable IDs, source/debug
metadata, byte offsets, raw words, display text, comments, diagnostics, and confidence.
Any encoding or decoded-fact mapping change that alters the preimage requires a new
scheme identifier; v1 and v2 each retain their defined meaning.

The v1 normative vector below is an empty Lua 5.1 prototype with zero parameters,
the exact vararg byte `0x00`, a maximum stack size of two, and no instructions,
constants, upvalues, or children. The preimage is 68 bytes:

```text
6c7561642d70726f746f747970652d7631000100000000000000066c7561352e310000020000000000000000000000000000000000000000000000000000000000000000
```

Its identity is:

```text
sha256:b5568c02c95499f55261b286ab13e7f86b2beab5b113ee15c7d0d47dbecfea50
```

## Commands

### `inspect`

Returns chunk identity, dialect detection, header, prototype tree, diagnostics, and verdict. JSON returns the `chunk` schema.

### `disasm`

Selects a prototype and renders physical instruction words. `--raw`, `--debug-info`, and `--effects` affect text presentation. Check command help and schema before assuming the JSON representation contains semantic effects.

The contract distinguishes a physical word from its semantic role. In Lua 5.1, the
words following `CLOSURE` that bind child upvalues are ordered closure-binding records,
not independently executed `MOVE` or `GETUPVAL` instructions. The word following an
executable `SETLIST C == 0` is a `setlist_extra` data record with one raw `u32` value,
not an opcode. These companion roles remain experimental evidence and are excluded
from standalone effects, executable CFG nodes, call enumeration, and branch semantics.
Owner instructions link forward to their companions; companion records link backward
to their owner. CFG block bounds remain physical while `instruction_pcs` lists only
executable PCs.

On Lua 5.4, an arithmetic or bitwise instruction and the `MMBIN`, `MMBINI` or `MMBINK`
after it are one operation. Both report a write to the same register, but at most one of
them makes it. The arithmetic instruction skips its companion when it can compute the
result; otherwise the companion calls the metamethod with the values the registers held
before the pair. If either raises an error, the pair stores no result. Control-flow
blocks keep the two together rather than splitting at every operation, so count the pair
as one definition.

For Lua 5.1 `CLOSURE`, the structured operand's `resolved.id`, instruction `comment`,
text suffix, and `instantiates` xref identify the same owner-relative child prototype.
`Proto(i)` is the encoded child index within the owning prototype; it is not an
artifact-wide prototype identity by itself.

Constant-bearing operands must include both their encoded index and a typed,
structured resolved value. Text may add an escaped, bounded preview; machine
consumers must not parse that preview in place of the typed value. Lua 5.4.8 public
disassembly and experimental Lua 5.1 public disassembly provide this record.

The `diagnostics` of each prototype repeat those of its instructions and nested functions.
At most 10,000 per file are repeated this way, followed by one `CORE-LIMIT-003` entry. An
instruction's own `diagnostics` are always complete.

### `validate`

Runs structural and dialect validation. A security-sensitive caller must not treat a valid-for-analysis verdict as authoritative until the exact dialect/profile and relevant analysis-precondition gate are represented in release evidence.

### `explain`

Currently supports instruction targets. Other target kinds are not a stable contract.
Explanation must remain a view over shared typed facts rather than a second decoder.

### `cfg`, `xrefs`, `query`, and `diff`

Expose analysis results with schemas and bounded query pagination. The query grammar
is intentionally narrow and rejects malformed expressions, unsupported operators,
trailing tokens, nonexistent targets, and invalid cursors with a usage error.

`diff OLD NEW` is an experimental, positional decoded-content comparison. `--dialect`
applies to both files. A successful
command exits 0 whether equal or changed; JSON `data.is_identical` is the result.
Equality means no differences in the following compared fields under the selected
options, never runtime or behavioral equivalence:

- Constant kind and exact string bytes, integer/float values and raw representations
  (including NaN payloads and signed zero).
- Prototype parameters, vararg flags, stack size, capture descriptors, child counts,
  and each physical instruction word at the same prototype path and PC.
- Every modeled header field, resolved profile/layout, and trailing bytes.
- Debug source-name bytes, line definitions and line tables, local names/scopes, and
  upvalue names, unless `--ignore debug` is selected. Unknown ignore selectors fail
  with usage exit 2.

`--semantic` shows decoded instruction fields and Lua 5.1 physical roles. It retains
raw words, including unused bits, closure-binding descriptors and SETLIST data;
it does not normalize different encodings into a behavioral equivalence claim.
It never compares prose explanations or expands constant payloads per instruction.
Cross-dialect use still requires this flag and remains a comparison, not a translation.
Source offsets, derived stable IDs, display strings, input hashes, parse/selection
bookkeeping and diagnostics are excluded. Use exact artifact hashes for byte identity.
Child count changes report unmatched subtrees without dumping them; matching children
are visited by position, without inferring reordered-function alignment.

Text and JSON report chunk-wide changes separately. JSONL keeps the existing
`diff_prototype` family: chunk-wide changes appear in root path `0`'s `header_diffs`
with a `Chunk: ` prefix, including when the header is the only difference. An equal
JSONL comparison has no `diff_prototype` records and `summary.total_records == 0`.
Per-field descriptions and constant previews are bounded; previews use length, a short
escaped byte preview and SHA-256, while equality always compares complete original content.

`diff --calls OLD NEW` compares only the calls of two Lua 5.1 or two Lua 5.4 files, as the
`calls` command describes them, for example an original and its decompiled and recompiled
source. Formats are `text` and `json`, and `luad schema diff-calls` has the schema. It exits 0
whether calls differ or not.

A branch can choose the function or an argument of a call. Such a call has one form for each
value, up to 64, and matches when the other file has calls with all its forms. Calls are compared
without their place or order, and without debug names or the numbers of functions and upvalues.
Functions of the file are told apart by their parameters and constants, if both files have the
same number of functions with these. Which one any other function is counts as unknown. All
upvalues of one function are alike, and so are the variables of loops over the same values.
`a:f(x)` equals `a.f(a, x)`, the result of `require("m")` equals a global `m`, and `+`,
`-`, `*` and `/` on constants are worked out. Calls that can't run are left out.

- `only_old` and `only_new`: the other file has no form of the call, or none with one of the values
  that a branch chooses. `missing_forms` lists up to eight of those forms when the other file has
  the rest. In them `<unknown>` is any value that luad can't
  follow, and `1 out:param[0]` is a parameter of the enclosing function.
- `unsure_old` and `unsure_new`: the only match depends on such an unknown value, or the call has
  several choices and the other file has each value but not every combination. Some combinations
  may never happen, because two choices can depend on one condition. `unsure_old` also has calls
  that fewer calls of the new file read like, if they have an unknown value, a condition or
  several choices.
- `fewer_places`: a form without any of these is in both files, but fewer calls of the new one have it.
- `partly_known`: calls of the old file that read the same in the new one, unknown values included.
  Those values can differ. So can what a condition such as `a == b` in an argument compares. The text output only says how many there are. A call described in more
  than 8,000 bytes is unknown past that.

If all lists are empty, both files make the same calls as far as `luad` describes them. That
doesn't mean that the files do the same. With `is_limited`, the files were too large to compare,
the lists can't be relied on, and the exit code is 5. The text output then has only an error.
The ordinary [library](../crates/luad-oracle/tests/test_analysis.rs) and
[required-compiler CLI](../crates/luad-oracle/tests/test_diff_cli.rs) regressions
exercise equal controls and isolated changes in both modes and every output format.

Use `xrefs FILE --to-string TEXT` to find references to every constant whose
original bytes equal the UTF-8 argument. The shell passes the text as one literal
argument. `--from ID` intersects with either `--to ID` or `--to-string TEXT`.
A successful empty list means the index has no matching edge. JSON includes
`data.target_string` when that selector is present.

Quoted `string`, `constant`, and `callee.lookup.key` predicates compare UTF-8
operand bytes with the stored string bytes. Substrings can match within binary
strings. Inside a quoted query operand use `\n`, `\r`, `\t`, `\b`, `\f`,
`\\`, `\"`, and `\'` for the corresponding characters. An unrecognized escape
is a usage error. Use the exported constant's `raw_bytes` for arbitrary binary
operands.

`query --where` accepts `and`, `or`, parentheses, `==`, `!=`, and the explicitly listed
`contains` forms. Quoted operands are strings; unquoted `nil`, booleans, and numbers are
typed literals. A quoted `"0"`, numeric `+0.0`, and numeric `-0.0` are distinct. The
complete retrieval vocabulary is:

| Field | Operand | Operators | Matching record |
|---|---|---|---|
| `constant` / `string` | Typed constant | `==`, `!=`; `contains` for a quoted string | Constant |
| `constant.type` | Closed: `nil`, `boolean`, `integer`, `float`, `short-string`, `long-string` | `==`, `!=` | Constant |
| `callee.status` | Closed callee-resolution status | `==`, `!=` | Call instruction |
| `callee.path` | Quoted symbolic path | `==`, `!=`, `contains` | Call instruction |
| `callee.lookup.kind` | Closed: `gettable`, `self` | `==`, `!=` | Call instruction |
| `callee.lookup.key` | Typed constant key | `==`, `!=`; `contains` for a quoted string | Call instruction |
| `callee.reason` | Closed callee unresolved reason | `==`, `!=` | Call instruction |
| `call.reason` | Closed call-relation unresolved reason | `==`, `!=` | Call instruction |
| `call.target` | Quoted existing `proto:...` ID | `==`, `!=` | Call instruction |
| `origin.kind` | Closed origin-expression kind | `==`, `!=` | Call instruction |
| `origin.argument.index` | Nonnegative integer | `==`, `!=` | Call instruction |
| `interpretation.profile` | Closed recognized profile | `==`, `!=` | Interpretation |
| `prototype.digest` | Quoted content digest | `==`, `!=` | Prototype |
| `opcode` / `mnemonic` | Mnemonic | `==`, `!=` | Instruction |
| `effect.read.register`, `effect.write.register`, `effect.read.upvalue`, `effect.write.upvalue` | Nonnegative byte index | `==`, `!=` | Instruction |

The `callee.*`, `call.*` and `origin.*` fields require a Lua 5.1 or 5.4 interpretation, and
`prototype.digest` a Lua 5.1 one. Using them with another dialect is a usage error, not a zero-match result.
Closed members are discoverable from the corresponding schema. An operand that cannot
be applied to its field is a usage error; it never degrades to an empty or unfiltered
answer. Results use structural prototype order, then physical PC or constant order.

`==` matches every register in a reported range, such as a call's arguments. A range
can run up to the stack top, as in `f(a, g())`. The file doesn't say where it ends, so it
counts as covering every register from its start, and `!=` leaves the instruction out for all
of them.

Capture xrefs support both parent local/upvalue to child upvalue and child upvalue back to
its binding evidence. A `local` ID there is the variable's position in the debug data, as
everywhere else. A stripped function has no variables, so there the number is the register's.
If the debug data has variables but none at the captured position, the parent's entries are
left out. A record missing from damaged debug data can shift the variables after it. Each Lua 5.1 closure site emits its own closure-owner and descriptor-instruction `binds`
edges. The descriptor's `reads` edge identifies the site-specific parent local or upvalue,
including when one child prototype is instantiated more than once. A convenience `upvalues`
rendering can be added, but it must be a view of the same capture facts rather than a second
analysis implementation.

### `convert`

`luad convert FILE -o COPY [--size-t 4|8]` writes a Lua 5.1 chunk in the layout an unmodified
little-endian `luac` uses: 8-byte floating-point numbers, standard opcode numbers and, by
default, an 8-byte `size_t`. `--size-t 4` suits a 32-bit `luac`. The input can be any Lua 5.1
profile luad reads, in either byte order, within the limits below.

Function order, instructions, registers, constants and debug data are kept, so every
`proto:…:pc:…` ID means the same thing in both files. Byte offsets and hashes can differ. A
script line before the chunk and bytes after it are left out. Before writing, luad decodes
the copy, compares it with the original, and applies the checks that Lua 5.1.5 makes when it
loads a compiled file. Loading is all those checks cover: `luac -l` also prints upvalue names,
and crashes on a loadable file that lists only some of them. Compilers don't write such files.

Whole numbers that OpenWrt's compiler stored as integers become floating-point numbers of
the same value. That compiler stores `1.0` as a float and `1` as an integer, unless one
function has both, which then share whichever form the compiler stored first. The copy holds the same number for
either, so a decompiler can show `1`. `convert` counts the whole numbers stored as floats that
would have fit a 32-bit integer; larger ones can also lose their `.0` in decompiled source.
A file has no faithful copy, and `convert` exits 4, when it holds an integer
beyond 2^53, uses numbers that aren't 8 bytes wide, or was built for integer-only
arithmetic. It also exits 4 when Lua 5.1.5 would refuse to load the copy, which can happen to
a file that `validate` passes: Lua's loader has rules about code that never runs. An existing
output file is never overwritten: that exits 3. Other failures use the exit codes of every
command that reads a chunk, such as 1 for an invalid chunk and 5 for a resource limit.
None of these creates `COPY`, with three exceptions. If the copy was made and only the message
on stdout couldn't be written, the complete copy stays, and the exit code is 3, or 0 for a
closed pipe. If luad is killed while it writes, `COPY` can be incomplete. The same goes for a
failed write, exit code 3, if luad can't delete what it wrote. Delete an incomplete `COPY`
before trying again, because luad won't overwrite it. The copy gets your default file
permissions, not those of `FILE`. There is no JSON
output.

`luad convert FOLDER -o COPIES` does the same for every compiled Lua 5.1 file below `FOLDER`
and writes each copy to the same place below `COPIES`, which must not exist yet. Files are
found by how they start, whatever their name, without following links inside the folder. Each file's format is worked out separately unless `--dialect` names one.
A file that can't be converted is reported on stderr, the others are still written, and the
exit code is that of the first failure. `COPIES` then stays, with the copies that were made.
A folder without compiled Lua exits 1 and creates nothing. Nothing else should change either
folder while luad runs: it doesn't guard against files or links swapped in meanwhile.

### `callees`

Emits exactly one fact for every physical `CALL` and `TAILCALL` of a Lua 5.1 or 5.4 file, across the
entire prototype tree. A resolution is a tagged union: `lookup-label` carries a lookup
form (`gettable` or `self`), exact typed constant key, and stable instruction evidence;
`resolved-path` carries a global or module label, ordered path segments, and stable
instruction evidence; `resolved-prototype` carries a directly constructed child
prototype identity and evidence; `unresolved` carries one typed reason.

Lookup labels and global/module paths are symbolic lookup selectors, not runtime object
identities. Module labels require an exactly shaped literal `require` call. Analysis
retains values across CFG joins only when all reachable predecessors agree, tracks
closure bindings across prototype levels, and rejects captures that may hold different
values while the closure exists. Dynamic keys, conflicts, open register windows, overwritten
values, unreachable calls, ambiguity, and analysis bounds are reported rather than
omitted.

Calling or indexing nil or a boolean is an error, so these do not count as a different value.
After `local run; if fast then run = os.execute end`, the target of `run()` is `os.execute`.
The target says what is called if the call works, not that it always does. The same holds for a
local variable that is declared first and given its function later, as in
`local walk; local function visit(t) walk(t) end; walk = function(t) visit(t) end`: a closure
that shares the variable may see any value it has from then on, and the call has a target when
all of them agree. Up to one assignment after the closure is followed. With more, or when a
closure may assign to the variable, the reason is `mutable-capture`. `origins` does count nil as
a value, because an argument can be nil.

A call of what another call returned, such as `get_logger()("ready")`, is unresolved with the
reason `call-result`. A call of a parameter, such as `callback(data)`, has the reason
`missing-definition`: nothing in the function says what it is.

JSON uses the `callees` schema. JSONL emits self-identifying `callee` facts followed by
a summary. Text is a human rendering of the same typed facts.

### `callgraph`

Emits exactly one caller-to-prototype result for every physical `CALL` and `TAILCALL` of a
Lua 5.1 or 5.4 file. A `resolved` result carries an exact child-prototype path, a closed
resolution basis, and sorted stable instruction evidence. An `unresolved` result carries
a typed stop reason (including `lookup-label-only`) and the available evidence;
constant-key lookup labels and symbolic names without a unique prototype store do not
become edges.

`closure-value` relations retain direct, aliased, CFG-agreed, and safely captured
closure identities. `unique-global-store` relations join a literal global lookup to one
closure-valued store in the analyzed chunk using the register value present at that
store instruction. Multiple stores, non-closure values, conflicts, mutable captures,
open windows, unsupported boundaries, and limits remain explicit.

Relations through global stores share a budget for the evidence they copy from those stores.
A relation past the budget keeps its result and is marked `evidence_incomplete: true`; it cites
the one store without the instructions behind the stored value, or none of several stores.

Cross-chunk links have such a budget for the evidence they copy from the index of modules, for
each calling file. A link past it keeps its status and target and is marked
`evidence_incomplete: true`; it cites only the instructions at the calling site.

When a limit stops an analysis, what depends on it is unknown for the same reason, also in the
functions nested inside. `callees`, `callgraph` and `origins` give the reason with each call: it
is `analysis-limit`, `path-limit` or another that ends in `-limit`. (`path-limit` is a path of
more than 32 names, or a module name of more than 1,024 bytes with its escapes.) Output that
lists only what is known has no place for the reason. If a limit may have changed it, it carries
a diagnostic, sets `is_truncated: true` where the format has it, and exits 5. For one file,
`-f jsonl` gives the number of diagnostics in its summary, and the warning is on stderr; use
`-f json` for the diagnostic itself. The diagnostics are:

- `ANA-LIMIT-004`: some calls have no target. Applies to `xrefs`, the `xref` export family,
  cross-chunk links, and queries on `call.*` and `callee.*` fields.
- `ANA-LIMIT-005`: some arguments have no origin. Applies to queries on `origin.kind`. One value
  that is too large to describe, such as one with more than eight alternatives, does not cause
  it: its kind is `unknown`.

Once the analysis of any function stops, both cover every call in the file that has no target
or an argument that is unknown or has an unknown alternative, because functions share captured
values and globals. They can therefore count calls that the limit did not affect.

A question that the limit cannot affect is not marked, such as `xrefs --to-string`, or a query
for the limit itself, such as `call.reason == "analysis-limit"`. A query for `"path-limit"` is
marked only if another limit may hide such a path. In `query -f json`,
`is_truncated: true` without a `next_cursor` means that no further page exists.

Resolved records also appear as `calls` xrefs from the call instruction to the child
prototype. JSON uses the `callgraph` schema. JSONL and recursive export use
`call_relation` records. These bytecode-local relations do not assert runtime
reachability, execution order, or immunity from unobserved external mutation.

### `calls`

`luad calls PATH... [--to NAME]... [--unnamed] [--computed] [--input-list FILE]` lists calls
in Lua 5.1 and 5.4 files. A folder is searched for files that start like compiled Lua, with or
without a `#!` line. Symbolic links inside it are not followed. Without `--to` it lists
every call.

A name matches whole parts from the end, so `exec` finds `luci.sys.exec` but not
`fork_exec`. `matched` says how sure the match is:

- `name`: the function is read from that name, according to `callees` or, where that has no
  answer, `origins`. It says which name was read, not that the program left the standard
  function in place.
- `one-of`: a branch chooses the function, and this name is one of the choices.
- `last-part`: only the last part is known, as in `x.execute(...)` where `x` is not resolved.
- `argument`: a function read from that name is passed on, as in `pcall(os.execute, cmd)`, or
  is one of the values a branch can pass on.
- `unnamed`: the function has no known name. Listed only with `--unnamed`. Either
  way, `unnamed` in the file record counts these calls by what is known about the function,
  such as `parameter`, `call-result`, `loop-variable` or `numbered-field` for `t[1](...)`.
  Each could be a call to the name.

`expression` joins the callee with its `origins`, so results of other calls appear in
place. It looks like Lua but is not source: `param[0]` is the first parameter of the
calling function, `0/1:param[0]` belongs to another function, `<a | b>` means either value
can arrive, `<item 2 of ipairs(t)>` is the second variable of a `for` loop, `<number from 1
to #t>` is the variable of a numeric one, `f(…)` is a call that is already being described, and `<dynamic-key>` and similar are the reasons `origins` gives for an unknown
value. The values in `<a | b>` are sorted by their text, and each is listed once. A table shows
its numbered fields first, and those from 1 on without a key, as in `{"a", "b", k = 1}`; `<more>`
means that it can have other fields. Strings
joined to each other are shown as one. `f(g())` passes every result of `g`, or only the first, as
in `f((g()))`; `argument_window` tells which. All numbers of Lua 5.1 are floats, so a whole one has no
`.0` there, while Lua 5.4 files show `1` and `1.0`. After 2,000 bytes the text is cut and ends
in `…`. `argument_window` has the full tree, except
that the arguments listed for one file can have about 16 MB of text together. After that, an
argument with a string or name of 32 bytes or more is `unknown` with reason `analysis-limit`.
`constant_arguments` is true when every argument is a constant; `--computed` leaves those
calls out.

Formats are `text` and `jsonl`. JSONL writes a `call` record per call, a `file` record after
each file's calls, and one `summary` at the end. A file or folder that can't be read has
`error` in its `file` record. A folder given by name is searched even if the name is a
symbolic link, and one run looks at up to 1,000,000 files, folders and links inside the
folders it is given. A name in `--to` can have up to 1,000 bytes. The exit code is 0 if at
least one file was read.

`limited_calls` in the `file` and `summary` records counts calls whose function or an argument
is, or may be, unknown because luad reached an analysis limit. Any of them could be a call to
the name. Once a limit has stopped the analysis of one function, the count can include any call
in the file that has an unknown function or argument. A limit can also hide only part of a
value, or leave it unknown for another reason, such as `unsupported-value`, and such calls
aren't counted. JSONL also counts listed calls that had an argument left out of
`argument_window` for its text, so there the number can depend on which calls are listed.
Text output gives the number when it isn't 0. The exit code stays 0.

### `callers`

`luad callers TARGET --proto PATH [CORPUS...] [--input-list FILE]
[--link-convention CONVENTION]` lists the observed one-hop callers of one Lua
5.1 prototype. It reorganizes accepted facts and adds no resolution rule. Same-artifact
callers come from resolved `call_relation` facts. Cross-artifact callers come from
`resolved` link records whose target identity (path, sha256, byte length) and prototype
equal the target, and only when a convention is requested. Without one, the corpus is the
target alone and the summary reports `cross_artifact_searched: false`. Each listed caller
carries its bases and its verbatim `argument_window` from origin analysis.

The text summary prints a caller parameter's direct string-keyed field as
`param#0["options"]`. It escapes the original key bytes. Nested fields, keys
over 64 bytes, and other field shapes print as `field`. Use JSON or JSONL for
their full expressions.

Every call site of every analyzed file falls into exactly one class, decided in order:
`caller`, `conflicting` (sources name the target and something else), `degraded` (a
limit-class callee or relation reason, a `dynamic` or `limit_exceeded` link, or a link
cutoff), `attributed_elsewhere`, `unmapped_label` (a proven label that the convention did
not map to any definition), and `unattributed`. Per file, the class counts sum to the call
sites, and degraded and unattributed counts are keyed by their first reason. Residual
sites are never listed or counted as callers.

An empty `callers` list means no observed caller in the analyzed corpus. It is not a
proof of unreachability. `coverage_complete` reports whether every input was analyzed.
`degraded` reports any degraded site, index cutoff or provider the index could not admit,
and `dynamic_providers` names those providers. Under `luci-module-trusted-init`,
`assumptions` and `assumed_providers` name the assumption the answer rests on and the
providers admitted only under it; both are omitted otherwise. No field claims the
negative is complete.
Each corpus file is read once. A file that cannot be read, parsed or validated is
reported in `files` and, when linking, makes the index uncertain, as in `export`.

Exit 0: all inputs analyzed with no limit outcome (index uncertainty alone keeps 0 and
sets `degraded`). Exit 1: a non-target input failed or uses an unsupported profile, with
the full answer printed. Exit 5: `--max-callers` truncation (the first callers in path,
prototype and pc order are kept; class counts stay complete), a limit-class degraded
site, or the aggregate corpus byte ceiling. Exits 2, 3 and 4 refuse an invalid
selector/option, an unreadable target or a non-5.1 target with empty stdout. JSON uses
the `callers` schema. JSONL emits `metadata`, `target`, target `diagnostic`, `caller`,
`file_coverage` and `summary` records; each `caller` and `file_coverage` record carries
its own artifact's context.

### `origins`

Emits one call-origin fact for every physical `CALL` and `TAILCALL` of a Lua 5.1 or 5.4 file. A fixed
argument window contains exactly one owner-qualified, evidence-linked expression for
each argument register. A top-dependent argument window is represented explicitly and
never guessed.

A top-dependent window also carries the arguments at fixed registers before its tail
begins, in position order. Only the tail of such a window is top-dependent: the tail starts
where the instruction producing an unknown number of results writes, and arguments below
that are ordinary determinable arguments. The prefix is dense from index zero with registers
contiguous from the callee, so a position is never reassigned, and it reports every
determinable position rather than only the resolved ones. It is bounded by the open-result
marker and is empty when that marker is absent or when the first argument is already
top-dependent, so it can never be read as the complete argument list; the window still
reports its reason either way.

Expressions preserve typed literals, parameters, safe closure captures, child
prototypes, global and constant-key field lookups, fixed call results, eager
concatenations, constant-key table literals, table-construction inputs, control-flow
alternatives across bounded definitions, and Lua unary and binary operations. `MOD`
remains an opcode fact with both operands; callers may recognize a string-format
convention without `luad` asserting runtime formatting semantics. Constant-key table
literals emit deterministically ordered fields and retain partial reconstruction with
`incomplete: true`. Once something other than a register refers to the table, no field of it
is reported after the next call, which may have changed it or given it a `__newindex` that
changes what is written later. Something else refers to it when it was passed to a callee,
captured by a closure, or stored in a global, an upvalue or another table. A write with a key
that is not a constant, or through a value loaded from elsewhere that may be the table, can
change any field, so only fields written after it are reported, and the contents are
`incomplete`. Nothing of the table is reported after an instruction that could hand it to a
metamethod of another value: `other.k = t`, `other[t]`, `other + t`, or a write to a global.
The same goes for a table inside one that is handed over. Once something else refers to the
table, any instruction that can run a metamethod counts, also reading a global. Storing the
table in an upvalue forgets the fields written before. A field that holds a table
which may have changed since is `unknown`. A call that cannot reach the table leaves its other fields as they
were, but luad does not check whether it could reach a table inside one, so it forgets what those
hold. A list that no other register, table, closure or variable refers to keeps its entries
across a call, except entries that are tables. A table that has both a list and other
fields is a `table-literal`, whose list entries have integer keys from 1 in every Lua version,
and is `incomplete` when the list ends in a call or `...`. A table built in the same block is
described inside another one if it nests at most 8 deep, has at most 256 parts, and does not
make the outer table too large to describe. A list such as `{a, f()}` ends in an
`open-result-window` entry, which stands for every value of the call or `...` named in its
evidence.

A `loop-variable` names the loop by the ID of its `FORPREP` or `TFORLOOP` (`TFORCALL` in Lua 5.4). For `loop_kind:
numeric`, `over` holds the start, limit and step. For `generic` it holds the iterator and its
state, or only the iterator when one call such as `pairs(t)` returned both, and
`variable_index` counts the declared variables from 0. In Lua 5.1, registers that are neither
parameters nor written yet are `nil`, as Lua sets them, except the one that holds the `arg`
table in a vararg function built for Lua 5.0's `arg`.

When bounded definitions reach a control-flow join, `alternatives`
emits a deduplicated, deterministically ordered list of candidate origin expressions
with reaching evidence. Structurally equal options are deduplicated with their evidence
unioned. An option may itself be `unknown` carrying its own reason: a join with one bounded
and one unresolved predecessor emits the set rather than a single reason, so a consumer can
see which definition resolved and why the other did not. The conservative reading remains
derivable from the set, since any option being unknown makes the whole expression unknown.
A table access whose key is a register rather than a constant operand is reconstructed when
every value that key register can hold is a literal: one literal names one field, and a
bounded set of literal keys names one field per key. `dynamic-key` is reported when the key
is not determinable, such as a call result or a loop variable, because a field cannot be
named without naming its key. A reconstructed key carries no constant id, since it is a
reaching definition of a register rather than the instruction's own operand.

`control-flow-conflict` is reserved for a value that a loop keeps changing. luad gives it up
after a fixed number of changes, although it may have settled later. A loop that only passes
the same value from one register to another does not change it. A table write through such a
value, through one that a limit left unknown, or through one loaded from a table, a global or an
upvalue, may be to any table in a register, so the contents of all of them become unknown,
except as a table literal, whose fields follow the rules above. Exceeding the option budget
(`MAX_ALTERNATIVES = 8`), dynamic keys, mutable or ambiguous captures, varargs, aliasing
boundaries, unreachable code, and analysis limits remain distinct machine-visible reasons.

Each prototype also carries its parameter field accesses: every constant-key table access
whose base resolves to one of its own parameters, ordered by program counter, with the
parameter index, the path of keys from the parameter outward, whether the access reads or
writes, and the instruction and constant evidence. This is the input contract of a prototype
that takes a table -- which keys a `function handler(params)` reads out of `params`, and
which it writes back.

The base is resolved by the same dataflow that resolves call-argument origins, not by
register number. A key read off a value that merely occupies a parameter's register after
the parameter was reassigned is not reported, and neither is a key read off any other base,
so an access that is reported is a fact about the caller's argument. `SELF` is a read, since
it reads a method name off its base exactly as `GETTABLE` reads a key. A non-constant key is
not a parameter field access; it is visible as a `dynamic-key` origin where it reaches a call.
The key is read at its own operand position, because a `SETTABLE` can carry a constant in both
its key and its value.

These facts are emitted on every output path: inside each prototype in the `origins` document
formats, and as `parameter_field` records by `origins --format jsonl` and by `export`, where
they belong to the `origin` fact family.

A limit can stop the analysis of a function before its accesses are found. The prototype then
has `parameter_fields_incomplete: true`, and the output carries one `ANA-LIMIT-003` diagnostic
that says how many functions are affected. `origins` and `export` exit 5, and the `origins`
summary record and the `export` `file_end` record have `is_truncated: true`. The flag means
that accesses may be missing. If the analysis stopped in the function itself, it is set when the
function has a parameter and reads or writes any table by a constant key, even if that table did
not come from the parameter. It is also set when a constant key is read or written below a
field of the parameter that a limit left unknown: its path is more than 24 keys long, or its key
is a captured value that a limit hides. If a limit stopped the search for the variables that
inner functions change, any table that a limit left unknown counts.

The work of following values is limited for each function and for the whole file. Once the file
reaches its limit, the functions after that point stop as described above, and those before it
keep their facts.

One file also has a budget for the arguments it reports. A call past that budget still lists
its arguments, each `unknown` with the reason `analysis-limit`. Past another 500,000 such
arguments the `argument_window` is `open` with the same reason and no list, and
`argument_count` gives the number of arguments. `origin.argument.index` queries use that number.

A conditional register write is resolved per edge rather than per instruction. `TESTSET` is
the only instruction whose sole effect is a write that one outgoing edge skips, and
its two outcomes reach different successors: the assigned value on the edge that performs the
write, the destination's prior contents on the edge that skips it. Both therefore appear as
options at a later join only when both can actually reach it, so the `a or b` and `a and b`
idioms over locals resolve to their two reaching definitions rather than reporting the tested
branch as `overwritten`.

`overwritten` is the reported reason for a register write this analysis does not model,
which is why it also covers writes made more than once before a use. It is not a claim that
a bounded set of reaching definitions was found and discarded.

Operands are captured before the writing instruction changes its destination, so an
operation such as `CONCAT A A C` cannot recurse into its own result. JSON uses the
`origins` schema. JSONL emits self-identifying `origin` facts followed by a summary.

## Required layout and diagnostic records

Evidence-backed machine output must expose the selected dialect/profile and validated layout, including byte order, declared widths, number-integrality, and how the profile was selected, apart from the `explain` and `diff` output described under `selection_mode` above. Vendor constant tags such as LNUM tag 9 must not be reported as stock Lua 5.1 support.

Lua 5.4 declares widths for instructions, Lua integers and Lua numbers. Its
layout string includes those three widths and the validated endianness. The
numeric header field `sizeof_sizet` is zero for formats that omit this width.

An unrecognized stock constant tag is invalid input (exit 1 on single-file
inspection). A pool count above the configured limit exits 5. Stock Lua 5.1
continues to report the known LNUM tag 9 as requiring another profile (exit 4).

Parse failures must report the deepest known byte offset as the primary location.
Prototype paths and enclosing fields are context, not replacements for that offset.
Lua 5.1 profile identity and header-field meaning are present in machine output but
remain experimental until an exact target release is promoted.

#### Call-frame lifetimes

Lua 5.1 callee/origin value flow discards pre-call facts from CALL A to the frame
end, independently of the encoded result-write window. Fixed returned origin slots
then identify their call and result index; variable result tails remain unknown/open.
The existing exact literal `require` form can establish its module label. Fresh
post-call definitions and live locals below A retain their own facts. Lua 5.1
TFORLOOP invokes its iterator from A+3 and may update A+2, so analysis conservatively
invalidates from A+2. Iterator/state inputs A and A+1 remain available. The separate
Lua 5.4 TFORLOOP, which tests A+4 and copies it to A+2 without calling, does not
acquire this call effect.

A live local below A does not survive the call when a closure that writes it exists by then.
From the `CLOSURE` that captures the register until a `CLOSE` of it, every CALL, TAILCALL and
TFORLOOP makes the register `mutable-capture`, whatever the call names, because the closure may
have been stored or passed on. A new definition after the call is kept until the next call.
Writes in closures nested inside the captured one count as well.

A capture overlapping a reachable CALL, TFORLOOP or TAILCALL invalidation cannot retain
its earlier value. Non-executable companion words and unreachable calls do not supply
writes to that capture. This is analysis lifetime invalidation, not a change to raw
words, physical roles or encoded result writes. Required-compiler
[callee controls](../crates/luad-oracle/tests/test_symbolic_callees_lua51.rs) and
[origin controls](../crates/luad-oracle/tests/test_argument_origins_lua51.rs) pin the
refusals and preserved values. The assumptions are ordinary VM call-stack behavior,
normal return and the existing symbolic lookup model. A CLOSE gives the closures their own copy
of the variables from its register on, so later writes to those registers do not reach them. The
same variable captured on a path without the CLOSE still counts. Table reconstruction applies the
same call-frame invalidation to both definition scans and retained aliases. Arbitrary C/reflection/debug
mutation and every implicit metamethod/VM temporary effect are outside qualification.

#### Lua 5.4 value flow

Values are followed through Lua 5.4 code by the same rules, with these differences.

- Lua 5.4 has no instructions for globals. It reads `os` as the field `os` of the variable
  `_ENV`, which is the first upvalue of the main function, and loading a file stores the table
  of globals there. A field of that table is reported as a global, also through a copy such as
  `local env = _ENV`. A field of another table called `_ENV` is not: it is a lookup by name in
  `callees` and a `field` in `origins`. If a file assigns to the `_ENV` of its main function,
  no name in it is known to be a global.
- A generic `for` calls its iterator with TFORCALL from A+4, so the control variable at A+2
  keeps its value across the call.
- A CLOSE that ends the scope of a `<close>` variable or of a generic `for` may run a
  `__close` metamethod. It counts as a call: it may change the variables that closures assign
  to, and the tables they can reach.
- Arithmetic with a constant is reported as written, from the metamethod instruction after it.
  The compiler turns `x - 1` into an addition of -1, and `3 * x` into `x * 3`.
- Integer keys and numbers inside an instruction are literals without a constant ID.

A clobbered call target has an unresolved callee fact. Cross-chunk links enumerate
eligible labels, so that call can have no link record; join the callee uncertainty.
Omitted links do not prove absent functions or unreachable code.

### `diagnostics`

Discovers and queries the canonical catalog of all production-emittable diagnostic codes
without requiring an input artifact.

```console
luad diagnostics [CODE] --format text|json
```

With no `CODE`, the command emits the complete catalog in ascending bytewise order. With an exact `CODE`, it returns exactly one matching descriptor. An unknown, partial, or case-mismatched code exits with code 2, empty stdout, and stderr `error: Unknown diagnostic code '<CODE>'`.

JSON format returns a top-level `DiagnosticCatalogResponse` (`schema_version`, `tool_version`, `diagnostic_count`, `diagnostics`), described by `luad schema diagnostics`. Text format renders each descriptor across exactly three lines (`<CODE> [<severity>/<category>]`, `  Semantics: <semantics>`, `  Next action: <suggested_action>`).

### `export`

Batch exports firmware artifacts in streaming JSONL format.
`--max-facts-per-file N` bounds the number of counted fact records (`prototype`,
`instruction`, `constant`, `upvalue`, `prototype_identity`, `xref`, `callee`, `origin`,
`parameter_field`, `call_relation`)
emitted per input file while preserving stream framing, diagnostics, and per-file
truncation metadata.

Fact availability depends on the exact profile:

| Families | Available profiles |
|---|---|
| `prototype`, `constant`, `upvalue` | Currently read PUC profiles |
| `instruction`, `xref` | Known Lua 5.1 profiles and Lua 5.4 |
| `callee`, `origin`, `call_relation` | Known Lua 5.1 profiles and Lua 5.4 |
| `prototype_identity` | Known Lua 5.1 profiles |

An explicit selection containing an unavailable family fails that input before any
facts are emitted. The stream retains its identity/interpretation, an
`ANA-PRECOND-001` diagnostic with header byte evidence and a failed file_end with zero
fact counts. Existing bounded parse/validation diagnostics are retained first; the
availability error adds at most one record. A retained diagnostic-limit sentinel keeps
exit code 5 even in a mixed batch. This also applies at a zero fact cap. Default export includes instructions,
so Lua 5.2/5.3/5.5 fail explicitly; default Lua 5.4 retains its available families. For a
mixed-version structural inventory choose `--facts prototype,constant,upvalue`.
Opt-in link records preserve their existing explicit unsupported statuses.

A chunk that fails validation also fails its input when the selection includes any family
that depends on instructions. The stream keeps every diagnostic and a failed `file_end`
with zero fact counts. `prototype` and `constant` facts copy stored fields, so
`--facts prototype,constant` still exports them; check the diagnostics before relying on
the rest of the file. `upvalue` facts are also stored fields in Lua 5.2 and later. Lua 5.1
stores no capture details, so luad derives them from instructions and withholds them.
Link records also depend on instructions, so `--link-convention` fails an invalid input
whatever facts are selected.

`--facts FAMILY,...` selects a non-empty subset of those nine counted families. Names
are exact and may appear only once; an unknown, duplicate, or empty name is a usage
error with empty stdout, and unknown names list the sorted valid families. Discover the
valid set at runtime via `luad capabilities --format json` under `export.fact_families`
or `luad export --help`. The `origin` family emits both `origin` call facts and `parameter_field` access facts;
there is no separate field-access selector. Control records and diagnostics are always emitted. Omitting
the option preserves the default all-family stream. When selection is explicit,
`export_start.fact_families` records the canonical family order regardless of argument
order; the field is absent from an unfiltered export.

`--link-convention CONVENTION` explicitly enables corpus-wide module indexing and
inter-artifact binding under a named convention. Discover conventions at runtime via
`luad capabilities --format json` under `export.link_conventions` or
`luad export --help` (currently `luci-module-setglobal` and `luci-module-trusted-init`).
JSONL `cross_chunk_link` records conform to `luad schema link` and carry caller evidence
plus a target artifact and prototype only when `resolved`.

The Lua 5.1 convention admits a deliberately narrow initialization subset: one direct
literal `module("name")` call, optionally with `package.seeall`, in a straight-line
root before global stores. It assumes standard module/package primitives, consistent
`package.loaded`/global namespace bindings, and successful initialization. The official
[Lua 5.1 module contract](https://www.lua.org/manual/5.1/manual.html#pdf-module) defines
those primitives; alternative loaders/environments and later runtime writes are outside
this conditional binding claim. No record proves a runtime call edge or reachability.

Branches, skips, loops, multiple or aliased declarations, pre-declaration stores,
root calls including `require`, table/upvalue mutations, and code after a return refuse
admission. General table reads can invoke metamethods and are refused; the direct
`package.seeall` option lookup is admitted before the declaration. Selector bytes must
be nonempty printable ASCII whose raw and escaped spellings agree: quotes, backslashes,
controls and non-ASCII bytes are refused. Escaped callee paths become `dynamic`, not
matches against a different raw name or proof of absence. Module names with empty
segments or embedded NUL are refused (the official
[5.1.5 module implementation](https://www.lua.org/source/5.1/loadlib.c.html#ll_module)
uses C-string APIs). A module namespace has at most 31 segments, reserving the caller
path's 32nd segment for the exported field.

Only each name's final root store is used. A directly constructed closure, including
its local aliases, supplies a candidate; a later nil/boolean/number/string removes it.
An opaque value preserves uncertainty. The module call's temporary register tail is
invalidated; crafted bytecode cannot preserve a pre-call closure or literal there.
Fresh post-call writes can establish values again. Initialization must end with a
zero-result return: an explicit returned value could replace `package.loaded[name]`.
Lexically nested function bodies never execute
merely by being present, and their stores cannot invent or replace root exports.
Admission stops before lifting at 16,384 root physical words or 16 MiB of referenced
constant representation bytes, counted per use including raw/display bytes. A cutoff
is `limit_exceeded`, not silent omission. MOVE proof chains stop at 64 steps before
lifting, bounding evidence copying. Retained export definitions, including duplicates,
share the 10,000-definition cap and a 32 MiB label payload budget (charge both key and
definition copies). Unknown stores are still examined after capacity is exhausted.

Corpus construction and the CLI index pass select artifacts in canonical identity/path
order before applying capacity. Repeated identical artifact identities count once for
indexing; export still processes duplicate paths per occurrence in its stream. Statuses:

- `duplicate`: at least two retained admitted definitions prove a conflict.
- `dynamic`: an initialization/final value is unproved, or a provider input could not be
  read/parsed/validated in the index pass. An unknown declaration may hide any namespace; uncertainty
  applies globally until a narrower analysis can justify scoping it.
- `limit_exceeded`: admission/index capacity prevents completion (or the per-chunk link
  fact budget is reached). Local fact-budget markers retain their limit status.
- `resolved` / `absent`: one / no admitted definition in a complete index. Absent refers
  to the selected corpus/convention, never an outside module or whole program.
- `unsupported`: the caller dialect is outside this convention's Lua 5.1 profiles.

A singleton in an incomplete index cannot become `resolved` or `absent`; targets are
omitted. Known duplicates remain duplicates. The existing link scope includes literal
`luci` paths and indexed module labels; incomplete indexing also emits uncertainty for
other multi-segment symbolic paths that could conceal an export. Default partial export
success can still exit zero: inspect `file_end` and `export_end` as well as link statuses.

Linking requires replayable file inputs; bytecode stdin `-` fails with usage exit 2
before input is consumed or stream output begins. `--input-list -` still accepts a list
of replayable file paths. Provide an immutable corpus snapshot: the CLI reads providers
once for indexing and again for export, and does not create a transactional filesystem
snapshot. Link target hashes identify index-pass bytes. Consumers must join the exact
`(path, sha256)` target to complete exported provider facts, and refuse the join when
those facts are missing or changed.

#### `luci-module-trusted-init` (opt-in, assumption-labeled)

This convention starts from the strict one, which most real LuCI modules fail: their top
level runs `require` calls, builds tables or reads fields before or after `module(...)`.
It **states** the following assumption rather than proving it.

**The `trusted-init` assumption.** Code run during module initialization does not
replace, remove or alias any module's exported functions, or change a module's
environment. That includes the module's own top-level statements, same-file functions,
and anything reached through values luad does not identify (call results, table fields,
metamethods). Every answer that relies on it carries `assumptions: ["trusted-init"]`.

What luad still checks, because it is directly visible in the root's bytecode and cheap:

- **Unchanged modules.** A module the strict convention admits, ignores or limits is
  treated identically.
- **Whole-corpus refusals.** These make the module `dynamic` for the whole corpus,
  as strict refusals do:
  - no single literal `module("name"[, package.seeall])` declaration that runs on every
    path through the root;
  - a second `module` load;
  - a `setfenv` or `getfenv` global, loaded by `GETGLOBAL` (possibly copied to another
    register), used as a call target;
  - failed validation.

  Exceeding `MAX_MODULE_INIT_WORDS` or `MAX_MODULE_INIT_CONSTANT_BYTES` is
  `ANA-LIMIT-001`. The admission reads root instructions only; nested functions are
  never visited.
- **Exports, per name.** A name's root `SETGLOBAL` is a clean export only when all of
  these hold:
  - it stores a closure;
  - it is the name's only root store;
  - it comes after the declaration, on every path to the root's exit;
  - its value is computed in the same basic block.

  Any other store makes `M.name`, and every label under it, `dynamic`. That covers a
  non-function, an unknown value, a second store, a conditional or loop store, and a
  store before the declaration (which also makes the global `name` dynamic). Options
  other than `package.seeall` make all of `M` dynamic.
- **Labels.** When any provider was admitted this way, every `resolved`, `absent` and
  `duplicate` link carries `assumptions: ["trusted-init"]`. That includes links to
  strictly admitted providers, because duplicate and absence claims rest on what the
  trust-admitted modules define. Cross-chunk caller bases copy it, and the callers
  summary lists `assumptions` and `assumed_providers`. `degraded`, `coverage_complete`
  and exit codes keep their meaning, and the strict convention never emits these
  fields.

Examples the assumption covers, each pinned by a test to come back `resolved` with the
label. These are cases of the assumption, not defects:

- `rawget(_G, "setfenv")(1, luci.sys)` is an environment change made through a value
  luad does not identify. Code review round 2 found it.
- `local o = u.wrap() .. ""; o.sys.exec = nil` writes through a table returned by a
  metamethod. Code review round 2 found it.
- `luci.sys.exec = nil`, `_M.exec = nil`, and `package.loaded["luci.sys"].exec = nil` in
  a module's own top level.
- A same-file function, run directly, through a table or as a callback, that redefines
  an export.

The controls are in
[test_trusted_init_linking.rs](../crates/luad-oracle/tests/test_trusted_init_linking.rs),
and the source-text oracle on public LuCI is in
[test_callers_luci_trusted_init.rs](../crates/luad-oracle/tests/test_callers_luci_trusted_init.rs).

The [cross-chunk gate tests](../crates/luad-oracle/tests/test_cross_chunk_linking.rs)
exercise overwrites, refused declarations/clobbers, child bodies, aliases, capacity
permutations, missing/corrupt providers, raw/escaped selectors, call-stack scratch reads,
replayability, and the instruction/constant/proof/label cutoffs.

Every data record has a required `context` object. Successful facts carry
`input_identity` and `interpretation`; parse-failure diagnostics carry identity with a
null interpretation; read-failure diagnostics carry null identity and interpretation.
Consumers may discard or interleave control records without losing fact attribution.
`export_start.schema_version` identifies the stream contract. `luad schema export`
validates one record, including each emitted variant and its typed context/payload.
It cannot prove sequence ordering, terminal completion, aggregate counters or identity
joins across records.

Each requested input produces exactly one terminal `file_end` status: `succeeded` for a
complete recognized chunk, `skipped` for readable source, unsupported/malformed
formats or a file that reaches a safety limit while it is read, and `failed` when input, a selected fact family, or an internal required export analysis cannot
complete. Duplicate paths are processed per occurrence. Every non-success is
path-qualified in both its records and stderr.
`export_end` is the completeness marker and reports `files_processed`,
`files_succeeded`, `files_skipped`, and `files_failed`, where processed equals the sum of
the three outcomes. Its absence means the stream is incomplete.

Default process status is zero when at least one input succeeds, and 5 when an analysis limit
may have left something out of any of them. `--strict` exits
nonzero when any input is skipped or failed, after emitting the complete framed stream.
Zero successful inputs are always nonzero. Stderr ends with a deterministic summary in
the form `N exported, N skipped, N failed`; stdout remains JSONL only.

### Batch query (`query --input-list`)

`query --input-list <file|-> --where <expression>` runs an exact query across an explicit
artifact list in streaming JSONL format (`--format jsonl` is the default and only valid format
for batch mode).

Stream framing uses:
- `query_start`: emits `record_type: "query_start"`, `schema_version: 2`, `tool_version`,
  `total_files`, `where: Option<String>`, and `limit: usize`.
- `file_start`: records per-file identity (`path`, `sha256`, `byte_length`, `interpretation`).
- Data records: `query_match` records with full per-file `context` identical to single-file JSONL query,
  along with `diagnostic` records emitted during parsing or analysis.
- `file_end`: terminal per-file outcome (`status: "succeeded" | "skipped" | "failed"`, `error`,
  `instruction_count: 0`, `diagnostic_count`, `is_truncated`, `emitted_fact_count`, `available_fact_count`).
- `query_end`: terminal stream marker reporting `files_processed`, `files_succeeded`,
  `files_skipped`, `files_failed`, and `total_matches`.

Input files are processed in order and duplicate paths are preserved. Uncompiled Lua source
text, corrupted bytecode, unknown formats and files that reach a safety limit while they are read
produce explicit `skipped` outcomes with diagnostics. Unreadable or missing files, and files of a
Lua version that `query` does not support, such as 5.3, produce `failed` outcomes. No skipped or failed
file becomes an apparently clean zero-match result.

Predicate syntax errors fail closed immediately with exit code 2 (`UsageError`) and empty stdout
before processing any input artifacts.

Default process exit status is 0 when at least one input succeeds, and 5 when an analysis limit
may have left out matches in any of them. `--strict` exits with
exit code 1 (`InvalidInput`) when any input is skipped or failed. Zero successful inputs
always return exit code 1. Stderr concludes with `N queried, N skipped, N failed (N matches)`.

## Pagination and truncation

`query` returns a bounded page, `next_cursor`, and `is_truncated`. Emitted cursors are
opaque, deterministic tokens bound to the input identity, query expression, and
offset by a checksum. The checksum detects cross-context reuse; it is not an
authentication mechanism. Bare integer offsets and malformed or cross-context tokens
are usage errors with empty stdout.

`export` supports `--max-facts-per-file N` to bound ordinary counted facts per
input while preserving control records (`export_start`, `file_start`,
`diagnostic`, `file_end`, `export_end`). Each `file_end` record reports
`is_truncated`, `emitted_fact_count`, and `available_fact_count`.
`instruction_count` and `export_end.total_instructions` count emitted
`instruction` records, so they can be lower than the number of available
instructions when a fact bound truncates the stream.

When `--facts` is present, availability, emission, truncation, and instruction totals
are relative to the selected families, and the per-file bound is applied after
selection. Analyses for unselected independent families are not eagerly constructed.

## Capability evidence

The capability document is useful for discovering implemented surface. Callers must
interpret every dialect/profile and command surface as `experimental` unless a
target-specific release manifest for the exact tool revision and interpretation
says otherwise.

Presence in a schema or capability feature list is not a version-1 compatibility
promise. In particular, current derived-analysis records remain experimental unless a
later public automation-contract result names and qualifies them.

`diagnostic_catalog` identifies the `diagnostics` command, its schema name, and output
formats so callers can discover the diagnostic authority without parsing help text.

No machine consumer should need to infer support from README prose once the evidence-backed manifest is complete.
