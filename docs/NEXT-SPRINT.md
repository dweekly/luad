# Report failure on invalid chunks and read script-line chunks

Fresh as of 2026-12-24.

**Outcome.** A researcher or script can tell from the exit code and the output that
`luad` could not read a file correctly, and can read compiled Lua that starts with a
`#!` line. The evidence is a run of the released 0.4.2 over public router images. On
four TP-Link Archer images, whose opcodes are renumbered behind an ordinary header,
`disasm` and `inspect` exited 0 on all 757 files and `export` marked each one
`succeeded`. Two of those files also passed `validate`. On two Netgear Orbi images,
all 54 compiled files were refused because of a leading `#!` line that `luac` skips.

**Public claim.**
- `inspect`, `disasm` and `explain` still print their full output for a chunk that
  fails validation, but exit 1 (5 when a limit was reached) and say why on stderr.
  Text disassembly opens with a warning line.
- `export` fails a file that does not pass validation when the selection includes facts
  derived from instructions. It keeps the diagnostics and emits no facts. A selection of
  only `prototype`, `constant` and `upvalue` facts still works.
- Lua 5.1 validation requires every function to end in RETURN, as PUC Lua 5.1.5
  `luaG_checkcode` does.
- An out-of-range upvalue index is invalid input (exit 1), not a resource limit (exit 5).
- A first line starting with `#` before a Lua signature is skipped. Reported byte
  offsets still refer to the original file.

**Scope.** The CLI handlers, the Lua 5.1 validator, the 5.4 verdict used by the CLI,
the diagnostic catalog, their tests, the machine reference, changelog and README index.

**Non-goals.** No Archer opcode profile, no opcode-order detection, no Xiaomi format and
no change to a target's support tier.

**Evidence.** `cargo test -p luad-oracle --test test_invalid_chunk_reporting` and
`cargo test -p luad-oracle --test test_script_line_chunks`, then `bash scripts/check.sh`.

**Stop** when both focused tests and the aggregate check pass.
