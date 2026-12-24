# List calls by name

Fresh as of 2026-12-24.

**Outcome.** A firmware researcher asks which commands a router's compiled Lua runs and
gets one line per call. Today `query` finds the calls but prints `Call function in R(1)`,
and the arguments need a separate `origins` run for each file, joined by instruction ID.
Decompilers answer this well on ordinary files, but unluac 2.0.0 reads 1 of the 13 LuCI
files in this repository once OpenWrt's compiler has built them.

**Public claim.**
- `luad calls PATH... --to NAME` lists the calls to a named function in Lua 5.1 files and
  folders, with each argument described in place from existing `callees` and `origins` facts.
- It says how sure each match is, and counts the calls whose function has no known name.
- Files it can't read are named and counted, never dropped.
- A table built inside a call's arguments keeps its contents while a later entry is
  computed, but only when nothing else can hold that table yet.

**Non-goals.** No built-in list of dangerous functions, no claim that a value is attacker
controlled, no source reconstruction, no Lua 5.2 to 5.5 support, no linking across files.

**Evidence.** `cargo test -p luad-oracle --test test_calls`,
`cargo test -p luad-oracle --test test_argument_origins_lua51`, then
`bash scripts/check.sh`.

**Stop** when both focused tests and the aggregate check pass.
