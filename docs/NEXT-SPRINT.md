# Convert vendor Lua for standard tools

Fresh as of 2026-12-24.

**Outcome.** Someone unpacks a router and wants its Lua source back. The decompilers they
know refuse the files: built with OpenWrt's compiler, 12 of the 13 LuCI files in this
repository are refused by unluac 2.0.0 (crates.io) and all 13 by unluac 1.3.0 (Java). luad
already reads these files, so it can write a copy those tools accept.

**Public claim.**
- `luad convert FILE -o OUT` writes a Lua 5.1 chunk in the layout ordinary `luac` uses, from
  any Lua 5.1 profile luad reads, including TP-Link Archer files with renumbered opcodes.
- The copy keeps every function, instruction, constant and debug entry. luad reads it back
  and compares it before writing anything.
- When no faithful copy exists, it says why and writes nothing. It never overwrites a file.

**Non-goals.** No decompilation, no source reconstruction, no conversion between Lua
versions, no guessing of unknown opcode orders, no writing of vendor formats.

**Evidence.** `cargo test -p luad-oracle --test test_convert`, which compares each copy byte
for byte with what official `luac` writes from the same source, then `bash scripts/check.sh`.

**Stop** when the focused test and the aggregate check pass.
