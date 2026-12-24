# Read TP-Link Archer opcode numbering

Fresh as of 2026-12-24.

**Outcome.** A researcher can read compiled Lua from TP-Link Archer firmware and get the
same facts as from a standard build. In a run over public router images, 757 files from
four Archer images had 37 of 38 opcodes renumbered behind an ordinary LNUM32 header.
TP-Link publishes the modified Lua source, compiler included, with one opcode order.

**Public claim.**
- `--dialect lua5.1-lnum32-tplink` reads these files. Mnemonics, operands and every
  Lua 5.1 analysis match those of the same code with standard numbers.
- Stored words and encoded opcode numbers are reported unchanged, and output identifies
  the mapping by hash.
- The profile is never selected automatically. A chunk that is invalid as `lua5.1-lnum32`
  but valid under this profile still fails, and names the profile to try.

**Scope.** The Lua 5.1 dialect, one optional instruction-word field, the profile lists in
the analysis, CLI and export reader, the diagnostic catalog, tests and docs.

**Non-goals.** No opcode-order inference, no user-supplied maps, no Xiaomi format, no
vendor file in the repository and no change to a target's support tier.

**Evidence.** `cargo test -p luad-oracle --test test_tplink_archer_profile_lua51`, with
controls for the unmodified chunk, a different renumbering and the wrong profile. Then
`bash scripts/check.sh`.

**Stop** when the focused test and the aggregate check pass.
