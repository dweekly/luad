# Compare two versions function by function

Fresh as of 2026-12-24.

**Outcome.** A firmware researcher comparing two builds of a Lua 5.1 file sees which
functions changed and what changed in them. Today one removed function shifts every
later prototype and constant, so `luad diff` prints 2,273 lines for the two vendored
`luci.util` releases, where only a handful of functions differ. Decompiling both with
unluac 2.0.0 and running `diff` gives 250 lines and answers the question better.

**Public claim.**
- `luad diff --align OLD NEW` pairs functions by content, by the global or field name
  they are stored under, or by similarity, and says which basis it used.
- For each pair it reports instructions added and removed, constants added and removed,
  and jumps that now land elsewhere. Constant-pool order, function numbering and
  relative jump distances do not count as changes. Differences that are only in register
  numbers are counted and labelled, never dropped.
- Every reported instruction carries its function, PC and file byte offset on its side.
- Files under different Lua 5.1 profiles, such as OpenWrt and TP-Link Archer, can be
  compared.
- Work is bounded. When a limit stops the matching, the result says it is incomplete.
- Without `--align`, `diff` output is unchanged.

**Non-goals.** No behavioral equivalence claim, no source reconstruction, no Lua 5.2 to
5.5 alignment, no comparison of debug names or line numbers, no directory comparison.

**Evidence.** `cargo test -p luad-oracle --test test_diff_align`,
`cargo test -p luad-oracle --test test_diff_cli`, then `bash scripts/check.sh`.

**Stop** when both focused tests and the aggregate check pass.
