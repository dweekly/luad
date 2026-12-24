# Prior art and corpus sources

This document records which external tools, datasets, and bytecode-emitting ecosystems
have been evaluated against `luad`'s scope, what each one means for the project, and
where new kinds of `.luac` files can be obtained with clean provenance. It exists so
that nobody re-evaluates a dismissed tool from scratch or vendors a sample whose
license or origin would poison the fixture tree.

Read it when choosing the next fixture corpus, the next vendor profile, or the next
prior-art row in `PRD.md` §1.3. Every row cites a URL. A row marked *unverified* records
what a source claims, not what this repository has reproduced; promote it only after
reproducing it. External observations below are dated 2026-09-02 and must be rechecked before a
new tool recommendation or qualification uses them. The README freshness date also
covers alignment with current product scope; it does not refresh those observations.

### Debian VLC playlist package trial, 2026-11-22

Which shipped playlist parser mentions `/dev/radio0`, and what filename
pattern does it contain? Extract `vlc-plugin-base_3.0.23-0+deb12u1_amd64.deb`
(SHA-256 `38b953a2a6355c5ba75e3e5d2015100d793fbf5a00211aaa78b2d705a9547cb1`).
From the extracted root run
`luad export usr/lib/x86_64-linux-gnu/vlc/lua/playlist/*.luac --facts constant`.
The published macOS ARM64 0.4.1 CLI and local build `adee0bd` exported 1,242
of 1,242 constants across all 16 files, with zero skipped, failed or truncated.

Only `rockbox_fm_presets.luac` contained the URI prefix
`v4l2c:///dev/radio0:tuner-frequency=` and the Lua pattern `%.[fF][mM][rR]$`.
Their encoded constant records begin at offsets 61 and 342 respectively.
The package bytes and the stock Lua 5.2.4 listing agree with both values.
The instruction listing shows a load of each constant, and the matching source
uses the suffix pattern in `probe`. [Debian VLC source](https://sources.debian.org/src/vlc/3.0.23-0%2Bdeb12u1/share/lua/playlist/rockbox_fm_presets.lua/#L23)

On this Lua 5.2 artifact `query` and `xrefs` exit 4. The refusal points to `inspect`;
specifying `--facts constant` on `export` gives a searchable inventory.
No playback or hardware access is required. [Debian package inventory](https://packages.debian.org/bookworm/amd64/vlc-plugin-base/filelist) · [Tested package](https://deb.debian.org/debian/pool/main/v/vlc/vlc-plugin-base_3.0.23-0+deb12u1_amd64.deb)

### Pandoc custom reader trial, 2026-11-22

Can a packager identify which horizontal-rule marker a stripped Creole reader
recognizes? Pandoc 3.14 supplies the reader as source. The following commands
build a local test artifact with Pandoc's embedded Lua 5.4.8 and run it in Pandoc.

```sh
pandoc --print-default-data-file creole.lua > creole.lua
pandoc lua -e 'local f=assert(io.open("reader.lua","wb")); assert(f:write(string.dump(assert(loadfile("creole.lua","t")),true))); assert(f:close())'
luad query reader.lua --where 'string == "----"' -f json
luad xrefs reader.lua --to proto:0:k:37 -f json
printf '%s\n' '----' | pandoc -f ./reader.lua -t json
```

On the published macOS ARM64 0.4.1 CLI the query returned one constant and
one instruction read at `proto:0:pc:149`. The local CLI at `adee0bd` returned
the same read directly with `xrefs reader.lua --to-string=----`. The official
`luac5.4 -p -l -l reader.lua` listing shows instruction 150 loading slot 37.
The stripped file's SHA-256 was
`150a78c4dd21b0480d6473aaac2d8f94ac0cd8826a72be846d34f586f3b374c0`.

Replacing the single pattern `P"----"` with `P"++++"` before compilation
moved the match to the new spelling at the same PC. Each build had zero
matches for the other marker. Pandoc parsed the matching marker as a
`HorizontalRule` and the other as a `Para` in both source and compiled runs.
The application check establishes the marker's meaning. This was an internal
trial with a locally compiled reader. [Pandoc custom readers](https://pandoc.org/custom-readers.html)

### Listing the commands a set of files runs, 2026-12-24

The question: which shell commands do these files run, and with what arguments? Inputs are
the 13 vendored LuCI 23.05 sources, compiled and stripped. The names searched are
`os.execute`, `io.popen`, `exec`, `execi` and `sys.call`. These are internal runs.

| Tool | OpenWrt LNUM32 build | Stock 5.1 build |
|---|---|---|
| unluac 2.0.0 (crates.io), then a text search | reads 1 of 13 files | reads all 13; the search finds the same command calls |
| `luad` 0.5.0 | finds the calls with a five-part `query`; arguments need a separate `origins` run joined by instruction ID | not run |
| `luad calls` | 25 calls, one line each | not run |

On stock files `luad` has no advantage in finding the calls, and decompiled source shows
more of what surrounds them. `luad calls` puts the whole argument on one line where the
source builds it across several statements. On the vendor build it needs no other tool. It
also counts the 31 calls it could not name, one of which runs a command chosen at run time.

### Decompiling OpenWrt Lua, 2026-12-24

Inputs are the 13 vendored LuCI 23.05 sources, compiled and stripped with OpenWrt's LNUM32
compiler. The table counts files for which the tool produced source. This was an internal
run, and it doesn't measure how good the source is.

| Tool | Files as built | After `luad convert` |
|---|---:|---:|
| unluac 1.3.0 (Java) | 0 of 13: `invalid code for lua number integrality: 4` | 13 of 13 |
| unluac 2.0.0 (crates.io) | 1 of 13: `invalid constant tag 9` on the rest | 13 of 13 |

Each converted file was byte for byte what official `luac` 5.1.5 writes from the same
source. Neither tool's output is always valid Lua 5.1: for 10 of the 13 files, the Java tool
printed `goto` labels, which Lua 5.1 doesn't have. unluac's `--opmap` and `--typemap` options
were not tried. [unluac](https://sourceforge.net/projects/unluac/)

The same check on files as routers ship them: 757 Lua files from four TP-Link Archer images
and 54 from two Netgear Orbi images. The files stay private.

| Files | unluac 1.3.0 (Java) | unluac-rs 2.0.0 |
|---|---:|---:|
| Source from the file as shipped | 0 of 811 | 2 of 811 |
| Source after `luad convert` | 811 | 811 |
| That source compiles as Lua 5.1 | 364 | 811 |
| Compiled, it does the same operations on the same values | 238 | 590 |

The last row comes from our own checker, which ignores register numbers and copies. A file it
doesn't count isn't always wrong: many differences are harmless, such as a changed order of
lookups. For the Java tool, six of the eight such files we read did something different.

**Check what matters against the bytecode.** Every one of these files is stripped, and both
tools make mistakes on stripped files that ordinary `luac5.1 -s` writes:

- unluac 1.3.0 turns `print("q: " .. (env.getenv("Q") or ""))` into `print("q: " .. "")`.
- unluac-rs 2.0.0 leaves out functions that nothing uses, even one that calls `os.execute`,
  and doesn't say so. `unluac-cli --list-protos` does list them. Its source has fewer
  functions than the original in 104 of the 811 files. The checker above still counts such a
  file as the same.
- In 13 more of the 811 files, unluac-rs 2.0.0 declares a variable but leaves out the call that
  gives it its value, so later code uses `nil`.

With variable names kept, the Java tool's source for 12 of the 13 LuCI files above compiles to
the same instructions.

Other tools aim at TP-Link's files too:

- [tp-link-lua-decompile](https://github.com/boyatoid/tp-link-lua-decompile) converts them for
  unluac, as `luad convert` does. We ran version `091c800` with the opcode order it includes.
  Both tools converted all 757 Archer files, and with `--size-t 4` luad's copies are the same
  byte for byte. It left the 54 Orbi files unconverted, because each has an extra first line.
  It can also work out an opcode order it hasn't seen, by
  comparing a library in the firmware with its public source, and luad can't. luad works out
  the format of each file itself, and by default its copies load in an ordinary 64-bit Lua.
- Rizin's disassembler has a `tp-link-5.1` option.

People already do this conversion by hand. Published accounts, read on 2026-12-24 and not
reproduced here:

- Forescout [wrote a normalizer script](https://www.forescout.com/blog/new-tp-link-router-vulnerabilities-a-primer-on-rooting-routers/)
  for TP-Link's Lua, whose numbers used tag 9, before luadec could read it.
- hackyboiz [patched luadec](https://hackyboiz.github.io/2025/10/04/newp1ayer48/lua/en) to
  accept constant type 9.
- jhalon published [a script that builds luadec](https://gist.github.com/jhalon/97d5d14aa4554bb7df555e6261ef867c)
  with the opcode order from TP-Link's source release.

### Cache, toolchain and release-artifact trials, 2026-11-22

The trials used the published macOS ARM64 0.4.1 binary. The local CLI at
`a42d9db` reproduced the font-cache byte lookups, closure controls, OpenTX
exit-code mismatch and Lmod layout-reporting issue. These are internal trials.
No upstream maintainer participated. All inspections read the target chunks
without executing them.

**Luaotfload — inspect a font database produced by a real application.** With
Luaotfload 3.29 (`48139bd3`), LuaTeX 1.24 and stock Lua 5.3 on macOS, create an
empty cache directory and put the TeX Live font `lmroman10-regular.otf` alone
in a separate directory. Set `TEXMFCACHE`, `TEXMFVAR` and `TEXMFSYSVAR` to
the empty directory, and `OPENTYPEFONTS` and `OSFONTDIR` to the font directory.
Run `luaotfload-tool --update --force --formats=otf --max-fonts=1 --no-compress --prefer-texmf`.
In the generated `luatex-cache/generic/names/luaotfload-names.luc`,
`luad export FILE --facts constant` reported all 59 available constants. The
font basename was `proto:0:k:15` at byte 622. Its encoded bytes matched the
chunk and its spelling matched the generated text database. With fresh directories
and only `lmsans10-regular.otf`, the new basename appeared at byte 620 and the
Roman basename disappeared. Paths and generation metadata affect the bytes;
these offsets describe the observed runs. The candidate's `xrefs --to-string`
refused semantic analysis with exit 4 on this 5.3 layout. Constant inventory is
enough for this cache-membership question. It does not establish that a font
will be selected for a document. [Upstream package](https://ctan.org/pkg/luaotfload)

**Lmod — check the Lua version of a cluster module cache.** Lmod's updater
compiles caches and puts the interpreter version in the filename. From pinned
release 8.7.59 copy `rt/modulerc/spiderT-vub-old.lua` to `spiderT.lua`, then
run `luac5.1 -o spiderT.luac_5.1 spiderT.lua` and
`luac5.4 -o spiderT.luac_5.4 spiderT.lua` with stock 5.1.5 and 5.4.8.
`luad inspect FILE --summary` identified the content even after renaming the
5.4 file to the 5.1 filename. Each matching official lister accepted its file
with `-p` and the other rejected it. Querying `string == "cluster/C"` found
root slot 7 in both. The three reads reported by `xrefs --to proto:0:k:7`
agreed with the official listings. These are local builds of upstream regression
data. One claim in `inspect` was wrong for the 5.4 chunk: it labeled
`sizet=8` as validated. Lua 5.4 records the instruction, integer and number
widths at that point. It has no producer `size_t` width in the header.
[Updater](https://github.com/TACC/Lmod/blob/e50982337e1a2fd094b9f93992adefe0ebd5aa56/src/update_lmod_system_cache_files.in#L313-L322) ·
[Cache fixture](https://github.com/TACC/Lmod/blob/e50982337e1a2fd094b9f93992adefe0ebd5aa56/rt/modulerc/spiderT-vub-old.lua) ·
[Lua header writer](https://www.lua.org/source/5.4/ldump.c.html#dumpHeader)

**unluac-rs — check a decompiler's closure bindings.** Compile the pinned
`identity_06_close_capture_post_slot_reuse.lua` fixture with stock
`luac5.1 -s -o slot.luac SOURCE`. For each child of `proto:0/0`, query
`luad xrefs slot.luac --to proto:0/0/0:upvalue:0 -f json`, changing the last
child index to 1 for the writer. Both upvalues bind parent slot 3. Only the
writer has a write edge. The official listing shows both binding descriptors
reading slot 3 and a CLOSE before the loop backedge. Changing only the writer's
assignment from `value = value + delta` to `index = index + delta` moves only
its binding to slot 2. The original stripped SHA-256 is
`59bf4b3a3f65c6d141e7adb12f289d699246599226882f1a23310be8777a9f78`.
These facts can check a decompiler regression at the bytecode boundary. They
do not qualify the reconstructed source. [Upstream fixture](https://github.com/x3zvawq/unluac-rs/blob/76d1452359b207c2a6fdec3c7c894152c7a61374/tests/case_closures/identity_06_close_capture_post_slot_reuse.lua)

**iNav OpenTX Telemetry Widget — identify a localization in a shipped binary.**
From the 2.2.3 compiled archive, `SCRIPTS/TELEMETRY/iNav/lang_fr.luac` has
SHA-256 `847a21948b8d1f952c1e5fad34f67ccb913352de8b386dd333f780534c3ac1a7`.
`luad inspect FILE -f json` refused at byte 93 with invalid constant tag 5
and empty stdout. The German sibling produced the same error at byte 113.
The companion source archive assigns `Batterie` to label 2. Compiling that
source with stock Lua 5.2.4 and exporting constants finds `Batterie` at
`proto:0:k:10`. Its slot in the distributed chunk remains unverified.
Both refusals returned 5, which the public contract reserves for resource
limits. A stock control isolates that error independently of OpenTX: compile
`return "demo"` with 64-bit stock `luac5.2 -s`. Changing its constant tag
at byte 49 from 4 to 5 and, separately, raising the four-byte little-endian
count at byte 45 from 1 to 262145 both return exit 5. The original returns 0.
Only the count control exceeds a resource limit. [Release archives](https://github.com/iNavFlight/OpenTX-Telemetry-Widget/releases/tag/v.2.2.3)

### Agent project trials, 2026-11-21

Two agents used the published macOS ARM64 0.4.1 CLI (archive SHA-256
`cd46d29a4ad42792176edbdc3d18229026afbf94ebcbe464f3611a0cba07ada0`).
Build each pinned source with stock 64-bit Lua 5.1.5 using
`luac -s -o module.luac SOURCE`. These are public source builds inspected
without execution. They measure tool behavior and agent friction. Outside-user
adoption is still an open question.

| Source and stripped chunk SHA-256 | Task | Result checked against source |
|---|---|---|
| [argparse 0.6.0](https://github.com/mpeterv/argparse/blob/412e6aca393e365f92c0315dfe50181b193f1ace/src/argparse.lua) · `6c015b5912997f87fe18c9e0efcbcaabbb64c47e173d2782fe1700b4c0831e24` | Trace both “Did you mean” messages to the options or commands table. | Constant slots 12 and 16 in `proto:0/49` are read at PCs 96 and 106. Its two observed callers at `0/63:pc:10` and `0/64:pc:14` pass different receiver fields. Text renders both as `field`. JSON gives `options` and `commands`. 332 of 422 sites were unattributed. |
| [json.lua](https://github.com/rxi/json.lua/blob/dbf4b2dd2eb7c23be2773c89eb059dadd6436f94/json.lua) · `385c071643c89279994ab2abfb2b297b71305d1715249af4bdf9176f8070ca94` | Locate the line/column formatter and its callers. | `%s at line %d col %d` is read by `proto:0/9:pc:19`. All 12 source calls to the formatter have observed callers. Changing the last specifier to `%x` produces no constant match. |
| [LuaSocket 3.1.0](https://github.com/lunarmodules/luasocket/blob/95b7efa9da506ef968c1347edf3fc56370f0deed/src/url.lua) · `e3e98a1229661c00410f7d04ae48b599a5c9b45e0f9c2951b92972929a6ac51b` | Distinguish the lowercase and uppercase percent-encoding callbacks. | `%%%02x` is read by `proto:0/0/0:pc:2`, and `%%%02X` by `proto:0/2/0:pc:8`. Both are passed to a `gsub` call. Neither has an observed Lua caller in this module. 47 of its 54 call sites were unattributed. |

To repeat the 0.4.1 workflow, run
`luad query module.luac --where 'string contains "Did you mean"'`,
then `luad xrefs module.luac --to ID` for each constant and
`luad callers module.luac --proto 0/49 -f json` for the owner. Reuse the same
sequence with the formatter or encoding strings and their respective IDs.

The agents encountered two silent errors in the literal workflow. On argparse,
0.4.1 missed an exact leading newline and matched a printable `n` in its escaped
display. On json.lua, searching for backspace selected the adjacent letter b.
Checking a specific edge also exposed that `xrefs --to ID --from SOURCE` could
return a different source. The [literal retrieval tests](../crates/luad-oracle/tests/test_literal_retrieval.rs)
cover these cases. The [agent skill](../.agents/skills/luad-inspect/SKILL.md)
gives a raw-byte workaround for released binaries and the direct lookup when
available. Other friction included large inspect documents and terse caller field
summaries. A projected inspect header and the caller argument JSON served both tasks.

### Source and documentation check, 2026-10-22

These observations update positioning, not the dated execution matrix below:

- Rizin's development branch has explicit `openwrt-5.1` and `tp-link-5.1` analysis
  dispatch in [analysis_luac.c](https://github.com/rizinorg/rizin/blob/dev/librz/arch/p/analysis/analysis_luac.c),
  an LNUM integer tag in [luac_common.h](https://github.com/rizinorg/rizin/blob/dev/librz/bin/format/luac/luac_common.h),
  and OpenWrt handling in [parse.c](https://github.com/rizinorg/rizin/blob/dev/librz/bin/format/luac/parse.c).
  [Commit fa24ea7](https://github.com/rizinorg/rizin/commit/fa24ea7aab6538487cecf47e148d109f80f4825a)
  identifies an OpenWrt constant-tag change. Do not generalize an older build's refusal
  to the current development branch or claim it has no machine interface. Execute a
  pinned build against the same tasks before judging compatibility or correctness.
- The [unluac-rs README](https://github.com/x3zvawq/unluac-rs/blob/main/README.md)
  advertises a Rust library, CLI, Wasm/JavaScript, and browser function/constant/CFG
  inspection across PUC Lua 5.1-5.5, LuaJIT, and Luau. These are project claims, not an
  independent correctness result. Rust, version breadth, and constant/CFG inspection
  cannot establish `luad`'s distinct value on their own.

Revalidate these moving sources at the selected comparison revision. The root roadmap
requires task-specific comparisons and outside trials; it does not require competitors
to remain deficient. Source availability is not proof of a tested decompiler handoff.

## 1. Surveyed projects and verdicts

| Project | What it is | Ships `.luac`? | Verdict for `luad` |
|---|---|---|---|
| [bartholomort/lua-obfuscator-corpus](https://huggingface.co/datasets/bartholomort/lua-obfuscator-corpus) (Hugging Face; there is no GitHub repository of that name) | 26,357 obfuscated Lua/Luau **source** files across 16 obfuscator families with per-version and per-preset labels, plus 1,244 unobfuscated baselines. CC BY-SA 4.0, gated, "research purposes only". | No. Extension census of the full file manifest: 26,275 `.lua`, 82 `.luau`, zero `.luac`. | **Influence, do not vendor.** Useful as a compile-then-analyze benchmark for CFG and dominator behaviour under control-flow flattening, with a monotonic preset-difficulty axis (Weak/Medium/Strong, Minimal/Default/Maximum). The share-alike license and the unclear copyright of "decompiled Roblox scripts" keep it out of this tree. Regenerate labeled samples instead with [Prometheus](https://github.com/prometheus-lua/Prometheus) over this repository's own MIT sources. |
| [EdgeTX/edgetx-sdcard](https://github.com/EdgeTX/edgetx-sdcard) | SD-card contents for EdgeTX radio firmware: 379 `.lua` scripts, no repository-level license (spot-checked files carry "Copyright (C) EdgeTX, License GPLv2" headers; others carry none). | No `.luac` in the repository. The **radio** compiles these scripts to `.luac` on the SD card, and upstream EdgeTX ships a host compiler for the same dialect (section 4). | **Candidate corpus and profile.** The dated matrix below records the earlier reader experiment; current `luad` refuses unsupported numeric layouts and has no EdgeTX profile. Recheck the exact compiler/layout before choosing work. |

## 2. Prior art the PRD table does not cover

The entries below supply research detail behind `PRD.md` §1.3. "Competitor" means the tool
produces facts that overlap `luad`'s output; "consumer" means it needs such facts and
currently derives them itself.

### Reverse-engineering platforms with native Lua bytecode support

- [rizin](https://github.com/rizinorg/rizin) (LGPL-3.0, active): a first-class `luac`
  architecture with per-version ISA tables under `librz/arch/isa/luac/{v50,v51,v52,v53,v54,v55,luajit}`,
  a `bin_luac` loader, and rizin's own CFG, xref, and graph machinery. **Competitor.**
  The source check above includes explicit embedded handling. Compare exact profiles,
  factual provenance, bounds, and task completion rather than assuming the interactive
  platform lacks automation or firmware support.
- [Cerbero Suite `Pkg.LUAC`](https://sdk.cerbero.io/latest/Pkg.LUAC.html) (commercial):
  parses Lua 5.0 through 5.4 with version-specific opcode sets and exposes the prototype
  tree and debug metadata. Competitor, closed source.
- Ghidra, IDA Pro, and Binary Ninja: no PUC-Rio Lua bytecode processor or loader was
  found for any of them (Binary Ninja has [Binja-Luau](https://github.com/Rerumu/Binja-Luau),
  Luau only). This is a negative search result, not proof of absence. If it holds,
  `luad`'s disassembly, CFG, and xref output is one exporter away from being the backend
  for such a processor.

### Rust neighbours

- [x3zvawq/unluac-rs](https://github.com/x3zvawq/unluac-rs) (MIT): multi-dialect
  decompilation library and workspace; see the dated source/documentation check above.
  Candidate for compatible reuse and factual integration as well as comparison.
- [metaworm/luac-parser-rs](https://github.com/metaworm/luac-parser-rs) (no license
  file): parses 5.1 through 5.4, LuaJIT, and Luau; custom parsers compile to WASM and are
  hot-loaded by a hosted decompiler to handle unofficial dialects. The plugin-parser
  idea is the relevant design precedent for vendor profiles. Unlicensed, so reference
  only.
- [shrimp-nz/medal](https://github.com/shrimp-nz/medal) (MIT, dormant since 2024): Rust
  lifter with SSA and control-flow restructuring. Reference for structuring, consumer
  for facts.
- [Coldzer0/LuaDecompiler](https://github.com/Coldzer0/LuaDecompiler) (Pascal, AGPL-3.0,
  active): another public tool claiming Lua 5.5 alongside 5.1 through 5.4.
  Competitor; AGPL means reference only.

### The `luadec` lineage and its reusable ideas

[viruscamp/luadec](https://github.com/viruscamp/luadec) (no license file, last commit
2017) descends from Hisham Muhammad's LuaDec via
[sztupy/luadec51](https://github.com/sztupy/luadec51), vendors ChunkSpy and
[LuaAssemblyTools](https://github.com/mlnlover11/LuaAssemblyTools) as submodules, and
borrows unluac's regression test names. Firmware forks exist for
[OpenWrt](https://github.com/HandsomeYingyan/luadec-openwrt),
[TP-Link](https://github.com/superkhung/luadec-tplink), and
[Pgy routers](https://github.com/H4lo/luadec-for-pgy). Three ideas transfer to a
fact-extractor; the decompiler itself does not:

- `luaopswap -gs/-gf` derives a modified VM's opcode permutation by comparing a
  compiled "every opcode" canary against a reference chunk, then rewrites the input into
  standard opcode order. As a `luad` fact this is an opcode-map profile with recorded
  provenance, never a silent guess.
- `compare/luadecguess.rb` scores recompile-and-compare fitness on a graded ladder (all
  opcodes identical, 75%, 50%, "at least loads"). The same ladder shape suits a
  differential round-trip gate.
- `test/unluac-test/` enumerates one micro-case per construct (`adjust01..05`,
  `booleanassign01..10`, `combinebexpression01..04`). A systematically enumerated
  micro-corpus is a better skeleton for CFG and dominator goldens than topical files.

The unlicensed real-world chunks under `test-compiled/` (game and client binaries with
`.lua` extensions) must not be vendored.

### Explicit remapping facilities in other tools

- [unluac (Jeong-Min-Cho fork)](https://github.com/Jeong-Min-Cho/unluac) documents
  `--opmap <file>` for VMs with shuffled opcodes and `--typemap` for modified
  [xLua](https://github.com/Tencent/xLua) builds found in shipped Unity games, which
  keep the opcode table but swap the integer and float constant type tags. Tencent's
  checked-in xLua sources use the stock tags, so the swap comes from a game-side
  modification with no public compiler. Both flags are the kind of dialect knob `luad`
  must express as an explicit, provenance-bound profile.
- [Unshuffling TP-Link's Lua opcodes](https://jhalon.github.io/side-channel/tplink-opcode-shuffle/)
  documents an Archer AX1800 V5.6 build whose `lopcodes.h` enum, `BinOpr`, and `UnOpr`
  were reordered, recovered by diffing the vendor GPL drop against stock 5.1. The same
  vendor family as this repository's private corpus ships differently shuffled tables
  across models.
- [PopLua-Disassembler](https://github.com/wxarmstrong/PopLua-Disassembler) (PopCap's
  custom Lua with extra opcodes) and Playdate (section 4) are two more independent
  confirmations that the opcode table is not fixed in the field.

### Bytecode-level obfuscation, deobfuscation, and the academic neighbour

- Luo et al., ["Reverse Engineering of Obfuscated Lua Bytecode via Interpreter Semantics Testing"](https://doi.org/10.1109/TIFS.2023.3289254),
  IEEE TIFS 18 (2023); open-access copy at [NSF-PAR](https://par.nsf.gov/servlets/purl/10540556). IoT malware ships Lua in customized bytecode dialects; the paper
  recovers unknown opcode semantics by mutation testing against a reference
  interpreter. Tool at [hayden-droid/Dev](https://github.com/hayden-droid/Dev) (GPL-3.0),
  no samples shipped. Closest academic neighbour to an opcode-map facility.
- [danielkasprzak/Lua-Bytecode-Deobfuscator](https://github.com/danielkasprzak/Lua-Bytecode-Deobfuscator)
  is the rare bytecode-level deobfuscator; the IronBrew2, MoonSec, and Prometheus
  devirtualizers ([Gork3m/IronBrew2-Deobfuscator](https://github.com/Gork3m/IronBrew2-Deobfuscator),
  [tupsutumppu/MoonsecDeobfuscator](https://github.com/tupsutumppu/MoonsecDeobfuscator),
  [0x251/Prometheus-Deobfuscator](https://github.com/0x251/Prometheus-Deobfuscator))
  each hand-roll their own VM-dispatch recovery. Consumers of `luad`-shaped facts.
- Roblox and FiveM "Lua obfuscators" (Zenfus, Opiens, Zartha, LuaObfuscator "VM"
  preset, Ironbrew) take `source → luac → deserialize → transform → emit Lua source
  containing a custom VM plus encoded bytecode`. Their output is text, so they are not
  `.luac` sources, but their intermediate transform catalogue (constant encryption,
  dead-instruction injection, super-operator fusion) is the list a chunk mutator would
  implement.

### Corpus-generation pattern

[ClaudiuGeorgiu/Obfuscapk](https://github.com/ClaudiuGeorgiu/Obfuscapk) (MIT; paper in
[SoftwareX 11:100403](https://doi.org/10.1016/j.softx.2020.100403)) has no Lua content.
Its contribution is a registry of independently addable, composable transforms that emit
a labeled corpus on demand, so a detector can be measured against known ground truth. The
Lua-bytecode mirror is a chunk mutator (reorder constants, insert dead slots, strip or
restore debug info, permute the opcode table via a map, swap constant type tags, re-emit
under a different layout, wrap in XXTEA) that writes a ground-truth manifest beside each
output, giving regression tests whose expected CFG, dominators, and xrefs are known by
construction. Existing chunk writers that can serve as the mutator's back end:
[ChunkSpy](https://github.com/viruscamp/luadec/tree/master/ChunkSpy) ("write out a
binary chunk to a custom profile"), LuaAssemblyTools (5.1 and 5.2 assembler; ships
`samples/consteval_test.luac` and `etc/StackSteal.luac`), and NodeMCU's retargetable
dumper (section 4).

### Format specifications and editor templates

- [ImHex-Patterns](https://github.com/WerWolv/ImHex-Patterns/tree/master/patterns)
  (GPL-2.0): `lua40`, `lua50`, `lua51`, `lua52`, `lua53`, `lua54` patterns; the 5.4
  pattern implements the LEB128 size decoder. No 5.5 pattern.
- 010 Editor [`Luac.bt`](https://www.sweetscape.com/010editor/repository/templates/file_info.php?file=Luac.bt&type=0):
  Lua 5.2 only; companion `LuaJIT.bt` for LuaJIT 2.0.5.
- [Kaitai Struct format gallery](https://formats.kaitai.io/): **no Lua bytecode spec**
  (it has `python_pyc_27`, `java_class`, `dex`). A `luac.ksy` derived from `luad`'s
  structural model would fill a visible gap.
- [luac.nl](https://www.luac.nl/simple/about.html): web compiler for every official Lua
  version including 4.0-era releases, with listing output. No stated license or terms;
  usable as a cross-check for exotic versions, not as a fixture source.

### Loader fuzzing

- OSS-Fuzz [`projects/lua/fuzz_lua.c`](https://github.com/google/oss-fuzz/tree/master/projects/lua)
  loads with mode `"t"` (text only) and never reaches `luaU_undump`.
- [ligurio/lunapark](https://github.com/ligurio/lunapark) (ISC, active; cloned by the
  OSS-Fuzz Dockerfile) reaches the PUC-Rio loader through `luaL_loadbufferx_test.c` with
  mode `"bt"` on PUC Lua and `"t"` on LuaJIT because LuaJIT's reader asserts on
  malformed input. Its corpus, [lunapark-corpus](https://github.com/ligurio/lunapark-corpus)
  (~4.6 GB, no license file), is curated as Lua source; whether any seed carries the
  `\x1bLua` magic is unverified.
- [luzer](https://github.com/ligurio/luzer) (ISC) fuzzes Lua code, not the chunk loader.
- No published corpus of malformed binary chunks was found. A `luad` seed set of
  hostile chunks (magic, version, width, byte-order, and LNUM32 variants; truncations;
  oversized counts; recursion bombs; jump-past-end) would be a new public artifact with
  a direct upstream path into lunapark-corpus.

### Security posture of the loader, as stated by the runtimes

- [Lua 5.4 manual §6.1, `load`](https://www.lua.org/manual/5.4/manual.html): "It is
  safe to load malformed binary chunks; `load` signals an appropriate error. However,
  Lua does not check the consistency of the code inside binary chunks; running
  maliciously crafted bytecode can crash the interpreter." `luad` validates exactly what
  upstream declines to validate.
- Samuel Groß, ["Pwning Lua through `load`"](https://saelo.github.io/posts/pwning-lua-through-load.html):
  remote code execution from crafted bytecode via out-of-range constant indices.
- ["Bytecode Breakdown: Unraveling Factorio's Lua Security Flaws"](https://memorycorruption.net/posts/rce-lua-factorio/)
  (2024): a hand-written bytecode verifier missed that `JMP` targets are offset by one,
  so bytecode placed in the constant pool became reachable. The vendor's response was to
  disable bytecode loading. The best available case study of a verifier of `luad`'s
  class failing.
- [Luau sandbox documentation](https://luau.org/sandbox/) and
  [SECURITY.md](https://github.com/luau-lang/luau/blob/master/SECURITY.md): bytecode not
  produced by the Luau compiler is unsupported and carries no guarantees.
- Post-2011 CVEs found against Lua (`CVE-2022-28805`, `CVE-2022-33099`) are parser and
  runtime defects, not `lundump.c` defects. No CVE specifically against the chunk loader
  was found, consistent with upstream treating bytecode as trusted input.

### Relationship to the PRD prior-art table

`PRD.md` §1.3 carries the product-level comparison and cites this document as dated
research input, not an exclusivity requirement for release acceptance. This section carries the reproduced detail behind those rows: rizin
with its per-version `luac` ISA tables, unluac and unluac-rs as the two implementations
that honour declared widths, luac-parser-rs's WASM plugin-parser design as the vendor
profile precedent, and LuaDecompiler as the other public Lua 5.5 claimant. When a tool's
license, activity, or measured behavior changes here, revise the PRD row in the same
change.

## 3. Existing bytecode datasets

No public, licensed dataset of compiled Lua bytecode was found. Hugging Face (datasets
search for `lua` and `bytecode`), Zenodo (`"lua bytecode"` returns one record, a C-Lua
firmware taint-analysis artifact), and Kaggle (web search only) return nothing; a
systematic GitHub sweep for repositories holding many `.luac` files could not be
completed because code search does not index binary extensions well, so that negative is
partial. [Roblox/luau_corpus](https://huggingface.co/datasets/Roblox/luau_corpus) is
Luau source.

A provenance-tracked `.luac` corpus spanning Lua 5.1 through 5.5 plus LNUM32, generated
from MIT and Apache sources by pinned compilers, would be a useful public artifact; this survey does not establish
that no comparable dataset exists.

## 4. Candidate `.luac` sources

Ordered by how cheaply a clean, reproducible fixture can be obtained. "Verified" means
the bytecode-emitting behaviour was confirmed from source or by running it; "unverified"
means a secondary source asserts it.

### 4a. Stock dialects from permissively licensed source

| Source | License | Size | Why it stresses a bytecode analyzer |
|---|---|---|---|
| [Official Lua test suites](https://www.lua.org/tests/) (`lua5.1-tests.tar.gz`, `lua-5.2.0` through `lua-5.5.1-tests.tar.gz`) | "All files are distributed under this license" (Lua MIT); SHA-256 published per tarball | 55 to 150 KB per release, ~40 files each | Per-release packaging means each suite compiles under its own `luac` with no version drift. `verybig.lua` exceeds instruction and constant limits, `code.lua` asserts on generated opcode sequences, `goto.lua` (5.2+) is a jump-density torture, `locals.lua` (5.4+) exercises `<const>` and `<close>`, `coroutine.lua` nests closures deeply. |
| [Kong](https://github.com/Kong/kong) | Apache-2.0 | ~1,300 `.lua` | Largest permissive real-world corpus; deep nesting and large prototypes. |
| [Penlight](https://github.com/lunarmodules/Penlight), [luasocket](https://github.com/lunarmodules/luasocket), [busted](https://github.com/lunarmodules/busted), [luacheck](https://github.com/lunarmodules/luacheck) | MIT | 64 to 135 `.lua` each | Idiomatic closure-heavy library code; luacheck carries large constant tables. |
| [luvit](https://github.com/luvit/luvit), [Neovim `runtime/lua`](https://github.com/neovim/neovim) | Apache-2.0 | 199 and 163 `.lua` | Callback pyramids and dense upvalue graphs; large dispatch tables. |
| [Lapis](https://github.com/leafo/lapis) | MIT | 93 `.lua` | MoonScript-generated Lua has unusual codegen shapes. |

Excluded on license: awesome (GPL-2.0), Nmap NSE scripts (NPSL), Wireshark dissectors
(GPL-2.0). Needs per-file triage before use: tarantool, softdevteam/lua_benchmarking,
moonscript, argparse.

### 4b. Vendor dialects reproducible with a public first-party compiler

| Ecosystem | Dialect and layout | Emits bytecode | Obtain | Why it is a new kind |
|---|---|---|---|---|
| **EdgeTX ≥ 2.11** ([edgetx](https://github.com/EdgeTX/edgetx), GPLv2) | Lua 5.3.6 (NodeMCU-derived tree), `LUA_32BITS` unconditional in `radio/src/thirdparty/Lua/src/luaconf.h`: `lua_Integer` = int32, `lua_Number` = float32; `ldump.c` writes `sizeof(int)` into the `size_t` header slot ("for radio compatability"); debug info stripped unless the load mode contains `d` | **Verified by build and run** (section 5). On-radio `luaU_dump` in `radio/src/lua/interface.cpp`; `LUA_COMPILER` defaults ON | `cmake -S radio/src/thirdparty/Lua -B build-luac && cmake --build build-luac` yields `edgetx-luac`; a WASM build script exists | 4-byte `lua_Number` in 5.3; header slot that does not describe the body; a header-versus-body width inconsistency for long strings |
| **EdgeTX ≤ 2.10.6** | Lua 5.2.2, stock header with endianness byte and integral flag; `size_t` = 4 and `lua_Number` = 8 on the ARM target | Verified from source (same compiler path; stock 5.2 `ldump`); not built here | Same repository at tag `v2.10.6` | Still deployed; a `(5.2, LE, 4,4,4,8, integral 0)` tuple a desktop `luac5.2` never emits |
| **OpenTX** ([opentx](https://github.com/opentx/opentx), GPLv2) | Lua 5.2.2, `LUA_NUMBER double`, `LUA_INTEGER int`, unpatched `ldump`/`lundump` | Verified from source; not built here | Build from source | Same tuple as the row above, from the predecessor firmware |
| **NodeMCU** ([nodemcu-firmware](https://github.com/nodemcu/nodemcu-firmware), MIT) | Lua 5.1 with optional `LUA_NUMBER_INTEGRAL`; Lua 5.3 branch with `LUA_32BITS`; `app/lua/ldump.c` has `luaU_dump_crosscompile` with a `DumpTargetInfo{little_endian, sizeof_int, sizeof_strsize_t, sizeof_lua_Number, lua_Number_integral, is_arm_fpa}` | Verified from source; not built here | Build `luac.cross` | **A retargetable dumper under MIT.** It emits the stock integral-number layout that this repository's pinned compilers cannot, plus byte-swapped and ARM-FPA mixed-endian doubles. LFS images (`luac.cross -f`/`-a`) are a multi-prototype flash container, not a chunk. |
| **Playdate** (Panic) | Lua 5.4.3 with `LUA_32BITS`, three appended opcodes (`OP_LOADFALSE`, `OP_LFALSESKIP`, `OP_LOADTRUE`), non-standard version byte in SDKs before 1.8.0, per [playdate-reverse-engineering](https://github.com/cranksters/playdate-reverse-engineering/blob/main/formats/luac.md) | Unverified here (documented by a third party) | Free Playdate SDK `pdc`; `.pdz` container documented in the same repository | 32-bit Lua 5.4 with a non-standard opcode table and version byte |
| **TP-Link Archer AX1800 V5.6** | Lua 5.1 + OpenWrt patches + reordered opcode enum, `BinOpr`, `UnOpr` ([write-up](https://jhalon.github.io/side-channel/tplink-opcode-shuffle/)) | Unverified here (documented by a third party) | Vendor GPL drop at `static.tp-link.com/upload/gpl-code/2025/202510/20251021/GPL_AX1800v5.tar.gz` | A differently shuffled sibling of the private corpus, obtainable under GPL |
| **Modified xLua builds in shipped Unity games** | Lua 5.3 with integer and float constant tags swapped (unluac's `--typemap` example maps tag 3 to integer and tag 19 to float) | Unverified here; documented by [unluac's README](https://github.com/Jeong-Min-Cho/unluac/blob/main/README.md) against game-extracted chunks | **No public compiler identified.** Tencent's checked-in [xLua](https://github.com/Tencent/xLua) Lua 5.3.5 sources define the stock tags (`LUA_TNUMFLT` 3, `LUA_TNUMINT` 19) and dump them unchanged, so building upstream xLua does not reproduce the swap | Correct opcodes with wrong constant tags: plausible but wrong output if unhandled. Enters only if a reproducible authority is found |

### 4c. Containers around otherwise stock chunks

| Ecosystem | Container | Inner dialect | Notes |
|---|---|---|---|
| Solar2D / Corona ([engine](https://github.com/coronalabs/corona), MIT) | `resource.car` in APK assets; entries `.lu` | Lua 5.1 | Extractor: [corona-archiver](https://github.com/0BuRner/corona-archiver). Build a sample app rather than unpacking third-party titles. |
| Defold ([engine](https://github.com/defold/defold), Apache-2.0) | `.arcd` archives | Lua 5.1 or LuaJIT by platform | Extractor: [arcdEx](https://codeberg.org/cweiske/arcdEx). |
| NodeMCU LFS | flash overlay image | 5.1 / 5.3 | See 4b. |

### 4d. LuaJIT track

LuaJIT `-b` output (`ESC L J` magic, `BCDUMP_VERSION`, flags `BE`, `STRIP`, `FFI`;
[bcsave.lua](https://github.com/LuaJIT/LuaJIT/blob/v2.1/src/jit/bcsave.lua)), Cocos2d-x
`luacompile -e -k KEY -b SIGN` XXTEA envelopes
([reference](https://github.com/xpol/lua-cocos2d-x-xxtea)), and OpenResty are LuaJIT
bytecode, which is outside the product: a separate container, instruction set, and
runtime authority. They are listed here so a reader recognizes them and stops, not as
candidates. [luajit-decompiler-v2](https://github.com/marsinator358/luajit-decompiler-v2)
is the tool to use on them.

### 4e. Hostile-chunk generators

LuaAssemblyTools (hand-written LASM: bad register indices, jumps past end, oversized
constant tables), ChunkSpy profile rewriting (arbitrary `(int, size_t, Instruction,
Number, endian, integral)` tuples from one source), and Prometheus over this
repository's own MIT sources (labeled control-flow flattening at three strengths).

### 4f. Do not source

- Malware samples. Cisco Talos's [LucidRook](https://blog.talosintelligence.com/new-lua-based-malware-lucidrook/)
  (2025) embeds Lua 5.4.8 and checks staged payloads for the `\x1bLua` magic, but the
  payload was published only as encrypted blobs; [Morphisec (2024)](https://www.morphisec.com/blog/threat-analysis-lua-malware/)
  documents delivery moving from compiled bytecode to obfuscated source; SentinelLabs's
  [LuaDream](https://www.sentinelone.com/labs/sandman-apt-a-mystery-group-targeting-telcos-with-a-luajit-toolkit/)
  is LuaJIT. These justify the memory-safety pitch; they do not justify a sample tier.
  Whether MalwareBazaar or VirusTotal expose a `luac` file type is unverified (both are
  auth-gated).
- Proprietary game bytecode (Angry Birds, PopCap, JX3, and the unlicensed blobs in
  viruscamp/luadec `test-compiled/`).
- The CC BY-SA obfuscator corpus (section 1).
- Luau bytecode. It shares no header with PUC Lua or LuaJIT (the first byte is the
  bytecode version; [Bytecode.h](https://github.com/luau-lang/luau/blob/master/Common/include/Luau/Bytecode.h)).
  `luad` does not read it and should say so in one sentence rather than treating it as
  a future row.

## 5. Spike: EdgeTX bytecode against today's `luad`

Performed 2026-09-02 on `aarch64-apple-darwin` (Apple clang, cmake 4.4.3) with
`luad 0.1.0` built from revision `881397b`. Inputs, outputs, and `SHA256SUMS` are
session artifacts, not fixtures; nothing below entered `tests/fixtures/`.

Provenance:

- EdgeTX `main` at `676721fe8f0213bb3ce33202f6acc3cb935ab473`; `edgetx-sdcard` `master`
  at `61e2d49e12e8cd531f0d4037e3d049a29b7c0bfa`.
- `cmake -S edgetx/radio/src/thirdparty/Lua -B build-luac && cmake --build build-luac`;
  the resulting `edgetx-luac -v` reports `Lua 5.3.6`.
- Inputs: this repository's `tests/fixtures/{hello,control_flow,closures,tables,numerics}.lua`
  (MIT), two sdcard scripts (`color/WIDGETS/CellsValues/main.lua`,
  `bw128x64/SCRIPTS/RGBLED/Bback.lua`), and a synthetic file with one 300-byte string
  literal. Each compiled with and without `-s`.

Observed header, every output (first 25 bytes):

```text
1b 4c 75 61  53 00  19 93 0d 0a 1a 0a  04 04 04 04 04  78 56 00 00  00 40 b9 43
signature    ver fmt LUAC_DATA         int st ins Int Num LUAC_INT   LUAC_NUM=370.5 f32
```

Stock `luac5.3` (5.3.6) on the same host and source for comparison:

```text
1b 4c 75 61  53 00  19 93 0d 0a 1a 0a  04 08 04 08 08  78 56 00 00 00 00 00 00  00 00 00 00 00 28 77 40
```

Long-string width skew, confirmed: in the stripped 300-byte-literal chunk, the string
constant is written as `ff` followed by an **8-byte** length `2d 01 00 00 00 00 00 00`
(301, Lua 5.3 stores length plus one) while the header slot claims 4. A chunk produced
by the desktop compiler or simulator therefore cannot be byte-compatible with one
produced on the 32-bit radio whenever a string literal reaches 255 bytes, and no field
in the header distinguishes the two.

`luad` today, on every EdgeTX output (`inspect --summary` and `validate --strict`, exit
code 1 in all cases):

```text
hello.luac            error: Parsing failed at offset 0: Upvalue count 131072 exceeds safety limit
hello.stripped.luac   error: Parsing failed at offset 157: Unexpected EOF: requested 4 bytes at offset 157, only 0 available
longstring.luac       error: Parsing failed at offset 0: Invalid constant tag 65
CellsValues/main.luac error: Parsing failed at offset 0: Invalid constant tag 61
```

The header is accepted (the 4-byte `lua_Number` and the 4-byte `size_t` slot raise no
diagnostic), the body is then read under stock widths, and the failure is reported at
offset 0 with a message that names a downstream symptom. The stock 5.3.6 chunk from the
same source reads cleanly with `Layout: int=4,sizet=8,inst=4,num=8,endian=1` and
`Verdict: ValidForParser`. Bounded behaviour held: no panic, no hang.

Width-byte probes on the repository's own stock fixtures (one header byte changed to
`04`, body left as compiled, so a desynchronised parse means the byte was honoured and
a clean parse reporting `8` means it was ignored):

| Dialect and byte | Result |
|---|---|
| 5.4 `lua_Number` (offset 14) | Rejected: `Parsing failed at offset 14: Unsupported lua_Number size: expected 8, found 4`. The header names the field and the width. |
| 5.5 `lua_Number` (offset 31) | Accepted at the header, test value consumed at the declared width, body fails with `Invalid constant tag 12` at offset 0 or an EOF at a body offset. No diagnostic names the width. |
| 5.3 `lua_Integer` (offset 15) or `lua_Number` (offset 16) | Accepted at the header, body fails with `Instruction count 4210944 exceeds safety limit` at offset 0. |
| 5.3 `size_t` (offset 13) | **Ignored**: reported `sizet=8`, `ValidForParser`, zero diagnostics. |
| 5.2 `lua_Number` (offset 10) | **Ignored**: reported `num=8`, `ValidForParser`, zero diagnostics on a chunk with float constants. |
| 5.2 `size_t` (offset 8) | Honoured: body desynchronises and fails with an EOF at a body offset. |

Header parsing code for reference: `crates/luad-dialect-lua54/src/header.rs` rejects
any `lua_Number` width other than 8; `crates/luad-dialect-lua53/src/header.rs` accepts
4 or 8 for `size_t`, `lua_Integer`, and `lua_Number`; `crates/luad-dialect-lua55/src/header.rs`
and `crates/luad-dialect-lua52/src/header.rs` read the width bytes without validating
them.

### Other tools on the same chunks

The same four EdgeTX outputs were given to every runnable tool from section 2, on the
same host and day. `hello` is the debug-bearing chunk, `stripped` its `-s` twin,
`widget` is the 24 KB `CellsValues/main.lua` compile (real code, with a `0.1` float
constant), and `longstring` is the host-built chunk whose 8-byte long-string length
contradicts its 4-byte header slot. The last column is the repository's stock Lua 5.2
`numerics` fixture with its `lua_Number` header byte set to 4 while the body stays
8-wide, to show how each tool treats a declared width it cannot satisfy.

| Tool and version | `hello` | `stripped` | `widget` | `longstring` (inconsistent) | 5.2 header says `num=4`, body is 8 |
|---|---|---|---|---|---|
| Official `luac` 5.3.6 (`-l`) | Refuses: `size_t size mismatch in precompiled chunk` | Same | Same | Same | Not run |
| `edgetx-luac` (Lua 5.3.6, EdgeTX `676721f`) | Lists correctly (authority) | Same | Same | Same | Not applicable |
| viruscamp luadec 2.2 (`895d923`, Lua 5.3 build) | Refuses with the stock loader's `size_t size mismatch` | Same | Same | Same | Not run |
| rizin 0.9.1 | Refuses: `Integer format does not match with the expected integer`, `Invalid or truncated luac header`, then disassembles the bytes as ARM with `arch N/A` | Same | Same | Same | Not run |
| ChunkSpy 0.9.9 (5.3, under Lua 5.3.6) | Refuses by name: `mismatch in Integer size (needs 8 but read 4)`. With `--auto`: `bad constant type 2 at 175` | `--auto`: `could not load integer` | `--auto`: `bad integer` | `--auto`: no result within 2 minutes, killed | Not run |
| metaworm luac-parser 0.5.3 (Rust crate, nightly) | Fails inside the body: constant tag error at offset 174 | Expected EOF at offset 154 | Ran out of input at offset 24068 | Expected EOF at offset 488 | Fails at offset 101 |
| unluac 1.2.3.569 (Java) | **Correct decompile** | **Correct** | **Correct**; float printed `0.1` | Exception: `unmapped type code 65` | Exception: `unmapped type code 224` |
| unluac-rs 1.4.3 (`dd11a73`) | **Correct decompile** | **Correct** | Decompiles with recovery errors (`residual table-set-list`); float printed `0.10000000149011612` | `invalid constant tag 65 at offset 398` | `invalid constant tag 224 at offset 100` |
| `luad` 0.1.0 (`881397b`) | `Parsing failed at offset 0: Upvalue count 131072 exceeds safety limit` | `Unexpected EOF ... at offset 157` | `Parsing failed at offset 0: Invalid constant tag 61` | `Parsing failed at offset 0: Invalid constant tag 65` | Reports `num=8`, `ValidForParser`, zero diagnostics |

What the matrix says:

- Only the two unluac lineages honour the declared 4-byte widths end to end. Every
  tool that links or reimplements the stock loader refuses by name at the header,
  which is honest but useless for firmware work. `luad`, luac-parser, and ChunkSpy
  `--auto` sit in the worst position: they accept the header and fail on a downstream
  symptom.
- On the inconsistent chunk, unluac-rs gives the best diagnostic of any tool (the
  real offset and the real tag); unluac throws; ChunkSpy does not terminate; `luad`
  reports the right tag at the wrong offset. Bounded behaviour is not a given in this
  space.
- The two correct decompilers disagree on how to print a 4-byte float. unluac renders
  the f32 `0.1` as `0.1`; unluac-rs widens it to f64 first and prints
  `0.10000000149011612`, which is plausible and wrong. A declared 4-byte number must be
  rendered at 4-byte precision.
- On the width-probe column, every other tool either refuses or desynchronises;
  `luad` alone reports the chunk valid.

Reproduction: the inputs, outputs, `SHA256SUMS`, and each tool's build log are session
artifacts under the spike directory; every tool was built from the named revision or
installed from the named package on 2026-09-02.

## 5b. Task comparison on LuCI `luci.sys`, 2026-10-23

This comparison asks one investigator's question per task and scores each tool's answer
against the Lua source, not against luad. The task: given only a distinctive constant in
a function's body (what an analyst searching a stripped image has), find the function
and list every call site with its first argument (a literal, or "an expression").

- **Targets.** `init_action`, found by its command format string `"env -i %s%s %s
  >/dev/null"`, has seven callers passing literal actions. `xclose`, found by its
  `"fileno"` method name, has seven callers passing variables.
- **Input.** `tests/corpus/luci-23.05/.../luasrc/sys.lua` (openwrt/luci 3d39e8c), compiled
  without execution. Stock builds use official Lua 5.1.5 on a 64-bit host; LNUM32 builds
  use the OpenWrt compiler from `scripts/build_lua51_openwrt_lnum32.sh` (32-bit
  `size_t`, LNUM integers, as on OpenWrt devices). Each layout has debug and stripped
  builds.
- **Glue.** Each tool gets the smallest scripted glue that answers from its own output,
  written to search the way an analyst would (constant tables for `luac`, the handle as
  a string or member name for decompiled text). Glue size is counted from the code. The
  harness is `scripts/compare/luci_caller_tasks.py`.

| Tool | Stock debug | Stock stripped | LNUM32 debug | LNUM32 stripped | Glue lines |
|---|---|---|---|---|---|
| luad (`callers`, main `0483b56`) | **Both correct** | **Both correct** | **Both correct** | **Both correct** | 23 |
| unluac-rs 1.4.4 (`3186d2e`), decompile then search | **Both correct** | **Both correct** | Refuses: `invalid constant tag 9` | Same | 26 |
| Official `luac` 5.1.5 `-l -l`, stock 64-bit | **Both correct** | **Both correct** | Refuses: `bad header in precompiled chunk` | Same | 76 |
| OpenWrt LNUM32 `luac -l -l` (same glue) | Refuses: bad header | Same | **Both correct** | **Both correct** | 76 |
| rizin 0.9.1 and 0.10.0-dev (`3c8ff12`) | Refuses: `invalid upvalue`, `Invalid luac proto` | Refuses: `Truncated Code at [0x1f]` | Refuses: `Truncated Code at [0x1d]` | Loads; finds the string with 0 xrefs; no tested method maps it to call sites | 17 |

"Both correct" means both tasks matched the source: seven call sites each, with the
seven literal actions for `init_action` and seven expressions for `xclose`. Elapsed
times were under 0.4 s for every tool that answered.

What this does and does not show:

- **On stock 5.1, luad has no capability advantage for this question.** A decompiler with
  a small search, or the official lister with a larger but mechanical script, gets the
  same answer from both debug and stripped builds.
- **Each layout's own lister also answers, but only for that layout.** Answering both
  layouts that way needs two matching toolchains, one of them a patched OpenWrt build.
  luad answers all four builds from one binary, and its answer is structured: call ids,
  argument origins, per-file coverage, and an explicit `degraded` flag.
- **Rizin's refusals are recorded exactly as observed** on these inputs and revisions.
  The stripped LNUM32 build loads, and only the attempted caller mapping is unresolved;
  that is untested, not a demonstrated failure. Nothing here generalizes to other
  inputs, other Rizin revisions, or other tasks.
- **Scope.** These are two tasks on one module. They say nothing about decompilation
  quality, runtime behavior, or cross-file questions, where luad's strict link index is
  currently conservative (see `luad callers` and ROADMAP C). Outside users have not
  repeated them.

Reproduce with the harness above. Its JSON output records every answer, the truth and
the glue sizes.

## 6. Gaps this survey exposes in `luad`

Stated as present constraints on the tool, each traceable to a source above.

- Lua 5.4 is the model: a header declaring a 4-byte `lua_Number` is refused with a
  diagnostic that names the field and the width. Lua 5.2 ignores the declared
  `lua_Number` width and Lua 5.3 ignores the declared `size_t` width, each reporting
  the stock width and a valid verdict with no diagnostic. Lua 5.3 and 5.5 accept 4-byte
  `lua_Integer` and `lua_Number` widths at the header and then fail inside the body.
  Every dialect must either honour a declared width end to end (`LUAC_NUM` checked as
  an f32, `0x43b94000`, and float constants decoded at 4 bytes) or refuse it the way
  5.4 does.
- A body parse failure caused by a layout mismatch is reported at offset 0 with the
  first downstream symptom. The diagnostic should name the header field that the body
  contradicts and the offset at which the contradiction was observed, as unluac-rs
  already does.
- A 4-byte float constant must be rendered at 4-byte precision (`0.1`, not the widened
  `0.10000000149011612`) on every human and machine surface.
- A header whose declared `size_t` width disagrees with the width of a long-string
  length field is a detectable, reportable inconsistency (EdgeTX host builds). No
  diagnostic exists for it.
- Opcode-table permutation (TP-Link AX1800, Playdate, PopCap) and constant-type-tag
  remapping (modified xLua builds) have no profile representation. Both must be explicit,
  provenance-bound profiles; auto-guessing from a canary is a separate tool, never a
  default.
- No fact identifies the likely origin ecosystem of a chunk from its layout tuple,
  although `(5.3, 4,4,4,4,4)` and `(5.2, LE, 4,4,4,8, integral 0)` are near-unique
  signatures.
- `fuzz_lua51_analysis` and `fuzz_lua54_analysis` have no seed corpora, and no
  malformed-chunk seed set exists anywhere public.
- `tests/fixtures/precompiled/lua51_32bit/hello.luac` and
  `tests/fixtures/precompiled/lua51_lnum32/hello.luac` are absent from
  `tests/fixtures/precompiled/MANIFEST.json` while being referenced by many tests, and
  no pinned compiler in CI produces a stock 32-bit `size_t` chunk. `CONTRIBUTING.md`
  requires recorded provenance for every bundled `.luac`.
- The stock integral-number fixtures use hand-built chunks; the survey identifies
  NodeMCU's `luac.cross` as a potential public authority for a future qualification.
  That layout is outside the 1.0 release boundary.
- The redistributable corpus is five shared toy programs per stock dialect (debug and
  stripped) plus one Lua 5.1 validator-scale case; Lua 5.2 through 5.5 have no
  validator-scale coverage. The official per-release test suites remove that limit at
  no license cost.

## 7. Use in release planning

The [roadmap](../ROADMAP.md) owns ordering and acceptance. The 1.0 claim contains
OpenWrt LNUM32 and stock Lua 5.1.5 only. This survey supplies candidate evidence and
reproduction leads; its comparison matrix does not require `luad` to be the only
successful tool.

For 1.0, reuse applicable official tests, close provenance gaps for retained fixtures,
publish a compact valid/hostile corpus, and fix silent declared-layout substitution on
every exposed parser. Document a compatible decompiler handoff and share useful public
reproducers upstream.

EdgeTX 5.3 32-bit, stock 5.4.9, NodeMCU authority expansion, opcode/type maps, a general
layout re-emitter, chunk mutation frameworks, Prometheus stress matrices, an all-version
dataset, and editor/platform integrations are post-1.0 candidates. A concrete researcher
workflow and a bounded evidence need must justify each. Correct EdgeTX interpretation
and evidence-based consistency diagnostics remain candidate requirements; improvements
in other tools are welcome and cannot invalidate acceptance.

## 8. Out of scope

Luau bytecode; automatic deobfuscation or devirtualization; vendoring any CC BY-SA,
proprietary, or malware-derived sample; obtaining malware samples; decompilation. These
remain governed by the non-goals in `PRD.md` §3.3 and the product boundaries in
`ROADMAP.md`.

## 9. Sources

Every URL above was fetched on 2026-09-02. Gated or auth-only endpoints
(the Hugging Face dataset files, MalwareBazaar's API, VirusTotal Intelligence) were not
read; claims about their contents come from their public metadata and are marked
accordingly.
