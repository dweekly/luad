# Changelog

All notable changes are documented here. `luad` is a 0.x experimental tool: no dialect
is promoted to a supported tier and no interface carries a compatibility promise yet.

## Unreleased

## 0.7.0 — 2026-12-25

- `luad calls FOLDER --to os.execute` lists the calls to a function you name in every compiled
  Lua 5.1 and 5.4 file of a folder. Each line shows the arguments in Lua terms, following
  local variables, string building and the results of other calls. It says how many calls
  have a function it couldn't name, how many an analysis limit may have affected, and how many
  LuaJIT files it skipped. `luad schema calls` prints the schema of its JSONL.
- `diff --calls` lists the calls that only one of two files makes, with their arguments. Use it
  to see what a decompiler lost: compile its source again and compare that with the original. One
  call written in both branches of an `if`, or another number for a function, is no difference.
- `origins`, `callers` and `export` keep the contents of a list built inside a call's
  arguments when a later entry is itself a call, as in `f({a, g(b), c})`. They used to
  report `unsupported-value`, or `open-argument-window` when the last entry was a call. That
  last entry is now `open-result-window` and stands for any number of values.
- `origins`, `callers` and `export` describe the variables of `for` loops as a new
  `loop-variable` kind that says what the loop goes over, such as the call to `ipairs(t)`, or
  a numeric loop's start, limit and step. They used to report `overwritten`.
- luad reads big-endian files of every Lua version it reads, such as those in VLC packages
  for s390x, PowerPC and older MIPS systems. The same program gives the same answers in either
  byte order, and `convert` writes a little-endian copy of a Lua 5.1 one. Before, luad refused
  them.
- Lua 5.1 instructions that pass on an open number of values (`CALL`, `TAILCALL`, `RETURN`,
  `SETLIST` and `VARARG` with a count of zero) now report the registers they read or write.
  They listed none, or only the first. A generic `for` also reports its control variable as
  written, and `SETLIST` reports its table as read, not written.
- `explain` lists the metamethods that comparisons can call: `==`, `<` and `<=` on Lua 5.1, and
  comparisons with a number written in the code on 5.4. It also lists those of `-a`, `#a` and
  a generic `for` on 5.1, and shows `a < 5.0` with its decimal, since `__lt` receives a float.
- Source citations of Lua 5.1, 5.2, 5.3 and 5.5 instructions name the opcode's case in
  `lvm.c`, as on 5.4. The line numbers they gave before were wrong.
- Validation reports more damage in Lua 5.2, 5.3 and 5.5 files: extended instructions without
  their extension, captures of variables that don't exist and string constants without a
  value. On 5.2 and 5.3 it also reports register numbers over 255. On 5.5 it also checks that
  arithmetic is followed by its metamethod instruction, and that stored constants and table sizes are possible.
- `validate` refuses instructions that use more registers than their function has. On Lua 5.4 it
  checked one register of each instruction and only warned. On 5.2 and 5.3, `CALL`, `TAILCALL`,
  `TFORCALL` and `SETLIST` could go one or two registers too far, and on 5.5 `SETLIST` and `VARARG`
  weren't checked. The other commands that
  analyze instructions, such as `cfg`, `xrefs`, `query` and `export`, refuse such Lua 5.4 files too.
- `validate` refuses Lua 5.4 and 5.5 files with a `VARARGPREP` anywhere but at the start of a
  function with variable arguments. No compiler writes that, and the function would lose its
  registers there, so what luad said of them could be wrong. It also refuses a function with
  variable arguments that starts otherwise, and `VARARG` in a function without them.
- `validate` refuses code that no compiler writes and that Lua runs differently from what luad
  said: in Lua 5.2 to 5.5, a test without a `JMP` after it or a `TFORCALL` without its
  `TFORLOOP`; in 5.4 and 5.5, also a `TFORPREP` that doesn't jump to its `TFORCALL`, and an
  `MMBIN`, `MMBINI` or `MMBINK` with other operands than the arithmetic before it, or one that a
  jump reaches past that arithmetic. A changed operation, sign or order of operands there is still
  accepted.
- `validate` refuses a `CALL`, `TAILCALL`, `RETURN` or `SETLIST` that takes every value up to
  the stack top, as in `f(g())`, without an open call or `VARARG` right before it. Lua then
  counts to wherever an earlier call left the top, so luad can't tell which values are taken.
  It also refuses a jump to one of these, past the instruction that supplies the values.
- `validate --strict` no longer refuses Lua 5.3 and 5.5 functions that use more than 250
  registers. Those versions allow up to 255, though the 5.3 compiler stops at 254.
- Given a good Lua 5.2, 5.3 or 5.5 file, `cfg`, `xrefs`, `query`, `diff` and `convert` no longer
  say that it "failed validation checks". They say that the command doesn't support its Lua
  version. `query --input-list` still says that validation failed.
- On damaged Lua 5.4 files, `companion_pc` in `disasm` links two instructions only when their
  opcodes form a pair. It linked `LOADKX` or a metamethod instruction to any neighbor.
- `disasm -f json` no longer labels the upvalue number of Lua 5.4 `GETUPVAL`, `SETUPVAL`,
  `GETTABUP` and `SETTABUP` as a register.
- On Lua 5.1, the commands that follow values through code (`callees`, `callgraph`, `origins`,
  `xrefs`, `callers`, `query` and `export`) are faster. `export` takes 0.03 s on LuCI's
  `util.lua`, where 0.6.0 took 0.2 s, and 0.1 s on a 166 KB file that took 3.4 s. The gain
  grows with the number of functions: on a file of 4,000 small ones, `export` went from 24 s
  to 0.3 s. `origins` on 250 loops in a row went from 17 s to 0.2 s, and on
  12,800 `elseif` branches from 25 s to 0.3 s. Long runs of calls no longer make it slow either:
  4,000 in a row took 69 s and now take 0.3 s.
- On Lua 5.4, `xrefs` and `export` now follow values too, so they take about twice as long on
  ordinary files: 0.06 s instead of 0.04 s for `export` on a 50 KB file. On a file built to be
  hard to analyze they can stop at a limit (exit 5) where 0.6.0 finished.
- The same commands need far less memory on small hostile files. On a 400 KB file of 100,000
  tiny blocks, `origins` went from 2.6 GB to about 150 MB. On a 96 KB file that stores and
  calls one global name 8,000 times, `export` went from 2 GB to about 60 MB.
- They now stop at new limits instead of using ever more memory. Past a limit, a value that
  luad could not follow is reported as `analysis-limit`. When a limit may have left something
  out of a list, the command says so and exits 5: `ANA-LIMIT-003` for parameter fields,
  `ANA-LIMIT-004` for the targets of calls, and `ANA-LIMIT-005` for `query` on
  `origin.kind`. `calls` instead prints how many calls a limit may have affected and exits 0.
  One of the limits is for a whole file: `origins` takes 1 s on an 81 KB file of 40 functions
  with 48 nested loops each, where 0.6.0 took over 40 s.
  Strings count toward the limits. A 620 KB file that passes one 500 KB string to 10,000
  calls made `origins -f jsonl` write 20 GB, and it now writes about 70 MB.
- Indented JSON (`-f json`) puts a list of bytes, such as those of a string, on one line. The
  documents for 125 ordinary files are 14% smaller, and the content is the same.
- `callers` uses less memory on many files: searching 655 ordinary files takes 22 MB instead of
  133 MB. Files with very long strings or lists of constants can take twice as long.
- luad refuses a file whose contents would need more than about 1 GB of memory, with
  `CORE-LIMIT-006`. Commands that read one file exit 5. `export`,
  `calls` and `query --input-list` leave the file out, say so and go on with the others. An 8 MB
  file of empty constants took 1 GB in every command, and a larger one could take many times that.
- An invalid string reference in a Lua 5.5 file exits 1, and a string over the length limit
  exits 5. They were the wrong way round.
- `origins` treats values that change inside a loop differently: it gives up on one register at
  a time, and never because a loop passes one value around several variables.
- luad no longer reports the old value of a local variable that an inner function may have
  changed. After `local cmd = "ls"; local function set() cmd = x end; set()`, 0.6.0 said that
  `os.execute(cmd)` runs `"ls"`. Any call made once such a function exists now makes the
  variable `mutable-capture`, until it is assigned again. Targets of calls and links between
  files had the same fault.
- `origins` no longer reports a field written after another function could reach the table, as in
  `setmetatable(t, mt) t.a = 1 f(t)`. A `__newindex` can store something else, so luad could be
  wrong. In 665 ordinary scripts that leaves out the contents of 3 tables in 33,399 calls.
- `origins` no longer shows what a table held before an operation that could give it to another
  value's metamethod, such as `other.k = t`, `other[t]` or `other + t`. Once other code may have the
  table, the next instruction that can run any metamethod has the same effect. In the same
  scripts, 65 more calls have a table without its contents.
- `origins` leaves out `incomplete` for a table that is fully known although a field was written
  twice, or although another table holds it too.
- In bytecode that `luac` would not write, two kinds of old value are no longer reported: one
  that string joining (`CONCAT`) had replaced, such as the name passed to `require` or a method's
  object, and one that `LOADNIL` had cleared in a register below its first. A function that can
  reach a `TAILCALL` for a fixed number of results is not followed, and its values are
  `analysis-limit`: what Lua calls after it can overwrite any register. With
  `--link-convention luci-module-trusted-init`, such bytecode can no longer make luad link calls
  to a module that the file doesn't declare.
- `origins` no longer shows what a table held before something else may have changed it: a call
  that can reach it through a closure or another table, a write through a value loaded from
  elsewhere, or a write under an unknown key. What was computed from the table earlier, such as
  its length, stays described.
- When a function starts with a loop, `origins` now covers the values that later passes bring,
  not only those of the first.
  A field that only the first pass reads from a parameter, because the loop then replaces the
  variable, is no longer listed as a parameter field. That was already so for later loops.
- `origins`, `calls` and `export` describe tables that hold both a list and named fields, such as
  `{"-n", timeout = 5}`, and tables inside such tables. They used to report `unsupported-value`.
- `origins` describes lists of tables that look alike, such as `{{1, 2}, {3, 4}}`, which it
  gave up on before. Writing to a new table no longer makes it forget others that look the same.
- A chain of more than 24 field names, such as `p.a.b.c`, now gives `ANA-LIMIT-003` in `origins`
  and `export` when it starts at a parameter. The rest of the chain was left out silently.
- `require` of a name longer than 1,024 bytes, counted with its escapes, no longer gives its
  module a name; functions called from it are reported as `path-limit`.
- `export --link-convention` no longer writes ever longer evidence when many calls link to a name
  that is defined many times. Past 500,000 copied IDs for one calling file, a link keeps its
  status and target, cites only the calling site and has `evidence_incomplete: true`.
- `disasm` on Lua 5.4 files with line numbers is faster: 0.9 s on a 3.8 MB file, where 0.6.0
  took 4.6 s.
- Comments in Lua 5.4 `disasm` cut upvalue names over 64 bytes and give the length, as they
  do for strings. JSON operands keep the whole name.
- `query --where 'effect.read.register == 4'` and its `write` counterpart now find
  instructions that use the register as part of a range, such as a call's arguments. They
  were left out without a word, and `!=` listed them by mistake.
- `xrefs` links a closure to the local variable that it captures. It used the variable's register
  as its position in the debug data, which is wrong once a register has been reused: in
  `do local a = 1 end local b = 2 return function() return b end`, it named `a`.
- luad says so when a Lua 5.3 header leaves out some of its size bytes, as in files from a few
  games. It gave a misleading message about the instruction size.
- When you give a command one file and it isn't compiled Lua, the error now says if it is
  empty, looks like text or is LuaJIT bytecode. `export` and `query` say that text files look "like plain text, such
  as Lua source", where they called all of them Lua source. They no longer say that about some
  binary files, and now do about text with non-English characters near its start.
- The guide's recipes for paging through results, checking output against a schema and
  searching a folder for callers now work as written.
- `callees`, `callgraph` and `origins` work on Lua 5.4 files, such as those in GL.iNet routers:
  `luad callees` names `os.execute(cmd)`, and `luad origins` says where `cmd` came from. `query`,
  `xrefs` and `export` include these facts for 5.4 too. 2,500 scripts compiled for both versions
  give the same names for 128,706 calls, apart from scripts that use `_ENV` or other
  5.4 features.
- In Lua 5.1 functions with more than 256 constants, `callees` names calls such as
  `os.execute(cmd)`, and `origins` describes arguments such as `{name = "eth0"}`. Lua keeps a
  field's name in a register there, and luad lost track of it.
- A local variable of a loop or block that an inner function uses keeps its value in `callees`
  and `origins`. After `for i = 1, 3 do local run = os.execute; function f() run() end end`,
  the call in `f` was `mutable-capture`, because the variable's register is used again. In
  2,500 ordinary scripts, 1,297 more of 128,706 calls have a name.
- `callees` names calls of a local function that is declared first and given its body later,
  such as `local walk; local function visit(t) walk(t) end; walk = function(t) visit(t) end`,
  and of one that calls itself. It also no longer lets nil count as another possible function,
  and tells apart two variables that had the same register when an inner function changes one.
  In 2,500 ordinary scripts, 1,100 calls are now `mutable-capture`, down from 1,719.
- `callees` gives the reason `call-result` for a call of what another call returned, such as
  `get_logger()("ready")`. It said `overwritten`.
- `origins` says that a Lua 5.1 local without a value, such as `local path` at the top of a
  function, is nil. It said `missing-definition`, because the compiler leaves out the
  instruction there.
- `export` and `query --input-list` say when a file is empty or is LuaJIT bytecode, and tell
  you to list the files when they find a folder. `convert` counts the LuaJIT files
  in a folder.
- `convert` says when an OpenWrt or TP-Link file stores whole numbers as floats though they
  fit an integer, like `1.0`. The standard format stores them like `1`, so a decompiler can
  show them that way.

## 0.6.0 — 2026-12-24

- `luad convert FILE -o COPY` writes a standard Lua 5.1 copy of a router's compiled Lua, for
  decompilers and other tools that read only the standard format. Given a folder, it converts
  every compiled Lua 5.1 file in it and keeps the layout. Before it writes a copy, luad
  compares its instructions, constants and debug data with the original and checks it against
  stock Lua's loading rules. It works on every Lua 5.1 format luad reads that stores 8-byte
  floating-point numbers, including TP-Link Archer files with renumbered opcodes.
  - We tried it on 811 files from four TP-Link Archer and two Netgear Orbi images. The
    decompiler unluac 1.3.0 gave source for none of them as shipped, and for all of them after
    conversion. That source isn't always right: 364 of the 811 results compile as Lua 5.1.
    [The comparison](https://github.com/dweekly/luad/blob/v0.6.0/docs/PRIOR-ART-AND-CORPORA.md#decompiling-openwrt-lua-2026-12-24) has the
    details, including a second decompiler whose results all compile.
- luad no longer crashes when it has a message for stderr and nothing reads it, as in
  `luad … 2>&1 | head -1`. If only the last of the output can't be delivered because the
  reader has gone, luad now exits with the command's usual code instead of 0. If it finds that
  out while still working, it stops and exits 0, as before, except that `convert` finishes
  first.
- luad reads compiled Lua from EdgeTX and OpenTX radios and from GL.iNet routers' Lua 5.3
  and 5.4 packages. Release 0.5.0 refuses every one of the 549 files we collected. They are
  the `lua5.2`, `lua5.3` and `lua5.4` dialects with a different file layout, so no option is
  needed; `interpretation.validated_layout` says which layout was found.
- On Lua 5.4, `xrefs` now finds names read through `GETTABUP` and written through
  `SETTABUP`, the instructions that ordinary global accesses compile to. Reads recorded the
  name as a register, so `luad xrefs FILE --to-string print` reported no matches in a file
  that calls `print`. Writes did too unless they assigned a constant.
- Lua 5.4 instruction effects were checked against `lvm.c` and corrected. Comparisons,
  tests, tail calls, loops, `VARARG`, `SETLIST` and the metamethod companions now report
  what they read and write; many reported nothing. Constant operands selected by the `k`
  bit are no longer reported as registers. Source citations name the opcode's case in
  `lvm.c`; the line numbers they gave before were wrong.
- Two Lua 5.4 loop targets were off by one. The control-flow graph sent a numeric `for`
  that runs zero times to its `FORLOOP` instead of past it, and disassembly sent a
  generic `for` past its `TFORCALL` instead of to it.
- Lua 5.4 text disassembly prints jump targets in the same zero-based numbering as its
  own instruction column. They were one higher, following `luac`. In JSON
  disassembly, `jump_target` was already zero-based, so only its `TFORPREP` values changed;
  the targets in `comment` were one higher and are now zero-based too. `explain` and `xrefs`
  also give new targets for `FORPREP`.
- Lua 5.4 disassembly shows a new table's array size as `luac` does: 3 for `{1, 2, 3}`, where
  it showed 4.
- Lua 5.4 validation now rejects constant operands past the end of the constant table, and
  companion words that are missing, stand alone or name an event that isn't arithmetic
  (`L54-VAL-COMPANION-001`). It also rejects loops that jump outside the function, table
  sizes Lua can't allocate (`L54-VAL-TABLE-001`), captures of variables that don't exist and
  string constants without a value (`L54-CONST-003`). `disasm` warns about a damaged file and
  no longer shows jump targets or upvalues that don't exist.
- Lua 5.2 string constants over 40 bytes are reported as long strings, as Lua treats them.
  They were all reported as short.
- Lua 5.5 validation, and Lua 5.4 validation under `--strict`, no longer reject some files
  that the official compiler writes: an empty `RETURN` just past the last register, and on
  5.5 a generic `for` with four or more variables. In a sample of 391 public scripts
  compiled with 5.5.0, luad 0.5.0 wrongly called 4 invalid.
- Lua 5.5 listings no longer swap `SHLI` and `SHRI`, and they print operands the way
  `luac` 5.5 does, including table sizes, signed immediates and constant flags.
- `cfg`, `xrefs`, `query`, `explain` and `disasm --effects` refuse Lua 5.4 files whose
  repeated closures capture more than 100,000 variables, with `CORE-LIMIT-005`. A plain
  `export` marks such a file as failed and writes no facts for it. `export --facts prototype,constant,upvalue`
  still writes those facts and marks the file as succeeded. Both
  report `CORE-LIMIT-005` and exit 5. In the Rust library, `validate_chunk_lua54` checks this
  limit, and `validate_for_analysis` passes the diagnostic on.
- Text `explain` shows the number of a Lua 5.4 upvalue that has no name in the file. It
  could call such an upvalue `_ENV`.
- On a damaged Lua 5.2, 5.3 or 5.5 file, a register range that runs past R(255) no longer
  wraps around to R(0) in `validate` messages. Debug builds stopped with a panic instead.
  In the Rust library, the lifters for these versions now end such a range at 255.
- A small hostile file can no longer make `disasm`, `inspect` and `cfg` use gigabytes of
  memory by using one constant many times, nesting functions deeply, or splitting its code
  into many tiny blocks. A 1 MB file that uses one large string 4,000 times peaked at over
  7 GB in 0.5.0 `disasm` and now peaks at about 10 MB. A 1 MB file of nested functions went
  from over 2 GB to about 50 MB in `inspect -f json`. An 80 KB file of 20,000 blocks ran `cfg`
  out of memory at 4 GB and now peaks at about 40 MB.
- Still open: `callees`, `callgraph`, `origins`, `xrefs`, `callers`, `query` and `export` can
  need far more memory and time than the size of a Lua 5.1 file suggests. A 400 KB file of
  100,000 tiny blocks takes 2 GB in `callees` and 2.6 GB in `origins`; 0.5.0 ran past 8 GB.
  `export` takes 2 GB on a 96 KB file that stores and calls one global name 8,000 times.
  Keep a memory and time limit on files you don't trust.
- `cfg` no longer shows a fallthrough edge after four instructions that never fall through:
  `FORPREP` and `LOADBOOL` with a nonzero C in Lua 5.1, and `TFORPREP` and `LFALSESKIP` in
  Lua 5.4. `explain -f json` marks them with a new field, `always_transfers: true`. On Lua
  5.1, `origins` and the origin facts in `export` no longer list argument values, or
  evidence for them, that only such an edge allowed.
- `explain` and `query` on Lua 5.4 `LOADK` show the constant as Lua text, cut to 64 bytes,
  instead of an internal Rust dump of every byte. The Rust lifter for 5.5 does the same.
- `disasm -f json` lists at most 10,000 instruction problems per file in the `diagnostics`
  of its prototypes, then a `CORE-LIMIT-003` entry. Each instruction still carries its own.
- Rust API: strings, byte strings and paths in the chunk model, disassembly and analysis
  results are now shared (`Arc<str>`, `Arc<[u8]>`), `SourceLocation::raw_hex` is a `RawHex`,
  and `PrototypeIdentityError::ChildCountMismatch` is gone.

## 0.5.0 — 2026-12-24

- Commands no longer report success for a file they could not read correctly. Some vendor
  firmware renumbers Lua opcodes behind an ordinary header. On 757 such files from four
  public TP-Link Archer images, 0.4.2 `disasm` and `inspect` exited 0 with wrong
  instructions, and `export` marked every file `succeeded`, though it exited 5 on 751 of
  them. Releases back to 0.1.0 misread such files too. For a chunk that fails validation:
  - `inspect`, `disasm` and `explain` still print their output, but exit 1 and say why on
    stderr. Text disassembly starts with a warning, and JSON disassembly includes the
    validation errors.
  - `export` marks the file `failed` and emits no facts, unless you select only
    `prototype` and `constant` facts, or `upvalue` facts on Lua 5.2 and later. Lua 5.1
    upvalue captures and `--link-convention` records are derived from instructions, so
    they are withheld too.
- Read compiled Lua from TP-Link Archer firmware that renumbers 37 of the 38 opcodes. The
  order comes from [source TP-Link publishes](docs/TPLINK-ARCHER-PROFILE.md). The header is
  the same as for ordinary OpenWrt files, so luad reads a file as `lua5.1-lnum32-tplink`
  only when it is invalid as `lua5.1-lnum32` and valid in this order. The output then has
  the new `selection_mode` value `inferred`. `--dialect` always overrides the choice.
- Compiled Lua that starts with a script line such as `#!/usr/bin/env lua` is now read.
  Two public Netgear Orbi images ship all their compiled Lua this way. Byte offsets and
  hashes still describe the whole file.
- `export` warns when some files with a Lua 5.1 LNUM32 header fit no known numbering, because
  others from the same firmware may then fit one by chance and be misread.
- `diff` accepts `--dialect`, applied to both files.
- Instruction words in chunk JSON have an optional `standard_opcode` field, present only
  under a profile that renumbers opcodes. Refresh saved schemas for this field and for
  `inferred`. Rust code that builds `InstructionWord` must set the new field.
- Lua 5.1 validation requires every function to end in RETURN, as the official loader does.
  The new code is `L51-RETURN-001`. This catches a swap of RETURN and CLOSE, which 0.4.2
  passed even under `--strict`. A swap of two opcodes with the same operands, such as ADD
  and SUB, still can't be detected.
- More damaged Lua 5.1 files are now refused. Validation rejects a conditional skip past the
  end of a function (`L51-JMP-001`) and a global whose name isn't a string (`L51-CONST-008`).
  It also rejects a comparison, test or `TFORLOOP` that isn't followed by its jump
  (`L51-JMP-003`), and a line table whose length doesn't match the function (`L51-LINE-001`);
  the official loader refuses both. A string constant stored without a string fails to parse
  (`L51-CONST-007`); it used to be reported as nil. A header with a nonzero format byte or an
  8-byte `int` exits 4, because luad can't read those layouts.
- The large-stack warning for Lua 5.1, 5.2, 5.3 and 5.5 gives the function's offset and no longer
  its bytes. With many nested functions, those made the output far larger than the file.
- Two new warnings mark values Lua accepts but its compiler never writes: a boolean stored as
  something other than 0 or 1 (`L51-CONST-009`), and a string that doesn't end in a zero byte
  (`L51-STR-002`). `validate --strict` fails on them.
- Text `disasm` of a large Lua 5.1 function takes time proportional to its size. The time used
  to grow with the square of the instruction count, and faster with a damaged line table.
- An out-of-range Lua 5.1 upvalue index (`L51-UPVAL-001`) exits 1 as invalid input. It used
  to exit 5, the code for resource limits.
- `inspect` reports validation errors in its verdict for Lua 5.4, as it already did for
  other versions. Some Lua 5.4 errors, such as a constant index outside the pool, are
  found only by `disasm`, which now exits 1 for them.
- `validate` and the analysis commands no longer count each Lua 5.1 validation error twice.
  A file with 5,001 to 10,000 errors exits 1 as invalid, not 5 as a resource limit.

## 0.4.2 — 2026-11-22

- Find every indexed read of an exact UTF-8 string with `luad xrefs FILE --to-string TEXT`.
  Combining source and target filters now checks both ends of each reference.
  Refresh saved xrefs schemas for the optional JSON field `target_string`.
- String queries compare the original bytes of constants and lookup keys. Quoted
  queries accept backspace and form feed escapes and report a usage error for unknown escapes.
- Lua 5.4 layout reports list the widths the header declares for instructions,
  Lua integers, and Lua numbers. The numeric header field `sizeof_sizet` is zero
  because Lua 5.4 omits that width.
- Single-file inspection returns exit 1 for an invalid stock constant tag and
  exit 5 for a constant count above the configured limit. The new invalid-tag
  codes are `L51-CONST-006`, `L52-CONST-003`, and `L55-CONST-003`. Lua 5.3
  uses `L53-CONST-001` for invalid tags and `L53-CONST-002` for excessive counts.
- On Lua 5.2, 5.3, and 5.5, `query` and `xrefs` point to
  `luad export FILE --facts constant` to look up strings in the constant pool.
- Caller summaries show direct string fields such as `param#0["options"]`.
- The outside-trial input bundle includes LuCI attribution and checksums that
  can be verified after extraction.

## 0.4.1 — 2026-10-28

- New opt-in `--link-convention luci-module-trusted-init` for `callers` and `export`.
  The strict `luci-module-setglobal` convention only indexes a LuCI module whose top
  level does nothing but define functions, which leaves out most real modules: they
  call `require`, build tables or read fields first. The new convention indexes those
  too, by assuming something instead of proving it. The assumption, `trusted-init`, is
  that code run while a module loads doesn't replace, remove or alias any module's
  exported functions, or change a module's environment. That covers the module's own
  top-level code, functions in the same file, and anything reached through values luad
  can't identify.

  luad still checks what it can see directly in the module's top-level bytecode:
  - it refuses a module with no `module` declaration, a second one, or a direct
    `setfenv`/`getfenv` call;
  - a name that isn't assigned exactly one function, unconditionally, comes back
    `dynamic`.

  Every definite link (`resolved`, `absent` or `duplicate`) carries
  `assumptions: ["trusted-init"]`. So do the caller bases
  and the `callers` summary, which also lists `assumed_providers`. These fields are new
  and only appear under trusted-init; strict-mode output is byte-for-byte unchanged. If
  you validate against a saved copy of the schema, refresh it.

  On the 13 LuCI files in the repository, tests check all 70 cross-file callers against
  the source, and find all 39 literal `luci.x.f(` calls.

- The export reference consumer's offline `callers` now refuses a bundle captured under
  `luci-module-trusted-init`, and any link record that carries `assumptions`. Before
  this, its library entry point would answer such a bundle and drop the assumption
  label. (Its `capture` command never offered the convention.) It remains strict-only.

- Gates now identify a Lua compiler by the bytecode it produces, not by a hash of the
  `luac` executable (#119). A `luac` built from the same verified source changes with
  every C toolchain update, even though its output doesn't, and that broke 17 gates on
  a current macOS toolchain. GateSpec version 3 drops the executable hash. Instead, the
  runner compiles pinned reference sources (the committed fixtures: 10 per stock
  dialect, 2 for the LNUM32 compiler), requires the exact output bytes, records them in
  the GateResult, and checks them again during verification. All 26 compiler-pinned
  gates use version 3. Version 1 and 2 specs and results serialize as before. RC1's four
  prerequisite specs are archived byte for byte under
  `tests/candidates/lua51-lnum32-rc1-prerequisites/` and checked against the hashes RC1
  recorded, so the RC1 candidate file itself is unchanged.

## 0.4.0 — 2026-10-23

- Bound the parsed model with a chunk-wide instruction budget (#117).
  `max_total_instructions` (default 2,000,000) is charged when each prototype's code size
  is read, before allocation, in all five dialect parsers. Crossing it fails with
  `CORE-LIMIT-004` and exit 5. Machine documents' `analysis_configuration.limits` gain
  the field. That is a structural addition within schema major 1: a strict consumer
  validating against an older schema snapshot will reject it, so refresh the snapshot
  (`luad schema <name>`). The pinned public disassembly schema hash is updated
  accordingly.

- Show a compact summary of each caller's arguments in the `luad callers` text view
  (string literals quoted, numbers and booleans by value, parameters as `param#N`,
  other expressions by kind, open windows marked). JSON and JSONL keep the full origin trees.

- Add an unmodified LuCI 22.03 `util.lua` beside the 23.05 subset, and tests making the
  release comparison executable. The prototypes without a content-digest match are
  pinned and checked against the textual source diff in debug and stripped builds, a
  one-token edit control is included, and luad's validated layout must predict exactly
  when the official Lua 5.1.5 lister accepts an artifact (stock versus LNUM32).

- Add `callers` to the export reference consumer: one-hop callers of a prototype answered
  offline from a verified bundle's records, with the same exactly-once call-site classes
  as `luad callers`. It joins only on full record context plus the call id. Capped,
  incomplete-family, out-of-inventory and non-5.1 targets refuse. Tests require
  agreement with `luad callers` on the fixture corpora and the vendored LuCI subset.

- Add a pinned, unmodified LuCI subset (openwrt/luci `openwrt-23.05` at 3d39e8c,
  Apache-2.0) with tests that compile it with official Lua 5.1.5 and check every listed
  same-artifact caller against its source line: the call instruction must sit on a line
  that calls the target by its declared name. Pins a few caller answers with their
  argument evidence and the strict link index's current admission boundary.

- Add experimental `luad callers`: the observed one-hop callers of one Lua 5.1 prototype
  across an explicit corpus. It combines accepted same-artifact call relations,
  convention-gated cross-chunk links and verbatim argument origins, with no new
  resolution rule. Every other call site is counted in exactly one class (conflicting,
  degraded, attributed elsewhere, unmapped label, unattributed), so the counts per file
  sum to its call sites. Limit or index uncertainty is marked `degraded`, so it cannot
  pass for a clean negative. Partial coverage exits 1 and limits exit 5. New
  `callers` schema; no existing schema changes.

- Stop the Lua 5.2/5.3 validators from checking `SETUPVAL` operand B as a source register
  (#108). B is an upvalue index and keeps its upvalue bound; A remains register-checked.
  Official compiler output whose upvalue index exceeds the writing function's stack no
  longer reports false `L52-REG-002`/`L53-REG-002` errors.

- Refuse unavailable structured disassembly, effects and explanation on Lua 5.2/5.3/5.5 instead of a
  generic projection with zero opcode fields and omitted children. Preserve unverified
  human text listings and their existing all-version scalar-rendering proof. Default/instruction
  export now emits framed per-file failures instead of panicking on those nested inputs.
  Explicit fact selections use an exact profile allowlist and fail before publishing
  partial facts; raw structural inspection/export remains available across all five
  currently read PUC versions. Unknown profiles acquire no availability by default.
  Existing Lua 5.1/5.4 public disassembly and implicit Lua 5.4 export stay available.
  Required official-compiler debug/stripped controls cover selectors, formats, caps,
  mixed/strict completion, raw child facts and reference-consumer failure accounting.
  Retain existing bounded parse diagnostics and limit exit status on refused files;
  explanation selector dispatch cannot bypass profile refusal or report empty success.
  No new decoder, schema version, archive identity or support tier is introduced.

- Add a bounded export reference consumer with executable/input/schema/stream identities,
  offline schema and completion verification, exact record context, explicit mixed-file
  coverage and truncation, and corruption controls. This experimental example does not
  add a decoder, qualify analysis semantics or promote any target. Public replay also
  reproduced default/instruction export crashes on nested Lua 5.2/5.3/5.5 inputs; the
  reader refuses those attempts and the docs name the structural-selection workaround.
  Replace unsafe SQL
  interpolation guidance with verified, identity-scoped joins and bound parameters.

- Encode nonfinite machine floats as canonical `nan`, `inf`, `-inf` strings, retaining
  finite JSON numbers, raw source bits and Rust f64 field types. The current schema
  number/string union replaces schema-invalid null values; envelope/JSONL versions
  stay unchanged in the experimental interface. Decoded NaNs carry a class, while
  payload/sign remain in raw evidence. Exact JSON float parsing fixes a reproduced
  one-bit finite round-trip loss. Required source-generated controls cover all five
  PUC dialects, four/eight-byte source floats, tagged model owners and malformed tokens.
- Reject nonmatching Lua 5.3-5.5 LUAC_NUM header sentinels exactly, including NaNs that
  an epsilon comparison accepted. Official loader/listing controls reject the same
  header mutations; valid header twins pass. No crafted bytecode is executed and no
  target/support tier is promoted.

- Include emitted `parameter_field` records in the typed export schema. Actual default,
  selected-origin, mixed-failure and capped CLI streams exercise all sixteen record
  variants; corrupted tags, field access/parameter types and missing context are rejected.
  Record payloads and schema versions are unchanged. Individual record validation does
  not establish stream completion or correct cross-record identity joins.

- Discard stale Lua 5.1 call-frame facts across callee, argument-origin and capture
  analysis. All CALL result families invalidate the temporary tail before preserving
  explicit results; the combined generic iterator also invalidates its conditional
  control update. Reachable tailcalls cannot preserve overlapping captured cells.
  Reconstructed tables obey the same boundary in definition scans and retained aliases.
  Ordinary live locals, fresh definitions and exact require results remain useful;
  companion/unreachable words do not manufacture capture writes. A clobbered symbolic
  caller no longer supplies a cross-chunk target. Raw/encoded IR facts, machine shapes
  and capability tiers are unchanged. Required official-compiler controls exercise
  the family without executing crafted bytecode.

- Make explicit `luci-module-setglobal` links conditional on an admitted straight-line
  root initialization. Final root stores replace stale closure candidates; nested
  function bodies cannot invent exports. Unproved declarations, root calls/table
  mutation, missing/corrupt providers and exhausted admission preserve uncertainty.
  Total retained definitions are capped in canonical artifact order; an incomplete
  index no longer turns a singleton into a unique target. Public required-compiler
  controls cover overwrites, aliases, clobbers, child bodies, input permutations,
  cutoffs and selected JSONL composition. Crafted module-call stack reads and escaped
  selector aliases preserve uncertainty; initialized post-call values remain useful.
  Proof-chain and index-label copying have explicit limits. Linking rejects bytecode
  stdin and documents the immutable-corpus precondition of its two-pass interface.
  This narrows experimental linking and promotes no supported target or runtime
  reachability claim.

- Fix false `diff` equality for same-count constant replacements, exact float/string
  representations, capture descriptors, varargs, child changes, header/layout fields,
  trailing bytes and same-length debug changes. Comparison is positional decoded
  content, not behavioral equivalence. `--semantic` conservatively retains physical
  bits and shows decoded fields/roles without copying constant payloads per use;
  `--ignore debug` excludes all compared debug names/lines/scopes and rejects typos.
  JSONL now retains chunk-wide differences in the root `diff_prototype` record.
  Required official Lua 5.1.5 public source-pair tests exercise all formats and modes.

- `gate-argument-origins-lua51` now pins argument-level origin verdicts on the committed
  OpenWrt-derived 32-bit LNUM authority chunk, not only its profile. Structural counts cannot
  catch a precision regression -- the 0.3.0 origins regression left instruction, prototype and
  call-site counts identical while changing answers -- and no non-stock layout had a pinned
  verdict. One of the two pinned verdicts resolves a preserved float literal, which depends on
  decoding numbers under `num=8,integral_flag=4`, so it fails if the layout handling moves and
  not only if the dataflow does. The pinned set is exact, so a new call site cannot stand in
  for a regressed one, and the chunk is a `required_fixtures` entry of the gate.

- `luad origins` now reports each prototype's parameter field accesses: every constant-key
  table access whose base resolves to one of its own parameters, with the parameter index, the
  key path from the parameter outward, whether it reads or writes, and instruction and
  constant evidence. This answers which keys a `function handler(params)` reads out of
  `params`, which previously required reading a flat constant dump and inferring the contract
  from adjacency -- proximity rather than evidence. The base is resolved by the dataflow, not
  by register number, so a reassigned parameter register reports nothing and a key read off
  any other base is excluded. `SELF` counts as a read. A `SETTABLE` key is read by operand
  position, since both its key and its value can be constants and taking the first constant
  anywhere in the instruction names the assigned value as the key. The `origins` schema gains
  `parameter_fields` on each prototype, and both streaming paths carry the facts as
  `parameter_field` records: `origins --format jsonl` and `export`, whose `origin` family
  covers them, so a prototype with a contract and no calls is not an empty record set.

- Stop reporting Lua 5.1 table-literal fields that a callee may have overwritten. The
  reconstruction already detected that a table had been passed to a callee or stored to a
  global or upvalue, but recorded it as `incomplete: true` while still emitting the fields
  read before that point. `incomplete` means a field could not be reconstructed, so
  `{"dir": "/etc"}, incomplete` read as "`dir` is `/etc`, other fields may be missing" when
  `dir` was exactly the value in doubt. Only fields written after the last escape are now
  reported, and the escape itself marks the contents `incomplete` whether or not a field was
  dropped, because the holder may have added a key this prototype never writes. A table with
  nothing left to report carries no contents. A call that cannot reach the table still changes nothing. This
  is a defect present in 0.3.1, verified against that tag, and independent of the other
  changes here; the previously pinned behaviour is corrected rather than preserved. A consumer
  holding results from 0.3.1 can find exactly which records this moved without re-deriving
  anything: `export --format jsonl` is deterministic, so build at `8f0890c` (the commit before
  this change) and at `main`, export the same inputs with both, and diff the `record_type`
  `origin` lines; each differing record names its `call_id`. The intervening commits add only
  new `parameter_field` records and a new `arguments` array on an `open` argument window, so an
  `origin`-only diff over that range isolates this correction. Diff against `main` rather than
  `0b6e8c1`: this change shipped with a defect of its own at that commit, corrected in
  `27e5e4b`.

- Reconstruct a Lua 5.1 table access whose key is a register, where the key register holds
  only literals. `GETTABLE`/`SELF` reported `dynamic-key` whenever the key was not the
  instruction's own constant operand, without consulting the key register at all, so
  `local k = "dir"; sink(params[k])` collapsed the whole argument. One literal key now names
  one field; a key chosen by a branch names one field per key. A key that is not determinable
  -- a call result, a loop variable -- still reports `dynamic-key`, because a field cannot be
  named without naming its key. A reconstructed key carries no constant id.

- Report the determinable prefix of an open argument window in Lua 5.1 origin analysis.
  `CALL`/`TAILCALL` with a top-dependent argument count emitted only `open-argument-window`
  and discarded every argument, including the ones at fixed registers below the tail:
  `sink("rm -rf " .. params.dir, "flag", helper())` reported nothing at all, losing the one
  argument a reader of a shell-shaped call came for. The window stays open and still reports
  its reason; it now also carries the prefix, dense from index zero with registers contiguous
  from the callee, covering every determinable position rather than only the resolved ones so
  no position is reassigned. The prefix is bounded by the open-result marker and is empty
  without it, because counting registers to the frame size instead would report arguments the
  call does not have. The `origins` and `export` schemas gain the field.

- Resolve the `a or b` and `a and b` idioms over locals in Lua 5.1 origin analysis. `TESTSET`
  had no transfer function, so its write fell through to the unmodeled-write default and the
  tested branch was reported as `unknown:overwritten`. It is now modeled per edge: the assigned
  value reaches the successor that performs the write, the destination's prior contents reach
  the one that skips it, which is a distinction the control-flow graph already carried as
  `conditional-skip`. On `tests/fixtures/origins_testset.lua`, `local chosen = primary or
  secondary` moves from `alternatives(parameter[1] | unknown:overwritten)` to
  `alternatives(parameter[0] | parameter[1])`, and a chained `a or b or c`, where one hole
  swallowed two parameters, moves from `alternatives(parameter[2] | unknown:overwritten)` to
  all three. Folding both outcomes into one state instead would be unsound in the other
  direction, putting the retained value on the edge that assigns; `gate-argument-origins-lua51`
  pins that it does not.
- `docs/MACHINE-INTERFACE.md` now states what `overwritten` means: a register write the
  analysis does not model, which is why it also covers a register written more than once. It
  was previously readable as a claim that a bounded reaching set had been found and discarded.

- `luad --help` and the unrecognized-subcommand error now name the command that answers each
  reader's question, and state plainly that there is no decompiler, pointing at `luad inspect`
  plus unluac for readable source and at `docs/examples/RECIPES.md` for worked chains. The
  subcommand list named mechanisms only, so a reader who guessed `luad decompile` got a verb
  list that could not distinguish an absent capability from a misspelling. The map prints to
  stderr; machine stdout is unchanged.

- Keep the resolved side of a partly unresolved control-flow join in Lua 5.1 origin
  analysis. A join whose reaching definitions include an `Unknown` collapsed to
  `control-flow-conflict`, discarding the definition that did resolve and flattening the
  unresolved one's own reason; it now emits the `alternatives` set with that definition as
  an option carrying its reason. On `tests/fixtures/origins.lua` the root-kind histogram
  moves `unknown` 8 to 7 and `alternatives` 3 to 4, with no origin losing an expression.
  `has_unknown` is public so the previous conservative reading stays derivable from a set.
- Fix stale table contents surviving a write through an alias, in origin analysis. The alias
  check compared the whole slot expression against the whole mutated register, so a table
  nested inside a larger expression was missed, and so was a write through a register
  holding a set of reaching definitions. Both sides are now enumerated: the check recurses
  into subexpressions and matches each table option of the mutated register. The second half
  is a defect present in 0.3.1 and independent of the join-site change, reachable whenever
  two differently shaped bounded sets range over the same table; the join-site change widened
  how easily it is reached. Invalidation stays targeted rather than blanket, so a table that
  is not an alias of the mutated register keeps its expression.
- `control-flow-conflict` is now reserved for a loop-carried value widened at
  `MAX_BLOCK_REVISITS`, where the set of reaching definitions is not finite. It still
  absorbs a join, which termination depends on: widening to a bounded set there was tried
  and reinstated the unbounded lattice growth that 0.3.1 fixed.

## 0.3.1 — 2026-09-18

- Fix Lua 5.1 origin analysis exhausting its transfer-step budget on functions that
  contain loops. Loop-carried slots whose value kept growing on every pass now widen to
  `control-flow-conflict` after a bounded number of block revisits, so every call outside
  the loop keeps its exact origin instead of the whole prototype reporting
  `analysis-limit` (144 to 17 `analysis-limit` results across a 260-file firmware corpus).
- Add the project logo and CI, Codecov, release, and dual-license badges to the README.
  Publish measured Linux line coverage from the workspace suite and instrumented CLI
  subprocesses through a separate coverage workflow.

## 0.3.0 — 2026-09-18

- Emit closed `prototype` expressions with child prototype paths and physical PC
  evidence for proven `CLOSURE` call-argument definitions in Lua 5.1 origin analysis
  (R-1c).
- Reconstruct constant-key table-literal origin expressions (`TableLiteral`) with
  deterministically sorted fields, write evidence, and visible partial cutoffs
  (`incomplete: true`) for request-shaped objects in Lua 5.1 origin analysis (R-1a).
- Emit closed `alternatives` expressions containing deduplicated, deterministically
  sorted candidate origins with reaching evidence when bounded definitions reach a
  control-flow join in Lua 5.1 origin analysis (R-1b).
- Add corpus-wide `query --input-list <file|-> --where <expression>` supporting streaming
  JSONL batch queries across file lists or stdin with per-input identity, stream framing,
  failure/skip retention, limit truncation, and strict-mode exit semantics (R-4).
- Fix query expression tokenizer hang on invalid expressions containing single '=' or '!'
  characters.
- Add export fact-family discovery and canonical registry (`ExportFactFamily`,
  `EXPORT_FACT_FAMILIES`) exposing `export: ExportCapability` in `CapabilityManifest` and
  `luad capabilities`, documenting valid families in `export --help`, and reporting sorted
  valid families on unknown `--facts` arguments (R-5).
- Add convention-gated cross-chunk linking (`--link-convention luci-module-setglobal`)
  enabling corpus-wide module indexing and inter-artifact call-site resolution in batch
  export, emitting auditable `cross_chunk_link` facts with explicit statuses (`resolved`,
  `absent`, `duplicate`, `dynamic`, `unsupported`, `limit_exceeded`), order-invariant
  indexing, fail-closed corpus and fact limits, and `link.schema.json` (R-2).

## 0.2.0 — 2026-09-17

Experimental correctness and firmware-workflow release. No dialect is promoted to
supported, and machine interfaces retain their 0.x compatibility status.

- Validate declared layouts and numeric canaries for Lua 5.2, 5.3, and 5.5; decode
  implemented widths and refuse unsupported declarations with anchored diagnostics.
- Expand version-specific operand checks and refuse derived analysis for Lua 5.2,
  5.3, and 5.5 while keeping structural inspection and validation available.
- Preserve parse-failure provenance through CLI and batch export, distinguish
  unsupported formats from malformed inputs, and handle broken pipes quietly.
- Bound input reads, string declarations, traversal, diagnostics, and subprocess
  monitoring; cover hostile-input cases and budget breaches with regression tests.
- Add a public firmware-shaped walkthrough with mixed-input inventory, constants,
  global queries, raw disassembly, and explicit profile boundaries.
- Publish Linux x86-64 and macOS ARM64 archives with checksums, a deterministic
  CycloneDX source SBOM, and GitHub build-provenance attestations. Publication uses
  accepted CI artifacts and verifies fresh downloads.

- Keep stdin workers under the subprocess tripwire deadline, including descendants
  that hold only stdin open. Cleanup joins only finished workers after its grace period.
- Remove the simulated unluac oracle and pinned decompiler requirement from the
  firmware walkthrough. Required tests verify luad facts and refusal behavior;
  third-party decompilation is an optional, separately validated experiment.
- Correct the walkthrough's input glob, expected manifest exit status, and completeness
  guidance; verify every manifest exit status against the CLI.

## 0.1.0 — 2026-09-16

First public release. `luad` reads compiled Lua bytecode and reports the exact format a
chunk was built for, its instructions, constants, and closure bindings, with byte-level
provenance for every fact. It is useful today on Lua 5.1 and 5.4 chunks, including the
non-standard layouts found in extracted router firmware, and it is published as
experimental rather than held back until a 1.0 evidence program completes.

**What works.** `inspect`, `disasm`, `validate`, `explain`, `export`, and `diagnostics`
across Lua 5.1 through 5.5, with published schemas. Output formats vary by command:
`inspect`, `disasm`, and `explain` emit text, JSON, and JSONL; `validate` and
`diagnostics` emit text and JSON; `export` is a streaming batch interface and emits
JSONL only. The README has the full matrix. Profile
detection distinguishes OpenWrt-style LNUM32 builds from stock layouts. Analysis
commands (`cfg`, `callees`, `callgraph`, `origins`, `xrefs`, `query`, `diff`) are
present and explicitly experimental. The workspace forbids `unsafe` code.

**Known defects.** Lua 5.2 and 5.3 do not fully honor or refuse declared header widths
by name, which can produce a confident wrong answer rather than an error; treat their
output as a hint. EdgeTX chunks fail inside the body with a diagnostic anchored at
offset 0. See the README for the current limitations table.

**Scope.** LuaJIT and Luau are separate bytecode systems and are out of scope. The
capability manifest lists the five stock Lua dialects and nothing else; no dialect
occupies the `planned` tier.

**No support claims.** The supported dialect set is empty. "Valid" means consistent with
the selected format and the named checks, not safe to execute or of known origin.

### Release planning

- Focused the 1.0 roadmap on a complete extracted-firmware workflow and two exact
  profiles: OpenWrt LNUM32 and stock Lua 5.1.5. Deferred EdgeTX, stock 5.4.9, broad
  corpus generators, and partial-facts recovery; moved executable walkthroughs and an
  outside researcher trial before interface freeze. Aligned the PRD and release policy,
  bounded diagnostic claims to observable evidence, and replaced exclusivity goals
  with task-specific tool handoffs and upstream cooperation.

- Refocused the roadmap on the verifier-and-fact-source niche: layout truth (every
  declared header width honoured or refused by name) is Milestone 1 and precedes all
  feature work; the differential oracle generalizes to the producing compiler's listing
  with unluac and unluac-rs as independent second decoders; the stock regression corpus
  is generated from the per-release official test suites; the 1.0 boundary gains EdgeTX
  Lua 5.3 32-bit as a fourth target; the 1.0 stable contract shrinks to `inspect`,
  `disasm`, `validate`, `export`, `capabilities`, `diagnostics`, and `schema`; the
  hostile-chunk corpus becomes a public artifact; LuaJIT and Luau move from planned to
  out of scope; no further release infrastructure is built before 1.0. The PRD's
  prior-art table now describes rizin, unluac, unluac-rs, luac-parser-rs, and
  LuaDecompiler as measured. The release execution sequence now opens with the Lua 5.2,
  5.3, and 5.5 header-width slice of Milestone 1; the sprint checkpoint stays neutral
  until that stage's pull request places the contract, per the contract lifecycle.

### Testing

- Added `test_target_boundary_agreement`, which holds the version-1 target boundary
  together across the release procedure, roadmap, and product requirements. The frozen
  boundary table is the authority; the test fails when another document names a
  different profile set or count, or schedules an out-of-scope dialect as future work.
  Verified by mutation: dropping a profile from the requirements and changing the
  stated count each fail the test.

### Documentation

- Added a tool-comparison matrix to `docs/PRIOR-ART-AND-CORPORA.md`: official `luac`,
  luadec, rizin, ChunkSpy, luac-parser, unluac, unluac-rs, and `luad` on the same
  EdgeTX chunks and on a width-probed stock chunk, with a README summary section and a
  roadmap line for hosting a public hostile-chunk corpus.
- Added `docs/PRIOR-ART-AND-CORPORA.md`, a survey of external tools, datasets, and
  bytecode-emitting ecosystems against the product scope, with candidate fixture sources
  and their license constraints. Its EdgeTX spike shows that a 32-bit Lua 5.3 chunk with
  a 4-byte `lua_Number` is accepted at the header and then fails inside the body with an
  offset-0 diagnostic. `ROADMAP.md` gains vendor-profile candidates with named
  authorities, corpus and authority sources, profile facilities, and ecosystem
  contributions under post-version-1 research.

### Repository setup

- Added `docs/BRINGUP.md` and `scripts/bringup.sh` as the single setup path for a
  developer machine, a self-hosted Actions runner, and a release builder. The script
  reports every required tool with its expected and found version and exits non-zero on
  any mismatch, and installs the missing ones idempotently without root. `scripts/pins.env`
  now owns the tool versions that no manifest already pins, and a pin-agreement test holds
  it, the CI workflow, the compiler-search constant, and the bring-up document together.
  The CI `Test` jobs run the same reporter so it cannot drift from CI. The official Lua
  compilers now install into `$HOME/.cache/luad/lua-tools/bin` and are searched there
  first, because macOS clears `/tmp` on reboot; `/tmp/lua-tools/bin` remains a fallback.
  Integration tests resolve the public `luad` binary through one helper that honors
  `CARGO_TARGET_DIR` instead of assuming `target/debug`.

### Release planning

- Recorded the release execution sequence in the roadmap: the remaining milestones as
  ordered, pull-request-sized stages that are deleted as they merge. Moved the
  outside-human in-profile trial and Lua community review from the 1.0 gates to the
  first post-1.0 obligations; 1.0 transfer evidence is the internal uncoached
  investigation, the out-of-profile refusal proof, and a fresh-session install record,
  and release documentation calls that usability evidence rather than independent
  adoption evidence.
- Aligned the contract lifecycle with that sequence: a qualification stage still merges
  its contract in a dedicated planning change first, while every other stage carries its
  contract in the first commit of its own pull request and restores the checkpoint in
  its last.
- Froze the future version-1 release boundary around three exact target layouts, two
  package platforms, the existing machine-contract majors and exit codes, repository
  ownership, and durable GitHub Release evidence retention. This planning decision does
  not promote a target; existing derived-analysis surfaces remain experimental unless a
  later public-contract qualification explicitly includes them.

### Release packaging

- Routed routine Linux x86-64 and macOS arm64 CI plus the publication rehearsal through
  explicit repo-scoped self-hosted runner labels, with runtime OS and architecture
  checks and the existing exact Rust host-triple checks. The 13-job release evidence
  contract and public support status are unchanged.
- Added a manually dispatched, non-production GitHub Release rehearsal that consumes
  one accepted `main` release bundle without rebuilding it, publishes the exact five
  files as an unsigned non-latest prerelease, verifies fresh asset and source-archive
  downloads, retains the result beyond Actions expiry, and proves corrupted-draft
  cleanup plus valid-release withdrawal with an offline stateful fake-GitHub regression.
  Hosted follow-up hardened cleanup for drafts without Git refs and pinned the normalized
  tagged-release roots emitted by GitHub CLI for both source archive formats.
- Added a bounded non-promoting release-bundle assembler and verifier. It composes the
  accepted Linux and macOS archives, canonical CycloneDX SBOM, and same-revision hosted
  result references into the conventional five-file release set, with a canonical
  four-entry `SHA256SUMS` and an evidence index that retains archive ledgers and install
  smokes while requiring an empty promoted-target set. Hosted CI assembles twice,
  byte-compares every file, verifies composition, and rejects corruption; its seven-day
  upload is not publication or durable authority.
- Added required hosted release-archive evidence for `linux-x86_64` and
  `macos-aarch64`: two independent Rust 1.97.1 build jobs per platform must produce
  byte-identical archives, ledgers, checksums, and installation transcripts before a
  verified two-platform checksum bundle is retained for seven days as diagnostic
  transport. The workflow includes archive-byte and checksum corruption controls and
  does not publish or promote an artifact.
- Added a clean-revision, same-host packaging dry run for the exact `linux-x86_64` and
  `macos-aarch64` release names. It produces a deterministic ustar/gzip archive, exact
  member ledger, `SHA256SUMS`, embedded version/source/platform identity, and installation
  transcript; independently verifies canonical bytes and source inputs; rejects archive,
  checksum, membership, path, mode, or identity corruption; and smokes the extracted
  binary without promoting a Lua target.
- Shipped the Apache License 2.0 text required by the existing `MIT OR Apache-2.0`
  workspace declaration and corrected the canonical repository URL to `dweekly/luad`.
- Added role-specific descriptions, repository, homepage, root README, license, and
  explicit `publish = false` metadata to every workspace package. Removed the contributor
  toolchain value from `rust-version` package metadata because no independent MSRV has
  been established, while retaining the toolchain pin itself.
- Documented and tested a locked local install from a checked-out `luad-cli` source path.
  Crates.io and `cargo install luad` are explicitly not 1.0 distribution channels.
- Established Rust 1.85 as the stable workspace MSRV with locked Linux and macOS build
  and source-install CI, while retaining Rust 1.97.1 for contributors and release
  builders and the separately pinned nightly for fuzzing.
- Added a required locked dependency audit for both release targets and dev dependencies,
  using a pinned `cargo-deny` action, an explicit SPDX allowlist, current RustSec
  advisories, no advisory ignores or license exceptions, and fail-closed yanked and
  unmaintained-direct-dependency policy.
- Added a clean-revision release SBOM command and required hosted check using the pinned
  official cargo-cyclonedx 0.5.9 asset. It writes one deterministic, path-independent
  CycloneDX 1.5 source dependency inventory, binds it to the source revision and lockfile
  digest, independently verifies the locked normal/build graph, and rejects component,
  edge, identity, checksum, scope, timestamp, serial, or host-path corruption without
  claiming platform-specific binary composition.

### Deterministic scalar rendering

- Added one core rendering authority covering canonical 64-bit integers, byte-exact
  escaping with a 64-input-byte preview bound, round-tripping finite floats, signed
  zero, infinities, and payload-independent NaN spelling. Typed resolved-constant
  previews, human disassembly, and the `origins` listing all consume the same policy
  while raw scalar bytes remain available in machine facts.
- Applied the authority on every dialect rather than only the exact Lua 5.1.5 and
  Lua 5.4.8 targets. Rendering takes only the preserved value, so a constant now reads
  the same whichever dialect produced it; previously an identical byte string printed
  in full on Lua 5.2, 5.3, and 5.5 but bounded on the exact targets, and an identical
  NaN printed as `NaN` on the former and `nan` on the latter.
- Made a bounded string preview state its full input length, as
  `"<64 bytes>..." (N bytes)`, so an elision is never confused with a constant whose
  own last three bytes are `...`.
- Extended `disasm --raw` to print untruncated string constants in the text listing.
  Text output was otherwise lossy above the preview bound with no non-JSON recourse.
- Replaced the `origins` text renderer's private literal formatter, which printed
  floats as `float(<raw_hex>)` and strings unbounded, with the shared authority.
  Both declared Lua 5.1 number widths decode: a four-byte binary32 is widened
  exactly as the parser widens it, so it renders as the same value.

### Safety enforcement

- Established a workspace-owned `unsafe_code = "forbid"` lint inherited by `luad-core`,
  every dialect (`lua51`, `lua52`, `lua53`, `lua54`, `lua55`), `luad-analysis`, `luad-cli`,
  `luad-oracle`, and the fuzz workspace without local opt-outs, verified by an executable
  negative control.

### Hostile-input robustness and fuzzing

- Added `fuzz_lua51_analysis` and `fuzz_lua54_analysis` fuzz targets that exercise recursive
  typed disassembly, validation, prototype lifting, CFG construction, whole-chunk xrefs,
  and JSON serialization on successfully decoded strict chunks.
- Seeded all eight fuzz targets (`fuzz_detect`, five stock parser targets, and two analysis
  targets) with maintained exact-dialect compiled fixtures.
- Added a canonical contributor and CI smoke runner script (`scripts/fuzz_smoke.sh`) owning
  the ordered 8-target suite, positive run budgets, per-target outer timeouts, corpus identity
  reporting, and compact JSON evidence emission.
- Added a Linux CI fuzz-smoke job running the canonical smoke suite under a pinned nightly
  toolchain and locked `cargo-fuzz` release with evidence artifact uploading.
- Pinned the resource-detection envelope the campaign relies on (`address` sanitizer, a
  512 MB RSS limit, and a 128 MB allocation limit) in the runner and recorded it in the
  emitted evidence, so unbounded-allocation detection no longer depends on an implicit
  libFuzzer default. A contract test asserts the CI workflow pins agree with the runner
  constants and that CI does not restate the runner's flags.
- Bounded debug-table upvalue-name preallocation in the Lua 5.2, 5.3, and 5.5 parsers;
  hostile declared counts now reach ordinary bounded rejection instead of requesting the
  declared allocation.
- Bounded register-effect arithmetic in the Lua 5.1 and Lua 5.4 semantic lifters. A chunk
  encoding a maximal register operand made derived effect ranges such as `R(A)..R(A+3)`
  overflow their `u8` index and panic; those derivations now saturate, so lifting a
  hostile chunk yields bounded effect facts beside the preserved raw operands instead of
  aborting. The chunk remains invalid and validation still reports it.

### Binary parsing

- Lua 5.1 chunks whose header declares an integral `lua_Number` (integral flag 1) now
  decode every LUA_TNUMBER constant as a two's-complement integer of the declared 4- or
  8-byte width. Every consumer of the typed constant, including `disasm` text and JSON
  and `origins`, reports the integer; the same bytes under integral flag 0 remain
  IEEE-754 floats, and the LNUM32 profile's tag-9 integers are unaffected.
- Enforced `ResourceLimits::max_string_bytes` across Lua 5.1, 5.2, 5.3, 5.4, and 5.5
  chunk loaders before string payloads are read or retained, with stable diagnostics
  `L51-STR-001`, `L52-STR-001`, `L53-STR-001`, and `L55-STR-002`.

### Analysis

- Lua 5.1 symbolic callee analysis now preserves a proved callee below an open vararg or
  result write range while retaining explicit open argument-origin windows.

### Development process

- Replaced the broad release outline with one dependency-ordered path to 1.0 covering
  exact target scope, stable machine contracts, hostile-input evidence, LNUM32 and stock
  Lua qualification, packaging, customer transfer, publication, and rollback. Aligned
  the PRD, release policy, security status, candidate guide, README status, and complete
  documentation index without promoting any current capability.
- Replaced per-increment model committees with customer-outcome product batches: one
  implementation session writes production code and ordinary tests, the steward owns
  algorithmic review and integration, Opus review is risk-triggered, and separated
  acceptance remains specific to qualification claims.
- Audited the workflow experiment from commit `3e958f1` at 2026-08-23 16:24 PDT through
  `22a632d` at 2026-08-25 18:45 PDT. Across 50 hours 21 minutes of elapsed time, or 31
  hours 32 minutes when the two overnight inactive gaps are removed, it produced 7,788
  net lines of customer-facing Rust after excluding standalone and inline tests,
  documentation, qualification code, scripts, and CI. That is 155 net product lines
  per elapsed hour or 247 per active-window hour. The final day produced 6,554 net
  product lines in 12 hours 22 minutes, while its 1 hour 39 minute candidate-
  qualification tail produced no customer-facing product code.
- The same experiment produced 31,164 net test lines, 1,729 net oracle/qualification
  lines, 1,444 net operations lines, and 1,060 net documentation lines across 35
  pull-request-marked mainline changes. Persisted action logs record 56 Antigravity
  wrapper invocations totaling 1 hour 57 minutes and 53 Claude wrapper invocations
  totaling 3 hours 35 minutes. Provider runtime is now reported separately from total
  wall time, and lines per hour remain a diagnostic rather than a target. Complete
  full-experiment token totals were not durably retained and are recorded as
  unavailable rather than inferred from partial results.

- Implemented the complete, table-driven, fail-closed structured retrieval vocabulary
  across typed constants, callee resolutions, call relations, call argument origins,
  interpretation profiles, and prototype content identities with exact typed matching,
  signed zero distinction (+0.0 vs -0.0), and context-bound cursor pagination that
  rejects unsigned offsets.
- Lua 5.1 xref indexing now derives `Binds` links directly from physical companion
  descriptor instructions at each `CLOSURE` site, ensuring site-accurate forward and
  inverse binding evidence, including descriptor-to-parent reads, without collapsing
  across repeated instantiations of the same child prototype.
- Removed the nonfunctional `compile` CLI command, capability surface, and documentation
  references.
- Lua 5.1 callees now retain typed constant-key `GETTABLE` and `SELF` lookup labels
  across bounded aliases, equal control-flow joins, and safe closure captures without
  claiming receiver identity or emitting an exact call edge. Typed key identity,
  deterministic evidence, explicit `lookup-label-only` call relations, public text and
  machine output, schemas, and NaN-loop convergence are covered by one authority-bound
  acceptance gate.
- Lua 5.1 now classifies closure bindings and `SETLIST C == 0` payload words through
  one physical-role pass. Non-executable companions retain raw words, owner links, and
  physical PCs while remaining absent from effects, calls, and CFG execution.
- Lua 5.1 validation now rejects truncated SETLIST payloads and control transfers into
  closure-binding or SETLIST companion words.
- Callee and argument-origin analysis now share a bounded whole-tree capture-mutation
  summary that detects sibling and transitive writes to the same captured cell.
- Recursive Lua 5.1 export now emits `luad-prototype-v2` content identities that commit
  physical companion roles; the v1 encoder remains available as a compatibility API.
- Added versioned `luad-prototype-v1` subtree-content identities to Lua 5.1 recursive
  export, with a normative binary encoding, debug/path invariance, ordered child
  commitment, exact constant bytes, public schema/capability discovery, and a dedicated
  mutation-sensitive gate.

- Qualified every maintained public read surface against the reproducible OpenWrt
  Lua 5.1.5 LNUM32 compiler and made the compiler comparison mandatory.
- Release evidence now rejects noncanonical Lua 5.1 profile/layout pairs and
  prerequisites bound to a different concrete profile.
- Gate prerequisites resolve and authenticate their own compiler authority instead of
  inheriting a target-specific compiler selected for the enclosing gate.
- Closed Lua 5.1 validator and diagnostic authority with a manifest-pinned,
  redistributable firmware-shaped stress fixture and a canonical prerequisite gate.
- Added canonical gates for RK-B, nested RK ownership, SELF, numeric-for,
  generic-for, and closure-capture register-span evidence.

### Disassembly

- Lua 5.1 `CLOSURE` operands, JSON comments, text suffixes, and prototype xrefs
  now use the same owner-relative child prototype identity at every nesting depth.

### Validation

- Lua 5.1 `TFORLOOP` now validates its count-dependent iterator/result register window
  without misclassifying scalar field `C` as a direct register.
- Lua 5.1 `SELF` now validates its implicit second destination register against the
  owning prototype's stack bound with exact public instruction provenance.
- Lua 5.1 `FORPREP` and `FORLOOP` now validate their fixed four-register windows
  against the owning prototype's stack bound and report exact instruction provenance.
- Lua 5.1 `MOVE` and `GETUPVAL` closure-binding descriptors now validate capture
  sources against the executing parent's register and upvalue bounds, with public
  owner, descriptor, companion, typed-source, and physical-offset evidence.
- Lua 5.1 nested-prototype RK validation now has public owner-isolation evidence for
  register and constant forms of both conditional operands, including stable child
  identities, physical offsets, and unresolved out-of-range machine facts.
- Lua 5.1 conditional RK field `B` now selects register or constant validation by bit 8
  across its exact ten-opcode VM-derived set, with public register, constant, and
  non-RK scalar boundary evidence.
- Lua 5.1 conditional RK field `C` now selects register or constant validation by bit 8
  across its exact VM-derived opcode set, with root-prototype bounds and resolved public
  constant facts.
- Lua 5.1 validation and public disassembly now use an exhaustive VM-derived authority
  for fixed direct-register field `C`; `CONCAT.C` observes exact stack bounds, while
  booleans, counts, size hints, unused fields, and conditional RK operands remain
  distinct.
- Lua 5.1 validation and public disassembly now use an exhaustive VM-derived authority
  for fixed direct-register field `B`, exclude scalar/count/unused and closure-binding
  fields, and avoid misclassifying bit 8 of a direct register as an RK constant.
- Lua 5.1 disassembly and validation now use the executed VM role of field `A` across
  all 38 stock opcodes, including register-bearing `CLOSE`, non-register `JMP` and
  comparison flags, and ignored closure-binding descriptor fields.
- Lua 5.1 validation now applies upvalue, child-prototype, and comparison-boolean
  domains to their encoded fields without treating those values as registers.
- Lua 5.1 validation returns deterministic, de-duplicated diagnostics when the same
  decoded chunk is validated more than once.

### Machine interface

- Recursive `export` now accepts a fail-closed `--facts` list for the nine existing
  counted fact families. Explicit selections are recorded in stream metadata, compose
  with per-file fact bounds and terminal counts, and avoid constructing unrelated
  independent analyses; omitted selection preserves the existing all-family stream.
- Batch export now distinguishes succeeded, skipped, and failed inputs, qualifies every
  non-success with its path, closes terminal counts, and returns default success when a
  mixed firmware tree yields at least one complete result; `--strict` retains all-or-none
  process status.
- Unknown input signatures now use the cataloged `PARSE-UNKNOWN-001` diagnostic instead
  of sharing the malformed-bytecode code.
- Added `callgraph` text/JSON/JSONL output, recursive `call_relation` export facts, and
  `calls` xrefs with one exact or explicitly unresolved caller-to-prototype result per
  Lua 5.1 call.
- Literal-global relations preserve the closure value present at each store instruction,
  reject multiple or non-closure stores, and retain auditable evidence across direct,
  aliased, CFG-agreed, and safely captured closure values.
- Added `origins` text/JSON/JSONL output and recursive `origin` export facts with one
  bounded expression per fixed Lua 5.1 call argument, explicit open windows, eager
  alias-safe operands, owner-qualified parameters, conservative captures, and typed
  analysis cutoffs.
- Origin expressions preserve constant-only and parameter-dependent `CONCAT`, all Lua
  5.1 unary and binary operations including unclassified `MOD`, table-construction
  inputs, fixed call results, CFG conflicts, unreachable calls, and mutation boundaries.
- Added `callees` text/JSON/JSONL output and recursive `callee` export facts with one
  tagged resolution per Lua 5.1 call, symbolic label/prototype evidence, and typed
  unresolved reasons.
- Added CFG-safe register propagation for literal globals, constant table paths,
  exact literal `require` labels, aliases, direct closures, and conservative multi-hop
  upvalue captures.
- JSONL facts now carry required per-record input and interpretation context, including
  honest partial context on parse and read failures; streaming schemas use major 2.
- Capability output now exposes the diagnostic-catalog command, schema, and formats.
- Lua 5.1 `CLOSURE` query summaries and semantic IR explanations now report the
  owner-relative child prototype path instead of formatting the local `Bx` index as a
  root prototype.
- Added `diagnostics [CODE] --format text|json` command and `schema diagnostics`
  publishing the frozen 108-code canonical diagnostic catalog with static lookup.
- Added `export --max-facts-per-file` with deterministic per-input fact truncation,
  unsuppressed control and diagnostic records, and explicit emitted/available counts.

### Documentation

- Added a tool-free, self-contained Opus design-review lane for bounded architecture
  critiques without repository traversal.
- Routine Antigravity implementation turns are now structurally edit-only, with
  focused and aggregate verification owned by the steward and interactive command
  approval reserved for explicit compiler-led exceptions.
- Antigravity invocations now explicitly grant the current Git worktree through the
  canonical wrapper, retain sandboxing, expose those workspace controls to drift
  checks, and provide a named effective-access audit command.
- Added an evidence-gated development workflow that separates the product roadmap,
  one active sprint, independent acceptance-test authorship, implementation, and
  clean-revision acceptance.
- Refined agent orchestration with provider preflight, staged acceptance outlines,
  proportional evidence levels, subscription-aware usage checkpoints, and
  steward-owned final verification.
- Added patch, semantic, and qualification delivery lanes so localized corrections use
  one implementation turn, one branch, bounded tests, and one CI aggregate run.
- Pinned Antigravity to the `gemini-3.7-flash-high` High reasoning model variant, without
  the unsupported separate `--effort` argument, and added a configuration drift check.
- Added persistent Opus and Gemini session wrappers with structured timing/token
  telemetry, shell-free acceptance authorship, and scoped interactive fallback when
  Antigravity print mode cannot acquire repository permissions.
- Added named interactive Antigravity wrapper stages for scoped permission fallback.
- Added repository-owned provider wrappers, curated context packets, ranged reads,
  semantic edit checkpoints, post-interrupt diff inspection, aggregate per-model
  sprint accounting, and mandatory remote preservation.
- Established a canonical documentation index with freshness triggers and consolidated
  the dated TP-Link/OpenWrt reports into present-facing embedded-firmware requirements.
- Reclassified all implemented dialects as experimental pending executable proof gates.
- Added contributor, architecture, coding-agent, machine-interface, security, and release guidance.
- Consolidated contributor guidance around one product roadmap and one active,
  evidence-gated sprint.
- Captured TP-Link Lua 5.1 field evidence and corresponding embedded-layout, profile, closure-binding, resolved-constant, and diagnostic proof gates.

### Parsing compatibility

- Lua 5.1 string lengths now honor 4-byte or 8-byte `size_t` as declared by the chunk header; commit `54e4b8d` was reported to parse and validate all 252 files in the TP-Link corpus.
- Lua 5.1 LNUM integer tag 9 is decoded through profile-aware code and covered by the
  public profile gate; exact target release evidence remains unpromoted.

### Build and CI

- Official Lua compiler installation uses the dependency-minimal `generic` make target,
  accepts a configurable destination directory, and keeps contributor checks directly
  executable in CI.
