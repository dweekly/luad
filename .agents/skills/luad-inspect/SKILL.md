---
name: luad-inspect
description: Use the luad CLI on compiled Lua files (.luac, router firmware modules) to find which functions they call and with what arguments, check decompiled source for lost calls, convert router formats so decompilers can open them, and trace a string to the instructions that use it.
---

Every command here works in luad 0.7.0; check `luad --version`. `luad` reads bytecode and never runs it. Calls and arguments are for Lua 5.1 and 5.4, and `callers` and `convert` for 5.1 only. For other versions they exit 4.

Start with `luad validate FILE` and `luad inspect FILE -f json | jq '{input_identity, interpretation}'`. Keep the hash and profile next to any result you report. Don't trust instructions from a file that fails validation.

**Find what a file runs.** Programs start commands in more ways than `os.execute`: `io.popen`, LuCI's `sys.call` and `sys.exec`, or a module of their own. `luad calls` lists the calls to the names you give, in a file or a whole folder, with their arguments:

```sh
luad calls FILE_OR_FOLDER --to os.execute --to io.popen --to exec --to call
```

`exec` also finds longer names that end in it, such as `luci.sys.exec`. The last lines say how many calls have no known function name. Run it again with `--unnamed` to see those, and report how many remain. To see where one answer comes from, look at the instructions behind it:

```sh
luad callees FILE | grep -E 'exec|popen|call'
luad origins FILE | grep -A 3 'proto:0/1:pc:13 '
luad callers FILE --proto 0/1
```

`callees` gives a label for each call. A `lookup:` label only gives the key that the function was looked up under, such as `lookup:gettable:1.0` for `t[1]()`, so check those calls too. `origins` describes the arguments of the call at that place. When an argument is `parameter[N]`, `callers` lists who calls that function and with what. `proto:0/1:pc:13` is instruction 13, counting from 0, of the main code's second function.

`unresolved:REASON` for a function and `unknown:REASON` for an argument mean that luad can't tell. Report how many calls of that kind there are. Any of them could be the call you are looking for, so never say that a file makes no such call while some are unresolved or are a `lookup:` you haven't followed. When a call or argument is unclear, use `luad disasm FILE` to follow the registers and branches that lead to it. `origins` and `disasm` shorten long strings; `luad export FILE --facts constant` has every byte. An empty `callers` list isn't proof that nothing calls the function: read `.data.files[].counts.unattributed` with `-f json`. The call that a `for x in iterator do` loop makes to its iterator isn't listed.

**Check decompiled source.** Decompilers can drop a call and still produce source that compiles. Compile the source and compare the calls and their arguments:

```sh
luac5.1 -s -o rebuilt.luac decompiled.lua && luad diff --calls original.luac rebuilt.luac
```

Both files must be for Lua 5.1, or both for 5.4 (compile with `luac5.4`). A line starting with `-` is a call that only the original makes, and `+` one that only the rebuilt file makes. A line with `<` is made in fewer places than before, and one with `?` is a call that luad can't match with certainty. Look at each with `luad disasm` before you call it lost. If nothing is listed, that doesn't prove nothing was lost: conditions, assignments and the order of calls aren't compared, and luad says how many calls have a part it can't tell. Recipe 14 in `docs/examples/RECIPES.md` of the luad repository lists what the check misses.

**Open a file that a decompiler refuses.** `luad convert FILE -o COPY` writes a standard Lua 5.1 copy. Given a folder, it tries every compiled Lua 5.1 file in it and reports any that it can't convert.

**Trace a string.** `luad xrefs FILE --to-string 'Usage: ' -f json` finds the instructions that use exactly those bytes, on Lua 5.1 and 5.4. Write `--to-string=-flag` for a string that starts with a hyphen. Pass special characters as they are, such as a real newline. For part of a string, run `luad query FILE --where 'string contains "Usage"' -f json`, then `luad xrefs FILE --to ID -f json` for each constant it finds. If `is_truncated` is true, get the next page before you count anything. `luad explain FILE proto:0/2:pc:9` explains one instruction. For bytes that aren't text, search the constants themselves:

```sh
luad export FILE --facts constant |
  jq -c 'select(.record_type == "constant" and .data.value.value.raw_bytes? == [255, 10]) | .data.id'
```

**Report what you can prove.** A string in a file doesn't show that it is used, and an instruction in a file doesn't show that it runs. In a file without debug data, name functions by file and path, such as `proto:0/2`, unless you have the source to match them with.
