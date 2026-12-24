# TP-Link Archer opcode profile

Status: experimental profile reference.

Fresh as of: 2026-12-24.

Revalidate or delete when: the profile changes, TP-Link publishes Lua source with a
different opcode order, or the profile is retired.

## What it is

Some TP-Link Archer firmware compiles Lua with a modified Lua 5.1. The file layout is
OpenWrt's LNUM32 layout, header included, but 37 of the 38 opcodes have different numbers.
Only `VARARG` keeps its standard number. Operand layouts and meanings are unchanged.

`luad` reads these files without any option:

```console
luad disasm FILE
```

The header can't tell the two orders apart, so `luad` checks the instructions. A file that
is invalid as `lua5.1-lnum32` but valid in this order is read as `lua5.1-lnum32-tplink`, and
the output marks that choice as `inferred`. No file can be valid in both, because every
function must end in RETURN and the two orders give RETURN different numbers. To choose
yourself, use `--dialect lua5.1-lnum32-tplink` or `--dialect lua5.1-lnum32`.

Inference shows that a file fits this order, not who compiled it. A small file with some
third numbering, or a small standard file whose final RETURN is damaged, can fit by chance.

## Published authority

TP-Link publishes the modified Lua source, compiler included. The archives below contain
the same `lopcodes.h` and `lopcodes.c`. They were read as text; nothing in them was built
or run.

| Model | Archive under `https://static.tp-link.com/upload/gpl-code/` | Archive SHA-256 |
|---|---|---|
| Archer AX55 V1 | `2022/202208/20220829/GPL_AX55v1.tar.gz` | `023fa1bc173c55ac03f5aa64fbc4adc48b8cf232139d627d5b79ddef49e488ef` |
| Archer AX50 V1 | `2022/202211/20221107/ax50v1_GPL_3.tar.gz` | `8858fcb08c10051b698c672112af82faf406983bc6cfc846b5ff23c09b0ce88b` |
| Archer C7 V5 | `2024/202404/20240412/Archer_C7_V5.tar.bz2` | `561f6e38a97c62bdd6314ba37251ed7026b61caf2f5fe7186d7ad6354de43dea` |
| Archer AX21 V5 | `2025/202508/20250807/GPL_AX21v5.tar.gz` | `3281fd2e50ed5c124d56d8ba0186c35fc888cfad8a474d5dc8f109287e7de727` |
| Archer AX1800 V5 | `2025/202510/20251021/GPL_AX1800v5.tar.gz` | `ec183214b2f50e9e030874b5981c68f391f8e5135923b78aef0b5f1fac667961` |

In each archive the files are under `ibase/lua/src/src/`:

- `lopcodes.h`: `12c8c9e289455697808f7c925b1578f50dce8ba0bbb0666b8ee8d26d7445d59d`
- `lopcodes.c`: `4e6abd24219d707a50eb11bfb7c01cffe046b823d8b78bd2b40218a49d6f8119`

The archives also hold an unrelated copy of Lua in standard order under
`xtables-addons`. TP-Link's `lundump.c`, `ldump.c`, constant tags and `lcode.c` match
OpenWrt's patched Lua 5.1.4, so nothing else about reading a chunk changes.

## Encoded order

Numbers 0 to 37 as TP-Link's compiler writes them:

```text
 0 GETTABLE   1 GETGLOBAL  2 SETGLOBAL  3 SETUPVAL   4 SETTABLE   5 NEWTABLE
 6 SELF       7 LOADNIL    8 LOADK      9 LOADBOOL  10 GETUPVAL  11 LT
12 LE        13 EQ        14 DIV       15 MUL       16 SUB       17 ADD
18 MOD       19 POW       20 UNM       21 NOT       22 LEN       23 CONCAT
24 JMP       25 TEST      26 TESTSET   27 MOVE      28 FORLOOP   29 FORPREP
30 TFORLOOP  31 SETLIST   32 CLOSE     33 CLOSURE   34 CALL      35 RETURN
36 TAILCALL  37 VARARG
```

## What the output says

- `raw_word`, `raw_hex` and `opcode_num` keep the values stored in the file. Mnemonics,
  operands and analysis use the standard meaning. Chunk JSON adds `standard_opcode` to
  each instruction word.
- `interpretation.profile_version_or_hash` is the SHA-256 of the 38-byte mapping, from
  encoded number to standard number.
- Prototype identities match those of the same code compiled with standard numbers,
  because identities use mnemonics rather than stored words.
- `diff --dialect` applies to both files, so it compares two Archer files. To compare an
  Archer file with a standard build of the same code, compare prototype identities.

## Evidence and limits

`crates/luad-oracle/tests/test_tplink_archer_profile_lua51.rs` rewrites committed
OpenWrt chunks with this order and requires the same facts as the unmodified chunks. No
TP-Link file is included in this repository.

On 2026-12-24 the profile was run on 757 compiled files from public Archer AX55 V1, AX50 V1,
C7 V5 and A7 V5 firmware images. All 757 validate. `luad` agrees with OpenWrt's `luac` on
710,635 instructions and 180,738 constants. Because that `luac` can't read this order, it
was given copies mapped back to standard numbers, so the comparison covers `luad`'s decoding
and not the order itself. The order comes from TP-Link's source, and a wrong one would be
expected to fail validation on many of the files. With `--dialect
lua5.1-lnum32`, all 757 fail and name this profile. Without any option, all 757 are read as this
profile, with the same facts.

AX21 and AX1800 are confirmed from source only. Validation can't detect a file whose
numbering differs only between opcodes that take the same operands, such as `ADD` and
`SUB`.
