# Usage

## Compare two binaries

Give the earlier binary first, then the later one:

<!-- output: fixtures/build/O2/firmware.o fixtures/build/O2/firmware_v2.o -->
```console
$ hereticus fw-v1.elf fw-v2.elf
╭──────────────┬─────────┬───────┬─────────┬──────────────────────────────────────────┬────────────╮
│ FUNCTION     │ CHANGE  │ SCORE │ +/-/~   │ TOUCHED                                  │ MATCHED BY │
├──────────────┼─────────┼───────┼─────────┼──────────────────────────────────────────┼────────────┤
│ dispatch     │ changed │  0.62 │ 21/11/5 │ 4 branch, 1 call, 6 jump, 6 mem, 1 const │ same name  │
│ check_header │ changed │  0.31 │ 8/1/0   │ 1 branch, 1 call, 1 mem                  │ same name  │
│ handle       │ changed │  0.82 │ 8/4/2   │ 1 branch, 1 call, 1 jump, 1 mem, 1 const │ same name  │
╰──────────────┴─────────┴───────┴─────────┴──────────────────────────────────────────┴────────────╯

5 matched (1 unchanged, 4 changed), 0 gone, 0 new
1 changed only a constant, hidden. Use --show-retouched to list them.
```
<!-- end output -->

The report lists only the functions that changed, the most added code
first. `--all` lists every function.

## Read the report

| Column | What it shows |
|--------|---------------|
| `FUNCTION` | The name of the function. A stripped function is `sub_<address>`, and `a -> b` gives its address in each binary. |
| `CHANGE` | The kind of change. See the table below. |
| `SCORE` | How alike the two functions are, from 0.00 to 1.00. See [The similarity score](./methods.md#the-similarity-score). |
| `+/-/~` | The instructions that the edit added, removed and rewrote. |
| `TOUCHED` | The kind of code that the edit changed. See the list below. |
| `MATCHED BY` | Why the two functions are a pair. See [Pairing functions](./methods.md#pairing-functions). |

The `CHANGE` column has these words:

| Word | The pair | Shown |
|------|----------|-------|
| `changed` | Has different instructions | Yes |
| `reordered` | Has the same instructions in a different order | Yes |
| `changed unread` | Differs in bytes that the decoder cannot read | Yes |
| `changed values` | Has the same instructions, with other constants or texts | Only with `--show-retouched`, or where a text changed |
| `changed data` | Looks like data, not code, and its bytes differ | Only with `--show-data` |
| `same` | Has no change that a reader would see | Only with `--all` |

A fix can change only a format string, as `"%s"` to `"%.*s"`. Thus a row
of `changed values` stays visible where a text changed.

The `TOUCHED` column counts the edits of each kind:

- `branch`: a conditional branch.
- `call`: a call.
- `callee`: a call that stayed in place, but now goes to a different
  function, as `strcpy` to `strlcpy`.
- `jump`: a jump that is not a call.
- `mem`: a load or a store.
- `const`: a constant that changed.
- `text`: a text that the code points to, and that changed. A text starts
  after a NUL or at the start of read-only data, and holds two or more
  printable bytes. A text of fewer than four bytes counts only if another text
  follows it, as in the pool that a compiler packs strings into. Alone, it can
  be a pointer or a number by chance.
- `unread`: bytes that the decoder cannot read.

Plain data instructions are left out, because they are the bulk of any rewrite
and name nothing to act on. The column does not repeat the `CHANGE` word
beside it. A row of `changed values` thus shows a dash and not `1 const`.

## Gone and new functions

A function with no pair is listed after the table as `gone` or `new`. It names
its closest candidate on the other side, with the score, where the score is
`--near-miss` or more. It also names the unpaired function that sits in the
same place, between the same two pairs. A fix can rewrite a function so much
that no score pairs it, or split it in two; its place still shows where it
went. Zlib built for ARM at `-O1` and then `-O2`, stripped:

<!-- output: --ignore-names fixtures/build/backports/zlib-before/arm-O1/lib-stripped.so fixtures/build/backports/zlib-after/arm-O2/lib-stripped.so -->
```text
inflateInit_: gone, same place as inflateInit_
inflate_table: gone, closest inflate_table at 0.57, same place as inflate_table
```
<!-- end output -->

A place is a hint and not a pair: over the backports,
62.7%<!-- from cross_build: all / right% --> of them are right.

## Look inside a function

`--diff <FUNCTION>` shows the diff of one function, and `--diff-all` shows
the diff of each changed function. `--view il` shows each instruction as
an IL statement that reads the same on each architecture, indented by the
jumps it is in. At the left, a line goes from each jump, marked `<`, to
its target, marked `>`, as in the terminal interface. A jump that a
change added or removed takes the color of the change. The IL view
shows no padding, as `nop`, and prints a block of code that moved in
gray. A stripped function has the name that the report gives it, as
`sub_7630`. `--view hil` shows the high IL: the IL statements, with each
call on one line with its arguments and its result, as
`ret = strcmp(arg2, &"expect")`. It also names the registers and the
stack by their roles, and it shows no line that only keeps the frame.
See [The diff of one function](./examples.md#the-diff-of-one-function)
and [The high IL](./methods.md#the-high-il).

## Terminal interface

`--tui` lets you browse the report, and open the diff of each function,
in the terminal. There you can mark functions and save the comparison as a
project, which `--open` opens again with no second match. `--save` makes a
project from the command line. See
[Terminal interface](./tui.md) and
[Marks and projects](./tui.md#marks-and-projects).

## Stripped binaries

A stripped binary needs no option. Where a binary has no symbols,
`hereticus` finds its functions from the code, and pairs them from the
code. A shared library keeps the names of the functions that it exports,
so those keep their names.

`--ignore-names` pairs from the code alone, also where both binaries have
symbols. Use it to see how a stripped build will pair.

## Raw images and firmware

A flash dump or a kernel image has no ELF header. Give `--raw`, the
architecture with `--arch`, and the address the image loads at with
`--base`:

```console
$ hereticus --raw --arch mips32 --base 0x80000000 v1.bin v2.bin
```

### Find the base

`--find-base` finds where a raw image loads, on every architecture. It
lists the bases with the most evidence, and gives the base where one
stands out:

<!-- output: --find-base --raw --arch arm32 fixtures/build/openwrt/arm-a385dbap-kernel-22.03.2.bin -->
```console
$ hereticus --find-base --raw --arch arm32 fixtures/build/openwrt/arm-a385dbap-kernel-22.03.2.bin
╭────────────┬─────────┬───────────┬───────────┬──────────╮
│ BASE       │ STRINGS │ FUNCTIONS │ BY CHANCE │ EVIDENCE │
├────────────┼─────────┼───────────┼───────────┼──────────┤
│ 0xc0008000 │   13231 │     10001 │      2286 │    20946 │
│ 0xe2751000 │    1572 │       483 │      1923 │      132 │
... 6 lines
╰────────────┴─────────┴───────────┴───────────┴──────────╯

The image loads at 0xc0008000. Give --base 0xc0008000 or --base auto.
```
<!-- end output -->

`--base auto` takes that base, for each image, and says which it took:

<!-- output: --functions --raw --arch mips32 --base auto fixtures/build/openwrt/mipsel-mt300nv2-kernel-22.03.2.bin -->
```console
$ hereticus --functions --raw --arch mips32 --base auto fixtures/build/openwrt/mipsel-mt300nv2-kernel-22.03.2.bin
hereticus: fixtures/build/openwrt/mipsel-mt300nv2-kernel-22.03.2.bin loads at 0x80000000, as the words that point into it show
...
```
<!-- end output -->

Without `--base`, `hereticus` stops, and names the base where one stands
out:

<!-- output: --functions --raw --arch mips32 fixtures/build/openwrt/mipsel-mt300nv2-kernel-22.03.2.bin -->
```console
$ hereticus --functions --raw --arch mips32 kernel.bin
hereticus: --raw needs --base, because a raw image does not say where it loads. The words that point into it show that it loads at --base 0x80000000, which --base auto takes
```
<!-- end output -->

An image holds the full addresses of its own strings and functions. They are
in tables of handlers, in the literal pools of ARM, and in the immediates of
x86. At the right base, many of these words point at the start of a string or
of a function. At any other base, few do. Each row gives these hits, and the
hits of the bases a few bytes off, which show what chance gives. The evidence
is the hits above chance. On MIPS, the calls also show the base, because a
`jal` holds its target.

`hereticus` gives no base where none has more than twice the evidence of
the next. These cases cause it:

- **Small position-independent code**, as the decompressor before a
  kernel, holds too few full addresses.
- **Halves of addresses** in an instruction, as MIPS `addiu a0, a0,
  %lo(text)`, point at text from a base just below the opcode. The
  column `EVIDENCE` shows `halves` there, and the row counts for nothing.

The test reads 66<!-- from find_base.rs: images --> images of thirteen
architectures with a known base. `hereticus` gives the right base for
52<!-- from find_base.rs: right --> and a wrong base for
0<!-- from find_base.rs: wrong -->. It gives no base for the other
14<!-- from find_base.rs: none -->, which are all position-independent stubs.
rbasefind, which tries each base on a page, gives a base for every image, the
stubs too. `RESEARCH.md`, entry 20, compares the two.
See [The load address of a raw image](./methods.md#the-load-address-of-a-raw-image).

> [!WARNING]
> A wrong base does not fail: it gives a report against the wrong
> addresses, with no other sign. Where no base stands out, look for it in
> these places, then give it with `--base`.

- **The vector table** of a Cortex-M image, at its start. The second word
  is the address of the reset handler, which is in the image. The base is
  usually that address rounded down to the start of the flash, as
  `0x08000000` on an STM32.
- **The boot log**, where the bootloader often prints the address that it
  loads the image at.
- **The memory map** in the datasheet of the chip.

### Linux kernels

A Linux kernel holds names of its own functions, and `hereticus` reads them
from a raw image and from a stripped ELF. The report, `--diff` and
`--functions` then show `kfree` in place of `sub_801a253c`.

- kallsyms names each function, for the stack traces of the kernel. A
  kernel built with `CONFIG_KALLSYMS` has it.
- The table of exported symbols names each function that a module can call.
  It is read where the kernel has no kallsyms, as the kernels of OpenWrt,
  and names about a third of the functions there. It holds variables too, so
  a region of data can take the name of a variable.
- The syscall tables name the handler of each syscall, as `sys_openat`. They
  are read where the kernel has no kallsyms. The names are those of
  Linux 7.3, so `sys_futex` of an old 32-bit kernel shows as
  `sys_futex_time32`. The handlers that only 32-bit programs of a 64-bit
  kernel reach start with `compat_`.

On nine OpenWrt kernels,
3256<!-- from truth_syscall_tables.rs: as_the_symbols --> of the
3260<!-- from truth_syscall_tables.rs: handlers --> handler names are those of
the symbols. The other four are close, as `sys_personality` for
`sys_arm64_personality`.

The kernel must be decompressed: see `--unpack` below. `--base auto` takes the
base from these tables. A recent x86-64 or AArch64 kernel can store only
distances in them, which show no base, so give `--base` where `auto` stops.
Without KASLR, x86-64 links the kernel at `0xffffffff81000000`.

### Check the base

`hereticus` checks each base that you give, and warns where the image
shows a better one, by the same evidence as `--find-base`:

<!-- output: --functions --raw --arch mips32 --base 0x80001000 fixtures/build/openwrt/mipsel-mt300nv2-kernel-22.03.2.bin -->
```console
$ hereticus --functions --raw --arch mips32 --base 0x80001000 fixtures/build/openwrt/mipsel-mt300nv2-kernel-22.03.2.bin
hereticus: fixtures/build/openwrt/mipsel-mt300nv2-kernel-22.03.2.bin may not load at 0x80001000: words point at 833 strings and functions at this base, but at 16245 at 0x80000000
...
```
<!-- end output -->

Small position-independent code holds no full addresses, so `hereticus`
cannot check its base, and does not warn.

A firmware image holds the kernel compressed, often after a small
decompressor. `--unpack kernel` takes out the kernel, and `--unpack stub`
takes out the decompressor. A uImage gives the address its kernel loads
at, and an lzma-loader gives the address of its stub. There, `--base` is
not needed. For the other containers, give `--base`:

```console
$ hereticus --raw --arch mips32-be --unpack kernel uImage-v1.bin uImage-v2.bin
$ hereticus --raw --arch arm32 --base 0x80208000 --unpack stub zImage-v1 zImage-v2
```

## Universal Mach-O binaries

A universal binary of macOS holds the code of more than one architecture,
each in a slice. `hereticus` reads the AArch64 slice, or the x86-64 slice
where there is no other. To compare the x86-64 slices of two files that hold
both, give `--slice x86-64`:

```console
$ hereticus --slice x86-64 before.dylib after.dylib
```

A file that is not universal is read whole, so `--slice x86-64` also
compares an Intel-only release with a later universal one.

## Libraries in the dyld shared cache

macOS and iOS keep most of their libraries in one cache, and not as files.
`--list-images` lists the libraries of a cache, and `--image` reads one:

```console
$ hereticus --list-images 15.3/dyld_shared_cache_arm64e
$ hereticus --image ImageIO 15.3/dyld_shared_cache_arm64e 15.3.1/dyld_shared_cache_arm64e
```

Give the main file of each cache, and keep its other files beside it, as
`dyld_shared_cache_arm64e.1`. The library is its path in the cache, or the
last part of the path. Where two libraries end in the same name,
`hereticus` stops and lists their paths. `--functions`, `--at`, `--xrefs`,
`--xrefs-from`, `--callees` and `--reaches` take `--image` too.

A cache comes from the system image in an IPSW. `ipsw` takes it out, and so
does `7z` where the image is not encrypted.

The `.symbols` file holds the names of the local functions. Without it,
`hereticus` says so and reads the rest, and a local function is
`sub_<address>`. A call to another library has the name of the function
that it reaches, also where the builder of the cache removed the stub.

## Output formats

`--format` changes how the report prints:

- `text`: the table above, for a person. The default.
- `markdown`: the same table in Markdown, to paste into a document or an
  issue.
- `compact`: one line for each pair, with tabs between the columns and no
  header, for `grep`, `cut` and `awk`.
- `json`: one JSON object, for another tool.
- `html`: one HTML page, to open in a browser or send to a person. It
  holds the table, then the diff of each listed function side by side,
  with the lines of its jumps. A button at the top shows the diffs as
  assembly, as IL or as high IL. `--view` sets which one shows first.

The columns of `compact` are the change, the name before, the name after,
the score, and the counts of added, removed and rewritten instructions:

<!-- output: --format compact fixtures/build/O2/firmware.o fixtures/build/O2/firmware_v2.o -->
```console
$ hereticus --format compact fw-v1.elf fw-v2.elf
changed	dispatch	dispatch	0.62	21	11	5
changed	check_header	check_header	0.31	8	1	0
changed	handle	handle	0.82	8	4	2
```
<!-- end output -->

A gone or new function prints as `gone` or `new`, with its closest
candidate and its score in the same columns.

The JSON object holds `pairs`, `gone`, `new` and `totals`. Each address is
a number, so a tool can compare it:

<!-- output: --format json fixtures/build/O2/basic.o fixtures/build/O2/basic_v2.o -->
```console
$ hereticus --format json basic-v1.elf basic-v2.elf
{"pairs":[{"before":{"name":"array_max","address":144},"after":{"name":"array_min","address":144},"change":"changed","score":0.8378,"added":0,"removed":0,"edited":3,"touched":{"other":3},"features":[],"matched_by":"similar"}],"gone":[],"new":[],"totals":{"matched":8,"unchanged":4,"changed":4,"gone":0,"new":0}}
```
<!-- end output -->

The HTML page below compares `modbusgwd` of Teltonika RUTOS 7.24 and
7.24.3, from [CVE-2026-18368](./real-life-examples/cve-2026-18368.md). It
opens on the diff of the fix, `sub_404494`, on row 3<!-- from truth_cves: CVE-2026-18368 modbusgwd MIPS32 / rank -->. Open the
[page alone](./reports/cve-2026-18368.html#diff-2) to read it at full
width.

```console
$ hereticus --format html --view hil 7.24/modbusgwd 7.24.3/modbusgwd > report.html
```

<iframe src="./reports/cve-2026-18368.html#diff-2" title="The HTML report of CVE-2026-18368" class="report"></iframe>

## Use with a coding agent

A coding agent can find a fix with four commands. Each one prints little,
and gives the name that the next one takes:

```console
$ hereticus --format markdown before.bin after.bin | head -20       # the most likely fixes
$ hereticus --view hil --diff sub_7630 before.bin after.bin         # what one function changed
$ hereticus --view hil --diff-all before.bin after.bin | grep -E '^sub_|[-+] .*PATH'  # find a text
$ hereticus --functions --format json before.bin                     # each function, for a script
```

Use `--format markdown` where the agent needs the `TOUCHED` and
`MATCHED BY` columns, and `--format compact` where it needs only the
names, the scores and the counts. `compact` is the shortest. The text
table is the longest, because it draws a box around each cell.

To teach an agent the tool, give it the skill in
[`skills/hereticus`](https://github.com/wc0x2b/hereticus/tree/master/skills/hereticus).
The skill is one `SKILL.md` file in the open Agent Skills format. Each
[release](https://github.com/wc0x2b/hereticus/releases) holds it in the
archive of the binary, as `skills/hereticus`. Copy that folder into the
skills folder of your agent. A test checks each flag and value of the
skill against `hereticus --help`, so the skill agrees with the release. The skill tells the agent
which tasks need `hereticus`, and which flags to use for each.

For an agent that does not read skills, put this in its instructions file,
as `AGENTS.md`:

```markdown
## Binary diffing with hereticus

To find what changed between two builds of a binary, use `hereticus`:

- `hereticus --format markdown OLD NEW | head -20` lists the changed
  functions, the most likely fix first.
- `hereticus --view hil --diff NAME OLD NEW` shows the diff of one function.
  Use the name the report gives, as `sub_7630`.
- `hereticus --view hil --diff-all OLD NEW | grep TEXT` finds the function
  that uses a text an advisory names.
- For a raw image, add `--raw --arch ARCH --base ADDRESS`. Without
  `--base`, the error gives the base the code shows; check it before you
  use it.
- Exit status 2 means an input could not be read.
```

## Exit status

| Status | When |
|--------|------|
| 0 | Nothing changed, or something changed and `--exit-code` is not given |
| 1 | Something changed, and `--exit-code` is given |
| 2 | An input could not be read |

`--exit-code` lets a CI job fail when a build changed:

```console
$ hereticus --exit-code release.elf candidate.elf || echo "the code changed"
```

## Listing functions

`--functions` reads one binary, lists the functions it finds, and compares
nothing. Each row gives the address, the size in bytes, the instruction set,
and whether the function holds code or data. `--raw`, `--base`, `--arch` and
`--unpack` read the binary as they do for a comparison.

<!-- output: --functions fixtures/build/O2/basic.o -->
```console
╭─────────┬──────┬───────┬───────┬─────────────────╮
│ ADDRESS │ SIZE │ ISA   │ HOLDS │ FUNCTION        │
├─────────┼──────┼───────┼───────┼─────────────────┤
│ 0x0     │    8 │ arm32 │ code  │ add             │
│ 0x8     │   12 │ arm32 │ code  │ mul_by_constant │
│ 0x14    │   40 │ arm32 │ code  │ sum_to          │
│ 0x3c    │   40 │ arm32 │ code  │ classify        │
│ 0x64    │   28 │ arm32 │ code  │ switch_dense    │
│ 0x80    │   16 │ arm32 │ code  │ call_chain      │
│ 0x90    │  144 │ arm32 │ code  │ array_max       │
│ 0x120   │  144 │ arm32 │ code  │ factorial       │
╰─────────┴──────┴───────┴───────┴─────────────────╯
```
<!-- end output -->

`--format json` gives the same list to another tool, as a Ghidra script that
makes a function at each address Ghidra missed. Each address is the one the
binary is linked at. A tool that loads the binary at another base must move
each address by the difference.

## Show the code at an address

`--at <PLACE>` reads one binary and shows its code from an address on.
`--view` chooses assembly, IL or high IL, as it does for a diff. The place
is an address, as `--functions` lists them, or the name of a function. For
an offset in a raw file, give `--raw --base 0`.

<!-- output: --at 0xec --view hil fixtures/build/O2/basic.o -->
```console
$ hereticus --at 0xec --view hil basic.o
0xec array_max+0x5c (arm32)
   0xec      r0 = arg1 + (r3 lsl 2)
   0xf0      r1 = arg2 - r3
   0xf4        r3 = load.32 [r0]; r0 = r0 + 0x4
   0xf8        flags = compare(r3, r2)
   0xfc        if (gt) r2 = r3
  0x100        r1 = r1 - 1
  0x104      if (r1 != 0) goto $-0x10
  0x10c      r0 = r2
  0x110      return
  0x114  r2 = 0
  0x118  r0 = r2
  0x11c  return
```
<!-- end output -->

An address in the middle of a function shows the rest of that function.
The whole function is lifted first, so the high IL knows what the code
before the address left in each register.

An address that no function holds shows code to the first return, to the next
function or for 1024 bytes, whichever is first. This code is read as if a
function started there. The high IL can thus show a register as an argument
where earlier code set it. `--length <BYTES>` shows that many bytes instead,
and can go past the end of a function.

ARM and MIPS cores run two instruction sets. The code is read in the set of
the function that holds it, or of the function before it. `--set compact`
reads it as Thumb-2 or MIPS16e, as an odd address does, and `--set full` as
A32 or MIPS32.

In an unlinked object, each section starts at zero, so one address can be in
several functions. `--at` then stops and lists their names.

`--format compact` prints the address and the text of each line with a tab
between them, and `--format json` gives the lines to another tool.

## Listing references

`--xrefs <ADDRESS|FUNCTION>` reads one binary and lists each place that
refers to an address. Give an address, as `0x1040`, the name of a function,
or `sub_1040` for a function with no name. `--raw`, `--base`, `--arch` and
`--unpack` read the binary as they do for a comparison.

<!-- output: --xrefs luaB_next fixtures/build/backports/lua-before/aarch64-O2/lib.so -->
```console
$ hereticus --xrefs luaB_next fixtures/build/backports/lua-before/aarch64-O2/lib.so
2 references to luaB_next (0x22624)
╭─────────┬─────────┬──────────────╮
│ FROM    │ KIND    │ FUNCTION     │
├─────────┼─────────┼──────────────┤
│ 0x22438 │ address │ luaopen_base │
│ 0x4d948 │ pointer │ -            │
╰─────────┴─────────┴──────────────╯
```
<!-- end output -->

A row gives the address of the instruction or of the word of data, and the
kind of the reference. It also gives the function that holds the reference, or
`-` if none does:

| Kind | What it is |
|------|------------|
| `call` | A call of the address, direct or through a stub or a slot of the global offset table |
| `jump` | A jump that is always taken, as a tail call, or a jump through a table with a case there |
| `branch` | A jump on a condition |
| `address` | Code that forms the address, reads or writes there, or loads it from a literal pool or a word of data |
| `pointer` | A word of data that holds the address |

A reference is to the given address, and not to the function around it. A
branch into the middle of a function is thus no reference to its name.
`--format json` and `--format compact` give the list to another tool.

A raw image takes the same option, with its base. To find the code of a
kernel that uses a table, give the address of the table:
`hereticus --xrefs 0xc091d0b0 --raw --arch arm32 --base 0xc0008000 kernel.bin`.
An AArch64 kernel that can load anywhere keeps the addresses that its code
loads in a table of relocations, which `hereticus` reads from the image. The
base must be the address that the kernel was linked at.

- Code that computes an address in a way that `hereticus` does not follow
  gives no reference. A call through a pointer in a structure is one.
- In an ARM library that loads at 0, a number equal to the address can show
  as an `address`.
- The name of a function in big-endian 64-bit PowerPC code that uses ELFv1
  gives its calls and the `pointer` in its descriptor. To find the code that
  passes the function to another, give the address of the descriptor.
- An unlinked object, as a `.o` file or a kernel module, gives the
  references from its code to its code. Its data has no address yet. Where
  two code sections start at the same address, `hereticus` stops with an
  error.

## Listing the calls of a function

`--callees <ADDRESS|FUNCTION>` reads one binary and lists the calls that one
function makes. Give its name, `sub_1040` for a function with no name, or an
address in it. `--xrefs` goes the other way, and lists the callers of a
function.

<!-- output: --callees luaL_checkoption fixtures/build/backports/lua-before/aarch64-O2/lib.so -->
```console
$ hereticus --callees luaL_checkoption fixtures/build/backports/lua-before/aarch64-O2/lib.so
5 calls from luaL_checkoption (0x20e90)
╭─────────┬──────┬─────────┬───────────────────╮
│ FROM    │ KIND │ TO      │ FUNCTION          │
├─────────┼──────┼─────────┼───────────────────┤
│ 0x20ec0 │ call │ 0x1d934 │ lua_type          │
│ 0x20ed8 │ call │ 0x20fc8 │ luaL_checklstring │
│ 0x20ef0 │ call │ -       │ strcmp            │
│ 0x20f14 │ call │ 0x1f094 │ lua_pushfstring   │
│ 0x20f34 │ jump │ 0x20bdc │ luaL_argerror     │
╰─────────┴──────┴─────────┴───────────────────╯
```
<!-- end output -->

Each row is one call, so a function that is called two times has two rows. A
`jump` or a `branch` is a tail call, always taken or on a condition. `TO` is
`-` for a function of another library, which has only a name here. `FUNCTION`
is `-` for code that is in no function, as a ROM routine that firmware calls.
`--format json` and `--format compact` give the list to another tool.

- A call through a pointer is not listed where the code does not show what the
  pointer holds. The list can thus be shorter than the calls that
  `--at` shows.
- A call through a stub gives the function behind the stub.
- Where two code sections of an unlinked object start at the same address,
  `hereticus` stops with an error, as `--xrefs` does.

## Listing what a function refers to

`--xrefs-from <ADDRESS|FUNCTION>` lists everything that one function refers to:
its calls, as `--callees` gives them, and the texts, variables and functions
whose address the code forms.

<!-- output: --xrefs-from luaB_tostring fixtures/build/backports/lua-before/aarch64-O2/lib.so -->
```console
$ hereticus --xrefs-from luaB_tostring fixtures/build/backports/lua-before/aarch64-O2/lib.so
17 references from luaB_tostring (0x23198)
╭─────────┬─────────┬─────────┬─────────────────╮
│ FROM    │ KIND    │ TO      │ WHAT            │
├─────────┼─────────┼─────────┼─────────────────┤
│ 0x231ac │ call    │ 0x2126c │ luaL_checkany   │
│ 0x231b4 │ address │ 0x770e  │ "__tostring"    │
│ 0x231c0 │ call    │ 0x21514 │ luaL_callmeta   │
│ 0x231e0 │ call    │ 0x1d934 │ lua_type        │
│ 0x23200 │ call    │ 0x1e558 │ lua_toboolean   │
│ 0x23208 │ address │ 0x6c05  │ "true"          │
│ 0x23214 │ address │ 0x5fd7  │ "false"         │
│ 0x2323c │ call    │ 0x1e654 │ lua_tolstring   │
│ 0x23248 │ call    │ 0x1efa8 │ lua_pushstring  │
│ 0x23258 │ call    │ 0x1d934 │ lua_type        │
│ 0x23264 │ call    │ 0x1da14 │ lua_typename    │
│ 0x23274 │ call    │ 0x1ecc0 │ lua_topointer   │
│ 0x23280 │ address │ 0x71c4  │ "%s: %p"        │
│ 0x2328c │ call    │ 0x1f094 │ lua_pushfstring │
│ 0x23298 │ address │ 0x5fdd  │ "nil"           │
│ 0x232a4 │ call    │ 0x1ef38 │ lua_pushlstring │
│ 0x232b4 │ call    │ 0x1d83c │ lua_pushvalue   │
╰─────────┴─────────┴─────────┴─────────────────╯
```
<!-- end output -->

An `address` row is code that forms the address, or that reads or writes there.
`WHAT` gives:

- the name of a function, or of a variable of another library, as `stdout`;
- a text in quotes, cut after 40 characters in a table;
- `-> "text"` or `-> name` for a word of data that points at a text or at a
  function;
- `-` for other data.

`--format json` and `--format compact` give each text whole.

- Jumps inside the function are not listed.
- PIC code of MIPS loads each callee from a table before the call. Only the
  call is listed.
- The data of an unlinked object has no address yet, so `TO` is `-`.
- Code that reaches a text in two steps, from the start of its section, gives
  the first address and not the text. LLVM does this for PowerPC.
- The limits of `--callees` and `--xrefs` apply here too.

## Following more than one call

`--depth <LEVELS>` makes `--xrefs` and `--callees` follow the functions that
they list. To see what can reach a function that a fix changed, list its
callers, their callers, and so on:

<!-- output: --xrefs lua_next --depth all fixtures/build/backports/lua-before/aarch64-O2/lib.so -->
```console
$ hereticus --xrefs lua_next --depth all fixtures/build/backports/lua-before/aarch64-O2/lib.so
lua_next (0x2063c)
├─ 0x22658 call luaB_next (0x22624)
│  ├─ 0x22438 address luaopen_base (0x2238c)
│  └─ 0x4d948 pointer
├─ 0x397a4 call foreach (0x39768)
│  └─ 0x4e398 pointer
├─ 0x39958 call maxn (0x39928)
│  └─ 0x4e3c8 pointer
├─ 0x3998c call maxn (0x39928) (shown elsewhere)
└─ 0x5e838 pointer
```
<!-- end output -->

Each line gives a reference to the function one level above it, and the
function that holds the reference. With `--callees`, a line gives a call that
the function one level above it makes, and the function that the call
reaches.

What follows a function is listed once, where the function is nearest to the
top. Its other lines end in `(shown elsewhere)`. A line that ends in `(more)`
is at the last level that `--depth` asks for, and has more after it.

- `--xrefs` stops at a `pointer`, and at an `address` of a function, as
  `luaopen_base` forms that of `luaB_next` above. Any code can call a function
  through such a pointer, so a tree that ends there does not show that
  nothing reaches the function.
- The `address` of data is followed, so the address of a text gives each
  function that can lead to its use.
- `--depth all` on a function that most code calls lists most of the binary.
- The rows of `--format compact`, `markdown` and `json` also give the depth,
  the functions at both ends, and what follows: `listed`, `elsewhere`, `cut`
  for `(more)`, or `end`.

## List the syscalls of a kernel

`--syscalls` reads one Linux kernel and lists its syscall tables, with the
name of each syscall and the address of its handler. The kernel needs no
symbols, no kallsyms and no known version:

<!-- output: --syscalls --raw --arch mips32-be --base 0x80060000 fixtures/build/openwrt/mipsbe-eap245v3-kernel-22.03.2.bin -->
```console
$ hereticus --syscalls --raw --arch mips32-be --base 0x80060000 fixtures/build/openwrt/mipsbe-eap245v3-kernel-22.03.2.bin
mips-o32 syscall table at 0x8006e310: 441 slots, 362 implemented, the rest go to 0x800a48bc
╭────────┬──────────────────────────────┬────────────┬──────────────────────────────────╮
│ NUMBER │ SYSCALL                      │ HANDLER    │ FUNCTION                         │
├────────┼──────────────────────────────┼────────────┼──────────────────────────────────┤
│ 0      │ syscall                      │ 0x8006e2ac │ sys_syscall                      │
│ 1      │ exit                         │ 0x80087f0c │ sys_exit                         │
│ 2      │ fork                         │ 0x80066070 │ __sys_fork                       │
│ 3      │ read                         │ 0x801b9c60 │ sys_read                         │
│ 4      │ write                        │ 0x801b9d8c │ sys_write                        │
```
<!-- end output -->

This is the start of the list. The syscalls that the kernel does not implement
are left out. Their slots all hold the address at the end of the first line,
which is `sys_ni_syscall`.

A kernel that also runs 32-bit programs gives a second table for them, as
AArch64 gives `aarch64` and `arm-eabi`. `--format compact` and `--format json`
give the list to another tool.

`hereticus` finds a table from the slots that share one address. Linux never
gives the number of a retired syscall to another one, so in every version the
same slots hold `sys_ni_syscall`. On 40<!-- from truth_syscall_tables.rs: kernels --> shipped
kernels from 2.6.26 to 7.3.11, this found every table and no false one.

- The kernel must not be compressed. `--unpack kernel` reads the containers
  that it knows.
- A raw AArch64 kernel needs the base that it was linked at, because its
  relocations hold the tables.
- Pointers to code that follow a table with no gap show as a few more
  syscalls at its end. This occurs in 2 of the 40 kernels, with 6 and 2 rows.
- The tables of RISC-V, of 64-bit MIPS and of kernels before 2.6.26 are not
  covered.

## List the ioctl commands of a kernel

`--ioctls` reads one Linux kernel and lists the functions that handle `ioctl`,
with each command that they take. The kernel needs no symbols:

<!-- output: --ioctls --raw --arch mips32-be --base 0x80060000 fixtures/build/openwrt/mipsbe-eap245v3-kernel-22.03.2.bin -->
```console
$ hereticus --ioctls --raw --arch mips32-be --base 0x80060000 fixtures/build/openwrt/mipsbe-eap245v3-kernel-22.03.2.bin
32 ioctl handlers, 379 commands
╭────────────┬──────────────────────┬────────────┬────────────┬──────┬────────┬──────╮
│ HANDLER    │ FUNCTION             │ COMMAND    │ DIRECTION  │ TYPE │ NUMBER │ SIZE │
├────────────┼──────────────────────┼────────────┼────────────┼──────┼────────┼──────┤
│ 0x801cfe58 │ sys_ioctl            │ 0x0000467f │ none       │ 'F'  │ 127    │ 0    │
│ 0x801cfe58 │ sys_ioctl            │ 0x00006601 │ none       │ 'f'  │ 1      │ 0    │
│ 0x801cfe58 │ sys_ioctl            │ 0x00006602 │ none       │ 'f'  │ 2      │ 0    │
│ 0x801cfe58 │ sys_ioctl            │ 0x0000667d │ none       │ 'f'  │ 125    │ 0    │
│ 0x801cfe58 │ sys_ioctl            │ 0x0000667e │ none       │ 'f'  │ 126    │ 0    │
│ 0x801cfe58 │ sys_ioctl            │ 0x0000667f │ none       │ 'f'  │ 127    │ 0    │
│ 0x801cfe58 │ sys_ioctl            │ 0x80049409 │ write      │ 0x94 │ 9      │ 4    │
│ 0x801cfe58 │ sys_ioctl            │ 0x8020940d │ write      │ 0x94 │ 13     │ 32   │
```
<!-- end output -->

This is the start of the list. A command packs a type, which is most often a
letter that the driver chose, a number, the size of the argument, and which way
the argument goes. `read` means that the program reads what the kernel writes.
`--format compact` and `--format json` give the list to another tool.

A driver compares the command against constants, and `hereticus` reads these
constants from the code. It also follows the command into the functions that
the handler gives it to, so the same command can show for two handlers. On
13<!-- from truth_ioctls.rs: kernels --> shipped kernels, 1<!-- from truth_ioctls.rs: wrong --> of the
574<!-- from truth_ioctls.rs: handlers --> functions found was no handler.

The list does not hold every command:

- A driver that looks its commands up in a table, as DRM does, has no compare
  to read. Its commands are not found.
- A handler that takes only one command with no size is left out, unless the
  command is one of a terminal or of a socket, as `FIONREAD`.
- A handler that splits the command first, as with `_IOC_NR(cmd)`, or that
  checks a range of commands with no table, does not show those commands.
- The kernel must not be compressed. `--unpack kernel` reads the containers
  that it knows.

## Reach a function from untrusted input

To learn whether untrusted input can reach one function, and by which route,
give `--reaches` a name or an address. A library registers `luaB_print` in a
struct, so a route reaches it through the function pointer:

<!-- output: --reaches luaB_print fixtures/build/backports/lua-before/aarch64-O2/lib.so -->
```console
$ hereticus --reaches luaB_print fixtures/build/backports/lua-before/aarch64-O2/lib.so
luaB_print (0x22c44) is reached by a struct, 1 step(s) from luaopen_base (0x2238c):
  luaopen_base (0x2238c)
  -> [struct] luaB_print (0x22c44)
```
<!-- end output -->

A route starts where untrusted input enters. For a Linux kernel, these are the
syscall and `ioctl` handlers. For any other binary, they are the functions that
it exports. `--from` names the entry points by hand, as a network parser that
nothing exports.

A route follows two kinds of step. A `call` is a call that the code shows. A
`struct` is a function pointer in a struct whose base the code before forms, as
`file_operations`. A kernel calls most of its code through such a struct, so to
follow them reaches far more of it than the calls alone. A `struct` step is
likely but not sure, because the call happens at run time. `--format compact`,
`markdown` and `json` give the route to another tool.

A function can have no route:

- A function that a struct holds, but that no route reaches, is `possible`. The
  init code that wires the struct can reach it, which no static route shows.
- A function that nothing calls and no struct holds is not reached.

Without a route, `compact` and `markdown` give one line. It has `-` as the step,
and `possible`, `unreached` or `untouched` in place of the hop. `untouched` is a
data address that no code forms, reads or writes.

The target can be a data address instead of a function, as a global or a
function pointer. The route ends at the code that forms, reads or writes the
address, with a final `data` step. Give the address that the code touches,
because a read of one field of a struct does not match the base of the struct.

## Tune the report

- `--threshold` is the lowest score that still pairs two functions. A
  lower value pairs more functions, and more of them wrongly.
- `--near-miss` is the lowest score at which a gone or new function names
  its closest candidate.
- `--sort` changes the order of the changed functions. `added`, the default,
  puts the most added code first, because a fix usually adds a check. `rare`
  gives more weight to code that few other functions add. `removed` and
  `modified` sort by the other two counts, and `confidence` keeps the order of
  the pairing. `hil` is `added`, but each function counts the smaller of two
  numbers: the instructions added, and the new lines of its high IL. A new
  line is an added line with a shape that no removed line has. The shape is
  the line with each number taken out. Another allocation of the registers
  adds instructions but no new line, so it sinks below a fix. `hil` reads the
  high IL of each function that adds an instruction, which takes several
  seconds on a large binary.
- `--only` lists only the changed pairs that have each feature it names.
  `--only added-call` lists the functions that call something more, and
  `--only added-branch,early-exit` those that added a check that leaves the
  function early. A feature is read from the aligned instructions of the two
  bodies. A call that takes the place of a load is an added call. A call that
  takes the place of another call is neither added nor removed. The features
  are `added-call`, `removed-call`, `added-branch`, `removed-branch`,
  `other-callee` (a call in place that reaches another function),
  `bounded-call`, `early-exit`, `text` and `constant`. `--format json` gives
  the features of each pair in `features`.
- A changed function whose high IL reads the same on both sides counts as
  unchanged. Such a function moved only registers, stack slots or the order of
  its code, as a compiler does on its own. A data region and a difference in
  bytes the decoder cannot read keep their verdict. The line below the table
  says how many functions this counted. `--show-same-hil` and `--all` list
  them. They also save the time that the high IL of each changed function
  takes, which is a second or two on a large binary. A project keeps each
  changed function, so `--show-same-hil` lists them when it opens one.

## All options

<!-- output: -h -->
```console
Command line tool to compare functions between two binaries

Usage: hereticus [OPTIONS] [BEFORE] [AFTER]

Arguments:
  [BEFORE]  The earlier binary, or the one binary that `--functions`, `--at`, `--xrefs`, `--xrefs-from`, `--callees`, `--reaches`, `--syscalls` or `--ioctls` reads
  [AFTER]   The later binary

Options:
  -a, --all                            Report every function, not only the ones that changed
      --diff <FUNCTION>                Show the instruction-level diff of one function, then stop
      --diff-all                       Show the instruction-level diff of every changed function, then stop
      --tui                            Browse the report in the terminal, and change its order, its filters and the diff it shows without a second run
      --save <PROJECT>                 Save the comparison as a project, then report as asked
      --open <PROJECT>                 Open a project that `--save` or `--tui` saved, in place of two binaries
      --functions                      List the functions of one binary, then stop
      --at <PLACE>                     Show the code of one binary from an address or a function on, then stop
      --length <BYTES>                 How many bytes of code `--at` shows, in decimal or in hex with `0x`
      --set <SET>                      The instruction set that `--at` reads the code in, on ARM and MIPS [possible values: full, compact]
      --xrefs <ADDRESS|FUNCTION>       List each reference in one binary to an address or a function, then stop
      --xrefs-from <ADDRESS|FUNCTION>  List everything that one function of a binary refers to, then stop
      --callees <ADDRESS|FUNCTION>     List each call that one function of a binary makes, then stop
      --reaches <ADDRESS|FUNCTION>     Report whether untrusted input can reach one function, then stop
      --from <ADDRESS|FUNCTION>        The entry points that `--reaches` starts a route from
      --depth <LEVELS>                 How many levels `--xrefs` or `--callees` follows, or `all` [default: 1]
      --syscalls                       List the syscall tables of a Linux kernel, then stop
      --ioctls                         List the `ioctl` handlers of a Linux kernel and their commands, then stop
      --find-base                      List the bases a raw image could load at, the best first, then stop
      --view <VIEW>                    How `--diff`, `--diff-all`, `--tui` and `--at` show each instruction [default: asm] [possible values: asm, il, hil]
      --ignore-names                   Ignore symbol names, as though both binaries were stripped
      --show-retouched                 List functions that differ in nothing but a constant
      --show-data                      List regions that look like data rather than code
      --show-same-hil                  List the changed functions whose high IL reads the same on both sides
      --only <ONLY>                    List only the changed pairs that have every feature given [possible values: added-call, removed-call, added-branch, removed-branch, other-callee, bounded-call, early-exit, text, constant]
      --threshold <THRESHOLD>          Lowest similarity that still counts as a match, from 0.0 to 1.0 [default: 0.65]
      --exit-code                      Exit with a failure status when anything changed
      --near-miss <NEAR_MISS>          Lowest score at which an unmatched function names its closest candidate, from 0.0 to 1.0 [default: 0.25]
      --raw                            Read the inputs as raw code with no container format
      --base <BASE>                    Address a raw image loads at, for example `0x08000000`, or `auto`
      --unpack <UNPACK>                Take one part out of each firmware image before reading it raw [possible values: stub, kernel]
      --arch <ARCH>                    Architecture of a raw image [default: arm32] [possible values: arm32, thumb2, arm32-be8, thumb2-be8, arm32-be32, thumb2-be32, aarch64, mips32, mips32-be, mips16, mips16-be, x86-64, x86, powerpc, powerpc-le, powerpc64, powerpc64-le, riscv32, riscv64, mips64, mips64-be, mips-n32, mips-n32-be]
      --slice <SLICE>                  Slice of a universal Mach-O binary to read [possible values: aarch64, x86-64]
      --image <LIBRARY>                Library to read of a dyld shared cache, as `ImageIO`
      --list-images                    List the libraries of a dyld shared cache, then stop
      --format <FORMAT>                How to print the result [default: text] [possible values: text, compact, markdown, json, html]
      --sort <SORT>                    How to order the changed functions. [default: added] [possible values: confidence, added, removed, modified, rare, hil]
      --progress <PROGRESS>            When to show a progress bar. [default: auto] [possible values: auto, always, never]
      --color <COLOR>                  When to color the report. [default: auto] [possible values: auto, always, never]
  -h, --help                           Print help (see more with '--help')
  -V, --version                        Print version
```
<!-- end output -->

## Limits
* **A32 (ARMv5TE and later, soft-float or hard-float, with VFP and NEON) and
  Thumb-2 (Cortex-M too), little endian, BE8 or BE32, AArch64, MIPS32 and
  MIPS16e in either byte order, MIPS64 release 2 with the n64 or the n32 ABI
  in either byte order, x86-64 and 32-bit x86, PowerPC, 32-bit and 64-bit in
  either byte order, and RISC-V, 32-bit and 64-bit, little endian.** A library
  can mix A32 and Thumb-2, or MIPS32 and MIPS16e. It is read function by
  function where its symbols say which set each is in. The symbols say which
  set that is. Stripped or raw, the scan tells it from the code, and a
  function of a few instructions between two of the other set can be read in
  the wrong one. For a raw image, `--arch` can name either set. MIPS64 code
  can hold the instructions of Cavium Octeon, but its paired-single floats
  stay unread. PowerPC is decoded as any version of the Power ISA defines it,
  with Book E and AltiVec. The signal processing extension of the e500,
  `evldd` and the like, stays unread. 64-bit code is read with the ELFv2 ABI,
  and big endian with ELFv1 too. The tests build 64-bit big-endian code with
  GCC alone, because LLD does not link ELFv1. They build 32-bit little-endian
  code as objects alone, because no C library ships for it. RISC-V is decoded
  with the extensions M, A, F, D and C, and with Zcb, Zba, Zbb, Zbs and
  Zicond. An instruction of another extension, as the vector one, stays
  unread, but keeps its length.
* **ELF, raw images, and 64-bit Mach-O.** An ELF file that `sstrip` left
  with no section headers, as OpenWrt ships each binary, is read through
  its segments. A Mach-O file is read as macOS
  and iOS ship it, arm64, arm64e or x86-64, stripped or not. A universal
  binary is read as its AArch64 slice, or as its x86-64 slice where it has
  no other, and `--slice` chooses between them. A kernelcache that is a fileset, as those of
  iOS 17 and later in the tests are, is read kext by kext. An older one,
  as that of iOS 15 for the A13, is one image with every kext linked in,
  and is read whole. A library of the dyld shared cache is read with
  `--image`. The arm64e caches of iOS 15.3 and 15.3.1 are tested. The
  layout of iOS 16, and caches for x86-64, are tested only on data that the
  tests make. 32-bit Mach-O is not read.
* **Windows PE files for x86-64, 32-bit x86 and ARM64.** A DLL or an
  executable is read stripped or not. A stripped file keeps the names of its
  exports and of its imports, by name or by ordinal, as `host.dll#1`. It also
  keeps the names of the imports that load on the first call. On x86-64 and
  ARM64 its exception directory bounds each function that changes the stack.
  32-bit x86 has no such directory, so there the scan finds every function.
  The executables of the tests are for x86-64 only. An obfuscator can flatten
  the control flow of a function, add bogus flow, or hide its constants behind
  opaque expressions. Such a function still pairs with the plain one, at a
  lower score.
* **Unoptimized against optimized is out of scope.** At `-O2` the compiler
  changes the algorithm, which normalizing cannot bridge. Shipped firmware is
  built optimized.
