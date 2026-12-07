# TODO

## Tell twins apart that no instruction separates

The slots of a vtable (`RESEARCH.md` entry 15) and the class each
vtable names (entry 21) pair every byte-identical twin of the backports
built two ways right, `MemPoolT<52>::SetTracked` and
`MemPoolT<60>::SetTracked` of tinyxml2 too. The wrong pairs of the same
bytes left there are no twins, but a function and the static copy of the
other build, as `adler32_combine` at `-O2` and `adler32_combine_` at
`-Os`. A twin in no table, as a C function reached only by calls from
twins, can only be told apart by its name.

## Unpack more firmware containers

`--unpack` reads the containers the OpenWrt fixtures use: a zImage, alone
or in a FIT image or a sysupgrade tar, a uImage of a kernel or of an
lzma-loader, an ELF lzma-loader and a TP-Link v2 image, and the tests pin
its output to the bytes `fixtures/firmware.py` extracts. A zImage can
also hold a gzip or zstd kernel, and xz can filter for any instruction
set but IA-64 and RISC-V, which the unit tests check against streams that
`xz`, `gzip` and `zstd` wrote, and the gzip kernels of Alpine Linux
3.20.2 and 3.20.3 for ARMv7 unpack as `fixtures/firmware.py` extracts
them. No distribution found ships a zstd zImage to check against. Add the
containers still missing, as AVM EVA.

## Read the dyld shared cache

iOS and macOS keep most of their libraries only in the dyld shared cache.
`object` reads one image of a cache, but its calls to other images go
through stubs that the cache builder has bound or removed.

## Recover the last functions of a stripped library

`tests/boundaries.rs` locks how well the scan recovers the functions of the
stripped releases: 87466<!-- from boundaries.rs: exact --> of
87529<!-- from boundaries.rs: functions --> exact, 9<!-- from boundaries.rs: missed -->
starts missed and 3<!-- from boundaries.rs: invented --> invented,
over ARM, Thumb-2, AArch64, MIPS, x86 and PowerPC, with the PLT, the lazy
binding stubs of MIPS and the call stubs of PowerPC left out (`RESEARCH.md`, "Function recovery, again"). 8 of
the 9 missed follow a call that never returns, to a function of the
library, and open with no frame: `auxsetnode` of Lua 5.3 by clang for
ARM and Thumb-2, which a pointer reaches, and `luaV_shiftl` by GCC for
MIPS, which only tail calls reach. Which functions of the library never
return can be read from the code, but where the compiler did not know,
it puts more of the caller after the call, and taking that for a new
function invented 12 more starts than it found (`RESEARCH.md`,
"Functions of the library that never return"). A start after such a
call needs a sign of its own, as a pointer to it that the scan does not
yet read.

## Scan a raw binary that mixes two instruction sets

With symbols, each function of an ARM or MIPS library is read in the set
its symbol names, and the `mixed` backports, half A32 and half Thumb-2,
name exactly the functions each fix touched. A stripped library keeps
the set only for what it exports, and a raw image has none, so the scan
reads the whole image in one set. MIPS16e user space mixes the two sets
too: GCC puts a MIPS32 stub before each MIPS16e function that takes a
float argument, and the raw MIPS16e tinyxml2 backports report these
stubs as changed (`KNOWN_EXTRAS` in `tests/backports.rs`). A call says which set its target is in
(`bl` keeps the set, `blx` switches), and so do bit 0 of a pointer and the
unwind index, so a scan could follow them per function.
Measured on the OpenWrt 22.03.5 images for the EX6100v2 and the A385
DB AP, every executable of user space is A32: 41 and 38, none Thumb-2.

## End the code of a raw image where its data begins

`just backports` builds ARMv5TE and ARMv6 too, and every reading of them
names exactly the functions each fix touched, but for one. Read as a raw
image, Lua built by GCC for ARMv5TE joins the first words of `.rodata` to
`luaZ_openspace`, the last function of `.text`, and one build pads
`.rodata` with a zero word that the other lacks. A raw image says nothing
of where its code ends. A run of words that no branch reaches and that
decodes as no code a compiler emits could end it.

## Find the base of an AArch64 image faster

`rank_bases` found the right base of each of 30 raw OpenWrt 23.05.5 ARM
kernels, but AArch64 takes much longer than ARM32 or MIPS. A 12 MB
AArch64 kernel takes 3.4 s and a 30 MB one 13.4 s, where a 22 MB ARM32
kernel takes 1.5 s and a 22 MB MIPS kernel 1.2 s. A 184 MB Raspberry Pi
disk image takes 19 s as AArch64 and 6 s as ARM32. Measure which step
costs the time, as the screen of each anchor, the page votes or the
evidence of each finalist, before a change.

## Read BE32

ARM big endian of BE8 is read, as `ld --be8` links it and every core
since ARMv6 runs it (`tests/be8.rs`). Older cores ran BE32, which stores
the instructions big endian too. The A32 and T32 decoders read
instructions little endian only. Add BE32 where a target shows it is
worth reading, with a fixture that GNU `ld` links without `--be8`.

## Read MIPS64

Cavium Octeon and some newer MIPS routers run MIPS64 (n64 or n32 ABI).
The decoder reads MIPS32 only: no `ld`, `sd`, `daddiu`, or 64-bit
pointers, and the global offset table and `%hi`/`%lo` pairs differ (n64
builds addresses with `lui`, `daddiu` and `dsll`). Add an architecture and
fixtures for `mips64-linux-gnuabi64`.

## Read MIPS32 release 6

MIPS32r6 re-encodes branches, removes `lwl` and `lwr` and the branch
likely forms, and adds compact branches with no delay slot. The decoder
assumes release 2. Few shipped parts use r6, so first confirm a target
worth reading.

## Read the rest of x86

x86-64 and 32-bit x86 ELF are read, with the backports built by GCC and
clang for both, and the releases built as executables that are not PIC
(`tests/nopic.rs`). An Intel Mach-O dylib is read too, but a universal
binary only by its AArch64 slice (`tests/macho.rs`). PE DLLs for x86-64,
32-bit x86 and ARM64 are read, stripped or not, and x86-64 executables
(`tests/pe.rs`), with copies a pass plugin obfuscated, by flattening the
control flow, adding bogus flow, and hiding constants, as a mutation
engine does (`fixtures/obfuscate`). Still to do: the x86-64 slice
of a universal binary; and the published fixes of `real-life-reports/` for
x86-64, where most of them ship.

## Read RISC-V

New embedded parts (ESP32-C3, many SoCs) and Linux distributions run
RISC-V. Add RV32 and RV64 with the compressed (C) extension, which mixes
2-byte and 4-byte instructions. Addresses are built with `auipc` and
`addi` pairs.

## Read the rest of PowerPC

PowerPC is read, 32-bit and 64-bit, in either byte order, with the
backports built by GCC and clang (`tests/backports.rs`), but 64-bit big
endian by GCC alone, as LLD does not link ELFv1. Still to do:

- Decode the signal processing extension of the e500 (`evldd` and the
  like). `yaxpeax-power` does not decode it, so those words stay unread.
- Test 32-bit little-endian code in a library or an executable. No C
  library ships for it, so the tests read clang objects alone.
- Name the call stubs of GNU `ld` in a stripped 32-bit file. Each stub
  reaches its slot from the `.got2` of its own object, which no one
  address of the file gives.
- Keep a 64-bit function that is one `trap`. LLD fills the gaps between
  64-bit functions with `trap`, so the scan reads such a function as
  padding. In 32-bit code, where a deleted destructor is one `trap`, it
  is kept.

## Read Xtensa

The ESP32 and ESP8266 run Xtensa, with 2-byte and 3-byte instructions and
the windowed register ABI. Few decoders exist, so the decoder is the
larger part of the work.

## Show the last instructions as IL

`--view il` still shows NEON work as the code prints it: the lift names
it `Vector` only.

## Pair better across a kernel upgrade

`tests/truth_kernels.rs` checks the pairs of the OpenWrt kernels against
the symbols and the source files in the DWARF of their builds, so a
renamed function, a twin and two static functions of one name each count
apart, and code that the debug file does not describe is left out. Over
the kernels, 0.67%<!-- from truth_kernels: all / wrong% --> of the pairs are
wrong, and at most 0.89%<!-- from truth_kernels: all / at most --> where the
552<!-- from truth_kernels: all / unproven --> pairs only the source file calls
renamed are wrong too. Across a kernel upgrade it is
1.01%<!-- from truth_kernels: 22.03.5/23.05.5 / wrong% --> to
1.69%<!-- from truth_kernels: 21.02.7/22.03.2 / wrong% -->.

Most wrong pairs still join a function the upgrade deleted to one of
similar code. The guessed source files (`RESEARCH.md`, entry 16) undo
such a pair where the other pairs join its two files elsewhere, but not
where both sides sit in one file, or in a file with few other pairs. A
score floor, a floor on the ratio of the sizes, a move to a closer free
function, or a cut-off on the score that chance gives (entry 18) costs
more right pairs than it saves. The pairs by callers and by references
are wrong 8.33%<!-- from truth_kernels: SameCallers / wrong% --> and
3.91%<!-- from truth_kernels: SameReferences / wrong% --> of the time; the pairs by references out of place split too evenly
on their context to undo.

Over the upgrades, 6044<!-- from truth_kernels: upgrades / pairs --> pairs of
functions stay free on both sides, though they share a name and a source
file: about four times the wrong pairs. Of these,
909<!-- from truth_kernels: upgrades / close --> score 0.7 or more, and most of
those sit out of place, where the context check undoes them rightly or a
rival scores within 0.03;
415<!-- from truth_kernels: upgrades / identical --> have the same
instructions, mostly small twins that no caller tells apart. See `RESEARCH.md`,
"The kernel upgrades, checked again".

## Learn from the versions of Assemblage-DeepHistory

`just test-research assemblage` pairs 8,872 releases of x86-64 files that
GCC built (see `RESEARCH.md`, "Assemblage-DeepHistory and entry 19"). It
found more to do, most valuable first:

- **C++ twins that no vtable names.** Entry 21 pairs the virtual
  functions of a class by the name its type information keeps
  (`RESEARCH.md`, "21: the class of a vtable"), but 21,504 twins still
  pair wrong in order. 6,021 are destructors, 4,808 of them one body that
  the symbols name twice, as `D1` and `D2`, which only the bench reads as
  two functions. Among the rest are template copies that no vtable holds,
  as those of z3 and fmt. Most of the wrong pairs by place that a report
  shows are near twins of this kind, one slot off: template copies of
  protobuf and draco, and the `log_Z3_*` functions of z3 (`RESEARCH.md`,
  "Assemblage-DeepHistory: the wrong pairs a report shows").
- **Pairs across compilers.** The dataset builds each release with GCC
  and with clang. Those pairs make a set across builds, like the
  backports, but far larger.
- **The rank of a fix.** Only 3 pairs at GCC `-O2` hold a fix that the CVE
  labels name. The other builds may hold more, to rank the fixes too.

## Rank a small fix that swaps no call

A call swapped for its bounded form now goes first, and a check before
an early exit counts as five instructions added (`RESEARCH.md`, "Calls
swapped for their bounded form" and "Checks before an early exit"). A
larger weight for a check lifts the Lua backport further but sinks
tinyxml2 and five published fixes. SPIDER's test that the code on the
way that does not exit stays the same did no better, nor did where the
value a check tests comes from. On the Ubuntu updates and the published
fixes, the fixes on a row are near the floor of their rank, and every
Ubuntu fix that changed the code is on a row (`RESEARCH.md`, "The fixes
no row shows"). More published fixes, with binaries on both sides, are
the next measure.

## Measure on more published fixes, and faster

Thirty-nine cases of fourteen published fixes, in
`examples/research_bench.rs --cves`, decide between the orders of the
report: each fix of `real-life-reports/`, and each OpenWrt fix for four
architectures, or for three before 21.02, where `malta` ships its root
file system only in the initramfs of its kernel. No order wins on them
(`RESEARCH.md`, "Published fixes, again"). Every OpenWrt advisory since
2025 with binaries on both sides is in, and the 2019 and 2020 fixes of
`libubox` and `uhttpd`. The `umdns` fixes of 24.10.6 (CVE-2026-30871 and
CVE-2026-30872), and the 2020 fixes of `relayd` and `umdns`
(CVE-2020-11752 and CVE-2020-11750), are out: neither package is in a
root file system, and the package feeds, on `archive.openwrt.org` too,
keep only the fixed build. The fixes of a vendor's firmware are next, and a published
fix in a kernel module for ARM: `tun`, `nf_conntrack` and `wireguard` of
OpenWrt 24.10.3 and 24.10.4 for ARMv7 read as unchanged but for
constants, which checks the reading but ranks no fix.

`tests/truth_ubuntu.rs` locks 218<!-- from truth_ubuntu: all / cases --> Ubuntu
security updates. Of the 125<!-- from truth_ubuntu: all / wrong --> wrong pairs
left, many are byte-identical twins (see "Tell twins apart
that no instruction separates"). Every fix that changed the code shows
on a changed row.

The CLI on the MIPS kernel of the VR200 takes 2.3 seconds built for musl,
the target `.cargo/config.toml` picks (`RESEARCH.md`, "Reading a raw image
in parallel").

## Make the matching faster

Every architecture decides by the opcode that `Insn::opcode` holds, and
an `Insn` keeps no name of its own: `Arch::operation_name` names an
operation from its opcode, and the printed text is for a reader. A run
of fixes cut the work done twice.
Against `7bbfb6a`, with each report the same byte for byte:

| Input | Before | Now |
|---|---|---|
| `libgnutls` for arm64 | 3.5 s, 168 MB | 1.1 s, 153 MB |
| `libarchive` for armhf | 4.2 s, 137 MB | 1.0 s, 125 MB |
| ARM kernel of the EX6100v2 | 27.8 s, 1097 MB | 10.0 s, 741 MB |
| MIPS kernel of the VR200 | 36.0 s, 977 MB | 12.0 s, 706 MB |

A decoder now prints an instruction only where `Display` asks, for the
diff and the IL view. On the raw kernels of 22.03.2 and 22.03.5, with
each report and each IL diff the same byte for byte, that took the ARM
kernel of the EX6100v2 from 17.0 s to 12.0 s, and the MIPS kernel of
the EAP245v3 from 11.7 s to 7.3 s.

An alignment numbers its items and holds its table as bits,
the lifted form of an instruction parses no operand text, and `prepare`
keeps each normalized body for the pairs that read it. What is left is
the matching stages themselves; measure them before anything else.

`track_pages` of AArch64 reads typed operands decoded from the code
bytes, which took 10% off libgnutls; keeping the decoded operands in
every `Insn` took 237 MB in place of 137 MB and no time. MIPS compares
register names packed into words. `track_pages` now follows what each
branch forward brings, and a write of `w24` ends what `x24` held
(`RESEARCH.md`, "The low half of an A64 register"). A branch back and a
jump through a table still bring nothing, so the code that only they
reach still guesses any page that a register took.

## Rust has the idea of MIR, an in-between IL. Would that help this project?

## Our IL is cool, but maybe it could be even better!
1. IL could be an emulator?
2. IL could be an input/output simulator, might be nice for function diffing...

## Build the high IL as a tree, not as text

`hereticus-view/src/hil.rs` makes the high IL from the printed IL lines.
It folds a value into a later line by a search and a replace in the text,
works out constants by reading numbers back out of it, and finds names
such as `var_8` by scanning for words. Each step parses text that an
earlier step printed, so a change to how one statement prints can break
a fold, and the same line is parsed many times.

The IL is no tree either: a `Lifted` holds one `Op` and its flat
`Operand`s for each instruction, and `statement` in
`hereticus-view/src/lib.rs` prints it as text. The nesting that the high
IL shows, as `load.64 [(load.64 [arg1 + 0x28]) + 0x8]`, exists only as
text. So the tree is new: build it from each `Lifted` and `Named`, fold
and rename on it, and print it once at the end. Several faults that the
check of the next entry found come from the text, and can go away on a
tree: a fold that moves `[pc + N]` to another line, a copy that hides
while a read of its register still shows, and a call shown with argument
registers whose writes folded away.

### A crate of its own

The tree, what builds it and what checks it go in a new crate,
`crates/hereticus-hil`. The view crate keeps what turns statements into
lines: the text, the depths, the places of the lines and the paired
labels. The crates then depend on each other in one direction only:

```text
hereticus-view  ->  hereticus-hil  ->  hereticus-il, hereticus-arch, hereticus-image
```

`hil.rs` reads the IL statements through `Context`, `Statement`,
`folds`, `instruction_lines`, `lifts_in` and `rules_of` of the view
crate, so `hereticus-hil` must hold the IL statements too: it cannot use
the view crate that uses it. Step 3 below rewrites the IL statements as
trees in any case, so they move then. `hereticus-view` re-exports
`Context`, `Statement`, `il_statements_in`, `hil_statements_in`,
`call_facts` and `meaning`, so that `hereticus-match`, `hereticus-cli`
and the tests of `hereticus` call the same paths as before and their
assertions stay as they are.

### What must hold again

Each of these asserts the high IL or its check today. The tree must pass
each one unchanged, so that a change in output comes only from a step
that means to make it, in a commit of its own:

- The 57 unit tests of `hil.rs`, each of which asserts the text of a few
  instructions, and `any_code_shows_as_high_il_without_a_panic` of
  `hereticus-view/src/lib.rs`.
- In `hereticus/tests/view.rs`: `the_high_il_diff_and_its_places_agree`,
  `the_high_il_diff_of_a_fix_is_locked` with its snapshots
  `lua_fix_hil_{arm,aarch64,mips}`,
  `a_function_whose_result_no_call_reads_returns_nothing`,
  `a_call_takes_the_fewest_arguments_the_other_calls_set`,
  `a_jump_to_a_branch_comes_in_at_its_delay_slot`, `unlinked_high_il` and
  the tests that call it.
- `the_high_il_view_shows_statements` of `hereticus-cli/tests/cli.rs`, and
  `docs_output`, which checks that each output the book shows, with
  `--view hil` among them, is what the tool prints.
- The 42 unit tests of `hereticus-view/src/meaning`, and
  `hereticus/tests/meaning.rs` with its snapshots
  `meaning__meaning_any.snap` and `meaning__meaning_sign_extended_32.snap`.
- What `examples/hil_check.rs` checks on every function, which no test
  runs yet: no panic, the same lines on each run, no changed line in a
  diff of a function with itself, one place for each line, and a line for
  each instruction at most once.

### The plan

- [x] Lock the text first. `hereticus/tests/hil_text.rs` hashes the IL
  and the high IL of every function of the 186 libraries of the
  backports built at -O2, as `--diff` shows them, into
  `tests/snapshots/hil_text__hil_text.snap`, and checks on each function
  what `examples/hil_check.rs` checks. Until the last step, each step
  keeps this snapshot unchanged.
- [x] Make `crates/hereticus-hil`, and define the tree there: an `Expr`
  and a `Statement` with the forms of `meaning/parse.rs`, and a printer.
  The tree keeps each choice of spelling, as a constant in hex or in
  decimal, `<<` or `lsl`, and each pair of parentheses as `Expr::Group`,
  so it prints as the text it was read from. The parser moved there from
  `meaning`, and `meaning/lines.rs` reads the raw instructions it runs.
  `tests/hil_text.rs` parses each of the 5.7 million lines of the 186
  libraries and asserts that it prints as it reads, and locks in
  `hil_text__hil_tree.snap` how many lines of each view stay raw: 5.5 %
  of the IL and 6.2 % of the high IL. The count snapshots of
  `tests/meaning.rs` did not change.
- [x] Build the tree of each IL statement from its `Lifted` and `Named`.
  - [x] `statement` and `instruction_trees` of `hereticus-view/src/lib.rs`
    build each line as a tree in place, and the IL view prints the tree,
    so the text and the tree cannot drift apart. The hash snapshot of
    `tests/hil_text.rs` stayed the same on all 3.5 million lines.
    `il_trees_in` gives the trees, and `tests/il_tree.rs` asserts that
    each prints as its IL line, and locks for each library how many lines
    still hold a part as text in `tests/snapshots/il_tree__il_tree.snap`:
    220056 of 3565720, 6.2 %. Most are instructions that the IL does not
    lift and shows as the decoder prints them.
  - [x] Each lifter of `hereticus-il` gives the tree of each operand in
    `Named::trees`, and its name is the tree printed; an immediate is
    `Expr::Immediate`, as `#0x10`. On the IL, high IL and check corpora
    each tree was equal to the tree that the parser read from the name.
    The rules of `hereticus-hil/src/arch` and `named_line` return trees,
    and `statement` joins the trees of the operands; `bridge.rs` is gone.
    The hash snapshot stayed the same, and two lines of smallvec on
    AArch64 hold no part as text now.
  - [x] Give the places of the tree a type in place of text.
    `Statement::Assign` held its places as `Vec<String>`, so the x86
    `[rbx + 0x10] = [rbx + 0x10] + 0x10` held a memory operand as the text
    `[rbx + 0x10]`. A place is now `tree::Place`: a name, or memory at an
    address. 2850 lines of the IL and 2334 of the high IL that were raw
    now read as trees, and the hash snapshot did not change.
  - [ ] Give the registers of the tree a type in place of text. A
    register shows as `Expr::Name(String)`, as `w1`, and so does a place
    of `Place::Name`; make it the `Reg` of the IL with the width that the
    code reads, and a role, as `arg2.32`, a variant of its own, so that no
    step finds a register or a role by its name. The parser cannot give a
    `Reg`, as it does not know the architecture, so this comes once each
    view is built as a tree with no parser. Each change keeps the hash
    snapshot of `tests/hil_text.rs`.
  - [x] Delete the text path `instruction_lines`. `Body` reads the trees
    of the IL: the callee of a call, the load of a function from its
    slot, a jump to another function, and whether a line shows as the
    decoder prints it. `il_statements_in` prints the trees of
    `il_trees_in`.
- [x] Port the steps of `hil.rs` to the tree one at a time, each in its
  own commit that keeps the unit tests and the hash snapshot.
  - [x] The roles `argN` and `ret`: `rename_line` and `Body::rename`
    name them on the tree, and on the tree of the IL itself where no
    text step changed the line.
  - [x] The fold of a value into the line that reads it, the test of a
    relation against zero, and the constants worked out: `fold_tree`,
    `plain_tested` and `simplified_statements`, which take 98.8 % of the
    folds. The lines stay trees while they fold (`Values::fold`), and
    `value_of` reads the value from the tree. The text path stays for
    the lines that hold a part as text.
  - [x] The places on the stack, as `var_8`, and the store and load of
    one place: `Body::rename_tree` names them on the tree of the IL, with
    `map_memory` and `plain_slot_statement`. The text path
    (`rename_text`) stays for the lines that hold a part as text, and
    for a form of address that the tree does not read yet.
  - [x] The hiding of the frame upkeep and of the copies of arguments.
    The upkeep hides by the lifts of the instructions alone, and a copy
    of an argument hides where its line writes a place
    (`writes_a_place`).
  - [x] The calls and their arguments: `Block` reads the value of each
    setting from its tree (`only_sets`, `written_name`), `held_expr`
    and `stack_store` give trees, and `Call::line` builds the call as a
    tree. A call with a part held as text reads as its text does.
  - [x] The delay slots, which go by the index of each instruction, and
    the tests that read a line: `line_does_nothing`,
    `line_names_its_test`, `line_reads_name`, `page_of` and
    `reads_whole_address` read the tree, and the text tests stay for a
    line held as text.
  - [x] Move `hil.rs` and `arity.rs` into `hereticus-hil`, in a commit
    that changes no output. `Context`, `Statement`, `folds`, `lifts_in`,
    the rules of `arch`, the bridge and `meaning` moved with them, and
    `hereticus-view` keeps the depths of the lines and re-exports the rest.
- [x] Let `meaning` run the trees, and delete the parser.
  - [x] `Program::il` and `Program::hil` take the trees of `il_trees_in`
    and `hil_trees_in`; a line that the tree holds as text, whole or in
    part, still reads through the parser. `tests/tree_parse.rs` reads
    each line of the backports as the parser reads its text, and locks
    how many give another tree. The count snapshots of
    `tests/meaning.rs` did not change.
  - [x] Bring the count of `tree_parse.snap` to zero: a list of
    registers, as `{d16, d17}`, is one place on both sides; the parser
    reads `load.32 arg3`, an argument on the stack of 32-bit x86, as a
    load of a place; `ror` has one spelling; and a tree that holds a part
    as text does not count, as the check reads it through the parser.
  - [x] The conditional lines of ARM, as `if (lo) store.32 [r3 + 0x8] =
    r1`, are `Statement::Conditional`: the IL builds them as trees, the
    parser reads them, and the check runs the body where the flags meet
    the code. Before, the check could not read such a line. The lines of
    `il_tree.snap` that hold text fell from 130331 to 64390, and each ARM
    build decides about 300 more functions: on `thumb-O2`, 427 that were
    undecided agree and 95 differ, and none that agreed changed.
  - [x] The check reads a call by its distance, as `call $+0x217a4`,
    and the IL names the PowerPC calls through a PLT stub and to a local
    entry. `powerpc-gcc-O2` went from 554 functions that agree to 1228,
    and over the PowerPC and mixed builds 1185 that were undecided agree,
    14 that differed agree, and 180 that were undecided differ.
  - [x] A branch after a PowerPC record form, as `mr.`, names its test,
    as `if (r31 == 0)`, so the check reads it from the registers: 626
    functions of the PowerPC builds that were undecided agree, and 100
    differ.
  - [x] The check works out the flags of an add or a subtract whose line
    does not say that it writes them, as `subs r0, r0, #0` shows as `r0 =
    r0 - 0`, also where the high IL folds a call into it, and reads a
    compare inside a condition as one that sets the flags. Over the ARM,
    AArch64 and mixed builds, 1116 functions that were undecided agree
    and 57 differ.
  - [x] The tree holds a byte inside a text, as `&"%s:%d: %s"[7]`, as
    `Symbol::TextAt`. The IL names a slot before it reads its bytes as a
    text, and shows a constant that sizes a frame as a number. Over the
    builds, 709 functions that were undecided agree and 64 differ.
  - [x] The check writes an operation on memory, as `[esi + 0x8] =
    load.32 [esi + 0x8] + 1`, at the width that it loads there: on x86
    and i686, 374 functions that were undecided agree and 28 differ.
  - [x] No view and no check reads a line through the parser. `hil.rs`
    keeps a line that holds a part as text as `Line::Raw` after its text
    steps, in place of reading it again; on the 186 libraries no line of
    either view changed, and the count snapshots of `tests/meaning.rs`
    did not change. `meaning` runs a tree with a part held as text up to
    that part, and reads the target of a raw `bdnz` and the constant of a
    raw `push` by themselves. `tests/il_tree.rs` locks the lines of each
    view that hold a part as text, in place of `hil_text__hil_tree.snap`
    and `tests/tree_parse.rs`.
  - [x] Delete the parser. The tests of `hil.rs` and of `meaning` build
    their lines with the short builders of `make.rs`, as `set("x0",
    load(64, n("x1")))`, which the parser wrote out once from the text of
    each line. The fuzz test of `meaning` checks the IL and the high IL of
    random A64 code, in place of random text.
  - [x] Drop the text steps of `hil.rs` (`rename_text`,
    `replace_read_once`, `simplified`, `FoldValue::Text`). The tree holds
    each part that it held as text on the backports: a pair of registers
    as `r1:r0` and `hi:lo`, a lane as `d0[1]`, a float as `#1.0`, an
    aligned address as `[r3:64]`, a place in a text as `["local"[4]]`,
    an x86 string as `dword ptr [esi]`, a select on a bit of the PowerPC
    condition register as `cr0.lt ? r4 : r5`, and the MIPS operators
    `u*`, `u/`, `%` and `u%`. Only the instructions that the IL does not
    lift hold text now, 58882 of 3533493 IL lines, and the high IL reads
    no statement from them. Without the text steps, no line of the
    backports changed but for a load of a list of registers at a place on
    the stack, which keeps its width, as `{d16, d17} = load.64 var_30`,
    on `smallvec` for `thumb-O2`.
- [ ] Fix the faults of the next entry on the tree, one in each commit.
  Each fix changes the hash snapshot, and must move the count snapshots
  of `tests/meaning.rs` toward more functions that agree, with no more
  that differ on any architecture. The high IL keeps `arg2.32` to show
  that the code reads 32 bits of `arg2` (decided on 2026-12-02, over
  `(int)arg2` and `w(arg2)`).
  - [x] A copy of the low half of the result passes `ret.32`, which took
    the functions of `aarch64-gcc-O2` that differ from 74 to 44, and of
    `aarch64-O2` from 64 to 40.
  - [x] A value folded into a read of a role at a width, as a call into
    the `ret.32` of `if (lua_type(arg1, arg2) > 0)`, keeps that width on
    the tree as `Expr::AtWidth`, which prints as the value alone. The
    check reads a place on the stack at the width of the other operand,
    as `compare(w27, var_22a8)`. This took the functions of
    `aarch64-gcc-O2` that differ from 44 to 24, of `aarch64-O2` from 40
    to 16, and of `x86_64-gcc-O2` from 54 to 48.
  - [x] A copy of the low half of an argument, as `mov eax, esi`, holds
    `arg2.32`, and a 64-bit read of it keeps the width 64 on the tree, as
    `rax = arg2.32 << 4`. A value folded into a read of a register
    narrower than a pointer, as `eax`, keeps the width of the register.
    Where two paths meet, a register that holds an argument on one and
    its low half on the other holds the low half. This took the functions
    that differ of `aarch64-O2` from 16 to 4, of `aarch64-gcc-O2` from 24
    to 10, of `x86_64-O2` from 100 to 26, and of `x86_64-gcc-O2` from 48
    to 36.
  - [x] On MIPS, the caller reads the result after the delay slot of a
    return, so a slot that stores `v0` keeps it, and a slot that writes
    `v0` ends the value before it. This took the functions that differ of
    `mips-gcc-O2` from 150 to 130, of `mipsel-gcc-O2` from 138 to 118,
    and of `mips16-gcc-O2` from 522 to 498.
  - [x] A load of a whole register from a place that holds an argument
    shows the argument, and the arguments that a MIPS16e `save` stores
    stay in their places over a call where the function takes no address
    in the caller's area. This took `mips16-gcc-O2` from 498 to 274.

## Check that the high IL computes what the IL computes

The high IL folds statements, replaces registers with `arg1` and `ret`,
and works out operations on two constants. A wrong fold shows a value
that the code does not compute.

`hereticus-view/src/meaning` now checks this on each architecture that
the backports build for. The IL and the high IL print one syntax, so one
parser reads both views, and one evaluator runs them on the same random
registers and memory. `meaning/registers.rs` names the registers of each
architecture and says where a call finds its arguments, and a MIPS
branch runs its delay slot. The check compares what a caller can see:
the stores off the stack, the calls and their arguments, the way each
branch goes, and the result at the return.

`tests/meaning.rs` locks the counts of each architecture on the C and
C++ backports that GCC built at -O2, on 32 inputs each, in
`tests/snapshots/meaning__meaning_any.snap` and
`meaning__meaning_sign_extended_32.snap`. The second gives 32-bit
inputs, sign-extended, which sets apart the width that the high IL does
not show (see below). With those inputs, AArch64 has 1404 functions that
agree, 114 that differ and 324 that are undecided, out of 1842.
`examples/hil_meaning.rs` prints the counts; `ARCH=mips` prints each
difference of one architecture, and `INPUTS=32` gives the second inputs.
The check found these faults of the high IL:

- [x] `arg2` and `ret` do not show their width. The high IL showed `w1`
  and `x1` both as `arg2`, so `if (arg2 <= 0)` read as a 64-bit test
  where the code tests 32 bits. A role now shows the width of a narrower
  read, as `arg2.32`, which took the functions of `aarch64` that differ
  with any inputs from 298 to 86, and of `x86_64` from 316 to 112.
- [x] A copy of an argument hides, but a read of it after a call still
  shows the register: in `deflatePending` and `inflateResetKeep` of zlib
  the high IL hid `x4 = x0` and then read `x4`. GCC keeps `x4` over
  the call because it knows the callee, a function of the same file. The
  copy now stays where a call that the convention lets change the
  register leaves it live, which took the functions of `aarch64` that
  differ from 340 to 320, and lowered nine other architectures.
- [x] A call folded into a later line moves past the loads between: in
  `str_upper` of Lua, `__ctype_toupper_loc()` folded into a load after
  `w3 = load.8 [x21 + x20]`, which the code runs after the call. A line
  that a call folded into now keeps its place as the call does, which
  took the functions of `aarch64` that differ from 346 to 340.
- [ ] A call shows argument registers whose writes folded away, as
  `lua_remove(arg1, -0x2, x2, x3, x4, x5)` in `luaL_findtable` of Lua,
  where `lua_remove` takes two. Part done: the arity that the code of a
  callee gives now reads the arities of the functions it calls, from
  `CallFacts::exact_arities`, so a register that the callee keeps over
  its own call, as `x6` of `lua_remove`, no longer reads as an argument.
  `luaL_findtable` now shows `lua_remove(arg1, -0x2)`, and the functions
  that differ went down on nine architectures, as `aarch64` from 320 to
  298 and `powerpc64` from 334 to 306. Left: a call whose callee reads
  an argument register that a fold before it hid, as `luaC_step(r5, r1)`
  in `luaX_newstring` of Lua on A32, where the write of `r1` folded away.
  Done for one cause on A32: the count of a callee took a write on a
  condition, as `if (lt) r2 = …` before `blt`, as a read of the register,
  so `lua_settop` read three. It now follows the write to the branch on
  the same condition. This took `armv5-gcc-O2` from 268 functions that
  differ to 224, and `armv6-gcc-O2` from 234 to 192.
  Two more causes on A32 and T32: a library that mixes the two read the
  code of a callee in the instruction set of its caller, and a push of
  `r3` beside the kept registers, which keeps the stack aligned, read as
  an argument and as the spill of `va_start`. This took `mixed-O2` from
  274 functions that differ to 190, `mixed-gcc-O2` from 180 to 88, and
  `thumb-gcc-O2` from 160 to 66.
- [x] A fold moves a load through `pc` to another line, where `pc` reads
  as another address: on ARMv5 and ARMv6 the high IL showed `if (arg2 >=
  (load.32 [pc + N])) goto …`. A value that reads `pc` now folds nowhere,
  which took the functions of `armv5` that differ from 358 to 284, and of
  `armv6` from 322 to 246. The IL now shows the value of a word of a
  literal pool that holds no address, as `r1 = -0x2713`, which took
  `armv5-gcc-O2` from 224 functions that differ to 117, and
  `armv6-gcc-O2` from 192 to 86. It let the check run further in
  `inflate` of zlib on `cortex-m0-O2`, which now differs at
  `store.32 [r5 + 0x44] = r0`, where the high IL reads `var_38` and the
  IL `load.32 [sp + 0x70]`: left to read.
- [x] On i686, a call showed the places on the stack that hold its
  arguments, as `luaL_checkany(var_1c, var_18)` in `luaB_pcall` of Lua,
  where the code pushes `esi` and 1. A `pop eax` that drops the
  arguments of another call made the place read as one the code loads
  from again. A load into a register that no code reads now loads no
  place, which took the functions of `i686` that differ from 542 to 316.
- [x] Not of the high IL, but seen on the way: the IL named an address
  as a text where it is none, as `x1 = load.64 ["bad constant"]` in
  `lua_replace` of Lua. `track_pages` of AArch64 let a register after a
  return hold any page it took, also where only forward branches reach
  the code; it now does so only where a branch back or a jump through a
  register can reach it.
- [ ] Also of the IL: it showed `push`, `pop`, `cdqe` and `setne al` of
  x86, and `bctrl`, `bdnz` and `mfcr` of PowerPC, as the decoder prints
  them. `push` and `pop` now show as a store or a load and the move of
  the stack pointer, which took the functions of `i686-gcc-O2` that
  agree from 526 to 866. The x86 widenings, `setCC` and a compare of
  memory, and the PowerPC `bctrl`, `bctr`, `bdnz` and `bcl` lift too.
  The x86 `cmovCC` of two registers lifts too, as a select on a
  condition of the IL. Left raw: `cmovCC` from memory, the x87 floating
  point, and the PowerPC `mfcr`, `mtcrf` and `crclr`.
- [x] More faults of the high IL that the lifted code showed, each fixed:
  a load or a store of a place on the stack that dropped its width where
  the register is wider (`load.8 var_39`, `store.32 var_10 = arg2` on
  big-endian PowerPC64), and a branch that read `[rsp + 0x8]` after the
  moves of the stack pointer that the high IL hides. And gaps of the
  check: flags that an instruction writes where its line does not say so
  (`esi = -esi`), the first arguments of a local function of i686 in
  `eax`, `edx` and `ecx`, and the width of a shift. Over all builds,
  with 32-bit inputs, 407 fewer functions differ and 607 more agree than
  before these.
- [x] Three faults that more lifted code showed: a value folded into a
  compare whose branch names the register in its test (`lua_newthread`
  of Lua on x86-64), a value folded into a branch whose delay slot shows
  first and writes what the value reads (`lua_type` on Clang's MIPS), and
  a register that a call in memory goes through, whose load hid
  (`XMLNode::Value` of tinyxml2). Over all builds, 592 fewer functions
  differ and 1119 more agree. The check reads these few, but the IL should lift them. It also
  shows `test byte ptr [rsi + 9], 3` as `flags = [rsi + 0x9] & 3`, which
  names no width.

- [x] Not of the high IL, but of the check: it ran an operation that the
  PowerPC IL spells as a function, as `r4 = extsw(r4)`, `rlwinm` or
  `cntlzw`, as a call, which wrote a random result to `r3` and showed a
  call that the code does not make. The check now computes the sign
  extensions, the counts of leading zeros, the high halves of products
  and the rotates under a mask, and stops on the float ones. Functions
  that differ: `powerpc64-gcc-O2` from 282 to 132, `powerpc64le-gcc-O2`
  from 252 to 102, `powerpc64le-O2` from 162 to 36, `powerpc-gcc-O2` from
  96 to 72, and `powerpc-O2` from 44 to 4. Four functions on each of four
  builds now run a loop past the step limit, where a wrong result ended
  it before, and turn undecided.

- [x] Not of the high IL, but of the check: the IL of T32 puts the
  address of a slot of the global offset table in a register, as
  `r0 = &@_ZTVN8tinyxml27XMLNodeE`, and loads through it. The check gave
  that load random bytes, but gave `load.32 [@_ZTVN8tinyxml27XMLNodeE]` of
  the high IL the address of the symbol, so each destructor that stores
  its vtable differed. The check now gives `&@name` and `@name` one
  address, and a load of a pointer from it gives `&name` until the
  function writes there. Functions that differ: `thumb-O2` from 172 to
  98, and `mixed-O2` from 190 to 124.

- [x] A call that runs on a condition, as the T32 `blxne`, showed as
  `if (ne) call _ZdaPv`, with no arguments, so the check compared each
  argument register, as an `r1` that an earlier call left. It now shows
  as `if (ne) _ZdaPv(r0)`. A setting on the same condition folds into
  it, and a setting that the path past the call reads stays. After the
  call, a register holds what it holds on both paths, so `r0` is no
  longer `ret`. Functions that differ: `thumb-O2` from 98 to 48,
  `mixed-O2` from 124 to 80, `arm-O2` from 84 to 62, `armhf-O2` from 40
  to 18, and `armv5-O2` and `armv6-O2` 2 fewer.

- [x] Not of the high IL, but of the check: a call changed only `r0`,
  but soft-float A32 code gets a `double` back in `r0` and `r1`, as from
  `acos`, and passes `r1` on. Where the high IL folded an earlier
  `r1 = 1` into a call, the check saw `r1` differ. A call now gives a
  new value to the high half of a result of two registers: `r1` of A32
  and T32, `edx` of i686, and `r4` of 32-bit PowerPC. Functions that
  differ: `arm-O2` from 62 to 18, `armv5-O2` from 94 to 22, `armv6-O2`
  from 54 to 14, `mixed-O2` from 80 to 34, `thumb-O2` from 48 to 36,
  `powerpc-gcc-O2` from 72 to 60, and each other A32 and T32 build
  fewer. On MIPS the same rule for `v1` made two builds 2 worse, so MIPS
  keeps `v1` over a call.

- [x] Not of the high IL, but of the check: a call of the IL passes each
  argument register, as one that holds what an earlier call left, as
  the `a1` that MIPS16e code passes to `lua_pushnumber`. The high IL
  folds the setting of such a register into the earlier call, so the
  check saw it differ. A call can change each argument register, so no
  callee reads one that no line wrote since the last call, and the check
  no longer compares it. Functions that differ: `powerpc-gcc-O2` from 60
  to 10, `powerpc64-gcc-O2` from 136 to 74, `powerpc64le-gcc-O2` from
  104 to 70, `mips16-gcc-O2` from 166 to 110, the other MIPS GCC builds
  12 fewer, and each A32 and T32 build 4 to 14 fewer.
- [x] With the rule above, a new value of `v1` at each call made
  `mips16-gcc-O2` 6 better, but `constructor` of Lua on `mips-O2` and
  `mipsel-O2` then differed. The cause was in the high IL: it folded
  `s3 = s3 & v1` from the delay slot of a `jalr` into a line after the
  call, where `v1` holds what the call gave. A value set in the delay
  slot of a call now folds past the call only where it reads no memory
  and no register that the call can change. With both, functions that
  differ: `mips-O2` from 20 to 12, `mipsel-O2` from 22 to 14,
  `mips-gcc-O2` from 94 to 82, `mipsel-gcc-O2` from 96 to 84, and
  `mips16-gcc-O2` from 74 to 66.

- [x] Not of the high IL, but of the check: it ran the MIPS `ext`, `ins`,
  `seb`, `seh` and `wsbh`, and the A32 `bfc`, as calls, which the IL
  spells as functions. It now computes them. Functions that differ:
  `mips-gcc-O2` from 82 to 66, `mipsel-gcc-O2` from 84 to 68, and
  `arm-O2`, `armhf-O2` and `mixed-O2` 2 fewer. `patchlistaux` of Lua on
  `mips-O2` and `mipsel-O2` now runs a loop past the step limit and turns
  undecided.

- [x] Not of the high IL, but of the check: a constant shifted took the
  width of the place, so in `store.8 [arg1 + 0x6] = (1 << arg2) | …` of
  `luaT_gettm` the amount counted modulo 8, though the code shifts in a
  register of 32 bits. A constant shifted now takes at least 32 bits.
  Functions that differ: 2 fewer on each A32, MIPS and 32-bit PowerPC
  build that the change touched, as `powerpc-O2` from 4 to 2.

- [x] Not of the high IL, but of the check: a call of a function by its
  name went to a hash of the name, but a call through a register that
  holds the word of a slot, as `jalr t9` of MIPS after
  `t9 = load.32 [@strlen]`, went to `&strlen`, so where the high IL
  named the callee, the calls differed. A call by name now goes to the
  address of the function. Functions that differ: `mips-gcc-O2` from 64
  to 24, `mipsel-gcc-O2` from 66 to 26, and `mips16-gcc-O2` from 66 to
  62.

- [x] An argument that a setting of a narrow register folds into, as
  `lea esi, [rax - 1]` before `lua_pcall` in `luaB_pcall`, lost the width
  of that register on the tree, so `&[ret - 0x1]` read 64 bits. The fold
  into a call now keeps the width as a fold into a later line does. The
  text does not change. Functions that differ with any inputs:
  `x86_64-gcc-O2` from 42 to 12, `x86_64-O2` from 26 to 8, and each
  AArch64 build 2 fewer.

- [x] The T32 lift of a 16-bit add or subtract that names its
  destination once, as `subs r3, #1`, read no register, so the liveness
  did not see the read of `r3`, and the high IL folded `r3 = ubfx(…)`
  into the `cbz` before it. The lift now reads the destination.
  Functions that differ: `thumb-gcc-O2` from 38 to 12, `thumb-O2` from
  32 to 18, `mixed-gcc-O2` from 32 to 14, `mixed-O2` from 22 to 14, and
  `cortex-m3-O2` from 10 to 0. Across builds, one wrong pair of
  `O2/gcc-O2` is gone, and one more place hint is wrong.

- [x] A setting of an argument register folded into the call, though
  code after the call reads the register again, as `a3` of `lua_insert`
  for MIPS16e: GCC knows that a local callee keeps it, and the MIPS
  kernel `__raw_copy_to_user` gives back a count in `a2`. The liveness
  takes the call to change the register. Such a setting now stays.
  Functions that differ: `mips16-gcc-O2` from 62 to 58. The HIL of
  `sub_267c` in `real-life-reports/cve-2025-62525.md` now shows
  `a2 = 0x14` before the copy.

- [x] Not of the high IL, but of the check: a shift by a register took
  its amount modulo the width of the value, as x86, MIPS and AArch64
  do. A32 and T32 read the low byte of the amount, and PowerPC `slw` the
  low 6 bits, and an amount as wide as the value or wider shifts each
  bit out, as in `luaT_gettm` of Lua for PowerPC. The check now does so
  for those architectures. Functions that differ: 2 fewer on each 64-bit
  PowerPC build, and `powerpc64le-O2` from 30 to 24.

- [x] The high IL showed `sp + r2` for `add r1, sp, r2` after
  `mov r2, #4`, as in `DumpString` of Lua for A32, though it hides the
  lines that move the stack pointer, so `sp` read its value at the entry.
  It now names the place, `&var_14`, where the straight path before set
  the register to a constant. Functions that differ: `armv5-gcc-O2` from
  35 to 27, `armv6-gcc-O2` from 30 to 22, and `arm-gcc-O2` and
  `armhf-gcc-O2` from 22 to 16.

- [x] Not of the high IL, but of the check: a MIPS16e `save a0, a1`
  stores the register arguments into their homes in the area of the
  caller, as in `XMLText::ShallowClone` of TinyXML-2. The high IL hides
  the `save` and reads the home as `arg_4`, and the check gave it random
  bits. The check now puts each register argument of 32-bit MIPS in its
  home at the entry. Functions that differ: `mips16-gcc-O2` from 58 to
  12.

- [x] The liveness of the high IL took a return that runs on a
  condition, as `bgtlr` of PowerPC in `index2adr` of Lua, as a branch
  that reads nothing. It folded the setting of the result into the
  compare before it. Such a return now reads the result. Functions that
  differ: 56 fewer, as `armv5-O2` from 14 to 4, `arm-gcc-O2` from 16 to
  8, and 2 fewer on each 64-bit PowerPC GCC build.

- [x] A 32-bit load that folds into a read of a 64-bit register, as
  `(load.32 [r30 + 0x50]) << 1` of `deflateReset` of zlib for 64-bit
  PowerPC, held no width on the tree, and the check shifted it at 32
  bits. The register holds the load widened, and the code shifts all 64
  bits. The fold now keeps the width of the register on the tree.
  Functions that differ: `powerpc64-gcc-O2` from 28 to 14,
  `powerpc64le-gcc-O2` from 28 to 16, and `powerpc64le-O2` from 24 to
  14.

- [x] The high IL of MIPS named `ret` in a line of the delay slot of a
  call that folds past the call, as `s0 = (ret << 2) + @0x2cacc` after
  `ret = luaL_optinteger(…)` in `f_setvbuf` of Lua. The slot runs before
  the call, and `s0` held the result of the call before. Such a line now
  names the register. Functions that differ: `mips-gcc-O2` from 24 to
  18, and `mipsel-gcc-O2` from 26 to 20.

- [x] The liveness of the high IL took a call to change each register
  that the convention does not keep. GCC knows that a function in the
  same file keeps some of them, and reads one after the call, as `t0`
  after `bal luaH_getnum` in `luaH_getn` of Lua for MIPS. The high IL
  dropped the setting `t0 = t0 u>> 1`, as it folded into the slot of the
  branch. A call now changes the arguments and the two registers of the
  result alone, except on 32-bit x86, where a thunk as
  `__x86.get_pc_thunk.cx` writes a register that the call does not
  name. Functions that differ: `mips-gcc-O2` from 18 to 10,
  `mipsel-gcc-O2` from 20 to 12, and `mips16-gcc-O2` from 12 to 10.

- [x] The setting of an argument moved into its call past a return on a
  condition, as `mov r0, r4` past `popeq {r4, …, pc}` in `luaF_close` of
  Lua for A32, though the return reads `r0`. The check of what reads the
  register between the setting and the call now counts the result that
  a return reads. Functions that differ: `armv5-gcc-O2` from 21 to 19,
  and `armv6-gcc-O2` from 16 to 14.

- [x] The high IL hides the lines that move the stack pointer, but it
  showed a read of it in other lines, as `sp + (r3 lsl 2)` in
  `XMLUtil::ConvertUTF32ToUTF8` of TinyXML-2 for A32, where `sp` then
  read its value at the entry. Such a read now names the place that the
  stack pointer points to, as `&var_30`. Functions that differ: 48 fewer,
  as `armv5-gcc-O2` from 19 to 7, `mixed-gcc-O2` and `thumb-gcc-O2` from
  12 to 2.

- [x] A branch right after a jump or a return named its test from the
  compare before it in line order, though control reaches it only by a
  branch, as `if (r9 == 0)` for the `beq` after `b $+0xc` in `gz_write`
  of zlib for PowerPC, which tests what `subf. r29, r30, r29` sets, and
  `if (r4 == 4)` in `lua_objlen` of Lua for PowerPC, which tests
  `r4 == 5`. Such a line now takes the compare of the branches that go
  to it, where each comes before it and follows the same compare.
  Functions that differ: 2 fewer on each 64-bit PowerPC GCC build.
  Branches in `tconcat` of Lua now name their test on x86-64, AArch64
  and T32.
- [ ] Decode the VSX moves of PowerPC, as `mfvsrd r5, vs1` before
  `fprintf` in `g_write` of Lua for 64-bit PowerPC. `yaxpeax-power`
  decodes no VSX, and an unknown line makes the high IL forget what each
  register holds, so `load.64 [r1 + 0x60]` names no place.

- [x] The high IL named a read of `ch`, which holds bits 8 to 15 of
  `rcx`, as the low byte of the role that `rcx` held, as `arg2.8` after
  `mov ecx, esi` in `_tr_tally` of zlib for x86-64. It now reads
  `arg2 u>> 8` at 8 bits. Functions that differ: `x86_64-O2` from 8 to
  4, and `x86_64-gcc-O2` from 12 to 8.

- [x] The high IL of MIPS folded a call that reads memory into a branch
  whose delay slot stores, as `fclose(load.32 [ret])` into the branch
  after it in `io_fclose` of Lua, whose slot holds `sw zero, 0(s3)`. The
  slot shows before the branch, so the store came before the load of the
  argument from the same place. Such a value now stays out of the
  branch. Functions that differ: `mips-O2` from 10 to 8, and
  `mipsel-O2` from 12 to 10.

- [x] Not of the high IL, but of the check: a store of two values, as
  `strd r3, r0, [r1, 0x4]` in `lua_rawgeti` of Lua for T32, stored the
  first before it read the second. The high IL shows the load that `r0`
  holds in its place, and where the places overlap, the load read the
  new value. The check now reads each value first. Functions that
  differ: 20 fewer on A32 and T32, as `thumb-O2` from 14 to 6 and
  `mixed-O2` from 10 to 4.

- [x] The high IL showed `rldimi r4, r4, 0x20, 0` as `rldimi(r4, 0x20,
  0)`, as in `luaX_setinput` of Lua for PowerPC. An insert keeps the
  bits of its destination outside the mask, so it reads the destination,
  but the view took the source of the same register for it. The check
  then ran `rldimi` with three operands as a call, which wrote `r3`. The
  view now names the destination first, as `rldimi(r4, r4, 0x20, 0)`.
  Functions that differ: `powerpc64-gcc-O2` from 12 to 10, and
  `powerpc64le-O2` from 14 to 12.

- [x] A PowerPC branch on a field of the condition register named the
  last compare, also of another field, as `if (r3 u<= 0)` for
  `ble cr2, $-0x34` in `luaL_openlib` of Lua, which tests what
  `cmpwi cr2, r29, 0` wrote before two calls. A branch now names a
  compare only of the field it tests. Functions that differ: 4 fewer on
  PowerPC. 30 functions go from agree to undecided: the check has one
  set of flags, so its IL read the wrong compare too, and agreed by
  chance.
- [ ] Keep the last compare of each field of the PowerPC condition
  register, in the high IL and in the check, so that `ble cr2` names
  `r29 <= 0`, and the check reads the flags of `cr2`.

- [x] A setting of an argument moved into the call, though code after
  the call reads the register past a branch, as `a1 = arg1` before the
  `jalr` in `inflateResetKeep` of zlib for MIPS16e, read after
  `bnez v0`. The check of a later read now searches each path after the
  call for an argument register. It also takes the call to write `r1` on
  A32, the high half of a double result, so `r1 = 1` before
  `luaL_checknumber` in `math_abs` of Lua folds into the call. Functions
  that differ: `mips16-gcc-O2` from 10 to 8, `powerpc-gcc-O2` from 8 to
  6, and `cortex-m0-O2` from 3 to 2.

- [x] The MIPS lift did not read `mfhc1` and `mthc1`, which move the
  high half of a double, as `mfhc1 a2, $f0` before `sprintf` in
  `str_format` of Lua. An unknown line makes the high IL forget what
  each register holds, so after it `sp` read its value at the entry, as
  in `sp + 0x2024`. The lift now reads both, and the high IL shows
  `mfhc1(fv0)`. Functions that differ: `mips-O2` and `mipsel-O2` from 8
  and 10 to 2, and `mips-gcc-O2` and `mipsel-gcc-O2` from 10 to 4. The
  check does not model `mfhc1`, so these are now undecided.

- [x] The high IL of MIPS hid a copy of an argument into `v0` in the
  delay slot of a return, as `XMLText::ToText` does with
  `or v0, a0, zero` after `jr ra`, as nothing after the slot reads `v0`.
  The caller reads it. Functions that differ: 24 fewer on each MIPS
  build, as `mips-O2` from 44 to 20 and `mips16-gcc-O2` from 110 to 86.

- [x] Not of the high IL, but of the check: the 64-bit PowerPC `cmpw`
  compares the low 32 bits, but the IL shows it as `compare(r9, r10)`,
  as it shows `cmpd`, and the branch on it as `if (r9 <= r10)`. The
  check compared the whole registers, so where `addi r9, r9, 1` carried
  past bit 31, as in `MemPool::Alloc` of tinyxml2, the IL took the other
  way. The check now takes the width of each compare from its lift, for
  the compare and for each branch that reads its flags. Functions that
  differ: `powerpc64-gcc-O2` from 74 to 32, `powerpc64le-gcc-O2` from 70
  to 32, and `powerpc64le-O2` from 38 to 30.

- [x] The high IL of MIPS16e hid a load of an argument into `v0` before
  a `restore`, as in `luaL_optlstring`: a `restore` has no plain lift,
  so the walk for a read of the copy took it to write `v0`, and stopped
  before the return. It now takes a `restore` to write the registers it
  restores and the stack pointer. Functions that differ:
  `mips16-gcc-O2` from 86 to 74.

- [x] Not of the high IL, but of the check: a jump to an address below
  the function, as the x86-64 `jne` to the throw of `operator new[]` in
  `XMLDocument::NewUnknown`, went to the first line of the function, as
  a jump to a hidden instruction goes to the next line shown. The run
  then ran the function again, and the views differed. The check now
  ends the run at such a jump. Functions that differ: `i686-gcc-O2` from
  24 to 10, and `x86_64-gcc-O2` from 56 to 42.

- [x] On MIPS16e, an argument that `save` stores in the area of the
  caller lost its role at a store through an unknown pointer, as in
  `luaF_close`, which read `arg_4` where the code reads `arg2`. Where the
  function takes no address in that area, no such store reaches it. This
  took `mips16-gcc-O2` from 288 functions that differ to 166. A pointer
  to a function with bit 0 set, as a GOT slot of a MIPS16e or T32
  function holds, now names the function for the results that calls
  read.

What the check does not model leaves a function undecided: the vector
and floating point registers, values of 128 bits, loops that the random
inputs do not end in 10000 statements, words of data in the code, and
the lines it cannot parse, as `x1 = &"luaopen_%s"[8]`. A `return` does not show its value, so the
check compares `x0` where some caller reads the result. A function no
caller in the binary calls counts as one that gives a result, and a
`void` one of these can differ at its return, as `lua_replace`.

The next steps:

- [x] Run the IL and the high IL of each function on random inputs and
  compare them, on each architecture.
- [x] Build the high IL as a tree, as the entry above plans. The check
  runs the trees and needs no parser, and each fault of the list above is
  fixed on the tree.
- [ ] Prove a fold for all inputs, or find the inputs on which it is
  wrong, with z3 bit vectors. Make the operations of the evaluator
  generic over a trait for a bit vector first, and fork a run at each
  branch whose condition is no constant. On a tree, a fold is one
  expression that replaces a sequence of statements, so z3 can prove each
  fold alone.
- [ ] Lift what the IL shows raw, as the x86 `push` and the PowerPC
  `bdnz`, so that the check needs no reading of raw instructions.
- [ ] Run the check on the binaries of `real-life-reports`.
- [x] Run the check on what Clang builds too. `tests/meaning.rs` reads
  the builds of Clang at -O2 (`<arch>-O2`) next to those of GCC
  (`<arch>-gcc-O2`), and locks their counts by build. Clang's `i686-O2`
  was almost all undecided, as its PIC code reads its own address with
  `call $+5; pop ebx`, which the check took as a call of a branch target.
  The call now lifts as the `push` of that address that it makes, which
  took the functions of `i686-O2` that agree from 154 to 1184.
- [ ] Read the differences of the Clang builds, as those of GCC were
  read, and run the check on the other levels (`-O1`, `-O3`, `-Os`).
  Clang's `i686-O2` is read in part. Done: a local function takes its
  first arguments in `ecx` and `edx` (LLVM `fastcc`), a narrow load folded
  into a place on the stack keeps the width of the store, and the checker
  takes `&arg3` as the address of an argument on the stack. The test
  counts no function of `i686-O2` that differs. Left: the other Clang
  builds and the other levels. Run
  `ARCH=i686-O2 INPUTS=32 cargo run --release --example hil_meaning`,
  and `meaning_one` on one function.
- [ ] Read what is left of ARM GCC. The checker follows `pc = pc + (r0
  lsl 2)` into its case, and reads the bytes of the table, and
  `armhf-gcc-O2` had 12 functions that differ, from 50 before the checker
  ran the cases; `armhf-O2` has 2. A call through an argument register
  now passes no argument from there on, which took `armhf-gcc-O2` to 10,
  and a call of `longjmp` or `exit` ends its path, which took it to 8.
  Left:
  - [ ] `r1 = sp + r2`, where `r2 = 4` also passes the size to
    `luaZ_read`, shows the stack pointer, which the high IL does not
    move. What a register holds has no constants yet, so the high IL
    cannot name the place, as `&var_c`.
  Run `ARCH=armhf-gcc-O2 cargo run --release --example hil_meaning`.

The `u64` semantics is also the start of the emulator that the entry
above asks about. Later, the same semantics can check the lifters against
a reference: Isla runs the Sail model of AArch64 symbolically and gives
SMT terms, and the `unicorn-engine` crate runs all the other instruction
sets that this project lifts. A proof in Lean costs more than these: the
lifter would have to be in Lean, and only AArch64 has a model there
(LNSym).

## Make the IL diff show less that did not change

Many of the lines that the IL diffs show as removed or added have the
same text on the other side of their function, but few of them are near
that line (`RESEARCH.md`, "The kinds of lines that the IL diff shows as
removed or added"), so a fold of lines that moved a short way takes
little. What is left is mostly code that the compiler put in other
registers or other places of the stack, which only the values on all
paths of the function can tell apart from a change.

## Find the changes on the IL or the high IL

The diff and the ranking of the changed functions work on the
instructions. Find out whether the IL or the high IL finds the diff, or
the changes that matter, better. The high IL folds away the registers that
a compiler picks and the moves of the stack pointer, so two builds of the
same source can show the same lines where their instructions differ.
Measure it on the published fixes of `real-life-reports` and of the
backports: how many lines each view shows as changed, and the rank of the
function that holds the fix.

## Make the high IL of a kernel fast again

`slow_a_kernel_stays_responsive` of `hereticus-cli/src/tui/mod.rs`, which
only `just test` runs, gives the IL and the high IL of the longest pair
of the OpenWrt kernels about 6.5 s, where master took just under 5 s, so
the limit is 7 s for now. Take it back to 5 s. `examples/hil_time.rs`
times each stage on the longest function: `il_statements_in` takes about
200 ms, and `hil_statements_in` about 535 ms, where master took 400 ms.

## Prepare the functions of a large binary faster

The functions of each binary are now prepared and hashed on every core,
and the pairs of identical shape assessed so, which took the comparison
of two iPhone kernels from 13.8 s to 3.4 s (`RESEARCH.md`, "Preparing
the functions in parallel"). Of what is left, preparing takes 1.4 s, and
the interning in it runs on one thread to keep the numbering the same in
every run; the stage of identical shape takes 0.45 s, the search for
pairs by unique references 0.5 s, and the realignment by context 0.3 s.
