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

`--image` reads one library of a cache, and is checked on the arm64e caches
of iOS 15.3 and 15.3.1. What is left:

- Check a cache of iOS 16 or later, with its data and its symbols in files
  of their own and its pointers of version 5. Only the small cache of the
  tests has that layout. The caches of iOS 16.6 are in files compressed with
  LZBITMAP, which `7z` does not read.
- Check a cache of macOS and one of x86-64. The code reads their pointers
  and stubs, and only unit tests cover it.
- Find a call that goes through an island of branches in a real cache. Only
  unit tests cover one.
- Compare every library of two caches in one run, and list those that
  changed.

## Recover the last functions of a stripped library

`tests/boundaries.rs` locks how well the scan recovers the functions of the
stripped releases: 105814<!-- from boundaries.rs: exact --> of
105871<!-- from boundaries.rs: functions --> exact, 5<!-- from boundaries.rs: missed -->
starts missed and 5<!-- from boundaries.rs: invented --> invented,
over ARM, Thumb-2, AArch64, MIPS, x86, PowerPC and RISC-V, with the PLT, the lazy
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

## Read the small functions of a raw image that mixes two instruction sets

The scan tells A32 from Thumb-2, and MIPS32 from MIPS16e, in a stripped
or raw image (`hereticus_recovery::sets`, and "Two instruction sets in
one image" in `RESEARCH.md`). `tests/mixed_sets.rs` counts what it still
gets wrong, nearly all in raw images. An A32 function of three
instructions among Thumb-2 joins its neighbour, as the price of two cuts
is more than its words weigh. A cut before a function that makes no
frame can fall 2 to 8 bytes off. A pointer whose bit 0 says Thumb-2 does
not yet move a cut, nor does the unwind index.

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

## Read the rest of MIPS64

MIPS64 release 2 is read in both byte orders, with the n64 and the n32
ABI, and the backports and the releases built by GCC and clang
(`RESEARCH.md`, "MIPS64"). Smallvec is built for n64 alone, as Rust ships
no target for n32. Still to do:

- Read a real firmware image. OpenWrt ships an `octeon` target, whose
  kernel and user space no test reads yet. Its kernel is not PIC and forms
  each address in four parts, which only small objects test.
- Test the instructions of Cavium Octeon (`bbit0`, `baddu`, `cins`, `exts`
  and the like) on compiled code. They are decoded and lifted, and only
  words from LLVM check them.
- Read the words that the decoder leaves unread: the paired-single floats,
  `luxc1`, `suxc1`, `mfc2`, `mtc2` and `jalx`.
- Name the call whose slot of the global offset table is loaded in the
  delay slot of a branch that goes to the call. GCC does this once in Lua,
  in `luaL_optlstring` (`tests/xrefs.rs`), and the page of a text loaded so
  shows as `a1 + @0xffffffffffffeaf0` in the high IL of `auxresume`.
- Keep a call before a branch whose delay slot loads what later code
  reads in MIPS32 code too, as in MIPS64 code. The call can change the
  memory first. This adds a line of high IL in 4 places of Lua and 1 of
  tinyxml2 built by GCC at `-O2` (`folded` in `crates/hereticus-hil/src/hil.rs`).
- Fold the two starts that the scan invents in `doContent` of expat by
  clang for n32.

## Read MIPS32 release 6

MIPS32r6 re-encodes branches, removes `lwl` and `lwr` and the branch
likely forms, and adds compact branches with no delay slot. The decoder
assumes release 2. Few shipped parts use r6, so first confirm a target
worth reading.

## Read the rest of x86

x86-64 and 32-bit x86 ELF are read, with the backports built by GCC and
clang for both, and the releases built as executables that are not PIC
(`tests/nopic.rs`). An Intel Mach-O dylib is read too, alone or as a slice
of a universal binary (`tests/macho.rs`). PE DLLs for x86-64,
32-bit x86 and ARM64 are read, stripped or not, and x86-64 executables
(`tests/pe.rs`), with copies a pass plugin obfuscated, by flattening the
control flow, adding bogus flow, and hiding constants, as a mutation
engine does (`fixtures/obfuscate`). Still to do: the published fixes of `real-life-reports/` for
x86-64, where most of them ship.

## Read the rest of RISC-V

RISC-V is read, 32-bit and 64-bit, little endian, with the backports
built by GCC and clang (`tests/backports.rs`). Still to do:

- Decode the vector extension. Its words stay unread, but keep their
  length.
- Build the harness of smallvec, the Rust project of the backports, for
  RISC-V.
- Check the pairs of a security update that a Linux distribution shipped
  for RISC-V, as `tests/truth_ubuntu.rs` does for ARM. `RESEARCH.md`,
  "RISC-V", counts only the functions found.
- Add a kernel for RISC-V to `fixtures/kernels.py`. The names of a kernel
  and its base are not checked on one.
- Add raw images linked at zero that build addresses with `lui`. The
  matching reads `lui` there as a constant, as in a shared library.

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

`--view il` still shows these as the code prints them:

- NEON work, which the lift names `Vector` only. Commit `8a8a5cc1` holds
  a first version of its statements, which no emulator checked.
- The ARM `teq`, the x86 `rep` strings, `fprem` and `sahf`, the traps, as
  `trap`, `break` and `udf`, and the PowerPC `attn`.
- The PowerPC `popcntd`, which the decoder does not read.

## Pair better across a kernel upgrade

`tests/truth_kernels.rs` checks the pairs of the OpenWrt kernels against
the symbols and the source files in the DWARF of their builds, so a
renamed function, a twin and two static functions of one name each count
apart, and code that the debug file does not describe is left out. Over
the kernels, 0.65%<!-- from truth_kernels: all / wrong% --> of the pairs are
wrong, and at most 0.87%<!-- from truth_kernels: all / at most --> where the
617<!-- from truth_kernels: all / unproven --> pairs only the source file calls
renamed are wrong too. Across a kernel upgrade it is
1.00%<!-- from truth_kernels: 22.03.5/23.05.5 / wrong% --> to
1.59%<!-- from truth_kernels: 21.02.7/22.03.2 / wrong% -->.

Most wrong pairs still join a function the upgrade deleted to one of
similar code. The guessed source files (`RESEARCH.md`, entry 16) undo
such a pair where the other pairs join its two files elsewhere, but not
where both sides sit in one file, or in a file with few other pairs. A
score floor, a floor on the ratio of the sizes, a move to a closer free
function, or a cut-off on the score that chance gives (entry 18) costs
more right pairs than it saves. The pairs by callers and by references
are wrong 7.46%<!-- from truth_kernels: SameCallers / wrong% --> and
3.16%<!-- from truth_kernels: SameReferences / wrong% --> of the time; the pairs by references out of place split too evenly
on their context to undo.

Over the upgrades, 5944<!-- from truth_kernels: upgrades / pairs --> pairs of
functions stay free on both sides, though they share a name and a source
file: about four times the wrong pairs. Of these,
1,256<!-- from truth_kernels: upgrades / close --> score 0.7 or more, and most of
those sit out of place, where the context check undoes them rightly or a
rival scores within 0.03;
624<!-- from truth_kernels: upgrades / identical --> have the same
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
security updates. Of the 114<!-- from truth_ubuntu: all / wrong --> wrong pairs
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

## Check that the high IL computes what the IL computes

`crates/hereticus-hil/src/meaning` runs the IL and the high IL of each
function on the same random registers and memory, and compares what a
caller can see: the stores off the stack, the calls and their
arguments, the way each branch goes, and the result at the return.
`tests/meaning.rs` locks the counts of each build of the backports at
-O1, -O2, -O3 and -Os, in `tests/snapshots/meaning__meaning_any-O2.snap`
and the files beside it. `just quick-test` checks -O2, and `just
slow-test` the others. `tests/truth_meaning.rs` locks the counts of the
binaries of the published fixes, without the Apple ones, and `just test`
runs it after `just truth`. `examples/hil_meaning.rs`
prints the counts: `ARCH=mips` prints each difference of one build,
`INPUTS=32` gives the 32-bit inputs, and `LEVEL=Os` reads the builds at
another level, and `CVES=nginx` reads the published binaries whose path
holds the text. `examples/meaning_one.rs` runs one function.

A fix of the high IL changes the hash snapshot of `tests/hil_text.rs`,
and must move the counts toward more functions that agree, with no more
that differ on any build. The high IL keeps `arg2.32` to show that the
code reads 32 bits of `arg2` (decided on 2026-12-02, over `(int)arg2`
and `w(arg2)`).

What the check does not model leaves a function undecided: the vector
and floating point registers, as the MIPS `mfhc1`, values of 128 bits,
loops that the random inputs do not end in 10000 statements, words of
data in the code, and the parts of a line held as text. A `return` does
not show its value, so the check compares the result register where
some caller reads the result. The page that an AArch64 `adrp` leaves in
that register counts as no result. No function of the backports or of
the published binaries, without the Apple ones, differs now.

- [ ] Give the names left in the tree a type. `Expr::Register`,
  `Expr::Role` and `Expr::Stack` hold the registers, the roles and the
  places on the stack. `Expr::Name` still holds a list of registers, as
  `{d16, d17}`, a system register, as `cpsr`, and a word of the flags, as
  `carry`, and the evaluator of `meaning` still finds a register in its
  file by the name.
- [ ] Show the role of an extended register. The high IL shows `x3 =
  -0x10 - (w1 sxtw 4)` where `w1` is `arg2.32`, unless another
  instruction of the function names `w1` alone: `registers_named` of
  `hil.rs` skips the extended operand. A fix changes the hash snapshot of
  `tests/hil_text.rs`.
- [ ] Give the evaluator the operations that it stops at: `lwl`, `lwr`,
  `swl` and `swr` where the other half is not near, the bits of the
  PowerPC condition register as values, and the x87 and vector registers.
- [ ] Correct what the comparisons with Unicorn and with the p-code of
  Ghidra (`just pcode-check`) found wrong:
  - The evaluator clears all flags but the carry after an x86 `bt`, which
    keeps the zero flag, and a `test` of a byte in memory gives the wrong
    sign flag.
  - x86 `loop`, `loope` and `loopne` have no statement in the IL.
  - An A32 load with `!` and an index that `lsr`, `asr` or `ror` shifts
    does not show the change of the base.
  - The evaluator takes `cmn a, b` as a compare with `-b`, which gives
    another carry where `b` is zero.
  - The evaluator changes the carry at the x86 `inc` and `dec`, which
    keep it, and at the A32 `tst` of a constant, which keeps it too.
  - The evaluator reads `ecx = ecx - 3` of the x86 `add ecx, -3` as a
    subtract, which gives the opposite carry.
  - The 64-bit PowerPC `srawi`, `sraw` and `mullw` read the low words of
    their registers and give a signed result. The IL shows `r9 = r31 >>
    0x1f`, which is right only where `r31` holds a sign-extended word.
- [ ] Read the instructions that the comparison with `llvm-objdump`
  (`just objdump-check words`) found missing. No binary on hand needs many of
  them:
  - PowerPC VSX, as `xxswapd` and `xsadddp`, shows as `(vsx)` with its word,
    and `lq`, `stq`, `lxvp`, `stxvp`, `cmpb` and `popcntd` are unread.
  - ARM: `vsel`, `vmaxnm` and `vminnm`,
    `stlexd`, `rfe` and `srs`.
  - AArch64: `sttp`, `ldtp`, `cbgt`, `bfmmla`, SVE and SME.
  - MIPS: `movf.d`, `movt.d`, `madd.d`, `lwxc1` and the DSP instructions.
- [ ] Run vector and floating point code against Unicorn. The evaluator of
  `meaning` stops at the vector registers, so no check reads the IL of
  NEON, SSE, VFP and VSX. Set random registers, run one instruction in
  Unicorn, and compare the registers that change with the ones that the IL
  says it writes. Values can come later.
- [ ] Run `examples/hil_meaning.rs` on the binaries of OpenWrt, Ubuntu and
  Assemblage that `pcode_check dump` and `objdump_check` read. Their
  compilers and levels are not those of the backports, and both of those
  checks found faults there that the backports do not show.
- [ ] Compare two builds of one source: a program of the backports against
  itself from another compiler or at another `-O` level. No function has a
  fix, so each one shown as changed is noise, and each pair with two names
  is a wrong match. Count both for each pair of builds, and look at the
  most common causes.
- [ ] Run the check on the Apple binaries of `real-life-reports`. Before
  the check read signed pointers, the kernelcache of iOS 15.0.2 had 39
  functions that differ, and nobody looked at them after that.
- [ ] Prove a fold for all inputs, or find the inputs on which it is
  wrong, with z3 bit vectors. The operations of the evaluator, in
  `meaning/bits.rs`, are generic over the trait `Bits`, which `u64`
  implements. The run itself, `Machine` in `meaning/mod.rs`, still holds
  its registers, its memory and its events as `u64`, and must be generic
  too. Then implement `Bits` for a term of SMT-LIB, and fork a run at each
  branch whose condition is no constant, with a bound on the paths. Give
  the text to a pinned z3 release under `~/.cache`, so that no crate
  depends on z3, and run each counterexample on `u64` before it counts as
  a fault. On a tree, a fold is one expression that replaces a sequence of
  statements, so z3 can prove each fold alone.

The `u64` semantics of the check is also the start of the emulator that
the entry above asks about. Later, the same semantics can check the
lifters against a reference: Isla runs the Sail model of AArch64
symbolically and gives SMT terms, and the `unicorn-engine` crate runs
all the other instruction sets that this project lifts. A proof in Lean
costs more than these: the lifter would have to be in Lean, and only
AArch64 has a model there (LNSym).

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

## Lower the limit on the time of a kernel view

`slow_a_kernel_stays_responsive` of `hereticus-cli/src/tui/mod.rs`, which
only `just test` runs, allows 12 µs for each byte of code for the IL and
the high IL of the longest pair of the OpenWrt kernels. The high IL now
takes 29% fewer instructions (`RESEARCH.md`, "The time of the high IL of
a kernel"), so the limit can come down. Run the test on a machine that
runs nothing else, and set the limit from the time it takes there.

## Prepare the functions of a large binary faster

The functions of each binary are now prepared and hashed on every core,
and the pairs of identical shape assessed so, which took the comparison
of two iPhone kernels from 13.8 s to 3.4 s (`RESEARCH.md`, "Preparing
the functions in parallel"). Of what is left, preparing takes 1.4 s, and
the interning in it runs on one thread to keep the numbering the same in
every run; the stage of identical shape takes 0.45 s, the search for
pairs by unique references 0.5 s, and the realignment by context 0.3 s.
