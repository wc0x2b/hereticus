# Methods

This page tells how `hereticus` finds the functions that changed. Each
step is a known method of binary diffing, or of a near field. Each section
names the code that does the step, and its entry in
[`RESEARCH.md`](https://github.com/wc0x2b/hereticus/blob/master/RESEARCH.md).
That file gives the source of each method, and the measurements that
kept it.

## The steps

```text
 before.bin                                          after.bin
     │                                                   │
     ▼                                                   ▼
  unpack ─▶ read ─▶ find functions ─▶ normalize    (the same steps)
                                         │               │
                                         └──────┬────────┘
                                                ▼
                                     pair the functions
                                                ▼
                                     compare each pair
                                                ▼
                                     sort the changed pairs
```

1. [Unpack](#unpacking-firmware) each firmware image, with `--unpack`.
2. [Read](#reading-a-binary) each binary, and
   [find its functions](#finding-functions).
3. [Normalize](#normalizing) each instruction, and
   [lift](#lifting-to-an-il) it to an IL.
4. [Pair](#pairing-functions) the functions of the two binaries.
5. [Compare](#what-changed) each pair, and say what kind of change it has.
6. [Sort](#sorting-the-report) the changed pairs, so that a fix comes
   first.

## Terms

- **Pair**: a function of the earlier binary and the function of the later
  binary that `hereticus` thinks is the same function.
- **Normalized body**: the instructions of a function, with the details
  that a rebuild can change removed. See [Normalizing](#normalizing).
- **Twins**: two or more functions of one binary with the same normalized
  body, as small wrappers that differ only in the function they call.
- **Stub**: a short piece of code that the linker writes for each function
  that the binary imports. A call to `memcpy` goes to the stub of `memcpy`.
  The stub jumps through a slot of the **GOT** (global offset table) to the
  library. On ELF the stubs are in the **PLT** (procedure linkage table).
- **Text**: a string in the binary that the code points to, as a format
  string or a message.

## Unpacking firmware

A vendor ships a kernel compressed, behind a header, and often with a small
decompressor before it. `--unpack stub` takes out the decompressor, and
`--unpack kernel` takes out the kernel it holds. `hereticus` reads these
containers: zImage, FIT, uImage, the sysupgrade tar of OpenWrt, lzma-loader
and TP-Link v2. A zImage can hold its kernel as xz, with any branch filter of
xz, or as gzip or zstd. Some containers give the address that their part loads
at. `hereticus` keeps it as the base of the raw image. binwalk finds such
containers by their signatures in the same way.

Code: [`unpack`][unpack]. See `RESEARCH.md`, A18.

## Reading a binary

`hereticus` reads ELF, Mach-O, PE and raw images. An ELF file with no section
headers, as `sstrip` leaves it, is read through its program headers. The
dynamic segment still gives the dynamic symbols and the relocations.

A library of a dyld shared cache is a Mach-O file whose builder changed it.
Its calls to other libraries go straight there or through a stub with a fixed
target, so `hereticus` follows each call to the first address with a name.
The name is the one that the library imports, then an export of the other
library, then a local symbol. The pointers in the data are links of a chain,
which `hereticus` reads as the loader leaves them. The names of Objective-C
methods to call are in another library of the cache, and are read there.

A call from a PE file to a DLL goes through a slot of the import address
table. It goes directly, or through a thunk that jumps through the slot. The
import directory names the symbol of each slot. The delay-load directory names
each slot of a DLL that loads on the first call. Each thunk thus takes the
name of its import, as the linker gives it. A symbol of 32-bit Windows drops
the `_` or `@` that its calling convention adds, as `_send@16`. It then agrees
with the names of the exports and the imports.

### The load address of a raw image

A raw image has no header, so `--base` gives the address it loads at. A
wrong base does not fail: the code still decodes, and each relative branch
still lands in the image. Only the addresses are wrong.

The image holds the full addresses of its own strings and functions: in
tables of handlers, in literal pools and in x86 immediates. At the right
base, many such words point at the start of a string or of a function,
and at any other base few do. `hereticus` finds the base in four steps:

1. **Targets.** Each run of printable bytes that a zero closes is a
   string. Each prologue is a function, with the `$gp` set up of MIPS PIC
   before it.
2. **Votes.** A word `v` that points at the target `t` says the base is
   `v - t`. A few targets each take a vote from every word, and a short
   check against other targets keeps a few thousand candidates. Separately,
   each word votes with each target whose offset into a 4 KiB page agrees
   with its own, as a base on a page needs. That finds the base where few
   targets are pointed at at all, as in PIC code.
3. **Chance.** Words that are not addresses hit targets too, as a run of
   similar A32 opcodes does. They hit as often a few bytes off, and the right
   base does not. The median of the hits a few bytes off is thus what chance
   gives. The evidence is the hits above it. A base where the image runs past
   the top of the address space is no candidate. i686 and ARM PIC hold offsets
   from the global offset table, which agree with each other about such a
   base.
4. **Halves.** An instruction can hold the low half of an address, as MIPS
   `addiu a0, a0, %lo(text)` does. Read as a word, it points at text from
   a base just below its opcode. Such hits fall in one window of 64 KiB,
   and they name only text, so they count for nothing.

The best base must have twice the evidence of the next. On MIPS, the
calls also show the base, because a `jal` holds its target: at the right
base most targets land on a function start. Where the two disagree,
`hereticus` gives no base. `--find-base` lists the evidence, `--base
auto` takes the base, and each base that `--base` gives is checked
against it.

Limits: small position-independent code holds too few full addresses, so
nothing shows its base. A base that is wrong by megabytes looks the same
as no evidence when it is checked, but `--find-base` still finds the
right one.

Code: [`rank_bases`, `check_base` and `suggest_base`][raw]. See
`RESEARCH.md`, A17 and entry 20.

## Finding functions

A binary with symbols names its functions. A stripped binary does not, so
`hereticus` finds them from the code and from what the linker left. It
uses these sources, the strongest first:

1. **The dynamic symbols.** A shared library keeps them after stripping,
   because the loader links through them. A Windows DLL keeps its export
   directory, which gives the start of each function it exports.
2. **The unwind tables.** `.ARM.exidx` and `.eh_frame` give the start of
   each function, and `.eh_frame` gives its end too. The exception
   directory of an x86-64 or ARM64 PE file, `.pdata`, gives the start and
   the length of each function that changes the stack. They stay after stripping,
   because the unwinder needs them at run time. A Mach-O file keeps
   `LC_FUNCTION_STARTS`, which lists the start of each function.
   An ELF file that Go 1.18 or later built keeps `.gopclntab`, which lists the
   start of each Go function, also where `garble` hid it.
3. **Call targets.** A call goes to the start of a function. A slot of the
   GOT that a call goes through holds the start of one.
4. **Pointers to code.** A relocation that stores an address in the code names
   a function, as a table of callbacks does. In a raw image, a run of words
   that point into the code can be a table of functions. At least half of its
   targets must start a function already, and each new start must follow the
   end of one. A linker can merge the ARM unwind entries of neighbours. In
   such an entry, an address that code forms, as `movw` and `movt` do, starts
   a function if it follows the end of one.
5. **The code after a return, and prologues.** Code after the end of a
   function usually starts a new one. This source is the weakest, so it
   fills only the gaps that the others leave.

Not every return ends a function, because most functions return from more
than one place. A return that a branch jumps across is in the function.
A prologue starts a function, whatever comes before it.

`--functions` lists what this step finds. The Ghidra extension uses it to
make the functions that Ghidra misses.

Limits: where the first two sources are missing, the result is a guess. A
function that nothing calls, and that starts with no prologue, can join
the function before it.

A library can mix A32 and Thumb-2, or MIPS32 and MIPS16e. With symbols, the
name of each function says its set. Without them, the scan cuts the code
into runs of one set by how its words look: nearly nine words in ten of A32
hold `0xe` in their top four bits, and one in ten of Thumb-2. It moves each
cut to where a function ends, and reads each run in its own set. Data can
look like Thumb-2 too, so an image counts as mixed only where the exports,
the calls between the two sets (`blx` and `jalx`), the MIPS32 stubs that GCC
writes into MIPS16e code, or the calls inside a run show functions of the
other set.

Code: [`recover_functions`][scan]. See `RESEARCH.md`, A16. Papers: Nucleus
(EuroS&P 2017) and FETCH (DSN 2021).

## Normalizing

Two builds of one function differ in what the compiler can choose. It chooses
which register holds a value, where a spill goes in the frame, and to which
address a branch goes. These differences do not change what the code does.
Normalizing removes them, and keeps the operation and the kind of each
operand:

| Kept                                      | Removed                         |
|-------------------------------------------|---------------------------------|
| The operation, as `add` or `load`         | The register numbers            |
| The kind of each operand                  | The branch targets              |
| The kind of control flow                  | The constants that are addresses |
| The size of a constant: zero, small, wide | The instructions of the stack frame |

Spellings of one operation become one: `add`, `adds` and `addu` are all
an add. The instructions that only make and remove the stack frame go,
because they are the largest difference between two builds.

A constant is an address when it falls in the memory of the binary. An
address changes each time the linker moves what it points to, so it is
removed, as a branch target is. The other constants stay with each
instruction. The pairing does not compare them, but the report does.

For example, `classify` of `fixtures/src/basic.c`, built at `-O2`:

<!-- output: --diff classify fixtures/build/O2/basic.o fixtures/build/O1/basic.o -->
```console
$ hereticus --diff classify O2/basic.o O1/basic.o
classify
  cmp r0, 0x0
  mvnmi r0, 0x0
  bxmi lr
  moveq r0, 0x0
  bxeq lr
  mov r1, r0
  mov r0, 0x2
  cmp r1, 0x64
  movlt r0, 0x1
  bx lr
```
<!-- end output -->

And built at `-O1`:

<!-- output: --diff classify fixtures/build/O1/basic.o fixtures/build/O2/basic.o -->
```console
$ hereticus --diff classify O1/basic.o O2/basic.o
classify
  cmp r0, 0x0
  mvnmi r0, 0x0
  bxmi lr
  moveq r0, 0x0
  bxeq lr
  mov r1, r0
  mov r0, 0x2
  cmp r1, 0x64
  movlo r0, 0x1
  bx lr
```
<!-- end output -->

The bytes differ in one place: the `-O1` build tests `r1 < 100` with no
sign (`movlo`), and the `-O2` build with a sign (`movlt`). The code before
it returns when `r0` is negative, so the two do the same. Normalizing does
not keep the condition of a conditional move, so the two bodies are equal,
and the pair is `identical shape`:

<!-- output: --all --format markdown fixtures/build/O2/basic.o fixtures/build/O1/basic.o -->
```text
| `classify`        | same      | 1.00  | -      | -                                | identical shape |
```
<!-- end output -->

Limits: normalizing makes `-O1`, `-O2` and `-Os` builds alike. It does not
make an `-O0` build like an optimized one, because at `-O2` the compiler
uses a different algorithm. And, as above, a fix that changes only the
condition of a conditional move shows as no change.

Code: [`normalize_body_in`][norm]. See `RESEARCH.md`, A2.

## Lifting to an IL

Each instruction lifts to a small IL: what it reads, writes and tests,
the same on each architecture. Thus `cbnz x8, L`, and `cmp x8, #0` with
`b.ne L`, read as one **guard**: "branch where `x8` is not zero". A
branch keeps its condition, either way round, because a compiler can
branch on the opposite condition and swap the code after it. `--view il`
shows the IL; see [The diff of one function](./examples.md#the-diff-of-one-function).

An operation that has no operator shows by its name, as
`xmm0 = sqrtsd(xmm1)`. The x87 registers show by their place on the
stack, and a push or a pop shows as a change of `top`: `fld` of a double
is `top = top - 1; st0 = load.64 [edi]`. A bit of the PowerPC condition
register shows as its field and its name, as `cr1.eq = 0` for `crclr`.
The two MIPS instructions that read the halves of an unaligned word,
`lwl` and `lwr`, show as one `load.32` where they are near each other.
NEON instructions show as the decoder prints them.

An object that is not linked, as a kernel module, holds zero where the code
forms the address of data. A relocation at the instruction names the symbol.
The view places each data section and each undefined symbol at an address of
its own, as a linker would. It then names what each relocation points at. A
text shows as `&"memset"`, and a symbol as `[table + 4*rdi]`. Where the module
renamed its own symbols to numbers, a place in a section shows as
`[.bss + 0x20]`. This is true for MIPS `lui` and `addiu`, the words of an ARM
literal pool, and AArch64 `adrp` and `add`. It is also true for x86
displacements and constants, and for PowerPC `addis` and `addi`. The places
are made up and change with each build, so the matching reads none of it.

The IL also gives the **data-flow features** of a function. Each value is
hashed with the operation that makes it and with the values that the
operation reads, for two rounds. This is the main idea of Ghidra BSim,
and it is a Weisfeiler-Lehman hash of the data-flow graph. When the
compiler writes one operation with different instructions, these features
can still agree.

Limits: the IL has no full semantics. It does not say what value an
instruction computes. That keeps it fast: a whole kernel lifts in seconds.

Code: [`Lifted`, `find_guards` and `flow_features`][il]. See `RESEARCH.md`,
A9 and A15.

## The high IL

`--view hil` shows a second layer on the IL. The matching does not read
it, so it changes no score. It changes how a diff reads in these ways:

- A call shows on one line, with its arguments and its result, as
  `ret = capable(0xc)`. On MIPS, the setting of an argument in the delay slot
  of the call folds into the call. A delay slot that stays shows before its
  call, because it runs first.
- A register shows as `arg1`, `arg2` and so on where it holds that argument of
  the function as it came in, on every path. It shows as `ret` where it holds
  what the last call gave back, on every path. A copy keeps the role: after
  `s0 = a0`, `s0` shows as `arg1`. If the code reads fewer bits of the
  register than it holds, the role shows the width that it reads. On AArch64,
  `w1` and `x1` hold the second argument. A read of `w1` shows as `arg2.32`,
  and a read of `x1` as `arg2`.
- A place on the stack shows by its distance from the stack pointer at the
  entry. `var_1c` is 0x1c bytes below it. `arg_10` is 0x10 bytes above it, in
  the frame of the caller. Its address shows as `&var_1c`.
- The save of a register that the function must give back as it came,
  and its restore, do not show. Nor does a move of the stack pointer or
  the making of the frame pointer.
- A value that one statement sets can fold into the one later statement that
  reads it, on the same straight path. Nothing between them can change what
  the value reads, and nothing can read the register after. So
  `ret = strncmp(x20, &"PATH=", 5)` and the test of `ret` after it read as
  `if (strncmp(x20, &"PATH=", 5) == 0) goto …`. A compare that only its branch
  reads shows no line, as the branch names what it compares. A copy of an
  argument, as `x19 = arg1`, shows no line where each read of the register
  shows the argument. An operation on two constants is worked out, as MIPS
  builds a constant in two halves.
- A call through a register that the code just loaded shows the load, as
  `(load.32 [arg1 + 0x8])(…)`. A register that holds the address of one
  function on every path names that function. This is also true if the code
  kept the address on the stack over other calls.

The roles come from the usual ABI of each architecture. These are o32 on MIPS,
the AAPCS on A32 and T32, and the AAPCS64 on AArch64. x86-64 and PowerPC use
System V, and 32-bit x86 uses cdecl. An x86-64 PE file keeps the x64 ABI of
Windows, which passes the first arguments in `rcx`, `rdx`, `r8` and `r9`.
cdecl passes each argument on the stack: a place above the stack pointer at
the entry shows as `arg1`, `arg2` and so on, and the pushes and stores before
a call fold into it as its arguments. GCC can pass the first arguments of a
local function in `eax`, `edx` and `ecx`. If the callee reads them before it
writes them, the call shows them first.

A return reads the result register only where the function can give a value
back. A function gives no result if it has a direct caller and no direct call
reads its result. In addition, no code or data can hold its address, as for a
callback, and the binary must not export it. A tail call reads the result
where its own caller can give one back.

The code of a call does not say how many arguments the callee reads. The count
comes from the first of these three places that knows it:

- A table of the prototypes of common functions of the C library and of the
  Linux kernel. For example, `strncmp` takes 3, `getuid` none, and `printf` at
  least 1.
- The code of the callee, where the binary holds it: the argument
  registers it reads before it writes them. A callee that stores each
  argument register from some one on, as `va_start` needs, takes at
  least the ones before.
- The code before the call: its block, and the block before it if only that
  block leads to it. The count goes up to the last argument set that nothing
  but a test or a copy reads before the call.

The callee can give no exact count, as for an imported function or a stub that
jumps to one. The other calls of the callee in the binary then give a least
count. It is the fewest argument registers that a call of it sets, of the
calls that set any. A call can change each argument register, so code sets one
before a call only to pass it. A call that passes on the arguments of its own
function sets none. `mix_two(a, b)` thus shows its call as `beta(arg1, arg2)`
if another call of `beta` sets two. A callee that takes a variable count takes
at least the fewest.

Limits: a call through a register that holds another function on each path, as
`x26()`, has no name. Only the code before the call then counts its arguments.
Such a call can still read each argument register, so no setting of one folds
away before it. One build can fold a value where the other does not, for
example because the other reads the register again. The diff then shows the
two forms as a change. A setting folds into the call only if nothing between
them reads its register or changes what it reads. Also, no other path from a
branch between them can read the register. Else the setting stays on its own
line, and the argument shows as the register.

Code: [`hil_statements_in`][hil].

## Pairing functions

The pairing is a cascade of stages. Each stage pairs the functions it is
sure of, and leaves the others to the next stage. The stages go from the
most reliable to the least, so a weak stage cannot change a pair that a
strong stage made. BinDiff and Ghidra Version Tracking work in the same
way. The first stages are hashes, and their time is linear. Only the
functions that they leave go to the similarity stage, which compares each
pair.

The `MATCHED BY` column of the report names the stage that made each
pair. The stages, in the order they run:

| Stage | Pairs two functions where | `MATCHED BY` | Also in |
|-------|---------------------------|--------------|---------|
| Stubs by import | Two stubs jump to the same import | `same import` | |
| Identical code | Their bytes are the same | `identical bytes` | BinDiff *hash matching* |
| Identical shape | Their normalized bodies are the same | `identical shape` | Ghidra *Exact Function Instructions Match* |
| Names | Their symbols have the same name, unless `--ignore-names` | `same name` | BinDiff *name hash matching* |
| Twins by their row | A text in the record of the data beside a twin names it, as the name of an option | `twin, by the text in its row` | |
| Twins by their class | A twin fills the same slot of the vtable of the same class, by the name that its type information keeps | `twin, by the class of its vtable` | |
| Twins by their values | Each twin of a group holds the field offsets and constants of one twin of the other side, as `memory_high_show` and `swap_high_show` of Linux read one field each | `twin, by its offsets and constants` | |
| Twins in order | Equal groups of twins sit in the same order | `twin, in order` | BinDiff *address sequence* |
| Stubs in order | The stubs align as two ordered lists, with the calls of the pairs as votes | `same callers` | |
| Twins by what they reach | One constant, callee or text tells a twin from the others | `identical shape` | Diaphora *Same constants* |
| Similarity | Their score is the best, and no rival comes near it | `similar` | BinDiff *prime signature matching* |
| Twins by their callees | A pair of twins reaches what the pairs of its callees do not, as a thunk one off, and the one twin of its shape that reaches the same takes it | `identical shape` | |
| Tables | They have the same slot in two tables of function pointers, as two vtables | `same slot of a table` | |
| Uncrossed pairs | Each of two pairs by similarity calls and points at what the partner of the other does, and the two swap | `similar` | |
| Unique references | Each is the only function of its binary that holds one text, constant or call to an import | `same references` | BinDiff *call graph propagation* |
| Callers | The calls of the pairs vote that they are one function | `same callers` | BinDiff *call graph expansion* |
| Context | Their callers, callees and texts agree, and their code is close enough | `same callers`, or `similar` where a pair by similarity moves | |
| Layout | They sit between the same two pairs, in the same order | `same place` | BinDiff *address sequence*; synteny in genomics |
| Moved code | One is a wrapper that kept the place of the other, and the wrapper with its new callee matches better than the callee alone, or the wrapper is at most 3 instructions and calls only that callee; or the reverse, for a callee inlined into its caller | the stage that paired the callee | O2NMatcher and N2NMatcher, *1-to-n* matching |

Some stages run again, after a later stage pairs more functions.

A release often moves the body of a function into a new helper, and leaves a
wrapper with the old name. The code of the old function then matches the
helper, not the wrapper. The moved-code stage reads the wrapper and the helper
as one function. The report thus shows the old function as changed and the
helper as new. That is what the source did. Where the whole body moved, the
wrapper adds too little to show. A wrapper of at most 3 instructions that
calls only the helper then takes the place of the old function. The two must
share a paired caller, or neither can have a caller.

At the end, `hereticus` undoes a weak pair if no caller or callee of it
agrees. It also undoes one if the other pairs join its two source files
elsewhere. Such a pair is often a deleted function that paired with a new
function of similar code. A stripped binary has no source files, so
`hereticus` guesses them. A compiler emits the functions of one file together,
and they call each other and share texts. BCD splits a binary into its files
by the same edges. With these checks, over the OpenWrt kernels,
0.65%<!-- from truth_kernels: all / wrong% --> of the pairs are wrong against
the debug symbols, and
1.59%<!-- from truth_kernels: 21.02.7/22.03.2 / wrong% --> across the largest
kernel upgrade.

### The similarity score

The `SCORE` of two functions is the Jaccard similarity of their normalized
bodies, as multisets. This is the count of shared instructions divided by the
count of all. The order of the instructions does not count, because a compiler
can change it. A body of `add, load, load` and a body of `add, load, store`
share two instructions of four in all, so they score 0.5. A pair pairs where
its score is `--threshold` or more.

The pairs go best first, in two passes. The first pass takes only close
pairs. Their callees then help the second pass to choose. Three things
change the order of the candidates of a function, but not its score:

- **References.** The callees and the texts that the two functions share.
- **Constants.** The constants that the two functions share. A constant
  comes from the source, so another build keeps it.
- **Data flow.** A pair under the threshold still pairs where its
  data-flow features agree.

A pair does not go where a free rival scores almost as high. The code
cannot choose between the two, so a later stage chooses by place,
references or callers. This is the ratio test of image matching.

Limits: a small function has many twins, and its code alone cannot tell
them apart. Thus the stages after the similarity stage use what is around
a function: its callers, its callees, its texts and its place.

Code: [`cascade.rs`][cascade] and [`score.rs`][score]. See `RESEARCH.md`,
A1 to A10, and entries 1, 7, 13, 14, 15, 16, 17, 19 and 21. The moved code and the
source files are in [`moved.rs`][moved] and [`files.rs`][files].

### Gone and new functions

A function with no pair is `gone` or `new`. It names its closest
candidate, where the score is `--near-miss` or more, and the unpaired
function in the same place. A place is a hint, not a pair. See
[Gone and new functions](./usage.md#gone-and-new-functions).

See `RESEARCH.md`, A14.

## What changed

A pair that matched can still differ. `hereticus` gives each pair one of
these kinds, which the `CHANGE` column shows:

| Kind | The pair |
|------|----------|
| No change | Has the same code, or differs only in what normalizing removes |
| Reordered | Has the same instructions in a different order |
| Data | Looks like data, not code, and its bytes differ |
| Changed values | Has the same instructions with different constants or texts |
| Unreadable bytes | Differs in bytes that the decoder cannot read |
| Changed code | Has different instructions |

The two bodies align as a longest common subsequence, as `diff` aligns lines.
The alignment gives the counts of the `+/-/~` column. Each edit is a branch, a
call, a jump, a memory access or other work, as the `TOUCHED` column shows.

Normalizing hides each call target, so it also hides a call to a
different function. That is the most usual shape of a fix: `strcpy`
becomes `strlcpy`. Thus `hereticus` finds the callee of each call through
the PLT, the GOT, Mach-O stubs or relocations. When all the pairs are
known, it compares the callees of each pair. It compares the texts of
each pair in the same way. A path that differs only in a random build
directory is the same text.

Two shapes of a fix get their own mark:

- **A call changed to its bounded form**, as `sprintf` to `snprintf`.
  This fix adds only the instruction that loads the limit.
- **A check before an early exit.** The edit adds a conditional branch,
  and one way out of it leaves the function in a few instructions.
  SPIDER (IEEE S&P 2020) calls such a patch safe.

Code: [`change.rs`][change], [`bounded.rs`][bounded], [`exits.rs`][exits],
and `Cascade::compare_callees` and `Cascade::compare_texts` in
[`cascade.rs`][cascade]. See `RESEARCH.md`, A11 to A13.

## Sorting the report

A fix usually adds code, so by default the pair with the most added
instructions comes first. A check before an early exit counts as more
added instructions. A call changed to its bounded form comes first of all.

`--sort rare` gives more weight to an addition that few other functions
share. A fix adds its own code, but another compiler or flag adds the
same code to many functions. This is the inverse document frequency of
information retrieval. On average it does not rank fixes higher than the
default, so it is not the default.

Code: `Sort` in [`main.rs`][main]. See `RESEARCH.md`, entry 6.

## How the methods are measured

A method stays only when a measurement shows that it helps. The tests
compare stripped builds with the symbols of the same builds, which give
the right pairs:

- **Backports.** zlib, Lua, tinyxml2 and smallvec, each built in two ways,
  with one upstream fix between them.
- **Published fixes.** The fixes of
  [Real-Life Examples](./real-life-examples.md).
- **Ubuntu security updates.** Each two releases of a C library in a row,
  with the `-dbgsym` packages as the symbols.
- **OpenWrt kernels.** Kernels of each release, with their symbols.

Each measurement counts the right pairs and the wrong pairs, and the row
of each fix in the report. `RESEARCH.md` records each result, and also
the methods that did not help.

[unpack]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-unpack/src/lib.rs
[raw]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-recovery/src/raw.rs
[scan]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-recovery/src/scan.rs
[norm]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-match/src/norm.rs
[il]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-il/src/lib.rs
[hil]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-hil/src/hil.rs
[cascade]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-match/src/matching/cascade.rs
[score]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-match/src/matching/score.rs
[moved]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-match/src/matching/moved.rs
[files]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-match/src/matching/files.rs
[change]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-match/src/matching/change.rs
[bounded]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-match/src/matching/bounded.rs
[exits]: https://github.com/wc0x2b/hereticus/blob/master/crates/hereticus-match/src/matching/exits.rs
[main]: https://github.com/wc0x2b/hereticus/blob/master/hereticus-cli/src/main.rs
