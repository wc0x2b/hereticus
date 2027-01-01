# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `--reaches <ADDRESS|FUNCTION>` reports whether untrusted input can reach one
  function or data address, and the route to it. A route follows the calls that
  the code shows, and the function pointers of a struct whose base reached code
  forms, as `file_operations`. Each step says whether it is a `call` or a
  `struct`. A function that a struct holds but that no route reaches is
  `possible`. A data address is reached through the code that forms, reads or
  writes it. A route starts at the syscall and `ioctl` handlers of a kernel, or
  the exported functions of any other binary, or the entry points that `--from`
  names. In the library, `reach::Reach` does the same.
- `--xrefs-from <ADDRESS|FUNCTION>` lists everything that one function of a
  binary refers to: its calls, and the texts, variables and functions whose
  address its code forms. In the library, `references::references_of` does
  the same.
- `--callees <ADDRESS|FUNCTION>` lists each call and tail call that one
  function of a binary makes, with the address and the name of the function
  that it reaches. In the library, `references::call_sites_of` does the same.
- `--depth <LEVELS>` makes `--xrefs` and `--callees` follow more than one
  call, and prints a tree: the callers of each caller, or the calls of each
  callee. `--depth all` follows every level. In the library,
  `reach::callers_of` and `reach::callees_of` do the same.
- Each release has a container image, `ghcr.io/wc0x2b/hereticus`, which holds
  the same static binary as the release archive.

### Fixed

- The functions of a stripped Go program for Linux come from the function
  table of Go, `.gopclntab`, for Go 1.18 and later, also where `garble` hid
  it. Before, the scan read the code alone. In `containerd-shim-runc-v2`, it
  missed 94 of 9,645 functions and cut others at 131 wrong starts.
- A call in an x86-64 object file or kernel module counts as a call. Before,
  a function that only changed which function it calls, as `strcpy` into
  `strlcpy`, was reported as the same, and the call read as `call $+0x5`.
  COFF and Mach-O objects are corrected too.
- A tail call in an object file counts as a call, for x86, ARM, AArch64 and
  RISC-V. Before, a tail call to a different function was reported as no
  change.
- The IL and the high IL name the function that a tail call on a condition
  goes to in an object file, as `if (arg1 != 0) goto strlcpy`. In an x86-64
  object, such a jump seemed to go to the next instruction.
- `--xrefs` lists the calls in an x86-64 object that a linker still has to
  fill, as `call report` of a `.o` file or a kernel module. Before, it listed
  only the tail calls.

- The IL and the high IL show an unsigned divide as `u/` on AArch64, ARM and
  PowerPC, as they did on MIPS and RISC-V. Before, `udiv` and `sdiv` both
  read as `/`, so a fix that changed the sign of a divide showed no change.

- The A32 `sdiv` and `udiv` are read. Before, they showed as unknown words.

- These instructions show what they do in the IL and the high IL:
  - AArch64 `sub w9, w10, w10, lsl #5` showed as `w9 = 0`.
  - AArch64 `tst x0, #0xffffff00` showed the mask as `-0x100`.
  - T32 `stmia r3!, {r0, r1}` showed a store 4 bytes too high, and `adr` an
    address 4 bytes too high, or 6 where the instruction is not aligned.
  - A32 `ldrsb r1, [r5, 0x1]!` and the other halfword accesses with `!`
    did not show the change of the base.
  - PowerPC `lmw` and `stmw` showed one register of the list.
  - T32 `ror.w r9, r0, #8` showed as an arithmetic shift, also in the
    disassembly.
  - ARM shifts by 32 and `rrx` showed a shift by 0, and the minus of an
    index such as `-r7, lsr #12` was inside the shift.
  - AArch64 `eon` showed as `eor`, and `stadd`, `stclr`, `stset` and the
    other atomic stores showed a plain store of the register.
  - x86 `andn` inverted the wrong operand, `pop rsp` added 8, and `loope` and
    `loopne` showed no count.
  - A load that overwrites its own index, as `lwzux r7, r27, r7`, showed the
    base change after the load, with the new index.

- These ARM instructions are read. Before, they showed as unknown words in
  A32, and some as another instruction in T32:
  - `svc`, `mcr`, `mrc`, `mcrr`, `mrrc`, `dmb`, `dsb`, `isb`, `clrex`,
    `cps`, `pld` and `pli`. T32 `mrc` showed as `ldc`.
  - The arithmetic on bytes and halfwords, as `uadd8`, `sel`, `pkhbt`,
    `ssat`, `qadd`, `smlad` and `crc32b`. T32 `ssat` showed a limit 1 too
    low, `ssub8` showed as `ssub16`, and `crc32b` as `qadd`.

- These instructions show what the code holds:
  - A32 `blx` to an address showed a target 8 bytes too low, and the call
    led to no function.
  - A32 `sub r2, pc, #32`, an `adr` to an address before it, showed as an
    add. The high IL now shows the address.
  - A32 `ldm` and `stm` with `^` did not show that they take the registers of
    the user mode, or return from an exception.
  - T32 shifts with `rrx` showed `ror 0`.
  - AArch64 `msr daif, x25` showed `x9`.
  - 64-bit PowerPC `lq` and `lxvp` showed as `lfq` and as vector instructions
    of the Xbox 360. They are now unknown words.

## [0.14.0](https://github.com/wc0x2b/hereticus/compare/v0.13.0...v0.14.0) - 2026-12-28

### Added

- RISC-V is read, 32-bit and 64-bit, little endian, with the compressed
  instructions: ELF files with symbols, stripped, or with no section
  headers, and raw images with `--arch riscv32` or `riscv64`. The IL and
  the high IL read it too. In the library, `Isa::RiscV32` and
  `Isa::RiscV64` name the two, and `hereticus_il::arch::riscv` decodes and
  lifts them.

- `--image LIBRARY` reads one library of a dyld shared cache of macOS or
  iOS, so that two caches compare by a library, and `--list-images` lists
  the libraries of a cache. The files beside the main one are read too. A
  local function takes its name from the `.symbols` file, and a call to
  another library has the name of the function that it reaches. In the
  library, `dyld_cache::SharedCache` does the same.

- MIPS64 code is read in both byte orders, with the n64 and the n32 ABI:
  release 2 and the instructions of Cavium Octeon, as `bbit0` and `cins`.
  `--arch` takes `mips64`, `mips64-be`, `mips-n32` and `mips-n32-be` for a
  raw image, and an ELF file says its ABI itself. The Ghidra extension
  reads the 64-bit MIPS languages too.

- A stripped or raw binary that mixes A32 and Thumb-2, or MIPS32 and
  MIPS16e, is read function by function, each in its own set. Before, only
  the symbols told the sets apart, and the whole binary was read in one.
  The reports of nine pairs of OpenWrt programs in MIPS16e, whose startup code
  is MIPS32, have fewer rows, and each fix keeps its rank.

- `--syscalls` lists the syscall tables of a Linux kernel: the number and the
  name of each syscall, and the address of its handler. It needs no symbols
  and no kernel version. In the library, `syscalls::syscall_tables` does the
  same.

- `--ioctls` lists the `ioctl` handlers of a Linux kernel and the commands that
  each one takes, with the direction, the type, the number and the size of the
  argument. It needs no symbols. In the library, `ioctls::ioctl_handlers`
  does the same.

- A Linux kernel with no kallsyms, as those of OpenWrt, names the handlers of
  its syscalls: the report, `--diff` and `--functions` show `sys_openat` in
  place of `sub_801b6a78`, and two kernels pair the handlers by name.

### Fixed

- AArch64 code that loads the first word of a page, as `ldr x0, [x8]` after
  `adrp x8`, counts as code that refers to that address. A build that only
  moved the data showed such a function as changed.

- The high IL shows a store of the stack pointer to a local, as
  `var_40 = &var_50`. It left the store out as upkeep of the frame.
- The IL and the high IL show both writes of an x86 swap of two registers,
  as `r9d, r12d = xchg(r9d, r12d)`. They showed `r9d = r12d`, and the high
  IL could then name the wrong argument.
- The high IL shows `(1 << 32) - 1` in a 64-bit register as `0xffffffff`.
  It showed `-0x1`.

### Changed

- A GitHub release no longer has `hereticus-<tag>-skill.zip`. The archive of
  the binary holds the same skill, in `skills/hereticus`.
- `--view il` and `--view hil` show more instructions as statements: the
  x86 `cmovCC` and `setCC` with memory, the x87 and the SSE instructions,
  the moves of the PowerPC condition register and the VMX and VSX
  instructions, the MIPS `movn` and `movz`, and the ARM `adr`. A MIPS
  `lwl` and `lwr` that read one word show as one load, and `swl` and `swr`
  as one store.
- The high IL of a function takes 29% fewer instructions of the processor to
  make, measured on the longest function of an OpenWrt kernel.
- In the library, a tree of the IL holds a register as `Expr::Register` or
  `Place::Register`, with its number and its width, an argument or a result
  as `Expr::Role`, and a place on the stack as `Expr::Stack`. These were
  text in `Expr::Name` and `Place::Name` before.
- `endbr64` and `endbr32` do not show in these views, as `nop` does not.
- More changed functions read the same as high IL, so the report counts
  them as unchanged.

### Fixed

- The high IL lost the names of the stack slots after a tail call through
  a register in a function that also has a jump table.
- The high IL showed a wrong value in these cases, which a check of the
  binaries in `real-life-reports/` found:
  - The cases of an A32 table of branches, as `addls pc, pc, r0, lsl #2`,
    lost the places on the stack.
  - A fold dropped the value that an x86 `cmovCC` keeps where its condition
    fails.
  - A store of `cx` took the value that the code put in `ch`, and a call
    took the value of `dh` for all of `rdx`.
  - An A32 `adc` moved past the next write of the carry.
  - A load from `[rip + N]` moved into the line of another instruction.
  - A place on the stack that holds a saved register on one path and
    another value on a second path showed one of the two stores alone.
  - The code after a call that never returns, through a register, read as
    the next code of the function.
  - A register that an argument of a call names could have no line that
    sets it.

## [0.13.0](https://github.com/wc0x2b/hereticus/compare/v0.12.0...v0.13.0) - 2026-12-24

### Added

- The functions of a stripped or raw Linux kernel take the names that the
  kernel holds of itself: from kallsyms, or from the table of exported
  symbols where the kernel has no kallsyms. A kernel that keeps only a few
  ELF symbols is scanned in full and named so too. In the library, the
  crate `hereticus-kernel` reads both tables.
- `--find-base` and `--base auto` take the base of a kernel from these
  tables, where they hold addresses.
- `--at PLACE` shows the code of one binary from any address or function
  on, as assembly, IL or high IL. The address can be in the middle of a
  function, or in code that the scan put in no function. `--length` sets
  how many bytes it shows, and `--set` chooses between A32 and Thumb-2, or
  MIPS32 and MIPS16e. In the library, `matching::excerpt` does the same.
- `--xrefs <ADDRESS|FUNCTION>` lists each reference in one binary to an
  address or a function: each call, jump and branch to it, the code that
  forms or loads the address, and the words of data that hold it. In the
  library, `xrefs::xrefs_to` does the same.
- A raw image of 64-bit code that relocates itself, as an AArch64 kernel does,
  has the addresses that its relocations store in its tables and slots.
- `--diff`, `--at` and `--xrefs` find a function that the compiler renamed,
  as `kallsyms_expand_symbol.constprop.0`, by the name without the suffix,
  where only one function has such a name.
- The scan finds most functions of a Linux kernel with no names. Over 40
  kernels from 2.6.26 to 7.3.11, for x86, x86-64, ARM, AArch64, MIPS32 and
  PowerPC, it finds between 95.6% and 99.8% of the functions that
  `System.map` lists in the code.

### Fixed

- A large x86 or x86-64 kernel no longer takes tens of gigabytes of memory.
  The flat image of Linux 7.3.6 took 75 GB, and now takes about 4 GB.
- A raw image near the top of memory, as an x86-64 kernel, no longer stops
  with an overflow where some of its words read as a dynamic segment.
- The functions of a PowerPC kernel with no names are found. The scan split
  most functions of a kernel built to trace calls, and started a second
  function at the local entry of each ELFv2 function that a call reaches. It
  also started functions in the data of a raw image.
- A PowerPC64 function with a dotted name, as `.schedule`, is listed once. It
  was listed a second time by its descriptor, cut to 24 bytes.
- An AArch64 function that opens with `paciasp` or `pacibsp` is found after a
  call that does not return.
- An exported variable of a kernel with no kallsyms no longer reads as a
  function.

## [0.12.0](https://github.com/wc0x2b/hereticus/compare/v0.11.0...v0.12.0) - 2026-12-22

### Added

- `--slice x86-64` reads the x86-64 slice of a universal Mach-O binary, and
  `--slice aarch64` the AArch64 slice. A project that `--save` writes keeps
  the choice. In the library, `Binary::parse_slice` does the same.

### Fixed

- A universal Mach-O binary with no AArch64 slice is read as its x86-64
  slice. It stopped with an error before.
- The jump tables that clang puts after the code of an x86-64 Mach-O
  function are no longer read as instructions of that function.

- The high IL of PowerPC shows a compare on `cr2`, or on another field of
  the condition register, where a later line reads that field after a
  compare on `cr0`. It hid the compare before, so that a line as
  `if (cr2.SignedLessOrEqual) goto $+0x60` read flags that no line set.
- The IL and the high IL of PowerPC no longer read `cror` and the other
  writes of one bit of the condition register as a compare with zero. A
  branch after one names the compare that it tests, as `if (r3 == 0)`,
  where it showed `if (cr2.lt == 0)`.
- A return on a condition of PowerPC, as `beqlr`, shows its condition, as
  `if (r3 == 0) return`. It showed as `return`, as if the code after it
  never ran.
- A branch where two paths meet names what a compare compared only where
  each path follows the same compare. It named the compare of the path that
  falls in, as in `deflate_fast` of zlib, which was false on the other.
- The high IL keeps the setting of the result, as `r0 = 0`, before an A32
  return on a condition, where the code also passes the value to a call.
- The high IL keeps the setting of an AArch64 register that a later branch
  names at another width, as `x9` before `if (w9 < 1)`.
- A return of PowerPC that counts, as `bdnzlr`, shows what it tests, as
  `if (--ctr != 0) return`.
- The high IL no longer folds a value past a store to the place of `arg1`
  on the stack that it reads, or a call past a delay slot of MIPS that
  sets `v1`.
- The high IL keeps the write of a second result register, as `w1`, that
  the code reads after a call of a function that does not change it.
- A load of the low byte of an argument on the stack shows as `arg1.8`,
  where it showed as all of `arg1`.
- A call of a local function of 32-bit x86 shows the arguments that the
  function only passes on in a jump, and no pushes that only align the
  stack.
- The jump tables of ARM code whose address `movw` and `movt` make, and
  those of signed offsets, are read, so their cases belong to the function.

## [0.11.0](https://github.com/wc0x2b/hereticus/compare/v0.10.0...v0.11.0) - 2026-12-19

### Added

- `skills/hereticus` is a skill in the Agent Skills format. It tells a
  coding agent which tasks need `hereticus`, and which flags to use for
  each. Each GitHub release holds it as `hereticus-<tag>-skill.zip`, and
  the binary archive holds it too.
- The comparison with other tools includes BinDiff 8, which reads the
  BinExport files that Ghidra writes. `just rivals-bindiff` runs it on the
  backport pairs, also with no names and built two ways, and
  `just rivals-cves` and `just rivals-ubuntu` run it on the published
  fixes and the Ubuntu updates.
- The comparison with other tools shows how `hereticus`, Ghidra, BinDiff
  and radiff2 show the fixed function of three published fixes, in
  screenshots that `just rival-views` records.
- The comparison with other tools charts the fixes that each tool finds,
  and shows on row 1, on each set of pairs. mdbook-lini draws the charts.
- A changed function whose high IL reads the same on both sides counts
  as unchanged: it moved only registers, stack slots or the order of its
  code. `--show-same-hil` lists them, and `Diff::settle_same_high_il`
  does the same in the library. On the Ubuntu security updates, 17% of
  the changed functions were so, and no fix was.
- `--sort hil` ranks as `added` does, but each function counts the
  smaller of the instructions added and the new lines of its high IL,
  which `Diff::count_new_high_il` counts. On the Ubuntu security updates,
  it put the fix on row 1 in 132 of 177 cases, where `added` puts it
  there in 126.

### Changed

- A report ends with the count of the changed pairs that rest only on
  callers, references or place, not on the code. Over the OpenWrt
  kernels such pairs were wrong 3% to 8% of the time, where pairs by the
  code were wrong 1% of the time or less.
- Twins of one shape pair by the field offsets and constants they hold,
  where each twin of the group finds its one match, before they pair in
  the order of their addresses. Reports name such a pair "twin, by its
  offsets and constants". Over the OpenWrt kernels of 22.03.2 and
  22.03.5, 29 fewer pairs are wrong, and over the Ubuntu updates 11.
- The comparison with other tools reads the row of a fix in the middle of
  the rows of its score, not first among them. Ghidra gives most changed
  pairs the same score, so the old rule put many fixes on row 1 where
  Ghidra did not rank them. Ghidra now shows the fix on row 1 on 8 of the
  64 backports, not 32, and earlier than `hereticus` in 2 Ubuntu updates,
  not 8.
- The high IL takes less time on a large binary. It finds a callee by
  its name through an index, keeps the count of arguments of each
  callee once for the binary, and reads the calls of each function on
  every core. Over the changed functions of the OpenWrt kernel for the
  EX6100v2, it took 2.1 s where it took 7.0 s, and over those of
  php-fpm, 1.3 s where it took 4.9 s.
- `Decoder` of `hereticus-il` is `Sync`, so that the high IL reads the
  callees of one function on many threads.

### Fixed

- The high IL takes a register made from the stack pointer to be the frame
  pointer only where it points at or below the stack pointer of the
  entry. `lea ebp, [esp + 0x28]` of 32-bit x86, in `XMLPrinter::Print` of
  tinyxml2, takes the address of an argument, and the high IL hid it. A
  value that a push loads from the frame also folds into the call only
  where no store before the call writes that place, and a store of a
  constant to the frame makes the place forget what it held. Functions
  that differ in the check of `meaning` went down from 6 to 4 on i686-O1,
  and from 20 to 18 on i686-gcc-Os.
- The high IL and the check of `meaning` move the stack pointer past the
  bytes that a callee pops as it returns, as `ret 4` of a function of
  32-bit x86 that gives back a structure through a pointer, as Clang
  makes `try_allocate_in` of Rust. Before, each call of such a callee
  left the stack 4 bytes off, so the high IL named no place of the frame
  after it, as in `u32_dedup` of smallvec. The check also reads an
  argument past the eighth, as `arg9`, from its place on the stack.
  Functions that differ went down from 46 to 6 on i686-O1.
- The check of `meaning` reads the register that a call or a jump goes
  through before its delay slot runs, as the processor does. It ran the
  slot first, so `jr v0` before `move v0, at` of MIPS16, as in `chunk` of
  Lua, went where the slot put `v0`. Functions that differ went down from
  4 to 0 on mips16-gcc-O2.
- The high IL keeps the stack pointer known past a word that no decoder
  reads, as `popcntd` in `luaL_argerror` of Lua for 64-bit PowerPC. It
  forgot what each register held there, so one such word left each place
  of the frame with no name, often in the whole function. The other
  registers still hold nothing known past it. Functions that differ in
  the check of `meaning` went down from 4 to 0 on powerpc64le-gcc-O2, and
  from 6 to 4 on mips16-gcc-O2.
- The lift of an AArch64 access through a base and an index register
  names the index, as `ldrh w7, [x15, x6]`. It named the base alone, so
  where the base held an array on the stack, as in `inflate_table` of
  zlib, the high IL showed each element as one place,
  `store.16 var_40 = (load.16 var_40) + 1`. Functions that differ in the
  check of `meaning` went down from 4 to 2 on aarch64-gcc-O2.
- The check of `meaning` runs `uxtah`, `uxtab`, `sxtah` and `sxtab` of
  A32, which add the low part of a register, widened, to another. It ran
  each as a call, after which memory off the stack reads anew, so a load
  that the high IL folds past such a line, as in `deflate_slow` of zlib
  for T32, read another value. Functions that differ went down from 2 to
  0 on thumb-O2.
- The high IL keeps the stack pointer known past a return on a
  condition that a move of the stack pointer on the same condition comes
  right before, as `addeq sp, sp, #8` before `popeq {r4, r5, fp, pc}` in
  `LoadString` of Lua by Clang for A32. Where the two run, the function
  ends, but the high IL joined the two values of the stack pointer, and
  named no place of the frame after them. Functions that differ in the
  check of `meaning` went down from 4 to 0 on armv5-O2.
- The high IL names a read of the frame pointer by the place it points
  to, as it names a read of the stack pointer, as `var_2168 = &var_2128`
  where GCC stores `fp` of A32 in `str_gsub` of Lua. The line that makes
  the frame pointer does not show, so the read showed `fp`, whose value
  no line gave. Functions that differ in the check of `meaning` went down
  from 2 to 0 on armv5-gcc-O2 and on armv6-gcc-O2, and from 4 to 2 on
  x86_64-gcc-O2.
- The IL reads the loads and stores of VSX registers that
  `yaxpeax-power` does not, as `stxvd2x vs0, r3, r4`, `lxv` and `stxv`,
  and `lfiwax`, `lfiwzx` and `stfiwx` of the floating point registers.
  Each read as unknown, which made the high IL forget what each register
  held, as one `lfiwax fr0, 0, r28` lost the stack of the whole of
  `luaO_pushvfstring` of Lua for 64-bit PowerPC. Functions that differ in
  the check of `meaning` went down from 4 to 0 on powerpc64le-O2, and from
  6 to 4 on powerpc64le-gcc-O2.
- The table of cases of a `switch` in 64-bit PowerPC code is found. The
  code forms its address from the TOC in `r2`, which the code alone does
  not show, and loads each entry with `lwax`, which the search did not
  know. GCC puts the table right after the `bctr`, so the words there
  read as the table where the `cmplwi` bounds it and each entry leads to
  code. Before, the high IL took the words of the table for code, which
  it could not read, and lost the stack after them, as in `chunk` of
  Lua. Functions that differ in the check of `meaning` went down from 6
  to 0 on powerpc64-gcc-O2, and from 10 to 6 on powerpc64le-gcc-O2.
- The IL of PowerPC takes `b`, `ba`, `bl` and `bla` to branch always. It
  read their test from the bits where `bc` holds one, so `b $+0x1c`,
  which holds zero there, counted down `ctr` and read the flags. The high
  IL then hid `ctr = r4` before the first loop of `inflate_table` of
  zlib, as a copy of an argument that the count loop read. The high IL
  also pairs a compare only with a branch on its own field of the
  condition register, and hides a compare whose field no line reads: in
  `gz_open` of zlib by Clang, it hid `cr2 = compare(r26, 0x1c4f)` as the
  compare of `if (r25 < 0)`, which reads `cr0`. Functions that differ in
  the check of `meaning` went down from 2 to 0 on powerpc-gcc-O2, and
  from 8 to 6 on powerpc64-gcc-O2.
- The high IL keeps the setting of a page in a register that the
  convention preserves where code reads the register again after a call,
  as `s4 = &page` in `ll_loadfunc` of Lua for MIPS, where
  `a2 = s4 + @0x…bac0` follows two calls. It hid the setting, as it
  took a call to end the use of the page. Functions that differ in the
  check of `meaning` went down from 2 to 0 on mips-gcc-O2 and on
  mipsel-gcc-O2.
- The IL reads the MIPS `movf` and `movt`, a move on a floating-point
  condition code, which `rabbitizer` refuses, as `movt a2, at, fcc0`.
  Before, the word read as unknown, and the high IL forgot what each
  register held there, as the stack pointer in the loop of `str_format`
  of Lua by Clang, which then showed `sp + 0x23c` where it now names a
  place of the frame. Functions that differ in the check of `meaning`
  went down from 2 to 0 on mips-O2 and on mipsel-O2.
- The high IL does not follow a jump through a register to the `nop`
  that pads after another jump, as after the `jmp rax` of a tail call.
  The padding leads into code that a path reaches, so a jump there joined
  the stack of the tail call, which the epilogue gave back, with the
  frame. In `XMLDocument::Print` of tinyxml2 for x86-64, the high IL then
  showed `rsp` where it now names the places of the frame. Padding is a
  `nop`, an `int3`, or a line that does nothing, as the `lea esi, [esi]`
  of 32-bit x86. Functions that differ in the check of `meaning` went
  down from 6 to 4 on x86_64-gcc-O2, from 2 to 0 on x86_64-O2, and from 3
  to 0 on i686-gcc-O2.
- The check of `meaning` runs a write of an argument that the caller
  passed on the stack, as `arg1 = esi` before a jump to another function
  of 32-bit x86. It stopped there, undecided.
- The check of `meaning` stores each register that the function saves
  where the high IL hides the save, before it runs the high IL. On random
  inputs, a loop over an array on the stack, as `computesizes` over
  `nums` in `rehash` of Lua, can read past its end into the saved registers,
  which the IL stores and the high IL did not. Functions that differ went
  down on five GCC builds, as from 8 to 4 on i686-gcc-O2.
- The IL of AArch64 shows that `movk` keeps the bits it does not set, as
  `w4 = (w4 & 0xffff) | 0x51eb0000`, and that a long multiply, as
  `umull`, `smull` or `umaddl`, widens its 32-bit registers first, as
  `x4 = (w2 uxtw) * (w4 uxtw)`. It showed `w4 = 0x51eb0000` and
  `x4 = w2 * w4`, so a division by a constant, which GCC and Clang make
  of the two, read wrong in the IL and the high IL. Functions that
  differ in the check of `meaning` went down from 6 to 4 on
  aarch64-gcc-O2, and from 2 to 0 on aarch64-O2.
- The high IL keeps an argument register over a call where code after
  the call reads it first, as GCC does for a function of the same file
  that it knows keeps the register. In `exp2reg` of Lua for x86-64, the
  load of `r9d` folded into a compare, and `need_value(rdi, r9d)` after
  the call read nothing. Registers that such a call keeps also keep
  their role, as `arg1`. Functions that differ in the check of `meaning`
  went down from 8 to 6 on aarch64-gcc-O2 and on x86_64-gcc-O2.
- The high IL shows a frame register that code sets from the stack
  pointer after a call, as `rbp = &var_30` of `luaL_gsub` in Clang's
  x86-64 Lua, where `rbp` holds the end of a buffer that a compare
  reads. It hid the line as the making of the frame pointer, which the
  prologue does before any call. Functions that differ in the check of
  `meaning` went down from 4 to 0 on x86_64-O2, and from 10 to 8 on
  i686-gcc-O2.
- The high IL shows the address of a place on the stack with its `&` in
  a load or a store, as `r1, r2, r4 = load.32 [&var_4c]` of the T32
  `ldm`. It showed `[var_4c]`, which also means a load at the value that
  `var_4c` holds, as `v0 = load.32 [var_78 - 0x7fc4]` of MIPS. The check
  of `meaning` read such loads at the wrong address, and the functions
  that differ went down on 15 builds of the backports, from 63 to 27.
- The high IL follows a jump through a register with no known table of
  cases to each part of the code that no other path reaches. Before, it
  followed it only to an instruction that no edge reaches, but the cases
  of `for (;;) switch (state)` jump to each other, so the high IL knew
  no place on the stack there, as in `inflateBack` of zlib for ARM. It
  now names `var_2c` where it showed `[sp + 0x44]`.

## [0.10.0](https://github.com/wc0x2b/hereticus/compare/v0.9.0...v0.10.0) - 2026-12-07

### Changed

- `hereticus-hil` holds the IL and the high IL, the rules of each
  architecture for them, and the check of `meaning`. `hereticus-view`
  keeps how deep each line sits, and re-exports the rest at the paths it
  had.

### Fixed

- The high IL keeps the width of a load of a list of registers from a
  place on the stack, as `{d16, d17} = load.64 var_30` of the A32
  `vld1.64`. Where the address named no alignment, it showed `{d16, d17}
  = var_30`, which reads as one place.
- The MIPS lift reads `mfhc1` and `mthc1`, which MIPS32 Release 2 added
  to move the high half of a double. They showed as unknown, as before
  `sprintf` in `str_format` of Lua, and the high IL lost what each
  register held past them.
- The high IL keeps the setting of an argument that code reads after
  the call past a branch, as `a1 = arg1` in `inflateResetKeep` of zlib
  for MIPS16e. It folds a setting of the high half of a result into the
  call, as `r1 = 1` before `luaL_checknumber` in `math_abs` of Lua for
  A32, which gives back a double in `r0` and `r1`.
- A PowerPC branch on a field of the condition register, as `ble cr2`,
  no longer names a compare of another field, as in `luaL_openlib` of
  Lua, where it showed `if (r3 u<= 0)` for a test of `r29`. It shows
  `if (flags.SignedLessOrEqual)` where the compare of its field is not
  the last one.
- The high IL of PowerPC names the destination of an insert first also
  where its source is the same register, as `rldimi(r4, r4, 0x20, 0)` in
  `luaX_setinput` of Lua. It showed `rldimi(r4, 0x20, 0)`, which hides
  that the insert keeps bits of `r4`.
- The high IL of MIPS no longer folds a value that reads memory into a
  branch whose delay slot stores, as `fclose(load.32 [ret])` in
  `io_fclose` of Lua, where the slot stores to the same place. The slot
  shows before the branch, so the store came first.
- The high IL of x86 names a read of `ah`, `bh`, `ch` or `dh` as bits 8
  to 15 of the role that the register holds, as `arg2 u>> 8` for `ch`
  after `mov ecx, esi` in `_tr_tally` of zlib. It showed the low byte,
  `arg2.8`.
- A branch right after a jump or a return names the test of the compare
  before the branches that go to it, as `if (r4 == 5)` in `lua_objlen`
  of Lua for PowerPC. It named the compare before it in line order, as
  `if (r4 == 4)`, though control does not fall into it.
- The high IL names a read of the stack pointer after the code moves it
  as the place that it points to, as `&var_30 + (r3 lsl 2)` in
  `XMLUtil::ConvertUTF32ToUTF8` of TinyXML-2 for A32. It showed `sp`,
  though it hides the lines that move the stack pointer.
- The high IL keeps the setting of an argument before a return on a
  condition that comes before the call, as `r0 = arg1` before
  `if (eq) return` in `luaF_close` of Lua for A32. It moved the setting
  into the call, and the return gave back a value that no line set.
- The high IL keeps the setting of a register that code reads after a
  call before it writes it, as `t0 = t0 u>> 1` in `luaH_getn` of Lua
  for MIPS, where GCC knows that the callee keeps `t0`. It took the call
  to change the register and dropped the setting.
- The high IL of MIPS names the register, and not `ret`, in a line of
  the delay slot of a call that shows after the call, as `s0` of
  `s0 = (s0 << 2) + @0x2cacc` in `f_setvbuf` of Lua. The slot runs
  before the call, so `ret` named the result of the wrong call.
- The high IL keeps the setting of the result before a return that
  runs on a condition, as `r3` before `bgtlr` in `index2adr` of Lua for
  PowerPC. It folded the setting into the compare, and the return gave
  back a value that no line set. A32 and T32 code had the same fault.
- The high IL names the sum of the stack pointer and a register that
  holds a constant as a place on the stack, as `&var_14` of
  `add r1, sp, r2` after `mov r2, #4` in `DumpString` of Lua for A32. It
  showed `sp + r2`, though it hides the lines that move the stack
  pointer.
- The high IL keeps the setting of an argument register that the code
  reads again after the call, as `a3 = arg1` before a call in
  `lua_insert` of Lua for MIPS16e, and `a2 = 0x14` before
  `__raw_copy_to_user`, which gives back in `a2` the count it did not
  copy. It folded the setting into the call, and a later read of the
  register named a value that no line set.
- The IL of T32 reads the destination of a 16-bit add or subtract that
  names it once, as `r3` of `subs r3, #1`. The high IL folded the value
  that such a register held into an earlier line, as into
  `if (ubfx(arg1, 0x3, 0x5) == 0)` of `luaO_fb2int` of Lua, and the
  later `r3 = r3 - 1` read a value that no line set.
- The high IL of MIPS no longer folds a value from the delay slot of a
  call into a line after the call where the value reads memory or a
  register that the call can change, as `s3 & v1` in `constructor` of
  Lua. The delay slot runs before the call.
- The high IL of MIPS16e shows a load of an argument into the result
  before a `restore`, as `v0 = arg3` before the return of
  `luaL_optlstring` of Lua. It took the `restore` to write `v0`, and hid
  the load.
- The high IL of MIPS shows a copy of an argument into the result in the
  delay slot of a return, as `v0 = arg1` of `or v0, a0, zero` after
  `jr ra`. It showed only `return`.
- The high IL of A32 and T32 shows a call that runs on a condition with
  its arguments, as `if (ne) _ZdaPv(r0)` in place of
  `if (ne) call _ZdaPv`. A setting on the same condition folds into it,
  as `if (hs) luaC_step(arg1)`. After such a call, `r0` no longer shows as
  `ret`, as the call does not always run.
- The high IL of MIPS16e names an argument that `save` stores in the area
  of the caller as the argument after a store through a pointer, as
  `v0 = arg2` in place of `v0 = arg_4`.
- The high IL of a library that mixes A32 and T32 counts the arguments of
  a callee by its code in its own instruction set, and a register that a
  function saves beside the registers it keeps, as the `r3` of `push {r3,
  r4, r5, lr}`, counts as no argument. Calls show fewer stale registers,
  as `lua_remove(arg1, -0x2)`.
- The IL of A32 and T32 shows the value of a word of a literal pool that
  holds no address, as `r1 = -0x2713`, in place of `r1 = load.32 [pc +
  0x60]`. The high IL showed such a load in a later line, where `pc`
  reads another address.
- The high IL of A32 shows no argument that a callee only writes on a
  condition before a branch on the same condition, as the `r2` of
  `lua_settop(arg1, 2, r2)`. On `armv5-gcc-O2` and `armv6-gcc-O2` of the
  backports, about 40 more functions each agree with the IL in the check.
- A load from a slot that a relocation names shows the slot, as `t9 =
  load.32 [@lua_settop]`. The bytes of a MIPS slot in the file can read
  as a short text, so it showed `t9 = load.32 ["l/"]`.
- An add to the stack pointer shows its constant as a number, as `rsp =
  rsp + 0x2038`. In a library that loads at 0 it showed the text that
  starts at that address, as `rsp = &"luaL_addlstring"[2]`.
- A PowerPC branch after a record form, as `mr. r31, r4`, names what it
  tests: `if (arg2 == 0) goto $+0x48`, where it showed `if (flags.Equal)
  goto $+0x48`. A record form sets `cr0` by a signed compare of its result
  with zero.
- A call of 32-bit PowerPC code through a PLT stub names its callee, as
  `call strlen`, where it showed `call $+0xb028`. The stub reads its slot
  from the table that its caller holds in `r30`, which each object of the
  link sets for itself, so the IL reads the table that the caller made.
  A stub that the symbol table names, as `00008000.got2.plt_pic32.strlen`,
  takes that name.
- A call of 64-bit PowerPC code to the local entry of a function, past the
  two instructions that make the TOC, names the function, as `call
  luaV_concat`, where it showed `call $+0x25460`.
- A call that the high IL folds into a later line names its callee by its
  address, as `@0x409770()`. Before, it kept its distance from the call,
  as `$+0x589c()`, which named another address in the line it moved to.
- A load of a whole register from a place on the stack that holds an
  argument shows the argument. On MIPS16e, the argument that `save`
  stores into the frame of the caller stays there over a call, where the
  function takes no address there: `lua_setfield` of Lua shows
  `strlen(arg3)`, not `strlen(a0)` after `a0 = arg_8`. Thumb shows `r1 =
  arg2` after `push {r1, r2, r3}`, not `r1 = load.32 var_c`.
- On MIPS, the high IL takes the result of a function to be read after
  the delay slot of its return, as the caller reads it. `lua_setlevel` of
  Lua showed `store.16 [arg2 + 0x34] = load.16 [arg1 + 0x34]` and dropped
  the `v0` it returns; it now shows `v0 = load.16 [arg1 + 0x34]` first. A
  value in `v0` that the slot writes again now folds, as `if (a1 == 3)
  goto $+0x1c` in place of `v0 = 3` and `if (a1 == v0) goto $+0x1c`.
- The high IL shows a 32-bit copy of an argument by its width, as
  `arg2.32`. For `mov eax, esi; shl rax, 4` of x86-64 it shows `rax =
  arg2.32 << 4`. Before, it showed `rax = arg2 << 4`, which keeps the
  upper half of `rsi` that the copy clears.
- A call of a local function of 32-bit x86 that Clang builds shows the
  arguments in `ecx` and `edx`, in that order, as LLVM passes them. The
  high IL took each such function to take `eax`, `edx` and `ecx` as GCC
  passes them, so `growCI(L)` of Lua showed as `growCI(eax, edx, esi)`;
  it now shows `growCI(esi)`.
- The IL of 32-bit x86 shows `call $+5`, which PIC code makes to read its
  own address, as the push of that address: `store.32 [esp - 0x4] =
  @0x9569; esp = esp - 0x4`. It is no call, so the high IL of Clang's
  i686 code now names the places on the stack after it, and the arguments
  of the calls.
- A jump through a table of cases goes only to the cases of the table
  when the high IL finds what a function reads at its entry. Before, it
  could go to each instruction that no other edge reached, as the padding
  before a loop, so `chunk` of Lua on 32-bit x86 showed a false `edx`
  argument.
- The high IL shows the copy of a register into one that the caller does
  not get back, as `ecx = ebp` on 32-bit x86, where the copy gives the
  register what it held at the entry. It took such a copy to restore a
  saved register, and hid it, so `exp2reg` of Lua stored through a stale
  `ecx`.
- A value folds past no write of a register that an earlier fold put in
  it. In `body` of Lua on 32-bit x86, `edx = load.32 [(load.32 [eax]) +
  0x18]` folded into a store after two writes of `eax`.
- A copy of a place on the stack into the frame register, from another
  register, shows. Clang's 32-bit x86 code uses `ebp` as any register, so
  `mov ebp, eax` after `lea eax, [esp + 0x18]` is no frame pointer. The
  high IL hid it, and a later read of `ebp` read what it held before. On
  ARM, `fp = &var_68` shows for the same reason.
- A place on the stack that a line reads through an index shows by its
  name, as `store.8 [&var_d + ecx] = al` for `[esp + ecx + 0xf]`. The
  high IL does not show the moves of the stack pointer, so `esp` alone
  named no place.
- A `push eax` that only makes room in the frame, as Clang's code does,
  is no argument in `eax`. A local function such as `LoadInt` of Lua,
  which takes its argument in `ecx`, showed as `LoadInt(ret, edx, ecx)`;
  it now shows `LoadInt(edi)`.
- A call of a function of the binary that never returns, as Rust's
  `core::panicking::panic`, ends its path in the high IL: the function
  holds no return and no jump out of it. The code after such a call no
  longer joins the paths after it, so the high IL names the places on the
  stack there, and such a call shows no `ret`, as `_zend_bailout(…)`.
- The frame register takes a place on the stack as frame upkeep only
  where it still holds what it held at the entry. Clang's 32-bit x86
  `lea ebp, [esp + 0x14]` after `ebp` took another value now shows.
- A callee in memory, as `(load.32 [eax])(ebp)`, takes the value of its
  register only where nothing between changes what the value reads. A
  destructor of tinyxml2 called `(load.32 [(load.32 [edi])])(ebp)` after
  a write of `edi`.
- A store of an argument on the stack stays where a later call passes
  the place again without a store of its own, as Clang passes `this` to
  two calls in a row on 32-bit x86. `XMLDocument::Clear` of tinyxml2 now
  shows `var_1c = esi` before `DeleteChildren(var_1c)` and
  `DeleteNode(var_1c, eax)`.
- A call of `operator new` or `operator delete` of C++, as `_ZdaPv`, shows
  the arguments that the function takes. Before, the high IL showed each
  argument register, as `_ZdaPv(sb, r1, r2, r3)` on ARM.
- A value that an earlier fold put a load in, as `(load.32 [r4 + 0x8]) +
  0x10`, folds past no store, as a load does. On ARM such a value folded
  past two stores into a later store, as in `lua_pushlstring` of Lua.
- An A32 store or load of a list at the stack pointer with no writeback,
  as `stm sp, {r7, ip}`, moves the stack pointer nowhere in the high IL.
  It took such a store for a `push`, so the high IL lost the places on the
  stack of the rest of the function, and showed `load.32 [sp + 0xc]` in
  place of `var_N`.
- A string that holds a `;` folds into the call that passes it, as any
  value does, as `memcpy(&var_410, &"GET /tmui/login.jsp/..;/…", 0xf5)`.
  The high IL read the `;` as the end of a statement, and showed the
  string in a line of its own.
- A word of a string names no register: on MIPS, `at = &page` no longer
  shows where the line that completes the address is `a1 = &"no function
  environment for tail call at..."`.
- A list of ARM registers, as `{d16, d17}`, is one place of the high IL,
  so no value folds into it: `vmov.i8 d18, #0xff` and a store of `{d18}`
  show as `d18 = 0xff` and `store.32 [(arg3 + 0x1c)] = {d18}`, where the
  store showed `{0xff}`, which is not what it stores.
- A copy of the low half of what a call gave back, as `mov w1, w0` of
  AArch64, passes `ret.32`, as `lua_typename(arg1, ret.32)`. The high IL
  showed `ret`, whose upper half the copy clears.
- A call through an argument register passes no argument in that
  register or after it, as the register holds the callee. zlib's
  `inflateEnd` on ARM showed `(load.32 [arg1 + 0x24])(load.32 [arg1 +
  0x28], r3, r2, r3)`; it now shows the two arguments that `zfree` takes.
- A call of a function of the C library that never returns, as `exit`
  or `longjmp`, ends its path in the high IL and in its check, as a call
  of a function of the binary with no way out does.
- A narrow load that folds into a store to a place on the stack keeps the
  width of the store in the high IL, as `store.32 var_14 = load.8 [ebp +
  0x7]`. Before, it showed `var_14 = load.8 [ebp + 0x7]`, which stores one
  byte.
- `v` in the TUI keeps the code that shows in the diff when it changes
  the view. Before, it kept the number of the row, so the IL and the high
  IL showed other code than the assembly did. The README demo now shows
  one change in each view.
- The high IL of A32 and T32 no longer folds a load of a literal through
  `pc`, as `load.32 [pc + 0x4]`, into a later line. `pc` reads as the
  address of its own instruction, so in the later line the same text named
  another address.
- A call that folds into the load of its result keeps its place in the
  high IL among the lines that show. In `str_upper` of Lua on AArch64,
  `__ctype_toupper_loc()` folded on past a later load of a byte, which
  the code makes after the call.
- The high IL shows the copy of an argument into a register, as `x4 =
  arg1`, where code reads the register after a call that the convention
  lets change it. GCC keeps such a register over a call to a function of
  the same file, and the high IL hid the copy and showed the reads as
  `x4`, as in `deflatePending` of zlib.
- A call in the high IL shows no register as an argument that its callee
  only keeps over a call of its own. `luaL_findtable` of Lua on AArch64
  showed `lua_remove(arg1, -0x2, x2, x3, x4, x5)`, where `lua_remove`
  takes two arguments, and now shows `lua_remove(arg1, -0x2)`.
- A call of 32-bit x86 in the high IL shows the values it pushes as its
  arguments, also where code pops the slots after another call to drop
  its arguments. `luaB_pcall` of Lua showed `luaL_checkany(var_1c,
  var_18)`, the places on the stack, and now shows `luaL_checkany(esi,
  1)`.
- The IL of AArch64 no longer names an address as a text that it is not,
  where only a forward branch reaches the code after a return: in
  `lua_replace` of Lua, `ldr x1, [x0, #0x28]` showed as `x1 = load.64
  ["bad constant"]`, as `x0` took a page before the return. The false
  changes this made leave the reports: the nginx update on AArch64 lists
  13 rows where it listed 16, and the iOS 15.0.2 kernel 286 where it
  listed 288.
- The IL of x86 shows `push` and `pop` as what they do, as `store.32
  [esp - 0x4] = esi; esp = esp - 0x4`, where it showed them as the
  decoder prints them. The high IL shows one that it does not fold away
  as a write or a read of its place on the stack, as `eax = var_1c`.
- The IL lifts more of what it showed as the decoder prints it: the x86
  `cdqe`, `cwde`, `cdq` and `cqo` as the widening they make, `setCC` as
  the test of the flags it stores, as `al = flags.Equal`, and a compare
  of memory with the width it loads, as `flags = load.8 [rsi + 0x9] & 3`;
  and the PowerPC `bctrl`, `bctr`, `bdnz` and `bcl 20, 31, $+4`.
- The high IL folds no value into a line where a later line still names
  the register in its test, as a branch names what the compare before it
  compared; folds no value into a branch whose delay slot shows first and
  writes what the value reads; and shows the value of a register that a
  call in memory goes through, as `(load.64 [(load.64 [arg1]) + 0x48])()`.
- The IL lifts the x86 `cmovCC` of two registers, as `eax = flags.Equal ?
  ecx : eax`, and shows a place in memory that an x86 operation reads
  with the width it loads, as `rax = rax + load.64 [rdi + 0x10]`.
- The high IL keeps the width of a load or a store of a place on the
  stack where the register is wider, as `eax = load.8 var_39` and
  `store.32 var_10 = arg2`, and names a place on the stack that a branch
  reads through the stack pointer, as `if (r12d < var_40)`, where it
  showed `[rsp + 0x8]`, which the moves of the stack pointer that the
  high IL hides make another place.

### Changed

- A role of the high IL shows the width that the code reads, where it
  reads fewer bits than a register holds: on AArch64 a read of `w1` that
  holds the second argument shows as `arg2.32`, and a read of `x1` as
  `arg2`. `if (arg2 <= 0)` read as a test of 64 bits where the code tests
  32. `ret` shows its width in the same way, as `ret.32`.

## [0.9.0](https://github.com/wc0x2b/hereticus/compare/v0.8.0...v0.9.0) - 2026-11-28

### Added

- `--view hil` shows the high IL, a second layer on the IL. A call shows
  on one line with its arguments and its result, as
  `ret = strcmp(arg2, &"expect")`, with the setting of an argument in a
  MIPS delay slot folded in. The count of arguments comes from the
  prototype of a common function of the C library or the kernel, or
  from the code of the callee, or else from the other calls of it. A
  call through a register names the function the register holds, also
  where the code kept its address on the stack. A value that one later statement reads folds into it, so a
  test of what a call gave back reads as
  `if (strncmp(x20, &"PATH=", 5) == 0)`. A register shows as `arg1`
  where it holds the first argument of the function, and as `ret` where
  it holds what the last call gave back. A place on the stack shows as
  `var_1c`. The saves and restores of registers, the moves of the stack
  pointer and a compare that only its branch reads do not show. On
  32-bit x86, the arguments that cdecl passes on the stack show as
  `arg1` and so on, and the pushes before a call fold into it. An x86-64
  PE file takes the x64 ABI of Windows. `v` in
  the TUI and the button of the HTML report go to it too. The matching
  does not read it.

- In an object that is not linked, as a kernel module, the IL and the
  high IL name the data that a relocation points at, where they read the
  zero that the code holds. `fortify_panic(&"memset")` read as
  `a0 = 0` before `fortify_panic(a0)`, and `table[i & 63]` reads as
  `load.32 [table + ((arg1 & 0x3f) << 2)]`. A message of the Linux
  kernel shows with its level, as `&"\x013ptm: ..."`. This holds for
  MIPS, ARM, T32, AArch64, x86 and PowerPC, not for 64-bit PowerPC,
  whose code reaches data through the TOC.
- A call of an x86 object names its callee, where it read as `$+0x5`:
  the relocation that names it sits past the opcode of the call.

### Changed

- A load that widens its value with the sign reads as `sload`, as
  `x0 = sload.8 [x1]` for `ldrsb x0, [x1]`, where it read as a plain
  `load.8`. This holds for x86 `movsx`, ARM and AArch64 `ldrs*`, MIPS
  `lb` and `lh`, and the PowerPC `lha` and `lwa`.
- A test of the top bit of a register, as AArch64 `tbz w0, #31`, reads
  as a test of its sign in the IL: `if (w0 >= 0)`, where it read as
  `if ((w0 & 0x80000000) == 0)`.

### Fixed

- On AArch64, a function no longer reads as changed when data it names
  moved to the start of a page. The offset in the page is then 0, and
  `add x0, x0, #0x0` read as a move, where the other build had the add
  of another offset. The report of the iOS 15.0.1 and 15.0.2 kernels in
  the book has 43 fewer rows, and four AArch64 builds of OpenWrt there
  have 1 to 3 fewer. No fix moves to a lower row. In the tests, 1 to 11
  more functions of each MIPS kernel read as unchanged, and the reports
  of the Ubuntu updates of the comparison show 4985 rows, where they
  showed 5812.
- On AArch64, the stubs that GNU `ld` puts among the functions for the
  erratum 843419 of the Cortex-A53 no longer read as functions. The
  linker adds a stub where the layout asks for one, so two builds hold
  different counts, and each stub read as a gone or a new function. Of
  nginx 1.24.0 of Ubuntu 24.04, four read as gone and one as new. On the
  arm64 Ubuntu updates of the tests, 100 fewer functions read as gone
  and 87 fewer as new.
- The HTML report colors a jump back, as `$-0x40`, as a number. It
  colored the `$` as the name of a function and the rest as a number.
- The IL of AArch64 `movn` holds the inverse of its constant, as the
  instruction does: `mov w0, #-1`, which is `movn w0, #0`, read as
  `w0 = 0` and now reads as `w0 = -0x1`.
- The IL of x86 `inc` and `dec` adds or subtracts 1: `inc ebx` read as
  `ebx = ebx + ebx` and now reads as `ebx = ebx + 1`. A `mul` or `imul`
  of one operand, which multiplies `eax` into `edx:eax`, shows as the
  instruction, where it read as the operand times itself.
- The MIPS `mtc1 a3, $f0` reads as `fv0 = a3`, where it read as
  `a3 = fv0`. `lwl`, `lwr`, `swl` and `swr`, which move a part of a word,
  and the PowerPC byte-reversed loads and stores, as `lwbrx`, read as the
  instruction, where they read as a plain load or store. A MIPS memory
  operand names its offset as on the other architectures, as
  `[sp - 0x10]`, where it read as `[sp + -0x10]`.
- `cmn r1, #1` compares with -1, so the branch after it reads as
  `if (r1 == -1)`, where it read as `if (r1 == 1)`: the IL took the sign
  of the subtract it reads `cmn` as from the constant that the code
  names. This held on ARM, T32 and AArch64.
- `mls`, `msub` and `mneg` subtract the product, as `w8 = w9 - w10 * w8`,
  where they read as an add.
- The AArch64 `csinc`, `csinv` and `csneg`, and their aliases `cinc`,
  `cinv` and `cneg`, read with the change they make, as
  `w8 = ne ? w8 + 1 : w8` for `cinc w8, w8, ne`, where they read as a
  plain select.
- A conditional A32 `tst` or `teq` reads as the `and` or `xor` it tests,
  where it read as a compare. `brk` reads as the instruction, where it
  read as a jump to its number.
- The IL of the PowerPC `subf`, `subfc`, `subfe` and `subfic` subtracts
  the first source from the second, as they do: `subf r6, r6, r5` read
  as `r6 = r6 - r5` and now reads as `r6 = r5 - r6`. `addis`, `lis`,
  `subis`, `oris`, `andis.` and `xoris` work on the upper half, so
  `addis r5, r5, 0x80` reads as `r5 = r5 + 0x800000`, where it read as
  `+ 0x80`. A move of fields of the condition register, as `mtcrf`,
  reads as the instruction, where it read as `0x20 = r12`.
- A pre-index access shows the write of its base, as
  `x23 = load.32 [x2 + 0x4c]; x2 = x2 + 0x4c` for `ldrsw x23, [x2, #0x4c]!`
  and the PowerPC `lwzu`.
- An add of a negative constant reads as a subtract: `sp = sp - 0x38`,
  where it read as `sp = sp + -0x38`. A constant of an `or` or an `xor`
  reads in plain hex, as one of an `and` does.
- The IL names the carry that an add or a subtract reads, as
  `rax = rax + rbx + carry` for `adc` and `esi = esi - esi - borrow` for
  `sbb`, on x86, ARM, AArch64 and PowerPC. `sbb esi, esi` read as
  `esi = 0`, and `adc ecx, 0` as `ecx = ecx`.
- A multiply that keeps the high word of its product or multiplies
  halves, as `umulh`, `mulhw`, `smmul` and `smulbb`, reads as a function,
  `x8 = umulh(x8, x9)`, where it read as a plain multiply. One that writes
  two registers, as `umull r0, r1, r2, r3`, reads as the instruction.
- A rotate left, as x86 `rol` and PowerPC `rotlwi`, and a rotate through
  the carry, as `rcl` and `rrx`, read as functions, where they read as a
  rotate right.
- `bt rdx, rcx` reads as `flags = bt(rdx, rcx)`: it writes only the
  flags, where it read as `rdx = bt(rcx)`.
- A displacement of a 32-bit x86 address keeps its sign: `[ebx - 0x8]`
  read as `[ebx + 0xfffffff8]`.
- A conditional A32 instruction that reads as a function drops its
  condition from the name: `if (eq) r0 = clz(r0)`, where it read as
  `clzeq(r0)`.
- An insert or an accumulate that reads as a function names the
  destination it reads, as `w8 = bfi(w8, w21, 0xe, 0x12)` and
  `d17 = vmla(d17, d16, d18)`, where they read as `bfi(w21, ...)`. The
  T16 `adcs r6, r7` reads as `r6 = r6 + r7 + carry`.
- The IL of the PowerPC `clrlwi`, `clrrwi`, `clrldi` and `clrrdi`
  keeps the mask of the bits they leave: `clrldi r3, r3, 32` read as
  `r3 = r3 & 0x20` and now reads as `r3 = r3 & 0xffffffff`. A mask of 32
  bits with its top bit set reads in plain hex, where it read as a small
  negative number.
- A branch of the IL names the values of its compare only where no
  instruction between the two writes a register that the compare read.
  `cmp w0, #1; mov w0, #-1; b.gt` read as `if (w0 > 1)`, which tests the
  new `w0`, and now reads as `if (flags.SignedGreater)`.

## [0.8.0](https://github.com/wc0x2b/hereticus/compare/v0.7.2...v0.8.0) - 2026-11-22

### Added

- Read ARM big endian, BE32, as cores before ARMv6 run it: a big-endian
  ARM file whose ELF header does not set `EF_ARM_BE8` reads as such, and
  `--arch arm32-be32` and `thumb2-be32` read a raw image. In BE32 the
  instructions are big endian, as the data is. Over the releases of zlib,
  Lua, expat and tinyxml2 built so for ARMv5TE, as A32 and as Thumb, 7821
  of 7862 functions are found exactly stripped and 7734 raw, where the
  same builds little endian give 7822 and 7726.

- `--format html` prints the report as one HTML page. The page holds the
  table, then the diff of each listed function side by side, with the
  lines of its jumps, and a button that shows the diffs as assembly or as
  IL. `--view` sets which one shows first. The book shows the page of
  CVE-2026-18368.

## [0.7.2](https://github.com/wc0x2b/hereticus/compare/v0.7.1...v0.7.2) - 2026-11-08

### Changed

- The comparison with other tools runs Ghidra 12.2, which needs Java 25.
- The comparison prepares and hashes the functions of each binary,
  assesses the pairs of identical shape, and finds the unique references
  of the two sides, on every core. A pair that no stage breaks gets no second score, and nor
  does a pair whose sizes alone keep it below the bar. The comparison of
  two iPhone kernels of 50 MB, for CVE-2021-30883, took 3.4 s in place of
  13.8 s on a machine of 16 threads, with the same report.
- A raw image is read faster. The two images of a comparison are read at
  once, the check of the base runs beside the scan, and the scan reads the
  opcodes of a word before it lifts the word to look for the stack check
  of Go. The comparison of the raw MIPS kernels of the TP-Link VR200, from
  OpenWrt 22.03.2 and 22.03.5, took 2.3 s in place of 4.5 s. For ARM32,
  the scan lifts an instruction only where its opcode can form, load or
  jump through an address. The comparison of the raw ARM kernels of the
  Netgear EX6100v2, from the same releases, took 2.5 s in place of 6.6 s.

### Fixed

- An AArch64 diff reads fewer texts and addresses that did not change. A
  write of the low half of a register, as `mov w24, w0`, now ends the
  page that the register held, and code that a branch reaches takes the
  page that the branch brings. Before, such code guessed the first page
  the register ever took, often in a function far above. Over 177 Ubuntu
  updates the report shows 5946 rows in place of 6160, with each fix on
  the same row or an earlier one.
- A pair whose code has one shape no longer reads as changed values only
  because a pointer reads as a text on one side and as none on the other.
  Rust packs its strings with no NUL between them, so a new message can
  bring a NUL near enough to read a text where none was read before: in
  the smallvec backport for x86-64, three unchanged `extend` functions
  read as changed. Where the other side points at printable bytes that a
  NUL ends but that start after no NUL, as `"1.2.12"` in zlib for MIPS
  read raw, the text still counts as replaced.
- In a raw image of MIPS32 or A32 code, a function that only a table of
  pointers names now starts a function of its own, where at least half of
  the targets of the table start a function already and the new start
  follows the end of a function. Before, such a function joined the one
  before it, as `tcp_v4_early_demux` joined `tcp_v4_get_syncookie` in the
  MIPS kernels of OpenWrt 22.03.2.
- In a raw image with an ARM unwind index, an address that code forms, as
  `movw` and `movt` do, now starts a function where it lies inside the
  range of an entry with a description and follows the end of a function,
  past a literal pool. A linker merges the entries of neighbours with the
  same description, so before, `phy_probe` joined `genphy_read_abilities`
  in the ARM kernel of OpenWrt 22.03.5 for the EX6100 v2.

- A call to a PLT stub whose slot a relocation fills with the address of a
  function of the same binary, with no symbol, now counts as a call to that
  function. Before, such a stub stood for its callee, and stubs that moved
  between two builds made their callers read as changed.

- An ARM library or executable with no symbol table and no exported
  functions reads as Thumb-2 code where most of the addresses of code that
  its relocations store have bit 0 set. Before, such a Thumb-2 file read
  as A32 code unless bit 0 of its entry point was set, and a library has no
  entry point.

- A raw PowerPC image finds a function that opens with `stwux r1, r1, rB`
  or `stdux r1, r1, rB` with the record bit set. The quick test of the
  bits of a prologue refused such a word, though the decoder reads it.

## [0.7.1](https://github.com/wc0x2b/hereticus/compare/v0.7.0...v0.7.1) - 2026-11-01

### Changed

- The IL diff shows more blocks of code that moved in gray. A block with
  a branch, a call or a return in it is gray where a jump or a return
  comes before it on each side, and it ends with one, so that its place
  changes only the layout of the code. In a block that moved, a jump
  matches a jump of the other side at any distance from its target, as
  the alignment of the diff already reads them.
- The IL diff shows a statement that reads or writes memory through a
  renamed register as the same line, as `rax = load.64 [r14]` against
  `rax = load.64 [r13]`, where the renaming is one to one as for the
  other registers. The matching does not change.
- On x86, the IL diff reads an access through `rbp` or `ebp` as an access
  through any other register, as the IL view already did, but an access
  below `rbp` or `ebp` as a slot of the frame. Another offset above `rbp`
  now shows as a changed line, as it can be another field of a struct.

### Fixed

- The IL view showed an x86 `lea` as an add of memory to its destination:
  `lea rdi, [rdx + 0x7f]` read as `rdi = rdi + [rdx + 0x7f]`. It now reads
  as the address that it forms, `rdi = &[rdx + 0x7f]`.

## [0.7.0](https://github.com/wc0x2b/hereticus/compare/v0.6.1...v0.7.0) - 2026-11-01

### Added

- PowerPC is read, 32-bit and 64-bit, in either byte order: ELF files
  stripped or not, files with no section headers, and raw images with
  `--arch powerpc`, `powerpc-le`, `powerpc64` or `powerpc64-le`. 64-bit
  code is read with the ELFv2 ABI and, big endian, with ELFv1, whose
  symbols name a descriptor in `.opd`. Each call stub that LLD or GNU `ld`
  writes in `.text` takes the name of its callee, as `memcpy@plt`. The
  signal processing extension of the e500 (`evldd` and the like) is not
  decoded.

## [0.6.2](https://github.com/wc0x2b/hereticus/compare/v0.6.1...v0.6.2) - 2026-10-31

### Added

- The crate `hereticus-project` holds the project file and the state of the
  browser that it keeps, so a change to the layout of a project is a change
  to a public API.

### Changed

- The title of `--tui` gives the path of each binary as the command line
  gave it, not only its file name. Where the terminal is too narrow, each
  path loses its start first.
- A project keeps the path of each binary from the directory of the
  project, so a project and its binaries can move together. A path given
  from the root stays absolute. The project layout is now 3, and a project
  of layout 2 still opens.

## [0.6.1](https://github.com/wc0x2b/hereticus/compare/v0.6.0...v0.6.1) - 2026-10-28

### Added

- `hereticus` reads stripped Windows PE files for x86-64, 32-bit x86 and
  ARM64. A stripped DLL keeps the names of its exports and of its
  imports: each thunk that jumps through a slot of the import address
  table, or of the delay-load directory, takes the name of its import, or
  the DLL and the ordinal, as `host.dll#1`. On x86-64 and ARM64 the
  exception directory, `.pdata`, gives the start and the length of each
  function that changes the stack, and the scan finds the leaf functions
  between them. The entry point of an executable starts a function. On
  the fixtures, a stripped DLL gives the same functions as the DLL with
  its symbols. A COFF symbol gives no size, so a PE file with symbols is
  scanned too, with each symbol as the start and the name of a function.
  A symbol of 32-bit Windows drops the decoration of its calling
  convention, as `_send@16` reads as `send`.
- Test fixtures an obfuscator rewrote, built by an LLVM pass plugin in
  `fixtures/obfuscate`: one with its control flow flattened, one with
  bogus flow behind an opaque predicate, and one with its constants hidden
  behind opaque expressions. The machine code shares few instructions with
  the plain code, yet `hereticus` still pairs each function with the one it
  came from.

## [0.6.0](https://github.com/wc0x2b/hereticus/compare/v0.5.0...v0.6.0) - 2026-10-27

### Added

- The IL view indents each statement two spaces for each jump that it is
  in, in the browser and in `--diff`. A forward jump indents the lines it
  steps over, up to the first line that another path also comes into, so
  an error path that the compiler moves after the return indents only the
  lines before it comes back. A backward jump indents the body of its loop,
  where the target of the jump can run again.
- The diff draws a line from each jump, marked `<`, to its target, marked
  `>`, at the left of the code, in the browser and in `--diff`. The line
  of a jump that a change added or removed takes the color of the change.
  Four lines can pass one row, or as many as the jumps of a change need,
  up to eight. Where more pass, the jumps of a change are drawn first and
  then the shortest.
- A removed or added IL line in a block of at least three lines that the
  other side holds in another place prints in gray, in the browser and in
  `--diff`, as `git diff --color-moved` shows one. The compiler moved the
  code. A block with a branch, a call or a return stays red and green,
  as a fix can move a check before the use it guards.

### Changed

- The IL diff shows a statement that only names other registers as the
  same line, also where the runs of removed and added lines differ in
  length. One more register in use moved such statements, so a whole
  block showed as removed and added. Two names are one register only where
  they hold values of one width, and where the renaming is one to one and
  keeps each register that the lines around it name alike.
- The IL view shows no line for padding that does nothing: `nop`,
  `xchg ax, ax` and `mov r0, r0`. A trap that pads, as `int3`, still shows.
- In the IL view, a branch on the carry after an add reads as
  `if (carry)`, as `add eax, edx` then `jb` tests that the sum overflowed,
  and after a subtract as `if (borrow)`. A branch on the signed overflow
  after either reads as `if (overflow)`. A branch after a shift by a
  constant that is not 0 tests its result, as `lsls r3, r2, #26` then
  `bmi` reads `if (r3 < 0)`.
- The IL diff aligns a slot of the stack of x86, at `[rsp + …]` or
  `[esp + …]`, as one kind, as it does for the other architectures, so a
  frame that grew no longer shows each access to it as removed and added.
- The IL diff shows no statement as the same line where, under a name
  that the other side does not read, it reads a value that an added or
  removed statement wrote: it does other work on another value.
- A comparison of a large binary, as an iPhone kernel, is faster. Three
  stages looked through every function or pair of the binary for each
  one, and now each looks only at those that can take part. The pairs are
  the same.

### Fixed

- In the IL view, a branch after an operation that writes the flags named
  the last compare before it. A branch after `sub rdi, 1` or
  `subs r1, r1, #1` now tests the result, as `if (rdi != 0)`, and a branch
  after a shift or a multiply tests only the flags.
- A 16-bit Thumb instruction inside an `it` block keeps the flags, but the
  IL read it as one that sets them.
- The IL diff showed a statement on registers of another width as the
  same line where the runs of removed and added lines were as long, as
  `mul w10, w10, w8` against `mul x10, x10, x8`, where a product of 32
  bits became one of 64.

## [0.5.0](https://github.com/wc0x2b/hereticus/compare/v0.4.1...v0.5.0) - 2026-10-27

### Added

- `--only` lists only the changed pairs that have each feature it names,
  as `added-call`, `removed-call`, `added-branch` or `early-exit`. Each
  feature is read from the aligned instructions of the two bodies, so a
  call that takes the place of a load is an added call, and a direct call
  rewritten as a call through a register is neither added nor removed.
  The `f` key of the browser steps through the features, `--format json`
  gives the features of each pair, and the summary says how many rows
  `--only` hid. A project that an older version saved does not open.
- The table of functions in the browser has a `#` column with the rank of
  each function in the present order. The filters and the marks do not
  change the rank, so a filtered function shows its place in the full
  list.

### Changed

- Each column of the table of functions in the browser is as wide as its
  widest cell among the rows listed, and the names take the width left.
  Before, the columns had fixed widths, which cut the kinds touched and
  how a pair matched. In a narrow terminal, the kinds touched and how a
  pair matched shrink first, and a cell cut short ends in `…`.
- `m` in the browser marks a function with no label, and `m` again removes
  the mark. `M` asks for the label. Before, `m` asked for the label and
  `M` removed the mark.

## [0.4.1](https://github.com/wc0x2b/hereticus/compare/v0.4.0...v0.4.1) - 2026-10-25

## [0.4.0](https://github.com/wc0x2b/hereticus/compare/v0.3.0...v0.4.0) - 2026-10-24
### Added

- The Ghidra extension has a loader, *Raw Binary (Hereticus Base)*. It is
  the *Raw Binary* loader of Ghidra, but its default *Base Address* is the
  base that `hereticus --find-base` finds for the language of the import.
  Before, a raw image went to 0 unless the user typed the base.
- Pair C++ twins by the class of their vtable. A vtable points to the
  type information of its class, which keeps the name of the class after
  stripping, so template copies and destructors with the same
  instructions pair by the class and slot that each fills. `MATCHED BY`
  names such a pair `twin, by the class of its vtable`, and the Ghidra
  extension gives it a confidence between the two other kinds of twin.
  Over the versions of Assemblage-DeepHistory, 78,358 more pairs are
  right and 15,805 fewer wrong (`RESEARCH.md`, entry 21).
- Unpack a zImage whose kernel is gzip or zstd, and an xz kernel
  filtered for x86, PowerPC, Thumb-2, AArch64 or SPARC, or with a start
  offset. Before, `--unpack` read only an xz kernel filtered for A32.
- Read the jump tables of x86 code that is not PIC, as
  `jmp qword ptr [8*rax + table]`, whose entries are whole addresses.
  Before, the scan cut such code at the return of each case. Over the
  releases of zlib and Lua built so for x86-64 and i686 with no unwind
  tables, the scan of a raw image invents 8 starts in place of 305.
- Read ARM big endian, BE8: a big-endian ARM file reads as such, and
  `--arch arm32-be8` and `thumb2-be8` read a raw image. The instructions
  of BE8 are little endian and its data big endian: the literal pools, the
  unwind index, the jump tables and every pointer. Before, the data read
  little endian, and over the releases built so, 18 pairs were wrong
  stripped and 29 raw, now 6 and 6, as little endian gives. The Ghidra
  extension reads a BE8 program too.

### Changed

- Find the vtables and the tables of handlers of a shared library for
  x86 and x86-64. Each word that an absolute relocation fills read as
  zero, so the tables of each exported class were not found: on tinyxml2
  for x86-64, 1 table in place of 15.
- Split the PLT of a stripped ARM or Thumb-2 library into its entries.
  Each stub is a function with the name of its import, as `malloc@plt`,
  in the instruction set it is in: A32, or T32 where GNU `ld` puts the
  prefix that switches to A32 before it. Before, the scan found the full
  PLT as one function, and in a Thumb-2 library it read the A32 stubs as
  T32. A raw image has no sections, so the scan finds each PLT there by
  the shape of its stubs. In a raw Thumb-2 image, it cut the prefix of a
  stub into two functions and some stubs into two.
- Pair a PLT stub only with the stub of its import, also when names are
  off. Before, the stubs of a comparison without names paired in order,
  so a new import moved each stub after it onto the stub of a different
  import: over the releases of `tests/versions.rs`, 435 such pairs
  stripped and 1540 raw, now 5 and 5. Stubs also do not count toward
  the order of the code, because the linker puts the PLT before the code
  or after it. Across clang and GCC, 13 more pairs are right and 1 more
  is wrong.

## [0.3.0](https://github.com/wc0x2b/hereticus/compare/v0.2.1...v0.3.0) - 2026-10-23
### Added

- Save a comparison as a project, and open it again with no second match.
  `--save <PROJECT>` makes one from the command line, and `w` makes one
  in the browser. `--open <PROJECT>` gives the report that a new run on
  the two binaries gives, with the same flags. A project names each
  binary by its full path and a SHA-256 hash, and does not open when a
  binary moved or changed. See "Marks and Projects" in the book.
- Mark a function in the browser with `m`, and give it a label, as
  `auth bypass`. A marked function goes to the top, as
  `◆ handle [auth bypass]`, also when a filter would hide it. The project
  keeps the marks and the state of the browser, so `--tui --open` opens
  as you left it.
- Each report of an opened project shows the marks. `--format compact`
  adds a last column to a marked line, `--format json` adds `"mark"`, and
  `--diff` finds a function by its label.
- The crates `hereticus`, `hereticus-match` and `hereticus-memory` have a
  `serde` feature, which lets a caller save a `Diff` and read it again.
- `--find-base` finds where a raw image loads, on every architecture:
  ARM, Thumb-2, AArch64, MIPS and x86. It lists the bases with the most
  evidence, and gives the base where one stands out, by more than twice
  the next. `--base auto` takes that base. See "Find the Base" in the
  book.
- The base check warns on every architecture where the words of an image
  show a better base, not only on MIPS. The error for a missing `--base`
  names the base on every architecture too.

### Changed

- The base check of MIPS no longer reads a few words of data in
  position-independent code as calls, which made it warn at the right
  base.

## [0.2.1](https://github.com/wc0x2b/hereticus/compare/v0.2.0...v0.2.1) - 2026-10-21
### Added

- `research_bench --assemblage` counts each pair of names once per
  release too, so a library that a package links into many files counts
  once. `BENCH_WRONG=1` shows where the true partner of each wrong pair
  went.

### Changed

- Pair a function with the thin wrapper that took its place, where a
  release moved its whole body into a new function, as cJSON did with
  `cJSON_ParseWithOpts`. The new function now reads as new
  (`RESEARCH.md`, "Assemblage-DeepHistory: the wrong pairs a report
  shows").

## [0.2.0](https://github.com/wc0x2b/hereticus/compare/v0.1.2...v0.2.0) - 2026-10-20

### Added

- Pair a function by the text beside it in a table of the data, as the
  name of an option in `{"recv-size-max", get, set}`. Twins with the same
  instructions that a release reordered now pair right, and the JSON and
  the Ghidra extension name the new stage `twin, by the text in its row`
  (`RESEARCH.md`, entry 19). Over 8,872 release pairs of
  Assemblage-DeepHistory, the wrong pairs fell by 5.5%.

### Changed

- Fewer wrong pairs across a kernel upgrade: over the OpenWrt kernels, the
  wrong pairs fell from 0.75% to 0.69%.

## [0.1.2](https://github.com/wc0x2b/hereticus/compare/v0.1.1...v0.1.2) - 2026-10-20

### Other

- Undo pairs across source files and pair moved code

### Added

- Pair a function whose code moved into a new callee with the wrapper that
  kept its place, and a callee inlined into its caller with that caller.
  The report then shows the old function as changed and the moved code as
  new, as the source did (`RESEARCH.md`, entry 17).
- Guess the source files of a stripped binary from the address order, the
  calls and the shared texts, and undo a weak pair whose two files the other
  pairs join elsewhere (`RESEARCH.md`, entry 16).

### Changed

- Fewer wrong pairs across a kernel upgrade: over the OpenWrt kernels, the
  wrong pairs fell from 0.95% to 0.75% at this release. The Ubuntu updates
  and the backports built two ways pair more right and fewer wrong, and every
  published fix keeps its rank.
- On the MIPS kernel point releases, identical callers no longer report a
  changed callee where the callee kept its place as a wrapper.

### Fixed

- `just test` no longer stops when `ghidra/dist/` holds the zip of another
  Ghidra release, and `just release-assets` attaches only the zip of the
  pinned release.

## [0.1.1](https://github.com/wc0x2b/hereticus/compare/v0.1.0...v0.1.1) - 2026-10-19

### Other

- Add homepage, license files and readmes to the published crates
- Publish only src in hereticus and hereticus-cli
