# Introduction

**hereticus** is a binary and firmware analysis and diffing toolkit. It can
list the functions of one binary and show their code, or list the functions
that changed between two versions.

```console
$ hereticus --functions firmware.elf   # read one binary
$ hereticus before.bin after.bin       # compare two versions
```

> [!NOTE]
> Coding agents wrote much of this code.

## Read one binary

These options read one file, which can be a stripped binary or a raw image:

| To | Use |
|----|-----|
| List the functions, with no symbols or section headers | [`--functions`](./usage.md#listing-functions) |
| Read a function as assembly, IL or high IL | [`--at`](./usage.md#show-the-code-at-an-address) |
| List the calls, jumps and pointers to an address | [`--xrefs`](./usage.md#listing-references) |
| List the calls that a function makes | [`--callees`](./usage.md#listing-the-calls-of-a-function) |
| List the syscall handlers of a kernel | [`--syscalls`](./usage.md#list-the-syscalls-of-a-kernel) |
| List the ioctl commands that the drivers take | [`--ioctls`](./usage.md#list-the-ioctl-commands-of-a-kernel) |
| Find the address that a raw image loads at | [`--find-base`](./usage.md#find-the-base) |
| Take the kernel out of a firmware image | [`--unpack`](./usage.md#raw-images-and-firmware) |

### Stripped code

In one raw OpenWrt kernel, with no symbols and no sections, `hereticus` finds
20446<!-- from truth_function_starts: hereticus / real --> of the
20988<!-- from truth_function_starts: hereticus / symbols --> real function
starts, and Ghidra finds
13213<!-- from truth_function_starts: ghidra default / real -->. The
[Ghidra extension](./ghidra.md) adds the functions that Ghidra misses.

## Compare two versions

A vendor ships a security update with one line of advisory: "a memory
corruption issue was fixed". To know what the bug was, you must find the
function that the update changed. This is patch diffing, and it is slow:

- **The binaries are stripped.** Firmware and kernels ship with no
  symbols, and often with no ELF header at all.
- **Everything moves.** A new release moves each function and each global,
  so a byte diff marks almost all the code as changed.
- **The usual tools are heavy.** BinDiff needs each program exported from IDA,
  Ghidra or Binary Ninja first, and Diaphora needs IDA. Ghidra Version
  Tracking needs a project, a GUI and an analysis of each program. None fits
  in a shell script or a CI job.

`hereticus` is one static binary. It reads the two files, pairs their
functions, and prints a short list, the most likely fix first.

### Published fixes

On published security fixes, the fixed function is on the first rows of
the report:

| Fix | Binary | Row of the fix | Rows in the report |
|-----|--------|----------------|--------------------|
| [CVE-2026-67277](./real-life-examples/cve-2026-67277.md) | MikroTik RouterOS `btest`, actively exploited (CISA KEV) | 1<!-- from truth_cves: CVE-2026-67277 RouterOS btest ARM / rank --> | 7<!-- from truth_cves: CVE-2026-67277 RouterOS btest ARM / rows --> |
| [CVE-2026-102338](./real-life-examples/cve-2026-102338.md) | uhttpd, OpenWrt 25.12.6, stripped | 2<!-- from truth_cves: CVE-2026-102338 uhttpd AArch64 / rank --> | 18<!-- from truth_cves: CVE-2026-102338 uhttpd AArch64 / rows --> |
| [CVE-2026-50584](./real-life-examples/cve-2026-50584.md) | Mbed TLS 3.6.7, OpenWrt 25.12.6, 16 CVEs in one update | 3<!-- from truth_cves: CVE-2026-50584 libmbedcrypto AArch64 / rank --> | 18<!-- from truth_cves: CVE-2026-50584 libmbedcrypto AArch64 / rows --> |
| [CVE-2026-30874](./real-life-examples/cve-2026-30874.md) | procd, OpenWrt, stripped | 1<!-- from truth_cves: CVE-2026-30874 procd AArch64 / rank --> | 24<!-- from truth_cves: CVE-2026-30874 procd AArch64 / rows --> |
| [CVE-2026-35385](./real-life-examples/cve-2026-35385.md) | dropbear `scp`, OpenWrt, stripped | 1<!-- from truth_cves: CVE-2026-35385 dropbear AArch64 / rank --> | 16<!-- from truth_cves: CVE-2026-35385 dropbear AArch64 / rows --> |
| [CVE-2024-23265](./real-life-examples/cve-2024-23265.md) | AppleDiskImages2, iOS kernelcache | 1<!-- from truth_cves: CVE-2024-23265 AppleDiskImages2 / rank --> | 16<!-- from truth_cves: CVE-2024-23265 AppleDiskImages2 / rows --> |
| [CVE-2021-30883](./real-life-examples/cve-2021-30883.md) | AppleCLCD, iOS kernelcache | 1<!-- from truth_cves: CVE-2021-30883 IOMobileFramebuffer / rank --> | 277<!-- from truth_cves: CVE-2021-30883 IOMobileFramebuffer / rows --> |

See [Real-life examples](./real-life-examples.md) for all of them, each
with the commands to do it again.

### Against other tools

On 64<!-- from rivals_radare2: hereticus / builds --> stripped libraries,
each built before and after one upstream fix:

| Tool      | Fixes found | Fix on row 1 | Rows the fix did not touch |
|-----------|-------------|--------------|----------------------------|
| hereticus | 64<!-- from rivals_radare2: hereticus / found --> | 38<!-- from rivals_radare2: hereticus / first --> | 0<!-- from rivals_radare2: hereticus / extras --> |
| radiff2   | 35<!-- from rivals_radare2: radare2 / found --> | 18<!-- from rivals_radare2: radare2 / first --> | 4450<!-- from rivals_radare2: radare2 / extras --> |
| Ghidra    | 60<!-- from truth_ghidra: ghidra / found --> | 8<!-- from truth_ghidra: ghidra / first --> | 3381<!-- from truth_ghidra: ghidra / extras --> |
| BinDiff   | 47<!-- from truth_bindiff: bindiff / found --> | 23<!-- from truth_bindiff: bindiff / first --> | 18<!-- from truth_bindiff: bindiff / extras --> |

This is a narrow test, which `hereticus` was developed with. See
[Comparison with other tools](./comparison.md) for how it scores each
tool, and for its limits.

## Coding agents

Ghidra, IDA and BinDiff are made for a person at a GUI. An agent can use
them only through a server or a plugin. `hereticus` is one command that
gives one answer, so an agent runs it as it runs `grep`:

- **The answer comes first.** The most likely fix is on the first rows,
  so `| head` is enough.
- **The output is short.** `--format compact` gives one line for each
  pair, and `--format json` gives one object for each pair.
- **Each name works as input.** The report names a stripped function
  `sub_7630`, and `--diff sub_7630` shows its diff.
- **The diff reads alike on each architecture.** `--view hil` shows a compare,
  a call or a text in one form, as `if (ret == 0) goto ...` and
  `ret = strncmp(x20, &"PATH=", 5)`. The agent does not need to know each
  instruction set.
- **An error tells what to do next.** With no `--base`, the error gives
  the base that the words of the image show, where they show one. A
  failure exits with 2, and `--exit-code` makes a change exit with 1.

See [Use with a coding agent](./usage.md#use-with-a-coding-agent).

## Supported files

- **Architectures:** A32 and Thumb-2, also big endian (BE8 and BE32), AArch64,
  MIPS32, MIPS16e, MIPS64, x86-64, 32-bit x86, and PowerPC and RISC-V, 32-bit
  and 64-bit.
- **Files:** ELF (also with no section headers, as `sstrip` leaves it),
  Mach-O, iOS kernelcaches and the dyld shared cache, Windows PE, and raw
  flash dumps.
- **Firmware images:** zImage, FIT, uImage, sysupgrade, lzma-loader and
  TP-Link containers, with `--unpack`.

## Where to go next

1. [Installation](./installation.md): get the binary.
2. [Usage](./usage.md): read the report, and the options.
3. [Examples](./examples.md): a raw firmware stub, and the diff of one
   function.
4. [Real-life examples](./real-life-examples.md): published fixes, step by
   step.
5. [Malware](./malware.md): two builds of one malware family.
6. [Methods](./methods.md): how it finds and pairs the functions, and why
   each method is there.
