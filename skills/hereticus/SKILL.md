---
name: hereticus
description: Compare two versions of a binary or firmware with the `hereticus` command, to find the functions that changed and read their diffs. Use it to find the fix in a patched binary (patch diffing, a CVE, a security update), to compare two firmware images or flash dumps, to find the load base of a raw image, or to list the functions of a stripped binary. Use it before you disassemble functions by hand or open IDA, Ghidra or radare2.
---

# hereticus

`hereticus` reads two binaries (ELF, Mach-O, PE or a raw image), matches
their functions and reports the pairs that changed. It needs no IDA or
Ghidra. Run `cargo install hereticus-cli --locked` if the command is not
installed.

## Workflow

1. Get the list of changed functions. Use `--format compact` or
   `--format json`, because the default table is for a person:
   ```
   hereticus --format compact before.elf after.elf
   ```
   The default sort (`added`) puts a function that adds a check or turns a
   call into its bounded form (`strcmp` to `strncmp`) at the top. A
   security fix usually does one of these, so read the top rows first.
2. Make the list shorter with `--only`. For example, to find an added
   check:
   ```
   hereticus --format compact --only added-branch,early-exit a.elf b.elf
   ```
   The features are `added-call`, `removed-call`, `added-branch`,
   `removed-branch`, `other-callee`, `bounded-call`, `early-exit`, `text`
   and `constant`.
3. Read the diff of one function. Use `--view hil` to read calls with
   their arguments, as `ret = strcmp(arg1, "admin")`:
   ```
   hereticus --view hil --diff <name-or-sub_hex> before.elf after.elf
   ```
   Use `--view il` for every statement, and `--view asm` (the default) for
   the instructions as the decoder prints them. `--diff-all` prints the
   diff of each changed function in one run.

## Raw firmware

A flash dump has no header, so give `--raw`, `--arch` and `--base`:

```
hereticus --find-base --raw --arch thumb2 fw.bin        # find the load base
hereticus --raw --arch thumb2 --base auto v1.bin v2.bin  # compare
hereticus --raw --arch mips32-be --unpack kernel a.bin b.bin  # OpenWrt image
```

A decompressed Linux kernel names its own functions, so `--diff kfree` works on
a raw or stripped one.

A wrong base gives a report with wrong addresses. If `auto` stops because no
base stands out, run `--find-base` and read its table.

## Other tasks

- `--functions one.elf`: list the functions of one binary, stripped or not.
- `--at 0x1f40 --view hil one.elf`: show the code of one binary from an
  address or a function name on, to the end of the function. The address
  need not start a function. `--length 64` shows 64 bytes.
- `--xrefs 0x1040 --format compact one.elf`: list each reference to an
  address, or to a function by its name or `sub_<hex>`: the calls, jumps and
  branches to it, the code that forms it and the data that holds it. Give the
  address of a text to find the code that uses the text.
- `--xrefs-from main --format compact one.elf`: list what a function refers
  to: its calls, and the texts, variables and functions whose address it
  forms. Use it to see what an unnamed function does.
- `--callees main --format compact one.elf`: list each call that a function
  makes, with the address and the name of the function that it reaches. A call
  through a pointer that the code does not show is not listed.
- `--depth 3` with `--xrefs` or `--callees`: follow more than one call, to find
  what can reach a changed function or what it can reach. `--depth all`
  follows every level, and can print very many rows on a kernel. Each row of
  `--format compact` starts with its depth and ends with what follows it:
  `listed`, `elsewhere`, `cut` by the depth, or `end`. An `end` at an `address`
  or a `pointer` is a callback, which code that is not listed can call.
- `--reaches tcp_sendmsg --format compact vmlinux`: report whether untrusted
  input can reach a function, and the route to it. A route starts at the syscall
  and `ioctl` handlers of a kernel, the exported functions of any other binary,
  or the entry points that `--from` names. Each step is a `call`, or a `struct`
  where reached code forms the base of a struct of function pointers. A function
  that a struct holds but that no route reaches is `possible`. The target can be
  a data address instead, to find the code that forms, reads or writes it.
  Without a route, one line has `-` as its step, and `possible`, `unreached` or
  `untouched` in place of the hop.
- `--from parse_packet,0x1f40` with `--reaches`: start the route from these
  functions, and not from the entry points that `hereticus` finds.
- `--syscalls --format compact vmlinux`: list the number, the name and the
  handler of each syscall of a Linux kernel, stripped or not. The kernel must
  not be compressed.
- `--slice x86-64`: read the x86-64 slice of a universal Mach-O binary, in
  place of the AArch64 slice.
- `--image ImageIO a/dyld_shared_cache_arm64e b/dyld_shared_cache_arm64e`:
  compare one library of two dyld shared caches. `--list-images` lists the
  libraries of a cache. Keep the other files of each cache beside the main
  one.
- `--ignore-names`: match from the code alone, when the symbol names are
  not trustworthy.
- `--show-retouched`, `--show-data`, `--show-same-hil`: show the functions
  that the report hides by default.
- `--save p.json` and then `--open p.json`: keep the match of a large
  binary, so that the next command does not match again.
- `--exit-code`: fail when anything changed, for a build gate.

Do not use `--tui` from an agent, because it needs a person at a terminal.
Exit status 2 means that an input could not be read. Run `hereticus --help`
for every flag and its limits.
