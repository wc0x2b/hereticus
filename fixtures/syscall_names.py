#!/usr/bin/env python3
"""Write the lists of syscall names that `hereticus-kernel` reads.

Linux keeps a table of the syscalls of each ABI. A number is never given to
another syscall, so the newest table also names the syscalls of an old kernel.

A line holds the number and the name of a syscall. A third word is the function
that handles it, where that is not `sys_` and the name.

Run this after a Linux release adds a syscall, with its tag in `LINUX`.
"""

import urllib.request
from pathlib import Path

LINUX = "v7.3"
SOURCE = f"https://raw.githubusercontent.com/torvalds/linux/{LINUX}"
NAMES = Path(__file__).parent.parent / "crates/hereticus-kernel/src/syscalls/names"

GENERIC = "scripts/syscall.tbl"
ARM = "arch/arm/tools/syscall.tbl"
POWERPC = "arch/powerpc/kernel/syscalls/syscall.tbl"

# The table that each list comes from, and the kinds of its rows to keep.
LISTS = {
    "aarch64": (GENERIC, {"common", "64", "renameat", "rlimit", "memfd_secret"}),
    "arm-eabi": (ARM, {"common", "eabi"}),
    "arm-oabi": (ARM, {"common", "oabi"}),
    "mips-o32": ("arch/mips/kernel/syscalls/syscall_o32.tbl", {"o32"}),
    "powerpc": (POWERPC, {"common", "nospu", "32"}),
    "powerpc64": (POWERPC, {"common", "nospu", "64"}),
    "x86": ("arch/x86/entry/syscalls/syscall_32.tbl", {"i386"}),
    "x86-64": ("arch/x86/entry/syscalls/syscall_64.tbl", {"common", "64", "x32"}),
}


def rows(table: str) -> list[tuple[int, str, str]]:
    """The number, the kind, and the name and the handler of each row of `table`."""
    with urllib.request.urlopen(f"{SOURCE}/{table}", timeout=60) as response:
        lines = response.read().decode().splitlines()
    fields = [line.split() for line in lines if line.strip() and not line.startswith("#")]
    return [(int(number), kind, named(*rest)) for number, kind, *rest in fields]


def named(name: str, handler: str = "sys_ni_syscall", *_: str) -> str:
    """The name of a syscall, and its handler where the name does not tell it."""
    return name if handler in (f"sys_{name}", "sys_ni_syscall") else f"{name} {handler}"


def main() -> None:
    NAMES.mkdir(parents=True, exist_ok=True)
    tables = {table: rows(table) for table, _ in LISTS.values()}
    for abi, (table, kinds) in LISTS.items():
        kept = sorted((number, name) for number, kind, name in tables[table] if kind in kinds)
        numbers = [number for number, _ in kept]
        assert len(numbers) == len(set(numbers)), f"{abi} names a number twice"
        text = "".join(f"{number} {name}\n" for number, name in kept)
        (NAMES / f"{abi}.txt").write_text(text)
        print(f"{abi}: {len(kept)} names, up to {numbers[-1]}")


if __name__ == "__main__":
    main()
