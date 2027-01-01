#!/usr/bin/env python3
"""Run single instructions on the p-code of Ghidra, for `examples/pcode_check.rs`.

Reads one instruction on each line of standard input, and writes the state
before and after it for each seed, as JSON. Needs `pypcode`, which holds the
SLEIGH specifications of Ghidra:

    uv run --with pypcode==4.1.0 fixtures/pcode.py < insns > cases

The p-code of pypcode 4.1.0 is wrong, or models less than the manual says, on:

- PowerPC `rldic` and `rldimi`, `sradi.`, and `lwbrx` of little-endian code
- MIPS64 `dsllv`, `dsrlv` and `dsrav`, which do not mask the amount
- MIPS64 `wsbh` and `ins`, which do not extend the sign of the word
- MIPS16 `slti` and `sltiu` with an extended constant, which has a sign
- AArch64 `ldrsb` and `ldrsh` into a `w` register, which clear the upper half
- x86-64 addresses of 32 bits, as `[eax]`, which extend with zeros
- T32 `stmia` with the base in the list, which still moves the base
"""

import json
import random
import sys
import zlib
from concurrent.futures import ProcessPoolExecutor

from pypcode import Context, OpCode

SEEDS = 12
MIPS64_NAMES = (
    "zero at v0 v1 a0 a1 a2 a3 a4 a5 a6 a7 t0 t1 t2 t3 "
    "s0 s1 s2 s3 s4 s5 s6 s7 t8 t9 k0 k1 gp sp s8 ra hi lo"
).split()
MIPS_GHIDRA = (
    "zero at v0 v1 a0 a1 a2 a3 t0 t1 t2 t3 t4 t5 t6 t7 "
    "s0 s1 s2 s3 s4 s5 s6 s7 t8 t9 k0 k1 gp sp s8 ra hi lo"
).split()
RISCV = (
    "ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 a6 a7 "
    "s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 t3 t4 t5 t6"
).split()


class Undecided(Exception):
    """The p-code does something that this interpreter does not model."""


def registers(family, wide):
    """The names of the evaluator and of Ghidra for each register."""
    if family == "AARCH64":
        return [(f"x{n}", f"x{n}") for n in range(31)] + [("sp", "sp")]
    if family == "ARM":
        return [(f"r{n}", f"r{n}") for n in range(13)] + [("sp", "sp"), ("lr", "lr")]
    if family == "MIPS":
        names = MIPS64_NAMES if wide else MIPS_GHIDRA
        return list(zip(names, MIPS_GHIDRA))[1:]
    if family == "PowerPC":
        return [(f"r{n}", f"r{n}") for n in range(32)] + [("lr", "LR"), ("ctr", "CTR")]
    if family == "RISCV":
        return [(n, n) for n in RISCV]
    if wide:
        names = "rax rcx rdx rbx rsp rbp rsi rdi".split() + [f"r{n}" for n in range(8, 16)]
    else:
        names = "eax ecx edx ebx esp ebp esi edi".split()
    return [(n, n.upper()) for n in names]


def signed(value, size):
    sign = 1 << (8 * size - 1)
    return (value & (sign - 1)) - (value & sign)


def divide(a, b):
    """A division that truncates toward zero."""
    if b == 0:
        raise Undecided("division by zero")
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


class Machine:
    def __init__(self, big, seed):
        self.order = "big" if big else "little"
        self.seed = seed
        self.spaces = {"register": {}, "unique": {}}
        self.before = {}
        self.memory = {}

    def fresh(self, address):
        return zlib.crc32(f"{self.seed}:{address}".encode()) >> 8 & 0xFF

    def touch(self, address):
        if address not in self.memory:
            self.memory[address] = self.before[address] = self.fresh(address)

    def load(self, address, size, mask):
        ats = [(address + n) & mask for n in range(size)]
        for at in ats:
            self.touch(at)
        return int.from_bytes(bytes(self.memory[at] for at in ats), self.order)

    def store(self, address, size, value, mask):
        for n, byte in enumerate(value.to_bytes(size, self.order)):
            at = (address + n) & mask
            self.touch(at)
            self.memory[at] = byte

    def read(self, node, mask):
        space, offset, size = node
        if space == "const":
            return offset & ((1 << (8 * size)) - 1)
        if space == "ram":
            return self.load(offset, size, mask)
        cells = self.spaces.setdefault(space, {})
        try:
            return int.from_bytes(bytes(cells[offset + n] for n in range(size)), self.order)
        except KeyError:
            raise Undecided("a register that nothing set") from None

    def write(self, node, value, mask):
        space, offset, size = node
        value &= (1 << (8 * size)) - 1
        if space == "ram":
            return self.store(offset, size, value, mask)
        cells = self.spaces.setdefault(space, {})
        for n, byte in enumerate(value.to_bytes(size, self.order)):
            cells[offset + n] = byte


def compute(op, a, b, size_a, size_b, out):
    """The value of `op` on the operands `a` and `b`."""
    bits = 8 * size_a
    sa = signed(a, size_a)
    sb = signed(b, size_b) if size_b else 0
    O = OpCode
    if op in (O.COPY, O.INT_ZEXT, O.CAST):
        return a
    if op == O.INT_SEXT:
        return sa
    if op == O.INT_ADD:
        return a + b
    if op == O.INT_SUB:
        return a - b
    if op == O.INT_MULT:
        return a * b
    if op in (O.INT_AND, O.BOOL_AND):
        return a & b
    if op in (O.INT_OR, O.BOOL_OR):
        return a | b
    if op in (O.INT_XOR, O.BOOL_XOR):
        return a ^ b
    if op == O.INT_NEGATE:
        return ~a
    if op == O.INT_2COMP:
        return -a
    if op == O.BOOL_NEGATE:
        return a ^ 1
    if op == O.INT_LEFT:
        return a << b if b < bits else 0
    if op == O.INT_RIGHT:
        return a >> b if b < bits else 0
    if op == O.INT_SRIGHT:
        return sa >> min(b, bits - 1)
    if op == O.INT_EQUAL:
        return int(a == b)
    if op == O.INT_NOTEQUAL:
        return int(a != b)
    if op == O.INT_LESS:
        return int(a < b)
    if op == O.INT_LESSEQUAL:
        return int(a <= b)
    if op == O.INT_SLESS:
        return int(sa < sb)
    if op == O.INT_SLESSEQUAL:
        return int(sa <= sb)
    if op == O.INT_CARRY:
        return int((a + b) >> bits != 0)
    if op == O.INT_SCARRY:
        return int(signed((a + b) & ((1 << bits) - 1), size_a) != sa + sb)
    if op == O.INT_SBORROW:
        return int(signed((a - b) & ((1 << bits) - 1), size_a) != sa - sb)
    if op == O.INT_DIV:
        return divide(a, b)
    if op == O.INT_REM:
        return a - b * divide(a, b)
    if op == O.INT_SDIV:
        return divide(sa, sb)
    if op == O.INT_SREM:
        return sa - sb * divide(sa, sb)
    if op == O.PIECE:
        return (a << (8 * size_b)) | b
    if op == O.SUBPIECE:
        return a >> (8 * b)
    if op == O.POPCOUNT:
        return a.bit_count()
    if op == O.LZCOUNT:
        return bits - a.bit_length()
    raise Undecided(op.name)


def run(ops, machine, mask, address, switches):
    """Run `ops`, and return where the instruction goes, if it goes somewhere.

    `switches` allows an operation that the p-code only names.
    """
    at = steps = 0
    while at < len(ops):
        steps += 1
        if steps > 5000:
            raise Undecided("a loop that does not end")
        op, out, ins = ops[at]
        at += 1
        if op == OpCode.IMARK:
            continue
        if op in (OpCode.BRANCH, OpCode.CBRANCH):
            if op == OpCode.CBRANCH and machine.read(ins[1], mask) == 0:
                continue
            space, offset, size = ins[0]
            if space == "const":
                at = at - 1 + signed(offset, size)
                continue
            if offset == address:
                raise Undecided("an instruction that repeats")
            return offset
        if op in (OpCode.BRANCHIND, OpCode.RETURN):
            return machine.read(ins[0], mask)
        if op == OpCode.CALLOTHER and out is None and switches:
            continue
        if op in (OpCode.CALL, OpCode.CALLIND, OpCode.CALLOTHER):
            raise Undecided(op.name)
        if op == OpCode.LOAD:
            value = machine.load(machine.read(ins[1], mask) & mask, out[2], mask)
        elif op == OpCode.STORE:
            value = machine.read(ins[2], mask)
            machine.store(machine.read(ins[1], mask) & mask, ins[2][2], value, mask)
            continue
        else:
            a = machine.read(ins[0], mask)
            b = machine.read(ins[1], mask) if len(ins) > 1 else 0
            value = compute(op, a, b, ins[0][2], ins[1][2] if len(ins) > 1 else 0, out)
        machine.write(out, value, mask)
    return None


def value_for(rng, bits):
    """A value that is often near a limit, where the operations differ."""
    top = (1 << bits) - 1
    kind = rng.randrange(8)
    if kind == 0:
        return rng.randrange(0, 70)
    if kind == 1:
        return top - rng.randrange(0, 70)
    if kind == 2:
        return ((1 << (bits - 1)) + rng.randrange(-2, 3)) & top
    if kind == 3:
        return ((1 << 31) + rng.randrange(-2, 3)) & top
    if kind == 4:
        return rng.getrandbits(32)
    return rng.getrandbits(bits)


def set_flags(family, machine, regs, rng):
    """Give the flags random values, and return them as N, Z, C and V."""
    put = lambda name, value: machine.write(regs[name], value, 0)
    if family == "PowerPC":
        for name in ("xer_so", "xer_ov", "xer_ca", "xer_ov32", "xer_ca32"):
            if name in regs:
                put(name, 0)
        for n in range(8):
            put(f"cr{n}", rng.choice([8, 4, 2]))
    elif family in ("AARCH64", "ARM"):
        for name in ("NG", "ZR", "CY", "OV"):
            put(name, rng.getrandbits(1))
        for name in ("shift_carry", "Q", "TB"):
            if name in regs:
                put(name, 0)
    elif family == "x86":
        for name in ("SF", "ZF", "CF", "OF"):
            put(name, rng.getrandbits(1))
        for name in ("PF", "AF", "DF"):
            put(name, 0)


def flags_of(family, machine, regs):
    get = lambda name: machine.read(regs[name], 0)
    if family == "PowerPC":
        found = []
        for n in range(8):
            field = get(f"cr{n}")
            less, equal = field >> 3 & 1, field >> 1 & 1
            found.append(less << 3 | equal << 2 | (1 - less) << 1)
        return found
    if family in ("AARCH64", "ARM"):
        return [get("NG") << 3 | get("ZR") << 2 | get("CY") << 1 | get("OV")]
    if family == "x86":
        return [get("SF") << 3 | get("ZF") << 2 | (1 - get("CF")) << 1 | get("OF")]
    return []


def bytes_at(memory, extends):
    """Each byte with its address, which n32 code holds sign extended."""
    top = (1 << 64) - 1
    at = lambda address: signed(address, 4) & top if extends else address
    return sorted([at(address), byte] for address, byte in memory.items())


CONTEXTS = {}


def context_of(language, mode):
    if (language, mode) not in CONTEXTS:
        context = Context(language)
        if mode:
            context.setVariableDefault(mode, 1)
        regs = {n: ("register", v.offset, v.size) for n, v in context.registers.items()}
        CONTEXTS[language, mode] = context, regs
    return CONTEXTS[language, mode]


def cases(line):
    isa, language, mode, width, address, code, slot, text = line.rstrip("\n").split("\t")
    family, order, bits = language.split(":")[:3]
    context, regs = context_of(language, mode)
    address = int(address, 16)
    wide = int(width) == 64
    head = {"isa": isa, "code": code, "text": text}
    try:
        sleigh = context.disassemble(bytes.fromhex(code), address, max_instructions=1).instructions[0]
        ops = context.translate(bytes.fromhex(code + slot), address, max_instructions=1).ops
    except Exception as error:
        return [json.dumps({**head, "undecided": f"no p-code: {error}"[:80]})]
    head["ghidra"] = f"{sleigh.mnem} {sleigh.body}"
    if sleigh.length != len(code) // 2:
        return [json.dumps({**head, "undecided": "another length"})]
    node = lambda v: (v.space.name, v.offset, v.size)
    ops = [(o.opcode, node(o.output) if o.output else None, [node(v) for v in o.inputs]) for o in ops]
    # These can change to the other instruction set, which is the only
    # operation of theirs that the p-code does not spell out.
    switches = sleigh.mnem.startswith(("add", "bx", "jr", "ldm", "mov", "pop", "tbb", "tbh"))
    narrow = language.endswith("32addr") or not wide
    mask = (1 << 32) - 1 if narrow else (1 << 64) - 1
    found = []
    for seed in range(SEEDS):
        rng = random.Random(f"{code}:{seed}")
        machine = Machine(order == "BE", f"{code}:{seed}")
        before = {}
        if family == "MIPS":
            machine.write(regs["zero"], 0, mask)
        if family == "RISCV":
            machine.write(regs["zero"], 0, mask)
        for ours, theirs in registers(family, wide):
            value = value_for(rng, int(width))
            if ours in ("sp", "rsp", "esp") or (family == "PowerPC" and ours == "r1"):
                value = 0x70001000 + 16 * rng.randrange(64)
            # A 32-bit operation of MIPS64 is only defined on a sign-extended
            # word, and so is each address of n32.
            elif family == "MIPS" and wide and (narrow or seed % 2 == 0):
                value = signed(value & 0xFFFFFFFF, 4) & ((1 << 64) - 1)
            before[ours] = value
            machine.write(regs[theirs], value, mask)
        set_flags(family, machine, regs, rng)
        flags = flags_of(family, machine, regs)
        try:
            target = run(ops, machine, mask, address, switches)
        except Undecided as error:
            found.append({**head, "seed": seed, "undecided": str(error)})
            continue
        after = {ours: machine.read(regs[theirs], mask) for ours, theirs in registers(family, wide)}
        found.append({
            **head,
            "seed": seed,
            "before": before,
            "flags_before": flags,
            "memory_before": bytes_at(machine.before, narrow and wide),
            "after": {name: value for name, value in after.items() if value != before[name]},
            "flags_after": flags_of(family, machine, regs),
            "memory_after": bytes_at(machine.memory, narrow and wide),
            "target": target,
        })
    return [json.dumps(case) for case in found]


def main():
    with ProcessPoolExecutor() as pool:
        for lines in pool.map(cases, sys.stdin, chunksize=64):
            for line in lines:
                print(line)


if __name__ == "__main__":
    main()
