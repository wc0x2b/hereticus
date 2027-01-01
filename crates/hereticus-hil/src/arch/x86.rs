//! The rules of the IL view of x86 code.

use hereticus_il::arch::x86::Mode;
use hereticus_il::arch::{Insn, InstructionSet, Opcode};
use hereticus_il::tree::{
    BinaryOp, Constant, Expr, FlagsField, Line, SelectCond, Shift, ShiftSpelling, Statement,
    StoreTarget, UnaryOp,
};
use hereticus_il::{Cond, Lifted, Width};

use super::{Reading, Rules, x87};
use crate::{CarryFlag, build, is_memory, loaded};

/// The rules of x86 code, of 32 and 64 bits.
pub(super) struct X86;

impl Rules for X86 {
    fn carry_flag(&self) -> CarryFlag {
        CarryFlag::SetBelow
    }

    /// `inc` and `dec` keep the carry flag of the code before them.
    fn keeps_carry(&self, insn: &Insn) -> bool {
        let text = insn.to_string();
        text.starts_with("inc ") || text.starts_with("dec ")
    }

    fn names_field(&self) -> bool {
        true
    }

    /// `endbr64` marks a target of an indirect branch, and does nothing
    /// else.
    fn hides(&self, insn: &Insn) -> bool {
        matches!(insn.bytes(), [0xf3, 0x0f, 0x1e, 0xfa | 0xfb])
    }

    /// The widenings of the accumulator, which name no operand, as `cdqe`
    /// is `rax = movsxd(eax)`; `setCC`, which stores the test of the flags
    /// that it names, as `sete al` is `al = flags.Equal`; and `cmovCC`, as
    /// `cmove eax, ecx` is `eax = flags.Equal ? ecx : eax`; a multiply or a
    /// divide of the accumulator, as `mul ecx` is `edx:eax = eax u* ecx`;
    /// a swap of two registers, as `eax, ecx = xchg(eax, ecx)`;
    /// the x87 code of [`x87`]; and a call of the next instruction, as
    /// `call $+0x5`, which 32-bit code makes to read its own address and so
    /// pushes it, as `store.32 [esp - 0x4] = @0x9569; esp = esp - 0x4`.
    fn own_statement(&self, insn: &Insn, shown: &[&Expr], _reading: &mut Reading) -> Option<Line> {
        let text = insn.to_string();
        let (name, operands) = text.split_once(' ').unwrap_or((&text, ""));
        let register = |name: &str| build::register(insn, name);
        let widened = |dest: &str, function: &str, source: &str| {
            let value =
                Expr::Apply(Box::new(Expr::Name(function.to_string())), vec![register(source)]);
            build::one(build::assign(&register(dest), value))
        };
        let sign = |dest: &str, source: &str, top: u64| {
            let shift = BinaryOp::Shift(Shift::RightArithmetic, ShiftSpelling::Operator);
            let value = build::binary(shift, register(source), Expr::Const(Constant::hex(top)));
            build::one(build::assign(&register(dest), value))
        };
        let line = match name {
            "cdqe" => widened("rax", "movsxd", "eax"),
            "cwde" => widened("eax", "movsx", "ax"),
            "cdq" => sign("edx", "eax", 0x1f),
            "cqo" => sign("rdx", "rax", 0x3f),
            // `andn eax, ebx, ecx` inverts its first source.
            "andn" => {
                let [dest, inverted, kept] = shown else { return None };
                let kept = match memory_width(operands) {
                    Some(width) => loaded(width, kept),
                    None => (*kept).clone(),
                };
                let inverted = Expr::Unary(UnaryOp::Not, Box::new((*inverted).clone()));
                build::one(build::assign(dest, build::binary(BinaryOp::And, inverted, kept)))
            }
            "call" if operands == format!("$+{:#x}", insn.bytes_len) => {
                let width = match insn.opcode {
                    Opcode::X86(_, Mode::Bits64)
                    | Opcode::Unread(InstructionSet::X86(Mode::Bits64)) => Width::Bits64,
                    Opcode::None
                    | Opcode::Unread(_)
                    | Opcode::Aarch64(_)
                    | Opcode::Data
                    | Opcode::Arm(_)
                    | Opcode::Thumb(_)
                    | Opcode::Mips(..)
                    | Opcode::Mips16(..)
                    | Opcode::X86(..)
                    | Opcode::PowerPc(..)
                    | Opcode::PowerPcVsx(..)
                    | Opcode::RiscV(..) => Width::Bits32,
                };
                let next = insn.address + insn.bytes_len as u64;
                let value = Expr::Absolute(Constant::hex(next));
                pushed(insn, width, value)
            }
            "movsb" | "movsw" | "movsd" | "movsq" | "stosb" | "stosw" | "stosd" | "stosq"
                if matches!(shown, [Expr::SizedMemory { .. }, _]) =>
            {
                string_statement(shown)?
            }
            "mul" | "imul" | "div" | "idiv" => accumulator_statement(insn, name, operands, shown)?,
            "bswap" => {
                let [value] = shown else { return None };
                let swapped =
                    Expr::Apply(Box::new(Expr::Name("bswap".to_string())), vec![(*value).clone()]);
                build::one(build::assign(value, swapped))
            }
            // A swap with memory is an atomic operation.
            "xchg" if !shown.iter().any(|operand| is_memory(operand)) => {
                let [left, right] = shown else { return None };
                let values = vec![(*left).clone(), (*right).clone()];
                let swapped = Expr::Apply(Box::new(Expr::Name("xchg".to_string())), values);
                build::one(build::assign_all(&[left, right], swapped))
            }
            "jp" | "jnp" => {
                let [target] = shown else { return None };
                let cond = parity(name == "jp");
                build::one(Statement::Branch { cond, target: (*target).clone() })
            }
            // `cmove eax, ecx` keeps `eax` where the condition fails, and so
            // writes it either way. It reads a source in memory either way
            // too.
            cmov if let Some(cond) = cmov.strip_prefix("cmov").and_then(condition) => {
                let [dest, source] = shown else { return None };
                let source = match source {
                    Expr::Memory(_) => loaded(memory_width(operands)?, source),
                    source @ (Expr::Const(_)
                    | Expr::Name(_)
                    | Expr::Register(_)
                    | Expr::Role(..)
                    | Expr::Stack(_)
                    | Expr::AddressOf(_)
                    | Expr::Absolute(_)
                    | Expr::Slot(_)
                    | Expr::Relative(_)
                    | Expr::Load { .. }
                    | Expr::LoadPlace { .. }
                    | Expr::AddressOfMemory(_)
                    | Expr::Unary(..)
                    | Expr::Binary(..)
                    | Expr::Extend { .. }
                    | Expr::Select { .. }
                    | Expr::Choose { .. }
                    | Expr::Flags(..)
                    | Expr::Apply(..)
                    | Expr::Group(_)
                    | Expr::AtWidth { .. }
                    | Expr::Immediate(_)
                    | Expr::Float(_)
                    | Expr::Pair { .. }
                    | Expr::Lane { .. }
                    | Expr::Aligned { .. }
                    | Expr::Object(_)
                    | Expr::LoadList(_)
                    | Expr::SizedMemory { .. }
                    | Expr::Raw(_)) => (*source).clone(),
                };
                let value = Expr::Select {
                    code: SelectCond::Flags(cond),
                    then: Box::new(source),
                    otherwise: Box::new((*dest).clone()),
                };
                build::one(build::assign(dest, value))
            }
            set if let Some(suffix) = set.strip_prefix("set") => {
                let value = match suffix {
                    "p" | "np" => parity(suffix == "p"),
                    suffix => Expr::Flags(FlagsField::FIRST, condition(suffix)?),
                };
                match shown {
                    [Expr::Memory(address)] => build::one(Statement::Store {
                        width: Width::Bits8,
                        target: StoreTarget::Memory((**address).clone()),
                        values: vec![value],
                    }),
                    [place] => build::one(build::assign(place, value)),
                    _ => return None,
                }
            }
            float if float.starts_with('f') => {
                x87::statement(float, shown, memory_width(operands))?
            }
            _ => return None,
        };
        Some(line)
    }

    /// `push` and `pop` move the stack pointer by the value they move, as
    /// `store.32 [esp - 0x4] = esi; esp = esp - 0x4` and `eax = load.32
    /// [esp]; esp = esp + 0x4`. A value in memory moves as a load or a
    /// store of it.
    fn list_statement(&self, insn: &Insn, tokens: &[&Expr], lifted: &Lifted) -> Option<Line> {
        let name = hereticus_il::arch::printed_name(insn);
        let width = lifted.memory?.width?;
        let [operand] = tokens else { return None };
        match name.as_str() {
            "push" => Some(pushed(insn, width, loaded(width, operand))),
            "pop" => {
                let stack = stack_of(insn, width);
                let popped = Expr::Load {
                    width,
                    signed: hereticus_il::tree::Signedness::Unsigned,
                    address: Box::new(stack.clone()),
                };
                // `pop esp` keeps the value it loads.
                if **operand == stack {
                    return Some(build::one(build::assign(operand, popped)));
                }
                let popped = match (is_memory(operand), operand) {
                    (true, Expr::Memory(address)) => Statement::Store {
                        width,
                        target: StoreTarget::Memory((**address).clone()),
                        values: vec![popped],
                    },
                    (true, _) => {
                        let moved = moved(insn, width, BinaryOp::Add);
                        let text = format!("store.{} {operand} = {popped}; {moved}", width.bits());
                        return Some(Line::Raw(text));
                    }
                    (false, _) => build::assign(operand, popped),
                };
                Some(Line::Statements(vec![popped, moved(insn, width, BinaryOp::Add)]))
            }
            _ => None,
        }
    }
}

/// The width of the operand in memory that `operands`, the printed operands
/// of an instruction, name, as 32 bits of `eax, dword ptr [esp + 4]`.
fn memory_width(operands: &str) -> Option<Width> {
    let (before, _) = operands.split_once(" ptr ")?;
    Some(match before.rsplit(' ').next()? {
        "byte" => Width::Bits8,
        "word" => Width::Bits16,
        "dword" => Width::Bits32,
        "qword" => Width::Bits64,
        "xmmword" => Width::Bits128,
        _ => return None,
    })
}

/// The test of the parity flag, `parity(flags)`, or of its opposite: after
/// a compare of two floats it says that they have no order, as one is no
/// number.
fn parity(is_set: bool) -> Expr {
    let flags = Expr::Name("flags".to_string());
    let test = Expr::Apply(Box::new(Expr::Name("parity".to_string())), vec![flags]);
    match is_set {
        true => test,
        false => Expr::Unary(UnaryOp::LogicalNot, Box::new(test)),
    }
}

/// The move or the store of one item of a string, which moves the pointers
/// up to the next, as an ABI keeps the direction flag clear:
///
/// ```text
/// movsd    store.32 [edi] = load.32 [esi]; esi = esi + 4; edi = edi + 4
/// stosd    store.32 [edi] = eax; edi = edi + 4
/// ```
fn string_statement(shown: &[&Expr]) -> Option<Line> {
    let [Expr::SizedMemory { width, address: dest }, source] = shown else { return None };
    let after = |pointer: &Expr| {
        let bytes = Expr::Const(Constant::decimal(u64::from(width.bits() / 8)));
        build::assign(pointer, build::binary(BinaryOp::Add, pointer.clone(), bytes))
    };
    let (value, moves) = match source {
        Expr::SizedMemory { address, .. } => {
            (loaded(*width, &Expr::Memory(address.clone())), Some(after(address)))
        }
        source @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::Raw(_)) => ((*source).clone(), None),
    };
    let store = Statement::Store {
        width: *width,
        target: StoreTarget::Memory((**dest).clone()),
        values: vec![value],
    };
    Some(Line::Statements([store].into_iter().chain(moves).chain([after(dest)]).collect()))
}

/// The multiply or the divide `name` of the accumulator by the one operand
/// that it names:
///
/// ```text
/// mul  ecx    edx:eax = eax u* ecx
/// imul rdx    rdx:rax = rax * rdx
/// div  rcx    rax, rdx = div(rdx:rax, rcx)
/// ```
///
/// A divide gives the quotient and then the remainder.
fn accumulator_statement(insn: &Insn, name: &str, operands: &str, shown: &[&Expr]) -> Option<Line> {
    // `imul eax, ecx` names its destination, and is a plain multiply.
    let [operand] = shown else { return None };
    let (width, operand) = match operand {
        Expr::Memory(_) => {
            let width = memory_width(operands)?;
            (width, loaded(width, operand))
        }
        Expr::Register(register) => (register.width()?, (*operand).clone()),
        Expr::Const(_)
        | Expr::Name(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => return None,
    };
    let (high, low) = match width {
        Width::Bits64 => ("rdx", "rax"),
        Width::Bits32 => ("edx", "eax"),
        Width::Bits16 => ("dx", "ax"),
        // The 8-bit forms work on `ah` and `al`.
        Width::Bits8 | Width::Bits128 => return None,
    };
    let (high, low) = (build::register(insn, high), build::register(insn, low));
    let product = |op| {
        build::assign(&build::pair(&high, &low), build::binary(op, low.clone(), operand.clone()))
    };
    Some(build::one(match name {
        "mul" => product(BinaryOp::UnsignedMultiply),
        "imul" => product(BinaryOp::Multiply),
        _ => {
            let function = Expr::Name(name.to_string());
            let value =
                Expr::Apply(Box::new(function), vec![build::pair(&high, &low), operand.clone()]);
            build::assign_all(&[&low, &high], value)
        }
    }))
}

/// The stack pointer of code whose pointers are `width` wide.
fn stack_of(insn: &Insn, width: Width) -> Expr {
    build::register(
        insn,
        match width {
            Width::Bits64 => "rsp",
            Width::Bits8 | Width::Bits16 | Width::Bits32 | Width::Bits128 => "esp",
        },
    )
}

/// `stack = stack op bytes`, a move of the stack pointer by one value of
/// `width`.
fn moved(insn: &Insn, width: Width, op: BinaryOp) -> Statement {
    let stack = stack_of(insn, width);
    let bytes = Expr::Const(Constant::hex(u64::from(width.bits() / 8)));
    build::assign(&stack, build::binary(op, stack.clone(), bytes))
}

/// `value` pushed: `store.32 [esp - 0x4] = value; esp = esp - 0x4`.
fn pushed(insn: &Insn, width: Width, value: Expr) -> Line {
    let stack = stack_of(insn, width);
    let bytes = Expr::Const(Constant::hex(u64::from(width.bits() / 8)));
    let store = Statement::Store {
        width,
        target: StoreTarget::Memory(build::binary(BinaryOp::Subtract, stack, bytes)),
        values: vec![value],
    };
    Line::Statements(vec![store, moved(insn, width, BinaryOp::Subtract)])
}

/// The condition of the IL that an x86 suffix names, as `le` of `setle`.
/// A borrow of x86 is no carry of AArch64, so `b`, a borrow, is
/// [`Cond::UnsignedLess`].
pub(crate) fn condition(suffix: &str) -> Option<Cond> {
    Some(match suffix {
        "e" | "z" => Cond::Equal,
        "ne" | "nz" => Cond::NotEqual,
        "b" | "c" | "nae" => Cond::UnsignedLess,
        "ae" | "nb" | "nc" => Cond::UnsignedGreaterOrEqual,
        "be" | "na" => Cond::UnsignedLessOrEqual,
        "a" | "nbe" => Cond::UnsignedGreater,
        "l" | "nge" => Cond::SignedLess,
        "ge" | "nl" => Cond::SignedGreaterOrEqual,
        "le" | "ng" => Cond::SignedLessOrEqual,
        "g" | "nle" => Cond::SignedGreater,
        "s" => Cond::Negative,
        "ns" => Cond::NotNegative,
        "o" => Cond::Overflow,
        "no" => Cond::NoOverflow,
        _ => return None,
    })
}
