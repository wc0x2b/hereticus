//! The statements of the vector code of x86, SSE and AVX, and of PowerPC,
//! VMX.
//!
//! A bitwise operation reads as its operator, as `xmm0 = xmm0 ^ xmm1`.
//! Every other operation reads as a function of what it reads, named as the
//! code names it, as `xmm0 = paddq(xmm0, xmm1)`. The name says how wide the
//! lanes are, which the registers do not.
//!
//! An operation that reads its destination, as most of SSE do, names it as
//! its first source. The NEON code of ARM reads as the code prints it.

use hereticus_il::arch::{Insn, Opcode, printed_name, x86};
use hereticus_il::tree::{
    BinaryOp, Constant, Expr, FlagsField, Line, Statement, StoreTarget, UnaryOp,
};
use hereticus_il::{Lifted, Reg, RegSet};

use crate::{build, loaded};

/// The operator that a vector operation reads as, where it has one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Operator {
    /// `left op right`.
    Plain(BinaryOp),
    /// `left op ~right`, as the PowerPC `vandc`.
    NotRight(BinaryOp),
    /// `~left & right`, as the x86 `pandn`.
    NotLeft,
    /// `~(left | right)`, as the PowerPC `vnor`.
    Nor,
}

/// The operator of the operation `name`, where every architecture that has
/// the name means the same by it.
fn operator_of(insn: &Insn, name: &str) -> Option<Operator> {
    use Operator::{Nor, NotLeft, NotRight, Plain};
    let operator = match insn.opcode {
        Opcode::X86(..) => match name {
            "pxor" | "xorps" | "xorpd" | "vpxor" | "vxorps" | "vxorpd" => Plain(BinaryOp::Xor),
            "pand" | "andps" | "andpd" | "vpand" | "vandps" | "vandpd" => Plain(BinaryOp::And),
            "por" | "orps" | "orpd" | "vpor" | "vorps" | "vorpd" => Plain(BinaryOp::Or),
            "pandn" | "andnps" | "andnpd" | "vpandn" | "vandnps" | "vandnpd" => NotLeft,
            _ => return None,
        },
        Opcode::PowerPc(..) => match name {
            "vand" => Plain(BinaryOp::And),
            "vor" => Plain(BinaryOp::Or),
            "vxor" => Plain(BinaryOp::Xor),
            "vandc" => NotRight(BinaryOp::And),
            "vorc" => NotRight(BinaryOp::Or),
            "vnor" => Nor,
            _ => return None,
        },
        Opcode::None
        | Opcode::Unread(_)
        | Opcode::Aarch64(_)
        | Opcode::Data
        | Opcode::Arm(_)
        | Opcode::Thumb(_)
        | Opcode::Mips(..)
        | Opcode::Mips16(..)
        | Opcode::PowerPcVsx(..)
        | Opcode::RiscV(..) => return None,
    };
    Some(operator)
}

/// The statement of the vector operation `insn`, lifted as `lifted`, from
/// the operands `shown` that it names. `None` where the IL does not know
/// what it writes.
pub(crate) fn statement(insn: &Insn, lifted: &Lifted, shown: &[Expr]) -> Option<Line> {
    if !matches!(insn.opcode, Opcode::X86(..) | Opcode::PowerPc(..)) {
        return None;
    }
    let printed = printed_name(insn);
    let name = printed.trim_end_matches('.');
    let (dest, sources) = shown.split_first()?;
    let width = lifted.memory.and_then(|access| access.width);
    let read = |operand: &Expr| match (operand, width) {
        (Expr::Memory(_), None) => None,
        (Expr::Memory(_), Some(width)) => Some(loaded(width, operand)),
        _ => Some(operand.clone().without_mark()),
    };
    let mut sources: Vec<Expr> = sources.iter().map(read).collect::<Option<_>>()?;
    let apply = |sources| Expr::Apply(Box::new(Expr::Name(name.to_string())), sources);
    let set = |value| Some(build::one(build::assign(dest, value)));
    // `ptest xmm0, xmm1` sets the flags alone.
    if lifted.writes == RegSet::from_iter([Reg::Flags]) {
        sources.insert(0, read(dest)?);
        return Some(build::one(build::assign_named("flags", apply(sources))));
    }
    // The name of a compare of x86 holds the predicate that the encoding
    // holds as a constant: `cmpnlesd xmm3, xmm0`.
    if matches!(insn.opcode, Opcode::X86(..)) && x86::names_its_predicate(insn) {
        sources.pop();
    }
    if let Expr::Memory(address) = dest {
        let value = match (name, sources.as_slice()) {
            // The low half of the register.
            ("movlps" | "movlpd", [source]) => source.clone(),
            _ => apply(sources),
        };
        let target = StoreTarget::Memory((**address).clone());
        return Some(build::one(Statement::Store { width: width?, target, values: vec![value] }));
    }
    let operator = operator_of(insn, name);
    // VMX names each source apart from its destination.
    let two_address = matches!(insn.opcode, Opcode::X86(..)) && x86::reads_destination(insn);
    if two_address {
        sources.insert(0, dest.clone());
    }
    // The record form of a compare, as `vcmpequb.`, writes `cr6` too.
    if printed.ends_with('.') {
        let field = FlagsField::new(6)?;
        let places = [dest, &Expr::Name(field.to_string())];
        return Some(build::one(build::assign_all(&places, apply(sources))));
    }
    let not = |value| Expr::Unary(UnaryOp::Not, Box::new(value));
    let value = match (operator, sources.as_slice()) {
        // An exclusive or of a register with itself is zero, and an `or` a
        // move, as for the general registers.
        (Some(Operator::Plain(BinaryOp::Xor)), [left, right]) if left == right => {
            Expr::Const(Constant::decimal(0))
        }
        (Some(Operator::Plain(BinaryOp::Or)), [left, right]) if left == right => left.clone(),
        (Some(Operator::Plain(op)), [left, right]) => {
            build::binary(op, left.clone(), right.clone())
        }
        (Some(Operator::NotRight(op)), [left, right]) => {
            build::binary(op, left.clone(), not(right.clone()))
        }
        (Some(Operator::NotLeft), [left, right]) => {
            build::binary(BinaryOp::And, not(left.clone()), right.clone())
        }
        (Some(Operator::Nor), [left, right]) => {
            let either = build::binary(BinaryOp::Or, left.clone(), right.clone());
            not(build::group(either))
        }
        _ if sources.is_empty() => return None,
        _ => apply(sources),
    };
    set(value)
}
