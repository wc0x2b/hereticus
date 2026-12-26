//! The statements of the x87 floating-point code of x86.
//!
//! The x87 registers are a stack: `st0` is its top, and a push or a pop
//! renames them all. The IL shows each push and pop as a move of `top`, the
//! field of the status word that says which register `st0` is, so that a
//! line reads as `push` and `pop` do:
//!
//! ```text
//! fld   qword ptr [eax]       top = top - 1; st0 = load.64 [eax]
//! faddp                       st1 = st1 + st0; top = top + 1
//! fstp  dword ptr [esp + 4]   store.32 [esp + 0x4] = st0; top = top + 1
//! ```
//!
//! A load or a store of a float converts between the width it names and the
//! 80 bits of a register. A load of an integer reads as `fild(load.32
//! [esp])`, and a store of one as `fistp(st0)`, which rounds.

use hereticus_il::tree::{BinaryOp, Constant, Expr, Line, Statement, StoreTarget};
use hereticus_il::{Cond, Width};

use crate::{build, loaded};

/// Which way an instruction moves the top of the register stack.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Move {
    Push,
    Pop,
}

/// `top = top - 1` for a push, and `top = top + 1` for a pop.
fn moved(way: Move) -> Statement {
    let top = Expr::Name("top".to_string());
    let op = match way {
        Move::Push => BinaryOp::Subtract,
        Move::Pop => BinaryOp::Add,
    };
    let one = Expr::Const(Constant::decimal(1));
    build::assign(&top, build::binary(op, top.clone(), one))
}

/// The register `number` places below the top.
fn register(number: u32) -> Expr {
    Expr::Name(format!("st{number}"))
}

/// The number of an x87 register, as 1 of `st1`.
fn number_of(operand: &Expr) -> Option<u32> {
    match operand {
        Expr::Name(name) => name.strip_prefix("st")?.parse().ok(),
        Expr::Const(_)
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
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => None,
    }
}

/// The value that an arithmetic instruction gives, by its name without the
/// letters that say where its operands are: `dest op source`, or `source op
/// dest` for a reversed form as `fsubr`.
fn arithmetic(name: &str, dest: &Expr, source: Expr) -> Option<Expr> {
    let dest = dest.clone();
    Some(match name {
        "fadd" => build::binary(BinaryOp::Add, dest, source),
        "fmul" => build::binary(BinaryOp::Multiply, dest, source),
        "fsub" => build::binary(BinaryOp::Subtract, dest, source),
        "fsubr" => build::binary(BinaryOp::Subtract, source, dest),
        "fdiv" => build::binary(BinaryOp::Divide, dest, source),
        "fdivr" => build::binary(BinaryOp::Divide, source, dest),
        _ => return None,
    })
}

/// The condition that the suffix of `fcmovCC` tests. The parity forms test
/// whether two floats have no order, which the IL has no condition for.
fn condition(suffix: &str) -> Option<Cond> {
    super::x86_condition(suffix)
}

/// The statement of the x87 instruction `name`, from the operands `shown`
/// that it names: an operand in memory is `width` wide. `None` where the
/// width is one that the IL does not name, as the 80 bits of `fld tbyte
/// ptr`, or the instruction one that this module does not read.
pub(super) fn statement(name: &str, shown: &[&Expr], width: Option<Width>) -> Option<Line> {
    let top = register(0);
    let apply = |function: &str, arguments: Vec<Expr>| {
        Expr::Apply(Box::new(Expr::Name(function.to_string())), arguments)
    };
    let store = |value| -> Option<Statement> {
        let [Expr::Memory(address)] = shown else { return None };
        let target = StoreTarget::Memory((**address).clone());
        Some(Statement::Store { width: width?, target, values: vec![value] })
    };
    let load = || match shown {
        [operand @ Expr::Memory(_)] => Some(loaded(width?, operand)),
        _ => None,
    };
    let line = |statements| Some(Line::Statements(statements));
    let push = |value| line(vec![moved(Move::Push), build::assign(&top, value)]);
    match (name, shown) {
        // The number of the register counts from the top before the push.
        ("fld", [source]) if let Some(number) = number_of(source) => push(register(number + 1)),
        ("fld", _) => push(load()?),
        ("fild", _) => push(apply("fild", vec![load()?])),
        ("fldz", []) => push(Expr::Float(0.0_f64.to_bits())),
        ("fld1", []) => push(Expr::Float(1.0_f64.to_bits())),
        ("fldpi" | "fldl2e" | "fldl2t" | "fldlg2" | "fldln2", []) => push(apply(name, Vec::new())),
        // `fstp st0` only pops.
        ("fstp", [dest]) if number_of(dest) == Some(0) => line(vec![moved(Move::Pop)]),
        ("fst", [dest]) if number_of(dest).is_some() => line(vec![build::assign(dest, top)]),
        ("fstp", [dest]) if number_of(dest).is_some() => {
            line(vec![build::assign(dest, top), moved(Move::Pop)])
        }
        ("fst", _) => line(vec![store(top)?]),
        ("fstp", _) => line(vec![store(top)?, moved(Move::Pop)]),
        ("fist", _) => line(vec![store(apply(name, vec![top]))?]),
        ("fistp" | "fisttp", _) => line(vec![store(apply(name, vec![top]))?, moved(Move::Pop)]),
        ("fldcw", _) => Some(build::one(build::assign_named("fpcw", load()?))),
        ("fnstcw" | "fstcw", _) => line(vec![store(Expr::Name("fpcw".to_string()))?]),
        ("fnstsw" | "fstsw", [Expr::Memory(_)]) => {
            line(vec![store(Expr::Name("fpsw".to_string()))?])
        }
        ("fnstsw" | "fstsw", [dest]) => {
            Some(build::one(build::assign(dest, Expr::Name("fpsw".to_string()))))
        }
        ("fxch", [left, right]) => {
            let value = apply("fxch", vec![(*left).clone(), (*right).clone()]);
            Some(build::one(build::assign_all(&[left, right], value)))
        }
        ("fchs" | "fabs" | "fsqrt" | "frndint" | "fsin" | "fcos" | "f2xm1", []) => {
            Some(build::one(build::assign(&top, apply(name, vec![top.clone()]))))
        }
        ("fscale", []) => {
            let value = apply(name, vec![top.clone(), register(1)]);
            Some(build::one(build::assign(&top, value)))
        }
        ("fyl2x" | "fyl2xp1" | "fpatan", []) => {
            let below = register(1);
            let value = apply(name, vec![below.clone(), top]);
            line(vec![build::assign(&below, value), moved(Move::Pop)])
        }
        // These set the flags of the processor, and the older forms the
        // status word, which `fnstsw` then reads.
        ("fcomi" | "fucomi" | "fcomip" | "fucomip", [left, right]) => {
            let compared = build::assign_named("flags", crate::compare(left, right));
            let pop = name.ends_with('p').then(|| moved(Move::Pop));
            line([compared].into_iter().chain(pop).collect())
        }
        ("fcom" | "fucom" | "fcomp" | "fucomp" | "fcompp" | "fucompp" | "ftst", _) => {
            let right = match shown {
                _ if name == "ftst" => Expr::Float(0.0_f64.to_bits()),
                [.., source] if number_of(source).is_some() => (*source).clone(),
                [_] => load()?,
                _ => register(1),
            };
            let compared = build::assign_named("fpsw", crate::compare(&top, &right));
            let pops = match name {
                "fcompp" | "fucompp" => 2,
                "fcomp" | "fucomp" => 1,
                _ => 0,
            };
            let pops = core::iter::repeat_with(|| moved(Move::Pop)).take(pops);
            line([compared].into_iter().chain(pops).collect())
        }
        _ if let Some(cond) = name.strip_prefix("fcmov").and_then(condition) => {
            let [dest, source] = shown else { return None };
            let value = Expr::Select {
                code: hereticus_il::tree::SelectCond::Flags(cond),
                then: Box::new((*source).clone()),
                otherwise: Box::new((*dest).clone()),
            };
            Some(build::one(build::assign(dest, value)))
        }
        (_, [dest, source]) => {
            let (base, pops) = match name.strip_suffix('p') {
                Some(base) => (base, true),
                None => (name, false),
            };
            let sum = build::assign(dest, arithmetic(base, dest, (*source).clone())?);
            let pop = pops.then(|| moved(Move::Pop));
            line([sum].into_iter().chain(pop).collect())
        }
        (_, [Expr::Memory(_)]) => {
            // `fiadd` adds an integer.
            let value = match name.strip_prefix("fi") {
                Some(base) => {
                    let source = apply("fild", vec![load()?]);
                    arithmetic(&format!("f{base}"), &top, source)?
                }
                None => arithmetic(name, &top, load()?)?,
            };
            Some(build::one(build::assign(&top, value)))
        }
        _ => None,
    }
}
