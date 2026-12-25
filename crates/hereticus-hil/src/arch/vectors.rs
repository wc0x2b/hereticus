//! The statements of the vector code of each architecture: NEON, SSE and
//! AVX, and VMX and VSX of PowerPC.
//!
//! A bitwise operation reads as its operator, as `xmm0 = xmm0 ^ xmm1`, and
//! so does an add, a subtract or a multiply of A64, whose operands name
//! their lanes: `v0.4s = v1.4s + v0.4s`. Every other operation reads as a
//! function of what it reads, named as the code names it, as `v0.8h =
//! ushll(v0.8b, 0x0)` or `d16 = vadd.i32(d16, d17)`. The name says how wide
//! the lanes are, which the registers of x86, A32 and PowerPC do not.
//!
//! An operation that keeps some bits of its destination, or adds to it,
//! names it as its first source: `v1.8h = uqxtn2(v1.8h, v0.4s)`.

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
    /// `left op ~right`, as the ARM `bic` and `orn`.
    NotRight(BinaryOp),
    /// `~left & right`, as the x86 `pandn`.
    NotLeft,
    /// `~(left | right)`, as the PowerPC `vnor`.
    Nor,
    /// `~source`.
    Not,
    /// `source`.
    Move,
}

/// The operator of the operation `name`, where every architecture that has
/// the name means the same by it.
fn operator_of(insn: &Insn, name: &str) -> Option<Operator> {
    use Operator::{Move, Nor, Not, NotLeft, NotRight, Plain};
    let operator = match insn.opcode {
        Opcode::Aarch64(_) => match name {
            "add" => Plain(BinaryOp::Add),
            "sub" => Plain(BinaryOp::Subtract),
            "mul" => Plain(BinaryOp::Multiply),
            "and" => Plain(BinaryOp::And),
            "orr" => Plain(BinaryOp::Or),
            "eor" => Plain(BinaryOp::Xor),
            "bic" => NotRight(BinaryOp::And),
            "orn" => NotRight(BinaryOp::Or),
            "mvn" | "not" => Not,
            "mov" => Move,
            _ => return None,
        },
        Opcode::Arm(_) | Opcode::Thumb(_) => match name.split('.').next()? {
            "vand" => Plain(BinaryOp::And),
            "vorr" => Plain(BinaryOp::Or),
            "veor" => Plain(BinaryOp::Xor),
            "vbic" => NotRight(BinaryOp::And),
            "vorn" => NotRight(BinaryOp::Or),
            // `vmvn.i16 d18, 0x40` inverts a constant in each lane.
            "vmvn" if !name.contains('.') => Not,
            _ => return None,
        },
        Opcode::X86(..) => match name {
            "pxor" | "xorps" | "xorpd" | "vpxor" | "vxorps" | "vxorpd" => Plain(BinaryOp::Xor),
            "pand" | "andps" | "andpd" | "vpand" | "vandps" | "vandpd" => Plain(BinaryOp::And),
            "por" | "orps" | "orpd" | "vpor" | "vorps" | "vorpd" => Plain(BinaryOp::Or),
            "pandn" | "andnps" | "andnpd" | "vpandn" | "vandnps" | "vandnpd" => NotLeft,
            _ => return None,
        },
        Opcode::PowerPc(..) | Opcode::PowerPcVsx(..) => match name {
            "vand" | "xxland" => Plain(BinaryOp::And),
            "vor" | "xxlor" => Plain(BinaryOp::Or),
            "vxor" | "xxlxor" => Plain(BinaryOp::Xor),
            "vandc" | "xxlandc" => NotRight(BinaryOp::And),
            "vorc" | "xxlorc" => NotRight(BinaryOp::Or),
            "vnor" | "xxlnor" => Nor,
            _ => return None,
        },
        _ => return None,
    };
    Some(operator)
}

/// Whether the ARM operation `name` keeps bits of its destination or adds
/// to it, by its name without the type of its lanes. The A64 names come
/// first, and then those of A32.
fn keeps_destination(name: &str) -> bool {
    const NAMES: &str = "mla mls fmla fmls fmlal fmlal2 fmlsl fmlsl2 bsl bit bif sli sri ins tbx saba \
        uaba sabal uabal smlal umlal smlsl umlsl sqdmlal sqdmlsl sadalp uadalp ssra usra \
        srsra ursra sdot udot sqrdmlah sqrdmlsh aese aesd vmla vmls vmlal vmlsl vfma \
        vfms vbsl vbit vbif vsli vsri vsra vrsra vaba vabal vpadal vtbx vqdmlal vqdmlsl \
        sha1su1 sha256su0 sha1su0 sha256su1 sha256h sha256h2";
    /// The narrowing operations whose form with a `2` fills the upper half
    /// of the destination and keeps the lower.
    const NARROWS: &str = "xtn2 sqxtn2 uqxtn2 sqxtun2 shrn2 rshrn2 sqshrn2 uqshrn2 sqrshrn2 uqrshrn2 \
        sqshrun2 sqrshrun2 addhn2 raddhn2 subhn2 rsubhn2 fcvtn2 fcvtxn2";
    // The long multiplies read the upper halves with a `2`: `umlal2`.
    let whole = name.strip_suffix('2').unwrap_or(name);
    let holds = |names: &str, name| names.split(' ').any(|known| known == name);
    holds(NAMES, name) || holds(NARROWS, name) || holds(NAMES, whole)
}

/// Whether the ARM operation `name` writes both registers it names first,
/// as the A32 `vuzp.8 d16, d17` does.
fn writes_both(name: &str) -> bool {
    matches!(name, "vuzp" | "vzip" | "vtrn" | "vswp")
}

/// The statement of the vector operation `insn`, lifted as `lifted`, from
/// the operands `shown` that it names. `None` where the IL does not know
/// what it writes.
pub(crate) fn statement(insn: &Insn, lifted: &Lifted, shown: &[Expr]) -> Option<Line> {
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
    let base = name.split('.').next().unwrap_or(name);
    if matches!(insn.opcode, Opcode::Arm(_) | Opcode::Thumb(_))
        && writes_both(base)
        && let [other] = sources.as_slice()
    {
        let value = apply(vec![dest.clone(), other.clone()]);
        return Some(build::one(build::assign_all(&[dest, other], value)));
    }
    let operator = operator_of(insn, name);
    let two_address = match insn.opcode {
        Opcode::X86(..) => x86::reads_destination(insn),
        Opcode::Aarch64(_) | Opcode::Arm(_) | Opcode::Thumb(_) => {
            // `orr v0.4s, #1` sets bits of its destination.
            let sets_bits = matches!(operator, Some(Operator::Plain(_) | Operator::NotRight(_)))
                && sources.len() == 1;
            keeps_destination(base) || sets_bits
        }
        _ => false,
    };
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
        (Some(Operator::Not), [source]) => not(source.clone()),
        (Some(Operator::Move), [source]) => source.clone(),
        _ if sources.is_empty() => return None,
        _ => apply(sources),
    };
    set(value)
}
