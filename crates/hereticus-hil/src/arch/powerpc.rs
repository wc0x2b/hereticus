//! The rules of the IL view of PowerPC code.

use std::sync::LazyLock;

use hereticus_il::arch::powerpc::vsx_work::{Dest, Work};
use hereticus_il::arch::powerpc::{BitValue, BranchTest, CountTest};
use hereticus_il::arch::{Decoder, Insn, InsnKind, powerpc};
use hereticus_il::tree::{
    BinaryOp, Constant, Expr, FlagsField, Line, Relation, Shift, ShiftSpelling, Signedness,
    Statement, StoreTarget, UnaryOp,
};
use hereticus_il::{AccessKind, Lifted, Op, Width};

use super::{Reading, ResultFlags, Rules};
use crate::build;

/// The name of what a branch that counts tests of `ctr`, as `--ctr != 0`,
/// with the bit of the condition register that it also tests, where it
/// tests one. A branch that does not count gives none.
fn count_test_name(test: BranchTest) -> Option<&'static str> {
    const BITS: usize = 32;
    const VALUES: [BitValue; 2] = [BitValue::Set, BitValue::Clear];
    const COUNTS: [CountTest; 2] = [CountTest::Zero, CountTest::NotZero];
    static NAMES: LazyLock<Vec<(BranchTest, String)>> = LazyLock::new(|| {
        let bit_name = |bit: u8, when| match (bit / 4, powerpc::bit_name(bit, when)) {
            (0, name) => name.to_string(),
            (field, name) => format!("cr{field}.{name}"),
        };
        let count_name = |until| match until {
            CountTest::Zero => "--ctr == 0",
            CountTest::NotZero => "--ctr != 0",
        };
        let alone =
            COUNTS.map(|until| (BranchTest::Count { until, bit: None }, count_name(until).into()));
        let with_bit = COUNTS.into_iter().flat_map(|until| {
            (0..BITS as u8).flat_map(|bit| VALUES.map(|when| (bit, when))).map(
                move |(bit, when)| {
                    let name = format!("{} && {}", count_name(until), bit_name(bit, when));
                    (BranchTest::Count { until, bit: Some((bit, when)) }, name)
                },
            )
        });
        alone.into_iter().chain(with_bit).collect()
    });
    NAMES.iter().find(|(known, _)| *known == test).map(|(_, name)| name.as_str())
}

/// The bits of field `field` in the condition register read as a word:
/// `cr0` holds the top four.
fn field_mask(field: FlagsField) -> u64 {
    0xf << field_shift(field)
}

/// How far the lowest bit of field `field` is from the lowest bit of the
/// condition register.
fn field_shift(field: FlagsField) -> u64 {
    28 - 4 * field.index() as u64
}

/// The fields of the condition register that `mask`, the operand of `mtcrf`
/// and `mfocrf`, names: its top bit names `cr0`.
fn fields_of(mask: u64) -> impl Iterator<Item = FlagsField> {
    (0..FlagsField::COUNT as u8)
        .filter(move |field| mask & (0x80 >> field) != 0)
        .filter_map(FlagsField::new)
}

/// The name of `field` as a part of the condition register, whose first
/// field is `cr0` where its bits move as a value: `flags` holds what a
/// compare leaves.
fn field_name(field: FlagsField) -> String {
    match field.index() {
        0 => "cr0".to_string(),
        _ => field.to_string(),
    }
}

/// The statement of an instruction that moves the condition register, or
/// works on its bits, from its operands `shown`:
///
/// ```text
/// mfcr   r12          r12 = cr
/// mfocrf r12, 0x20    r12 = cr & 0xf00000
/// mtcrf  0x20, r12    cr2 = (r12 u>> 20) & 0xf
/// crclr  crb6         cr1.eq = 0
/// crand  crb0, crb1, crb2    cr0.lt = cr0.gt & cr0.eq
/// ```
fn condition_register_statement(name: &str, shown: &[&Expr]) -> Option<Line> {
    let register = || Expr::Name("cr".to_string());
    let constant = |value| Expr::Const(Constant::decimal(value));
    let assign = |dest: &Expr, value| Some(build::one(build::assign(dest, value)));
    let not = |value| Expr::Unary(UnaryOp::LogicalNot, Box::new(value));
    let and = |left: &Expr, right| build::binary(BinaryOp::And, left.clone(), right);
    let or = |left: &Expr, right| build::binary(BinaryOp::Or, left.clone(), right);
    match (name, shown) {
        ("mfcr", [dest]) => assign(dest, register()),
        ("mtcr", [.., source]) => assign(&register(), (*source).clone()),
        ("mfocrf", [dest, Expr::Const(mask)]) => {
            let mask = fields_of(mask.value).fold(0, |bits, field| bits | field_mask(field));
            assign(dest, build::binary(BinaryOp::And, register(), Expr::Const(Constant::hex(mask))))
        }
        ("mtcrf" | "mtocrf", [Expr::Const(mask), source]) if mask.value & 0xff == 0xff => {
            Some(build::one(build::assign_named("cr", (*source).clone())))
        }
        ("mtcrf" | "mtocrf", [Expr::Const(mask), source]) => {
            let right = BinaryOp::Shift(Shift::Right, ShiftSpelling::Operator);
            let statements: Vec<Statement> = fields_of(mask.value)
                .map(|field| {
                    let bits = Expr::Const(Constant::hex(0xf));
                    let shifted = match field_shift(field) {
                        0 => (*source).clone(),
                        shift => {
                            build::group(build::binary(right, (*source).clone(), constant(shift)))
                        }
                    };
                    let value = build::binary(BinaryOp::And, shifted, bits);
                    build::assign_named(&field_name(field), value)
                })
                .collect();
            (!statements.is_empty()).then_some(Line::Statements(statements))
        }
        ("crclr", [dest]) => assign(dest, constant(0)),
        ("crset", [dest]) => assign(dest, constant(1)),
        ("crmove", [dest, source]) => assign(dest, (*source).clone()),
        ("crnot", [dest, source]) => assign(dest, not((*source).clone())),
        (_, [dest, left, right]) => {
            let right = (*right).clone();
            let xor = |right| build::binary(BinaryOp::Xor, (*left).clone(), right);
            let value = match name {
                "crand" => and(left, right),
                "cror" => or(left, right),
                "crxor" => xor(right),
                "crandc" => and(left, not(right)),
                "crorc" => or(left, not(right)),
                "crnand" => not(build::group(and(left, right))),
                "crnor" => not(build::group(or(left, right))),
                "creqv" => not(build::group(xor(right))),
                _ => return None,
            };
            assign(dest, value)
        }
        _ => None,
    }
}

/// The statement of an add or a subtract of the carry alone, as `r6 = r6 +
/// carry` of `addze r6, r6`, or of an access that swaps the bytes it moves,
/// as `r8 = bswap32(load.32 [r4])` of `lwbrx r8, 0, r4`.
fn plain_statement(name: &str, shown: &[&Expr]) -> Option<Line> {
    let add = |left, right| build::binary(BinaryOp::Add, left, right);
    let carry = || Expr::Name("carry".to_string());
    let minus_one =
        |value| build::binary(BinaryOp::Subtract, value, Expr::Const(Constant::decimal(1)));
    if let ("nor", [dest, left, right]) = (name.trim_end_matches('.'), shown) {
        let either = build::binary(BinaryOp::Or, (*left).clone(), (*right).clone());
        let value = Expr::Unary(UnaryOp::Not, Box::new(build::group(either)));
        return Some(build::one(build::assign(dest, value)));
    }
    let [first, second] = shown else { return None };
    // The base of an indexed access that names `r0` reads as 0.
    let address = |operand: &Expr| match operand {
        Expr::Memory(address) => match &**address {
            Expr::Binary(BinaryOp::Add, base, index) if matches!(**base, Expr::Const(constant) if constant.value == 0) => {
                Some((**index).clone())
            }
            address @ (Expr::Const(_)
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
            | Expr::SizedMemory { .. }
            | Expr::Raw(_)) => Some(address.clone()),
        },
        Expr::Const(_)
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
        | Expr::Raw(_) => None,
    };
    let swapped = |width: Width, value| {
        let name = Expr::Name(format!("bswap{}", width.bits()));
        Expr::Apply(Box::new(name), vec![value])
    };
    let load = |width| {
        let signed = Signedness::Unsigned;
        let value = Expr::Load { width, signed, address: Box::new(address(second)?) };
        Some(build::one(build::assign(first, swapped(width, value))))
    };
    let store = |width| {
        Some(build::one(Statement::Store {
            width,
            target: StoreTarget::Memory(address(second)?),
            values: vec![swapped(width, (*first).clone())],
        }))
    };
    let set = |value| Some(build::one(build::assign(first, value)));
    let source = || (*second).clone();
    let inverted = || Expr::Unary(UnaryOp::Not, Box::new(source()));
    match name.trim_end_matches('.') {
        "addze" => set(add(source(), carry())),
        "addme" => set(minus_one(add(source(), carry()))),
        "subfze" => set(add(inverted(), carry())),
        "subfme" => set(minus_one(add(inverted(), carry()))),
        "lhbrx" => load(Width::Bits16),
        "lwbrx" => load(Width::Bits32),
        "ldbrx" => load(Width::Bits64),
        "sthbrx" => store(Width::Bits16),
        "stwbrx" => store(Width::Bits32),
        "stdbrx" => store(Width::Bits64),
        // The moves of a word between the general and the VSX registers.
        "mtvsrwa" | "mtvsrwz" | "mtvsrws" | "mfvsrwz" | "mfvsrld" => {
            set(Expr::Apply(Box::new(Expr::Name(name.to_string())), vec![source()]))
        }
        _ => None,
    }
}

/// The statement of `work` on VSX registers alone, as `vs0 = vs1 + vs2` of
/// `xsadddp vs0, vs1, vs2` and `cr7 = compare(vs1, vs2)` of `xscmpudp`.
fn vsx_statement(insn: &Insn, work: &Work) -> Line {
    let register = |number: &u8| build::register(insn, &format!("vs{number}"));
    let mut sources: Vec<Expr> = work.sources.iter().map(register).collect();
    sources.extend(work.constant.map(|value| Expr::Const(Constant::decimal(value.into()))));
    let not = |value| Expr::Unary(UnaryOp::Not, Box::new(value));
    let operator = match work.name {
        "xsadddp" | "xsaddsp" => Some(BinaryOp::Add),
        "xssubdp" | "xssubsp" => Some(BinaryOp::Subtract),
        "xsmuldp" | "xsmulsp" => Some(BinaryOp::Multiply),
        "xsdivdp" | "xsdivsp" => Some(BinaryOp::Divide),
        "xxland" | "xxlandc" => Some(BinaryOp::And),
        "xxlor" | "xxlorc" | "xxlnor" => Some(BinaryOp::Or),
        "xxlxor" => Some(BinaryOp::Xor),
        _ => None,
    };
    let value = match (work.name, operator, sources.as_slice()) {
        ("xxlxor", _, [left, right]) if left == right => Expr::Const(Constant::decimal(0)),
        ("xxlor", _, [left, right]) if left == right => left.clone(),
        ("xxlandc" | "xxlorc", Some(op), [left, right]) => {
            build::binary(op, left.clone(), not(right.clone()))
        }
        ("xxlnor", Some(op), [left, right]) => {
            not(build::group(build::binary(op, left.clone(), right.clone())))
        }
        (_, Some(op), [left, right]) => build::binary(op, left.clone(), right.clone()),
        (name, ..) => {
            let name = match work.dest {
                Dest::Field(_) => "compare",
                Dest::Vector(_) => name.trim_end_matches('.'),
            };
            Expr::Apply(Box::new(Expr::Name(name.to_string())), sources)
        }
    };
    let field = |number| FlagsField::new(number).unwrap_or(FlagsField::FIRST).to_string();
    build::one(match work.dest {
        Dest::Field(number) => build::assign_named(&field(number), value),
        // The record form of a compare writes `cr6` too.
        Dest::Vector(number) if work.name.ends_with('.') => {
            build::assign_all(&[&register(&number), &Expr::Name(field(6))], value)
        }
        Dest::Vector(number) => build::assign(&register(&number), value),
    })
}

/// The rules of PowerPC code, of 32 and 64 bits.
pub(super) struct PowerPc;

impl Rules for PowerPc {
    /// A record form, as `mr.` or `add.`, sets `cr0` by a signed compare
    /// of its result with zero.
    fn result_flags(&self) -> ResultFlags {
        ResultFlags::ComparedWithZero
    }

    /// What a return that counts tests, as the `--ctr != 0` of `bdnzlr`.
    /// The IL holds the test of any other return, as that of `beqlr`.
    fn condition(&self, insn: &Insn, _op: Option<Op>) -> Option<&'static str> {
        let through_register = match insn.kind {
            InsnKind::Branch { target: None } => true,
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Call { .. }
            | InsnKind::Return => false,
        };
        count_test_name(BranchTest::of(powerpc::word_of(insn).filter(|_| through_register)?))
    }

    /// `slw`, `srw` and their forms with a constant shift the low word of a
    /// 64-bit register, and `divw` and `divwu` divide two.
    fn operand_width(&self, insn: &Insn) -> Option<Width> {
        let is_wide = powerpc::reader(insn)
            .is_some_and(|reader| reader.pointer_width() == Width::Bits64.bits() as usize / 8);
        let name = hereticus_il::arch::printed_name(insn);
        (is_wide
            && matches!(
                name.trim_end_matches('.'),
                "slw" | "srw" | "slwi" | "srwi" | "divw" | "divwu"
            ))
        .then_some(Width::Bits32)
    }

    fn divides_unsigned(&self, insn: &Insn) -> bool {
        let name = hereticus_il::arch::printed_name(insn);
        name.starts_with("divwu") || name.starts_with("divdu")
    }

    /// `lmw r29, 0xc(r1)` and `stmw` move each register from the one they
    /// name to `r31`.
    fn list_statement(&self, insn: &Insn, tokens: &[&Expr], lifted: &Lifted) -> Option<Line> {
        let name = hereticus_il::arch::printed_name(insn);
        let [first, Expr::Memory(address)] = tokens else { return None };
        if !matches!(name.as_str(), "lmw" | "stmw") {
            return None;
        }
        let first: u8 = first.to_string().strip_prefix('r')?.parse().ok()?;
        let registers: Vec<Expr> =
            (first..32).map(|number| build::register(insn, &format!("r{number}"))).collect();
        let access = match lifted.memory?.kind {
            AccessKind::Load => {
                let address = address.clone();
                let signed = Signedness::Unsigned;
                let places: Vec<&Expr> = registers.iter().collect();
                build::assign_all(&places, Expr::Load { width: Width::Bits32, signed, address })
            }
            AccessKind::Store => Statement::Store {
                width: Width::Bits32,
                target: StoreTarget::Memory((**address).clone()),
                values: registers,
            },
            AccessKind::LoadStore => return None,
        };
        Some(build::one(access))
    }

    fn reads_as_printed(&self, insn: &Insn) -> bool {
        powerpc::reads_as_printed(insn)
    }

    fn inserts(&self, insn: &Insn) -> bool {
        powerpc::inserts(insn)
    }

    /// The field that the code names, as `cr2` of `ble cr2, $-0x34`, or
    /// `cr0`, which a compare and a branch that name none use. `isel r3,
    /// r6, r7, crb10` names a bit, and each field has four. The record form
    /// of a vector compare, as `vcmpequb.`, writes `cr6`.
    fn flags_field(&self, insn: &Insn) -> FlagsField {
        let text = insn.to_string();
        if text.starts_with("vcmp")
            && text.split(' ').next().is_some_and(|name| name.ends_with('.'))
        {
            return FlagsField::new(6).unwrap_or(FlagsField::FIRST);
        }
        text.split([' ', ','])
            .find_map(|token| {
                let name = token.strip_prefix("cr")?;
                let field = match name.strip_prefix('b') {
                    Some(bit) => bit.parse::<u8>().ok()? / 4,
                    None => name.parse().ok()?,
                };
                FlagsField::new(field)
            })
            .unwrap_or(FlagsField::FIRST)
    }

    /// The branches through `ctr` and `lr`, which the IL holds as other
    /// operations: `bctrl` is `call ctr`, `bctr` is `goto ctr`, `bdnz` and
    /// `bdz` count `ctr` down and branch where it is not zero or is, and
    /// `bcl 20, 31, $+0x4` reads the address of the next instruction into
    /// `lr`. Then the work on the condition register and on the carry, which
    /// the IL holds as a plainer operation.
    fn own_statement(&self, insn: &Insn, shown: &[&Expr], _reading: &mut Reading) -> Option<Line> {
        let text = insn.to_string();
        let (name, operands) = text.split_once(' ').unwrap_or((&text, ""));
        let ctr = || build::register(insn, "ctr");
        Some(match (name, operands) {
            ("bctrl", "") => build::one(Statement::CallRegisters(ctr())),
            ("bctr", "") => build::one(Statement::Goto(ctr())),
            ("bdnz" | "bdz", target) if target.starts_with('$') => {
                let relation = match name {
                    "bdz" => Relation::Equal,
                    _ => Relation::NotEqual,
                };
                let InsnKind::Branch { target: Some(target) } = insn.kind else { return None };
                let target = Expr::Relative(target.wrapping_sub(insn.address) as i64);
                let one = Expr::Const(Constant::decimal(1));
                let zero = Expr::Const(Constant::decimal(0));
                let counted = build::binary(BinaryOp::Subtract, ctr(), one);
                let cond = build::binary(BinaryOp::Compare(relation), ctr(), zero);
                Line::Statements(vec![
                    build::assign(&ctr(), counted),
                    Statement::Branch { cond, target },
                ])
            }
            ("bcl", "20, 31, $+0x4") => {
                let next = Expr::Absolute(Constant::hex(insn.address + 4));
                build::one(build::assign(&build::register(insn, "lr"), next))
            }
            _ => {
                if let Some(work) = powerpc::vsx_work_of(insn) {
                    return Some(vsx_statement(insn, &work));
                }
                return condition_register_statement(name, shown)
                    .or_else(|| plain_statement(name, shown));
            }
        })
    }

    /// `lis` puts its constant in the upper half, which the IL holds
    /// shifted.
    fn forms_upper_part(&self, insn: &Insn) -> bool {
        let text = insn.to_string();
        matches!(text.split(' ').next(), Some("lis" | "addis"))
    }

    fn upper_half_shift(&self, _insn: &Insn) -> Option<u32> {
        Some(0)
    }
}
