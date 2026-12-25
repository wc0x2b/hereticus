//! What each line of a view does, as the evaluator runs it.
//!
//! Each view gives its lines as trees. A line that is no statement of the
//! tree is the text of an instruction that the IL does not lift, which the
//! evaluator cannot run. The conditions that the tree names by their spelling, as `ne`
//! and `flags.NotEqual`, are each a [`FlagCond`] here.

use crate::tree::{BinaryOp, ConditionCode, Constant, Expr, Line as TreeLine, Relation, Statement};
use hereticus_il::Cond;

/// One step of a line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// A statement of the tree.
    Statement(Statement),
    /// An instruction that traps where the condition holds, as the MIPS
    /// `teq v1, zero, 7` after a divide, or always, as `brk #0x3e8`. The run
    /// ends there.
    Trap(Expr),
}

/// One line of a view: the steps it holds, run in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// A line read as steps.
    Steps(Vec<Step>),
    /// A line that the evaluator cannot run, as a raw instruction whose
    /// effect is no plain one.
    Unknown,
}

/// The steps of one line of the IL or the high IL, as its tree holds them.
/// A part that the tree holds as text stops the run where it reads it.
pub fn of_tree(tree: TreeLine) -> Line {
    match tree {
        TreeLine::Statements(statements) => {
            Line::Steps(statements.into_iter().map(Step::Statement).collect())
        }
        TreeLine::Raw(text) => raw(&text).map_or(Line::Unknown, Line::Steps),
    }
}

/// A condition on the flags, by the AArch64 condition code it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagCond {
    /// `eq`: Z.
    Equal,
    /// `ne`: not Z.
    NotEqual,
    /// `hs`: C.
    CarrySet,
    /// `lo`: not C.
    CarryClear,
    /// `mi`: N.
    Negative,
    /// `pl`: not N.
    NotNegative,
    /// `vs`: V.
    Overflow,
    /// `vc`: not V.
    NoOverflow,
    /// `hi`: C and not Z.
    UnsignedGreater,
    /// `ls`: Z or not C.
    UnsignedLessOrEqual,
    /// `ge`: N equals V.
    SignedGreaterOrEqual,
    /// `lt`: N differs from V.
    SignedLess,
    /// `gt`: not Z, and N equals V.
    SignedGreater,
    /// `le`: Z, or N differs from V.
    SignedLessOrEqual,
    /// `al`.
    Always,
}

impl FlagCond {
    /// The condition that a condition code of a select names.
    pub fn of_code(code: ConditionCode) -> Self {
        match code {
            ConditionCode::Eq => Self::Equal,
            ConditionCode::Ne => Self::NotEqual,
            ConditionCode::Cs | ConditionCode::Hs => Self::CarrySet,
            ConditionCode::Cc | ConditionCode::Lo => Self::CarryClear,
            ConditionCode::Mi => Self::Negative,
            ConditionCode::Pl => Self::NotNegative,
            ConditionCode::Vs => Self::Overflow,
            ConditionCode::Vc => Self::NoOverflow,
            ConditionCode::Hi => Self::UnsignedGreater,
            ConditionCode::Ls => Self::UnsignedLessOrEqual,
            ConditionCode::Ge => Self::SignedGreaterOrEqual,
            ConditionCode::Lt => Self::SignedLess,
            ConditionCode::Gt => Self::SignedGreater,
            ConditionCode::Le => Self::SignedLessOrEqual,
            ConditionCode::Al => Self::Always,
        }
    }

    /// The condition that a condition of the IL, as `flags.NotEqual`
    /// names, tests.
    pub fn of_cond(cond: Cond) -> Self {
        match cond {
            Cond::Equal | Cond::BitsClear => Self::Equal,
            Cond::NotEqual | Cond::BitsSet => Self::NotEqual,
            Cond::UnsignedGreaterOrEqual => Self::CarrySet,
            Cond::UnsignedLess => Self::CarryClear,
            Cond::Negative => Self::Negative,
            Cond::NotNegative => Self::NotNegative,
            Cond::Overflow => Self::Overflow,
            Cond::NoOverflow => Self::NoOverflow,
            Cond::UnsignedGreater => Self::UnsignedGreater,
            Cond::UnsignedLessOrEqual => Self::UnsignedLessOrEqual,
            Cond::SignedGreaterOrEqual => Self::SignedGreaterOrEqual,
            Cond::SignedLess => Self::SignedLess,
            Cond::SignedGreater => Self::SignedGreater,
            Cond::SignedLessOrEqual => Self::SignedLessOrEqual,
            Cond::Always => Self::Always,
        }
    }
}

/// The steps of an instruction that the IL does not lift, and so shows as
/// the decoder prints it, where its effect is plain.
fn raw(text: &str) -> Option<Vec<Step>> {
    let (name, operands) = text.split_once(' ').unwrap_or((text, ""));
    let register = |text: &str| {
        let ok = !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric());
        ok.then(|| Expr::Name(text.to_string()))
    };
    Some(match (name, operands) {
        // Marks for indirect branches, and the clear of the bit of the
        // condition register that says a call passes floating point values
        // in registers, change nothing the check reads.
        ("endbr64" | "endbr32" | "nop", "") => Vec::new(),
        ("crclr", _) => Vec::new(),
        // One thread runs here, so an order of its loads and stores changes
        // nothing.
        (
            "dmb" | "dsb" | "isb" | "sync" | "lwsync" | "isync" | "mfence" | "lfence" | "sfence",
            _,
        ) => Vec::new(),
        // A pointer reads the same signed and plain here, and a `hint` that
        // no decoder names changes nothing that a program can see.
        (
            "pacibsp" | "autibsp" | "paciasp" | "autiasp" | "pacibz" | "autibz" | "paciaz"
            | "autiaz" | "xpaclri" | "bti" | "hint",
            _,
        ) => Vec::new(),
        (
            "pacia" | "pacib" | "pacda" | "pacdb" | "paciza" | "pacizb" | "pacdza" | "pacdzb"
            | "autia" | "autib" | "autda" | "autdb" | "autiza" | "autizb" | "autdza" | "autdzb"
            | "xpaci" | "xpacd",
            _,
        ) => Vec::new(),
        ("brk" | "udf" | "ud2" | "int3" | "break" | "trap", _) => {
            vec![Step::Trap(Expr::Const(Constant::decimal(1)))]
        }
        (name, operands) => {
            let relation = trap_relation(name)?;
            let mut operands = operands.split(',').map(str::trim);
            let (left, right) = (operands.next()?, operands.next()?);
            let right = match number(right) {
                Some(value) => Expr::Const(value),
                None => register(right)?,
            };
            let compare = BinaryOp::Compare(relation);
            vec![Step::Trap(Expr::Binary(compare, Box::new(register(left)?), Box::new(right)))]
        }
    })
}

/// The number that `text` spells, as `0x10` or `7`.
fn number(text: &str) -> Option<Constant> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok().map(Constant::hex),
        None => text.parse().ok().map(Constant::decimal),
    }
}

/// The relation of its two operands on which the MIPS instruction `name`
/// traps, with a register or a constant on the right.
fn trap_relation(name: &str) -> Option<Relation> {
    Some(match name {
        "teq" | "teqi" => Relation::Equal,
        "tne" | "tnei" => Relation::NotEqual,
        "tlt" | "tlti" => Relation::Less,
        "tltu" | "tltiu" => Relation::UnsignedLess,
        "tge" | "tgei" => Relation::GreaterOrEqual,
        "tgeu" | "tgeiu" => Relation::UnsignedGreaterOrEqual,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::make;
    use crate::tree::{Expr, Place};

    /// The steps of the instruction `text`, which the IL does not lift.
    fn line(text: &str) -> Line {
        of_tree(make::raw_line(text))
    }

    #[test]
    fn a_tree_reads_as_its_statements() {
        let statements = vec![
            make::set("x0", make::add(make::n("x1"), make::hex(0x10))),
            make::when(ConditionCode::Ne, vec![make::ret()]),
            make::store(64, make::n("x0"), vec![make::n("x1")]),
        ];
        let steps = statements.iter().cloned().map(Step::Statement).collect();
        assert_eq!(of_tree(make::line(statements)), Line::Steps(steps));
        // A part held as text stays in the step, where a run stops.
        let assign = Statement::Assign {
            places: vec![Place::named("x0")],
            value: Expr::Raw("x1 + 0x10".to_string()),
        };
        let partly = TreeLine::Statements(vec![assign.clone()]);
        assert_eq!(of_tree(partly), Line::Steps(vec![Step::Statement(assign)]));
    }

    #[test]
    fn a_raw_instruction_with_no_plain_effect_does_not_run() {
        assert_eq!(line("nop"), Line::Steps(Vec::new()));
        for text in ["push dword ptr [eax]", "teq v0"] {
            assert_eq!(line(text), Line::Unknown, "{text}");
        }
    }

    #[test]
    fn a_barrier_and_a_signed_pointer_change_nothing() {
        for text in ["dmb ish", "sync", "paciasp", "hint #0x22", "autda x16, x17", "crclr crb6"] {
            assert_eq!(line(text), Line::Steps(Vec::new()), "{text}");
        }
    }

    #[test]
    fn a_trap_reads_its_condition() {
        let trap = |relation, left: &str, right| {
            Line::Steps(vec![Step::Trap(Expr::Binary(
                BinaryOp::Compare(relation),
                Box::new(Expr::Name(left.into())),
                Box::new(right),
            ))])
        };
        assert_eq!(line("teq v1, zero, 7"), trap(Relation::Equal, "v1", Expr::Name("zero".into())));
        assert_eq!(line("tnei v0, 0x4"), trap(Relation::NotEqual, "v0", make::hex(4)));
        let always = Line::Steps(vec![Step::Trap(Expr::Const(Constant::decimal(1)))]);
        assert_eq!(line("brk #0x3e8"), always);
        assert_eq!(line("ud2"), always);
    }

    #[test]
    fn each_condition_code_names_the_condition_of_its_il_name() {
        let pairs = [
            (ConditionCode::Eq, Cond::Equal),
            (ConditionCode::Ne, Cond::NotEqual),
            (ConditionCode::Hs, Cond::UnsignedGreaterOrEqual),
            (ConditionCode::Lo, Cond::UnsignedLess),
            (ConditionCode::Hi, Cond::UnsignedGreater),
            (ConditionCode::Ls, Cond::UnsignedLessOrEqual),
            (ConditionCode::Ge, Cond::SignedGreaterOrEqual),
            (ConditionCode::Lt, Cond::SignedLess),
            (ConditionCode::Gt, Cond::SignedGreater),
            (ConditionCode::Le, Cond::SignedLessOrEqual),
        ];
        for (code, cond) in pairs {
            assert_eq!(FlagCond::of_code(code), FlagCond::of_cond(cond), "{code:?}");
        }
    }
}
