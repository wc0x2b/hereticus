//! The statements of the IL and the high IL as a tree, and how each prints.
//!
//! The tree keeps each choice that the text of a view makes: a constant
//! in hex or in decimal, a shift as `<<` or as `lsl`, and each pair of
//! parentheses, as [`Expr::Group`]. So a tree prints as the text it was
//! read from, and a view built as a tree prints as the view printed as
//! text did.

use core::fmt;

use crate::{Cond, Width};

/// A value that a statement computes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// A constant.
    Const(Constant),
    /// A register, a role as `arg1` or `ret`, a place on the stack as
    /// `var_8`, or a function, by its name.
    Name(String),
    /// The address of a symbol, as `&"usage"`, `&page` or `&var_8`.
    AddressOf(Symbol),
    /// An address in the code or the data, as `@0x26380`.
    Absolute(Constant),
    /// The slot of the global offset table for a symbol, as `@malloc`.
    Slot(String),
    /// A branch target by its distance from the statement, as `$+0x28`.
    Relative(i64),
    /// A load from memory, as `load.32 [x0 + 0x8]`.
    Load {
        /// The width of the value.
        width: Width,
        /// How the value fills a register wider than it.
        signed: Signedness,
        /// The address.
        address: Box<Expr>,
    },
    /// A load from a place on the stack, by its name, where the access is
    /// narrower than the register it fills, as `load.8 var_39`.
    LoadPlace {
        /// The width of the value.
        width: Width,
        /// How the value fills a register wider than it.
        signed: Signedness,
        /// The place, as `var_39`.
        place: String,
    },
    /// A memory operand that names no width, as the target of the x86
    /// `call [rax + 0x70]`.
    Memory(Box<Expr>),
    /// The address that a memory operand names, as `&[esi]` of the x86
    /// `lea esi, [esi]`.
    AddressOfMemory(Box<Expr>),
    /// An operation on one value.
    Unary(UnaryOp, Box<Expr>),
    /// An operation on two values.
    Binary(BinaryOp, Box<Expr>, Box<Expr>),
    /// A register widened, then shifted left, as `w1 uxtw 4` in `(w1 uxtw
    /// 4)`.
    Extend {
        /// The value widened.
        value: Box<Expr>,
        /// How it widens.
        from: Width,
        /// Whether it widens with copies of its top bit.
        signed: Signedness,
        /// How far left it then shifts, where the operand says.
        shift: Option<Constant>,
    },
    /// The value of one of two expressions, by a condition on the flags,
    /// as `ne ? 1 : 0` or `flags.Equal ? ecx : eax`.
    Select {
        /// The condition.
        code: SelectCond,
        /// The value where the condition holds.
        then: Box<Expr>,
        /// The value where it does not.
        otherwise: Box<Expr>,
    },
    /// A condition on the flags, as `flags.Equal`, used as a value.
    Flags(Cond),
    /// A function applied to arguments: an operation that the IL spells as
    /// a function, as `sxtw(w1)`, or a call of the high IL, as
    /// `strlen(x0)`.
    Apply(Box<Expr>, Vec<Expr>),
    /// A value in parentheses, as the text shows it.
    Group(Box<Expr>),
    /// A value that the high IL shows in place of a read of a register,
    /// as the register holds it: the low bits, where the register is
    /// narrower, or the value with zeros above it, where the register is
    /// wider. A call folded into `w0 > 0` gives the low 32 bits of its
    /// result, and `arg2.32` read as `rax` gives 64 bits. It prints as the
    /// value alone, as the text names no width there.
    AtWidth {
        /// The width of the register read.
        width: Width,
        /// The value.
        value: Box<Expr>,
    },
    /// An immediate operand as the code prints it, with `#` before the
    /// value, as `#0x10`. The IL view reads the value alone.
    Immediate(Box<Expr>),
    /// A value that the tree does not hold yet, as the text that names it,
    /// as `#0.0`. A view built as a tree takes the names of operands as
    /// text until the lifters give them as trees, and keeps a name it
    /// cannot read this way, so that it prints as before.
    Raw(String),
}

/// A constant, and how the text spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constant {
    /// The value.
    pub value: u64,
    /// The spelling.
    pub radix: Radix,
}

impl Constant {
    /// A constant spelled in hex.
    pub fn hex(value: u64) -> Self {
        Self { value, radix: Radix::Hex }
    }

    /// A constant spelled in decimal.
    pub fn decimal(value: u64) -> Self {
        Self { value, radix: Radix::Decimal }
    }
}

/// How a constant is spelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Radix {
    /// In hex, as `0x28`.
    Hex,
    /// In decimal, as `5`.
    Decimal,
}

/// The symbol that an address names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Symbol {
    /// A function or an object, by its name, or a place on the stack.
    Named(String),
    /// A text, as the view prints it between its quotes, with its escapes.
    Text(String),
    /// A byte inside a text, by its distance from the start, as `&"%s:%d:
    /// %s"[7]`.
    TextAt {
        /// The text, as [`Symbol::Text`] holds it.
        text: String,
        /// How many bytes from its start, which the text names in decimal.
        offset: u64,
    },
}

/// Whether a value widens with zeros or with copies of its top bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signedness {
    /// With zeros.
    Unsigned,
    /// With copies of the top bit.
    Signed,
}

/// An operation on one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnaryOp {
    /// `-a`.
    Negate,
    /// `~a`.
    Not,
    /// `!a`, which is 1 where `a` is zero, else 0.
    LogicalNot,
}

/// An operation on two values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryOp {
    /// `+`.
    Add,
    /// `-`.
    Subtract,
    /// `*`.
    Multiply,
    /// The scale of an index in an x86 address, as `4*esi`, which prints
    /// with no spaces.
    Scale,
    /// `/`. The IL shows a signed and an unsigned divide the same way.
    Divide,
    /// `&`.
    And,
    /// `|`.
    Or,
    /// `^`.
    Xor,
    /// A shift or a rotate, and how the text spells it.
    Shift(Shift, ShiftSpelling),
    /// A comparison, which gives 1 where it holds, else 0.
    Compare(Relation),
}

/// What a shift does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    /// Left, with zeros in: `<<` or `lsl`.
    Left,
    /// Right, with zeros in: `u>>` or `lsr`.
    Right,
    /// Right, with copies of the sign in: `>>` or `asr`.
    RightArithmetic,
    /// Right, with the bits that leave coming back in at the top: `ror`.
    RotateRight,
}

/// How the text spells a shift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShiftSpelling {
    /// As an operator, as `<<`.
    Operator,
    /// As the word of a shifted operand, as `lsl`.
    Word,
}

/// How a comparison relates its two values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    /// `==`.
    Equal,
    /// `!=`.
    NotEqual,
    /// `<`, as signed values.
    Less,
    /// `<=`, as signed values.
    LessOrEqual,
    /// `>`, as signed values.
    Greater,
    /// `>=`, as signed values.
    GreaterOrEqual,
    /// `u<`.
    UnsignedLess,
    /// `u<=`.
    UnsignedLessOrEqual,
    /// `u>`.
    UnsignedGreater,
    /// `u>=`.
    UnsignedGreaterOrEqual,
}

/// The condition of a select: a condition code of AArch64 or A32, as `ne`,
/// or a condition of the IL on the flags, as `flags.Equal`, which the x86
/// `cmovCC` tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectCond {
    /// A condition code, as `ne`.
    Code(ConditionCode),
    /// A condition of the IL, as `flags.Equal`.
    Flags(Cond),
}

impl fmt::Display for SelectCond {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Code(code) => f.write_str(code.name()),
            Self::Flags(cond) => write!(f, "flags.{cond:?}"),
        }
    }
}

/// The condition code of a select, as the text names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionCode {
    /// `eq`.
    Eq,
    /// `ne`.
    Ne,
    /// `cs`.
    Cs,
    /// `hs`, the same as `cs`.
    Hs,
    /// `cc`.
    Cc,
    /// `lo`, the same as `cc`.
    Lo,
    /// `mi`.
    Mi,
    /// `pl`.
    Pl,
    /// `vs`.
    Vs,
    /// `vc`.
    Vc,
    /// `hi`.
    Hi,
    /// `ls`.
    Ls,
    /// `ge`.
    Ge,
    /// `lt`.
    Lt,
    /// `gt`.
    Gt,
    /// `le`.
    Le,
    /// `al`.
    Al,
}

/// Each condition code, with its name.
const CONDITION_CODES: [(ConditionCode, &str); 17] = [
    (ConditionCode::Eq, "eq"),
    (ConditionCode::Ne, "ne"),
    (ConditionCode::Cs, "cs"),
    (ConditionCode::Hs, "hs"),
    (ConditionCode::Cc, "cc"),
    (ConditionCode::Lo, "lo"),
    (ConditionCode::Mi, "mi"),
    (ConditionCode::Pl, "pl"),
    (ConditionCode::Vs, "vs"),
    (ConditionCode::Vc, "vc"),
    (ConditionCode::Hi, "hi"),
    (ConditionCode::Ls, "ls"),
    (ConditionCode::Ge, "ge"),
    (ConditionCode::Lt, "lt"),
    (ConditionCode::Gt, "gt"),
    (ConditionCode::Le, "le"),
    (ConditionCode::Al, "al"),
];

impl ConditionCode {
    /// The code that `name`, as `ne`, names.
    pub fn named(name: &str) -> Option<Self> {
        CONDITION_CODES.iter().find(|(_, known)| *known == name).map(|(code, _)| *code)
    }

    /// The name of the code, as `ne`.
    pub fn name(self) -> &'static str {
        CONDITION_CODES.iter().find(|(code, _)| *code == self).map_or("al", |(_, name)| name)
    }
}

impl Expr {
    /// The tree of the name of a register or of a word the code prints,
    /// as `x0`, `v0.8b` or `{d16, d17}`: [`Expr::Name`] where the name
    /// is one word or a list of registers, and [`Expr::Raw`] else.
    pub fn leaf(name: &str) -> Self {
        let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.');
        let word = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(is_word)
            && !name.starts_with("load.")
            && !name.starts_with("sload.")
            && !name.starts_with("store.")
            && !name.starts_with("flags.");
        let list = name.starts_with('{') && name.ends_with('}') && name.matches('}').count() == 1;
        match word || list {
            true => Self::Name(name.to_string()),
            false => Self::Raw(name.to_string()),
        }
    }

    /// The value of a constant, as `0x20` or `-0x10`, with its sign.
    pub fn signed_constant(&self) -> Option<i64> {
        match self {
            Self::Const(constant) => i64::try_from(constant.value).ok(),
            Self::Unary(UnaryOp::Negate, value) => value.signed_constant()?.checked_neg(),
            _ => None,
        }
    }

    /// The value of an immediate operand, as `0x10` of `#0x10`, or this
    /// value where it is none.
    pub fn without_mark(self) -> Self {
        match self {
            Self::Immediate(value) => *value,
            other => other,
        }
    }

    /// Whether `test` holds of this value or of any value inside it.
    pub fn any(&self, test: &impl Fn(&Self) -> bool) -> bool {
        if test(self) {
            return true;
        }
        match self {
            Self::Const(_)
            | Self::Name(_)
            | Self::AddressOf(_)
            | Self::Absolute(_)
            | Self::Slot(_)
            | Self::Relative(_)
            | Self::Flags(_)
            | Self::LoadPlace { .. }
            | Self::Raw(_) => false,
            Self::Load { address: value, .. }
            | Self::Memory(value)
            | Self::AddressOfMemory(value)
            | Self::Unary(_, value)
            | Self::Extend { value, .. }
            | Self::Group(value)
            | Self::Immediate(value)
            | Self::AtWidth { value, .. } => value.any(test),
            Self::Binary(_, left, right) => left.any(test) || right.any(test),
            Self::Select { then, otherwise, .. } => then.any(test) || otherwise.any(test),
            Self::Apply(callee, arguments) => {
                callee.any(test) || arguments.iter().any(|argument| argument.any(test))
            }
        }
    }

    /// This value with each [`Expr::AtWidth`] in it as its value alone, as
    /// its text reads.
    pub fn without_widths(self) -> Self {
        let inner = |value: Box<Self>| Box::new(value.without_widths());
        match self {
            Self::AtWidth { value, .. } => value.without_widths(),
            Self::Load { width, signed, address } => {
                Self::Load { width, signed, address: inner(address) }
            }
            Self::Memory(address) => Self::Memory(inner(address)),
            Self::AddressOfMemory(address) => Self::AddressOfMemory(inner(address)),
            Self::Unary(op, value) => Self::Unary(op, inner(value)),
            Self::Binary(op, left, right) => Self::Binary(op, inner(left), inner(right)),
            Self::Extend { value, from, signed, shift } => {
                Self::Extend { value: inner(value), from, signed, shift }
            }
            Self::Select { code, then, otherwise } => {
                Self::Select { code, then: inner(then), otherwise: inner(otherwise) }
            }
            Self::Apply(callee, arguments) => Self::Apply(
                inner(callee),
                arguments.into_iter().map(Self::without_widths).collect(),
            ),
            Self::Group(value) => Self::Group(inner(value)),
            Self::Immediate(value) => Self::Immediate(inner(value)),
            leaf @ (Self::Const(_)
            | Self::Name(_)
            | Self::AddressOf(_)
            | Self::Absolute(_)
            | Self::Slot(_)
            | Self::Relative(_)
            | Self::Flags(_)
            | Self::LoadPlace { .. }
            | Self::Raw(_)) => leaf,
        }
    }

    /// How many parts of this value the tree holds only as text: each
    /// [`Expr::Raw`] in it.
    pub fn raw_parts(&self) -> usize {
        match self {
            Self::Raw(_) => 1,
            Self::Const(_)
            | Self::Name(_)
            | Self::AddressOf(_)
            | Self::Absolute(_)
            | Self::Slot(_)
            | Self::Relative(_)
            | Self::Flags(_)
            | Self::LoadPlace { .. } => 0,
            Self::Load { address: value, .. }
            | Self::Memory(value)
            | Self::AddressOfMemory(value)
            | Self::Unary(_, value)
            | Self::Extend { value, .. }
            | Self::Group(value)
            | Self::Immediate(value)
            | Self::AtWidth { value, .. } => value.raw_parts(),
            Self::Binary(_, left, right) => left.raw_parts() + right.raw_parts(),
            Self::Select { then, otherwise, .. } => then.raw_parts() + otherwise.raw_parts(),
            Self::Apply(callee, arguments) => {
                callee.raw_parts() + arguments.iter().map(Self::raw_parts).sum::<usize>()
            }
        }
    }
}

impl Statement {
    /// This statement with each [`Expr::AtWidth`] in it as its value alone,
    /// as its text reads.
    pub fn without_widths(self) -> Self {
        let values = |values: Vec<Expr>| values.into_iter().map(Expr::without_widths).collect();
        match self {
            Self::Assign { places, value } => Self::Assign {
                places: places
                    .into_iter()
                    .map(|place| match place {
                        Place::Memory(address) => Place::Memory(address.without_widths()),
                        name @ Place::Name(_) => name,
                    })
                    .collect(),
                value: value.without_widths(),
            },
            Self::Store { width, target, values: stored } => Self::Store {
                width,
                target: match target {
                    StoreTarget::Memory(address) => StoreTarget::Memory(address.without_widths()),
                    place @ StoreTarget::Place(_) => place,
                },
                values: values(stored),
            },
            Self::Call { callee, arguments, result } => {
                Self::Call { callee: callee.without_widths(), arguments: values(arguments), result }
            }
            Self::CallRegisters(value) => Self::CallRegisters(value.without_widths()),
            Self::Goto(value) => Self::Goto(value.without_widths()),
            Self::Branch { cond, target } => {
                Self::Branch { cond: cond.without_widths(), target: target.without_widths() }
            }
            Self::Return => Self::Return,
            Self::Conditional { code, body } => Self::Conditional {
                code,
                body: body.into_iter().map(Self::without_widths).collect(),
            },
        }
    }

    /// How many parts of this statement the tree holds only as text.
    pub fn raw_parts(&self) -> usize {
        match self {
            Self::Assign { places, value } => {
                let places = places.iter().map(|place| match place {
                    Place::Name(_) => 0,
                    Place::Memory(address) => address.raw_parts(),
                });
                places.sum::<usize>() + value.raw_parts()
            }
            Self::Store { target, values, .. } => {
                let target = match target {
                    StoreTarget::Memory(address) => address.raw_parts(),
                    StoreTarget::Place(_) => 0,
                };
                target + values.iter().map(Expr::raw_parts).sum::<usize>()
            }
            Self::Call { callee, arguments, .. } => {
                callee.raw_parts() + arguments.iter().map(Expr::raw_parts).sum::<usize>()
            }
            Self::CallRegisters(value) | Self::Goto(value) => value.raw_parts(),
            Self::Branch { cond, target } => cond.raw_parts() + target.raw_parts(),
            Self::Return => 0,
            Self::Conditional { body, .. } => body.iter().map(Self::raw_parts).sum(),
        }
    }
}

impl Line {
    /// This line with each [`Expr::AtWidth`] in it as its value alone, as
    /// its text reads.
    pub fn without_widths(self) -> Self {
        match self {
            Self::Statements(statements) => {
                Self::Statements(statements.into_iter().map(Statement::without_widths).collect())
            }
            raw @ Self::Raw(_) => raw,
        }
    }

    /// How many parts of this line the tree holds only as text: a raw line
    /// counts as one.
    pub fn raw_parts(&self) -> usize {
        match self {
            Self::Statements(statements) => statements.iter().map(Statement::raw_parts).sum(),
            Self::Raw(_) => 1,
        }
    }
}

/// Whether `name` is a place on the stack, as `var_8` or `arg_10`.
pub fn is_stack_place(name: &str) -> bool {
    let offset = name.strip_prefix("var_").or_else(|| name.strip_prefix("arg_"));
    offset.is_some_and(|hex| !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Each condition of the IL, by the name that `flags.` takes.
const CONDS: [Cond; 17] = [
    Cond::Equal,
    Cond::NotEqual,
    Cond::UnsignedGreaterOrEqual,
    Cond::UnsignedLess,
    Cond::Negative,
    Cond::NotNegative,
    Cond::Overflow,
    Cond::NoOverflow,
    Cond::UnsignedGreater,
    Cond::UnsignedLessOrEqual,
    Cond::SignedGreaterOrEqual,
    Cond::SignedLess,
    Cond::SignedGreater,
    Cond::SignedLessOrEqual,
    Cond::Always,
    Cond::BitsClear,
    Cond::BitsSet,
];

/// The condition that `name`, as `NotEqual` of `flags.NotEqual`, names.
pub fn cond_named(name: &str) -> Option<Cond> {
    CONDS.into_iter().find(|cond| format!("{cond:?}") == name)
}

/// One statement of a line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Statement {
    /// `a, b = value`. A load gives one value for each place, from
    /// addresses one width apart, as `x3, x1 = load.64 [x0 + 0x10]` does.
    Assign {
        /// The places written.
        places: Vec<Place>,
        /// The value.
        value: Expr,
    },
    /// `store.64 [a] = x1, x2`: one value for each width from the address.
    Store {
        /// The width of each value.
        width: Width,
        /// Where the first value goes.
        target: StoreTarget,
        /// The values, in the order of their addresses.
        values: Vec<Expr>,
    },
    /// A call of the high IL, as `strlen(x0)` or `ret = strlen(x0)`.
    Call {
        /// What the call goes to.
        callee: Expr,
        /// The arguments that the high IL shows.
        arguments: Vec<Expr>,
        /// Whether the line names `ret = …`.
        result: CallResult,
    },
    /// `call x3` of the IL, which passes the argument registers.
    CallRegisters(Expr),
    /// `goto $+8`, or `goto f`, which goes to another function.
    Goto(Expr),
    /// `if (c) goto $+8`.
    Branch {
        /// The condition.
        cond: Expr,
        /// Where the branch goes.
        target: Expr,
    },
    /// `return`.
    Return,
    /// Statements that run only where the flags meet a condition code, as
    /// the A32 `strlo r1, [r3, #8]` does: `if (lo) store.32 [r3 + 0x8] =
    /// r1`. The condition holds for each statement of the body, which runs
    /// to the end of the line.
    Conditional {
        /// The condition code.
        code: ConditionCode,
        /// The statements that run where it holds.
        body: Vec<Statement>,
    },
}

/// A place that a statement writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// A register, the flags, or a place on the stack, by its name, as
    /// `w0`, `flags` or `var_8`.
    Name(String),
    /// Memory at an address, as the x86 `[rbx + 0x10]` of `add qword ptr
    /// [rbx + 0x10], 0x10`, which writes the place it reads.
    Memory(Expr),
}

impl Place {
    /// The place named `name`.
    pub fn named(name: &str) -> Self {
        Self::Name(name.to_string())
    }

    /// Whether this is the place named `name`.
    pub fn is(&self, name: &str) -> bool {
        matches!(self, Self::Name(own) if own == name)
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Memory(address) => write!(f, "[{address}]"),
        }
    }
}

/// Where a store puts its first value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreTarget {
    /// At an address, as `[x0 + 8]`.
    Memory(Expr),
    /// In a place on the stack, as `var_b0`.
    Place(String),
}

/// Whether a call of the high IL names its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallResult {
    /// As `ret = f(x)`.
    Named,
    /// As `f(x)`.
    Unnamed,
}

/// One line of a view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// Statements that run in order, as `x29, x30 = load.64 [sp]; sp = sp +
    /// 0x30`.
    Statements(Vec<Statement>),
    /// A line that is no statement, as an instruction that the IL does not
    /// lift and so shows as the decoder prints it.
    Raw(String),
}

impl fmt::Display for Constant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.radix {
            Radix::Hex => write!(f, "{:#x}", self.value),
            Radix::Decimal => write!(f, "{}", self.value),
        }
    }
}

impl fmt::Display for Symbol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Named(name) => f.write_str(name),
            Self::Text(text) => write!(f, "\"{text}\""),
            Self::TextAt { text, offset } => write!(f, "\"{text}\"[{offset}]"),
        }
    }
}

impl BinaryOp {
    /// The text of the operator, as `+` or `lsl`.
    pub fn text(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Subtract => "-",
            Self::Multiply | Self::Scale => "*",
            Self::Divide => "/",
            Self::And => "&",
            Self::Or => "|",
            Self::Xor => "^",
            Self::Shift(shift, ShiftSpelling::Operator) => match shift {
                Shift::Left => "<<",
                Shift::Right => "u>>",
                Shift::RightArithmetic => ">>",
                Shift::RotateRight => "ror",
            },
            Self::Shift(shift, ShiftSpelling::Word) => match shift {
                Shift::Left => "lsl",
                Shift::Right => "lsr",
                Shift::RightArithmetic => "asr",
                Shift::RotateRight => "ror",
            },
            Self::Compare(relation) => match relation {
                Relation::Equal => "==",
                Relation::NotEqual => "!=",
                Relation::Less => "<",
                Relation::LessOrEqual => "<=",
                Relation::Greater => ">",
                Relation::GreaterOrEqual => ">=",
                Relation::UnsignedLess => "u<",
                Relation::UnsignedLessOrEqual => "u<=",
                Relation::UnsignedGreater => "u>",
                Relation::UnsignedGreaterOrEqual => "u>=",
            },
        }
    }
}

/// The text of an extension, as `uxtw`.
fn extension_text(from: Width, signed: Signedness) -> &'static str {
    match (signed, from) {
        (Signedness::Unsigned, Width::Bits8) => "uxtb",
        (Signedness::Unsigned, Width::Bits16) => "uxth",
        (Signedness::Unsigned, Width::Bits32) => "uxtw",
        (Signedness::Unsigned, _) => "uxtx",
        (Signedness::Signed, Width::Bits8) => "sxtb",
        (Signedness::Signed, Width::Bits16) => "sxth",
        (Signedness::Signed, Width::Bits32) => "sxtw",
        (Signedness::Signed, _) => "sxtx",
    }
}

/// `items`, apart by `, `.
fn list<T: fmt::Display>(f: &mut fmt::Formatter<'_>, items: &[T]) -> fmt::Result {
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{item}")?;
    }
    Ok(())
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Const(constant) => write!(f, "{constant}"),
            Self::Name(name) => f.write_str(name),
            Self::AddressOf(symbol) => write!(f, "&{symbol}"),
            Self::Absolute(constant) => write!(f, "@{constant}"),
            Self::Slot(name) => write!(f, "@{name}"),
            Self::Relative(distance) if *distance < 0 => {
                write!(f, "$-{:#x}", distance.unsigned_abs())
            }
            Self::Relative(distance) => write!(f, "$+{distance:#x}"),
            Self::Load { width, signed, address } => {
                let name = match signed {
                    Signedness::Unsigned => "load",
                    Signedness::Signed => "sload",
                };
                write!(f, "{name}.{} [{address}]", width.bits())
            }
            Self::LoadPlace { width, signed, place } => {
                let name = match signed {
                    Signedness::Unsigned => "load",
                    Signedness::Signed => "sload",
                };
                write!(f, "{name}.{} {place}", width.bits())
            }
            Self::Memory(address) => write!(f, "[{address}]"),
            Self::AddressOfMemory(address) => write!(f, "&[{address}]"),
            Self::Unary(op, value) => {
                let mark = match op {
                    UnaryOp::Negate => "-",
                    UnaryOp::Not => "~",
                    UnaryOp::LogicalNot => "!",
                };
                write!(f, "{mark}{value}")
            }
            Self::Binary(BinaryOp::Scale, left, right) => write!(f, "{left}*{right}"),
            Self::Binary(op, left, right) => write!(f, "{left} {} {right}", op.text()),
            Self::Extend { value, from, signed, shift } => {
                write!(f, "{value} {}", extension_text(*from, *signed))?;
                match shift {
                    Some(shift) => write!(f, " {shift}"),
                    None => Ok(()),
                }
            }
            Self::Select { code, then, otherwise } => write!(f, "{code} ? {then} : {otherwise}"),
            Self::Flags(cond) => write!(f, "flags.{cond:?}"),
            Self::Apply(callee, arguments) => {
                write!(f, "{callee}(")?;
                list(f, arguments)?;
                f.write_str(")")
            }
            Self::Group(value) => write!(f, "({value})"),
            Self::Immediate(value) => write!(f, "#{value}"),
            Self::AtWidth { value, .. } => write!(f, "{value}"),
            Self::Raw(text) => f.write_str(text),
        }
    }
}

impl fmt::Display for Statement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Assign { places, value } => {
                list(f, places)?;
                write!(f, " = {value}")
            }
            Self::Store { width, target, values } => {
                match target {
                    StoreTarget::Memory(address) => {
                        write!(f, "store.{} [{address}] = ", width.bits())?
                    }
                    StoreTarget::Place(place) => write!(f, "store.{} {place} = ", width.bits())?,
                }
                list(f, values)
            }
            Self::Call { callee, arguments, result } => {
                if *result == CallResult::Named {
                    f.write_str("ret = ")?;
                }
                write!(f, "{callee}(")?;
                list(f, arguments)?;
                f.write_str(")")
            }
            Self::CallRegisters(callee) => write!(f, "call {callee}"),
            Self::Goto(target) => write!(f, "goto {target}"),
            Self::Branch { cond, target } => write!(f, "if ({cond}) goto {target}"),
            Self::Return => f.write_str("return"),
            Self::Conditional { code, body } => {
                write!(f, "if ({}) ", code.name())?;
                for (index, statement) in body.iter().enumerate() {
                    if index > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "{statement}")?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Statements(statements) => {
                for (index, statement) in statements.iter().enumerate() {
                    if index > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "{statement}")?;
                }
                Ok(())
            }
            Self::Raw(text) => f.write_str(text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_on_the_stack_names_its_offset_in_hex() {
        for name in ["var_8", "arg_10", "var_ff"] {
            assert!(is_stack_place(name), "{name}");
        }
        for name in ["var_", "var_x", "arg1", "x8", "var_8 "] {
            assert!(!is_stack_place(name), "{name}");
        }
    }

    #[test]
    fn a_leaf_is_a_name_where_it_is_one_word_or_a_list() {
        for name in ["x0", "v0.8b", "{d16, d17}", "cr0.eq", "_tmp"] {
            assert_eq!(Expr::leaf(name), Expr::Name(name.to_string()), "{name}");
        }
        for text in ["", "r1!", "d0[1]", "[r0:64]", "0x10", "load.32", "flags.Equal", "{a}{b}"] {
            assert_eq!(Expr::leaf(text), Expr::Raw(text.to_string()), "{text}");
        }
    }

    #[test]
    fn an_immediate_prints_with_its_mark_and_reads_as_its_value() {
        let value = Expr::Const(Constant::hex(0x10));
        let immediate = Expr::Immediate(Box::new(value.clone()));
        assert_eq!(immediate.to_string(), "#0x10");
        assert_eq!(immediate.raw_parts(), 0);
        assert_eq!(immediate.without_mark(), value.clone());
        assert_eq!(value.clone().without_mark(), value);
    }

    #[test]
    fn a_signed_constant_reads_its_sign() {
        let hex = |value| Expr::Const(Constant::hex(value));
        assert_eq!(hex(0x20).signed_constant(), Some(0x20));
        assert_eq!(
            Expr::Unary(UnaryOp::Negate, Box::new(hex(0x10))).signed_constant(),
            Some(-0x10)
        );
        assert_eq!(Expr::Name("x8".to_string()).signed_constant(), None);
        assert_eq!(hex(u64::MAX).signed_constant(), None, "too wide for a signed value");
    }

    #[test]
    fn a_value_at_a_width_prints_and_reads_as_the_value_alone() {
        let call = Expr::Apply(Box::new(Expr::Name("f".to_string())), Vec::new());
        let sized = Expr::AtWidth { width: Width::Bits32, value: Box::new(call.clone()) };
        let zero = Expr::Const(Constant { value: 0, radix: Radix::Decimal });
        let test = |left: Expr| Statement::Branch {
            cond: Expr::Binary(
                BinaryOp::Compare(Relation::Greater),
                Box::new(left),
                Box::new(zero.clone()),
            ),
            target: Expr::Relative(8),
        };
        let line = Line::Statements(vec![test(sized)]);
        assert_eq!(line.to_string(), "if (f() > 0) goto $+0x8");
        assert_eq!(line.without_widths(), Line::Statements(vec![test(call)]));
        let raw = Line::Raw("cnt v0.8b, v0.8b".to_string());
        assert_eq!(raw.clone().without_widths(), raw);
    }
}
