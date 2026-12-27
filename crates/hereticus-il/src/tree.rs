//! The statements of the IL and the high IL as a tree, and how each prints.
//!
//! The tree keeps each choice that the text of a view makes: a constant
//! in hex or in decimal, a shift as `<<` or as `lsl`, and each pair of
//! parentheses, as [`Expr::Group`]. So a tree prints as the text it was
//! read from, and a view built as a tree prints as the view printed as
//! text did.

use core::fmt;

use compact_str::CompactString;

use crate::{Cond, Reg, Width};

/// A value that a statement computes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// A constant.
    Const(Constant),
    /// A function, a system register as `cpsr`, or a word of the IL as
    /// `compare`, by its name.
    Name(String),
    /// A register, as `x0`.
    Register(Register),
    /// An argument of the function or the result of a call, in place of the
    /// register that holds it, as `arg1`. Where the code reads fewer bits
    /// than a register holds, their width shows too, as `arg2.32`.
    Role(Role, Option<Width>),
    /// The value of a place on the stack, as `var_8`. A place where the ABI
    /// passes an argument reads as its [`Expr::Role`]: see
    /// [`StackPlace::value`].
    Stack(StackPlace),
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
        place: StackPlace,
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
    /// The value of one of two expressions, by a test of values and not of
    /// the flags, as `a1 != 0 ? at : v1`, which the MIPS `movn v1, at, a1`
    /// gives.
    Choose {
        /// The test.
        test: Box<Expr>,
        /// The value where the test is not zero.
        then: Box<Expr>,
        /// The value where it is zero.
        otherwise: Box<Expr>,
    },
    /// A condition on a field of the flags, as `flags.Equal` or
    /// `cr2.SignedLessOrEqual`, used as a value.
    Flags(FlagsField, Cond),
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
    /// A floating-point constant, by the bits of its `f64`, as `1.0`.
    Float(u64),
    /// Two registers that hold one value, the high half first, as
    /// `r1:r0`, which an A32 `vmov` moves to or from a `d` register, or
    /// `hi:lo`, which a MIPS `mult` writes.
    Pair {
        /// The register that holds the high half.
        high: Box<Expr>,
        /// The register that holds the low half.
        low: Box<Expr>,
    },
    /// One lane of a vector register, as `d18[0]`, `v0.b[7]` or
    /// `{v2.s}[1]`.
    Lane {
        /// The vector register.
        vector: Box<Expr>,
        /// The number of the lane.
        lane: u32,
    },
    /// An address with the alignment that an A32 vector access names in
    /// bits, as `r3:64` of `[r3:64]`.
    Aligned {
        /// The address.
        address: Box<Expr>,
        /// The alignment, in bits.
        bits: u32,
    },
    /// The object that a symbol names, as the text `"usage"` that `load.8
    /// ["usage"]` reads.
    Object(Symbol),
    /// A load that names no width, as the A64 `ld4` of a list of vectors
    /// does: `load [x2]`.
    LoadList(Box<Expr>),
    /// A memory operand that names its width as x86 code prints it, as
    /// `dword ptr [esi]` of `movsd`, which reads the string at `esi`.
    SizedMemory {
        /// The width of the access.
        width: Width,
        /// The address.
        address: Box<Expr>,
    },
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

/// A register, as the code names it: which register of the IL it is, and
/// which of its bits the code reads. Two names of one register, as `x0` and
/// `w0`, are not equal.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Register {
    /// The name, as the decoder prints it.
    name: CompactString,
    reg: Option<Reg>,
    width: Option<Width>,
    part: RegisterPart,
}

/// Which bits of a register one of its names takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RegisterPart {
    /// The lowest bits, or all of them.
    Low,
    /// Bits 8 to 15, as `ch` of x86 holds those of `rcx`.
    HighByte,
}

impl Register {
    /// The low bits of `reg` that `name` names, or all of them. `width` is
    /// `None` where no [`Width`] says how many, as for the 256 bits of a
    /// `ymm` register.
    pub fn new<WidthIter: Into<Option<Width>>>(reg: Reg, width: WidthIter, name: &str) -> Self {
        Self { name: name.into(), reg: Some(reg), width: width.into(), part: RegisterPart::Low }
    }

    /// A register that always reads as zero, as `xzr`.
    pub fn zero(width: Width, name: &str) -> Self {
        Self { name: name.into(), reg: None, width: Some(width), part: RegisterPart::Low }
    }

    /// Bits 8 to 15 of `reg`, as `ch` names those of `rcx`.
    pub fn high_byte(reg: Reg, name: &str) -> Self {
        let part = RegisterPart::HighByte;
        Self { name: name.into(), reg: Some(reg), width: Some(Width::Bits8), part }
    }

    /// The register of the IL. `None` for one that always reads as zero.
    pub fn reg(&self) -> Option<Reg> {
        self.reg
    }

    /// How many bits the code reads.
    pub fn width(&self) -> Option<Width> {
        self.width
    }

    /// Whether this is bits 8 to 15 of the register.
    pub fn is_high_byte(&self) -> bool {
        self.part == RegisterPart::HighByte
    }

    /// The name, as the decoder prints it.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for Register {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// What a value is to the function that holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The argument of this number, from 1, as it came in: `arg1`.
    Argument(usize),
    /// What the last call gave back: `ret`.
    Result,
}

impl Role {
    /// The role that `name` names, as `arg2` or `ret`.
    pub fn named(name: &str) -> Option<Self> {
        if name == "ret" {
            return Some(Self::Result);
        }
        let number = decimal(name.strip_prefix("arg")?)?;
        (number > 0).then_some(Self::Argument(number as usize))
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Argument(number) => write!(f, "arg{number}"),
            Self::Result => f.write_str("ret"),
        }
    }
}

/// A place on the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StackPlace {
    /// The place this many bytes from what the stack pointer holds at the
    /// entry: `var_8` is 8 bytes below it, and `arg_10` 0x10 above it.
    At(i64),
    /// The place where the ABI passes the argument of this number, from 1,
    /// as `arg3` of 32-bit x86.
    Argument(usize),
}

impl StackPlace {
    /// The place that `name` names, as `var_8`, `arg_10` or `arg3`.
    pub fn named(name: &str) -> Option<Self> {
        let offset = |hex: &str| {
            let digits = !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit());
            i64::from_str_radix(hex, 16).ok().filter(|_| digits)
        };
        if let Some(below) = name.strip_prefix("var_") {
            return offset(below).map(|below| Self::At(-below));
        }
        if let Some(above) = name.strip_prefix("arg_") {
            return offset(above).map(Self::At);
        }
        match Role::named(name)? {
            Role::Argument(number) => Some(Self::Argument(number)),
            Role::Result => None,
        }
    }

    /// The value that the place holds, as a statement reads it: an
    /// argument that the ABI passes there reads as its role.
    pub fn value(self) -> Expr {
        match self {
            Self::At(_) => Expr::Stack(self),
            Self::Argument(number) => Expr::Role(Role::Argument(number), None),
        }
    }
}

impl fmt::Display for StackPlace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::At(at) if *at < 0 => write!(f, "var_{:x}", at.unsigned_abs()),
            Self::At(at) => write!(f, "arg_{at:x}"),
            Self::Argument(number) => write!(f, "arg{number}"),
        }
    }
}

/// The symbol that an address names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Symbol {
    /// A function or an object, by its name.
    Named(String),
    /// A place on the stack, as `var_8`.
    Stack(StackPlace),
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
    /// An address that the code names by a number alone, as `0x58` of the
    /// T32 `adr r3, 0x58`.
    Number(Constant),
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
    /// `u*`, the product of two unsigned values, which MIPS writes to
    /// `hi:lo`.
    UnsignedMultiply,
    /// `u/`, which the MIPS `divu` shows apart from `/`.
    UnsignedDivide,
    /// `%`, the remainder of a signed divide.
    Remainder,
    /// `u%`, the remainder of an unsigned divide.
    UnsignedRemainder,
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

/// A field of the flags. Most architectures have one. PowerPC has the
/// eight of its condition register, and `cr0` is the one that a compare
/// and a branch use where they name none, so it shows as `flags`, as the
/// flags of the others do. The others show by their names, as `cr2`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlagsField(u8);

impl FlagsField {
    /// The flags, or `cr0` of PowerPC.
    pub const FIRST: Self = Self(0);
    /// How many fields there can be: those of the PowerPC condition
    /// register.
    pub const COUNT: usize = 8;

    /// The field of `number`, or `None` past the last.
    pub fn new(number: u8) -> Option<Self> {
        (usize::from(number) < Self::COUNT).then_some(Self(number))
    }

    /// The number of the field, from 0 to 7.
    pub fn index(self) -> usize {
        usize::from(self.0)
    }

    /// The field that the place `name` is, as `flags` or `cr2`. `cr0`
    /// shows as `flags`, so it names no field.
    pub fn named(name: &str) -> Option<Self> {
        if name == "flags" {
            return Some(Self::FIRST);
        }
        let number = name.strip_prefix("cr")?.parse().ok().filter(|&number| number != 0)?;
        Self::new(number)
    }
}

impl fmt::Display for FlagsField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 => f.write_str("flags"),
            number => write!(f, "cr{number}"),
        }
    }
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
    /// A bit of the PowerPC condition register, by its number from 0, as
    /// `cr0.lt`, which `isel` tests.
    Bit(u8),
}

impl SelectCond {
    /// The bit of the PowerPC condition register that `name`, as `cr5.gt`,
    /// names.
    pub fn bit_named(name: &str) -> Option<Self> {
        let (field, bit) = name.strip_prefix("cr")?.split_once('.')?;
        let field: u8 = field.parse().ok().filter(|field| *field < 8)?;
        let bit = CONDITION_BITS.iter().position(|known| *known == bit)?;
        Some(Self::Bit(field * 4 + bit as u8))
    }
}

/// The names of the four bits of a field of the PowerPC condition register.
const CONDITION_BITS: [&str; 4] = ["lt", "gt", "eq", "so"];

impl fmt::Display for SelectCond {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Code(code) => f.write_str(code.name()),
            Self::Flags(cond) => write!(f, "flags.{cond:?}"),
            Self::Bit(bit) => {
                write!(f, "cr{}.{}", bit / 4, CONDITION_BITS[usize::from(bit % 4)])
            }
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
    /// is one word or a list of registers, [`Expr::Lane`] for a lane of a
    /// vector as `d0[1]`, an aligned address as `[r0:64]`, and
    /// [`Expr::Raw`] else.
    pub fn leaf(name: &str) -> Self {
        if is_word(name) || is_list_of_words(name) {
            return Self::Name(name.to_string());
        }
        if let Some((vector, lane)) = name.strip_suffix(']').and_then(|rest| rest.rsplit_once('['))
            && let Some(lane) = decimal(lane)
            && (is_word(vector) || is_list_of_words(vector))
        {
            return Self::Lane { vector: Box::new(Self::Name(vector.to_string())), lane };
        }
        if let Some((base, bits)) = name
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .and_then(|inner| inner.split_once(':'))
            && is_word(base)
            && let Some(bits) = decimal(bits)
        {
            let address = Self::Aligned { address: Box::new(Self::Name(base.to_string())), bits };
            return Self::Memory(Box::new(address));
        }
        Self::Raw(name.to_string())
    }

    /// The tree of a floating-point constant that the code prints as
    /// `text`, as `1.0`, where [`Expr::Float`] prints it so, else the text.
    pub fn float(text: &str) -> Self {
        match text.parse::<f64>() {
            Ok(value) if format!("{value:?}") == text => Self::Float(value.to_bits()),
            _ => Self::Raw(text.to_string()),
        }
    }

    /// The value of a constant, as `0x20` or `-0x10`, with its sign.
    pub fn signed_constant(&self) -> Option<i64> {
        match self {
            Self::Const(constant) => i64::try_from(constant.value).ok(),
            Self::Unary(UnaryOp::Negate, value) => value.signed_constant()?.checked_neg(),
            Self::Name(_)
            | Self::Register(_)
            | Self::Role(..)
            | Self::Stack(_)
            | Self::AddressOf(_)
            | Self::Absolute(_)
            | Self::Slot(_)
            | Self::Relative(_)
            | Self::Load { .. }
            | Self::LoadPlace { .. }
            | Self::Memory(_)
            | Self::AddressOfMemory(_)
            | Self::Unary(..)
            | Self::Binary(..)
            | Self::Extend { .. }
            | Self::Select { .. }
            | Self::Choose { .. }
            | Self::Flags(..)
            | Self::Apply(..)
            | Self::Group(_)
            | Self::AtWidth { .. }
            | Self::Immediate(_)
            | Self::Float(_)
            | Self::Pair { .. }
            | Self::Lane { .. }
            | Self::Aligned { .. }
            | Self::Object(_)
            | Self::LoadList(_)
            | Self::SizedMemory { .. }
            | Self::Raw(_) => None,
        }
    }

    /// The value of an immediate operand, as `0x10` of `#0x10`, or this
    /// value where it is none.
    pub fn without_mark(self) -> Self {
        match self {
            Self::Immediate(value) => *value,
            other @ (Self::Const(_)
            | Self::Name(_)
            | Self::Register(_)
            | Self::Role(..)
            | Self::Stack(_)
            | Self::AddressOf(_)
            | Self::Absolute(_)
            | Self::Slot(_)
            | Self::Relative(_)
            | Self::Load { .. }
            | Self::LoadPlace { .. }
            | Self::Memory(_)
            | Self::AddressOfMemory(_)
            | Self::Unary(..)
            | Self::Binary(..)
            | Self::Extend { .. }
            | Self::Select { .. }
            | Self::Choose { .. }
            | Self::Flags(..)
            | Self::Apply(..)
            | Self::Group(_)
            | Self::AtWidth { .. }
            | Self::Float(_)
            | Self::Pair { .. }
            | Self::Lane { .. }
            | Self::Aligned { .. }
            | Self::Object(_)
            | Self::LoadList(_)
            | Self::SizedMemory { .. }
            | Self::Raw(_)) => other,
        }
    }

    /// Whether `test` holds of this value or of any value inside it.
    pub fn any<Test: Fn(&Self) -> bool>(&self, test: &Test) -> bool {
        if test(self) {
            return true;
        }
        match self {
            Self::Const(_)
            | Self::Name(_)
            | Self::Register(_)
            | Self::Role(..)
            | Self::Stack(_)
            | Self::AddressOf(_)
            | Self::Absolute(_)
            | Self::Slot(_)
            | Self::Relative(_)
            | Self::Flags(..)
            | Self::LoadPlace { .. }
            | Self::Float(_)
            | Self::Object(_)
            | Self::Raw(_) => false,
            Self::Load { address: value, .. }
            | Self::Memory(value)
            | Self::AddressOfMemory(value)
            | Self::Unary(_, value)
            | Self::Extend { value, .. }
            | Self::Group(value)
            | Self::Immediate(value)
            | Self::AtWidth { value, .. }
            | Self::Lane { vector: value, .. }
            | Self::Aligned { address: value, .. }
            | Self::SizedMemory { address: value, .. }
            | Self::LoadList(value) => value.any(test),
            Self::Binary(_, left, right) | Self::Pair { high: left, low: right } => {
                left.any(test) || right.any(test)
            }
            Self::Select { then, otherwise, .. } => then.any(test) || otherwise.any(test),
            Self::Choose { test: chooses, then, otherwise } => {
                chooses.any(test) || then.any(test) || otherwise.any(test)
            }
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
            Self::Choose { test, then, otherwise } => {
                Self::Choose { test: inner(test), then: inner(then), otherwise: inner(otherwise) }
            }
            Self::Apply(callee, arguments) => Self::Apply(
                inner(callee),
                arguments.into_iter().map(Self::without_widths).collect(),
            ),
            Self::Group(value) => Self::Group(inner(value)),
            Self::Immediate(value) => Self::Immediate(inner(value)),
            Self::Pair { high, low } => Self::Pair { high: inner(high), low: inner(low) },
            Self::Lane { vector, lane } => Self::Lane { vector: inner(vector), lane },
            Self::Aligned { address, bits } => Self::Aligned { address: inner(address), bits },
            Self::LoadList(address) => Self::LoadList(inner(address)),
            Self::SizedMemory { width, address } => {
                Self::SizedMemory { width, address: inner(address) }
            }
            leaf @ (Self::Const(_)
            | Self::Name(_)
            | Self::Register(_)
            | Self::Role(..)
            | Self::Stack(_)
            | Self::AddressOf(_)
            | Self::Absolute(_)
            | Self::Slot(_)
            | Self::Relative(_)
            | Self::Flags(..)
            | Self::LoadPlace { .. }
            | Self::Float(_)
            | Self::Object(_)
            | Self::Raw(_)) => leaf,
        }
    }

    /// Call `f` on each value directly inside this one.
    pub fn for_each_part<F: FnMut(&mut Self)>(&mut self, f: &mut F) {
        match self {
            Self::Const(_)
            | Self::Name(_)
            | Self::Register(_)
            | Self::Role(..)
            | Self::Stack(_)
            | Self::AddressOf(_)
            | Self::Absolute(_)
            | Self::Slot(_)
            | Self::Relative(_)
            | Self::Flags(..)
            | Self::LoadPlace { .. }
            | Self::Float(_)
            | Self::Object(_)
            | Self::Raw(_) => {}
            Self::Load { address: value, .. }
            | Self::Memory(value)
            | Self::AddressOfMemory(value)
            | Self::Unary(_, value)
            | Self::Extend { value, .. }
            | Self::Group(value)
            | Self::Immediate(value)
            | Self::AtWidth { value, .. }
            | Self::Lane { vector: value, .. }
            | Self::Aligned { address: value, .. }
            | Self::SizedMemory { address: value, .. }
            | Self::LoadList(value) => f(value),
            Self::Binary(_, left, right) | Self::Pair { high: left, low: right } => {
                f(left);
                f(right);
            }
            Self::Select { then, otherwise, .. } => {
                f(then);
                f(otherwise);
            }
            Self::Choose { test, then, otherwise } => {
                f(test);
                f(then);
                f(otherwise);
            }
            Self::Apply(callee, arguments) => {
                f(callee);
                arguments.iter_mut().for_each(f);
            }
        }
    }

    /// How many parts of this value the tree holds only as text: each
    /// [`Expr::Raw`] in it.
    pub fn raw_parts(&self) -> usize {
        match self {
            Self::Raw(_) => 1,
            Self::Const(_)
            | Self::Name(_)
            | Self::Register(_)
            | Self::Role(..)
            | Self::Stack(_)
            | Self::AddressOf(_)
            | Self::Absolute(_)
            | Self::Slot(_)
            | Self::Relative(_)
            | Self::Flags(..)
            | Self::LoadPlace { .. }
            | Self::Float(_)
            | Self::Object(_) => 0,
            Self::Load { address: value, .. }
            | Self::Memory(value)
            | Self::AddressOfMemory(value)
            | Self::Unary(_, value)
            | Self::Extend { value, .. }
            | Self::Group(value)
            | Self::Immediate(value)
            | Self::AtWidth { value, .. }
            | Self::Lane { vector: value, .. }
            | Self::Aligned { address: value, .. }
            | Self::SizedMemory { address: value, .. }
            | Self::LoadList(value) => value.raw_parts(),
            Self::Binary(_, left, right) | Self::Pair { high: left, low: right } => {
                left.raw_parts() + right.raw_parts()
            }
            Self::Select { then, otherwise, .. } => then.raw_parts() + otherwise.raw_parts(),
            Self::Choose { test, then, otherwise } => {
                test.raw_parts() + then.raw_parts() + otherwise.raw_parts()
            }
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
                        Place::Part(part) => Place::Part(part.without_widths()),
                        name @ (Place::Name(_) | Place::Register(_) | Place::Stack(_)) => name,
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
            Self::ReturnIf(cond) => Self::ReturnIf(cond.without_widths()),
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
                    Place::Name(_) | Place::Register(_) | Place::Stack(_) => 0,
                    Place::Memory(address) | Place::Part(address) => address.raw_parts(),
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
            Self::CallRegisters(value) | Self::Goto(value) | Self::ReturnIf(value) => {
                value.raw_parts()
            }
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

/// Whether `name` is one word that names a register or a role, as `x0`,
/// `v0.8b` or `cr0.eq`.
fn is_word(name: &str) -> bool {
    let is_word_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.');
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(is_word_char)
        && !name.starts_with("load.")
        && !name.starts_with("sload.")
        && !name.starts_with("store.")
        && !name.starts_with("flags.")
}

/// Whether `name` is a list of registers in braces, as `{d16, d17}` or
/// `{d19[0]}`.
fn is_list_of_words(name: &str) -> bool {
    name.starts_with('{') && name.ends_with('}') && name.matches('}').count() == 1
}

/// The number that `text` spells in decimal, with no sign and no zero
/// first, as `7`.
fn decimal(text: &str) -> Option<u32> {
    let value: u32 = text.parse().ok()?;
    (value.to_string() == text).then_some(value)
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
    /// `if (r3 == 0) return`, as the PowerPC `beqlr` returns.
    ReturnIf(Expr),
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
    /// The flags or a system register, by its name, as `flags`.
    Name(String),
    /// A register, as `w0`.
    Register(Register),
    /// A place on the stack, as `var_8`.
    Stack(StackPlace),
    /// Memory at an address, as the x86 `[rbx + 0x10]` of `add qword ptr
    /// [rbx + 0x10], 0x10`, which writes the place it reads.
    Memory(Expr),
    /// A place that is no one name and no plain memory: a pair, as `r1:r0`,
    /// a lane of a vector, as `v0.s[1]`, or a string of x86, as `dword ptr
    /// [edi]`.
    Part(Expr),
}

impl Place {
    /// The place named `name`.
    pub fn named(name: &str) -> Self {
        Self::Name(name.to_string())
    }

    /// The register that this is.
    pub fn register(&self) -> Option<&Register> {
        match self {
            Self::Register(register) => Some(register),
            Self::Name(_) | Self::Stack(_) | Self::Memory(_) | Self::Part(_) => None,
        }
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Register(register) => write!(f, "{register}"),
            Self::Stack(place) => write!(f, "{place}"),
            Self::Memory(address) => write!(f, "[{address}]"),
            Self::Part(part) => write!(f, "{part}"),
        }
    }
}

/// Where a store puts its first value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreTarget {
    /// At an address, as `[x0 + 8]`.
    Memory(Expr),
    /// In a place on the stack, as `var_b0`.
    Place(StackPlace),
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
            Self::Stack(place) => write!(f, "{place}"),
            Self::Text(text) => write!(f, "\"{text}\""),
            Self::TextAt { text, offset } => write!(f, "\"{text}\"[{offset}]"),
            Self::Number(constant) => write!(f, "{constant}"),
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
            Self::UnsignedMultiply => "u*",
            Self::UnsignedDivide => "u/",
            Self::Remainder => "%",
            Self::UnsignedRemainder => "u%",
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
            Self::Register(register) => write!(f, "{register}"),
            Self::Role(role, None) => write!(f, "{role}"),
            Self::Role(role, Some(width)) => write!(f, "{role}.{}", width.bits()),
            Self::Stack(place) => write!(f, "{place}"),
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
            Self::Choose { test, then, otherwise } => write!(f, "{test} ? {then} : {otherwise}"),
            Self::Flags(field, cond) => write!(f, "{field}.{cond:?}"),
            Self::Apply(callee, arguments) => {
                write!(f, "{callee}(")?;
                list(f, arguments)?;
                f.write_str(")")
            }
            Self::Group(value) => write!(f, "({value})"),
            Self::Immediate(value) => write!(f, "#{value}"),
            Self::AtWidth { value, .. } => write!(f, "{value}"),
            Self::Float(bits) => write!(f, "{:?}", f64::from_bits(*bits)),
            Self::Pair { high, low } => write!(f, "{high}:{low}"),
            Self::Lane { vector, lane } => write!(f, "{vector}[{lane}]"),
            Self::Aligned { address, bits } => write!(f, "{address}:{bits}"),
            Self::Object(symbol) => write!(f, "{symbol}"),
            Self::LoadList(address) => write!(f, "load [{address}]"),
            Self::SizedMemory { width, address } => {
                let size = match width {
                    Width::Bits8 => "byte",
                    Width::Bits16 => "word",
                    Width::Bits32 => "dword",
                    Width::Bits64 => "qword",
                    Width::Bits128 => "xmmword",
                };
                write!(f, "{size} ptr [{address}]")
            }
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
            Self::ReturnIf(cond) => write!(f, "if ({cond}) return"),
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
    fn a_field_of_the_flags_reads_back_from_its_name() {
        for number in 0..8 {
            let field = FlagsField::new(number).expect("eight fields");
            assert_eq!(FlagsField::named(&field.to_string()), Some(field));
            assert_eq!(field.index(), usize::from(number));
        }
        assert_eq!(FlagsField::FIRST.to_string(), "flags");
        assert_eq!(FlagsField::new(8), None);
        for name in ["cr0", "cr8", "cr", "crx", "r2", "flag"] {
            assert_eq!(FlagsField::named(name), None, "{name}");
        }
        let cond = Expr::Flags(FlagsField::new(2).expect("a field"), Cond::Equal);
        assert_eq!(cond.to_string(), "cr2.Equal");
    }

    #[test]
    fn a_place_on_the_stack_reads_back_from_its_name() {
        for (name, place) in [
            ("var_8", StackPlace::At(-8)),
            ("arg_10", StackPlace::At(0x10)),
            ("arg_0", StackPlace::At(0)),
            ("arg3", StackPlace::Argument(3)),
        ] {
            assert_eq!(StackPlace::named(name), Some(place), "{name}");
            assert_eq!(place.to_string(), name);
            assert_eq!(place.value().to_string(), name, "as a value");
        }
        for name in ["var_", "var_x", "var_+8", "arg_-8", "arg0", "ret", "x8", "var_8 ", "arg"] {
            assert_eq!(StackPlace::named(name), None, "{name}");
        }
    }

    #[test]
    fn a_role_reads_back_from_its_name_and_shows_its_width() {
        for role in [Role::Argument(1), Role::Argument(12), Role::Result] {
            assert_eq!(Role::named(&role.to_string()), Some(role));
        }
        for name in ["arg0", "arg", "arg01", "arg_8", "argc", "return"] {
            assert_eq!(Role::named(name), None, "{name}");
        }
        let low = Expr::Role(Role::Argument(2), Some(Width::Bits32));
        assert_eq!(low.to_string(), "arg2.32");
        assert_eq!(Expr::Role(Role::Result, None).to_string(), "ret");
    }

    #[test]
    fn a_leaf_is_a_name_where_it_is_one_word_or_a_list() {
        for name in ["x0", "v0.8b", "{d16, d17}", "cr0.eq", "_tmp"] {
            assert_eq!(Expr::leaf(name), Expr::Name(name.to_string()), "{name}");
        }
        for text in ["", "r1!", "d0[01]", "[r0:064]", "0x10", "load.32", "flags.Equal", "{a}{b}"] {
            assert_eq!(Expr::leaf(text), Expr::Raw(text.to_string()), "{text}");
        }
    }

    #[test]
    fn a_leaf_reads_a_lane_and_an_aligned_address_and_prints_as_read() {
        let name = |text: &str| Box::new(Expr::Name(text.to_string()));
        let cases = [
            ("d0[1]", Expr::Lane { vector: name("d0"), lane: 1 }),
            ("v0.b[7]", Expr::Lane { vector: name("v0.b"), lane: 7 }),
            ("{v2.s}[1]", Expr::Lane { vector: name("{v2.s}"), lane: 1 }),
            ("[r3:64]", Expr::Memory(Box::new(Expr::Aligned { address: name("r3"), bits: 64 }))),
        ];
        for (text, tree) in cases {
            assert_eq!(Expr::leaf(text), tree, "{text}");
            assert_eq!(tree.to_string(), text);
        }
    }

    #[test]
    fn a_float_is_a_tree_where_it_prints_as_the_code_does() {
        for text in ["1.0", "0.0", "-2.5", "0.1"] {
            let tree = Expr::float(text);
            assert!(matches!(tree, Expr::Float(_)), "{text}");
            assert_eq!(tree.to_string(), text);
        }
        for text in ["1", "1.00", "nan", ""] {
            assert_eq!(Expr::float(text), Expr::Raw(text.to_string()), "{text}");
        }
    }

    #[test]
    fn a_bit_of_the_condition_register_names_its_field_and_bit() {
        for name in ["cr0.lt", "cr0.so", "cr5.gt", "cr7.eq"] {
            let cond = SelectCond::bit_named(name).expect(name);
            assert_eq!(cond.to_string(), name);
        }
        assert_eq!(SelectCond::bit_named("cr5.gt"), Some(SelectCond::Bit(21)));
        for name in ["cr8.lt", "cr0.ne", "cr.lt", "r0.lt", "cr0lt"] {
            assert_eq!(SelectCond::bit_named(name), None, "{name}");
        }
    }

    #[test]
    fn the_new_forms_print_as_the_views_show_them() {
        let name = |text: &str| Box::new(Expr::Name(text.to_string()));
        let pair = Expr::Pair { high: name("r1"), low: name("r0") };
        assert_eq!(pair.to_string(), "r1:r0");
        assert_eq!(Place::Part(pair).to_string(), "r1:r0");
        let product = Expr::Binary(BinaryOp::UnsignedMultiply, name("v0"), name("v1"));
        assert_eq!(product.to_string(), "v0 u* v1");
        let quotient = Expr::Binary(BinaryOp::UnsignedDivide, name("v0"), name("v1"));
        assert_eq!(quotient.to_string(), "v0 u/ v1");
        let remainder = Expr::Binary(BinaryOp::Remainder, name("v0"), name("v1"));
        assert_eq!(remainder.to_string(), "v0 % v1");
        let text = Expr::Object(Symbol::TextAt { text: "local".to_string(), offset: 4 });
        let load = Expr::Load {
            width: Width::Bits16,
            signed: Signedness::Unsigned,
            address: Box::new(text),
        };
        assert_eq!(load.to_string(), "load.16 [\"local\"[4]]");
        assert_eq!(Expr::LoadList(name("x2")).to_string(), "load [x2]");
        let string = Expr::SizedMemory { width: Width::Bits32, address: name("esi") };
        assert_eq!(string.to_string(), "dword ptr [esi]");
        assert_eq!(Expr::AddressOf(Symbol::Number(Constant::hex(0x58))).to_string(), "&0x58");
        for tree in [pair_of_raw(), lane_of_raw()] {
            assert_eq!(tree.raw_parts(), 1, "{tree}");
        }
    }

    fn pair_of_raw() -> Expr {
        Expr::Pair {
            high: Box::new(Expr::Raw("a".to_string())),
            low: Box::new(Expr::Const(Constant::hex(1))),
        }
    }

    fn lane_of_raw() -> Expr {
        Expr::Lane { vector: Box::new(Expr::Raw("x".to_string())), lane: 0 }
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
