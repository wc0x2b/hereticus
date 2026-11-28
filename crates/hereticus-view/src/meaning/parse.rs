//! Read the text of an IL or a high-IL statement as a tree.
//!
//! Both views spell a statement in one syntax, as `x1 = load.64 [arg1 +
//! 0x10]` and `if (ret == 0) goto $+0x28`, so one parser reads both. A
//! statement that this parser cannot read becomes [`Line::Unknown`], and
//! the evaluator stops where it meets one.

use hereticus_il::Width;

/// A value that a statement computes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// A constant, with a negative one in two's complement.
    Const(u64),
    /// A register, a role as `arg1` or `ret`, or a place as `var_8`.
    Name(String),
    /// The address of a symbol, as `&"usage"`, `&page` or `&var_8`.
    AddressOf(Symbol),
    /// The slot of the global offset table for a symbol, as `@malloc`.
    Slot(String),
    /// A branch target by its distance from the statement, as `$+0x28`.
    Relative(i64),
    /// A load from memory.
    Load {
        /// The width of the value.
        width: Width,
        /// How the value fills a register wider than it.
        signed: Signedness,
        /// The address.
        address: Box<Expr>,
    },
    /// An operation on one value.
    Unary(UnaryOp, Box<Expr>),
    /// An operation on two values.
    Binary(BinaryOp, Box<Expr>, Box<Expr>),
    /// A register widened, then shifted left, as `(w1 uxtw 4)`.
    Extend {
        /// The value widened.
        value: Box<Expr>,
        /// How it widens.
        from: Width,
        /// Whether it widens with copies of its top bit.
        signed: Signedness,
        /// How far left it then shifts.
        shift: u32,
    },
    /// The value of one of two expressions, by a condition on the flags,
    /// as `ne ? 1 : 0`.
    Select {
        /// The condition.
        cond: FlagCond,
        /// The value where the condition holds.
        then: Box<Expr>,
        /// The value where it does not.
        otherwise: Box<Expr>,
    },
    /// A condition on the flags, as `flags.Equal`, used as a value.
    Flags(FlagCond),
    /// A memory operand that names no width, as the target of the x86
    /// `call [rax + 0x70]`: a pointer there.
    Memory(Box<Expr>),
    /// A function applied to arguments: an operation the IL spells as a
    /// function, as `sxtw(w1)`, or a call in the high IL, as `strlen(x0)`.
    Apply(Box<Expr>, Vec<Expr>),
}

/// The symbol that an address names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Symbol {
    /// A function or an object, by its name, or a place on the stack.
    Named(String),
    /// A text, by its contents.
    Text(String),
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
    /// `/`. The IL shows a signed and an unsigned divide the same way.
    Divide,
    /// `&`.
    And,
    /// `|`.
    Or,
    /// `^`.
    Xor,
    /// `<<` and `lsl`.
    ShiftLeft,
    /// `u>>` and `lsr`.
    ShiftRight,
    /// `>>` and `asr`.
    ShiftRightArithmetic,
    /// `ror`.
    RotateRight,
    /// A comparison, which gives 1 where it holds, else 0.
    Compare(Relation),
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
    /// The condition that a short name, as `ne`, names.
    fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "eq" => Self::Equal,
            "ne" => Self::NotEqual,
            "hs" | "cs" => Self::CarrySet,
            "lo" | "cc" => Self::CarryClear,
            "mi" => Self::Negative,
            "pl" => Self::NotNegative,
            "vs" => Self::Overflow,
            "vc" => Self::NoOverflow,
            "hi" => Self::UnsignedGreater,
            "ls" => Self::UnsignedLessOrEqual,
            "ge" => Self::SignedGreaterOrEqual,
            "lt" => Self::SignedLess,
            "gt" => Self::SignedGreater,
            "le" => Self::SignedLessOrEqual,
            "al" => Self::Always,
            _ => return None,
        })
    }

    /// The condition that a name after `flags.`, as `NotEqual`, names: the
    /// name of a [`hereticus_il::Cond`].
    fn from_cond_name(name: &str) -> Option<Self> {
        Some(match name {
            "Equal" | "BitsClear" => Self::Equal,
            "NotEqual" | "BitsSet" => Self::NotEqual,
            "UnsignedGreaterOrEqual" => Self::CarrySet,
            "UnsignedLess" => Self::CarryClear,
            "Negative" => Self::Negative,
            "NotNegative" => Self::NotNegative,
            "Overflow" => Self::Overflow,
            "NoOverflow" => Self::NoOverflow,
            "UnsignedGreater" => Self::UnsignedGreater,
            "UnsignedLessOrEqual" => Self::UnsignedLessOrEqual,
            "SignedGreaterOrEqual" => Self::SignedGreaterOrEqual,
            "SignedLess" => Self::SignedLess,
            "SignedGreater" => Self::SignedGreater,
            "SignedLessOrEqual" => Self::SignedLessOrEqual,
            "Always" => Self::Always,
            _ => return None,
        })
    }
}

/// Where a statement writes a value: a register, as `x1` or `w0`, the
/// flags, or a place on the stack, as `var_8`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// The place, by its name.
    Name(String),
}

/// One statement of a line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// `a, b = value`. A load gives one value for each place, from
    /// addresses one width apart, as `x3, x1 = load.64 [x0 + 0x10]` does.
    Assign(Vec<Place>, Expr),
    /// `store.64 [a] = x1, x2`: one value for each width from the address.
    Store {
        /// The width of each value.
        width: Width,
        /// The first address.
        address: Expr,
        /// The values, in the order of their addresses.
        values: Vec<Expr>,
    },
    /// A call as a statement, as `strlen(x0)` of the high IL, which gives
    /// its result to `ret` where `result` says so.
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
    Branch(Expr, Expr),
    /// `return`.
    Return,
    /// The x86 `push`: the stack pointer moves down one pointer, and the
    /// value goes there.
    Push(Expr),
    /// The x86 `pop`: the place takes the value at the stack pointer, which
    /// moves up one pointer.
    Pop(String),
    /// The PowerPC `bcl 20, 31, $+4`, which reads the address of the next
    /// instruction into `lr`.
    LinkNext,
    /// A write of the flags that the view does not say, as the PowerPC
    /// `mtcrf`: no later read of them can be checked.
    ForgetFlags,
}

/// Whether a call of the high IL names its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallResult {
    /// As `ret = f(x)`.
    Named,
    /// As `f(x)`.
    Unnamed,
}

/// One line of a view: the statements it holds, run in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// A line read as statements.
    Steps(Vec<Step>),
    /// A line that this parser cannot read, as a raw instruction.
    Unknown,
}

/// Read one line of the IL or the high IL.
pub fn line(text: &str) -> Line {
    if let Some(steps) = raw(text) {
        return Line::Steps(steps);
    }
    let Some(tokens) = tokens(text) else { return Line::Unknown };
    let mut parser = Parser { tokens: &tokens, at: 0 };
    let mut steps = Vec::new();
    loop {
        let Some(step) = parser.step() else { return Line::Unknown };
        steps.push(step);
        match parser.next() {
            None => return Line::Steps(steps),
            Some(Token::Semicolon) => {}
            Some(_) => return Line::Unknown,
        }
    }
}

/// The steps of an instruction that the IL does not lift, and so shows as
/// the decoder prints it, where its effect is plain.
fn raw(text: &str) -> Option<Vec<Step>> {
    let (name, operands) = text.split_once(' ').unwrap_or((text, ""));
    let register = |text: &str| {
        let ok = !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric());
        ok.then(|| text.to_string())
    };
    let relative = |text: &str| match tokens(text)?.as_slice() {
        [Token::Word(dollar), Token::Punct(sign), Token::Number(distance)] if dollar == "$" => {
            let distance = i64::try_from(*distance).ok()?;
            match *sign {
                "+" => Some(Expr::Relative(distance)),
                "-" => Some(Expr::Relative(-distance)),
                _ => None,
            }
        }
        _ => None,
    };
    let ctr = || Expr::Name("ctr".to_string());
    Some(match (name, operands) {
        // Marks for indirect branches, and the clear of the bit of the
        // condition register that says a call passes floating point values
        // in registers, change nothing the check reads.
        ("endbr64" | "endbr32" | "nop", "") => Vec::new(),
        ("crclr", _) => Vec::new(),
        ("push", value) => {
            let value = match number(value) {
                Some(constant) => Expr::Const(constant),
                None => Expr::Name(register(value)?),
            };
            vec![Step::Push(value)]
        }
        ("pop", place) => vec![Step::Pop(register(place)?)],
        ("bcl", "20, 31, $+0x4") => vec![Step::LinkNext],
        ("bctrl", "") => vec![Step::CallRegisters(ctr())],
        ("bctr", "") => vec![Step::Goto(ctr())],
        ("bdnz", target) => vec![
            Step::Assign(
                vec![Place::Name("ctr".to_string())],
                Expr::Binary(BinaryOp::Subtract, Box::new(ctr()), Box::new(Expr::Const(1))),
            ),
            Step::Branch(
                Expr::Binary(
                    BinaryOp::Compare(Relation::NotEqual),
                    Box::new(ctr()),
                    Box::new(Expr::Const(0)),
                ),
                relative(target)?,
            ),
        ],
        ("mtcrf" | "mtocrf", _) => vec![Step::ForgetFlags],
        // The sign extensions of `eax` and `ax`, and the spread of the sign
        // of the accumulator into `edx` or `rdx`.
        ("cdqe", "") => vec![assign("rax", apply("movsxd", "eax"))],
        ("cwde", "") => vec![assign("eax", apply("movsx", "ax"))],
        ("cdq", "") => vec![assign("edx", sign_spread("eax", 31))],
        ("cqo", "") => vec![assign("rdx", sign_spread("rax", 63))],
        (set, place) if let Some(cond) = set.strip_prefix("set").and_then(x86_condition) => {
            vec![Step::Assign(vec![Place::Name(register(place)?)], Expr::Flags(cond))]
        }
        // The condition register as a word, which a function saves and gives
        // back, and which no fold reads: zero in both views.
        ("mfcr" | "mfocrf", operands) => {
            let place = operands.split(',').next()?.trim();
            vec![Step::Assign(vec![Place::Name(register(place)?)], Expr::Const(0))]
        }
        _ => return None,
    })
}

/// `place = value`, of one place.
fn assign(place: &str, value: Expr) -> Step {
    Step::Assign(vec![Place::Name(place.to_string())], value)
}

/// `name(register)`.
fn apply(name: &str, register: &str) -> Expr {
    Expr::Apply(Box::new(Expr::Name(name.to_string())), vec![Expr::Name(register.to_string())])
}

/// `register >> top`: all ones where `register` is negative, else zero.
fn sign_spread(register: &str, top: u64) -> Expr {
    Expr::Binary(
        BinaryOp::ShiftRightArithmetic,
        Box::new(Expr::Name(register.to_string())),
        Box::new(Expr::Const(top)),
    )
}

/// The condition that an x86 suffix names, as `le` of `setle`. A borrow of
/// x86 is no carry of AArch64, so `b` is [`FlagCond::CarryClear`].
fn x86_condition(suffix: &str) -> Option<FlagCond> {
    Some(match suffix {
        "e" | "z" => FlagCond::Equal,
        "ne" | "nz" => FlagCond::NotEqual,
        "b" | "c" | "nae" => FlagCond::CarryClear,
        "ae" | "nb" | "nc" => FlagCond::CarrySet,
        "be" | "na" => FlagCond::UnsignedLessOrEqual,
        "a" | "nbe" => FlagCond::UnsignedGreater,
        "l" | "nge" => FlagCond::SignedLess,
        "ge" | "nl" => FlagCond::SignedGreaterOrEqual,
        "le" | "ng" => FlagCond::SignedLessOrEqual,
        "g" | "nle" => FlagCond::SignedGreater,
        "s" => FlagCond::Negative,
        "ns" => FlagCond::NotNegative,
        "o" => FlagCond::Overflow,
        "no" => FlagCond::NoOverflow,
        _ => return None,
    })
}

/// A word of a line.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Number(u64),
    Word(String),
    Text(String),
    Punct(&'static str),
    Semicolon,
}

/// The marks that join or split values, longest first so that `<=` reads
/// as one mark before `<` does.
const PUNCTS: [&str; 30] = [
    "u>>", "u<=", "u>=", "==", "!=", "<=", ">=", "<<", ">>", "u<", "u>", "<", ">", "+", "-", "*",
    "/", "&", "|", "^", "~", "!", "?", ":", "(", ")", "[", "]", ",", "=",
];

/// The words of `text`, or `None` where it holds a character that no
/// statement uses.
fn tokens(text: &str) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        if first.is_whitespace() {
            rest = &rest[first.len_utf8()..];
            continue;
        }
        if first == ';' {
            tokens.push(Token::Semicolon);
            rest = &rest[1..];
            continue;
        }
        if first == '"' {
            let (text, after) = quoted(rest)?;
            tokens.push(Token::Text(text));
            rest = after;
            continue;
        }
        if first.is_ascii_digit() {
            let end = rest.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(rest.len());
            tokens.push(Token::Number(number(&rest[..end])?));
            rest = &rest[end..];
            continue;
        }
        // A mark before a word: `u<` would read as the word `u` else.
        if let Some(punct) = PUNCTS.iter().find(|punct| rest.starts_with(**punct)) {
            tokens.push(Token::Punct(punct));
            rest = &rest[punct.len()..];
            continue;
        }
        let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '$');
        if is_word(first) {
            let end = rest.find(|c: char| !is_word(c)).unwrap_or(rest.len());
            tokens.push(Token::Word(rest[..end].to_string()));
            rest = &rest[end..];
            continue;
        }
        return None;
    }
    Some(tokens)
}

/// The text a quote at the start of `rest` holds, and what follows it.
fn quoted(rest: &str) -> Option<(String, &str)> {
    let mut text = String::new();
    let mut chars = rest.char_indices().skip(1);
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Some((text, &rest[at + 1..])),
            '\\' => text.push(chars.next()?.1),
            _ => text.push(c),
        }
    }
    None
}

/// A number in hex, as `0x28`, or in decimal.
fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// The width a suffix as `.64` names.
fn width_named(suffix: &str) -> Option<Width> {
    Some(match suffix {
        "8" => Width::Bits8,
        "16" => Width::Bits16,
        "32" => Width::Bits32,
        "64" => Width::Bits64,
        "128" => Width::Bits128,
        _ => return None,
    })
}

/// The widening an operand modifier as `uxtw` names.
fn extension_named(name: &str) -> Option<(Width, Signedness)> {
    let signed = match name.as_bytes().first()? {
        b'u' => Signedness::Unsigned,
        b's' => Signedness::Signed,
        _ => return None,
    };
    let from = match name.get(1..)? {
        "xtb" => Width::Bits8,
        "xth" => Width::Bits16,
        "xtw" => Width::Bits32,
        "xtx" => Width::Bits64,
        _ => return None,
    };
    Some((from, signed))
}

/// A recursive descent over the tokens of one line.
struct Parser<'t> {
    tokens: &'t [Token],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn peek_at(&self, ahead: usize) -> Option<&Token> {
        self.tokens.get(self.at + ahead)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.at).cloned();
        self.at += 1;
        token
    }

    /// Take `punct` where it comes next.
    fn eat(&mut self, punct: &str) -> bool {
        let found = matches!(self.peek(), Some(Token::Punct(p)) if *p == punct);
        if found {
            self.at += 1;
        }
        found
    }

    fn expect(&mut self, punct: &str) -> Option<()> {
        self.eat(punct).then_some(())
    }

    /// Take the word `word` where it comes next.
    fn eat_word(&mut self, word: &str) -> bool {
        let found = matches!(self.peek(), Some(Token::Word(w)) if w == word);
        if found {
            self.at += 1;
        }
        found
    }

    /// Whether a statement ends here, at the end of the line or at `;`.
    fn at_end(&self) -> bool {
        matches!(self.peek(), None | Some(Token::Semicolon))
    }

    fn step(&mut self) -> Option<Step> {
        if self.eat_word("return") {
            return Some(Step::Return);
        }
        if self.eat_word("goto") {
            return Some(Step::Goto(self.expr()?));
        }
        if self.eat_word("call") {
            return Some(Step::CallRegisters(self.expr()?));
        }
        if self.eat_word("if") {
            self.expect("(")?;
            let cond = self.expr()?;
            self.expect(")")?;
            if !self.eat_word("goto") {
                return None;
            }
            return Some(Step::Branch(cond, self.expr()?));
        }
        if let Some(Token::Word(word)) = self.peek()
            && let Some(width) = word.strip_prefix("store.").and_then(width_named)
        {
            self.at += 1;
            let address = self.place_address()?;
            self.expect("=")?;
            let values = self.list()?;
            return Some(Step::Store { width, address, values });
        }
        // `a, b = value` names the places first. A line that names no
        // place is a call of the high IL.
        let start = self.at;
        if let Some(places) = self.places()
            && self.eat("=")
        {
            let value = self.expr()?;
            let names_ret = matches!(places.as_slice(), [Place::Name(name)] if name == "ret");
            if names_ret && let Expr::Apply(callee, arguments) = value {
                return Some(Step::Call { callee: *callee, arguments, result: CallResult::Named });
            }
            return Some(Step::Assign(places, value));
        }
        self.at = start;
        match self.expr()? {
            Expr::Apply(callee, arguments) => {
                Some(Step::Call { callee: *callee, arguments, result: CallResult::Unnamed })
            }
            _ => None,
        }
    }

    /// The address of a store: `[a]`, or a place on the stack as `var_8`.
    fn place_address(&mut self) -> Option<Expr> {
        if self.eat("[") {
            let address = self.expr()?;
            self.expect("]")?;
            return Some(address);
        }
        match self.next()? {
            Token::Word(name) if is_stack_place(&name) => {
                Some(Expr::AddressOf(Symbol::Named(name)))
            }
            _ => None,
        }
    }

    /// The places before `=`: words, apart by commas.
    fn places(&mut self) -> Option<Vec<Place>> {
        let mut places = Vec::new();
        loop {
            match self.next()? {
                Token::Word(name) => places.push(Place::Name(name)),
                _ => return None,
            }
            if !self.eat(",") {
                return Some(places);
            }
        }
    }

    /// Values apart by commas, up to the end of the statement.
    fn list(&mut self) -> Option<Vec<Expr>> {
        let mut values = vec![self.expr()?];
        while self.eat(",") {
            values.push(self.expr()?);
        }
        self.at_end().then_some(values)
    }

    fn expr(&mut self) -> Option<Expr> {
        // A select starts with a condition code and a `?`.
        if let (Some(Token::Word(code)), Some(Token::Punct("?"))) = (self.peek(), self.peek_at(1)) {
            let cond = FlagCond::from_code(code)?;
            self.at += 2;
            let then = self.expr()?;
            self.expect(":")?;
            let otherwise = self.expr()?;
            return Some(Expr::Select {
                cond,
                then: Box::new(then),
                otherwise: Box::new(otherwise),
            });
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Option<Expr> {
        let left = self.bit_or()?;
        let relation = match self.peek() {
            Some(Token::Punct(punct)) => match *punct {
                "==" => Relation::Equal,
                "!=" => Relation::NotEqual,
                "<" => Relation::Less,
                "<=" => Relation::LessOrEqual,
                ">" => Relation::Greater,
                ">=" => Relation::GreaterOrEqual,
                "u<" => Relation::UnsignedLess,
                "u<=" => Relation::UnsignedLessOrEqual,
                "u>" => Relation::UnsignedGreater,
                "u>=" => Relation::UnsignedGreaterOrEqual,
                _ => return Some(left),
            },
            _ => return Some(left),
        };
        self.at += 1;
        let right = self.bit_or()?;
        Some(Expr::Binary(BinaryOp::Compare(relation), Box::new(left), Box::new(right)))
    }

    /// A chain of one level of operators, which group from the left.
    fn chain(
        &mut self,
        operand: fn(&mut Self) -> Option<Expr>,
        operator: fn(&Token) -> Option<BinaryOp>,
    ) -> Option<Expr> {
        let mut left = operand(self)?;
        while let Some(op) = self.peek().and_then(operator) {
            self.at += 1;
            let right = operand(self)?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn bit_or(&mut self) -> Option<Expr> {
        self.chain(Self::bit_xor, |token| (*token == Token::Punct("|")).then_some(BinaryOp::Or))
    }

    fn bit_xor(&mut self) -> Option<Expr> {
        self.chain(Self::bit_and, |token| (*token == Token::Punct("^")).then_some(BinaryOp::Xor))
    }

    fn bit_and(&mut self) -> Option<Expr> {
        self.chain(Self::shift, |token| (*token == Token::Punct("&")).then_some(BinaryOp::And))
    }

    fn shift(&mut self) -> Option<Expr> {
        let mut left = self.sum()?;
        loop {
            let op = match self.peek() {
                Some(Token::Punct("<<")) => BinaryOp::ShiftLeft,
                Some(Token::Punct("u>>")) => BinaryOp::ShiftRight,
                Some(Token::Punct(">>")) => BinaryOp::ShiftRightArithmetic,
                Some(Token::Word(word)) => match word.as_str() {
                    "lsl" => BinaryOp::ShiftLeft,
                    "lsr" => BinaryOp::ShiftRight,
                    "asr" => BinaryOp::ShiftRightArithmetic,
                    "ror" => BinaryOp::RotateRight,
                    modifier => {
                        let Some((from, signed)) = extension_named(modifier) else {
                            return Some(left);
                        };
                        self.at += 1;
                        let shift = match self.peek() {
                            Some(Token::Number(amount)) => {
                                let amount = u32::try_from(*amount).ok()?;
                                self.at += 1;
                                amount
                            }
                            _ => 0,
                        };
                        left = Expr::Extend { value: Box::new(left), from, signed, shift };
                        continue;
                    }
                },
                _ => return Some(left),
            };
            self.at += 1;
            let right = self.sum()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
    }

    fn sum(&mut self) -> Option<Expr> {
        self.chain(Self::product, |token| match token {
            Token::Punct("+") => Some(BinaryOp::Add),
            Token::Punct("-") => Some(BinaryOp::Subtract),
            _ => None,
        })
    }

    fn product(&mut self) -> Option<Expr> {
        self.chain(Self::unary, |token| match token {
            Token::Punct("*") => Some(BinaryOp::Multiply),
            Token::Punct("/") => Some(BinaryOp::Divide),
            _ => None,
        })
    }

    fn unary(&mut self) -> Option<Expr> {
        let op = match self.peek() {
            Some(Token::Punct("-")) => UnaryOp::Negate,
            Some(Token::Punct("~")) => UnaryOp::Not,
            Some(Token::Punct("!")) => UnaryOp::LogicalNot,
            Some(Token::Punct("&")) => {
                self.at += 1;
                // `&[esi]`, which the x86 `lea esi, [esi]` shows, is the
                // address it names.
                if self.eat("[") {
                    let address = self.expr()?;
                    self.expect("]")?;
                    return Some(address);
                }
                return match self.next()? {
                    Token::Word(name) => Some(Expr::AddressOf(Symbol::Named(name))),
                    Token::Text(text) => Some(Expr::AddressOf(Symbol::Text(text))),
                    _ => None,
                };
            }
            _ => return self.applied(),
        };
        self.at += 1;
        Some(Expr::Unary(op, Box::new(self.unary()?)))
    }

    /// A primary value, applied to arguments where a `(` follows it.
    fn applied(&mut self) -> Option<Expr> {
        let mut value = self.primary()?;
        while self.eat("(") {
            let mut arguments = Vec::new();
            if !self.eat(")") {
                arguments.push(self.expr()?);
                while self.eat(",") {
                    arguments.push(self.expr()?);
                }
                self.expect(")")?;
            }
            value = Expr::Apply(Box::new(value), arguments);
        }
        Some(value)
    }

    fn primary(&mut self) -> Option<Expr> {
        match self.next()? {
            Token::Number(value) => Some(Expr::Const(value)),
            Token::Punct("(") => {
                let value = self.expr()?;
                self.expect(")")?;
                Some(value)
            }
            Token::Word(word) => self.word(word),
            Token::Punct("[") => {
                let address = self.expr()?;
                self.expect("]")?;
                Some(Expr::Memory(Box::new(address)))
            }
            _ => None,
        }
    }

    fn word(&mut self, word: String) -> Option<Expr> {
        if let Some(rest) = word.strip_prefix('@') {
            return Some(match number(rest) {
                Some(value) => Expr::Const(value),
                None => Expr::Slot(rest.to_string()),
            });
        }
        if word == "$" {
            let negative = match self.next()? {
                Token::Punct("+") => false,
                Token::Punct("-") => true,
                _ => return None,
            };
            let Token::Number(distance) = self.next()? else { return None };
            let distance = i64::try_from(distance).ok()?;
            return Some(Expr::Relative(if negative { -distance } else { distance }));
        }
        if let Some(name) = word.strip_prefix("flags.") {
            return FlagCond::from_cond_name(name).map(Expr::Flags);
        }
        let load = word
            .strip_prefix("load.")
            .map(|width| (Signedness::Unsigned, width))
            .or_else(|| word.strip_prefix("sload.").map(|width| (Signedness::Signed, width)));
        if let Some((signed, width)) = load {
            let width = width_named(width)?;
            self.expect("[")?;
            let address = self.expr()?;
            self.expect("]")?;
            return Some(Expr::Load { width, signed, address: Box::new(address) });
        }
        Some(Expr::Name(word))
    }
}

/// Whether `name` is a place on the stack, as `var_8` or `arg_10`.
pub fn is_stack_place(name: &str) -> bool {
    let offset = name.strip_prefix("var_").or_else(|| name.strip_prefix("arg_"));
    offset.is_some_and(|hex| !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Expr {
        Expr::Name(text.to_string())
    }

    fn boxed(expr: Expr) -> Box<Expr> {
        Box::new(expr)
    }

    #[test]
    fn a_load_pair_names_two_places() {
        let load = Expr::Load {
            width: Width::Bits64,
            signed: Signedness::Unsigned,
            address: boxed(Expr::Binary(
                BinaryOp::Add,
                boxed(name("arg1")),
                boxed(Expr::Const(0x10)),
            )),
        };
        assert_eq!(
            line("x3, x1 = load.64 [arg1 + 0x10]"),
            Line::Steps(vec![Step::Assign(
                vec![Place::Name("x3".into()), Place::Name("x1".into())],
                load
            )])
        );
    }

    #[test]
    fn a_call_of_the_high_il_names_its_result() {
        let Line::Steps(steps) = line("ret = x3(load.64 [arg1 + 0x20], x1, &var_8)") else {
            panic!("the call reads")
        };
        let [Step::Call { callee, arguments, result: CallResult::Named }] = steps.as_slice() else {
            panic!("one call: {steps:?}")
        };
        assert_eq!(*callee, name("x3"));
        assert_eq!(arguments.len(), 3);
        assert_eq!(arguments[2], Expr::AddressOf(Symbol::Named("var_8".into())));
    }

    #[test]
    fn a_call_without_its_result_is_a_statement() {
        assert!(matches!(
            line("luaX_next(arg1)").clone(),
            Line::Steps(steps) if matches!(steps.as_slice(), [Step::Call { result: CallResult::Unnamed, .. }])
        ));
    }

    #[test]
    fn a_branch_reads_its_condition_and_target() {
        assert_eq!(
            line("if ((load.32 [arg1 + 0x28]) != 0) goto $+0x40"),
            Line::Steps(vec![Step::Branch(
                Expr::Binary(
                    BinaryOp::Compare(Relation::NotEqual),
                    boxed(Expr::Load {
                        width: Width::Bits32,
                        signed: Signedness::Unsigned,
                        address: boxed(Expr::Binary(
                            BinaryOp::Add,
                            boxed(name("arg1")),
                            boxed(Expr::Const(0x28))
                        )),
                    }),
                    boxed(Expr::Const(0))
                ),
                Expr::Relative(0x40)
            )])
        );
        assert_eq!(
            line("if (w19 u<= 0xf) goto $-0x1c"),
            Line::Steps(vec![Step::Branch(
                Expr::Binary(
                    BinaryOp::Compare(Relation::UnsignedLessOrEqual),
                    boxed(name("w19")),
                    boxed(Expr::Const(0xf))
                ),
                Expr::Relative(-0x1c)
            )])
        );
    }

    #[test]
    fn two_statements_apart_by_a_semicolon_run_in_order() {
        let Line::Steps(steps) = line("x29, x30 = load.64 [sp]; sp = sp + 0x30") else {
            panic!("the line reads")
        };
        assert_eq!(steps.len(), 2);
        assert_eq!(
            steps[1],
            Step::Assign(
                vec![Place::Name("sp".into())],
                Expr::Binary(BinaryOp::Add, boxed(name("sp")), boxed(Expr::Const(0x30)))
            )
        );
    }

    #[test]
    fn a_store_pair_names_two_values() {
        let Line::Steps(steps) = line("store.64 [arg1] = (x1 - 1), (ret + 1)") else {
            panic!("the store reads")
        };
        assert!(
            matches!(&steps[..], [Step::Store { width: Width::Bits64, values, .. }] if values.len() == 2)
        );
        assert!(matches!(
            &line("store.128 var_b0 = q0, q1"),
            Line::Steps(steps) if matches!(&steps[..], [Step::Store { address: Expr::AddressOf(_), .. }])
        ));
    }

    #[test]
    fn operators_bind_as_in_c() {
        let Line::Steps(steps) = line("x0 = x1 + x2 << 2 & 0xff") else { panic!("the line reads") };
        let Step::Assign(_, value) = &steps[0] else { panic!("an assignment") };
        let Expr::Binary(BinaryOp::And, shifted, _) = value else {
            panic!("& binds last: {value:?}")
        };
        assert!(matches!(**shifted, Expr::Binary(BinaryOp::ShiftLeft, _, _)));
    }

    #[test]
    fn an_extended_operand_widens_then_shifts() {
        let Line::Steps(steps) = line("x1 = x3 + (w1 uxtw 4)") else { panic!("the line reads") };
        let Step::Assign(_, Expr::Binary(BinaryOp::Add, _, extended)) = &steps[0] else {
            panic!("an add")
        };
        assert_eq!(
            **extended,
            Expr::Extend {
                value: boxed(name("w1")),
                from: Width::Bits32,
                signed: Signedness::Unsigned,
                shift: 4
            }
        );
    }

    #[test]
    fn a_select_reads_its_condition_code() {
        let Line::Steps(steps) = line("flags = ne ? compare(x19, x4) : nzcv(4)") else {
            panic!("the line reads")
        };
        assert!(matches!(
            &steps[0],
            Step::Assign(_, Expr::Select { cond: FlagCond::NotEqual, .. })
        ));
    }

    #[test]
    fn texts_and_addresses_read_as_symbols() {
        assert_eq!(
            line(r#"x1 = &"a \"quoted\" text""#),
            Line::Steps(vec![Step::Assign(
                vec![Place::Name("x1".into())],
                Expr::AddressOf(Symbol::Text("a \"quoted\" text".into()))
            )])
        );
        assert_eq!(
            line("x1 = @0x26380"),
            Line::Steps(vec![Step::Assign(vec![Place::Name("x1".into())], Expr::Const(0x26380))])
        );
    }

    #[test]
    fn a_raw_instruction_with_a_plain_effect_reads() {
        assert_eq!(line("endbr64"), Line::Steps(Vec::new()));
        assert_eq!(
            line("sete al"),
            Line::Steps(vec![Step::Assign(
                vec![Place::Name("al".into())],
                Expr::Flags(FlagCond::Equal)
            )])
        );
        assert!(matches!(&line("cdqe"), Line::Steps(steps) if steps.len() == 1));
        assert!(
            matches!(&line("call [rax + 0x70]"), Line::Steps(steps) if matches!(steps.as_slice(), [Step::CallRegisters(Expr::Memory(_))]))
        );
        assert_eq!(line("push esi"), Line::Steps(vec![Step::Push(name("esi"))]));
        assert_eq!(line("push 1"), Line::Steps(vec![Step::Push(Expr::Const(1))]));
        assert_eq!(line("pop rbx"), Line::Steps(vec![Step::Pop("rbx".into())]));
        assert_eq!(line("bcl 20, 31, $+0x4"), Line::Steps(vec![Step::LinkNext]));
        assert!(
            matches!(&line("bdnz $-0x24"), Line::Steps(steps) if matches!(steps.as_slice(), [Step::Assign(..), Step::Branch(_, Expr::Relative(-0x24))]))
        );
        assert_eq!(
            line("mfcr r12"),
            Line::Steps(vec![Step::Assign(vec![Place::Name("r12".into())], Expr::Const(0))])
        );
        assert_eq!(
            line("esi = &[esi]"),
            Line::Steps(vec![Step::Assign(vec![Place::Name("esi".into())], name("esi"))])
        );
        for text in ["push dword ptr [eax]", "pop", "bcl 20, 31, $+0x8", "bdnz x"] {
            assert_eq!(line(text), Line::Unknown, "{text}");
        }
    }

    #[test]
    fn a_line_that_is_no_statement_is_unknown() {
        for text in ["dmb ish", "fmov d0, x1", "x0 = ", "if (x0) goto", "x0 = (x1", "x0 = x1 ="] {
            assert_eq!(line(text), Line::Unknown, "{text}");
        }
    }

    #[test]
    fn any_text_reads_without_a_panic() {
        bolero::check!().for_each(|bytes: &[u8]| {
            if let Ok(text) = core::str::from_utf8(bytes) {
                let _ = line(text);
            }
        });
    }
}
