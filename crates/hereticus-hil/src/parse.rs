//! Read the text of an IL or a high-IL line as a [`Line`].
//!
//! Each view prints its lines as text, and the check of
//! `hereticus_view::meaning` reads them back with this parser. It is a
//! bridge: once each view is built as a tree, the check takes the tree, and
//! this parser goes (see `TODO.md`). Until then, it reads each choice of
//! spelling that the text makes, so that a parsed line prints as the text
//! it was read from.

use hereticus_il::Width;

use crate::tree::{
    BinaryOp, CallResult, ConditionCode, Constant, Expr, Line, Place, Radix, Relation, SelectCond,
    Shift, ShiftSpelling, Signedness, Statement, StoreTarget, Symbol, UnaryOp, cond_named,
};

/// Read one line of the IL or the high IL. A line that is no statement
/// this parser knows is [`Line::Raw`].
pub fn line(text: &str) -> Line {
    statements(text).map_or_else(|| Line::Raw(text.to_string()), Line::Statements)
}

/// Read one value, as the name of an operand, `[x1 + 0x10]`. `None` where
/// the text is no value, or holds more than one.
pub fn expr(text: &str) -> Option<Expr> {
    let tokens = tokens(text)?;
    let mut parser = Parser { tokens: &tokens, at: 0 };
    let value = parser.expr()?;
    parser.peek().is_none().then_some(value)
}

fn statements(text: &str) -> Option<Vec<Statement>> {
    let tokens = tokens(text)?;
    let mut parser = Parser { tokens: &tokens, at: 0 };
    let mut statements = Vec::new();
    loop {
        statements.push(parser.statement()?);
        match parser.next() {
            None => return Some(statements),
            Some(Token::Semicolon) => {}
            Some(_) => return None,
        }
    }
}

/// Whether a load or a store can name `name` as its place: a place on the
/// stack, as `var_8`, or an argument that the ABI passes on the stack, as
/// `arg3` of 32-bit x86.
fn is_place_name(name: &str) -> bool {
    let argument = name
        .strip_prefix("arg")
        .is_some_and(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()));
    is_stack_place(name) || argument
}

/// Whether `name` is a place on the stack, as `var_8` or `arg_10`.
pub fn is_stack_place(name: &str) -> bool {
    let offset = name.strip_prefix("var_").or_else(|| name.strip_prefix("arg_"));
    offset.is_some_and(|hex| !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()))
}

/// A word of a line, which borrows its text from the line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'t> {
    Number(Constant),
    Word(&'t str),
    /// The text between two quotes, with its escapes.
    Text(&'t str),
    Punct(&'static str),
    /// A `*` with no space before it, as in `4*esi`.
    Scale,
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
fn tokens(text: &str) -> Option<Vec<Token<'_>>> {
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
        // A list of registers, as the ARM `{d16, d17}`, is one place.
        if first == '{' {
            let end = rest.find('}')?;
            tokens.push(Token::Word(&rest[..=end]));
            rest = &rest[end + 1..];
            continue;
        }
        if first.is_ascii_digit() {
            let end = rest.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(rest.len());
            tokens.push(Token::Number(number(&rest[..end])?));
            rest = &rest[end..];
            continue;
        }
        let spaced = text[..text.len() - rest.len()].ends_with(char::is_whitespace);
        if first == '*' && !spaced {
            tokens.push(Token::Scale);
            rest = &rest[1..];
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
            tokens.push(Token::Word(&rest[..end]));
            rest = &rest[end..];
            continue;
        }
        return None;
    }
    Some(tokens)
}

/// The text that a quote at the start of `rest` holds, with its escapes,
/// and what follows it.
fn quoted(rest: &str) -> Option<(&str, &str)> {
    let mut chars = rest.char_indices().skip(1);
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Some((&rest[1..at], &rest[at + 1..])),
            '\\' => {
                chars.next()?;
            }
            _ => {}
        }
    }
    None
}

/// A number in hex, as `0x28`, or in decimal, where it prints as it is
/// spelled: `0x028` and `05` are no numbers the views print.
fn number(text: &str) -> Option<Constant> {
    let constant = match text.strip_prefix("0x") {
        Some(hex) => Constant::hex(u64::from_str_radix(hex, 16).ok()?),
        None => Constant::decimal(text.parse().ok()?),
    };
    (constant.to_string() == text).then_some(constant)
}

/// The width that a suffix as `64` of `.64` names.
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

/// The widening that an operand modifier as `uxtw` names.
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

/// The shift that the word of a shifted operand, as `lsl`, names.
fn shift_named(word: &str) -> Option<Shift> {
    Some(match word {
        "lsl" => Shift::Left,
        "lsr" => Shift::Right,
        "asr" => Shift::RightArithmetic,
        "ror" => Shift::RotateRight,
        _ => return None,
    })
}

fn boxed(expr: Expr) -> Box<Expr> {
    Box::new(expr)
}

/// A recursive descent over the tokens of one line.
struct Parser<'t> {
    tokens: &'t [Token<'t>],
    at: usize,
}

impl<'t> Parser<'t> {
    fn peek(&self) -> Option<&Token<'t>> {
        self.tokens.get(self.at)
    }

    fn peek_at(&self, ahead: usize) -> Option<&Token<'t>> {
        self.tokens.get(self.at + ahead)
    }

    fn next(&mut self) -> Option<Token<'t>> {
        let token = self.tokens.get(self.at).copied();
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
        let found = matches!(self.peek(), Some(Token::Word(w)) if *w == word);
        if found {
            self.at += 1;
        }
        found
    }

    /// Whether a statement ends here, at the end of the line or at `;`.
    fn at_end(&self) -> bool {
        matches!(self.peek(), None | Some(Token::Semicolon))
    }

    fn statement(&mut self) -> Option<Statement> {
        if self.eat_word("return") {
            return Some(Statement::Return);
        }
        if self.eat_word("goto") {
            return Some(Statement::Goto(self.expr()?));
        }
        if self.eat_word("call") {
            return Some(Statement::CallRegisters(self.expr()?));
        }
        if self.eat_word("if") {
            self.expect("(")?;
            // A condition code alone, as `lo`, guards each statement to the
            // end of the line, where no `goto` follows it.
            if let (Some(Token::Word(word)), Some(Token::Punct(")"))) =
                (self.peek(), self.peek_at(1))
                && let Some(code) = ConditionCode::named(word)
                && !matches!(self.peek_at(2), Some(Token::Word("goto")))
            {
                self.at += 2;
                let mut body = vec![self.statement()?];
                while matches!(self.peek(), Some(Token::Semicolon)) {
                    self.at += 1;
                    body.push(self.statement()?);
                }
                return Some(Statement::Conditional { code, body });
            }
            let cond = self.expr()?;
            self.expect(")")?;
            if !self.eat_word("goto") {
                return None;
            }
            return Some(Statement::Branch { cond, target: self.expr()? });
        }
        if let Some(Token::Word(word)) = self.peek()
            && let Some(width) = word.strip_prefix("store.").and_then(width_named)
        {
            self.at += 1;
            let target = self.store_target()?;
            self.expect("=")?;
            let values = self.list()?;
            return Some(Statement::Store { width, target, values });
        }
        // `a, b = value` names the places first. A line that names no
        // place is a call of the high IL.
        let start = self.at;
        if let Some(places) = self.places()
            && self.eat("=")
        {
            let value = self.expr()?;
            if let [place] = places.as_slice()
                && place.is("ret")
                && let Expr::Apply(callee, arguments) = value
            {
                return Some(Statement::Call {
                    callee: *callee,
                    arguments,
                    result: CallResult::Named,
                });
            }
            return Some(Statement::Assign { places, value });
        }
        self.at = start;
        match self.expr()? {
            Expr::Apply(callee, arguments) => {
                Some(Statement::Call { callee: *callee, arguments, result: CallResult::Unnamed })
            }
            _ => None,
        }
    }

    /// Where a store puts its value: `[a]`, or a place on the stack as
    /// `var_8`.
    fn store_target(&mut self) -> Option<StoreTarget> {
        if self.eat("[") {
            let address = self.expr()?;
            self.expect("]")?;
            return Some(StoreTarget::Memory(address));
        }
        match self.next()? {
            Token::Word(name) if is_place_name(name) => Some(StoreTarget::Place(name.to_string())),
            _ => None,
        }
    }

    /// The places before `=`: words, or memory as `[rbx + 0x10]`, apart by
    /// commas.
    fn places(&mut self) -> Option<Vec<Place>> {
        let mut places = Vec::new();
        loop {
            match self.next()? {
                Token::Word(name) => places.push(Place::named(name)),
                Token::Punct("[") => {
                    let address = self.expr()?;
                    self.expect("]")?;
                    places.push(Place::Memory(address));
                }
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
        if let (Some(Token::Word(name)), Some(Token::Punct("?"))) = (self.peek(), self.peek_at(1)) {
            let code = match name.strip_prefix("flags.") {
                Some(cond) => SelectCond::Flags(cond_named(cond)?),
                None => SelectCond::Code(ConditionCode::named(name)?),
            };
            self.at += 2;
            let then = self.expr()?;
            self.expect(":")?;
            let otherwise = self.expr()?;
            return Some(Expr::Select { code, then: boxed(then), otherwise: boxed(otherwise) });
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
        Some(Expr::Binary(BinaryOp::Compare(relation), boxed(left), boxed(right)))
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
            left = Expr::Binary(op, boxed(left), boxed(right));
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
                Some(Token::Punct("<<")) => BinaryOp::Shift(Shift::Left, ShiftSpelling::Operator),
                Some(Token::Punct("u>>")) => BinaryOp::Shift(Shift::Right, ShiftSpelling::Operator),
                Some(Token::Punct(">>")) => {
                    BinaryOp::Shift(Shift::RightArithmetic, ShiftSpelling::Operator)
                }
                Some(Token::Word(word)) => {
                    if let Some(shift) = shift_named(word) {
                        BinaryOp::Shift(shift, ShiftSpelling::Word)
                    } else if let Some((from, signed)) = extension_named(word) {
                        self.at += 1;
                        let shift = match self.peek() {
                            Some(Token::Number(amount)) => {
                                let amount = *amount;
                                self.at += 1;
                                Some(amount)
                            }
                            _ => None,
                        };
                        left = Expr::Extend { value: boxed(left), from, signed, shift };
                        continue;
                    } else {
                        return Some(left);
                    }
                }
                _ => return Some(left),
            };
            self.at += 1;
            let right = self.sum()?;
            left = Expr::Binary(op, boxed(left), boxed(right));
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
            Token::Scale => Some(BinaryOp::Scale),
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
                if self.eat("[") {
                    let address = self.expr()?;
                    self.expect("]")?;
                    return Some(Expr::AddressOfMemory(boxed(address)));
                }
                return match self.next()? {
                    Token::Word(name) => Some(Expr::AddressOf(Symbol::Named(name.to_string()))),
                    // A byte inside a text names its distance in decimal.
                    Token::Text(text)
                        if let (
                            Some(Token::Punct("[")),
                            Some(Token::Number(offset)),
                            Some(Token::Punct("]")),
                        ) = (self.peek(), self.peek_at(1), self.peek_at(2))
                            && offset.radix == Radix::Decimal =>
                    {
                        let offset = offset.value;
                        self.at += 3;
                        Some(Expr::AddressOf(Symbol::TextAt { text: text.to_string(), offset }))
                    }
                    Token::Text(text) => Some(Expr::AddressOf(Symbol::Text(text.to_string()))),
                    _ => None,
                };
            }
            _ => return self.applied(),
        };
        self.at += 1;
        Some(Expr::Unary(op, boxed(self.unary()?)))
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
            value = Expr::Apply(boxed(value), arguments);
        }
        Some(value)
    }

    fn primary(&mut self) -> Option<Expr> {
        match self.next()? {
            Token::Number(constant) => Some(Expr::Const(constant)),
            Token::Punct("(") => {
                let value = self.expr()?;
                self.expect(")")?;
                Some(Expr::Group(boxed(value)))
            }
            Token::Punct("[") => {
                let address = self.expr()?;
                self.expect("]")?;
                Some(Expr::Memory(boxed(address)))
            }
            Token::Word(word) => self.word(word),
            _ => None,
        }
    }

    fn word(&mut self, word: &str) -> Option<Expr> {
        if let Some(rest) = word.strip_prefix('@') {
            return Some(match number(rest) {
                Some(constant) => Expr::Absolute(constant),
                None if rest.starts_with(|c: char| c.is_ascii_digit()) => return None,
                None => Expr::Slot(rest.to_string()),
            });
        }
        if word == "$" {
            let negative = match self.next()? {
                Token::Punct("+") => false,
                Token::Punct("-") => true,
                _ => return None,
            };
            let Token::Number(Constant { value, radix: Radix::Hex }) = self.next()? else {
                return None;
            };
            let distance = i64::try_from(value).ok()?;
            return Some(Expr::Relative(if negative { -distance } else { distance }));
        }
        if let Some(name) = word.strip_prefix("flags.") {
            return cond_named(name).map(Expr::Flags);
        }
        let load = word
            .strip_prefix("load.")
            .map(|width| (Signedness::Unsigned, width))
            .or_else(|| word.strip_prefix("sload.").map(|width| (Signedness::Signed, width)));
        if let Some((signed, width)) = load {
            let width = width_named(width)?;
            if let Some(Token::Word(place)) = self.peek()
                && is_place_name(place)
            {
                let place = place.to_string();
                self.at += 1;
                return Some(Expr::LoadPlace { width, signed, place });
            }
            self.expect("[")?;
            let address = self.expr()?;
            self.expect("]")?;
            return Some(Expr::Load { width, signed, address: boxed(address) });
        }
        Some(Expr::Name(word.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Expr {
        Expr::Name(text.to_string())
    }

    /// The statements of a line that must read as statements.
    fn statements_of(text: &str) -> Vec<Statement> {
        match line(text) {
            Line::Statements(statements) => statements,
            Line::Raw(_) => panic!("`{text}` reads as no statement"),
        }
    }

    /// Each line that the tests below read, which must print as it reads.
    const LINES: [&str; 31] = [
        "x3, x1 = load.64 [arg1 + 0x10]",
        "ret = x3(load.64 [arg1 + 0x20], x1, &var_8)",
        "luaX_next(arg1)",
        "if ((load.32 [arg1 + 0x28]) != 0) goto $+0x40",
        "if (w19 u<= 0xf) goto $-0x1c",
        "x29, x30 = load.64 [sp]; sp = sp + 0x30",
        "store.64 [arg1] = (x1 - 1), (ret + 1)",
        "store.128 var_b0 = q0, q1",
        "x0 = x1 + x2 << 2 & 0xff",
        "x1 = x3 + (w1 uxtw 4)",
        "x1 = x2 + (arg2 sxtw)",
        "x0 = load.64 [x3 + (x1 lsl 3)]",
        "x0 = (sload.32 [arg2 + 0x8]) << 0x2",
        "flags = ne ? compare(x19, x4) : nzcv(4)",
        r#"x1 = &"a \"quoted\" text""#,
        "x1 = @0x26380",
        "x1 = load.64 [@luaopen_base]",
        "if (flags.SignedLess) goto $+0x8",
        "w0 = -0x1",
        "x0 = -(x1 * x2)",
        "w1 = w2 & ~w3",
        "esi = &[esi]",
        "call [rax + 0x70]",
        "ret = (load.32 [arg1 + 0x8])(arg1)",
        "eax = load.32 [ecx + 4*edx + 0x4]",
        "eax = flags.Equal ? ecx : eax",
        "eax = load.8 var_39",
        "[rbx + 0x10] = [rbx + 0x10] + 0x10",
        "if (lo) store.32 [r3 + 0x8] = r1",
        "if (ne) r4, pc = load.32 [sp]; sp = sp + 0x8",
        r#"rsi = &"%s:%d: %s"[7]"#,
    ];

    #[test]
    fn each_line_prints_as_it_reads() {
        for text in LINES {
            let read = line(text);
            assert!(matches!(read, Line::Statements(_)), "`{text}` reads as no statement");
            assert_eq!(read.to_string(), text);
        }
    }

    #[test]
    fn a_stack_argument_and_a_register_list_read_as_places() {
        let load = expr("load.32 arg3").expect("a load of a place reads");
        assert!(matches!(&load, Expr::LoadPlace { place, .. } if place == "arg3"), "{load:?}");
        let store = line("store.32 arg2 = eax");
        assert!(
            matches!(&store, Line::Statements(statements)
                if matches!(&statements[0], Statement::Store { target: StoreTarget::Place(place), .. } if place == "arg2")),
            "{store:?}"
        );
        assert_eq!(expr("arg"), Some(Expr::Name("arg".to_string())));
        let list = line("{d16, d17} = load.64 [r1]");
        assert!(
            matches!(&list, Line::Statements(statements)
                if matches!(&statements[0], Statement::Assign { places, .. } if places == &[Place::named("{d16, d17}")])),
            "{list:?}"
        );
        assert_eq!(line("store.64 [r0] = {d8, d9}").to_string(), "store.64 [r0] = {d8, d9}");
    }

    #[test]
    fn a_load_pair_names_two_places() {
        let load = Expr::Load {
            width: Width::Bits64,
            signed: Signedness::Unsigned,
            address: boxed(Expr::Binary(
                BinaryOp::Add,
                boxed(name("arg1")),
                boxed(Expr::Const(Constant::hex(0x10))),
            )),
        };
        assert_eq!(
            statements_of("x3, x1 = load.64 [arg1 + 0x10]"),
            vec![Statement::Assign {
                places: vec![Place::named("x3"), Place::named("x1")],
                value: load
            }]
        );
    }

    #[test]
    fn a_call_of_the_high_il_names_its_result() {
        let statements = statements_of("ret = x3(load.64 [arg1 + 0x20], x1, &var_8)");
        let [Statement::Call { callee, arguments, result: CallResult::Named }] =
            statements.as_slice()
        else {
            panic!("one call: {statements:?}")
        };
        assert_eq!(*callee, name("x3"));
        assert_eq!(arguments.len(), 3);
        assert_eq!(arguments[2], Expr::AddressOf(Symbol::Named("var_8".into())));
        assert!(matches!(
            statements_of("luaX_next(arg1)").as_slice(),
            [Statement::Call { result: CallResult::Unnamed, .. }]
        ));
    }

    #[test]
    fn a_byte_inside_a_text_names_its_distance() {
        assert_eq!(
            parse_expr(r#"&"%s:%d: %s"[7]"#),
            Some(Expr::AddressOf(Symbol::TextAt { text: "%s:%d: %s".into(), offset: 7 }))
        );
        // A distance in hex is no byte of a text.
        assert_eq!(parse_expr(r#"&"ab"[0x1]"#), None);
    }

    fn parse_expr(text: &str) -> Option<Expr> {
        expr(text)
    }

    #[test]
    fn a_condition_code_guards_each_statement_after_it() {
        let statements = statements_of("if (ne) r4, pc = load.32 [sp]; sp = sp + 0x8");
        let [Statement::Conditional { code: ConditionCode::Ne, body }] = statements.as_slice()
        else {
            panic!("a conditional line: {statements:?}")
        };
        assert_eq!(body.len(), 2, "{body:?}");
        // A branch on a code stays a branch, and a word that is no code
        // reads as a value.
        assert!(matches!(
            statements_of("if (ne) goto $+0x8").as_slice(),
            [Statement::Branch { cond: Expr::Name(_), .. }]
        ));
        assert!(matches!(line("if (x0) r1 = 2"), Line::Raw(_)));
        assert!(matches!(line("if (ne) "), Line::Raw(_)));
    }

    #[test]
    fn a_branch_reads_its_condition_and_target() {
        let statements = statements_of("if (w19 u<= 0xf) goto $-0x1c");
        assert_eq!(
            statements,
            vec![Statement::Branch {
                cond: Expr::Binary(
                    BinaryOp::Compare(Relation::UnsignedLessOrEqual),
                    boxed(name("w19")),
                    boxed(Expr::Const(Constant::hex(0xf)))
                ),
                target: Expr::Relative(-0x1c),
            }]
        );
    }

    #[test]
    fn parentheses_and_spellings_stay_in_the_tree() {
        let statements = statements_of("if ((load.32 [arg1 + 0x28]) != 0) goto $+0x40");
        let [Statement::Branch { cond: Expr::Binary(_, left, right), .. }] = statements.as_slice()
        else {
            panic!("a branch on a comparison: {statements:?}")
        };
        assert!(matches!(**left, Expr::Group(_)));
        assert_eq!(**right, Expr::Const(Constant::decimal(0)));
        let statements = statements_of("x0 = load.64 [x3 + (x1 lsl 3)]");
        let [Statement::Assign { value: Expr::Load { address, .. }, .. }] = statements.as_slice()
        else {
            panic!("a load: {statements:?}")
        };
        let Expr::Binary(BinaryOp::Add, _, shifted) = &**address else { panic!("an add") };
        let Expr::Group(shifted) = &**shifted else { panic!("a group") };
        assert!(matches!(
            **shifted,
            Expr::Binary(BinaryOp::Shift(Shift::Left, ShiftSpelling::Word), ..)
        ));
    }

    #[test]
    fn two_statements_apart_by_a_semicolon_run_in_order() {
        let statements = statements_of("x29, x30 = load.64 [sp]; sp = sp + 0x30");
        assert_eq!(statements.len(), 2);
        assert_eq!(
            statements[1],
            Statement::Assign {
                places: vec![Place::named("sp")],
                value: Expr::Binary(
                    BinaryOp::Add,
                    boxed(name("sp")),
                    boxed(Expr::Const(Constant::hex(0x30)))
                ),
            }
        );
    }

    #[test]
    fn a_store_pair_names_two_values() {
        assert!(matches!(
            statements_of("store.64 [arg1] = (x1 - 1), (ret + 1)").as_slice(),
            [Statement::Store { width: Width::Bits64, target: StoreTarget::Memory(_), values }]
                if values.len() == 2
        ));
        assert!(matches!(
            statements_of("store.128 var_b0 = q0, q1").as_slice(),
            [Statement::Store { target: StoreTarget::Place(place), .. }] if place == "var_b0"
        ));
    }

    #[test]
    fn the_address_of_a_memory_operand_names_its_address() {
        assert_eq!(
            statements_of("esi = &[esi]"),
            vec![Statement::Assign {
                places: vec![Place::named("esi")],
                value: Expr::AddressOfMemory(boxed(name("esi"))),
            }]
        );
    }

    #[test]
    fn operators_bind_as_in_c() {
        let statements = statements_of("x0 = x1 + x2 << 2 & 0xff");
        let [Statement::Assign { value: Expr::Binary(BinaryOp::And, shifted, _), .. }] =
            statements.as_slice()
        else {
            panic!("& binds last: {statements:?}")
        };
        assert!(matches!(**shifted, Expr::Binary(BinaryOp::Shift(Shift::Left, _), _, _)));
    }

    #[test]
    fn an_extended_operand_widens_then_shifts() {
        let statements = statements_of("x1 = x3 + (w1 uxtw 4)");
        let [Statement::Assign { value: Expr::Binary(BinaryOp::Add, _, extended), .. }] =
            statements.as_slice()
        else {
            panic!("an add: {statements:?}")
        };
        assert_eq!(
            **extended,
            Expr::Group(boxed(Expr::Extend {
                value: boxed(name("w1")),
                from: Width::Bits32,
                signed: Signedness::Unsigned,
                shift: Some(Constant::decimal(4)),
            }))
        );
    }

    #[test]
    fn a_select_reads_its_condition_code() {
        assert!(matches!(
            statements_of("flags = ne ? compare(x19, x4) : nzcv(4)").as_slice(),
            [Statement::Assign {
                value: Expr::Select { code: SelectCond::Code(ConditionCode::Ne), .. },
                ..
            }]
        ));
    }

    #[test]
    fn texts_and_addresses_read_as_symbols() {
        assert_eq!(
            statements_of(r#"x1 = &"a \"quoted\" text""#),
            vec![Statement::Assign {
                places: vec![Place::named("x1")],
                value: Expr::AddressOf(Symbol::Text(r#"a \"quoted\" text"#.into())),
            }]
        );
        assert_eq!(
            statements_of("x1 = @0x26380"),
            vec![Statement::Assign {
                places: vec![Place::named("x1")],
                value: Expr::Absolute(Constant::hex(0x26380)),
            }]
        );
    }

    #[test]
    fn an_operand_reads_as_one_value() {
        // A list of registers, as `{r4, lr}`, is one value.
        for text in [
            "x0",
            "[x1 + 0x10]",
            "(r1 lsl 4)",
            "&\"usage\"",
            "@malloc",
            "$-0x24",
            "-0x8",
            "{r4, lr}",
        ] {
            assert_eq!(expr(text).map(|value| value.to_string()).as_deref(), Some(text));
        }
        for text in ["x0, x1", "#0.0", "", "x0 ="] {
            assert_eq!(expr(text), None, "{text}");
        }
    }

    #[test]
    fn a_line_that_is_no_statement_is_raw() {
        for text in [
            "dmb ish",
            "fmov d0, x1",
            "x0 = ",
            "if (x0) goto",
            "x0 = (x1",
            "x0 = x1 =",
            "x0 = 0x028",
            "goto $+40",
            "push esi",
        ] {
            assert_eq!(line(text), Line::Raw(text.to_string()), "{text}");
        }
    }

    #[test]
    fn any_text_reads_without_a_panic_and_a_statement_prints_as_it_reads() {
        bolero::check!().for_each(|bytes: &[u8]| {
            if let Ok(text) = core::str::from_utf8(bytes) {
                let read = line(text);
                // A statement prints with one space between its words, so
                // it reads back as the same tree.
                assert_eq!(line(&read.to_string()), read, "{text}");
            }
        });
    }
}
