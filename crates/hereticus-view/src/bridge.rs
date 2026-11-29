//! The pieces of a tree that come from text.
//!
//! The IL view builds each statement as a tree of `hereticus_hil`, but its
//! leaves still come as text: the lifters give the name of each operand as
//! text, as `[x1 + 0x10]`, and some rules of an architecture still give a
//! whole statement as text. [`expr`] and [`line`] read such text as a tree
//! with the parser of `hereticus_hil`, and keep what they read only where it
//! prints as the text, so that the view prints as before. Each use of them
//! is a piece that a later step gives as a tree (see `TODO.md`).

use hereticus_hil::parse;
use hereticus_hil::tree::{BinaryOp, Expr, Line, Place, Relation, Shift, ShiftSpelling, Statement};

/// The tree of the name of an operand, or [`Expr::Raw`] where the name is
/// no value that prints as it reads.
pub fn expr(text: &str) -> Expr {
    // Most names are a register, which reads as itself.
    let is_word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    if text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && text.bytes().all(is_word)
    {
        return Expr::Name(text.to_string());
    }
    match parse::expr(text) {
        Some(value) if value.to_string() == text => value,
        _ => Expr::Raw(text.to_string()),
    }
}

/// The tree of a statement that a rule gives as text.
pub fn line(text: &str) -> Line {
    match parse::line(text) {
        line if line.to_string() == text => line,
        _ => Line::Raw(text.to_string()),
    }
}

/// `places = value`, where `places` is the text of the places apart by
/// `, `, as `x3, x1`.
pub fn assign(places: &str, value: Expr) -> Statement {
    let place = |text: &str| match expr(text) {
        Expr::Memory(address) => Place::Memory(*address),
        _ => Place::named(text),
    };
    Statement::Assign { places: places.split(", ").map(place).collect(), value }
}

/// `left op right`.
pub fn binary(op: BinaryOp, left: Expr, right: Expr) -> Expr {
    Expr::Binary(op, Box::new(left), Box::new(right))
}

/// `(value)`.
pub fn group(value: Expr) -> Expr {
    Expr::Group(Box::new(value))
}

/// One statement as a line.
pub fn one(statement: Statement) -> Line {
    Line::Statements(vec![statement])
}

/// The operation that an operator of the IL view names, as `+` or `u>>`.
pub fn operator(text: &str) -> Option<BinaryOp> {
    let shift = |shift| BinaryOp::Shift(shift, ShiftSpelling::Operator);
    Some(match text {
        "+" => BinaryOp::Add,
        "-" => BinaryOp::Subtract,
        "*" => BinaryOp::Multiply,
        "/" => BinaryOp::Divide,
        "&" => BinaryOp::And,
        "|" => BinaryOp::Or,
        "^" => BinaryOp::Xor,
        "<<" => shift(Shift::Left),
        "u>>" => shift(Shift::Right),
        ">>" => shift(Shift::RightArithmetic),
        "ror" => shift(Shift::RotateRight),
        "==" => BinaryOp::Compare(Relation::Equal),
        "!=" => BinaryOp::Compare(Relation::NotEqual),
        "<" => BinaryOp::Compare(Relation::Less),
        "<=" => BinaryOp::Compare(Relation::LessOrEqual),
        ">" => BinaryOp::Compare(Relation::Greater),
        ">=" => BinaryOp::Compare(Relation::GreaterOrEqual),
        "u<" => BinaryOp::Compare(Relation::UnsignedLess),
        "u<=" => BinaryOp::Compare(Relation::UnsignedLessOrEqual),
        "u>" => BinaryOp::Compare(Relation::UnsignedGreater),
        "u>=" => BinaryOp::Compare(Relation::UnsignedGreaterOrEqual),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_piece_of_text_prints_as_it_was_given() {
        for text in ["x0", "[x1 + 0x10]", "#0.0", "{r4, lr}", "x0, x1", ""] {
            assert_eq!(expr(text).to_string(), text);
        }
        assert!(matches!(expr("#0.0"), Expr::Raw(_)));
        for text in ["x0 = x1 + 1", "dmb ish", "if (eq) r0 = 1"] {
            assert_eq!(line(text).to_string(), text);
        }
    }

    #[test]
    fn each_operator_prints_as_its_text() {
        for text in ["+", "-", "*", "/", "&", "|", "^", "<<", "u>>", ">>", "ror", "==", "u>="] {
            let op = operator(text).expect("an operator");
            assert_eq!(op.text(), text);
        }
        assert_eq!(operator("lsl"), None);
    }
}
