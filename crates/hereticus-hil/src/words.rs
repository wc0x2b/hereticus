//! The sign extensions of words that change nothing: MIPS64 extends the
//! sign of each result of 32 bits, also where the code goes on to read its
//! low bits only.

use hereticus_il::Width;
use hereticus_il::tree::{BinaryOp, Expr, Shift, Statement, UnaryOp};

use crate::build;

/// The name of the operation that extends the sign of a word.
pub(crate) const SIGN_EXTEND: &str = "sext32";

/// `sext32(value)`.
pub(crate) fn sign_extended(value: Expr) -> Expr {
    Expr::Apply(Box::new(Expr::Name(SIGN_EXTEND.to_string())), vec![value])
}

/// Whether `value` is `sext32(…)`.
fn is_extension(value: &Expr) -> bool {
    matches!(value, Expr::Apply(callee, arguments)
        if arguments.len() == 1
            && matches!(callee.as_ref(), Expr::Name(name) if name == SIGN_EXTEND))
}

/// `statement` with no sign extension in a value that a store of a word or
/// less writes, as `store.16 [a0] = sext32(a1 + 1)`.
pub(crate) fn stored_plainly(statement: Statement) -> Statement {
    match statement {
        Statement::Store { width, target, values } if width <= Width::Bits32 => {
            let values = values.into_iter().map(low_word).collect();
            Statement::Store { width, target, values }
        }
        other @ (Statement::Assign { .. }
        | Statement::Store { .. }
        | Statement::Call { .. }
        | Statement::CallRegisters(_)
        | Statement::Goto(_)
        | Statement::Branch { .. }
        | Statement::Return
        | Statement::ReturnIf(_)
        | Statement::Conditional { .. }) => other,
    }
}

/// `value` with no sign extension inside one of a sum, a product or a mask
/// of a word, as `sext32(sext32(a1 + 1) + a2)`: the outer one gives the
/// same.
pub(crate) fn extended_once(value: Expr) -> Expr {
    if !value.any(&is_extension) {
        return value;
    }
    let inner = |value: Box<Expr>| Box::new(extended_once(*value));
    match value {
        Expr::Apply(callee, arguments) => {
            let reads_low = reads_low_word(&callee, &arguments);
            let read = |argument| match reads_low {
                true => low_word(argument),
                false => extended_once(argument),
            };
            Expr::Apply(callee, arguments.into_iter().map(read).collect())
        }
        // A mask of the low bits drops the sign.
        Expr::Binary(BinaryOp::And, left, right) if is_low_mask(&right) => {
            Expr::Binary(BinaryOp::And, operand(*left), right)
        }
        Expr::Binary(op, left, right) => Expr::Binary(op, inner(left), inner(right)),
        Expr::Load { width, signed, address } => {
            Expr::Load { width, signed, address: inner(address) }
        }
        Expr::Memory(address) => Expr::Memory(inner(address)),
        Expr::AddressOfMemory(address) => Expr::AddressOfMemory(inner(address)),
        Expr::Unary(op, value) => Expr::Unary(op, inner(value)),
        Expr::Group(value) => Expr::Group(inner(value)),
        Expr::AtWidth { width, value } => Expr::AtWidth { width, value: inner(value) },
        Expr::Select { code, then, otherwise } => {
            Expr::Select { code, then: inner(then), otherwise: inner(otherwise) }
        }
        leaf @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::LoadPlace { .. }
        | Expr::Extend { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => leaf,
    }
}

/// Whether the operation `callee` reads only the low 32 bits of its first
/// argument: a sign extension, and a `dext` of a field that ends there.
fn reads_low_word(callee: &Expr, arguments: &[Expr]) -> bool {
    match (callee, arguments) {
        (Expr::Name(name), [_]) => name == SIGN_EXTEND,
        (Expr::Name(name), [_, Expr::Const(position), Expr::Const(size)]) => {
            name == "dext" && position.value.saturating_add(size.value) <= 32
        }
        _ => false,
    }
}

/// Whether `mask` keeps no bit above the low word.
fn is_low_mask(mask: &Expr) -> bool {
    matches!(mask, Expr::Const(constant) if u32::try_from(constant.value).is_ok())
}

/// A value whose low 32 bits are those of `value`, with no extension that
/// only sets the bits above them.
fn low_word(value: Expr) -> Expr {
    match value {
        Expr::Apply(_, ref arguments) if is_extension(&value) => low_word(arguments[0].clone()),
        Expr::Binary(
            op @ (BinaryOp::Add
            | BinaryOp::Subtract
            | BinaryOp::Multiply
            | BinaryOp::And
            | BinaryOp::Or
            | BinaryOp::Xor),
            left,
            right,
        ) => Expr::Binary(op, operand(*left), operand(*right)),
        Expr::Binary(op @ BinaryOp::Shift(Shift::Left, _), left, right) => {
            Expr::Binary(op, operand(*left), Box::new(extended_once(*right)))
        }
        Expr::Unary(op @ (UnaryOp::Negate | UnaryOp::Not), value) => {
            Expr::Unary(op, operand(*value))
        }
        // An insert into a word gives the low word of what it reads.
        Expr::Apply(callee, arguments) if matches!(callee.as_ref(), Expr::Name(name) if name == "ins") => {
            Expr::Apply(callee, arguments.into_iter().map(low_word).collect())
        }
        Expr::Group(value) => match low_word(*value) {
            grouped @ (Expr::Group(_)
            | Expr::Name(_)
            | Expr::Register(_)
            | Expr::Role(..)
            | Expr::Stack(_)
            | Expr::Const(_)) => grouped,
            value @ (Expr::AddressOf(_)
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
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_)) => build::group(value),
        },
        Expr::AtWidth { width, value } => {
            Expr::AtWidth { width, value: Box::new(extended_once(*value)) }
        }
        other @ (Expr::Const(_)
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
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => extended_once(other),
    }
}

/// [`low_word`] of an operand: a call needs no parentheses, and an
/// operation that stood in one does.
fn operand(value: Expr) -> Box<Expr> {
    let stood_in_call = is_extension(&value);
    let word = low_word(value);
    Box::new(match word {
        Expr::Binary(..) | Expr::Unary(..) if stood_in_call => build::group(word),
        Expr::AtWidth { .. } if stood_in_call => build::group(word),
        word @ (Expr::Const(_)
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
        | Expr::Raw(_)) => word,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hereticus_il::tree::Constant;

    fn name(name: &str) -> Expr {
        Expr::Name(name.to_string())
    }

    fn sum(left: Expr, right: Expr) -> Expr {
        build::binary(BinaryOp::Add, left, right)
    }

    #[test]
    fn a_sum_of_extended_words_is_extended_once() {
        let inner = sign_extended(sum(name("a1"), name("a2")));
        let outer = sign_extended(sum(inner.clone(), name("a3")));
        assert_eq!(extended_once(outer).to_string(), "sext32((a1 + a2) + a3)");
        let masked =
            build::binary(BinaryOp::And, inner.clone(), Expr::Const(Constant::hex(0xffff)));
        assert_eq!(extended_once(masked).to_string(), "(a1 + a2) & 0xffff");
        let word = |argument| {
            let bounds = [0, 32].map(|bound| Expr::Const(Constant::decimal(bound)));
            let [position, size] = bounds;
            Expr::Apply(Box::new(name("dext")), vec![argument, position, size])
        };
        assert_eq!(extended_once(word(inner.clone())).to_string(), "dext(a1 + a2, 0, 32)");
        // A sum of 64 bits reads the sign.
        let wide = sum(inner, name("a3"));
        assert_eq!(extended_once(wide.clone()), wide);
    }

    /// A right shift brings the upper bits down, so its operand stays.
    #[test]
    fn a_right_shift_keeps_the_extension() {
        let shift = BinaryOp::Shift(Shift::Right, hereticus_il::tree::ShiftSpelling::Operator);
        let inner = sign_extended(sum(name("a1"), name("a2")));
        let shifted = sign_extended(build::binary(shift, inner, name("a3")));
        assert_eq!(extended_once(shifted.clone()), shifted);
    }

    #[test]
    fn a_narrow_store_writes_the_plain_value() {
        let store = |width| Statement::Store {
            width,
            target: hereticus_il::tree::StoreTarget::Memory(name("a0")),
            values: vec![sign_extended(sum(name("a1"), name("a2")))],
        };
        assert_eq!(stored_plainly(store(Width::Bits32)).to_string(), "store.32 [a0] = a1 + a2");
        assert_eq!(stored_plainly(store(Width::Bits64)), store(Width::Bits64));
    }
}
