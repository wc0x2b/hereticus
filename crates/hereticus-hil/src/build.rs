//! Helpers that build the trees of the IL view.
//!
//! The lifters give the tree of each operand, and the IL view joins them
//! into statements here.

use hereticus_il::arch::{Insn, register_of};

use crate::tree::{BinaryOp, Expr, Line, Place, Statement};

/// `place = value`.
pub fn assign(place: &Expr, value: Expr) -> Statement {
    Statement::Assign { places: vec![place_of(place)], value }
}

/// The register that `name` names in the code of `insn`, as `hi` of MIPS,
/// which a statement names where the instruction does not.
pub fn register(insn: &Insn, name: &str) -> Expr {
    match register_of(insn, name) {
        Some(register) => Expr::Register(register),
        None => Expr::Name(name.to_string()),
    }
}

/// `name = value`, as `flags = compare(x0, 1)`, where `name` is no
/// register.
pub fn assign_named(name: &str, value: Expr) -> Statement {
    Statement::Assign { places: vec![Place::named(name)], value }
}

/// `places = value`, as `x3, x1 = load.64 [x0]`.
pub fn assign_all(places: &[&Expr], value: Expr) -> Statement {
    let places = places.iter().map(|place| place_of(place)).collect();
    Statement::Assign { places, value }
}

/// The place that `tree` names: a register, memory as `[rbx + 0x10]`, a
/// pair, a lane or a string of x86.
pub fn place_of(tree: &Expr) -> Place {
    match tree {
        Expr::Register(register) => Place::Register(register.clone()),
        Expr::Memory(address) => Place::Memory((**address).clone()),
        Expr::Pair { .. } | Expr::Lane { .. } | Expr::SizedMemory { .. } => {
            Place::Part(tree.clone())
        }
        Expr::Const(_)
        | Expr::Name(_)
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
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::Raw(_) => Place::named(&tree.to_string()),
    }
}

/// The value that `tree` starts with, as `x1` of `x1 + 0x10`.
pub fn leftmost(tree: &Expr) -> &Expr {
    match tree {
        Expr::Binary(_, left, _) => leftmost(left),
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
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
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
        | Expr::Raw(_) => tree,
    }
}

/// `left op right`.
pub fn binary(op: BinaryOp, left: Expr, right: Expr) -> Expr {
    Expr::Binary(op, Box::new(left), Box::new(right))
}

/// `high:low`, a value that two registers hold, as `r1:r0`.
pub fn pair(high: &Expr, low: &Expr) -> Expr {
    Expr::Pair { high: Box::new(high.clone()), low: Box::new(low.clone()) }
}

/// `(value)`.
pub fn group(value: Expr) -> Expr {
    Expr::Group(Box::new(value))
}

/// One statement as a line.
pub fn one(statement: Statement) -> Line {
    Line::Statements(vec![statement])
}

/// `line`, or its text where it holds a part only as text: the high IL
/// reads no statement of such a line, as `d0 = 1.0` or `v0.s[1] = w1`.
pub fn text_if_raw(line: Line) -> Line {
    match line.raw_parts() {
        0 => line,
        _ => Line::Raw(line.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Constant;

    fn name(text: &str) -> Expr {
        Expr::Name(text.to_string())
    }

    #[test]
    fn a_tree_names_the_place_it_writes() {
        let list = name("{d16, d17}");
        assert_eq!(place_of(&list), Place::named("{d16, d17}"));
        let memory = Expr::Memory(Box::new(name("rbx")));
        assert_eq!(place_of(&memory), Place::Memory(name("rbx")));
        let high_low = pair(&name("r1"), &name("r0"));
        assert_eq!(place_of(&high_low), Place::Part(high_low.clone()));
        let x3 = crate::make::n("x3");
        let place = place_of(&x3);
        assert_eq!(place.register().map(ToString::to_string).as_deref(), Some("x3"));
        let line = one(assign_all(&[&name("x3"), &name("x1")], name("x0")));
        assert_eq!(line.to_string(), "x3, x1 = x0");
    }

    #[test]
    fn a_line_with_a_part_as_text_is_text() {
        let line = one(assign(&name("d0"), Expr::Raw("1.0".to_string())));
        assert_eq!(text_if_raw(line), Line::Raw("d0 = 1.0".to_string()));
        let line = one(assign(&name("x0"), name("x1")));
        assert_eq!(text_if_raw(line.clone()), line);
    }

    #[test]
    fn the_leftmost_value_starts_a_sum() {
        let sum = binary(
            BinaryOp::Add,
            binary(BinaryOp::Add, name("rbx"), name("rcx")),
            Expr::Const(Constant::hex(0x10)),
        );
        assert_eq!(leftmost(&sum), &name("rbx"));
        assert_eq!(leftmost(&name("x1")), &name("x1"));
        assert_eq!(group(name("x1")).to_string(), "(x1)");
    }
}
