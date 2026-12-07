//! Helpers that build the trees of the IL view.
//!
//! The lifters give the tree of each operand, and the IL view joins them
//! into statements here. A name that the tree holds only as text, as the
//! pair `x0, x1` of an A64 `ldp`, is [`Expr::Raw`]: [`places_of`] and
//! [`values`] read each register of such a list as its own.

use crate::tree::{BinaryOp, Expr, Line, Place, Statement};

/// `place = value`. A list of places, as the pair `x0, x1`, writes each.
pub fn assign(place: &Expr, value: Expr) -> Statement {
    Statement::Assign { places: places_of(place), value }
}

/// `name = value`, as `flags = compare(x0, 1)`.
pub fn assign_named(name: &str, value: Expr) -> Statement {
    Statement::Assign { places: vec![Place::named(name)], value }
}

/// `places = value`, as `x3, x1 = load.64 [x0]`.
pub fn assign_all(places: &[&Expr], value: Expr) -> Statement {
    let places = places.iter().flat_map(|place| places_of(place)).collect();
    Statement::Assign { places, value }
}

/// The places that `tree` names: memory as `[rbx + 0x10]`, a pair, a lane
/// or a string of x86, or each register of a list the tree holds as text.
pub fn places_of(tree: &Expr) -> Vec<Place> {
    match tree {
        Expr::Memory(address) => vec![Place::Memory((**address).clone())],
        Expr::Pair { .. } | Expr::Lane { .. } | Expr::SizedMemory { .. } => {
            vec![Place::Part(tree.clone())]
        }
        Expr::Raw(text) if split_places(text).len() > 1 => {
            split_places(text).into_iter().map(Place::named).collect()
        }
        _ => vec![Place::named(&tree.to_string())],
    }
}

/// The values that `tree` names: each register of a list the tree holds
/// as text, as `x0, x1`, or `tree` alone.
pub fn values(tree: &Expr) -> Vec<Expr> {
    match tree {
        Expr::Raw(text) if split_places(text).len() > 1 => {
            split_places(text).into_iter().map(Expr::leaf).collect()
        }
        _ => vec![tree.clone()],
    }
}

/// The places or values of `text`, apart by `, ` outside the braces of a
/// list, as `x1, {d16, d17}`.
pub fn split_places(text: &str) -> Vec<&str> {
    let mut places = Vec::new();
    let (mut depth, mut start) = (0_i32, 0);
    for (at, c) in text.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            ',' if depth == 0 && text[at..].starts_with(", ") => {
                places.push(&text[start..at]);
                start = at + 2;
            }
            _ => {}
        }
    }
    places.push(&text[start..]);
    places
}

/// The value that `tree` starts with, as `x1` of `x1 + 0x10`.
pub fn leftmost(tree: &Expr) -> &Expr {
    match tree {
        Expr::Binary(_, left, _) => leftmost(left),
        _ => tree,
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
    fn a_list_of_registers_is_one_place() {
        assert_eq!(split_places("x1, {d16, d17}"), ["x1", "{d16, d17}"]);
        assert_eq!(split_places("x3, x1"), ["x3", "x1"]);
        let pair = Expr::Raw("x0, x1".to_string());
        assert_eq!(places_of(&pair), [Place::named("x0"), Place::named("x1")]);
        assert_eq!(values(&pair), [name("x0"), name("x1")]);
        let list = name("{d16, d17}");
        assert_eq!(places_of(&list), [Place::named("{d16, d17}")]);
        assert_eq!(values(&list), std::slice::from_ref(&list));
    }

    #[test]
    fn a_memory_operand_is_a_place_in_memory() {
        let memory = Expr::Memory(Box::new(name("rbx")));
        assert_eq!(places_of(&memory), [Place::Memory(name("rbx"))]);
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
