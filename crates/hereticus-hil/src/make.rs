//! Short builders of trees, for the tests that write the lines of a view.
//!
//! A test reads best as the line it checks, as `x0 = load.64 [x1 + 0x10]`,
//! which reads here as `set("x0", load(64, add(n("x1"), hex(0x10))))`. Each
//! builder is named for what it builds, and each tree prints as the line.

use hereticus_il::{Cond, Width};

use crate::tree::{
    BinaryOp, CallResult, ConditionCode, Constant, Expr, Line, Place, Register, Relation, Role,
    SelectCond, Shift, ShiftSpelling, Signedness, StackPlace, Statement, StoreTarget, Symbol,
    UnaryOp,
};

/// The width of `bits`, as 64.
fn width(bits: u32) -> Width {
    match bits {
        8 => Width::Bits8,
        16 => Width::Bits16,
        32 => Width::Bits32,
        64 => Width::Bits64,
        128 => Width::Bits128,
        _ => panic!("no width of {bits} bits"),
    }
}

/// The register that `name` names, on the first instruction set that has
/// one of the name: a test reads the line, not the set.
fn known_register(name: &str) -> Option<Register> {
    use hereticus_il::arch::powerpc::PowerPc;
    use hereticus_il::arch::registers::register_named;
    use hereticus_il::arch::x86::Mode;
    use hereticus_il::arch::{ByteOrder, InstructionSet as Set};
    [
        Set::Aarch64,
        Set::Arm,
        Set::Mips(ByteOrder::Big),
        Set::X86(Mode::Bits64),
        Set::PowerPc(PowerPc::BIG),
    ]
    .into_iter()
    .find_map(|set| register_named(set, name))
}

/// The register that `name` names, as `x0`.
pub fn reg(name: &str) -> Register {
    known_register(name).unwrap_or_else(|| panic!("{name} is no register"))
}

/// A register, a role, a place on the stack or a function by its name, as
/// `x0`, `arg2.32` or `var_8`.
pub fn n(name: &str) -> Expr {
    let (whole, bits) = name.split_once('.').unwrap_or((name, ""));
    if let Some(role) = Role::named(whole) {
        return Expr::Role(role, bits.parse().ok().map(width));
    }
    match StackPlace::named(name) {
        Some(place) => place.value(),
        None => match known_register(name) {
            Some(register) => Expr::Register(register),
            None => Expr::Name(name.to_string()),
        },
    }
}

/// The place on the stack that `name` names, as `var_8` or `arg1`.
fn stack_place(name: &str) -> StackPlace {
    StackPlace::named(name).unwrap_or_else(|| panic!("{name} is no place on the stack"))
}

/// The place that `name` names, as `x0` or `var_8`.
fn place(name: &str) -> Place {
    match StackPlace::named(name) {
        Some(place) => Place::Stack(place),
        None => match known_register(name) {
            Some(register) => Place::Register(register),
            None => Place::named(name),
        },
    }
}

/// A constant in hex, as `0x10`.
pub fn hex(value: u64) -> Expr {
    Expr::Const(Constant::hex(value))
}

/// A constant in decimal, as `3`.
pub fn dec(value: u64) -> Expr {
    Expr::Const(Constant::decimal(value))
}

/// A target by its distance, as `$+0x8`.
pub fn rel(distance: i64) -> Expr {
    Expr::Relative(distance)
}

/// An address, as `@0x26380`.
pub fn abs(address: u64) -> Expr {
    Expr::Absolute(Constant::hex(address))
}

/// The slot of a symbol, as `@malloc`.
pub fn slot(name: &str) -> Expr {
    Expr::Slot(name.to_string())
}

/// The address of a symbol, as `&var_8`.
pub fn addr(name: &str) -> Expr {
    Expr::AddressOf(match StackPlace::named(name) {
        Some(place) => Symbol::Stack(place),
        None => Symbol::Named(name.to_string()),
    })
}

/// The address of a text, as `&"usage"`.
pub fn text(text: &str) -> Expr {
    Expr::AddressOf(Symbol::Text(text.to_string()))
}

/// The address a memory operand names, as `&[esi]`.
pub fn addr_mem(address: Expr) -> Expr {
    Expr::AddressOfMemory(Box::new(address))
}

/// A load, as `load.64 [x0]`.
pub fn load(bits: u32, address: Expr) -> Expr {
    Expr::Load { width: width(bits), signed: Signedness::Unsigned, address: Box::new(address) }
}

/// A load from a place on the stack, as `load.8 var_39`.
pub fn load_place(bits: u32, place: &str) -> Expr {
    Expr::LoadPlace { width: width(bits), signed: Signedness::Unsigned, place: stack_place(place) }
}

/// `-value`.
pub fn neg(value: Expr) -> Expr {
    Expr::Unary(UnaryOp::Negate, Box::new(value))
}

/// `left op right`.
pub fn bin(op: BinaryOp, left: Expr, right: Expr) -> Expr {
    Expr::Binary(op, Box::new(left), Box::new(right))
}

/// `left + right`.
pub fn add(left: Expr, right: Expr) -> Expr {
    bin(BinaryOp::Add, left, right)
}

/// `left - right`.
pub fn sub(left: Expr, right: Expr) -> Expr {
    bin(BinaryOp::Subtract, left, right)
}

/// `left*right`, an index scaled in an address, as `4*esi`.
pub fn scale(left: Expr, right: Expr) -> Expr {
    bin(BinaryOp::Scale, left, right)
}

/// `left & right`.
pub fn and(left: Expr, right: Expr) -> Expr {
    bin(BinaryOp::And, left, right)
}

/// A shift spelled as an operator, as `<<`, `u>>` or `>>`.
pub fn shift(shift: Shift, left: Expr, right: Expr) -> Expr {
    bin(BinaryOp::Shift(shift, ShiftSpelling::Operator), left, right)
}

/// A shift spelled as a word, as `lsl`.
pub fn shift_word(shift: Shift, left: Expr, right: Expr) -> Expr {
    bin(BinaryOp::Shift(shift, ShiftSpelling::Word), left, right)
}

/// A relation, as `left < right`.
pub fn cmp(relation: Relation, left: Expr, right: Expr) -> Expr {
    bin(BinaryOp::Compare(relation), left, right)
}

/// `(value)`.
pub fn group(value: Expr) -> Expr {
    Expr::Group(Box::new(value))
}

/// `name(arguments)`.
pub fn apply(name: &str, arguments: Vec<Expr>) -> Expr {
    Expr::Apply(Box::new(n(name)), arguments)
}

/// `callee(arguments)`, where the callee is no name, as `x3(x1)`.
pub fn apply_to(callee: Expr, arguments: Vec<Expr>) -> Expr {
    Expr::Apply(Box::new(callee), arguments)
}

/// A condition on the flags, as `flags.Equal`.
pub fn flags(cond: Cond) -> Expr {
    Expr::Flags(crate::tree::FlagsField::FIRST, cond)
}

/// `code ? then : otherwise`, as `ne ? 1 : 0`.
pub fn select(code: ConditionCode, then: Expr, otherwise: Expr) -> Expr {
    Expr::Select {
        code: SelectCond::Code(code),
        then: Box::new(then),
        otherwise: Box::new(otherwise),
    }
}

/// `place = value`.
pub fn set(name: &str, value: Expr) -> Statement {
    Statement::Assign { places: vec![place(name)], value }
}

/// `a, b = value`.
pub fn set_all(places: &[&str], value: Expr) -> Statement {
    Statement::Assign { places: places.iter().map(|name| place(name)).collect(), value }
}

/// `[address] = value`.
pub fn set_mem(address: Expr, value: Expr) -> Statement {
    Statement::Assign { places: vec![Place::Memory(address)], value }
}

/// `store.64 [address] = values`.
pub fn store(bits: u32, address: Expr, values: Vec<Expr>) -> Statement {
    Statement::Store { width: width(bits), target: StoreTarget::Memory(address), values }
}

/// `store.64 var_8 = values`.
pub fn store_place(bits: u32, place: &str, values: Vec<Expr>) -> Statement {
    Statement::Store { width: width(bits), target: StoreTarget::Place(stack_place(place)), values }
}

/// `f(arguments)`, a call of the high IL that names no result.
pub fn call(callee: Expr, arguments: Vec<Expr>) -> Statement {
    Statement::Call { callee, arguments, result: CallResult::Unnamed }
}

/// `ret = f(arguments)`.
pub fn ret_call(callee: Expr, arguments: Vec<Expr>) -> Statement {
    Statement::Call { callee, arguments, result: CallResult::Named }
}

/// `call x3` of the IL.
pub fn call_reg(callee: Expr) -> Statement {
    Statement::CallRegisters(callee)
}

/// `goto target`.
pub fn goto(target: Expr) -> Statement {
    Statement::Goto(target)
}

/// `if (cond) goto target`.
pub fn branch(cond: Expr, target: Expr) -> Statement {
    Statement::Branch { cond, target }
}

/// `return`.
pub fn ret() -> Statement {
    Statement::Return
}

/// `if (code) body`.
pub fn when(code: ConditionCode, body: Vec<Statement>) -> Statement {
    Statement::Conditional { code, body }
}

/// A line of statements, run in order.
pub fn line(statements: Vec<Statement>) -> Line {
    Line::Statements(statements)
}

/// A line of one statement.
pub fn one(statement: Statement) -> Line {
    Line::Statements(vec![statement])
}

/// A line that is no statement, as an instruction the IL does not lift.
pub fn raw_line(text: &str) -> Line {
    Line::Raw(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_builder_prints_as_the_line_it_names() {
        let line = line(vec![
            store(64, sub(n("sp"), hex(0x30)), vec![n("x29"), n("x30")]),
            set("sp", sub(n("sp"), hex(0x30))),
        ]);
        assert_eq!(line.to_string(), "store.64 [sp - 0x30] = x29, x30; sp = sp - 0x30");
        let call = one(ret_call(n("x3"), vec![load(64, add(n("arg1"), hex(0x20))), addr("var_8")]));
        assert_eq!(call.to_string(), "ret = x3(load.64 [arg1 + 0x20], &var_8)");
        let test = one(branch(cmp(Relation::Equal, group(and(n("x0"), dec(3))), dec(0)), rel(8)));
        assert_eq!(test.to_string(), "if ((x0 & 3) == 0) goto $+0x8");
        assert_eq!(one(when(ConditionCode::Ne, vec![ret()])).to_string(), "if (ne) return");
        assert_eq!(raw_line("dmb ish").to_string(), "dmb ish");
    }
}
