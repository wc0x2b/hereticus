//! The values that are no one register: the two registers that hold a
//! product or a dividend, as `edx:eax`, and the condition register of
//! PowerPC as a word.

use hereticus_il::Width;

use super::lines::FlagCond;
use super::{Machine, Nzcv, Stop, Tag, Value, Word, extend, fresh};
use crate::build;
use crate::tree::{BinaryOp, Expr, FlagsField, Place, Signedness};

/// The bits of one field of the condition register: less, greater and
/// equal, each alone, as a compare leaves them.
const ORDERS: [u64; 3] = [0b1000, 0b0100, 0b0010];

impl Nzcv {
    /// The field of the condition register that holds the four bits
    /// `nibble`, where a compare can leave them.
    fn of_order(nibble: u64) -> Option<Self> {
        let less = nibble == ORDERS[0];
        ORDERS.contains(&nibble).then_some(Self {
            negative: less,
            zero: nibble == ORDERS[2],
            carry: !less,
            overflow: false,
        })
    }

    /// The four bits that a field of the condition register holds.
    fn order(self) -> u64 {
        let [less, greater, equal] = ORDERS;
        match (self.zero, self.holds(FlagCond::SignedLess)) {
            (true, _) => equal,
            (false, true) => less,
            (false, false) => greater,
        }
    }
}

/// The condition register, or a part of it, that a name names.
enum Condition {
    /// All of it, as `cr`.
    Register,
    /// One field, as `cr2`, or `flags` for the first.
    Field(FlagsField),
    /// One bit of a field, as `cr1.eq`.
    Bit(FlagsField),
}

impl Condition {
    fn named(name: &str) -> Option<Self> {
        let field = |name| match name {
            "cr0" => Some(FlagsField::FIRST),
            name => FlagsField::named(name),
        };
        match name.split_once('.') {
            _ if name == "cr" => Some(Self::Register),
            Some((name, _)) => field(name).map(Self::Bit),
            None => field(name).map(Self::Field),
        }
    }
}

/// Whether `name` names the flags, the condition register or a part of it.
pub(super) fn is_condition(name: &str) -> bool {
    Condition::named(name).is_some()
}

impl Machine<'_> {
    /// The condition register as a word, `cr0` in its top four bits. A
    /// field that no line wrote holds an order that the seed picks, which is
    /// the same in both views.
    pub(super) fn condition_register(&self) -> Word {
        let orders = self.flags.iter().enumerate().map(|(field, flags)| match flags {
            Some(flags) => flags.order(),
            None => {
                let pick = fresh(self.seed, Tag::Register, u64::MAX - field as u64);
                ORDERS[(pick % ORDERS.len() as u64) as usize]
            }
        });
        Word::of_width(orders.fold(0, |bits, order| (bits << 4) | order), Width::Bits32)
    }

    /// Writes `value` to the condition register, or to a part of it, by its
    /// name: `cr`, `cr2` or `cr1.eq`. Gives `false` where `name` names none.
    ///
    /// A field that takes bits no compare leaves is unknown after, and so is
    /// a field that one bit changes in.
    pub(super) fn write_condition(&mut self, name: &str, value: Word) -> bool {
        match Condition::named(name) {
            Some(Condition::Register) => {
                // The last field is in the low bits.
                for (place, flags) in self.flags.iter_mut().rev().enumerate() {
                    *flags = Nzcv::of_order((value.bits >> (4 * place)) & 0xf);
                }
            }
            // `flags = x0 & 3` writes the flags of a result, not an order.
            Some(Condition::Field(_)) if name == "flags" => return false,
            Some(Condition::Field(field)) => {
                self.flags[field.index()] = Nzcv::of_order(value.bits);
            }
            Some(Condition::Bit(field)) => self.flags[field.index()] = None,
            None => return false,
        }
        true
    }

    /// Writes the whole product `value` to the registers `high` and `low`,
    /// as `edx:eax = eax u* ecx`.
    pub(super) fn assign_pair(
        &mut self,
        high: &Expr,
        low: &Expr,
        value: &Expr,
    ) -> Result<(), Stop> {
        let (high @ Place::Register(_), low @ Place::Register(_)) =
            (&build::place_of(high), &build::place_of(low))
        else {
            return Err(Stop::Unsupported("a pair of no two registers"));
        };
        let Expr::Binary(op, left, right) = value else {
            return Err(Stop::Unsupported("a write to a pair that is no product"));
        };
        let signed = match op {
            BinaryOp::Multiply => Signedness::Signed,
            BinaryOp::UnsignedMultiply => Signedness::Unsigned,
            BinaryOp::Add
            | BinaryOp::Subtract
            | BinaryOp::Scale
            | BinaryOp::Divide
            | BinaryOp::And
            | BinaryOp::Or
            | BinaryOp::Xor
            | BinaryOp::Shift(..)
            | BinaryOp::Compare(_)
            | BinaryOp::UnsignedDivide
            | BinaryOp::Remainder
            | BinaryOp::UnsignedRemainder => {
                return Err(Stop::Unsupported("a write to a pair that is no product"));
            }
        };
        let width = self.pair_width(low)?;
        let factor = |word: Word| match signed {
            Signedness::Signed => i128::from(extend(&word.bits, width, signed) as i64),
            Signedness::Unsigned => i128::from(word.bits & width.mask()),
        };
        let (left, right) = (self.word(left, width)?, self.word(right, width)?);
        // Two unsigned factors of 64 bits need all 128 bits of the product.
        let product = factor(left).wrapping_mul(factor(right)) as u128;
        let half = |bits: u128| Value::Word(Word::of_width(bits as u64 & width.mask(), width));
        self.write(low, half(product))?;
        self.write(high, half(product >> width.bits()))
    }

    /// Writes the quotient and the remainder of the divide `value`, as `eax,
    /// edx = div(edx:eax, ecx)`.
    pub(super) fn assign_divide(
        &mut self,
        quotient: &Place,
        remainder: &Place,
        value: &Expr,
    ) -> Result<(), Stop> {
        let unsupported = Stop::Unsupported("two places for one value that is no load");
        let Expr::Apply(name, arguments) = value else { return Err(unsupported) };
        let (Expr::Name(name), [Expr::Pair { high, low }, divisor]) =
            (&**name, arguments.as_slice())
        else {
            return Err(unsupported);
        };
        let width = self.pair_width(quotient)?;
        let (high, low) = (self.word(high, width)?, self.word(low, width)?);
        let divisor = self.word(divisor, width)?.bits & width.mask();
        let dividend = u128::from(high.bits & width.mask()) << width.bits()
            | u128::from(low.bits & width.mask());
        let trap = Stop::Unsupported("a divide that traps");
        if divisor == 0 {
            return Err(trap);
        }
        let (whole, rest) = match name.as_str() {
            "div" => (dividend / u128::from(divisor), dividend % u128::from(divisor)),
            "idiv" => {
                let unused = 128 - 2 * width.bits();
                let dividend = ((dividend << unused) as i128) >> unused;
                let divisor = i128::from(extend(&divisor, width, Signedness::Signed) as i64);
                let whole = dividend.checked_div(divisor).ok_or(trap.clone())?;
                let half = 1_i128 << (width.bits() - 1);
                if !(-half..half).contains(&whole) {
                    return Err(trap);
                }
                (whole as u128 & u128::from(width.mask()), (dividend % divisor) as u128)
            }
            _ => return Err(unsupported),
        };
        // The quotient must fit its register.
        if whole > u128::from(width.mask()) {
            return Err(trap);
        }
        let half = |bits: u128| Value::Word(Word::of_width(bits as u64 & width.mask(), width));
        self.write(quotient, half(whole))?;
        self.write(remainder, half(rest))
    }

    /// Writes each of `values` to the other one of `places`, as `eax, ecx =
    /// xchg(eax, ecx)`.
    pub(super) fn assign_swap(
        &mut self,
        places: [&Place; 2],
        values: [&Expr; 2],
    ) -> Result<(), Stop> {
        let [first, second] = places;
        let [left, right] = values;
        let width = self.pair_width(first)?;
        let left = self.word(left, width)?;
        let right = self.word(right, width)?;
        self.write(first, Value::Word(right))?;
        self.write(second, Value::Word(left))
    }

    /// The width of the register `place`, one of two that a line writes.
    fn pair_width(&self, place: &Place) -> Result<Width, Stop> {
        super::register_name(place)
            .and_then(|name| self.register_width(name))
            .ok_or_else(|| Stop::UnknownName(place.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use hereticus_arch::Arch;
    use hereticus_il::arch::powerpc::PowerPc;
    use hereticus_il::arch::x86::X86;
    use hereticus_recovery::arch::decode_all;
    use rstest::rstest;

    use super::super::Program;
    use super::super::single::State;
    use super::*;

    /// What the instruction `code` leaves of `before`.
    fn run(arch: &dyn Arch, code: &[u8], before: &State) -> Result<State, Stop> {
        let (insns, _) = decode_all(arch, code, 0x1000);
        let program = Program::il(arch, code, &insns, None).expect("its registers are known");
        program.run_first_line(before)
    }

    fn state(registers: &[(&str, u64)]) -> State {
        let registers = registers.iter().map(|(name, value)| (name.to_string(), *value)).collect();
        State { registers, ..State::default() }
    }

    /// The expected values are those of the x86 manual, for `div ecx` and
    /// `idiv ecx` of `edx:eax`, and `mul ecx` and `imul ecx`.
    #[rstest]
    #[case::unsigned_product(&[0xf7, 0xe1], [0xffff_ffff, 7, 2], [0xffff_fffe, 1])]
    #[case::signed_product(&[0xf7, 0xe9], [0xffff_ffff, 7, 2], [0xffff_fffe, 0xffff_ffff])]
    #[case::unsigned_divide(&[0xf7, 0xf1], [5, 1, 16], [0x1000_0000, 5])]
    #[case::signed_divide(&[0xf7, 0xf9], [0xffff_fff9, 0xffff_ffff, 2], [0xffff_fffd, 0xffff_ffff])]
    fn a_product_and_a_dividend_take_two_registers(
        #[case] code: &[u8],
        #[case] inputs: [u64; 3],
        #[case] results: [u64; 2],
    ) {
        let ([eax, edx, ecx], [low, high]) = (inputs, results);
        let before = state(&[("eax", eax), ("edx", edx), ("ecx", ecx)]);
        let after = run(&X86::BITS32, code, &before).expect("it runs");
        assert_eq!(after.registers, state(&[("eax", low), ("edx", high), ("ecx", ecx)]).registers);
    }

    #[rstest]
    #[case::whole(&[0x48, 0x87, 0xc8], [0x1_2345_6789, 7], [7, 0x1_2345_6789])]
    #[case::clears_the_top(&[0x87, 0xc8], [0x1_2345_6789, 7], [7, 0x2345_6789])]
    #[case::keeps_the_top(&[0x86, 0xc8], [0x1122, 0x3344], [0x1144, 0x3322])]
    #[case::one_register(&[0x86, 0xe0], [0x1122, 0x3344], [0x2211, 0x3344])]
    fn a_swap_writes_both_places(
        #[case] code: &[u8],
        #[case] inputs: [u64; 2],
        #[case] results: [u64; 2],
    ) {
        let registers = |[rax, rcx]: [u64; 2]| state(&[("rax", rax), ("rcx", rcx)]);
        let after = run(&X86::BITS64, code, &registers(inputs)).expect("it runs");
        assert_eq!(after.registers, registers(results).registers);
    }

    #[rstest]
    #[case::by_zero(&[0xf7, 0xf1], [1, 0, 0])]
    #[case::too_large(&[0xf7, 0xf1], [0, 2, 1])]
    #[case::too_large_signed(&[0xf7, 0xf9], [0x8000_0000, 0xffff_ffff, 0xffff_ffff])]
    fn a_divide_that_traps_does_not_run(#[case] code: &[u8], #[case] inputs: [u64; 3]) {
        let [eax, edx, ecx] = inputs;
        let before = state(&[("eax", eax), ("edx", edx), ("ecx", ecx)]);
        assert_eq!(run(&X86::BITS32, code, &before), Err(Stop::Unsupported("a divide that traps")));
    }

    /// `mfcr r12` reads each field, and `mtcrf` writes what it read back.
    #[test]
    fn the_condition_register_keeps_its_fields_over_a_word() {
        let mut before = state(&[("r12", 0)]);
        // Less, greater and equal, as N, Z, C and V.
        let fields = [0b1000, 0b0010, 0b0110, 0b1000, 0b0010, 0b0110, 0b1000, 0b0010];
        before.flags = fields.map(Some);
        let read = run(&PowerPc::BIG, &0x7d80_0026_u32.to_be_bytes(), &before).expect("it runs");
        assert_eq!(read.registers["r12"], 0x8428_4284);
        let word = State { flags: [None; 8], ..read };
        let all = run(&PowerPc::BIG, &0x7d8f_f120_u32.to_be_bytes(), &word).expect("it runs");
        assert_eq!(all.flags, before.flags);
        // mtocrf 0x20, r12 writes `cr2` alone.
        let one = run(&PowerPc::BIG, &0x7d92_0120_u32.to_be_bytes(), &word).expect("it runs");
        assert_eq!(one.flags[2], before.flags[2]);
        assert_eq!(one.flags.iter().flatten().count(), 1);
    }

    /// A bit that `crclr` clears leaves its field unknown, and no other.
    #[test]
    fn a_change_of_one_bit_forgets_its_field() {
        let before = State { flags: [Some(0b0010); 8], ..State::default() };
        let after = run(&PowerPc::BIG, &0x4cc6_3182_u32.to_be_bytes(), &before).expect("it runs");
        let known: Vec<bool> = after.flags.iter().map(Option::is_some).collect();
        assert_eq!(known, [true, false, true, true, true, true, true, true]);
    }
}
