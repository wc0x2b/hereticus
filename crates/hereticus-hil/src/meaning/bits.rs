//! The operations of the evaluator, over any representation of a value of 64
//! bits: [`Bits`] says what a representation can do. A run on concrete inputs
//! takes `u64`. An implementation that holds a term of a solver would give
//! the value of a fold for all inputs.

use super::lines::FlagCond;
use super::registers::Carry;
use super::{Nzcv, Stop, Value, Word};
use crate::tree::{BinaryOp, Relation, Shift, Signedness, UnaryOp};
use hereticus_il::Width;

/// Whether something holds, as a representation of values tells it.
pub trait Truth: Clone {
    /// The truth value that is known to be `holds`.
    fn known(holds: bool) -> Self;
    fn not(&self) -> Self;
    fn and(&self, other: &Self) -> Self;
    fn or(&self, other: &Self) -> Self;
    /// Whether both hold, or neither does.
    fn same(&self, other: &Self) -> Self;
}

impl Truth for bool {
    fn known(holds: bool) -> Self {
        holds
    }

    fn not(&self) -> Self {
        !*self
    }

    fn and(&self, other: &Self) -> Self {
        *self && *other
    }

    fn or(&self, other: &Self) -> Self {
        *self || *other
    }

    fn same(&self, other: &Self) -> Self {
        self == other
    }
}

/// A value of 64 bits.
pub trait Bits: Clone {
    /// What a comparison of two values gives.
    type Truth: Truth;

    /// The value that is known to be `bits`.
    fn known(bits: u64) -> Self;
    /// The number that the value is on all inputs, where it is one.
    fn as_known(&self) -> Option<u64>;
    fn add(&self, other: &Self) -> Self;
    fn sub(&self, other: &Self) -> Self;
    fn mul(&self, other: &Self) -> Self;
    /// The quotient of two unsigned values, and zero for a divisor of zero.
    fn div(&self, other: &Self) -> Self;
    /// The quotient of two signed values, rounded toward zero, zero for a
    /// divisor of zero, and the least value for itself and -1.
    fn signed_div(&self, other: &Self) -> Self;
    /// The remainder of two unsigned values, and zero for a divisor of zero.
    fn rem(&self, other: &Self) -> Self;
    /// The remainder of two signed values, and zero for a divisor of zero,
    /// and for the least value and -1.
    fn signed_rem(&self, other: &Self) -> Self;
    fn and(&self, other: &Self) -> Self;
    fn or(&self, other: &Self) -> Self;
    fn xor(&self, other: &Self) -> Self;
    fn not(&self) -> Self;
    /// `self` shifted left by `amount`, which is below 64.
    fn shl(&self, amount: &Self) -> Self;
    /// `self` shifted right by `amount`, which is below 64, with zeros from
    /// the top.
    fn shr(&self, amount: &Self) -> Self;
    /// `self` shifted right by `amount`, which is below 64, with its sign
    /// from the top.
    fn sar(&self, amount: &Self) -> Self;
    fn equals(&self, other: &Self) -> Self::Truth;
    /// Whether `self` is below `other`, both unsigned.
    fn below(&self, other: &Self) -> Self::Truth;
    /// Whether `self` is below `other`, both signed.
    fn signed_below(&self, other: &Self) -> Self::Truth;
    /// `then` where `truth` holds, and else `otherwise`.
    fn select(truth: &Self::Truth, then: &Self, otherwise: &Self) -> Self;
}

impl Bits for u64 {
    type Truth = bool;

    fn known(bits: u64) -> Self {
        bits
    }

    fn as_known(&self) -> Option<u64> {
        Some(*self)
    }

    fn add(&self, other: &Self) -> Self {
        self.wrapping_add(*other)
    }

    fn sub(&self, other: &Self) -> Self {
        self.wrapping_sub(*other)
    }

    fn mul(&self, other: &Self) -> Self {
        self.wrapping_mul(*other)
    }

    fn div(&self, other: &Self) -> Self {
        self.checked_div(*other).unwrap_or(0)
    }

    fn signed_div(&self, other: &Self) -> Self {
        match *other {
            0 => 0,
            divisor => (*self as i64).wrapping_div(divisor as i64) as u64,
        }
    }

    fn rem(&self, other: &Self) -> Self {
        self.checked_rem(*other).unwrap_or(0)
    }

    fn signed_rem(&self, other: &Self) -> Self {
        (*self as i64).checked_rem(*other as i64).unwrap_or(0) as u64
    }

    fn and(&self, other: &Self) -> Self {
        self & other
    }

    fn or(&self, other: &Self) -> Self {
        self | other
    }

    fn xor(&self, other: &Self) -> Self {
        self ^ other
    }

    fn not(&self) -> Self {
        !self
    }

    fn shl(&self, amount: &Self) -> Self {
        self << amount
    }

    fn shr(&self, amount: &Self) -> Self {
        self >> amount
    }

    fn sar(&self, amount: &Self) -> Self {
        ((*self as i64) >> amount) as u64
    }

    fn equals(&self, other: &Self) -> bool {
        self == other
    }

    fn below(&self, other: &Self) -> bool {
        self < other
    }

    fn signed_below(&self, other: &Self) -> bool {
        (*self as i64) < (*other as i64)
    }

    fn select(truth: &bool, then: &Self, otherwise: &Self) -> Self {
        if *truth { *then } else { *otherwise }
    }
}

/// The low `count` bits of a mask, where `count` is 1 to 64.
fn ones(count: u32) -> u64 {
    u64::MAX >> (64 - count)
}

/// 1 where `truth` holds, and else 0.
fn bit_of<B: Bits>(truth: &B::Truth) -> B {
    B::select(truth, &B::known(1), &B::known(0))
}

/// Whether bit `index` of `value` is set.
fn bit_is_set<B: Bits>(value: &B, index: u32) -> B::Truth {
    let bit = value.shr(&B::known(u64::from(index))).and(&B::known(1));
    bit.equals(&B::known(1))
}

/// The low `width` bits of `bits`, read as a signed number, over 64 bits.
fn sign_extend<B: Bits>(bits: &B, width: u32) -> B {
    let unused = B::known(u64::from(64 - width));
    bits.shl(&unused).sar(&unused)
}

/// The value of `bits` of `from`, widened to 64 bits.
pub fn extend<B: Bits>(bits: &B, from: Width, signed: Signedness) -> B {
    match signed {
        Signedness::Unsigned => bits.and(&B::known(from.mask())),
        Signedness::Signed => sign_extend(bits, from.bits().min(64)),
    }
}

impl<B: Bits> Word<B> {
    pub(super) fn new(bits: B, width: Option<Width>) -> Self {
        let bits = match width {
            Some(width) => bits.and(&B::known(width.mask())),
            None => bits,
        };
        Self { bits, width }
    }

    pub(super) fn of_width(bits: B, width: Width) -> Self {
        Self::new(bits, Some(width))
    }
}

impl<T: Truth> Nzcv<T> {
    /// The flags of `left - right` at `width`.
    pub(super) fn of_compare<B: Bits<Truth = T>>(
        left: Word<B>,
        right: Word<B>,
        width: Width,
    ) -> Self {
        let mask = B::known(width.mask());
        let (left, right) = (left.bits.and(&mask), right.bits.and(&mask));
        let difference = left.sub(&right).and(&mask);
        let top = width.bits() - 1;
        Self {
            negative: bit_is_set(&difference, top),
            zero: difference.equals(&B::known(0)),
            carry: left.below(&right).not(),
            overflow: bit_is_set(&left.xor(&right).and(&left.xor(&difference)), top),
        }
    }

    /// The flags of `left + right` at `width`, where `carry` says how the
    /// carry out of the sum reads in the terms of a compare.
    pub(super) fn of_sum<B: Bits<Truth = T>>(
        left: Word<B>,
        right: Word<B>,
        width: Width,
        carry: Carry,
    ) -> Self {
        let mask = B::known(width.mask());
        let (left, right) = (left.bits.and(&mask), right.bits.and(&mask));
        let sum = left.add(&right).and(&mask);
        let top = width.bits() - 1;
        // A sum that lost its carry is below each of its parts.
        let carried = sum.below(&left);
        Self {
            negative: bit_is_set(&sum, top),
            zero: sum.equals(&B::known(0)),
            carry: match carry {
                Carry::OnSum => carried,
                Carry::Borrow => carried.not(),
            },
            overflow: bit_is_set(&left.xor(&sum).and(&right.xor(&sum)), top),
        }
    }

    /// The flags where the signed conditions read the unsigned order. A
    /// field of the PowerPC condition register holds one order, and the
    /// compare that writes it chooses which: `lt` after `cmplw` is less
    /// with no sign.
    pub(super) fn with_unsigned_order(self) -> Self {
        Self { negative: self.carry.not(), overflow: T::known(false), ..self }
    }

    /// The flags that `nzcv(n)` of `ccmp` names, as four bits.
    pub(super) fn of_bits<B: Bits<Truth = T>>(bits: &B) -> Self {
        Self {
            negative: bit_is_set(bits, 3),
            zero: bit_is_set(bits, 2),
            carry: bit_is_set(bits, 1),
            overflow: bit_is_set(bits, 0),
        }
    }

    /// Whether the flags hold `cond`.
    pub(super) fn holds(&self, cond: FlagCond) -> T {
        let Self { negative, zero, carry, overflow } = self;
        let at_least = negative.same(overflow);
        match cond {
            FlagCond::Equal => zero.clone(),
            FlagCond::NotEqual => zero.not(),
            FlagCond::CarrySet => carry.clone(),
            FlagCond::CarryClear => carry.not(),
            FlagCond::Negative => negative.clone(),
            FlagCond::NotNegative => negative.not(),
            FlagCond::Overflow => overflow.clone(),
            FlagCond::NoOverflow => overflow.not(),
            FlagCond::UnsignedGreater => carry.and(&zero.not()),
            FlagCond::UnsignedLessOrEqual => carry.not().or(zero),
            FlagCond::SignedGreaterOrEqual => at_least,
            FlagCond::SignedLess => at_least.not(),
            FlagCond::SignedGreater => zero.not().and(&at_least),
            FlagCond::SignedLessOrEqual => zero.or(&at_least.not()),
            FlagCond::Always => T::known(true),
        }
    }
}

/// The value of the operation `op` on one value.
pub fn unary<B: Bits>(op: UnaryOp, value: Word<B>) -> Word<B> {
    let zero = B::known(0);
    match op {
        UnaryOp::Negate => Word::new(zero.sub(&value.bits), value.width),
        UnaryOp::Not => Word::new(value.bits.not(), value.width),
        UnaryOp::LogicalNot => Word::new(bit_of(&value.bits.equals(&zero)), None),
    }
}

/// The value of the operation `op` on two values.
pub fn binary<B: Bits>(op: BinaryOp, left: Word<B>, right: Word<B>) -> Word<B> {
    // A shift has the width of what it shifts: `1 << cl` shifts a constant
    // by an amount of 8 bits, and gives no 8-bit result.
    let width = match op {
        BinaryOp::Shift(..) => left.width,
        BinaryOp::Add
        | BinaryOp::Subtract
        | BinaryOp::Multiply
        | BinaryOp::Scale
        | BinaryOp::Divide
        | BinaryOp::And
        | BinaryOp::Or
        | BinaryOp::Xor
        | BinaryOp::Compare(_)
        | BinaryOp::UnsignedMultiply
        | BinaryOp::UnsignedDivide
        | BinaryOp::Remainder
        | BinaryOp::UnsignedRemainder => wider(left.width, right.width),
    };
    let bits = width.unwrap_or(Width::Bits64).bits().min(64);
    let mask = B::known(ones(bits));
    let (a, b) = (left.bits.and(&mask), right.bits.and(&mask));
    let count = B::known(u64::from(bits));
    let amount = right.bits.rem(&count);
    let signed = |value: &B| sign_extend(value, bits);
    let result = match op {
        BinaryOp::Add => a.add(&b),
        BinaryOp::Subtract => a.sub(&b),
        BinaryOp::Multiply | BinaryOp::Scale | BinaryOp::UnsignedMultiply => a.mul(&b),
        // AArch64 gives zero for a divide by zero.
        BinaryOp::UnsignedDivide => a.div(&b),
        BinaryOp::Divide => signed(&a).signed_div(&signed(&b)),
        BinaryOp::UnsignedRemainder => a.rem(&b),
        BinaryOp::Remainder => signed(&a).signed_rem(&signed(&b)),
        BinaryOp::And => a.and(&b),
        BinaryOp::Or => a.or(&b),
        BinaryOp::Xor => a.xor(&b),
        BinaryOp::Shift(Shift::Left, _) => a.shl(&amount),
        BinaryOp::Shift(Shift::Right, _) => a.shr(&amount),
        BinaryOp::Shift(Shift::RightArithmetic, _) => signed(&a).sar(&amount),
        BinaryOp::Shift(Shift::RotateRight, _) => {
            // A rotate by 0 shifts left by 0 too, and keeps the value.
            a.shr(&amount).or(&a.shl(&count.sub(&amount).rem(&count)))
        }
        BinaryOp::Compare(relation) => {
            let (sa, sb) = (signed(&a), signed(&b));
            let holds = match relation {
                Relation::Equal => a.equals(&b),
                Relation::NotEqual => a.equals(&b).not(),
                Relation::Less => sa.signed_below(&sb),
                Relation::LessOrEqual => sb.signed_below(&sa).not(),
                Relation::Greater => sb.signed_below(&sa),
                Relation::GreaterOrEqual => sa.signed_below(&sb).not(),
                Relation::UnsignedLess => a.below(&b),
                Relation::UnsignedLessOrEqual => b.below(&a).not(),
                Relation::UnsignedGreater => b.below(&a),
                Relation::UnsignedGreaterOrEqual => a.below(&b).not(),
            };
            return Word::new(bit_of(&holds), None);
        }
    };
    Word::new(result, width)
}

/// The wider of two widths. A value with no width takes the width of the
/// other.
fn wider(left: Option<Width>, right: Option<Width>) -> Option<Width> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (one, None) | (None, one) => one,
    }
}

/// The high 64 bits of the product of two unsigned values, from the products
/// of their halves.
fn high_product<B: Bits>(left: &B, right: &B) -> B {
    let (half, low) = (B::known(32), B::known(ones(32)));
    let parts = |value: &B| (value.shr(&half), value.and(&low));
    let ((lh, ll), (rh, rl)) = (parts(left), parts(right));
    let cross = lh.mul(&rl).add(&ll.mul(&rl).shr(&half));
    let middle = ll.mul(&rh).add(&cross.and(&low));
    lh.mul(&rh).add(&cross.shr(&half)).add(&middle.shr(&half))
}

/// The high 64 bits of the product of two signed values. Read as unsigned, a
/// negative value is 2^64 too large, which adds the other value to the high
/// half.
fn signed_high_product<B: Bits>(left: &B, right: &B) -> B {
    let excess = |sign: &B, other: &B| sign.sar(&B::known(63)).and(other);
    high_product(left, right).sub(&excess(left, right)).sub(&excess(right, left))
}

/// How many of the low `width` bits of `value` are zero above the first set
/// one.
fn leading_zeros<B: Bits>(value: &B, width: u32) -> B {
    // The highest set bit decides, so it comes last.
    (0..width).fold(B::known(u64::from(width)), |count, index| {
        B::select(&bit_is_set(value, index), &B::known(u64::from(width - 1 - index)), &count)
    })
}

/// The low `width` bits of `value`, with their parts of `part` bits in
/// reverse order.
fn swapped<B: Bits>(value: &B, width: u32, part: u32) -> B {
    let mask = B::known(ones(part));
    let at = |index: u32| B::known(u64::from(index * part));
    let count = width / part;
    (0..count).fold(B::known(0), |swapped, index| {
        swapped.or(&value.shr(&at(index)).and(&mask).shl(&at(count - 1 - index)))
    })
}

/// How many of the low `width` bits of `value` are set.
fn set_bits<B: Bits>(value: &B, width: u32) -> B {
    (0..width).fold(B::known(0), |count, index| {
        count.add(&value.shr(&B::known(u64::from(index))).and(&B::known(1)))
    })
}

/// The one bit that an operation of RISC-V on a register of `width` names
/// by `index`, which it reads modulo the width.
fn bit_at<B: Bits>(index: &Word<B>, width: Width) -> B {
    B::known(1).shl(&index.bits.rem(&B::known(u64::from(width.bits()))))
}

/// The low word of `value` in both halves, so that a rotate of 64 bits turns
/// both copies at once.
fn twice<B: Bits>(value: &B) -> B {
    let low = value.and(&B::known(ones(32)));
    low.shl(&B::known(32)).or(&low)
}

/// An operation that the IL spells as a function, by its name. `None`
/// where `name` is no such operation, so that it is a call.
pub fn operation<B: Bits>(
    name: &str,
    arguments: &[Word<B>],
    pointer: Width,
) -> Option<Result<Value<B>, Stop>> {
    let word = |bits: B| Ok(Value::Word(Word::of_width(bits, pointer)));
    let known = |word: &Word<B>| word.bits.as_known();
    let low = |value: &B, width: u32| value.and(&B::known(ones(width)));
    // A value over 64 bits, with the sign of its own width.
    let whole = |value: &Word<B>| {
        extend(&value.bits, value.width.unwrap_or(Width::Bits64), Signedness::Signed)
    };
    // An instruction holds the place of a field as a constant.
    let field = |lsb: &Word<B>, width: &Word<B>| -> Result<(B, u32), Stop> {
        match (known(lsb), known(width)) {
            (Some(lsb), Some(width @ 1..=64)) if lsb <= 64 - width => {
                Ok((B::known(lsb), width as u32))
            }
            _ => Err(Stop::Unsupported("a bit field outside 64 bits")),
        }
    };
    // `dest` with the field at `lsb` taken from the low bits of `source`.
    let inserted = |dest: &Word<B>, source: &B, lsb: &B, width: u32| {
        let mask = B::known(ones(width)).shl(lsb);
        let bits = dest.bits.and(&mask.not()).or(&source.shl(lsb).and(&mask));
        Value::Word(Word::new(bits, dest.width))
    };
    let outside = || Err(Stop::Unsupported("a field outside its register"));
    let masked = |rotated: Option<(B, u64)>| {
        rotated.map_or_else(outside, |(rotated, mask)| word(rotated.and(&B::known(mask))))
    };
    let merged = |dest: &Word<B>, rotated: Option<(B, u64)>| {
        rotated.map_or_else(outside, |(rotated, mask)| {
            word(rotated.and(&B::known(mask)).or(&dest.bits.and(&B::known(!mask))))
        })
    };
    Some(match (name, arguments) {
        ("compare", [left, right]) => {
            let width = wider(left.width, right.width).unwrap_or(pointer);
            Ok(Value::Flags(Nzcv::of_compare(left.clone(), right.clone(), width)))
        }
        // The x86 `bt` copies one bit into the carry, which reads as a
        // borrow, so the compare it stands for holds the bit negated.
        ("bt", [value, index]) => {
            let count = B::known(u64::from(value.width.unwrap_or(pointer).bits()));
            let bit = value.bits.shr(&index.bits.rem(&count)).and(&B::known(1));
            let clear = <B::Truth as Truth>::known(false);
            Ok(Value::Flags(Nzcv {
                negative: clear.clone(),
                zero: clear.clone(),
                carry: bit.equals(&B::known(0)),
                overflow: clear,
            }))
        }
        ("nzcv", [bits]) => Ok(Value::Flags(Nzcv::of_bits(&bits.bits))),
        // The x86 `movsx` and `movzx` widen from the width of their source.
        ("movsx", [value]) => {
            word(extend(&value.bits, value.width.unwrap_or(pointer), Signedness::Signed))
        }
        ("movzx", [value]) => word(value.bits.clone()),
        ("movsxd", [value]) => word(extend(&value.bits, Width::Bits32, Signedness::Signed)),
        ("sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" | "uxtw", [value]) => {
            let (from, signed) = match name {
                "sxtb" => (Width::Bits8, Signedness::Signed),
                "sxth" => (Width::Bits16, Signedness::Signed),
                "sxtw" => (Width::Bits32, Signedness::Signed),
                "uxtb" => (Width::Bits8, Signedness::Unsigned),
                "uxth" => (Width::Bits16, Signedness::Unsigned),
                _ => (Width::Bits32, Signedness::Unsigned),
            };
            word(extend(&value.bits, from, signed))
        }
        // The low byte of each half, widened to the half.
        ("uxtb16", [value]) => word(value.bits.and(&B::known(0x00ff_00ff))),
        ("sxtb16", [value]) => {
            let sixteen = B::known(16);
            let half =
                |byte: &B| extend(byte, Width::Bits8, Signedness::Signed).and(&B::known(0xffff));
            word(half(&value.bits).or(&half(&value.bits.shr(&sixteen)).shl(&sixteen)))
        }
        // `uxtah r2, r6, r0` of A32 adds the low half of `r0`, widened, to
        // `r6`.
        ("sxtab" | "sxtah" | "uxtab" | "uxtah", [base, value]) => {
            let (from, signed) = match name {
                "sxtab" => (Width::Bits8, Signedness::Signed),
                "sxtah" => (Width::Bits16, Signedness::Signed),
                "uxtab" => (Width::Bits8, Signedness::Unsigned),
                _ => (Width::Bits16, Signedness::Unsigned),
            };
            word(base.bits.add(&extend(&value.bits, from, signed)))
        }
        // The fields of `ubfx x0, x1, #lsb, #width` and its kin, as the MIPS
        // `ext rt, rs, pos, size`.
        ("ubfx" | "ext", [value, lsb, width]) => {
            field(lsb, width).and_then(|(lsb, width)| word(low(&value.bits.shr(&lsb), width)))
        }
        ("sbfx", [value, lsb, width]) => field(lsb, width)
            .and_then(|(lsb, width)| word(sign_extend(&value.bits.shr(&lsb), width))),
        ("ubfiz", [value, lsb, width]) => {
            field(lsb, width).and_then(|(lsb, width)| word(low(&value.bits, width).shl(&lsb)))
        }
        ("sbfiz", [value, lsb, width]) => field(lsb, width)
            .and_then(|(lsb, width)| word(sign_extend(&value.bits, width).shl(&lsb))),
        ("bfi" | "ins", [dest, source, lsb, width]) => {
            field(lsb, width).map(|(lsb, width)| inserted(dest, &source.bits, &lsb, width))
        }
        // The A32 `bfc` clears a field.
        ("bfc", [dest, lsb, width]) => {
            field(lsb, width).map(|(lsb, width)| inserted(dest, &B::known(0), &lsb, width))
        }
        ("bfxil", [dest, source, lsb, width]) => field(lsb, width)
            .map(|(lsb, width)| inserted(dest, &source.bits.shr(&lsb), &B::known(0), width)),
        // The sign extensions of MIPS and PowerPC, and the MIPS swap of the
        // bytes in each halfword.
        ("seb" | "extsb", [value]) => word(extend(&value.bits, Width::Bits8, Signedness::Signed)),
        ("seh" | "extsh", [value]) => word(extend(&value.bits, Width::Bits16, Signedness::Signed)),
        ("extsw", [value]) => word(extend(&value.bits, Width::Bits32, Signedness::Signed)),
        ("wsbh", [value]) => {
            let (byte, mask) = (B::known(8), B::known(0x00ff_00ff));
            word(value.bits.and(&mask).shl(&byte).or(&value.bits.shr(&byte).and(&mask)))
        }
        // PowerPC: a count of the leading zeros, and the high half of a
        // product.
        ("cntlzw", [value]) => word(leading_zeros(&value.bits, 32)),
        ("cntlzd", [value]) => word(leading_zeros(&value.bits, 64)),
        ("mulhwu", [left, right]) => {
            word(low(&left.bits, 32).mul(&low(&right.bits, 32)).shr(&B::known(32)))
        }
        ("mulhw", [left, right]) => {
            let product = sign_extend(&left.bits, 32).mul(&sign_extend(&right.bits, 32));
            word(product.sar(&B::known(32)))
        }
        ("mulhdu" | "umulh", [left, right]) => word(high_product(&left.bits, &right.bits)),
        ("mulhd" | "smulh", [left, right]) => {
            word(signed_high_product(&whole(left), &whole(right)))
        }
        // The rotates of PowerPC, each under a mask whose bits count from the
        // top: see [`rotated_word`].
        ("rlwinm", [value, shift, begin, end]) => {
            masked(rotated_word(value, known(shift), known(begin), known(end)))
        }
        ("rotlwi", [value, shift]) => masked(rotated_word(value, known(shift), Some(0), Some(31))),
        ("extlwi", [value, count, start]) => {
            let end = known(count).map(|count| count.wrapping_sub(1));
            masked(rotated_word(value, known(start), Some(0), end))
        }
        ("rlwimi", [dest, value, shift, begin, end]) => {
            merged(dest, rotated_word(value, known(shift), known(begin), known(end)))
        }
        ("rldicl", [value, shift, begin]) => {
            masked(rotated_double(value, &shift.bits, known(begin), Some(63)))
        }
        ("rldcl", [value, shift, begin]) => {
            masked(rotated_double(value, &low(&shift.bits, 6), known(begin), Some(63)))
        }
        ("rldicr", [value, shift, end]) => {
            masked(rotated_double(value, &shift.bits, Some(0), known(end)))
        }
        ("rldic", [value, shift, begin]) => {
            let end = known(shift).map(|shift| 63_u64.wrapping_sub(shift));
            masked(rotated_double(value, &shift.bits, known(begin), end))
        }
        ("rldimi", [dest, value, shift, begin]) => {
            let end = known(shift).map(|shift| 63_u64.wrapping_sub(shift));
            merged(dest, rotated_double(value, &shift.bits, known(begin), end))
        }
        // MIPS64: a word with its sign over the register, the fields and the
        // swaps of a doubleword, the counts, and the arithmetic of Octeon.
        // Octeon names a field by its last bit, counted from its first.
        ("sext32", [value]) => word(extend(&value.bits, Width::Bits32, Signedness::Signed)),
        ("dext", [value, lsb, width]) => {
            field(lsb, width).and_then(|(lsb, width)| word(low(&value.bits.shr(&lsb), width)))
        }
        ("dins", [dest, source, lsb, width]) => field(lsb, width).and_then(|(lsb, width)| {
            let mask = B::known(ones(width)).shl(&lsb);
            word(dest.bits.and(&mask.not()).or(&source.bits.shl(&lsb).and(&mask)))
        }),
        ("cins", [value, lsb, last]) => match (known(lsb), known(last)) {
            // A field that runs past the top of the register loses the rest.
            (Some(lsb @ 0..=63), Some(last @ 0..=63)) => {
                word(low(&value.bits, last as u32 + 1).shl(&B::known(lsb)))
            }
            _ => outside(),
        },
        ("exts", [value, lsb, last]) => match (known(lsb), known(last)) {
            (Some(lsb @ 0..=63), Some(last)) => {
                let up = 63 - lsb.saturating_add(last).min(63);
                word(value.bits.shl(&B::known(up)).sar(&B::known(up + lsb)))
            }
            _ => outside(),
        },
        ("dsbh", [value]) => {
            let (byte, mask) = (B::known(8), B::known(0x00ff_00ff_00ff_00ff));
            word(value.bits.and(&mask).shl(&byte).or(&value.bits.shr(&byte).and(&mask)))
        }
        ("dshd", [value]) => word(swapped(&value.bits, 64, 16)),
        ("dclz", [value]) => word(leading_zeros(&value.bits, 64)),
        ("dclo", [value]) => word(leading_zeros(&value.bits.not(), 64)),
        ("baddu", [left, right]) => word(low(&left.bits.add(&right.bits), 8)),
        ("pop", [value]) => word(set_bits(&value.bits, 32)),
        ("dpop", [value]) => word(set_bits(&value.bits, 64)),
        // The swaps of every byte: the x86 `bswap`, and the byte-reversed
        // loads and stores of PowerPC.
        ("bswap", [value]) => match value.width {
            Some(Width::Bits64) => word(swapped(&value.bits, 64, 8)),
            _ => word(swapped(&value.bits, 32, 8)),
        },
        ("bswap16", [value]) => word(swapped(&value.bits, 16, 8)),
        ("bswap32", [value]) => word(swapped(&value.bits, 32, 8)),
        ("bswap64", [value]) => word(swapped(&value.bits, 64, 8)),
        // RISC-V: the smaller or the larger of two values, a rotate to the
        // left, the operations on one bit, and a value that a condition
        // clears.
        ("min" | "max" | "minu" | "maxu", [left, right]) => {
            let (left, right) = match name {
                "min" | "max" => (whole(left), whole(right)),
                _ => (left.bits.clone(), right.bits.clone()),
            };
            let left_is_less = match name {
                "min" | "max" => left.signed_below(&right),
                _ => left.below(&right),
            };
            word(match name {
                "min" | "minu" => B::select(&left_is_less, &left, &right),
                _ => B::select(&left_is_less, &right, &left),
            })
        }
        ("rol", [value, amount]) => {
            let width = value.width.unwrap_or(pointer);
            let rotated = match width {
                Width::Bits8 | Width::Bits16 => {
                    let bits = B::known(u64::from(width.bits()));
                    let whole = value.bits.and(&B::known(width.mask()));
                    let amount = amount.bits.rem(&bits);
                    whole.shl(&amount).or(&whole.shr(&bits.sub(&amount)))
                }
                Width::Bits32 => rotated_left(&twice(&value.bits), &low(&amount.bits, 5)),
                Width::Bits64 | Width::Bits128 => rotated_left(&value.bits, &low(&amount.bits, 6)),
            };
            word(rotated.and(&B::known(width.mask())))
        }
        ("rolw", [value, amount]) => {
            let rotated = rotated_left(&twice(&value.bits), &low(&amount.bits, 5));
            word(extend(&rotated, Width::Bits32, Signedness::Signed))
        }
        ("bset" | "bseti", [value, index]) => word(value.bits.or(&bit_at(index, pointer))),
        ("bclr" | "bclri", [value, index]) => word(value.bits.and(&bit_at(index, pointer).not())),
        ("binv" | "binvi", [value, index]) => word(value.bits.xor(&bit_at(index, pointer))),
        ("bext" | "bexti", [value, index]) => {
            let bit = value.bits.and(&bit_at(index, pointer));
            word(bit_of(&bit.equals(&B::known(0)).not()))
        }
        ("czero_eqz", [value, test]) => {
            word(B::select(&test.bits.equals(&B::known(0)), &B::known(0), &value.bits))
        }
        ("czero_nez", [value, test]) => {
            word(B::select(&test.bits.equals(&B::known(0)), &value.bits, &B::known(0)))
        }
        ("mulh" | "mulhu" | "mulhsu", [left, right]) => {
            let (left, right) = match name {
                "mulh" => (whole(left), whole(right)),
                "mulhu" => (left.bits.clone(), right.bits.clone()),
                _ => (whole(left), right.bits.clone()),
            };
            word(match (pointer, name) {
                // The whole product of two values of 32 bits fits 64 bits.
                (Width::Bits32, _) => left.mul(&right).shr(&B::known(32)),
                (_, "mulh") => signed_high_product(&left, &right),
                (_, "mulhu") => high_product(&left, &right),
                _ => high_product(&left, &right).sub(&left.sar(&B::known(63)).and(&right)),
            })
        }
        _ if is_known_function(name) => Err(Stop::Unsupported("an operation not modeled")),
        _ => return None,
    })
}

/// Whether `name` is an operation that the IL spells as a function but
/// this module does not model, so that it is no call.
pub fn is_known_function(name: &str) -> bool {
    const NAMES: [&str; 62] = [
        "compare", "nzcv", "rev", "rev16", "rev32", "rbit", "clz", "cls", "extr", "scvtf", "ucvtf",
        "fcvtzs", "fcvtzu", "fcvt", "frintm", "frintp", "frintn", "frintz", "fneg", "fabs",
        "fsqrt", "fmadd", "fmsub", "fnmsub", "fnmadd", "fcfid", "fcfidu", "fctiwz", "fctidz",
        "fctiduz", "frim", "frip", "frsp", "rlwimi", "rldimi", "rlmi", "mfhc1", "mthc1", "fmin",
        "fmax", "ctz", "cpop", "clzw", "ctzw", "cpopw", "orc_b", "rev8", "mult", "multu", "madd",
        "msub", "parity", "div", "idiv", "lwl", "lwr", "swl", "swr", "mtvsrwa", "mtvsrwz",
        "mfvsrwz", "xchg",
    ];
    NAMES.contains(&name) || name.starts_with("fcvt_")
}

/// The bits from `begin` to `end` of a 64-bit register, counted from the
/// top as PowerPC counts them, the bits outside where `begin` comes after
/// `end`.
fn mask_from_top(begin: u64, end: u64) -> u64 {
    let (from, to) = (u64::MAX >> begin, u64::MAX << (63 - end));
    match begin <= end {
        true => from & to,
        false => from | to,
    }
}

/// The low word of `value` rotated left by `shift` and held in both halves,
/// and the mask of the bits `begin` to `end` of that word, as `rlwinm`
/// takes them. `None` where a field is outside the word.
fn rotated_word<B: Bits>(
    value: &Word<B>,
    shift: Option<u64>,
    begin: Option<u64>,
    end: Option<u64>,
) -> Option<(B, u64)> {
    let inside = |field: Option<u64>| field.filter(|&field| field <= 31);
    let (shift, begin, end) = (inside(shift)?, inside(begin)?, inside(end)?);
    Some((rotated_left(&twice(&value.bits), &B::known(shift)), mask_from_top(begin + 32, end + 32)))
}

/// `value` rotated left by `shift`, and the mask of the bits `begin` to
/// `end`, as `rldicl` and its kin take them. `None` where a field is
/// outside the register.
fn rotated_double<B: Bits>(
    value: &Word<B>,
    shift: &B,
    begin: Option<u64>,
    end: Option<u64>,
) -> Option<(B, u64)> {
    let inside = |field: Option<u64>| field.filter(|&field| field <= 63);
    if shift.as_known().is_some_and(|shift| shift > 63) {
        return None;
    }
    Some((rotated_left(&value.bits, shift), mask_from_top(inside(begin)?, inside(end)?)))
}

/// `value` rotated left by `amount`, which is below 64.
fn rotated_left<B: Bits>(value: &B, amount: &B) -> B {
    let count = B::known(64);
    value.shl(amount).or(&value.shr(&count.sub(amount).rem(&count)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The operations built from others give what the instructions of the
    /// computer give.
    #[test]
    fn a_product_a_count_and_a_rotate_match_those_of_u64() {
        bolero::check!().with_type::<(u64, u64, u8)>().cloned().for_each(|(a, b, amount)| {
            let high = ((u128::from(a) * u128::from(b)) >> 64) as u64;
            assert_eq!(high_product(&a, &b), high);
            let signed = ((i128::from(a as i64) * i128::from(b as i64)) >> 64) as u64;
            assert_eq!(signed_high_product(&a, &b), signed);
            assert_eq!(leading_zeros(&a, 64), u64::from(a.leading_zeros()));
            assert_eq!(leading_zeros(&a, 32), u64::from((a as u32).leading_zeros()));
            let amount = u64::from(amount % 64);
            assert_eq!(rotated_left(&a, &amount), a.rotate_left(amount as u32));
            assert_eq!(swapped(&a, 64, 8), a.swap_bytes());
            assert_eq!(swapped(&a, 32, 8), u64::from((a as u32).swap_bytes()));
            assert_eq!(set_bits(&a, 64), u64::from(a.count_ones()));
            assert_eq!(set_bits(&a, 32), u64::from((a as u32).count_ones()));
        });
    }

    #[test]
    fn a_divide_by_zero_gives_zero() {
        let (least, minus_one) = (i64::MIN as u64, u64::MAX);
        assert_eq!((Bits::div(&5, &0), Bits::rem(&5, &0)), (0, 0));
        assert_eq!((5_u64.signed_rem(&0), least.signed_rem(&minus_one)), (0, 0));
        assert_eq!(minus_one.signed_rem(&2), minus_one);
        assert_eq!((5_u64.signed_div(&0), least.signed_div(&minus_one)), (0, least));
        assert_eq!((-7_i64 as u64).signed_div(&2), -3_i64 as u64);
    }
}
