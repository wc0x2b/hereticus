//! The decoder and the lifter of A64, which read one instruction at a time
//! and know nothing of the binary around it. The rules that read A64 code,
//! as the pages that `adrp` forms and the tables a `switch` jumps through,
//! are in `hereticus-recovery`, and the rules the matching reads in
//! `hereticus-arch`.

use crate as il;
use crate::arch::{DecodeError, Decoder, Insn, InsnKind, Printing, split_printed};
use crate::{
    AccessKind, Comparison, Cond, Guard, Lifted, MemoryAccess, Op, Reg, RegSet, Test, Value, Width,
};
use compact_str::CompactString;
use il::tree::{BinaryOp, Constant, Expr, Shift, ShiftSpelling};
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64::{
    InstDecoder, Instruction, Opcode, Operand, SIMDSizeCode, ShiftStyle, SizeCode,
};

/// Every A64 instruction is 4 bytes wide.
pub const INSN_WIDTH: usize = 4;

/// A pointer is 8 bytes wide.
pub(crate) const POINTER_WIDTH: usize = 8;

/// The text of bytes the decoder cannot read.
pub(crate) const UNKNOWN_TEXT: &str = "(unknown)";

/// ARMv8-A in A64 (AArch64) mode.
#[derive(Clone, Copy, Debug, Default)]
pub struct Aarch64;

impl Aarch64 {
    /// The instruction at `offset` of `code`, which starts at `address`,
    /// and its text where `printing` asks for it.
    pub fn read(
        self,
        code: &[u8],
        offset: usize,
        address: u64,
        printing: Printing,
    ) -> Result<(Insn, String), DecodeError> {
        let bytes = code.get(offset..offset + INSN_WIDTH).ok_or(DecodeError::Truncated)?;
        let insn_address = address + offset as u64;

        let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let Some(inst) = read_word(word) else {
            // Every instruction is 4 bytes, so stepping over an unreadable
            // one keeps the rest aligned. Its word goes in the operands, so
            // that an edit to it still shows.
            let insn = Insn::new(
                insn_address,
                bytes,
                InsnKind::Unknown,
                crate::arch::Opcode::Unread(crate::arch::InstructionSet::Aarch64),
            );
            return Ok((insn, printing.text(|| format!("{UNKNOWN_TEXT} {word:#010x}"))));
        };

        let kind = classify(&inst, insn_address);
        let opcode =
            crate::arch::Opcode::Aarch64(Decoded { opcode: inst.opcode, alias: alias_of(&inst) });
        let text = printing.text(|| {
            let printed = inst.to_string();
            let (name, operands) = split_printed(&printed);
            let operands = extended_register(inst.opcode, operands.to_string());
            format!("{name} {operands}")
        });
        Ok((Insn::new(insn_address, bytes, kind, opcode), text))
    }
}

impl Decoder for Aarch64 {
    /// The condition of a branch is the test it applies, so `b.ne` and
    /// `b.eq` stay apart, as A32 keeps `bne` and `beq` apart. An alias the decoder
    /// prints names the operation it stands for: a `madd` into the zero
    /// register is `mul`, and a `subs` into it is `cmp`.
    fn operation_name(&self, insn: &Insn) -> CompactString {
        let Some(Decoded { opcode, alias }) = decoded(insn) else {
            return UNKNOWN_TEXT.into();
        };
        let name = match (opcode, alias) {
            (Opcode::B, _) => "b",
            (Opcode::Bcc(code), _) => {
                return compact_str::format_compact!("b.{}", condition_name(code));
            }
            (Opcode::BCcc(code), _) => {
                return compact_str::format_compact!("bc.{}", condition_name(code));
            }
            (Opcode::SUBS, Alias::Compare) => "cmp",
            (Opcode::ADDS, Alias::Compare) => "cmn",
            (Opcode::ANDS, Alias::Compare) => "tst",
            (_, Alias::Move) | (Opcode::MOVZ | Opcode::MOVN, _) => "mov",
            (Opcode::SUB, Alias::Negate) | (Opcode::NEG, _) => "neg",
            (Opcode::SUBS, Alias::Negate) => "negs",
            (Opcode::SBC, Alias::Negate) => "ngc",
            (Opcode::SBCS, Alias::Negate) => "ngcs",
            (Opcode::ORN, Alias::Not) | (Opcode::NOT, _) => "mvn",
            (Opcode::MADD, Alias::Multiply) | (Opcode::MUL, _) => "mul",
            (Opcode::MSUB, Alias::Multiply) => "mneg",
            (Opcode::SMADDL, Alias::Multiply) | (Opcode::SMULL, _) => "smull",
            (Opcode::SMSUBL, Alias::Multiply) => "smnegl",
            (Opcode::UMADDL, Alias::Multiply) | (Opcode::UMULL, _) => "umull",
            (Opcode::UMSUBL, Alias::Multiply) => "umnegl",
            (_, Alias::ShiftLeft) | (Opcode::LSLV, _) => "lsl",
            (_, Alias::ShiftRight) | (Opcode::LSRV, _) => "lsr",
            (_, Alias::ShiftRightArithmetic) | (Opcode::ASRV, _) => "asr",
            (Opcode::RORV, _) => "ror",
            (Opcode::SBFM, Alias::Extend(bits)) => {
                return compact_str::format_compact!("sxt{bits}");
            }
            (_, Alias::Extend(bits)) => return compact_str::format_compact!("uxt{bits}"),
            (_, Alias::BitField(form)) => {
                return compact_str::format_compact!("{opcode:?}-{form:?}").to_ascii_lowercase();
            }
            (_, Alias::Hint(number)) => return compact_str::format_compact!("hint{number}"),
            (_, Alias::Nop) => "nop",
            (_, Alias::BranchTarget) => "bti",
            // A barrier's option or a system register is an operand.
            (Opcode::DMB(_) | Opcode::DSB(_) | Opcode::SYS(_), _) => {
                let name = compact_str::format_compact!("{opcode:?}");
                return name.split('(').next().unwrap_or_default().to_ascii_lowercase().into();
            }
            _ => {
                return compact_str::format_compact!("{opcode:?}").to_ascii_lowercase();
            }
        };
        name.into()
    }

    fn decode(&self, code: &[u8], offset: usize, address: u64) -> Result<Insn, DecodeError> {
        self.read(code, offset, address, Printing::Skip).map(|(insn, _)| insn)
    }

    fn triple(&self) -> &'static str {
        "aarch64-linux-gnu"
    }

    fn instruction_width(&self) -> usize {
        INSN_WIDTH
    }

    fn pointer_width(&self) -> usize {
        POINTER_WIDTH
    }

    fn lift(&self, insn: &Insn) -> Option<Lifted> {
        Some(lift(&instruction(insn)?))
    }

    fn lift_named(&self, insn: &Insn) -> Option<il::Named> {
        let inst = instruction(insn)?;
        Some(il::Named::of_trees(lift(&inst), trees(&inst), write_back(&inst)))
    }

    fn read_pointer(&self, bytes: &[u8]) -> u64 {
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
    }
}

/// `operands`, with the extend of a 32-bit register named as it is.
///
/// `yaxpeax-arm` 0.4 prints `add x1, x3, w1, uxtw #4` as `add x1, x3, w1,
/// lsl #4`, and `add x23, x10, w8, uxtw` as `add x23, x10, w8`. `lsl`
/// shifts a register of the full width; a `w` register in a 64-bit
/// operation is zero-extended first, which is `uxtw`. Only an add, a
/// subtract or a compare extends so: `smull x0, w1, w2` reads `w`
/// registers as it is.
///
/// This runs on every instruction, so it searches for the comma, a single
/// byte, and not for `", "`: a search for a string builds a searcher each
/// time, which cost 8% of a whole comparison.
pub fn extended_register(opcode: Opcode, operands: String) -> String {
    let is_w = |name: &str| {
        name == "wzr" || (name.starts_with('w') && name[1..].bytes().all(|b| b.is_ascii_digit()))
    };
    let is_wide = |name: &str| name.starts_with('x') || name == "sp";
    /// The first and the last of operands that `", "` separates.
    fn ends(list: &str) -> (&str, &str) {
        let first = list.split(',').next().unwrap_or_default();
        let last = list.rsplit(',').next().unwrap_or_default().trim_start();
        (first, last)
    }
    let last_comma = operands.rfind(',');
    if let Some(comma) = last_comma
        && let Some(shift) = operands[comma..].strip_prefix(", lsl ")
    {
        let head = &operands[..comma];
        let (first, last) = ends(head);
        return if is_wide(first) && is_w(last) {
            format!("{head}, uxtw {shift}")
        } else {
            operands
        };
    }
    // `cmp` and `cmn` are a `subs` and an `adds`.
    let extends = matches!(opcode, Opcode::ADD | Opcode::ADDS | Opcode::SUB | Opcode::SUBS);
    if !extends || last_comma.is_none() {
        return operands;
    }
    let (first, last) = ends(&operands);
    if is_wide(first) && is_w(last) { format!("{operands}, uxtw") } else { operands }
}

/// How an instruction moves control. The pointer authentication forms of a
/// return, a jump and a call, as `retaa`, `braa` and `blraa`, move it as the
/// plain ones do.
pub(crate) fn classify(inst: &Instruction, address: u64) -> InsnKind {
    let target = inst.operands.iter().find_map(|operand| match operand {
        Operand::PCOffset(offset) => address.checked_add_signed(*offset),
        _ => None,
    });
    match inst.opcode {
        Opcode::BL => InsnKind::Call { target },
        Opcode::B => InsnKind::Jump { target },
        Opcode::Bcc(_)
        | Opcode::BCcc(_)
        | Opcode::CBZ
        | Opcode::CBNZ
        | Opcode::TBZ
        | Opcode::TBNZ => InsnKind::Branch { target },
        opcode if is_return(opcode) || is_exception_return(opcode) => InsnKind::Return,
        opcode if is_indirect_call(opcode) => InsnKind::Call { target: None },
        opcode if is_indirect_jump(opcode) => InsnKind::Jump { target: None },
        _ => InsnKind::Normal,
    }
}

/// `ret`, and the forms that check a signed return address.
pub(crate) fn is_return(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::RET
            | Opcode::RETAA
            | Opcode::RETAB
            | Opcode::RETAASPPC
            | Opcode::RETABSPPC
            | Opcode::RETAASPPCR
            | Opcode::RETABSPPCR
    )
}

/// `eret`, which returns from an exception through `elr`, not the link
/// register.
pub(crate) fn is_exception_return(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::ERET | Opcode::ERETAA | Opcode::ERETAB)
}

pub(crate) fn is_indirect_call(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::BLR | Opcode::BLRAA | Opcode::BLRAAZ | Opcode::BLRAB | Opcode::BLRABZ)
}

/// `br` and its signed forms. `brk` traps, and control does not come back
/// to the next instruction, so it ends the code as a jump does.
pub(crate) fn is_indirect_jump(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::BR | Opcode::BRAA | Opcode::BRAAZ | Opcode::BRAB | Opcode::BRABZ | Opcode::BRK
    )
}

/// The link register, which a call writes and a return reads.
pub(crate) const LINK: Reg = Reg::General(30);

/// What an instruction does with its first operand, and with the flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Writes its first operand from the others, as `add` does.
    Compute,
    /// Reads every operand and writes none, as `br` and `ccmp` do.
    ReadOnly,
    /// Reads every operand and writes memory, as `str` does.
    Store,
    /// Loads its first operand, or its first two for a pair.
    Load {
        /// How many registers it loads.
        registers: usize,
    },
    /// An exclusive store, which writes its status to the first operand.
    StoreExclusive,
    /// Reads its first operand and loads into its second, as `swp` and
    /// `ldadd` do.
    Atomic,
}

/// `insn` decoded again, where it is an instruction.
pub fn instruction(insn: &Insn) -> Option<Instruction> {
    if insn.kind == InsnKind::Unknown {
        return None;
    }
    read_word(u32::from_le_bytes(insn.bytes().try_into().ok()?))
}

/// `word` as `yaxpeax-arm` 0.4 reads it, or `None` where it cannot, which
/// it says with an error or with [`Opcode::Invalid`].
///
/// It drops the top bit of the register that `msr` reads, so that `msr
/// daif, x25` reads `x9`. That register is read again here.
fn read_word(word: u32) -> Option<Instruction> {
    let mut inst = Instruction::default();
    InstDecoder::default().decode_into(&mut inst, &mut U8Reader::new(&word.to_le_bytes())).ok()?;
    if inst.opcode == Opcode::MSR
        && let [Operand::SystemReg(_), Operand::Register(SizeCode::X, register), ..] =
            &mut inst.operands
    {
        *register = (word & 0x1f) as u16;
    }
    (inst.opcode != Opcode::Invalid).then_some(inst)
}

/// The name of each operand that [`lift`] gives `inst`, in its order.
pub fn names(inst: &Instruction) -> il::Names {
    use compact_str::ToCompactString;
    trees(inst).iter().map(ToCompactString::to_compact_string).collect()
}

/// The tree of each operand that [`lift`] gives `inst`, in its order.
pub fn trees(inst: &Instruction) -> il::Trees {
    let operands = || inst.operands.iter().take_while(|operand| **operand != Operand::Nothing);
    // `add x0, x1, w2, lsl #3` reads `w2` zero extended: see
    // [`extended_register`].
    let wide_first = matches!(
        inst.operands[0],
        Operand::Register(SizeCode::X, _) | Operand::RegisterOrSP(SizeCode::X, _)
    );
    let extends = wide_first
        && matches!(inst.opcode, Opcode::ADD | Opcode::ADDS | Opcode::SUB | Opcode::SUBS);
    let mut trees: il::Trees = operands().map(|operand| operand_tree(*operand, extends)).collect();
    // `umull x4, w2, w4` multiplies the 32-bit registers widened to 64
    // bits, so the product keeps its high half.
    let widening = match inst.opcode {
        Opcode::UMULL | Opcode::UMADDL | Opcode::UMSUBL => Some(ShiftStyle::UXTW),
        Opcode::SMULL | Opcode::SMADDL | Opcode::SMSUBL => Some(ShiftStyle::SXTW),
        _ => None,
    };
    if let Some(style) = widening {
        for (tree, operand) in trees.iter_mut().zip(operands()) {
            if matches!(operand, Operand::Register(SizeCode::W, number) if *number != 31) {
                *tree = Expr::Group(Box::new(shift_tree(tree.clone(), style, None)));
            }
        }
    }
    alias_trees(inst, &mut trees);
    trees
}

/// What a post-index access of `inst` adds to its base after it.
pub(crate) fn write_back(inst: &Instruction) -> Option<Expr> {
    inst.operands.iter().find_map(|operand| match *operand {
        Operand::RegPostIndex(_, offset) => Some(il::signed_hex(offset.into())),
        Operand::RegPostIndexReg(_, number) => Some(Expr::Name(format!("x{number}"))),
        _ => None,
    })
}

/// Rename the operands of `inst` as the alias it prints as names them, by
/// the rules of `yaxpeax-arm` 0.4: an operand the alias leaves out has an
/// empty name, and a field it reads another way, as the `lsb` and `width`
/// of `ubfx`, names the value the alias shows.
pub(crate) fn alias_trees(inst: &Instruction, trees: &mut il::Trees) {
    let operands = &inst.operands;
    let immediate = |index: usize| match operands[index] {
        Operand::Immediate(value) => Some(value),
        _ => None,
    };
    let register = |index: usize| match operands[index] {
        Operand::Register(size, number) => Some((size, number)),
        _ => None,
    };
    let width = match register(0) {
        Some((SizeCode::X, _)) => 64,
        _ => 32,
    };
    let hex = |value: u32| immediate_tree(value.into());
    let mut set = |index: usize, tree: Expr| {
        if let Some(slot) = trees.get_mut(index) {
            *slot = tree;
        }
    };
    let condition = |index: usize| match operands[index] {
        Operand::ConditionCode(code) if code < 0b1110 => Some(code),
        _ => None,
    };
    let inverted = |code: u8| Expr::Name(Operand::ConditionCode(code ^ 1).to_string());
    let is_zero = |index: usize| matches!(operands[index], Operand::Register(_, 31));
    match inst.opcode {
        Opcode::UBFM => {
            let (Some(immr), Some(imms)) = (immediate(2), immediate(3)) else { return };
            let narrow = matches!(
                (register(0), register(1)),
                (Some((SizeCode::W, _)), Some((SizeCode::W, _)))
            );
            if narrow && immr == 0 && matches!(imms, 7 | 15) {
                set(2, empty());
                set(3, empty());
            } else if imms == width - 1 {
                set(3, empty());
            } else if imms + 1 == immr {
                set(2, hex(width - imms - 1));
                set(3, empty());
            } else if imms < immr {
                set(2, hex(width - immr));
                set(3, hex(imms + 1));
            } else {
                set(3, hex(imms.wrapping_sub(immr).wrapping_add(1)));
            }
        }
        Opcode::BFM => {
            let (Some(immr), Some(imms)) = (immediate(2), immediate(3)) else { return };
            if imms < immr {
                let lsb = (immr as u8).wrapping_neg() & if width == 32 { 0x1f } else { 0x3f };
                if is_zero(1) {
                    set(1, empty());
                }
                set(2, hex(lsb.into()));
                set(3, hex(imms + 1));
            } else {
                set(3, hex(imms + 1 - immr));
            }
        }
        Opcode::SBFM => {
            let (Some(first), Some(second)) = (immediate(2), immediate(3)) else { return };
            if second == width - 1 {
                set(3, empty());
            } else if first == 0 && matches!(second, 7 | 15 | 31) {
                if let Some((_, number)) = register(1) {
                    set(1, Expr::Name(Operand::Register(SizeCode::W, number).to_string()));
                }
                set(2, empty());
                set(3, empty());
            } else if second < first {
                set(2, hex(width - first));
                set(3, hex(second + 1));
            } else {
                set(3, hex(second.wrapping_sub(first).wrapping_add(1)));
            }
        }
        Opcode::EXTR => {
            if let (Some((_, left)), Some((_, right))) = (register(1), register(2))
                && left == right
            {
                set(1, empty());
            }
        }
        Opcode::CSNEG => {
            if let (Some((_, left)), Some((_, right)), Some(code)) =
                (register(1), register(2), condition(3))
                && left == right
            {
                set(1, empty());
                set(3, inverted(code));
            }
        }
        Opcode::CSINC | Opcode::CSINV => {
            if let (Some((_, left)), Some((_, right)), Some(code)) =
                (register(1), register(2), condition(3))
                && left == right
            {
                if left == 31 {
                    set(1, empty());
                }
                set(2, empty());
                set(3, inverted(code));
            }
        }
        Opcode::MADD
        | Opcode::MSUB
        | Opcode::SMADDL
        | Opcode::SMSUBL
        | Opcode::UMADDL
        | Opcode::UMSUBL
            if is_zero(3) =>
        {
            set(3, empty());
        }
        Opcode::ORR if is_zero(1) => match operands[2] {
            Operand::Immediate(0) => set(2, empty()),
            _ => set(1, empty()),
        },
        Opcode::ORR if operands[1] == operands[2] => set(2, empty()),
        Opcode::ORN if is_zero(1) => set(1, empty()),
        Opcode::ANDS | Opcode::ADDS | Opcode::SUBS if is_zero(0) => {
            set(0, empty());
        }
        Opcode::SUBS | Opcode::SUB if is_zero(1) => {
            set(1, empty());
        }
        Opcode::ADD if is_add_move(operands) => set(2, empty()),
        Opcode::MOVN | Opcode::MOVZ => {
            let (Operand::ImmShift(value, shift), Some((size, _))) = (operands[1], register(0))
            else {
                return;
            };
            let value = u64::from(value) << shift;
            let value = if inst.opcode == Opcode::MOVN { !value } else { value };
            let value = if size == SizeCode::W { u64::from(value as u32) } else { value };
            set(1, immediate_tree(value));
        }
        Opcode::RET if operands[0] == Operand::Register(SizeCode::X, 30) => {
            set(0, empty());
        }
        Opcode::HINT => trees.iter_mut().for_each(|tree| *tree = empty()),
        Opcode::ISB if operands[0] == Operand::Imm16(15) => set(0, empty()),
        _ => {}
    }
}

/// The tree of an operand the alias leaves out, which prints as nothing.
fn empty() -> Expr {
    Expr::Raw(String::new())
}

/// The tree of an immediate operand of `value`, as `#0x10`.
fn immediate_tree(value: u64) -> Expr {
    Expr::Immediate(Box::new(Expr::Const(Constant::hex(value))))
}

/// The tree of `operand`. Where `extends`, a 32-bit register reads zero
/// extended to 64 bits.
pub(crate) fn operand_tree(operand: Operand, extends: bool) -> Expr {
    let name = |operand: Operand| Expr::leaf(&operand.to_string());
    let base = |number: u16| name(Operand::RegisterOrSP(SizeCode::X, number));
    // A register with how it is shifted or extended, as `(w1 uxtw 2)`.
    let shifted = |value: Expr, style: ShiftStyle, amount: u8| {
        let amount = (amount != 0).then(|| Constant::decimal(amount.into()));
        Expr::Group(Box::new(shift_tree(value, style, amount)))
    };
    match operand {
        Operand::RegShift(style, amount, size, number) => {
            let register = name(Operand::Register(size, number));
            let style = match (extends, size, style) {
                (true, SizeCode::W, ShiftStyle::LSL) => ShiftStyle::UXTW,
                _ => style,
            };
            let plain = matches!(style, ShiftStyle::LSL)
                || (size == SizeCode::X && style == ShiftStyle::UXTX);
            match (plain && amount == 0, extends && size == SizeCode::W) {
                (true, true) => shifted(register, ShiftStyle::UXTW, 0),
                (true, false) => register,
                (false, _) => shifted(register, style, amount),
            }
        }
        Operand::Register(SizeCode::W, number) if extends && number != 31 => {
            shifted(name(operand), ShiftStyle::UXTW, 0)
        }
        Operand::RegRegOffset(number, index, size, extend, amount) => {
            let register = name(Operand::Register(size, index));
            let index = match (extend, size, amount) {
                (ShiftStyle::LSL, _, 0) => register,
                (ShiftStyle::UXTW, SizeCode::W, 0) | (ShiftStyle::UXTX, SizeCode::X, 0) => {
                    shifted(register, extend, 0)
                }
                _ => Expr::Group(Box::new(shift_tree(
                    register,
                    extend,
                    Some(Constant::decimal(amount.into())),
                ))),
            };
            il::memory_tree(base(number), Some(index), None)
        }
        Operand::RegPreIndex(number, offset, _) => {
            il::memory_tree(base(number), None, Some(offset.into()))
        }
        Operand::RegPostIndex(number, _) | Operand::RegPostIndexReg(number, _) => {
            il::memory_tree(base(number), None, None)
        }
        Operand::PCOffset(distance) => Expr::Relative(distance),
        Operand::ImmShift(value, shift) if shift != 0 => Expr::Binary(
            BinaryOp::Shift(Shift::Left, ShiftSpelling::Operator),
            Box::new(il::constant_tree(value.into())),
            Box::new(Expr::Const(Constant::decimal(shift.into()))),
        ),
        // `msl` shifts ones in.
        Operand::ImmShiftMSL(value, shift) if shift != 0 => {
            Expr::Raw(format!("{} msl {shift}", il::constant_name(value.into())))
        }
        Operand::Immediate(value) => immediate_tree(value.into()),
        Operand::Imm16(value) => immediate_tree(value.into()),
        Operand::Imm64(value) => immediate_tree(value),
        Operand::ImmShift(value, _) | Operand::ImmShiftMSL(value, _) => {
            immediate_tree(value.into())
        }
        Operand::ImmediateDouble(_) => {
            let text = operand.to_string();
            Expr::Immediate(Box::new(Expr::float(text.trim_start_matches('#'))))
        }
        _ => name(operand),
    }
}

/// `value` shifted or extended by `style`, then shifted left by `amount`
/// where the operand names one, as `w1 uxtw 2` or `x1 lsl 3`.
fn shift_tree(value: Expr, style: ShiftStyle, amount: Option<Constant>) -> Expr {
    use il::tree::Signedness::{Signed, Unsigned};
    let extend = |from: Width, signed| Expr::Extend {
        value: Box::new(value.clone()),
        from,
        signed,
        shift: amount,
    };
    let shift = |shift: Shift| match amount {
        Some(amount) => Expr::Binary(
            BinaryOp::Shift(shift, ShiftSpelling::Word),
            Box::new(value.clone()),
            Box::new(Expr::Const(amount)),
        ),
        None => Expr::Raw(format!("{value} {style}")),
    };
    match style {
        ShiftStyle::LSL => shift(Shift::Left),
        ShiftStyle::LSR => shift(Shift::Right),
        ShiftStyle::ASR => shift(Shift::RightArithmetic),
        ShiftStyle::ROR => shift(Shift::RotateRight),
        ShiftStyle::UXTB => extend(Width::Bits8, Unsigned),
        ShiftStyle::UXTH => extend(Width::Bits16, Unsigned),
        ShiftStyle::UXTW => extend(Width::Bits32, Unsigned),
        ShiftStyle::UXTX => extend(Width::Bits64, Unsigned),
        ShiftStyle::SXTB => extend(Width::Bits8, Signed),
        ShiftStyle::SXTH => extend(Width::Bits16, Signed),
        ShiftStyle::SXTW => extend(Width::Bits32, Signed),
        ShiftStyle::SXTX => extend(Width::Bits64, Signed),
    }
}

/// Lift one decoded A64 instruction.
pub fn lift(inst: &Instruction) -> Lifted {
    let operands: Vec<Operand> =
        inst.operands.iter().copied().take_while(|operand| *operand != Operand::Nothing).collect();
    let mut lifted = Lifted::default();
    let mut reads = RegSet::EMPTY;
    let mut writes = RegSet::EMPTY;

    for operand in &operands {
        address_registers(*operand, &mut reads, &mut writes);
    }

    let alias = alias_of(inst);
    let role = role_of(inst.opcode);
    for (index, operand) in operands.iter().enumerate() {
        let written = match role {
            Role::Compute => index == 0 && alias != Alias::Compare,
            Role::ReadOnly | Role::Store => false,
            Role::Load { registers } => index < registers,
            Role::StoreExclusive => index == 0,
            Role::Atomic => index == 1,
        };
        let regs = value_registers(*operand);
        if written {
            regs.iter().for_each(|reg| writes.insert(reg));
            if reads_destination(inst.opcode) {
                regs.iter().for_each(|reg| reads.insert(reg));
            }
        } else {
            regs.iter().for_each(|reg| reads.insert(reg));
        }
    }

    if reads_flags(inst.opcode) {
        reads.insert(Reg::Flags);
    }
    if writes_flags(inst.opcode) {
        writes.insert(Reg::Flags);
    }
    match inst.opcode {
        Opcode::BL => writes.insert(LINK),
        opcode if is_indirect_call(opcode) => writes.insert(LINK),
        // A plain `ret` names the link register as its operand.
        opcode if is_return(opcode) && operands.is_empty() => reads.insert(LINK),
        _ => {}
    }

    lifted.op = op_of(inst, alias, role, &operands);
    lifted.memory = memory_access(inst.opcode, role, &operands);
    lifted.test = test_of(inst, alias, &operands);
    lifted.reads = reads;
    lifted.writes = writes;
    lifted.operands = operands.iter().map(|operand| il_operand(*operand)).collect();
    if inst.opcode == Opcode::MOVN
        && let (Some(Operand::Register(size, _)), Some(il::Operand::Const(value))) =
            (operands.first(), lifted.operands.get_mut(1))
    {
        *value = inverted(*value, *size);
    }
    lifted
}

/// The constant that a `movn` of `value` puts in a register of `size`: all
/// the bits of `value` inverted, in the width of the register.
fn inverted(value: u64, size: SizeCode) -> u64 {
    match size {
        SizeCode::W => u64::from(!(value as u32)),
        SizeCode::X => !value,
    }
}

/// An operand as the IL names it. Register 31 is the zero register as a
/// value and the stack pointer as a base.
pub(crate) fn il_operand(operand: Operand) -> il::Operand {
    let general = |number: u16| il::Operand::Reg(Reg::General(number as u8));
    let written = |number: u16, offset: Option<i64>, update: il::Update| il::Operand::Memory {
        base: Some(if number == 31 { Reg::Stack } else { Reg::General(number as u8) }),
        offset,
        index: None,
        update,
    };
    match operand {
        Operand::Register(_, 31) | Operand::RegShift(_, _, _, 31) => il::Operand::Zero,
        Operand::RegShift(style, amount, _, number) if amount != 0 => {
            let shift = match style {
                ShiftStyle::LSR => il::Shift::Right,
                ShiftStyle::ASR => il::Shift::RightArithmetic,
                ShiftStyle::ROR => il::Shift::Rotate,
                // An extend shifts left after it.
                ShiftStyle::LSL
                | ShiftStyle::UXTB
                | ShiftStyle::UXTH
                | ShiftStyle::UXTW
                | ShiftStyle::UXTX
                | ShiftStyle::SXTB
                | ShiftStyle::SXTH
                | ShiftStyle::SXTW
                | ShiftStyle::SXTX => il::Shift::Left,
            };
            il::Operand::Shifted { reg: Reg::General(number as u8), shift, amount }
        }
        Operand::Register(_, number)
        | Operand::RegShift(_, _, _, number)
        | Operand::RegisterPair(_, number) => general(number),
        Operand::RegisterOrSP(_, 31) => il::Operand::Reg(Reg::Stack),
        Operand::RegisterOrSP(_, number) => general(number),
        Operand::SIMDRegister(_, number)
        | Operand::SIMDRegisterElements(_, number, _)
        | Operand::SIMDRegisterElementsLane(_, number, _, _)
        | Operand::SIMDRegisterElementsMultipleLane(_, number, _, _, _)
        | Operand::SIMDRegisterGroup(_, number, _, _)
        | Operand::SIMDRegisterGroupLane(number, _, _, _) => {
            il::Operand::Reg(Reg::Vector((number % 32) as u8))
        }
        Operand::PCOffset(offset) => il::Operand::Target(Some(offset)),
        Operand::Immediate(value) => il::Operand::Const(value.into()),
        Operand::Imm16(value) => il::Operand::Const(value.into()),
        Operand::Imm64(value) => il::Operand::Const(value),
        Operand::ImmShift(value, shift) | Operand::ImmShiftMSL(value, shift) => {
            il::Operand::Const(u64::from(value) << shift)
        }
        Operand::RegPreIndex(number, offset, write_back) => {
            let update = if write_back { il::Update::Before } else { il::Update::None };
            written(number, Some(offset.into()), update)
        }
        Operand::RegPostIndex(number, offset) => {
            written(number, Some(offset.into()), il::Update::After)
        }
        Operand::RegPostIndexReg(number, index) => il::Operand::Memory {
            base: Some(if number == 31 { Reg::Stack } else { Reg::General(number as u8) }),
            offset: None,
            index: Some((Reg::General(index as u8), 0)),
            update: il::Update::After,
        },
        // `ldrh w7, [x15, x6]` adds its index register, whose value the
        // code chooses at run time: without it, the access reads as one
        // fixed place.
        Operand::RegRegOffset(number, index, _, _, amount) => il::Operand::Memory {
            base: Some(if number == 31 { Reg::Stack } else { Reg::General(number as u8) }),
            offset: None,
            index: (index != 31).then_some((Reg::General(index as u8), amount)),
            update: il::Update::None,
        },
        _ => il::Operand::Other,
    }
}

/// What an A64 instruction computes. An alias the decoder prints in place
/// of its instruction, as `cmp` for a `subs` into the zero register, or
/// `lsl` for a `ubfm`, computes what the alias names.
pub(crate) fn op_of(inst: &Instruction, alias: Alias, role: Role, operands: &[Operand]) -> Op {
    match role {
        Role::Load { .. } if is_exclusive_load(inst.opcode) => return Op::Atomic,
        Role::Load { .. } => return Op::Load,
        Role::Atomic | Role::StoreExclusive => return Op::Atomic,
        Role::Store => return Op::Store,
        Role::ReadOnly | Role::Compute => {}
    }
    let is_vector = operands.iter().any(|operand| {
        matches!(
            operand,
            Operand::SIMDRegisterElements(..)
                | Operand::SIMDRegisterElementsLane(..)
                | Operand::SIMDRegisterElementsMultipleLane(..)
                | Operand::SIMDRegisterGroup(..)
        )
    });
    match inst.opcode {
        Opcode::B => Op::Jump,
        Opcode::Bcc(_)
        | Opcode::BCcc(_)
        | Opcode::CBZ
        | Opcode::CBNZ
        | Opcode::TBZ
        | Opcode::TBNZ => Op::Branch,
        Opcode::BL => Op::Call,
        opcode if is_indirect_call(opcode) => Op::Call,
        opcode if is_indirect_jump(opcode) => Op::Jump,
        opcode if is_return(opcode) || is_exception_return(opcode) => Op::Return,
        _ if is_vector => Op::Vector,
        _ => match alias {
            Alias::Compare => Op::Compare,
            Alias::Move => Op::Move,
            Alias::Negate => Op::Negate,
            Alias::Not => Op::Not,
            Alias::Multiply => Op::Multiply,
            Alias::ShiftLeft => Op::ShiftLeft,
            Alias::ShiftRight => Op::ShiftRight,
            Alias::ShiftRightArithmetic => Op::ShiftRightArithmetic,
            Alias::Extend(_) => Op::Extend,
            Alias::None
            | Alias::BitField(_)
            | Alias::Hint(_)
            | Alias::AtomicStore
            | Alias::Nop
            | Alias::BranchTarget => plain_op(inst.opcode),
        },
    }
}

/// What an A64 instruction computes, where it prints as no alias of other
/// work.
pub(crate) fn plain_op(opcode: Opcode) -> Op {
    match opcode {
        Opcode::MOVZ | Opcode::MOVN | Opcode::MOVK | Opcode::FMOV => Op::Move,
        Opcode::ADR | Opcode::ADRP => Op::Address,
        Opcode::ADD | Opcode::ADDS => Op::Add,
        Opcode::SUB | Opcode::SUBS => Op::Subtract,
        Opcode::ADC | Opcode::ADCS => Op::AddCarry,
        Opcode::SBC | Opcode::SBCS => Op::SubtractBorrow,
        Opcode::NEG => Op::Negate,
        Opcode::MUL | Opcode::UMULL | Opcode::SMULL => Op::Multiply,
        Opcode::UMULH | Opcode::SMULH => Op::MultiplyPart,
        Opcode::MADD
        | Opcode::MSUB
        | Opcode::UMADDL
        | Opcode::SMADDL
        | Opcode::UMSUBL
        | Opcode::SMSUBL => Op::MultiplyAdd,
        Opcode::UDIV | Opcode::SDIV => Op::Divide,
        Opcode::AND | Opcode::ANDS => Op::And,
        Opcode::ORR => Op::Or,
        Opcode::EOR => Op::Xor,
        // No operation of the IL names `~(a ^ b)`.
        Opcode::EON => Op::Bits,
        Opcode::BIC | Opcode::BICS => Op::AndNot,
        Opcode::ORN => Op::OrNot,
        Opcode::NOT => Op::Not,
        Opcode::LSLV => Op::ShiftLeft,
        Opcode::LSRV => Op::ShiftRight,
        Opcode::ASRV => Op::ShiftRightArithmetic,
        Opcode::RORV | Opcode::EXTR => Op::Rotate,
        Opcode::UBFM | Opcode::SBFM | Opcode::BFM => Op::BitField,
        Opcode::CLZ
        | Opcode::CLS
        | Opcode::RBIT
        | Opcode::REV
        | Opcode::REV16
        | Opcode::REV32
        | Opcode::REV64
        | Opcode::CNT => Op::Bits,
        Opcode::CSEL | Opcode::CSINC | Opcode::CSINV | Opcode::CSNEG | Opcode::FCSEL => Op::Select,
        Opcode::CCMP
        | Opcode::CCMN
        | Opcode::FCMP
        | Opcode::FCMPE
        | Opcode::FCCMP
        | Opcode::FCCMPE => Op::Compare,
        Opcode::HINT
        | Opcode::DMB(_)
        | Opcode::DSB(_)
        | Opcode::ISB
        | Opcode::MSR
        | Opcode::MRS
        | Opcode::SVC
        | Opcode::HVC
        | Opcode::SMC
        | Opcode::HLT
        | Opcode::UDF
        | Opcode::SYS(_)
        | Opcode::SYSL(_)
        | Opcode::CLREX
        | Opcode::PACIASP
        | Opcode::PACIBSP
        | Opcode::AUTIASP
        | Opcode::AUTIBSP
        | Opcode::PRFM
        | Opcode::PRFUM => Op::System,
        opcode => float_op(opcode).unwrap_or(Op::Other),
    }
}

/// What [`Insn::opcode`] holds for A64: the opcode, and the alias that
/// `yaxpeax-arm` prints in place of it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Decoded {
    /// The operation the word encodes.
    pub opcode: Opcode,
    /// The alias `yaxpeax-arm` prints it as, where it prints one.
    pub alias: Alias,
}

// `yaxpeax-arm` derives no `Eq` for `Opcode`, though it holds no float.
impl Eq for Decoded {}

/// An alias the decoder prints in place of an instruction, where the alias
/// names other work than the instruction does, or names one case of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alias {
    /// The instruction prints as itself, or as an alias for the same work.
    None,
    /// `cmp`, `cmn` and `tst`: a `subs`, an `adds` or an `ands` into the
    /// zero register, which writes only the flags. The first operand is
    /// the zero register, not a destination.
    Compare,
    /// `mov`: an `orr` from the zero register with no shift, or of a
    /// register with itself, or an `add` of zero to or from the stack
    /// pointer.
    Move,
    /// `neg`, `negs`, `ngc` and `ngcs`: a subtract from the zero register.
    Negate,
    /// `mvn`: an `orn` from the zero register.
    Not,
    /// `mul`, `mneg`, `smull` and the like: a multiply that adds to the
    /// zero register.
    Multiply,
    /// `lsl`, which is a `ubfm`.
    ShiftLeft,
    /// `lsr`, which is a `ubfm`.
    ShiftRight,
    /// `asr`, which is an `sbfm`.
    ShiftRightArithmetic,
    /// `uxtb`, `sxtw` and the like, which are a `ubfm` or an `sbfm`, from
    /// a value of this many bits.
    Extend(u8),
    /// `ubfx`, `sbfiz`, `bfi`, `bfc` and the like: one form of a `ubfm`,
    /// an `sbfm` or a `bfm` that the others are not.
    BitField(BitFieldForm),
    /// A `hint` by its number, other than `nop` and `bti`, as `yield`,
    /// `wfe` and `sev` are.
    Hint(u16),
    /// `stadd` and the like: an atomic operation that keeps no old value,
    /// as `ldadd w1, wzr, [x0]`. Only the forms without acquire semantics
    /// have this alias.
    AtomicStore,
    /// `nop`, which is hint 0.
    Nop,
    /// `bti`, which marks where an indirect branch may land: hints 32, 34,
    /// 36 and 38.
    BranchTarget,
}

/// What a bit field instruction does with its field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitFieldForm {
    /// Copies a field to the low bits, as `ubfx` and `bfxil` do.
    Extract,
    /// Copies the low bits to a field, as `ubfiz` and `bfi` do.
    Insert,
    /// Clears a field, as `bfc` does.
    Clear,
}

/// The form of a bit field instruction from its `immr` and `imms`.
pub(crate) fn bit_field_form(immr: u32, imms: u32) -> BitFieldForm {
    if imms < immr { BitFieldForm::Insert } else { BitFieldForm::Extract }
}

/// The alias `inst` prints as, by the rules of `yaxpeax-arm` 0.4.
pub(crate) fn alias_of(inst: &Instruction) -> Alias {
    let operands = &inst.operands;
    let zero = |index: usize| is_zero_register(operands[index]);
    match inst.opcode {
        Opcode::SUBS | Opcode::ADDS | Opcode::ANDS if zero(0) => Alias::Compare,
        Opcode::ORR if is_orr_move(operands) => Alias::Move,
        Opcode::ADD if is_add_move(operands) => Alias::Move,
        Opcode::SUB | Opcode::SUBS if zero(1) => Alias::Negate,
        Opcode::ORN if zero(1) => Alias::Not,
        Opcode::MADD
        | Opcode::MSUB
        | Opcode::UMADDL
        | Opcode::SMADDL
        | Opcode::UMSUBL
        | Opcode::SMSUBL
            if zero(3) =>
        {
            Alias::Multiply
        }
        Opcode::UBFM => unsigned_bit_field_alias(operands),
        Opcode::SBFM => signed_bit_field_alias(operands),
        Opcode::BFM if zero(1) => Alias::BitField(BitFieldForm::Clear),
        Opcode::BFM => bit_field(operands)
            .map_or(Alias::None, |(_, immr, imms)| Alias::BitField(bit_field_form(immr, imms))),
        Opcode::HINT => match hint_number(operands) {
            Some(0) => Alias::Nop,
            Some(32 | 34 | 36 | 38) => Alias::BranchTarget,
            Some(number) => Alias::Hint(number),
            None => Alias::None,
        },
        _ if is_atomic_store(inst) => Alias::AtomicStore,
        _ => Alias::None,
    }
}

/// Register 31 where it names the zero register, not the stack pointer.
pub(crate) fn is_zero_register(operand: Operand) -> bool {
    matches!(operand, Operand::Register(_, 31))
}

/// The number of a `hint`, from its two fields.
pub(crate) fn hint_number(operands: &[Operand]) -> Option<u16> {
    match (operands[0], operands[1]) {
        (Operand::ControlReg(crm), Operand::Immediate(op2)) => Some(crm << 3 | op2 as u16),
        _ => None,
    }
}

/// An `orr` that prints as `mov`.
pub(crate) fn is_orr_move(operands: &[Operand]) -> bool {
    match (operands[1], operands[2]) {
        (Operand::Register(_, 31), Operand::RegShift(style, amount, ..)) => {
            style == ShiftStyle::LSL && amount == 0
        }
        (Operand::Register(_, 31), _) => true,
        (first, second) => first == second,
    }
}

/// An `add` that prints as `mov`.
pub(crate) fn is_add_move(operands: &[Operand]) -> bool {
    let stack = |operand| matches!(operand, Operand::RegisterOrSP(_, 31));
    operands[2] == Operand::Immediate(0) && (stack(operands[0]) || stack(operands[1]))
}

/// The width of the register a bit field instruction writes, and its
/// `immr` and `imms` fields.
pub(crate) fn bit_field(operands: &[Operand]) -> Option<(u32, u32, u32)> {
    let size = match operands[0] {
        Operand::Register(SizeCode::W, _) => 32,
        Operand::Register(SizeCode::X, _) => 64,
        _ => return None,
    };
    match (operands[2], operands[3]) {
        (Operand::Immediate(immr), Operand::Immediate(imms)) => Some((size, immr, imms)),
        _ => None,
    }
}

/// `lsr`, `lsl`, `uxtb` and `uxth` are aliases of `ubfm`. `ubfx` and
/// `ubfiz` are too, but for the same work.
pub(crate) fn unsigned_bit_field_alias(operands: &[Operand]) -> Alias {
    let is_w = matches!(operands[1], Operand::Register(SizeCode::W, _));
    match bit_field(operands) {
        Some((32, 0, imms @ (7 | 15))) if is_w => Alias::Extend(imms as u8 + 1),
        Some((size, _, imms)) if imms == size - 1 => Alias::ShiftRight,
        Some((_, immr, imms)) if imms + 1 == immr => Alias::ShiftLeft,
        Some((_, immr, imms)) => Alias::BitField(bit_field_form(immr, imms)),
        None => Alias::None,
    }
}

/// `asr`, `sxtb`, `sxth` and `sxtw` are aliases of `sbfm`. `sbfx` and
/// `sbfiz` are too, but for the same work.
pub(crate) fn signed_bit_field_alias(operands: &[Operand]) -> Alias {
    match bit_field(operands) {
        Some((size, _, imms)) if imms == size - 1 => Alias::ShiftRightArithmetic,
        Some((_, 0, imms @ (7 | 15 | 31))) => Alias::Extend(imms as u8 + 1),
        Some((_, immr, imms)) => Alias::BitField(bit_field_form(immr, imms)),
        None => Alias::None,
    }
}

/// What an A64 floating point instruction computes, or `None` for one that
/// is not floating point. A conversion to an integer names its rounding:
/// `fcvtms` rounds down, as `floor` does.
pub(crate) fn float_op(opcode: Opcode) -> Option<Op> {
    Some(match opcode {
        Opcode::FADD => Op::FloatAdd,
        Opcode::FSUB => Op::FloatSubtract,
        Opcode::FMUL | Opcode::FNMUL => Op::FloatMultiply,
        Opcode::FMADD | Opcode::FMSUB | Opcode::FNMADD | Opcode::FNMSUB => Op::FloatMultiplyAdd,
        Opcode::FDIV => Op::FloatDivide,
        Opcode::FNEG | Opcode::FABS => Op::FloatSign,
        Opcode::FSQRT => Op::FloatSquareRoot,
        Opcode::FMIN | Opcode::FMAX | Opcode::FMINNM | Opcode::FMAXNM => Op::FloatMinMax,
        Opcode::FRINTM | Opcode::FCVTMS | Opcode::FCVTMU => Op::FloatRoundDown,
        Opcode::FRINTP | Opcode::FCVTPS | Opcode::FCVTPU => Op::FloatRoundUp,
        Opcode::FRINTZ | Opcode::FCVTZS | Opcode::FCVTZU => Op::FloatRoundTowardZero,
        Opcode::FRINTN
        | Opcode::FRINTA
        | Opcode::FRINTX
        | Opcode::FRINTI
        | Opcode::FCVTNS
        | Opcode::FCVTNU
        | Opcode::FCVTN
        | Opcode::FCVTN2
        | Opcode::FCVTAS
        | Opcode::FCVTAU => Op::FloatRoundNearest,
        Opcode::FCVT
        | Opcode::FCVTL
        | Opcode::FCVTL2
        | Opcode::FCVTXN
        | Opcode::FCVTXN2
        | Opcode::SCVTF
        | Opcode::UCVTF => Op::FloatConvert,
        Opcode::FRINT32Z
        | Opcode::FRINT32X
        | Opcode::FRINT64Z
        | Opcode::FRINT64X
        | Opcode::FMULX
        | Opcode::FMLSL
        | Opcode::FMLSL2
        | Opcode::FMLAL
        | Opcode::FMLAL2
        | Opcode::FCMLA
        | Opcode::FMLA
        | Opcode::FMLS
        | Opcode::FCMEQ
        | Opcode::FCMGE
        | Opcode::FCMGT
        | Opcode::FCMLT
        | Opcode::FCMLE
        | Opcode::FACGE
        | Opcode::FACGT
        | Opcode::FRECPS
        | Opcode::FRECPE
        | Opcode::FRECPX
        | Opcode::FRSQRTE
        | Opcode::FRSQRTS
        | Opcode::FMAXNMP
        | Opcode::FMINMNP
        | Opcode::FMINNMP
        | Opcode::FADDP
        | Opcode::FMAXP
        | Opcode::FMINP
        | Opcode::FMAXNMV
        | Opcode::FMINNMV
        | Opcode::FMAXV
        | Opcode::FMINV
        | Opcode::FABD
        | Opcode::FJCVTZS
        | Opcode::FCADD => Op::Float,
        _ => return None,
    })
}

/// `ldxr`, `ldaxr`, `ldxp` and `ldaxp`, which open an exclusive access.
pub(crate) fn is_exclusive_load(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::LDXR
            | Opcode::LDXRB
            | Opcode::LDXRH
            | Opcode::LDAXR
            | Opcode::LDAXRB
            | Opcode::LDAXRH
            | Opcode::LDXP
            | Opcode::LDAXP
    )
}

/// See [`Alias::AtomicStore`].
pub(crate) fn is_atomic_store(inst: &Instruction) -> bool {
    let order = match inst.opcode {
        Opcode::LDADD(order)
        | Opcode::LDADDB(order)
        | Opcode::LDADDH(order)
        | Opcode::LDCLR(order)
        | Opcode::LDCLRB(order)
        | Opcode::LDCLRH(order)
        | Opcode::LDEOR(order)
        | Opcode::LDEORB(order)
        | Opcode::LDEORH(order)
        | Opcode::LDSET(order)
        | Opcode::LDSETB(order)
        | Opcode::LDSETH(order)
        | Opcode::LDSMAX(order)
        | Opcode::LDSMAXB(order)
        | Opcode::LDSMAXH(order)
        | Opcode::LDSMIN(order)
        | Opcode::LDSMINB(order)
        | Opcode::LDSMINH(order)
        | Opcode::LDUMAX(order)
        | Opcode::LDUMAXB(order)
        | Opcode::LDUMAXH(order)
        | Opcode::LDUMIN(order)
        | Opcode::LDUMINB(order)
        | Opcode::LDUMINH(order) => order,
        _ => return false,
    };
    const ACQUIRE: u8 = 0b10;
    order & ACQUIRE == 0 && is_zero_register(inst.operands[1])
}

/// A load, or an atomic access that `yaxpeax-arm` names as one: every
/// instruction it prints with `ld` first.
pub fn is_named_load(decoded: Decoded) -> bool {
    match role_of(decoded.opcode) {
        Role::Load { .. } => true,
        Role::Atomic => !matches!(
            decoded.opcode,
            Opcode::CAS(_)
                | Opcode::CASB(_)
                | Opcode::CASH(_)
                | Opcode::CASP(_)
                | Opcode::SWP(_)
                | Opcode::SWPB(_)
                | Opcode::SWPH(_)
        ),
        Role::Compute | Role::ReadOnly | Role::Store | Role::StoreExclusive => false,
    }
}

/// What an instruction of `opcode`, printed as `alias`, does with its operands.
pub fn role_of(opcode: Opcode) -> Role {
    match opcode {
        Opcode::SWP(_)
        | Opcode::SWPB(_)
        | Opcode::SWPH(_)
        | Opcode::LDADD(_)
        | Opcode::LDADDB(_)
        | Opcode::LDADDH(_)
        | Opcode::LDCLR(_)
        | Opcode::LDCLRB(_)
        | Opcode::LDCLRH(_)
        | Opcode::LDEOR(_)
        | Opcode::LDEORB(_)
        | Opcode::LDEORH(_)
        | Opcode::LDSET(_)
        | Opcode::LDSETB(_)
        | Opcode::LDSETH(_)
        | Opcode::LDSMAX(_)
        | Opcode::LDSMAXB(_)
        | Opcode::LDSMAXH(_)
        | Opcode::LDSMIN(_)
        | Opcode::LDSMINB(_)
        | Opcode::LDSMINH(_)
        | Opcode::LDUMAX(_)
        | Opcode::LDUMAXB(_)
        | Opcode::LDUMAXH(_)
        | Opcode::LDUMIN(_)
        | Opcode::LDUMINB(_)
        | Opcode::LDUMINH(_)
        | Opcode::CAS(_)
        | Opcode::CASB(_)
        | Opcode::CASH(_)
        | Opcode::CASP(_) => Role::Atomic,
        Opcode::LDP | Opcode::LDPSW | Opcode::LDNP | Opcode::LDXP | Opcode::LDAXP => {
            Role::Load { registers: 2 }
        }
        Opcode::LDAR
        | Opcode::LDLAR
        | Opcode::LDARB
        | Opcode::LDLARB
        | Opcode::LDARH
        | Opcode::LDLARH
        | Opcode::LDAXR
        | Opcode::LDAXRB
        | Opcode::LDAXRH
        | Opcode::LDXR
        | Opcode::LDXRB
        | Opcode::LDXRH
        | Opcode::LDR
        | Opcode::LDRB
        | Opcode::LDRH
        | Opcode::LDRSB
        | Opcode::LDRSH
        | Opcode::LDRSW
        | Opcode::LDTR
        | Opcode::LDTRB
        | Opcode::LDTRH
        | Opcode::LDTRSB
        | Opcode::LDTRSH
        | Opcode::LDTRSW
        | Opcode::LDUR
        | Opcode::LDURB
        | Opcode::LDURH
        | Opcode::LDURSB
        | Opcode::LDURSH
        | Opcode::LDURSW
        | Opcode::LDRAA
        | Opcode::LDRAB
        | Opcode::LDAPR
        | Opcode::LDAPRB
        | Opcode::LDAPRH
        | Opcode::LDAPUR
        | Opcode::LDAPURB
        | Opcode::LDAPURH
        | Opcode::LDAPURSB
        | Opcode::LDAPURSH
        | Opcode::LDAPURSW
        | Opcode::LDG
        | Opcode::LDGM
        | Opcode::LD1
        | Opcode::LD2
        | Opcode::LD3
        | Opcode::LD4
        | Opcode::LD1R
        | Opcode::LD2R
        | Opcode::LD3R
        | Opcode::LD4R => Role::Load { registers: 1 },
        Opcode::STXR
        | Opcode::STXRB
        | Opcode::STXRH
        | Opcode::STLXR
        | Opcode::STLXRB
        | Opcode::STLXRH
        | Opcode::STXP
        | Opcode::STLXP => Role::StoreExclusive,
        Opcode::STR
        | Opcode::STRB
        | Opcode::STRH
        | Opcode::STRW
        | Opcode::STUR
        | Opcode::STURB
        | Opcode::STURH
        | Opcode::STTR
        | Opcode::STTRB
        | Opcode::STTRH
        | Opcode::STP
        | Opcode::STNP
        | Opcode::STLR
        | Opcode::STLRB
        | Opcode::STLRH
        | Opcode::STLLR
        | Opcode::STLLRB
        | Opcode::STLLRH
        | Opcode::STLUR
        | Opcode::STLURB
        | Opcode::STLURH
        | Opcode::STG
        | Opcode::STZG
        | Opcode::ST2G
        | Opcode::STZ2G
        | Opcode::STGM
        | Opcode::STZGM
        | Opcode::ST1
        | Opcode::ST2
        | Opcode::ST3
        | Opcode::ST4 => Role::Store,
        Opcode::B
        | Opcode::BL
        | Opcode::Bcc(_)
        | Opcode::BCcc(_)
        | Opcode::CBZ
        | Opcode::CBNZ
        | Opcode::TBZ
        | Opcode::TBNZ
        | Opcode::MSR
        | Opcode::PRFM
        | Opcode::PRFUM
        | Opcode::CCMP
        | Opcode::CCMN
        | Opcode::FCMP
        | Opcode::FCMPE
        | Opcode::FCCMP
        | Opcode::FCCMPE => Role::ReadOnly,
        opcode
            if is_indirect_call(opcode)
                || is_indirect_jump(opcode)
                || is_return(opcode)
                || is_exception_return(opcode) =>
        {
            Role::ReadOnly
        }
        _ => Role::Compute,
    }
}

/// Instructions that keep part of their destination, so read it too.
pub(crate) fn reads_destination(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::MOVK
            | Opcode::BFM
            | Opcode::INS
            | Opcode::BSL
            | Opcode::BIT
            | Opcode::BIF
            | Opcode::TBX
    )
}

pub(crate) fn reads_flags(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Bcc(_)
            | Opcode::BCcc(_)
            | Opcode::CSEL
            | Opcode::CSINC
            | Opcode::CSINV
            | Opcode::CSNEG
            | Opcode::FCSEL
            | Opcode::ADC
            | Opcode::ADCS
            | Opcode::SBC
            | Opcode::SBCS
            | Opcode::CCMP
            | Opcode::CCMN
            | Opcode::FCCMP
            | Opcode::FCCMPE
    )
}

pub(crate) fn writes_flags(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::ADDS
            | Opcode::SUBS
            | Opcode::ANDS
            | Opcode::BICS
            | Opcode::ADCS
            | Opcode::SBCS
            | Opcode::CCMP
            | Opcode::CCMN
            | Opcode::FCMP
            | Opcode::FCMPE
            | Opcode::FCCMP
            | Opcode::FCCMPE
    )
}

/// The registers an operand that is a value names. A memory operand names
/// none here: see [`address_registers`].
pub(crate) fn value_registers(operand: Operand) -> RegSet {
    let general = |number: u16| Reg::General(number as u8);
    let vectors = |first: u16, count: u8| {
        (0..u16::from(count)).map(move |n| Reg::Vector(((first + n) % 32) as u8))
    };
    match operand {
        Operand::Register(_, 31) | Operand::RegShift(_, _, _, 31) => RegSet::EMPTY,
        Operand::Register(_, number) | Operand::RegShift(_, _, _, number) => {
            [general(number)].into_iter().collect()
        }
        Operand::RegisterOrSP(_, 31) => [Reg::Stack].into_iter().collect(),
        Operand::RegisterOrSP(_, number) => [general(number)].into_iter().collect(),
        Operand::RegisterPair(_, number) => {
            [general(number), general(number + 1)].into_iter().filter(|_| number < 31).collect()
        }
        Operand::SIMDRegister(_, number)
        | Operand::SIMDRegisterElements(_, number, _)
        | Operand::SIMDRegisterElementsLane(_, number, _, _)
        | Operand::SIMDRegisterElementsMultipleLane(_, number, _, _, _) => {
            [Reg::Vector((number % 32) as u8)].into_iter().collect()
        }
        Operand::SIMDRegisterGroup(_, first, _, count)
        | Operand::SIMDRegisterGroupLane(first, _, count, _) => vectors(first, count).collect(),
        _ => RegSet::EMPTY,
    }
}

/// The registers a memory operand reads to form its address, and the base
/// it writes back.
pub(crate) fn address_registers(operand: Operand, reads: &mut RegSet, writes: &mut RegSet) {
    let base = |number: u16| if number == 31 { Reg::Stack } else { Reg::General(number as u8) };
    let index = |number: u16| (number != 31).then_some(Reg::General(number as u8));
    match operand {
        Operand::RegPreIndex(number, _, write_back) => {
            reads.insert(base(number));
            if write_back {
                writes.insert(base(number));
            }
        }
        Operand::RegPostIndex(number, _) => {
            reads.insert(base(number));
            writes.insert(base(number));
        }
        Operand::RegPostIndexReg(number, offset) => {
            reads.insert(base(number));
            writes.insert(base(number));
            index(offset).into_iter().for_each(|reg| reads.insert(reg));
        }
        Operand::RegRegOffset(number, offset, ..) => {
            reads.insert(base(number));
            index(offset).into_iter().for_each(|reg| reads.insert(reg));
        }
        _ => {}
    }
}

pub(crate) fn is_memory(operand: &Operand) -> bool {
    matches!(
        operand,
        Operand::RegPreIndex(..)
            | Operand::RegPostIndex(..)
            | Operand::RegPostIndexReg(..)
            | Operand::RegRegOffset(..)
    )
}

pub(crate) fn memory_access(
    opcode: Opcode,
    role: Role,
    operands: &[Operand],
) -> Option<MemoryAccess> {
    if !operands.iter().any(is_memory) {
        return None;
    }
    let kind = match role {
        Role::Load { .. } => AccessKind::Load,
        Role::Atomic => AccessKind::LoadStore,
        Role::Store | Role::StoreExclusive => AccessKind::Store,
        // A prefetch reads no value.
        Role::ReadOnly | Role::Compute => return None,
    };
    let signed = matches!(
        opcode,
        Opcode::LDRSB
            | Opcode::LDRSH
            | Opcode::LDRSW
            | Opcode::LDTRSB
            | Opcode::LDTRSH
            | Opcode::LDTRSW
            | Opcode::LDURSB
            | Opcode::LDURSH
            | Opcode::LDURSW
            | Opcode::LDAPURSB
            | Opcode::LDAPURSH
            | Opcode::LDAPURSW
            | Opcode::LDPSW
    );
    Some(MemoryAccess {
        kind,
        width: access_width(opcode, role, operands),
        extension: if signed { crate::Extension::Sign } else { crate::Extension::Zero },
    })
}

/// The width of each value an access moves: the one the instruction names,
/// as `ldrb` and `ldrsw` do, else the width of the register moved.
pub(crate) fn access_width(opcode: Opcode, role: Role, operands: &[Operand]) -> Option<Width> {
    match opcode {
        Opcode::LDRSW | Opcode::LDURSW | Opcode::LDTRSW | Opcode::LDAPURSW | Opcode::LDPSW => {
            return Some(Width::Bits32);
        }
        Opcode::LDRB
        | Opcode::LDRSB
        | Opcode::LDURB
        | Opcode::LDURSB
        | Opcode::LDTRB
        | Opcode::LDTRSB
        | Opcode::LDARB
        | Opcode::LDLARB
        | Opcode::LDAXRB
        | Opcode::LDXRB
        | Opcode::LDAPRB
        | Opcode::LDAPURB
        | Opcode::LDAPURSB
        | Opcode::STRB
        | Opcode::STURB
        | Opcode::STTRB
        | Opcode::STLRB
        | Opcode::STLLRB
        | Opcode::STLXRB
        | Opcode::STXRB
        | Opcode::STLURB
        | Opcode::SWPB(_)
        | Opcode::CASB(_)
        | Opcode::LDADDB(_)
        | Opcode::LDCLRB(_)
        | Opcode::LDEORB(_)
        | Opcode::LDSETB(_)
        | Opcode::LDSMAXB(_)
        | Opcode::LDSMINB(_)
        | Opcode::LDUMAXB(_)
        | Opcode::LDUMINB(_) => return Some(Width::Bits8),
        Opcode::LDRH
        | Opcode::LDRSH
        | Opcode::LDURH
        | Opcode::LDURSH
        | Opcode::LDTRH
        | Opcode::LDTRSH
        | Opcode::LDARH
        | Opcode::LDLARH
        | Opcode::LDAXRH
        | Opcode::LDXRH
        | Opcode::LDAPRH
        | Opcode::LDAPURH
        | Opcode::LDAPURSH
        | Opcode::STRH
        | Opcode::STURH
        | Opcode::STTRH
        | Opcode::STLRH
        | Opcode::STLLRH
        | Opcode::STLXRH
        | Opcode::STXRH
        | Opcode::STLURH
        | Opcode::SWPH(_)
        | Opcode::CASH(_)
        | Opcode::LDADDH(_)
        | Opcode::LDCLRH(_)
        | Opcode::LDEORH(_)
        | Opcode::LDSETH(_)
        | Opcode::LDSMAXH(_)
        | Opcode::LDSMINH(_)
        | Opcode::LDUMAXH(_)
        | Opcode::LDUMINH(_) => return Some(Width::Bits16),
        _ => {}
    }
    let register = match role {
        Role::Atomic | Role::StoreExclusive => operands.get(1),
        Role::Compute | Role::ReadOnly | Role::Store | Role::Load { .. } => operands.first(),
    };
    match register? {
        Operand::Register(size, _) | Operand::RegisterOrSP(size, _) => Some(width_of(*size)),
        Operand::SIMDRegister(size, _) => Some(match size {
            SIMDSizeCode::B => Width::Bits8,
            SIMDSizeCode::H => Width::Bits16,
            SIMDSizeCode::S => Width::Bits32,
            SIMDSizeCode::D => Width::Bits64,
            SIMDSizeCode::Q => Width::Bits128,
        }),
        _ => None,
    }
}

pub(crate) fn width_of(size: SizeCode) -> Width {
    match size {
        SizeCode::W => Width::Bits32,
        SizeCode::X => Width::Bits64,
    }
}

/// What an operand gives as a value, at `width`.
pub(crate) fn value_of(operand: Operand, width: Width) -> Value {
    let value = match operand {
        Operand::Register(_, 31) | Operand::RegShift(ShiftStyle::LSL, 0, _, 31) => Value::Const(0),
        Operand::Register(_, number) | Operand::RegShift(ShiftStyle::LSL, 0, _, number) => {
            Value::Reg(Reg::General(number as u8))
        }
        Operand::RegisterOrSP(_, 31) => Value::Reg(Reg::Stack),
        Operand::RegisterOrSP(_, number) => Value::Reg(Reg::General(number as u8)),
        Operand::Immediate(value) => Value::Const(u64::from(value)),
        Operand::Imm64(value) => Value::Const(value),
        Operand::Imm16(value) => Value::Const(u64::from(value)),
        Operand::ImmShift(value, shift) => Value::Const(u64::from(value) << shift),
        _ => Value::Other,
    };
    match value {
        Value::Const(value) => Value::Const(value & width.mask()),
        other @ (Value::Reg(_) | Value::Other) => other,
    }
}

/// The width of the general registers an instruction works on.
pub(crate) fn operation_width(operands: &[Operand]) -> Width {
    operands
        .iter()
        .find_map(|operand| match operand {
            Operand::Register(size, _) | Operand::RegisterOrSP(size, _) => Some(width_of(*size)),
            _ => None,
        })
        .unwrap_or(Width::Bits64)
}

/// The name of the condition `code` encodes, as `b.ne` prints it.
fn condition_name(code: u8) -> &'static str {
    const NAMES: [&str; 16] = [
        "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al",
        "nv",
    ];
    NAMES[usize::from(code & 0xf)]
}

pub(crate) fn test_of(inst: &Instruction, alias: Alias, operands: &[Operand]) -> Option<Test> {
    let width = operation_width(operands);
    let value = |index: usize| operands.get(index).map_or(Value::Other, |op| value_of(*op, width));
    let guard = |cond, right| Some(Test::Guard(Guard { cond, left: value(0), right, width }));
    match inst.opcode {
        Opcode::Bcc(code) | Opcode::BCcc(code) => {
            return Some(Test::OnFlags(Cond::from_arm(code)));
        }
        Opcode::CBZ => return guard(Cond::Equal, Value::Const(0)),
        Opcode::CBNZ => return guard(Cond::NotEqual, Value::Const(0)),
        Opcode::TBZ | Opcode::TBNZ => {
            let bit = match operands.get(1) {
                Some(Operand::Imm16(bit)) => u32::from(*bit),
                Some(Operand::Immediate(bit)) => *bit,
                _ => return None,
            };
            let mask = Value::Const(1_u64.checked_shl(bit)?);
            let cond = if inst.opcode == Opcode::TBZ { Cond::BitsClear } else { Cond::BitsSet };
            return guard(cond, mask);
        }
        _ => {}
    }

    if alias != Alias::Compare {
        return None;
    }
    // An alias names its operands from 1: the 0th is the zero register.
    let (left, right) = (value(1), value(2));
    let comparison = match inst.opcode {
        Opcode::SUBS => Comparison::Subtract { left, right },
        Opcode::ANDS => Comparison::And { left, right },
        // `cmn x, #k` sets the flags as `cmp x, #-k` does, for any `k` but
        // zero: both compare `x` with `-k`.
        Opcode::ADDS => match right {
            Value::Const(constant) if constant != 0 => Comparison::Subtract {
                left,
                right: Value::Const(constant.wrapping_neg() & width.mask()),
            },
            Value::Reg(_) | Value::Const(_) | Value::Other => Comparison::Add { left, right },
        },
        _ => return None,
    };
    Some(Test::Compare { comparison, width })
}

/// What the decoder read for `insn`, where it read A64.
pub fn decoded(insn: &Insn) -> Option<Decoded> {
    match insn.opcode {
        crate::arch::Opcode::Aarch64(decoded) => Some(decoded),
        crate::arch::Opcode::None
        | crate::arch::Opcode::Unread(_)
        | crate::arch::Opcode::Data
        | crate::arch::Opcode::Arm(_)
        | crate::arch::Opcode::Thumb(_)
        | crate::arch::Opcode::Mips(..)
        | crate::arch::Opcode::Mips16(..)
        | crate::arch::Opcode::X86(..)
        | crate::arch::Opcode::PowerPc(..)
        | crate::arch::Opcode::PowerPcVsx(..)
        | crate::arch::Opcode::RiscV(..) => None,
    }
}

#[cfg(test)]
mod extend_tests {
    use super::*;

    #[test]
    fn a_32_bit_register_in_a_64_bit_add_is_zero_extended() {
        let shown = |words: u32| {
            let code = words.to_le_bytes();
            let insn = Aarch64.decode(&code, 0, 0).expect("decodes");
            insn.to_string()
        };
        // From `llvm-mc --triple=aarch64`.
        assert_eq!(shown(0x8b21_5061), "add x1, x3, w1, uxtw #4");
        // `add x23, x10, w8, uxtw`, `sub x29, x6, w30, uxtw` and
        // `cmp x12, w11, uxtw`, as `llvm-mc` reads them.
        assert_eq!(shown(0x8b28_4157), "add x23, x10, w8, uxtw");
        assert_eq!(shown(0xcb3e_40dd), "sub x29, x6, w30, uxtw");
        assert_eq!(shown(0xeb2b_419f), "cmp x12, w11, uxtw");
        assert_eq!(shown(0x9b22_7c20), "smull x0, w1, w2");
        let extended = |opcode, operands: &str| extended_register(opcode, operands.into());
        assert_eq!(extended(Opcode::ADD, "x0, x1, x2, lsl #3"), "x0, x1, x2, lsl #3");
        assert_eq!(extended(Opcode::ADD, "w0, w1, w2, lsl #3"), "w0, w1, w2, lsl #3");
        assert_eq!(extended(Opcode::SMADDL, "x0, w1, w2"), "x0, w1, w2");
        assert_eq!(extended(Opcode::ADD, "x0, x1, w2, sxtw"), "x0, x1, w2, sxtw");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccessKind, Cond, Guard, Lifted, MemoryAccess, Op, RegSet, Test, Value, Width};

    fn decode_one(word: u32) -> Insn {
        Aarch64.decode(&word.to_le_bytes(), 0, 0x1000).expect("the word must decode")
    }

    #[test]
    fn a_write_of_a_system_register_reads_every_register() {
        // msr daif, x25
        let insn = decode_one(0xd51b_4239);
        assert!(insn.to_string().ends_with(", x25"), "{insn}");
        let lifted = Aarch64.lift(&insn).expect("lifts");
        assert!(lifted.reads.contains(Reg::General(25)));
    }

    #[test]
    fn a_word_that_no_instruction_encodes_does_not_read() {
        assert_eq!(decode_one(0xb2ca_ab7b).kind, InsnKind::Unknown);
    }

    /// Encodings from `llvm-mc --triple=aarch64 -mattr=+lse --show-encoding`.
    mod words {
        pub const CBNZ_X8: u32 = 0xb500_00e8;
        pub const CBZ_X8: u32 = 0xb400_0068;
        pub const CMN_X8_1: u32 = 0xb100_051f;
        pub const B_NE: u32 = 0x5400_0121;
        pub const CMP_X8_0: u32 = 0xf100_011f;
        pub const CMP_W2_63: u32 = 0x7100_fc5f;
        pub const B_HI: u32 = 0x5400_0208;
        pub const TST_W0_4: u32 = 0x721e_001f;
        pub const B_EQ: u32 = 0x5400_0080;
        pub const TBZ_W0_2: u32 = 0x3610_0080;
        pub const ADD_X0_X1_X2: u32 = 0x8b02_0020;
        pub const LDR_X1_X2_8: u32 = 0xf940_0441;
        pub const LDP_X29_X30_SP_POST: u32 = 0xa8c1_7bfd;
        pub const STR_W3_X4_X5: u32 = 0xb825_6883;
        pub const STXR_W1_X2_X3: u32 = 0xc801_7c62;
        pub const BL: u32 = 0x9400_0040;
        pub const BLR_X8: u32 = 0xd63f_0100;
        pub const RET: u32 = 0xd65f_03c0;
        pub const CSEL_X8_XZR_X8_EQ: u32 = 0x9a88_03e8;
        pub const MOVK_X23: u32 = 0xf2e3_05d7;
        pub const SUBS_X0_X0_1: u32 = 0xf100_0400;
        pub const LDADD_W1_W2_X3: u32 = 0xb821_0062;
        pub const CMP_X1_X2: u32 = 0xeb02_003f;
    }

    fn lift_one(word: u32) -> Lifted {
        Aarch64.lift(&decode_one(word)).expect("the word must lift")
    }

    fn regs(regs: &[Reg]) -> RegSet {
        regs.iter().copied().collect()
    }

    fn x(number: u8) -> Reg {
        Reg::General(number)
    }

    /// The first guard that `words` make, and how many words it takes.
    fn guard_of(words: &[u32]) -> Option<(usize, Guard)> {
        let lifted: Vec<Option<Lifted>> = words.iter().map(|&word| Some(lift_one(word))).collect();
        let found = *crate::find_guards(&lifted).first()?;
        Some((found.branch + 1 - found.compare.unwrap_or(found.branch), found.guard))
    }

    #[test]
    fn cbnz_and_cmp_with_b_ne_are_one_guard() {
        let (taken, fused) = guard_of(&[words::CMP_X8_0, words::B_NE]).unwrap();
        assert_eq!(taken, 2);
        assert_eq!(guard_of(&[words::CBNZ_X8]), Some((1, fused)));
        assert_eq!(fused.cond, Cond::NotEqual);
        assert_eq!(fused.left, Value::Reg(x(8)));
        assert_eq!(fused.right, Value::Const(0));
    }

    #[test]
    fn cbz_tests_for_zero() {
        let (_, guard) = guard_of(&[words::CBZ_X8]).unwrap();
        assert_eq!(guard.cond, Cond::Equal);
        assert_eq!(guard.width, Width::Bits64);
    }

    /// The check of CVE-2024-23265: `x8 != -1`.
    #[test]
    fn cmn_with_one_compares_with_minus_one() {
        let (_, guard) = guard_of(&[words::CMN_X8_1, words::B_NE]).unwrap();
        assert_eq!(guard.cond, Cond::NotEqual);
        assert_eq!(guard.right, Value::Const(u64::MAX));
    }

    /// The check of CVE-2025-24257: a size above 63.
    #[test]
    fn a_32_bit_bound_keeps_its_width() {
        let (_, guard) = guard_of(&[words::CMP_W2_63, words::B_HI]).unwrap();
        assert_eq!(guard.cond, Cond::UnsignedGreater);
        assert_eq!(guard.left, Value::Reg(x(2)));
        assert_eq!(guard.right, Value::Const(63));
        assert_eq!(guard.width, Width::Bits32);
    }

    #[test]
    fn tst_with_b_eq_and_tbz_are_one_guard() {
        let (_, tst) = guard_of(&[words::TST_W0_4, words::B_EQ]).unwrap();
        let (_, tbz) = guard_of(&[words::TBZ_W0_2]).unwrap();
        assert_eq!(tst, tbz);
        assert_eq!(tbz.cond, Cond::BitsClear);
        assert_eq!(tbz.right, Value::Const(4));
    }

    #[test]
    fn a_compare_of_two_registers_reads_both() {
        let lifted = lift_one(words::CMP_X1_X2);
        assert_eq!(lifted.reads, regs(&[x(1), x(2)]));
        assert_eq!(lifted.writes, regs(&[Reg::Flags]), "the zero register is no destination");
    }

    #[test]
    fn arithmetic_that_sets_flags_is_no_compare() {
        let lifted = lift_one(words::SUBS_X0_X0_1);
        assert_eq!(lifted.writes, regs(&[x(0), Reg::Flags]));
        assert_eq!(lifted.test, None, "a loop count is work, not a check");
    }

    #[test]
    fn computing_writes_the_first_operand() {
        let lifted = lift_one(words::ADD_X0_X1_X2);
        assert_eq!(lifted.writes, regs(&[x(0)]));
        assert_eq!(lifted.reads, regs(&[x(1), x(2)]));
        assert_eq!(lifted.memory, None);
    }

    #[test]
    fn loads_and_stores_name_their_registers_and_width() {
        let load = lift_one(words::LDR_X1_X2_8);
        assert_eq!((load.reads, load.writes), (regs(&[x(2)]), regs(&[x(1)])));
        assert_eq!(
            load.memory,
            Some(MemoryAccess {
                kind: AccessKind::Load,
                width: Some(Width::Bits64),
                extension: crate::Extension::Zero
            })
        );

        let pair = lift_one(words::LDP_X29_X30_SP_POST);
        assert_eq!(pair.writes, regs(&[x(29), x(30), Reg::Stack]), "the base is written back");
        assert_eq!(pair.reads, regs(&[Reg::Stack]));

        let store = lift_one(words::STR_W3_X4_X5);
        assert_eq!(store.reads, regs(&[x(3), x(4), x(5)]));
        assert!(store.writes.is_empty());
        assert_eq!(
            store.memory,
            Some(MemoryAccess {
                kind: AccessKind::Store,
                width: Some(Width::Bits32),
                extension: crate::Extension::Zero
            })
        );

        let exclusive = lift_one(words::STXR_W1_X2_X3);
        assert_eq!(exclusive.writes, regs(&[x(1)]), "the status");
        assert_eq!(exclusive.reads, regs(&[x(2), x(3)]));

        let atomic = lift_one(words::LDADD_W1_W2_X3);
        assert_eq!((atomic.reads, atomic.writes), (regs(&[x(1), x(3)]), regs(&[x(2)])));
        assert_eq!(atomic.memory.map(|access| access.kind), Some(AccessKind::LoadStore));
    }

    #[test]
    fn calls_and_returns_use_the_link_register() {
        assert_eq!(lift_one(words::BL).writes, regs(&[x(30)]));
        let indirect = lift_one(words::BLR_X8);
        assert_eq!((indirect.reads, indirect.writes), (regs(&[x(8)]), regs(&[x(30)])));
        assert!(lift_one(words::RET).reads.contains(x(30)));
    }

    /// An access through a base and an index register names both, so that
    /// it reads as no one fixed place, as `ldrh w7, [x15, x6]` in
    /// `inflate_table` of zlib, where `x15` holds an array on the stack.
    #[test]
    fn a_register_offset_names_its_index() {
        let load = lift_one(0x7866_69e7); // ldrh w7, [x15, x6]
        let memory =
            load.operands.iter().find(|operand| matches!(operand, il::Operand::Memory { .. }));
        assert_eq!(
            memory,
            Some(&il::Operand::Memory {
                base: Some(x(15)),
                offset: None,
                index: Some((x(6), 0)),
                update: il::Update::None,
            })
        );
        let scaled = lift_one(0xf861_7be0); // ldr x0, [sp, x1, lsl #3]
        let memory =
            scaled.operands.iter().find(|operand| matches!(operand, il::Operand::Memory { .. }));
        assert!(
            matches!(
                memory,
                Some(il::Operand::Memory { base: Some(Reg::Stack), index: Some((index, 3)), .. })
                    if *index == x(1)
            ),
            "{memory:?}"
        );
    }

    #[test]
    fn a_select_reads_the_flags_and_a_movk_its_destination() {
        let select = lift_one(words::CSEL_X8_XZR_X8_EQ);
        assert_eq!(select.reads, regs(&[x(8), Reg::Flags]));
        assert_eq!(select.writes, regs(&[x(8)]));
        let movk = lift_one(words::MOVK_X23);
        assert_eq!((movk.reads, movk.writes), (regs(&[x(23)]), regs(&[x(23)])));
    }

    /// `movn` puts the inverse of its constant in the register, in the
    /// width of the register: `mov w0, #-1` is `movn w0, #0`.
    #[test]
    fn a_movn_lifts_the_inverse_of_its_constant() {
        let constant = |word| lift_one(word).operands[1];
        assert_eq!(constant(0x1280_0000), il::Operand::Const(0xffff_ffff), "movn w0, #0");
        assert_eq!(constant(0x92a0_0020), il::Operand::Const(!0x1_0000), "movn x0, #1, lsl #16");
        assert_eq!(constant(0x5280_0020), il::Operand::Const(1), "movz w0, #1 stays");
        assert_eq!(inverted(0, SizeCode::W), 0xffff_ffff);
        assert_eq!(inverted(0xffff_ffff, SizeCode::W), 0);
        assert_eq!(inverted(0, SizeCode::X), u64::MAX);
    }

    #[test]
    fn operands_come_in_printed_order() {
        use il::Operand::{Const, Other, Target, Zero};
        let reg = |number| il::Operand::Reg(x(number));
        let operands = |word| lift_one(word).operands.into_vec();
        assert_eq!(operands(words::SUBS_X0_X0_1), [reg(0), reg(0), Const(1)]);
        assert_eq!(operands(words::CSEL_X8_XZR_X8_EQ), [reg(8), Zero, reg(8), Other]);
        assert!(
            matches!(operands(words::BL).as_slice(), [Target(Some(_))]),
            "a call names its distance"
        );
        assert_eq!(operands(words::RET), [reg(30)], "the link register");
    }

    #[test]
    fn lifting_any_word_never_panics() {
        bolero::check!().with_type::<u32>().for_each(|&word| {
            let bytes = word.to_le_bytes();
            let insn = Aarch64.decode(&bytes, 0, 0x1000).expect("every word decodes or is unknown");
            if let Some(lifted) = Aarch64.lift(&insn)
                && let Some(Test::Guard(_) | Test::OnFlags(_)) = lifted.test
            {
                assert!(insn.kind.is_branch(), "{insn}: a test that branches");
            }
        });
    }

    #[test]
    fn control_moves_as_the_instruction_says() {
        assert_eq!(decode_one(0xd65f_03c0).kind, InsnKind::Return); // ret
        assert_eq!(decode_one(0x9400_0004).kind, InsnKind::Call { target: Some(0x1010) }); // bl
        assert_eq!(decode_one(0x1400_0002).kind, InsnKind::Jump { target: Some(0x1008) }); // b
        assert_eq!(decode_one(0x5400_0041).kind, InsnKind::Branch { target: Some(0x1008) }); // b.ne
        assert_eq!(decode_one(0xb400_0060).kind, InsnKind::Branch { target: Some(0x100c) }); // cbz x0
        assert_eq!(decode_one(0xd61f_0220).kind, InsnKind::Jump { target: None }); // br x17
        assert_eq!(decode_one(0xd63f_0100).kind, InsnKind::Call { target: None }); // blr x8
    }

    /// An exclusive access is one step of an atomic sequence, never a plain
    /// load or store that a pair could stand for.
    #[test]
    fn an_exclusive_access_is_atomic() {
        assert_eq!(lift_one(words::STXR_W1_X2_X3).op, Op::Atomic);
        // `ldxp x1, x2, [x0]`
        assert_eq!(lift_one(0xc87f_0801).op, Op::Atomic);
        assert_eq!(lift_one(words::LDR_X1_X2_8).op, Op::Load);
    }

    /// `floor` and `ceil` inline as `frintm` and `frintp`, and Lua's
    /// `math_floor` and `math_ceil` are twins but for them.
    #[test]
    fn a_float_operation_names_what_it_computes() {
        let cases = [
            (0x1e61_0800_u32, Op::FloatMultiply),    // fmul d0, d0, d1
            (0x1e61_1800, Op::FloatDivide),          // fdiv d0, d0, d1
            (0x1e65_4000, Op::FloatRoundDown),       // frintm d0, d0
            (0x1e64_c000, Op::FloatRoundUp),         // frintp d0, d0
            (0x1e78_0000, Op::FloatRoundTowardZero), // fcvtzs w0, d0
            (0x1e62_0000, Op::FloatConvert),         // scvtf d0, w0
        ];
        for (word, op) in cases {
            assert_eq!(lift_one(word).op, op, "{word:#010x}");
        }
    }

    /// A branch is named by its condition, as A32 names `bne`.
    #[test]
    fn a_branch_is_named_by_its_condition() {
        let name = |word: u32| Aarch64.operation_name(&decode_one(word));
        assert_eq!(name(0x5400_0041), "b.ne");
        assert_eq!(name(0x5400_004d), "b.le");
        assert_eq!(name(0x1400_0002), "b");
    }

    /// The decoder prints an alias in place of the instruction it stands
    /// for, and the alias names what the instruction computes.
    #[test]
    fn an_alias_computes_what_it_names() {
        let cases = [
            (0x2a01_03e0_u32, Op::Move),             // mov w0, w1 (orr)
            (0x9100_03e0, Op::Move),                 // mov x0, sp (add)
            (0x4b01_03e0, Op::Negate),               // neg w0, w1 (sub)
            (0xeb01_03e0, Op::Negate),               // negs x0, x1 (subs)
            (0xda01_03e0, Op::SubtractBorrow),       // ngc x0, x1 (sbc)
            (0x2a21_03e0, Op::Not),                  // mvn w0, w1 (orn)
            (0x9b02_7c20, Op::Multiply),             // mul x0, x1, x2 (madd)
            (0x9b22_fc20, Op::Multiply),             // smnegl x0, w1, w2 (smsubl)
            (0xd37f_f800, Op::ShiftLeft),            // lsl x0, x0, #1 (ubfm)
            (0xd341_fc00, Op::ShiftRight),           // lsr x0, x0, #1 (ubfm)
            (0x5300_1c00, Op::Extend),               // uxtb w0, w0 (ubfm)
            (0xd344_1c00, Op::BitField),             // ubfx x0, x0, #4, #4 (ubfm)
            (0x1300_1c00, Op::Extend),               // sxtb w0, w0 (sbfm)
            (0x9340_7c00, Op::Extend),               // sxtw x0, w0 (sbfm)
            (0x9340_fc00, Op::ShiftRightArithmetic), // asr x0, x0, #0 (sbfm)
            (words::CMP_X1_X2, Op::Compare),         // cmp x1, x2 (subs)
            (words::TST_W0_4, Op::Compare),          // tst w0, #4 (ands)
            (words::SUBS_X0_X0_1, Op::Subtract),     // subs x0, x0, #1
        ];
        for (word, op) in cases {
            assert_eq!(lift_one(word).op, op, "{word:#010x}");
        }
    }

    /// `ldadd w1, wzr, [x0]` keeps no old value, and prints as `stadd`. It
    /// still reads the memory.
    #[test]
    fn an_atomic_that_keeps_no_value_loads_and_stores() {
        let store = lift_one(0xb821_001f); // stadd w1, [x0]
        assert_eq!(store.op, Op::Atomic);
        assert_eq!(store.memory.map(|access| access.kind), Some(AccessKind::LoadStore));
        assert!(store.writes.is_empty());
        assert_eq!(lift_one(0xb8a1_001f).op, Op::Atomic); // ldadda w1, wzr, [x0]
    }

    /// Instructions that keep part of their destination read it.
    #[test]
    fn an_insert_reads_its_destination() {
        let insert = lift_one(0x4e0c_1c20); // mov v0.s[1], w1 (ins)
        assert!(insert.reads.contains(Reg::Vector(0)));
        assert!(insert.writes.contains(Reg::Vector(0)));
        let select = lift_one(0x6e62_1c20); // bsl v0.16b, v1.16b, v2.16b
        assert!(select.reads.contains(Reg::Vector(0)));
        assert!(select.writes.contains(Reg::Vector(0)));
    }

    /// `ldrab` loads a whole pointer, though its name ends in `b`.
    #[test]
    fn a_signed_pointer_load_moves_a_pointer() {
        let load = lift_one(0xf8bf_0c20); // ldrab x0, [x1, #0xf80]!
        assert_eq!(load.memory.and_then(|access| access.width), Some(Width::Bits64));
    }

    /// `bc.eq` branches as `b.eq` does, and `eret` returns.
    #[test]
    fn a_hinted_branch_and_an_exception_return_move_control() {
        let branch = decode_one(0x5400_0010); // bc.eq
        assert_eq!(branch.kind, InsnKind::Branch { target: Some(0x1000) });
        let lifted = lift_one(0x5400_0010);
        assert_eq!(lifted.test, Some(Test::OnFlags(Cond::Equal)));
        assert!(lifted.reads.contains(Reg::Flags));
        assert_eq!(decode_one(0xd69f_03e0).kind, InsnKind::Return);
        assert_eq!(lift_one(0xd69f_03e0).op, Op::Return);
        assert_eq!(lift_one(0xd503_229f).op, Op::System, "csdb");
    }
}
