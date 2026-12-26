//! The rules the matching reads in RISC-V code, as which instructions keep
//! the frame and which constants are addresses. The rules that find
//! functions are in [`hereticus_recovery::arch::riscv`].

use super::relocation::{DataReference, Part, RelocationType, Width, references_of};
use super::{Abi, Arch, CallingConvention, Insn, Memory, NamedReg, RegisterClass};
use hereticus_il::arch::Decoder as _;
use hereticus_il::arch::riscv::{FLOAT_REGISTERS, Mode, REGISTERS, RiscV};
use hereticus_il::{Op, Operand, Reg};
use hereticus_memory::{AddressSpace, ConstantKind};
use hereticus_recovery::arch::riscv::{global_pointer, track};
use hereticus_recovery::dynamic::Dynamic;
use object::elf::*;
use std::collections::HashMap;

/// What a relocation of RISC-V code names of the address of data, where its
/// symbol is that data. The symbol of a `R_RISCV_PCREL_LO12_I` is the
/// `auipc` that it completes: see [`completed_by_a_label`].
fn part_of(r_type: RelocationType) -> Option<Part> {
    Some(match r_type {
        R_RISCV_32 => Part::Word(Width::Four),
        R_RISCV_64 => Part::Word(Width::Eight),
        R_RISCV_HI20 | R_RISCV_PCREL_HI20 | R_RISCV_GOT_HI20 => Part::High,
        R_RISCV_LO12_I | R_RISCV_LO12_S => Part::Low,
        _ => return None,
    })
}

/// The references of the instructions that add the lower part of a distance
/// from the program counter.
///
/// Such a relocation names the label of the `auipc` that made the upper part,
/// and the relocation there names the data. A label shows no address here,
/// so the first use of one finds its `auipc` by the register: the last one
/// that wrote the register the instruction reads.
fn completed_by_a_label(
    relocations: &[(u64, object::Relocation)],
    word: &dyn Fn(u64) -> Option<u64>,
) -> Vec<DataReference> {
    let register = |offset: u64, low: u32| Some(word(offset)? >> low & 0x1f);
    // What each register, and the `auipc` at each label, points at.
    let mut by_register: HashMap<u64, (object::SymbolIndex, i64)> = HashMap::new();
    let mut by_label: HashMap<object::SymbolIndex, (object::SymbolIndex, i64)> = HashMap::new();
    let mut references = Vec::new();
    for (offset, relocation) in relocations {
        let object::RelocationTarget::Symbol(symbol) = relocation.target() else { continue };
        let object::RelocationFlags::Elf { r_type } = relocation.flags() else { continue };
        match r_type {
            // The slot of a global offset table holds the address itself, so
            // the load from it completes nothing.
            R_RISCV_PCREL_HI20 | R_RISCV_GOT_HI20 => {
                let Some(written) = register(*offset, 7) else { continue };
                match r_type {
                    R_RISCV_PCREL_HI20 => {
                        by_register.insert(written, (symbol, relocation.addend()));
                    }
                    _ => {
                        by_register.remove(&written);
                    }
                }
            }
            R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S => {
                let pointed = by_label.get(&symbol).copied().or_else(|| {
                    let pointed = *by_register.get(&register(*offset, 15)?)?;
                    by_label.insert(symbol, pointed);
                    Some(pointed)
                });
                let Some((symbol, addend)) = pointed else { continue };
                references.push(DataReference { offset: *offset, symbol, addend, part: Part::Low });
            }
            _ => {}
        }
    }
    references
}

impl Arch for RiscV {
    fn data_references(
        &self,
        relocations: &[(u64, object::Relocation)],
        word: &dyn Fn(u64) -> Option<u64>,
    ) -> Vec<DataReference> {
        let mut references = references_of(relocations, word, part_of);
        references.extend(completed_by_a_label(relocations, word));
        references.sort_by_key(|reference| reference.offset);
        references
    }

    fn address_relocations(&self) -> Option<[RelocationType; 2]> {
        Some(match self.mode() {
            Mode::Bits32 => [R_RISCV_32, R_RISCV_RELATIVE],
            Mode::Bits64 => [R_RISCV_64, R_RISCV_RELATIVE],
        })
    }

    fn register_class<'a>(&self, name: &'a str) -> RegisterClass<'a> {
        if REGISTERS.contains(&name) {
            RegisterClass::General(8 * self.pointer_width() as u8)
        } else if FLOAT_REGISTERS.contains(&name) {
            RegisterClass::Vector('f')
        } else {
            RegisterClass::Named(name)
        }
    }

    /// The value that `gp` holds, as the start of a program makes it.
    fn global_table(
        &self,
        _dynamic: Option<&Dynamic<'_>>,
        regions: &[(u64, &[u8])],
        _got: Option<u64>,
    ) -> Option<u64> {
        regions.iter().find_map(|&(base, data)| global_pointer(*self, data, base))
    }

    /// Making and freeing the frame, and a load or a store of a frame slot:
    ///
    /// ```text
    /// addi sp, sp, -0x20      ld   ra, 0x18(sp)
    /// sd   ra, 0x18(sp)       addi sp, sp, 0x20
    /// addi s0, sp, 0x20       ret
    /// ```
    fn is_frame_management(&self, insn: &Insn) -> bool {
        /// `s0`, which holds the frame pointer in code that keeps one.
        const FRAME: Reg = Reg::General(8);
        let Some(lifted) = self.lift(insn) else { return false };
        let reaches_frame = lifted.operands.iter().any(|operand| match operand {
            Operand::Memory { base: Some(Reg::Stack), index: None, .. } => true,
            Operand::Reg(_)
            | Operand::Zero
            | Operand::Const(_)
            | Operand::Shifted { .. }
            | Operand::Memory { .. }
            | Operand::Target(_)
            | Operand::RegisterList(_)
            | Operand::Other => false,
        });
        match lifted.op {
            Op::Load | Op::Store => reaches_frame,
            // `addi sp, sp, N`, `add sp, sp, t0`, and `addi s0, sp, N`.
            Op::Add | Op::Move | Op::Subtract => {
                lifted.writes.contains(Reg::Stack)
                    || lifted.writes.contains(FRAME) && lifted.reads.contains(Reg::Stack)
            }
            Op::Address
            | Op::Multiply
            | Op::MultiplyAdd
            | Op::Divide
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::AndNot
            | Op::OrNot
            | Op::Not
            | Op::Negate
            | Op::ShiftLeft
            | Op::ShiftRight
            | Op::ShiftRightArithmetic
            | Op::Rotate
            | Op::Extend
            | Op::BitField
            | Op::Bits
            | Op::Select
            | Op::Atomic
            | Op::Compare
            | Op::Branch
            | Op::Jump
            | Op::Call
            | Op::Return
            | Op::FloatAdd
            | Op::FloatSubtract
            | Op::FloatMultiply
            | Op::FloatMultiplyAdd
            | Op::FloatDivide
            | Op::FloatSign
            | Op::FloatSquareRoot
            | Op::FloatConvert
            | Op::FloatRoundDown
            | Op::FloatRoundUp
            | Op::FloatRoundNearest
            | Op::FloatRoundTowardZero
            | Op::FloatMinMax
            | Op::Float
            | Op::Vector
            | Op::System
            | Op::Other
            | Op::AddCarry
            | Op::SubtractBorrow
            | Op::MultiplyPart => false,
        }
    }

    /// The parts of an address that `auipc` or `lui` and the instruction
    /// after it join, and every offset from `gp`: see [`track`].
    fn constant_kinds(
        &self,
        _code: &[u8],
        body: &[Insn],
        space: &AddressSpace,
    ) -> Vec<ConstantKind> {
        track(*self, body, space, None).kinds
    }

    fn formed_addresses(
        &self,
        _code: &[u8],
        body: &[Insn],
        space: &AddressSpace,
        _memory: &Memory<'_>,
    ) -> Vec<Option<u64>> {
        track(*self, body, space, None).formed
    }

    /// The addresses near the value of `gp`, which a linker reaches from it.
    fn addresses_from_table(
        &self,
        body: &[Insn],
        space: &AddressSpace,
        table: Option<u64>,
    ) -> Vec<Option<u64>> {
        match table {
            Some(_) => track(*self, body, space, table).joins,
            None => vec![None; body.len()],
        }
    }

    /// The calling convention of the RISC-V ABIs: `a0` to `a7`, and `a0`.
    fn calling_convention(&self, _abi: Abi) -> Option<CallingConvention> {
        const STANDARD: CallingConvention = CallingConvention {
            arguments: &[
                NamedReg::new(Reg::General(10), "a0"),
                NamedReg::new(Reg::General(11), "a1"),
                NamedReg::new(Reg::General(12), "a2"),
                NamedReg::new(Reg::General(13), "a3"),
                NamedReg::new(Reg::General(14), "a4"),
                NamedReg::new(Reg::General(15), "a5"),
                NamedReg::new(Reg::General(16), "a6"),
                NamedReg::new(Reg::General(17), "a7"),
            ],
            result: NamedReg::new(Reg::General(10), "a0"),
            result_high: Reg::General(11),
            stack: Reg::Stack,
            preserved: &[3, 4, 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27],
            stack_arguments: None,
            link: Some(Reg::General(1)),
        };
        Some(STANDARD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hereticus_recovery::arch::decode_all;
    use rstest::rstest;

    /// Decode `words`, each 2 bytes long where its two lowest bits say so.
    fn decode(reader: RiscV, words: &[u32]) -> (Vec<u8>, Vec<Insn>) {
        let code: Vec<u8> = words
            .iter()
            .flat_map(|word| word.to_le_bytes().into_iter().take(if word & 3 == 3 { 4 } else { 2 }))
            .collect();
        let (insns, _) = decode_all(&reader, &code, 0x1000);
        (code, insns)
    }

    #[rstest]
    #[case::allocate(0x1101, true)] // addi sp, sp, -0x20
    #[case::save(0xec06, true)] // sd ra, 0x18(sp)
    #[case::restore(0x60e2, true)] // ld ra, 0x18(sp)
    #[case::frame_pointer(0x1000, true)] // addi s0, sp, 0x20
    #[case::address_of_a_local(0x0028, false)] // addi a0, sp, 0x8
    #[case::load(0x4108, false)] // lw a0, 0x0(a0)
    #[case::ret(0x8082, false)]
    fn the_frame_is_known(#[case] word: u32, #[case] is_frame: bool) {
        let (_, insns) = decode(RiscV::BITS64, &[word]);
        assert_eq!(RiscV::BITS64.is_frame_management(&insns[0]), is_frame, "{}", insns[0]);
    }

    /// `lla a0, x` and `lla a1, y`, then a second use of the label of `x`,
    /// after `a0` holds something else.
    #[test]
    fn a_lower_part_names_the_data_of_its_upper_part() {
        let words: [(u64, u32, RelocationType, usize); 5] = [
            (0x0, 0x0000_0517, R_RISCV_PCREL_HI20, 1),    // auipc a0
            (0x4, 0x0000_0597, R_RISCV_PCREL_HI20, 2),    // auipc a1
            (0x8, 0x0005_0513, R_RISCV_PCREL_LO12_I, 8),  // addi a0, a0
            (0xc, 0x0005_8593, R_RISCV_PCREL_LO12_I, 9),  // addi a1, a1
            (0x10, 0x0006_2603, R_RISCV_PCREL_LO12_I, 8), // lw a2, (a2)
        ];
        let relocations = relocations_of(&words);
        let word = |offset: u64| {
            words.iter().find(|(at, ..)| *at == offset).map(|(_, word, ..)| u64::from(*word))
        };
        let pointed: Vec<(u64, usize, Part)> = RiscV::BITS64
            .data_references(&relocations, &word)
            .into_iter()
            .map(|reference| (reference.offset, reference.symbol.0, reference.part))
            .collect();
        assert_eq!(
            pointed,
            [
                (0x0, 1, Part::High),
                (0x4, 2, Part::High),
                (0x8, 1, Part::Low),
                (0xc, 2, Part::Low),
                (0x10, 1, Part::Low),
            ]
        );
    }

    /// The load of a slot of the global offset table completes no address,
    /// and a lower part with no upper part names nothing.
    #[test]
    fn a_lower_part_of_a_slot_names_nothing() {
        let words = [
            (0x0, 0x0000_0517, R_RISCV_GOT_HI20, 1),
            (0x4, 0x0005_3503, R_RISCV_PCREL_LO12_I, 8), // ld a0, (a0)
            (0x8, 0x0005_b583, R_RISCV_PCREL_LO12_I, 9), // ld a1, (a1)
        ];
        let relocations = relocations_of(&words);
        let word = |offset: u64| {
            words.iter().find(|(at, ..)| *at == offset).map(|(_, word, ..)| u64::from(*word))
        };
        let found = RiscV::BITS64.data_references(&relocations, &word);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].part, Part::High);
    }

    /// Relocations as `object` reads them from an object file that holds
    /// `words`: the place, the code, the type and the symbol of each.
    fn relocations_of(
        words: &[(u64, u32, RelocationType, usize)],
    ) -> Vec<(u64, object::Relocation)> {
        use object::write::{Object, Relocation, StandardSection, Symbol, SymbolSection};
        use object::{
            Architecture, BinaryFormat, Endianness, Object as _, ObjectSection as _,
            RelocationFlags, SymbolFlags, SymbolKind, SymbolScope,
        };
        let mut object = Object::new(BinaryFormat::Elf, Architecture::Riscv64, Endianness::Little);
        let text = object.section_id(StandardSection::Text);
        let code: Vec<u8> = words.iter().flat_map(|(_, word, ..)| word.to_le_bytes()).collect();
        object.append_section_data(text, &code, 4);
        let last = words.iter().map(|(.., symbol)| *symbol).max().unwrap_or(0);
        let symbols: Vec<_> = (1..=last)
            .map(|index| {
                object.add_symbol(Symbol {
                    name: format!("s{index:02}").into_bytes(),
                    value: 0,
                    size: 0,
                    kind: SymbolKind::Data,
                    scope: SymbolScope::Dynamic,
                    weak: false,
                    section: SymbolSection::Undefined,
                    flags: SymbolFlags::None,
                })
            })
            .collect();
        for &(offset, _, r_type, symbol) in words {
            let relocation = Relocation {
                offset,
                symbol: symbols[symbol - 1],
                addend: 0,
                flags: RelocationFlags::Elf { r_type },
            };
            object.add_relocation(text, relocation).expect("the relocation must fit");
        }
        let bytes = object.write().expect("the object must write");
        let file = object::File::parse(bytes.as_slice()).expect("the object must parse");
        let text = file.section_by_name(".text").expect("the object holds code");
        text.relocations().collect()
    }

    #[test]
    fn an_offset_from_gp_gives_an_address_where_gp_is_known() {
        let reader = RiscV::BITS64;
        let (_, insns) = decode(reader, &[0x0101_b503]); // ld a0, 0x10(gp)
        let space = AddressSpace::from_ranges(core::iter::once(0x1000..0x20000));
        assert_eq!(reader.addresses_from_table(&insns, &space, Some(0x12800)), [Some(0x12810)]);
        assert_eq!(reader.addresses_from_table(&insns, &space, None), [None]);
        assert_eq!(reader.constant_kinds(&[], &insns, &space), [ConstantKind::Address]);

        let (start, _) = decode(reader, &[0x0001_1197, 0x8001_8193]); // the start of a program
        assert_eq!(reader.global_table(None, &[(0x1000, &start)], None), Some(0x11800));
        assert_eq!(reader.global_table(None, &[(0x1000, &[])], None), None);
    }
}
