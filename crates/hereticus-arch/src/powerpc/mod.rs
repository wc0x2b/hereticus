//! The rules the matching reads in PowerPC code, as which
//! instructions keep the frame and which constants are addresses. The rules
//! that find functions are in [`hereticus_recovery::arch::powerpc`].

use super::relocation::{DataReference, Part, RelocationType, Width, references_of};
use super::{Abi, Arch, CallingConvention, Insn, Memory, NamedReg};
use hereticus_il::arch::ByteOrder;
use hereticus_il::arch::Decoder as _;
use hereticus_il::arch::InsnKind;
use hereticus_il::arch::powerpc::{LINK, Opcode, PowerPc, decoded};
use hereticus_il::{Op, Operand, Reg};
use hereticus_memory::{AddressSpace, ConstantKind};
use hereticus_recovery::arch::Recovery as _;
use hereticus_recovery::arch::powerpc::{toc_from_global_entry, track, track_from};
use hereticus_recovery::dynamic::Dynamic;
use object::{Object as _, ObjectKind, ObjectSection as _, ObjectSymbol as _};

/// The TOC of 64-bit code, which its call stubs reach their slots from:
/// where the first ELFv2 global entry in `regions` of little-endian code
/// makes it, or else 0x8000 past `got`, the start of `.got`, as GNU `ld`
/// and LLD put it. An ELFv1 function makes no TOC of its own, so only
/// `.got`, or a descriptor the dynamic segment names, gives it there.
fn toc(arch: PowerPc, regions: &[(u64, &[u8])], got: Option<u64>) -> Option<u64> {
    /// How far past the start of `.got` the TOC lies.
    const TOC_BIAS: u64 = 0x8000;
    let global_entry = || match arch.data_order() {
        ByteOrder::Little => {
            regions.iter().find_map(|&(base, data)| toc_from_global_entry(arch, data, base))
        }
        ByteOrder::Big => None,
    };
    global_entry().or_else(|| got.map(|got| got + TOC_BIAS))
}

/// The TOC of ELFv1 64-bit code, from the second doubleword of the
/// descriptor that an exported function names, as GNU `ld` writes it.
fn descriptor_toc(dynamic: &Dynamic<'_>) -> Option<u64> {
    dynamic
        .exports()
        .iter()
        .find_map(|export| dynamic.field(export.address + 8).filter(|&toc| toc != 0))
}

/// The TOC of ELFv1 code in a raw image, which names no `.got` and no
/// export: the second doubleword of each descriptor of `.opd`. The table is
/// a run of descriptors that share one TOC and hold no environment, each
/// for code of the image. A run of `FEWEST_DESCRIPTORS` does not happen by
/// chance.
fn toc_of_descriptors(regions: &[(u64, &[u8])]) -> Option<u64> {
    const FEWEST_DESCRIPTORS: usize = 16;
    const DESCRIPTOR: usize = 24;
    let holds = |address: u64| {
        regions.iter().any(|&(base, data)| {
            address.checked_sub(base).is_some_and(|offset| offset < data.len() as u64)
        })
    };
    let toc_at = |bytes: &[u8]| {
        let (words, _) = bytes.get(..DESCRIPTOR)?.as_chunks::<8>();
        let &[entry, toc, environment] = words else { return None };
        let [entry, toc] = [entry, toc].map(u64::from_be_bytes);
        let is_descriptor =
            entry.is_multiple_of(4) && holds(entry) && toc != 0 && environment == [0; 8];
        is_descriptor.then_some(toc)
    };
    regions.iter().find_map(|&(base, data)| {
        let first = (base.next_multiple_of(8) - base) as usize;
        (first..data.len()).step_by(8).find_map(|start| {
            let toc = toc_at(&data[start..])?;
            (1..FEWEST_DESCRIPTORS)
                .all(|index| data.get(start + index * DESCRIPTOR..).and_then(toc_at) == Some(toc))
                .then_some(toc)
        })
    })
}

/// The section and the address of the code that an ELFv1 symbol `symbol`
/// names, where it names a descriptor.
///
/// 64-bit big-endian PowerPC names a function by its descriptor in `.opd`:
/// three doublewords that hold the address of its code, its TOC and its
/// environment. The symbol gives the size of the code. A linked file holds
/// the address in the first doubleword, and an object leaves it to a
/// relocation.
fn descriptor_entry_of(
    file: &object::File<'_>,
    symbol: &object::Symbol<'_, '_>,
) -> Option<(object::SectionIndex, u64)> {
    let opd = file.section_by_index(symbol.section_index()?).ok()?;
    if opd.name().ok()? != ".opd" {
        return None;
    }
    let offset = symbol.address().checked_sub(opd.address())?;
    if file.kind() == ObjectKind::Relocatable {
        let (_, relocation) = opd.relocations().find(|(at, _)| *at == offset)?;
        let (section, start) = match relocation.target() {
            object::RelocationTarget::Section(index) => {
                (index, file.section_by_index(index).ok()?.address())
            }
            object::RelocationTarget::Symbol(index) => {
                let target = file.symbol_by_index(index).ok()?;
                (target.section_index()?, target.address())
            }
            _ => return None,
        };
        return Some((section, start.wrapping_add_signed(relocation.addend())));
    }
    let at = usize::try_from(offset).ok()?;
    let entry = u64::from_be_bytes(opd.data().ok()?.get(at..at + 8)?.try_into().ok()?);
    let section = file.sections().find(|section| {
        section.kind() == object::SectionKind::Text
            && (section.address()..section.address() + section.size()).contains(&entry)
    })?;
    Some((section.index(), entry))
}

/// What a relocation of 32-bit PowerPC code names of the address of data.
fn part_of_32(r_type: RelocationType) -> Option<Part> {
    use object::elf::*;
    Some(match r_type {
        R_PPC_ADDR32 => Part::Word(Width::Four),
        R_PPC_ADDR16_HA | R_PPC_ADDR16_HI => Part::High,
        R_PPC_ADDR16_LO => Part::Low,
        _ => return None,
    })
}

/// What a relocation of 64-bit PowerPC code names of the address of data.
fn part_of_64(r_type: RelocationType) -> Option<Part> {
    use object::elf::*;
    Some(match r_type {
        R_PPC64_ADDR64 => Part::Word(Width::Eight),
        R_PPC64_ADDR16_HA | R_PPC64_ADDR16_HI => Part::High,
        R_PPC64_ADDR16_LO | R_PPC64_ADDR16_LO_DS => Part::Low,
        _ => return None,
    })
}

impl Arch for PowerPc {
    fn data_references(
        &self,
        relocations: &[(u64, object::Relocation)],
        word: &dyn Fn(u64) -> Option<u64>,
    ) -> Vec<DataReference> {
        match self.pointer_width() {
            8 => references_of(relocations, word, part_of_64),
            _ => references_of(relocations, word, part_of_32),
        }
    }

    fn address_relocations(&self) -> Option<[RelocationType; 2]> {
        use object::elf::{R_PPC_ADDR32, R_PPC_RELATIVE, R_PPC64_ADDR64, R_PPC64_RELATIVE};
        match self.pointer_width() {
            8 => Some([R_PPC64_ADDR64, R_PPC64_RELATIVE]),
            _ => Some([R_PPC_ADDR32, R_PPC_RELATIVE]),
        }
    }

    fn descriptor_entry(
        &self,
        file: &object::File<'_>,
        symbol: &object::Symbol<'_, '_>,
    ) -> Option<(object::SectionIndex, u64)> {
        match (self.pointer_width(), self.data_order()) {
            (8, ByteOrder::Big) => descriptor_entry_of(file, symbol),
            _ => None,
        }
    }

    /// 32-bit PIC code holds the global offset table in `r30`, as
    /// `DT_PPC_GOT` gives it: `DT_PLTGOT` there gives the table of the PLT.
    /// 64-bit code reaches its slots from the TOC.
    fn global_table(
        &self,
        dynamic: Option<&Dynamic<'_>>,
        regions: &[(u64, &[u8])],
        got: Option<u64>,
    ) -> Option<u64> {
        /// `DT_PPC_GOT`, the first tag of the processor range.
        const DT_PPC_GOT: u64 = 0x7000_0000;
        match self.pointer_width() {
            8 => {
                toc(*self, regions, got).or_else(|| descriptor_toc(dynamic?)).or_else(|| match self
                    .data_order()
                {
                    ByteOrder::Big => toc_of_descriptors(regions),
                    ByteOrder::Little => None,
                })
            }
            _ => dynamic?.value(DT_PPC_GOT),
        }
    }

    /// Making and freeing the frame, a load or a store of a frame slot, and
    /// the moves of the link register that save and restore it:
    ///
    /// ```text
    /// mflr r0                 lwz  r0, 0x24(r1)
    /// stwu r1, -0x20(r1)      mtlr r0
    /// stw  r0, 0x24(r1)       addi r1, r1, 0x20
    /// stmw r29, 0x14(r1)      blr
    /// ```
    fn is_frame_management(&self, insn: &Insn) -> bool {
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
            // `stwux r1, r1, r0` moves the stack pointer by a register.
            Op::Load | Op::Store => reaches_frame || lifted.writes.contains(Reg::Stack),
            // `mflr r0` and `mtlr r0`, and `mr r31, r1`, which makes a frame
            // pointer at `-O0`.
            Op::Move => {
                lifted.reads.contains(LINK)
                    || lifted.writes.contains(LINK)
                    || lifted.reads == [Reg::Stack].into_iter().collect()
            }
            // `addi r1, r1, N`, which frees the frame.
            Op::Add => lifted.writes.contains(Reg::Stack),
            Op::Address
            | Op::Subtract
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

    /// A jump over `nop`s to the word after them, which GCC puts in to align
    /// a loop, as `b $+0x18` and five `nop`s. It does nothing: the code
    /// runs on where it would run without it.
    fn idiom_length(&self, body: &[Insn]) -> usize {
        let Some((jump, rest)) = body.split_first() else { return 0 };
        let InsnKind::Jump { target: Some(target) } = jump.kind else { return 0 };
        let padding = rest.iter().take_while(|insn| self.is_padding(insn)).count();
        let lands =
            rest.get(padding).map_or(jump.address + 4 * (padding as u64 + 1), |insn| insn.address);
        match padding > 0
            && target == lands
            && decoded(jump).is_some_and(|decoded| decoded.opcode == Opcode::B)
        {
            true => 1 + padding,
            false => 0,
        }
    }

    /// The parts of an address that `lis` and `addi` join, and every offset
    /// from the program counter that PIC code reads: see [`track`].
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
        memory: &Memory<'_>,
    ) -> Vec<Option<u64>> {
        track(*self, body, space, Some(memory)).formed
    }

    fn addresses_from_table(
        &self,
        body: &[Insn],
        space: &AddressSpace,
        table: Option<u64>,
    ) -> Vec<Option<u64>> {
        match self.pointer_width() {
            8 if table.is_some() => track_from(*self, body, space, None, table).joins,
            _ => vec![None; body.len()],
        }
    }

    /// The System V and ELFv2 ABIs: `r3` to `r10`, and `r3`.
    fn calling_convention(&self, _abi: Abi) -> Option<CallingConvention> {
        const SYSTEM_V: CallingConvention = CallingConvention {
            arguments: &[
                NamedReg::new(Reg::General(3), "r3"),
                NamedReg::new(Reg::General(4), "r4"),
                NamedReg::new(Reg::General(5), "r5"),
                NamedReg::new(Reg::General(6), "r6"),
                NamedReg::new(Reg::General(7), "r7"),
                NamedReg::new(Reg::General(8), "r8"),
                NamedReg::new(Reg::General(9), "r9"),
                NamedReg::new(Reg::General(10), "r10"),
            ],
            result: NamedReg::new(Reg::General(3), "r3"),
            result_high: Reg::General(4),
            stack: Reg::Stack,
            preserved: &[14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31],
            stack_arguments: None,
            link: Some(LINK),
        };
        Some(SYSTEM_V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn one(word: u32) -> Insn {
        PowerPc::BIG.decode(&word.to_be_bytes(), 0, 0x1000).expect("4 bytes always decode")
    }

    /// ELFv2 code makes its TOC at its first global entry, and ELFv1 code
    /// keeps it 0x8000 past the start of `.got`.
    #[test]
    fn the_toc_comes_from_a_global_entry_or_the_got() {
        let entry: Vec<u8> = [0x4e80_0020_u32, 0x3c4c_0002, 0x3842_2d28, 0x7c08_02a6]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let regions = [(0x2_1c9c, entry.as_slice())];
        assert_eq!(toc(PowerPc::LITTLE64, &regions, Some(0x1000)), Some(0x4_49c8));
        assert_eq!(toc(PowerPc::BIG64, &regions, Some(0x1000)), Some(0x9000));
        assert_eq!(toc(PowerPc::BIG64, &regions, None), None);
        assert_eq!(PowerPc::BIG64.global_table(None, &regions, Some(0x1000)), Some(0x9000));
        assert_eq!(PowerPc::BIG.global_table(None, &regions, Some(0x1000)), None, "no DT_PPC_GOT");
    }

    /// A run of descriptors gives the TOC of a raw image. One descriptor
    /// with another TOC ends the run, and little-endian code has none.
    #[test]
    fn the_toc_of_a_raw_image_comes_from_its_descriptors() {
        const BASE: u64 = 0xc000_0000_0000_0000;
        let image = |tocs: &[u64]| -> Vec<u8> {
            tocs.iter()
                .enumerate()
                .flat_map(|(index, &toc)| [BASE + 4 * index as u64, toc, 0])
                .flat_map(u64::to_be_bytes)
                .collect()
        };
        let toc_of = |arch: PowerPc, tocs: &[u64]| {
            arch.global_table(None, &[(BASE, image(tocs).as_slice())], None)
        };
        assert_eq!(toc_of(PowerPc::BIG64, &[BASE + 0x8000; 16]), Some(BASE + 0x8000));
        assert_eq!(toc_of(PowerPc::BIG64, &[BASE + 0x8000; 15]), None);
        let mut tocs = [BASE + 0x8000; 16];
        tocs[8] = BASE;
        assert_eq!(toc_of(PowerPc::BIG64, &tocs), None);
        assert_eq!(toc_of(PowerPc::LITTLE64, &[BASE + 0x8000; 16]), None);
    }

    #[rstest]
    #[case::mflr(0x7c08_02a6, true)]
    #[case::mtlr(0x7c08_03a6, true)]
    #[case::stwu(0x9421_fff0, true)]
    #[case::stwux(0x7c21_016e, true)]
    #[case::save(0x9001_0024, true)]
    #[case::restore(0x8001_0024, true)]
    #[case::stmw(0xbfa1_0014, true)]
    #[case::free(0x3821_0020, true)]
    #[case::frame_pointer(0x7c3f_0b78, true)]
    #[case::load(0x8063_0004, false)]
    #[case::add(0x7c63_2214, false)]
    #[case::mtctr(0x7c69_03a6, false)]
    #[case::li(0x3860_0005, false)]
    fn frame_management_keeps_the_stack(#[case] word: u32, #[case] frame: bool) {
        assert_eq!(PowerPc::BIG.is_frame_management(&one(word)), frame);
    }

    #[test]
    fn the_64_bit_frame_is_kept_as_the_32_bit_one() {
        let one =
            |word: u32| PowerPc::LITTLE64.decode(&word.to_le_bytes(), 0, 0x1000).expect("decodes");
        for word in [0xf821_ffd1, 0xfbc1_fff0, 0xebc1_fff0, 0xf801_0010, 0x3821_0030] {
            assert!(PowerPc::LITTLE64.is_frame_management(&one(word)), "{word:#010x}");
        }
        assert!(!PowerPc::LITTLE64.is_frame_management(&one(0xe863_0008)));
    }

    #[test]
    fn a_jump_over_nops_is_an_idiom() {
        let code: Vec<u8> = [0x4800_000c_u32, 0x6000_0000, 0x6000_0000, 0x3860_0001]
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect();
        let (insns, _) = hereticus_recovery::arch::decode_all(&PowerPc::BIG, &code, 0x1000);
        assert_eq!(PowerPc::BIG.idiom_length(&insns), 3);
        // A jump past the work after the `nop`s is work.
        let far: Vec<u8> = [0x4800_0010_u32, 0x6000_0000, 0x6000_0000, 0x3860_0001]
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect();
        let (insns, _) = hereticus_recovery::arch::decode_all(&PowerPc::BIG, &far, 0x1000);
        assert_eq!(PowerPc::BIG.idiom_length(&insns), 0);
        assert_eq!(PowerPc::BIG.idiom_length(&insns[1..]), 0, "no jump");
    }

    #[test]
    fn the_frame_register_is_the_stack() {
        assert!(PowerPc::BIG.is_frame_register(Reg::Stack));
        assert!(!PowerPc::BIG.is_frame_register(Reg::General(31)));
    }
}
