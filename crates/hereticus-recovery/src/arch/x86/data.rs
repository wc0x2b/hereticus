//! Tell the long runs of data in a raw image from its code.
//!
//! Data decodes as x86 instructions too, as almost every byte opens one, and
//! `ret` is a single byte. A kernel holds more data than code: read as code,
//! the data of a Linux 6.1.175 image gave 20125 starts of functions.
//!
//! What tells the two apart is what compilers do not write: bytes that are no
//! instruction, port input and output, runs of zero bytes and instructions
//! that only old 16-bit code used. A page of code holds a few at most, and
//! many calls. A page of data holds hundreds, and few calls or none.

use super::{Insn, InsnKind, instruction};
use core::ops::Range;
use hereticus_il::arch::x86::X86;
use iced_x86::Mnemonic;

/// The bytes judged at once: a page, as a linker script aligns sections to.
const PAGE: usize = 0x1000;

/// More strange instructions than a page of code holds. Of 24000 pages of
/// code in nine kernels, 45 held more, and most of those held more calls too.
const STRANGE_IN_DATA: usize = 40;

/// The fewest pages that a run of data holds. A shorter one stays in the
/// scan, so that small images, where data and code share pages, read as
/// before.
const FEWEST_PAGES: usize = 16;

/// What a page of an image holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Data,
    /// Code, or too little evidence to say.
    MaybeCode,
}

/// The long runs of data in `code`, which loads at `base`, in order.
///
/// A run keeps clear of its first and its last page, where code can end or
/// begin.
pub(super) fn data_runs(arch: &X86, code: &[u8], base: u64) -> Vec<Range<u64>> {
    let pages: Vec<Page> = code.chunks(PAGE).map(|page| judge(arch, page)).collect();
    let mut first = 0;
    pages
        .chunk_by(|before, after| before == after)
        .filter_map(|run| {
            let start = first;
            first += run.len();
            let is_long_data = run[0] == Page::Data && run.len() >= FEWEST_PAGES;
            let address = |page: usize| base + (page * PAGE) as u64;
            is_long_data.then(|| address(start + 1)..address(start + run.len() - 1))
        })
        .collect()
}

fn judge(arch: &X86, page: &[u8]) -> Page {
    let (insns, _) = crate::arch::decode_all(arch, page, 0);
    let strange = insns.iter().filter(|insn| is_strange(insn)).count();
    // Hand-written code for a processor feature that the decoder does not
    // know holds strange bytes too, among calls.
    let calls = insns
        .iter()
        .filter(|insn| match insn.kind {
            InsnKind::Call { target: Some(_) } => true,
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Call { .. }
            | InsnKind::Return => false,
        })
        .count();
    match strange > STRANGE_IN_DATA && strange > 2 * calls {
        true => Page::Data,
        false => Page::MaybeCode,
    }
}

/// Whether `insn` is one that compiled code almost never holds.
fn is_strange(insn: &Insn) -> bool {
    use Mnemonic::*;
    let Some(inst) = instruction(insn) else { return true };
    let is_zeros = insn.bytes().iter().all(|&byte| byte == 0);
    insn.kind == InsnKind::Unknown
        || is_zeros
        || matches!(
            inst.mnemonic(),
            INVALID
                | Insb
                | Insw
                | Insd
                | Outsb
                | Outsw
                | Outsd
                | In
                | Out
                | Les
                | Lds
                | Aaa
                | Aas
                | Daa
                | Das
                | Arpl
                | Popa
                | Popad
                | Pusha
                | Pushad
                | Bound
                | Retf
                | Enter
                | Into
                | Salc
                | Xlatb
                | Loop
                | Loope
                | Loopne
                | Jcxz
                | Jecxz
                | Jrcxz
                | Lahf
                | Sahf
                | Cmc
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hereticus_il::arch::x86::X86;

    const BASE: u64 = 0xffff_ffff_8100_0000;

    /// Pages of a small function, repeated: a frame, a call and a return.
    fn code(pages: usize) -> Vec<u8> {
        let function = [
            0x55, //                         push rbp
            0x48, 0x89, 0xe5, //             mov rbp, rsp
            0xe8, 0x00, 0x01, 0x00, 0x00, // call +0x100
            0x5d, //                         pop rbp
            0xc3, //                         ret
            0x0f, 0x1f, 0x44, 0x00, 0x00, // nop
        ];
        function.repeat(pages * PAGE / function.len())
    }

    /// Pages of a table of pointers, each before a small number.
    fn table(pages: usize) -> Vec<u8> {
        (0..pages * PAGE / 16)
            .flat_map(|index| {
                let pointer = BASE + 0x40 * index as u64;
                [pointer.to_le_bytes(), (index as u64 % 7).to_le_bytes()].concat()
            })
            .collect()
    }

    #[test]
    fn a_long_table_between_code_is_data() {
        let image = [code(20), table(40), code(20)].concat();
        let page = |page: usize| BASE + (page * PAGE) as u64;
        assert_eq!(
            data_runs(&X86::BITS64, &image, BASE),
            core::iter::once(page(21)..page(59)).collect::<Vec<_>>()
        );
        assert_eq!(
            data_runs(&X86::BITS32, &image, BASE),
            core::iter::once(page(21)..page(59)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_short_table_stays_in_the_scan() {
        let image = [code(20), table(FEWEST_PAGES - 1), code(20)].concat();
        assert!(data_runs(&X86::BITS64, &image, BASE).is_empty());
    }

    #[test]
    fn code_is_no_data() {
        assert!(data_runs(&X86::BITS64, &code(64), BASE).is_empty());
        assert!(data_runs(&X86::BITS64, &[], BASE).is_empty());
    }

    #[test]
    fn any_bytes_give_runs_in_order_inside_the_image() {
        bolero::check!().with_type::<(Vec<u8>, u8)>().for_each(|(bytes, repeats)| {
            let image = bytes.repeat(1 + 64 * usize::from(*repeats));
            let runs = data_runs(&X86::BITS64, &image, BASE);
            let end = BASE + image.len() as u64;
            assert!(runs.iter().all(|run| BASE < run.start && run.start < run.end));
            assert!(runs.iter().all(|run| run.end <= end));
            assert!(runs.windows(2).all(|pair| pair[0].end < pair[1].start));
        });
    }
}
