//! The code of one binary from any address on, shown in a view.

use core::fmt;
use core::ops::Range;

use hereticus_arch::{Arch, CodeSet};
use hereticus_il::arch::{Insn, InsnKind};
use hereticus_image::{Binary, Function, Isa};
use hereticus_recovery::arch::decode_all;

use super::lines::{View, context_of, decode_shown};

/// The most bytes read in search of a return, where no function holds the
/// address. Data can hold no return, and a raw image can go on for
/// megabytes.
const MOST_BYTES_TO_A_RETURN: usize = 1024;

/// Where an excerpt starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// At any address. On ARM and MIPS, bit 0 asks for [`CodeSet::Compact`],
    /// as it does in a pointer to a function.
    Address(u64),
    /// At the start of the function of this index.
    Function(usize),
}

/// How far an excerpt goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extent {
    /// To the end of the function that holds the start. Where none does, to
    /// the first return, the next function or
    /// 1024 bytes, whichever is first.
    ToEnd,
    /// This many bytes. An instruction that the last byte cuts is left out.
    Bytes(u64),
}

/// A run of code, as a view shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Excerpt {
    /// The instruction set the code was read in.
    pub isa: Isa,
    /// The addresses of the instructions that were read.
    pub range: Range<u64>,
    /// The index of the function that holds the start.
    pub function: Option<usize>,
    pub lines: Vec<ExcerptLine>,
}

/// One line of an [`Excerpt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcerptLine {
    /// The address of the instruction the line shows.
    pub address: u64,
    /// How deep in the jumps of the code the line is, as
    /// [`LinePlace::depth`](super::LinePlace::depth).
    pub depth: usize,
    pub text: String,
}

/// Why there is nothing to show at an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExcerptError {
    /// The binary loads no bytes there.
    NotLoaded(u64),
    /// The binary is an unlinked object, where each section starts at zero,
    /// and these functions all hold the address.
    Ambiguous { address: u64, functions: Vec<usize> },
    /// The bytes there hold no whole instruction.
    NoInstruction(u64),
}

impl fmt::Display for ExcerptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLoaded(address) => write!(f, "the binary holds no code at {address:#x}"),
            Self::Ambiguous { address, functions } => write!(
                f,
                "{} functions of this unlinked object hold {address:#x}, one for each section",
                functions.len()
            ),
            Self::NoInstruction(address) => {
                write!(f, "the bytes at {address:#x} hold no whole instruction")
            }
        }
    }
}

impl core::error::Error for ExcerptError {}

/// The code of `binary` from `start` on, as `view` shows it.
///
/// Where a function holds all of it, the whole function is lifted and the
/// lines asked for are kept. The high IL then still knows what the code
/// before them left in each register. Other code is read as a function that
/// starts at `start`, so its high IL can show a register as an argument
/// that an instruction before `start` set.
///
/// Without `set`, code that no function holds is read in the instruction
/// set of the function before it.
pub fn excerpt(
    view: View,
    binary: &Binary,
    start: Start,
    extent: Extent,
    set: Option<CodeSet>,
) -> Result<Excerpt, ExcerptError> {
    let (address, marked) = match start {
        Start::Address(address) => without_mark(binary.isa, address),
        Start::Function(index) => (binary.functions[index].address, None),
    };
    let holder = match start {
        Start::Address(_) => holder_of(binary, address)?,
        Start::Function(index) => Some(index),
    };
    let isa = isa_at(binary, holder, address, set.or(marked));

    let in_function =
        holder.and_then(|index| part_of_function(view, binary, index, isa, address, extent));
    if let Some((range, lines)) = in_function {
        return Ok(Excerpt { isa, range, function: holder, lines });
    }

    let code = code_from(binary, holder, isa.arch(), address, extent)
        .ok_or(ExcerptError::NotLoaded(address))?;
    let function = Function { name: String::new(), address, code: code.to_vec() };
    let insns = decode_shown(isa.arch(), &function, Some(binary));
    let end = insns.last().map(end_of).ok_or(ExcerptError::NoInstruction(address))?;
    let lines = lines_of(view, binary, isa.arch(), &function, &insns);
    Ok(Excerpt { isa, range: address..end, function: holder, lines })
}

/// `address` without the bit that marks the compact set, and the set that
/// the bit asks for. A core with one set gives bit 0 no such meaning.
fn without_mark(isa: Isa, address: u64) -> (u64, Option<CodeSet>) {
    match isa.other_set() {
        Some(_) if address & 1 == 1 => (address & !1, Some(CodeSet::Compact)),
        _ => (address, None),
    }
}

/// The function that holds `address`: the last to start, where some overlap.
fn holder_of(binary: &Binary, address: u64) -> Result<Option<usize>, ExcerptError> {
    let holds = |function: &Function| {
        address.checked_sub(function.address).is_some_and(|at| at < function.code.len() as u64)
    };
    let functions = &binary.functions;
    let holders: Vec<usize> =
        (0..functions.len()).filter(|&index| holds(&functions[index])).collect();
    // Two names of one function hold the same code, and either will do.
    let is_alias = |&index: &usize| {
        let (one, first) = (&functions[index], &functions[holders[0]]);
        (one.address, &one.code) == (first.address, &first.code)
    };
    let is_unlinked = binary.links.regions().is_empty();
    if is_unlinked && !holders.iter().all(is_alias) {
        return Err(ExcerptError::Ambiguous { address, functions: holders });
    }
    Ok(holders.into_iter().max_by_key(|&index| functions[index].address))
}

/// The instruction set to read `address` in.
fn isa_at(binary: &Binary, holder: Option<usize>, address: u64, set: Option<CodeSet>) -> Isa {
    if let Some(set) = set {
        return binary.isa.in_set(set);
    }
    let before = || {
        binary
            .functions
            .iter()
            .filter(|function| function.address <= address)
            .max_by_key(|function| function.address)
    };
    holder
        .map(|index| &binary.functions[index])
        .or_else(before)
        .map_or(binary.isa, |function| binary.isa_of(function))
}

/// The lines of the function `index` that `extent` covers from `address`,
/// and their range, or `None` where the function does not read so: it is in
/// another set than `isa`, it ends before `extent` does, or none of its
/// instructions starts at `address`.
fn part_of_function(
    view: View,
    binary: &Binary,
    index: usize,
    isa: Isa,
    address: u64,
    extent: Extent,
) -> Option<(Range<u64>, Vec<ExcerptLine>)> {
    let function = &binary.functions[index];
    let function_end = function.address + function.code.len() as u64;
    let asked_end = match extent {
        Extent::ToEnd => function_end,
        Extent::Bytes(length) => address.saturating_add(length),
    };
    if isa != binary.isa_of(function) || asked_end > function_end {
        return None;
    }
    let insns = decode_shown(isa.arch(), function, Some(binary));
    let first = insns.binary_search_by_key(&address, |insn| insn.address).ok()?;
    let end = insns[first..].iter().map(end_of).take_while(|&end| end <= asked_end).last()?;
    let range = address..end;
    let mut lines = lines_of(view, binary, isa.arch(), function, &insns);
    lines.retain(|line| range.contains(&line.address));
    Some((range, lines))
}

/// The bytes that `extent` covers from `address`, or `None` where the
/// binary holds none there.
fn code_from<'b>(
    binary: &'b Binary,
    holder: Option<usize>,
    arch: &dyn Arch,
    address: u64,
    extent: Extent,
) -> Option<&'b [u8]> {
    // An unlinked object loads nothing, but its functions hold their code.
    let held = holder.and_then(|index| {
        let function = &binary.functions[index];
        function.code.get(usize::try_from(address.checked_sub(function.address)?).ok()?..)
    });
    let loaded = binary.links.bytes_at(address).or(held)?;
    let first_bytes = |length: u64| {
        &loaded[..usize::try_from(length).map_or(loaded.len(), |length| length.min(loaded.len()))]
    };
    Some(match (extent, held) {
        (Extent::Bytes(length), _) => first_bytes(length),
        (Extent::ToEnd, Some(held)) => first_bytes(held.len() as u64),
        (Extent::ToEnd, None) => {
            let next = binary
                .functions
                .iter()
                .map(|function| function.address)
                .filter(|&start| start > address)
                .min();
            let to_next = next.map_or(u64::MAX, |next| next - address);
            through_first_return(
                arch,
                first_bytes(to_next.min(MOST_BYTES_TO_A_RETURN as u64)),
                address,
            )
        }
    })
}

/// `code` up to its first return, with the delay slots of the return, or all
/// of `code` where it holds none.
fn through_first_return<'c>(arch: &dyn Arch, code: &'c [u8], address: u64) -> &'c [u8] {
    let insns = decode_all(arch, code, address).0;
    let Some(at) = insns.iter().position(|insn| insn.kind == InsnKind::Return) else {
        return code;
    };
    let last = (at + arch.delay_slots(&insns[at])).min(insns.len() - 1);
    &code[..(end_of(&insns[last]) - address) as usize]
}

/// Each line that `view` shows of `insns`, the instructions of `function`.
fn lines_of(
    view: View,
    binary: &Binary,
    arch: &dyn Arch,
    function: &Function,
    insns: &[Insn],
) -> Vec<ExcerptLine> {
    let statements = match view {
        View::Assembly => {
            return insns
                .iter()
                .map(|insn| ExcerptLine { address: insn.address, depth: 0, text: insn.to_string() })
                .collect();
        }
        View::Il => hereticus_view::il_statements_in(
            arch,
            &function.code,
            insns,
            Some(context_of(binary, None)),
        ),
        View::Hil => hereticus_view::hil_statements_in(
            arch,
            &function.code,
            insns,
            Some(context_of(binary, None)),
        ),
    };
    let addresses: Vec<u64> = statements.iter().map(|statement| statement.address).collect();
    let depths = hereticus_view::line_depths_at(arch, insns, &addresses);
    statements
        .into_iter()
        .zip(depths)
        .map(|(statement, depth)| ExcerptLine {
            address: statement.address,
            depth,
            text: statement.text,
        })
        .collect()
}

/// The address after the last byte of `insn`.
fn end_of(insn: &Insn) -> u64 {
    insn.address + insn.bytes().len() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1000;
    const ADD: u32 = 0x1100_4020; // add w0, w1, #0x10
    const MOV_X1_X0: u32 = 0xaa00_03e1;
    const RET: u32 = 0xd65f_03c0;

    fn bytes_of(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    fn aarch64(words: &[u32]) -> Binary {
        Binary::parse_raw(&bytes_of(words), BASE, Isa::Aarch64).expect("the code reads")
    }

    /// A binary whose only function is the first `held` words.
    fn holding(words: &[u32], held: usize) -> Binary {
        let mut binary = aarch64(words);
        let code = bytes_of(&words[..held]);
        binary.functions = vec![Function { name: "held".to_string(), address: BASE, code }];
        binary
    }

    fn at(binary: &Binary, address: u64, extent: Extent) -> Result<Excerpt, ExcerptError> {
        excerpt(View::Assembly, binary, Start::Address(address), extent, None)
    }

    fn addresses(excerpt: &Excerpt) -> Vec<u64> {
        excerpt.lines.iter().map(|line| line.address).collect()
    }

    #[test]
    fn an_address_in_a_function_shows_the_rest_of_it() {
        let binary = holding(&[ADD, MOV_X1_X0, RET, ADD, RET], 3);
        let found = at(&binary, BASE + 4, Extent::ToEnd).expect("code");
        assert_eq!(found.function, Some(0));
        assert_eq!(found.range, BASE + 4..BASE + 12);
        assert_eq!(addresses(&found), [BASE + 4, BASE + 8]);
    }

    #[test]
    fn an_address_in_no_function_shows_code_to_the_first_return() {
        let binary = holding(&[ADD, RET, ADD, MOV_X1_X0, RET, ADD], 2);
        let found = at(&binary, BASE + 8, Extent::ToEnd).expect("code");
        assert_eq!(found.function, None);
        assert_eq!(found.range, BASE + 8..BASE + 20);
    }

    #[test]
    fn code_with_no_return_stops_at_the_next_function() {
        let mut binary = holding(&[ADD, RET, ADD, ADD, ADD, RET], 2);
        let code = bytes_of(&[ADD, RET]);
        binary.functions.push(Function { name: "next".to_string(), address: BASE + 16, code });
        let found = at(&binary, BASE + 8, Extent::ToEnd).expect("code");
        assert_eq!(found.range, BASE + 8..BASE + 16);
    }

    #[test]
    fn code_with_no_return_and_no_function_after_it_stops_at_the_limit() {
        let words = [&[ADD, RET][..], &[ADD; 600]].concat();
        let found = at(&holding(&words, 2), BASE + 8, Extent::ToEnd).expect("code");
        assert_eq!(found.range, BASE + 8..BASE + 8 + MOST_BYTES_TO_A_RETURN as u64);
    }

    #[test]
    fn a_return_of_mips_keeps_its_delay_slot() {
        // jr $ra; addiu $sp, $sp, 0x10; nop
        let code = bytes_of(&[0x03e0_0008, 0x27bd_0010, 0]);
        assert_eq!(through_first_return(Isa::Mips32.arch(), &code, BASE).len(), 8);
    }

    #[test]
    fn a_length_can_go_past_the_end_of_the_function() {
        let binary = holding(&[ADD, RET, ADD, MOV_X1_X0, RET], 2);
        let found = at(&binary, BASE + 4, Extent::Bytes(8)).expect("code");
        assert_eq!(addresses(&found), [BASE + 4, BASE + 8]);
    }

    #[test]
    fn an_instruction_that_the_length_cuts_is_left_out() {
        let binary = holding(&[ADD, MOV_X1_X0, RET], 3);
        assert_eq!(at(&binary, BASE, Extent::Bytes(7)).expect("code").range, BASE..BASE + 4);
        assert_eq!(
            at(&binary, BASE, Extent::Bytes(3)),
            Err(ExcerptError::NoInstruction(BASE)),
            "no whole instruction"
        );
    }

    #[test]
    fn an_address_outside_the_binary_is_an_error() {
        let binary = aarch64(&[ADD, RET]);
        for address in [0, BASE - 4, BASE + 8, u64::MAX] {
            assert_eq!(
                at(&binary, address, Extent::ToEnd),
                Err(ExcerptError::NotLoaded(address)),
                "{address:#x}"
            );
        }
    }

    /// `x1` holds the first argument after the `mov`, and a view of the
    /// `add` alone must not call it the second.
    #[test]
    fn the_high_il_inside_a_function_keeps_what_the_code_before_it_set() {
        let binary = holding(&[MOV_X1_X0, ADD, RET], 3);
        let whole = excerpt(View::Hil, &binary, Start::Function(0), Extent::ToEnd, None);
        let part = excerpt(View::Hil, &binary, Start::Address(BASE + 4), Extent::ToEnd, None);
        let (whole, part) = (whole.expect("code"), part.expect("code"));
        assert!(whole.lines.ends_with(&part.lines), "{whole:?} {part:?}");
        assert!(part.lines.iter().all(|line| !line.text.contains("arg2")), "{part:?}");
    }

    /// `movs r0, #1; bx lr` in T32, which A32 reads as one other word.
    #[test]
    fn bit_0_and_the_set_choose_the_instruction_set() {
        let code = [0x01, 0x20, 0x70, 0x47, 0x1e, 0xff, 0x2f, 0xe1];
        let binary = Binary::parse_raw(&code, BASE, Isa::Arm32).expect("the code reads");
        let marked = at(&binary, BASE + 1, Extent::Bytes(4)).expect("code");
        assert_eq!((marked.isa, addresses(&marked)), (Isa::Thumb2, vec![BASE, BASE + 2]));

        let start = Start::Address(BASE);
        let read = |set| excerpt(View::Assembly, &binary, start, Extent::Bytes(4), set);
        assert_eq!(read(Some(CodeSet::Compact)).as_ref(), Ok(&marked));
        assert_eq!(read(Some(CodeSet::Full)).expect("code").isa, Isa::Arm32);
    }

    #[test]
    fn code_after_a_function_is_read_in_the_set_of_that_function() {
        let mut binary = holding(&[ADD, RET, ADD, RET], 2);
        binary.isa = Isa::Arm32;
        binary.other_set.insert(BASE);
        assert_eq!(isa_at(&binary, None, BASE + 8, None), Isa::Thumb2);
        assert_eq!(isa_at(&binary, None, BASE - 4, None), Isa::Arm32, "no function before it");
    }

    #[test]
    fn sections_that_share_an_address_are_ambiguous() {
        let mut binary = holding(&[ADD, RET], 2);
        binary.links = hereticus_image::Links::default();
        binary.functions.push(binary.functions[0].clone());
        assert!(at(&binary, BASE, Extent::ToEnd).is_ok(), "an alias is the same code");

        binary.functions[1].code = bytes_of(&[MOV_X1_X0, RET]);
        assert_eq!(
            at(&binary, BASE, Extent::ToEnd),
            Err(ExcerptError::Ambiguous { address: BASE, functions: vec![0, 1] })
        );
        let second =
            excerpt(View::Assembly, &binary, Start::Function(1), Extent::ToEnd, None).unwrap();
        assert_eq!(
            second.lines[0].text,
            decode_all(Isa::Aarch64.arch(), &binary.functions[1].code, BASE).0[0].to_string()
        );
    }

    /// Any bytes at any address give lines in order inside the range, or an
    /// error, and never a panic.
    #[test]
    fn any_excerpt_keeps_to_its_range() {
        const ISAS: [Isa; 5] = [Isa::Aarch64, Isa::Arm32, Isa::Thumb2, Isa::Mips32Be, Isa::X86_64];
        const VIEWS: [View; 3] = [View::Assembly, View::Il, View::Hil];
        bolero::check!().with_type::<(Vec<u8>, u8, u8, u8, Option<u8>)>().for_each(
            |(code, isa, view, offset, length)| {
                let isa = ISAS[usize::from(*isa) % ISAS.len()];
                let Ok(binary) = Binary::parse_raw(code, BASE, isa) else { return };
                let extent = length.map_or(Extent::ToEnd, |length| Extent::Bytes(length.into()));
                let start = Start::Address(BASE + u64::from(*offset));
                let view = VIEWS[usize::from(*view) % VIEWS.len()];
                let Ok(found) = excerpt(view, &binary, start, extent, None) else { return };
                assert!(!found.range.is_empty());
                assert!(found.range.end <= BASE + code.len() as u64);
                assert!(addresses(&found).iter().all(|address| found.range.contains(address)));
                if let Extent::Bytes(length) = extent {
                    assert!(found.range.end - found.range.start <= length);
                }
            },
        );
    }
}
