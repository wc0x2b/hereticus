//! Show code as the IL reads it, one statement per instruction, with how
//! deep in the jumps of its function each line sits.
//!
//! The statements of the IL and the high IL come from `hereticus-hil`,
//! which this crate re-exports, so that the crates that show them call
//! the same paths as before.
//!
//! # Example
//!
//! Find how deep each line of the IL sits in the jumps of its function:
//!
//! ```
//! use hereticus_il::arch::aarch64::Aarch64;
//! use hereticus_recovery::arch::decode_all;
//! use hereticus_view::il_line_depths;
//!
//! // cbz w0, $+0x8; add w0, w1, #0x10; ret
//! let code: Vec<u8> = [0x3400_0040_u32, 0x1100_4020, 0xd65f_03c0]
//!     .iter()
//!     .flat_map(|word| word.to_le_bytes())
//!     .collect();
//! let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
//! assert_eq!(il_line_depths(&Aarch64, &insns), [0, 1, 0]);
//! ```

mod depth;

pub use hereticus_hil::{
    Context, PairedLabels, Statement, call_facts, formed_addresses_in, hil_statements_in,
    hil_trees_in, il_lines, il_lines_in, il_statements_in, il_trees_in, meaning, shows_a_line,
};

use hereticus_arch::Arch;
use hereticus_il::arch::Insn;

/// The address of each line of [`il_statements_in`], which needs only the
/// instructions.
pub fn il_line_addresses(arch: &dyn Arch, insns: &[Insn]) -> Vec<u64> {
    insns
        .iter()
        .zip(shows_a_line(arch, insns))
        .filter(|(_, shows)| *shows)
        .map(|(insn, _)| insn.address)
        .collect()
}

/// How deep in the jumps of its function each line of
/// [`il_statements_in`] sits, so that a view can indent the line.
///
/// A jump forward puts the lines it steps over one level deeper, as the
/// body of an `if` is, up to the first line that another path comes into.
/// A jump back puts the lines from its target up to it one level deeper, as
/// the body of a loop is, where the target leads to the jump again. Jumps
/// that cross, as to the cases of a `switch`, add their levels too, but
/// then the depth shows no structure of the source. A jump through a
/// register, or out of the function, adds no level.
pub fn il_line_depths(arch: &dyn Arch, insns: &[Insn]) -> Vec<usize> {
    depth::nesting_depths(insns, |insn| arch.delay_slots(insn))
        .into_iter()
        .zip(shows_a_line(arch, insns))
        .filter(|(_, shows)| *shows)
        .map(|(depth, _)| depth)
        .collect()
}

/// How deep in the jumps of its function the line at each of `addresses`
/// sits, as [`il_line_depths`] gives it for each line of the IL view.
/// Each address is the address of an instruction of `insns`.
pub fn line_depths_at(arch: &dyn Arch, insns: &[Insn], addresses: &[u64]) -> Vec<usize> {
    let depths = depth::nesting_depths(insns, |insn| arch.delay_slots(insn));
    addresses
        .iter()
        .map(|&address| {
            insns
                .binary_search_by_key(&address, |insn| insn.address)
                .map_or(0, |index| depths[index])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hereticus_il::arch::InsnKind;
    use hereticus_il::arch::aarch64::Aarch64;
    use hereticus_recovery::arch::decode_all;
    use std::collections::HashSet;

    fn lines(words: &[u32]) -> Vec<String> {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
        il_lines(&Aarch64, &code, &insns)
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("a hex byte"))
            .collect()
    }

    fn at_depths<const N: usize>(lines: [(usize, &str); N]) -> Vec<(usize, String)> {
        lines.into_iter().map(|(depth, text)| (depth, text.to_string())).collect()
    }

    /// The high IL of `code`, which `context` names the addresses of.
    fn high_in(arch: &dyn Arch, code: &[u8], context: Option<Context<'_>>) -> Vec<String> {
        let (insns, _) = decode_all(arch, code, 0x1000);
        hil_statements_in(arch, code, &insns, context).into_iter().map(|line| line.text).collect()
    }

    #[test]
    fn the_making_of_the_global_pointer_reads_as_one_line() {
        use hereticus_il::arch::mips::Mips32;
        let words: [u32; 5] = [
            0x3c1c_0002, // lui gp, 0x2
            0x279c_59ec, // addiu gp, gp, 0x59ec
            0x27bd_ffc8, // addiu sp, sp, -0x38
            0x0399_e021, // addu gp, gp, t9
            0x0000_0000, // nop, which shows no line
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0x1000);
        let statements = il_statements_in(&Mips32::BIG, &code, &insns, None);
        let shown: Vec<(u64, &str)> =
            statements.iter().map(|line| (line.address, line.text.as_str())).collect();
        assert_eq!(shown, [(0x1008, "sp = sp - 0x38"), (0x100c, "gp = _gp")]);
        assert_eq!(il_line_addresses(&Mips32::BIG, &insns), [0x1008, 0x100c]);
        assert_eq!(high_in(&Mips32::BIG, &code, None), ["gp = _gp"], "the frame shows no line");
    }

    #[test]
    fn any_code_shows_without_a_panic() {
        use hereticus_il::arch::{arm32::Arm32, mips::Mips32, mips16::Mips16, thumb::Thumb2};
        bolero::check!().with_type::<Vec<u8>>().for_each(|code| {
            let arches: [&dyn Arch; 6] =
                [&Aarch64, &Arm32, &Thumb2, &Mips32::BIG, &Mips16::LITTLE, &Mips16::BIG];
            for arch in arches {
                let (insns, _) = decode_all(arch, code, 0x1000);
                let statements = il_statements_in(arch, code, &insns, None);
                let addresses: Vec<u64> = statements.iter().map(|line| line.address).collect();
                assert_eq!(il_line_addresses(arch, &insns), addresses);
                assert_eq!(il_line_depths(arch, &insns).len(), addresses.len());
                assert!(addresses.is_sorted_by(|earlier, later| earlier < later));
            }
        });
    }

    /// The high IL of any code shows each line for an instruction the IL
    /// shows too, at most one each, and no more lines than the IL.
    #[test]
    fn any_code_shows_as_high_il_without_a_panic() {
        use hereticus_il::arch::powerpc::PowerPc;
        use hereticus_il::arch::x86::X86;
        use hereticus_il::arch::{arm32::Arm32, mips::Mips32, mips16::Mips16, thumb::Thumb2};
        bolero::check!().with_type::<Vec<u8>>().for_each(|code| {
            let arches: [&dyn Arch; 8] = [
                &Aarch64,
                &Arm32,
                &Thumb2,
                &Mips32::BIG,
                &Mips16::BIG,
                &X86::BITS64,
                &X86::BITS32,
                &PowerPc::BIG,
            ];
            for arch in arches {
                let (insns, _) = decode_all(arch, code, 0x1000);
                let shown: HashSet<u64> = il_line_addresses(arch, &insns).into_iter().collect();
                let high = hil_statements_in(arch, code, &insns, None);
                let addresses: Vec<u64> = high.iter().map(|line| line.address).collect();
                let distinct: HashSet<u64> = addresses.iter().copied().collect();
                assert_eq!(
                    distinct.len(),
                    addresses.len(),
                    "one line for each instruction at most"
                );
                assert!(distinct.is_subset(&shown), "a line for an instruction the IL shows");
                assert_eq!(line_depths_at(arch, &insns, &addresses).len(), addresses.len());
            }
        });
    }

    /// Padding that does nothing shows no line: it comes and goes wherever
    /// the code before it changes size. A trap that pads still shows.
    #[test]
    fn padding_that_does_nothing_shows_no_line() {
        use hereticus_il::arch::x86::X86;
        assert!(lines(&[0xd503_201f]).is_empty(), "nop");
        assert_eq!(lines(&[0x0000_0000]).len(), 1, "a zero word traps");
        let x86 = |code: &[u8]| {
            let (insns, _) = decode_all(&X86::BITS64, code, 0x1000);
            il_lines(&X86::BITS64, code, &insns)
        };
        // nop; nop word ptr cs:[rax + rax]; xchg ax, ax; nop dword ptr [rax]
        let padding = hex("902e660f1f040066900f1f00");
        assert!(x86(&padding).is_empty(), "{:?}", x86(&padding));
        assert_eq!(x86(&[0xcc]).len(), 1, "int3 traps");
        // lea rsi, [rsi + 0] pads too, but is no nop.
        assert_eq!(x86(&[0x48, 0x8d, 0x76, 0x00]).len(), 1);
        let (insns, _) = decode_all(&X86::BITS64, &padding, 0x1000);
        assert!(il_line_addresses(&X86::BITS64, &insns).is_empty());
        assert!(il_line_depths(&X86::BITS64, &insns).is_empty());
    }

    /// Each IL line of `code` on `arch`, after its depth.
    fn indented(arch: &dyn Arch, code: &[u8]) -> Vec<(usize, String)> {
        let (insns, _) = decode_all(arch, code, 0x1000);
        let depths = il_line_depths(arch, &insns);
        assert_eq!(depths.len(), il_line_addresses(arch, &insns).len(), "a depth for each line");
        depths.into_iter().zip(il_lines(arch, code, &insns)).collect()
    }

    #[test]
    fn any_code_takes_a_depth_for_each_line_on_each_architecture() {
        use hereticus_il::arch::{
            arm32::Arm32, mips::Mips32, mips16::Mips16, thumb::Thumb2, x86::X86,
        };
        bolero::check!().with_type::<Vec<u8>>().for_each(|code| {
            let arches: [&dyn Arch; 9] = [
                &Aarch64,
                &Arm32,
                &Thumb2,
                &Mips32::BIG,
                &Mips32::LITTLE,
                &Mips16::LITTLE,
                &Mips16::BIG,
                &X86::BITS32,
                &X86::BITS64,
            ];
            for arch in arches {
                let (insns, _) = decode_all(arch, code, 0x1000);
                let depths = il_line_depths(arch, &insns);
                assert_eq!(depths.len(), il_line_addresses(arch, &insns).len());
                // Each jump adds a level at most.
                let jumps = insns
                    .iter()
                    .filter(|insn| {
                        matches!(insn.kind, InsnKind::Branch { .. } | InsnKind::Jump { .. })
                    })
                    .count();
                assert!(depths.iter().all(|&depth| depth <= jumps), "{depths:?}");
            }
        });
    }

    #[test]
    fn a_loop_in_an_if_indents_on_aarch64() {
        // cbz x0, end; loop: add x1, x1, #1; subs x0, x0, #1; b.ne loop;
        // end: ret
        let code = hex("800000b421040091000400f1c1ffff54c0035fd6");
        assert_eq!(
            indented(&Aarch64, &code),
            at_depths([
                (0, "if (x0 == 0) goto $+0x10"),
                (2, "x1 = x1 + 1"),
                (2, "x0 = x0 - 1"),
                (1, "if (x0 != 0) goto $-0x8"),
                (0, "return"),
            ])
        );
    }

    #[test]
    fn a_loop_in_an_if_indents_on_a32() {
        use hereticus_il::arch::arm32::Arm32;
        // cmp r0, #0; beq end; loop: add r1, r1, #1; subs r0, r0, #1;
        // bne loop; end: bx lr
        let code = hex("000050e30200000a011081e2010050e2fcffff1a1eff2fe1");
        assert_eq!(
            indented(&Arm32, &code),
            at_depths([
                (0, "flags = compare(r0, 0)"),
                (0, "if (r0 == 0) goto $+0x10"),
                (2, "r1 = r1 + 1"),
                (2, "r0 = r0 - 1"),
                (1, "if (r0 != 0) goto $-0x8"),
                (0, "return"),
            ])
        );
    }

    /// The `it` shows as no line, so it takes no depth either.
    #[test]
    fn a_loop_in_an_if_indents_on_thumb2_past_an_it() {
        use hereticus_il::arch::thumb::Thumb2;
        // cmp r0, #0; beq end; loop: adds r1, #1; subs r0, #1; it eq;
        // moveq r2, #0; bne loop; end: bx lr
        let code = hex("002804d00131013808bf0022fad17047");
        assert_eq!(
            indented(&Thumb2, &code),
            at_depths([
                (0, "flags = compare(r0, 0)"),
                (0, "if (r0 == 0) goto $+0xc"),
                (2, "r1 = r1 + 1"),
                (2, "r0 = r0 - 1"),
                (2, "if (eq) r2 = 0"),
                (1, "if (r0 != 0) goto $-0x8"),
                (0, "return"),
            ])
        );
    }

    /// A delay slot sits at the depth of its branch. The `nop` in the slot
    /// of `jr` pads and shows no line.
    #[test]
    fn a_loop_in_an_if_indents_on_mips32_of_each_byte_order() {
        use hereticus_il::arch::mips::Mips32;
        let words: [u32; 8] = [
            0x1080_0005, // beqz a0, end
            0x24c6_0001, // addiu a2, a2, 1, in the slot
            0x24a5_0001, // loop: addiu a1, a1, 1
            0x2484_ffff, // addiu a0, a0, -1
            0x1480_fffd, // bnez a0, loop
            0x24e7_0001, // addiu a3, a3, 1, in the slot
            0x03e0_0008, // end: jr ra
            0x0000_0000, // nop
        ];
        let big: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let little: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let expected = at_depths([
            (0, "if (a0 == 0) goto $+0x18"),
            (0, "a2 = a2 + 1"),
            (2, "a1 = a1 + 1"),
            (2, "a0 = a0 - 1"),
            (1, "if (a0 != 0) goto $-0x8"),
            (1, "a3 = a3 + 1"),
            (0, "return"),
        ]);
        assert_eq!(indented(&Mips32::BIG, &big), expected);
        assert_eq!(indented(&Mips32::LITTLE, &little), expected);
    }

    /// A MIPS16e branch has no delay slot, but `jr` has one.
    #[test]
    fn a_loop_in_an_if_indents_on_mips16() {
        use hereticus_il::arch::mips16::Mips16;
        let halfwords: [u16; 6] = [
            0x2403, // beqz a0, end
            0x4d01, // loop: addiu a1, 1
            0x4cff, // addiu a0, -1
            0x2cfd, // bnez a0, loop
            0xe820, // end: jr ra
            0x6500, // nop
        ];
        let expected = at_depths([
            (0, "if (a0 == 0) goto $+0x8"),
            (2, "a1 = a1 + 1"),
            (2, "a0 = a0 - 1"),
            (1, "if (a0 != 0) goto $-0x4"),
            (0, "return"),
        ]);
        let big: Vec<u8> = halfwords.iter().flat_map(|half| half.to_be_bytes()).collect();
        let little: Vec<u8> = halfwords.iter().flat_map(|half| half.to_le_bytes()).collect();
        assert_eq!(indented(&Mips16::BIG, &big), expected);
        assert_eq!(indented(&Mips16::LITTLE, &little), expected);
    }

    #[test]
    fn a_loop_in_an_if_indents_on_x86_of_each_width() {
        use hereticus_il::arch::x86::X86;
        // test rdi, rdi; je end; loop: add rsi, 1; sub rdi, 1; jne loop;
        // end: ret
        let wide = hex("4885ff740a4883c6014883ef0175f6c3");
        let depths = |lines: Vec<(usize, String)>| -> Vec<usize> {
            lines.into_iter().map(|(depth, _)| depth).collect()
        };
        assert_eq!(depths(indented(&X86::BITS64, &wide)), [0, 0, 2, 2, 1, 0]);
        // The same with eax and ecx.
        let narrow = hex("85c0740883c10183e80175f8c3");
        assert_eq!(depths(indented(&X86::BITS32, &narrow)), [0, 0, 2, 2, 1, 0]);
    }

    /// The instructions that make the global pointer show as one line,
    /// which takes the depth of the last of them.
    #[test]
    fn the_making_of_the_global_pointer_takes_one_depth() {
        use hereticus_il::arch::mips::Mips32;
        let words: [u32; 6] = [
            0x1080_0004, // beqz a0, $+0x14
            0x0000_0000, // nop
            0x3c1c_0002, // lui gp, 0x2
            0x279c_59ec, // addiu gp, gp, 0x59ec
            0x0399_e021, // addu gp, gp, t9
            0x03e0_0008, // jr ra
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let lines = indented(&Mips32::BIG, &code);
        assert_eq!(lines[1], (1, "gp = _gp".to_string()), "{lines:?}");
        assert_eq!(lines.len(), 3, "the nop in the slot shows no line: {lines:?}");
    }
}
