//! The code in which the check of the published binaries found a wrong line of
//! the high IL, each as a short function of the same form. Each runs its IL
//! and its high IL on the same inputs, as the check does.

use super::*;
use hereticus_il::arch::aarch64::Aarch64;
use hereticus_il::arch::arm32::Arm32;
use hereticus_il::arch::mips::Mips32;
use hereticus_il::arch::x86::X86;

/// The lines of the high IL of `code` at 0x1000, which must compute what the
/// IL does on each of 32 inputs.
#[track_caller]
fn checked(arch: &dyn Arch, code: &[u8]) -> Vec<String> {
    let (insns, _) = hereticus_recovery::arch::decode_all(arch, code, 0x1000);
    let il = Program::il(arch, code, &insns, None).expect("the registers are known");
    let hil = Program::hil(arch, code, &insns, None).expect("the registers are known");
    let setup = Setup { inputs: Inputs::Any, returns: Returns::Value };
    let lines: Vec<String> = hil.lines.iter().map(|(_, text, _)| text.clone()).collect();
    for seed in 0..32 {
        assert_eq!(check(&il, &hil, setup, seed), Verdict::Agree, "seed {seed}: {lines:#?}");
    }
    lines
}

fn little(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// A constant that folds into a store on the stack keeps the width of its
/// register, so the store changes no place beside it.
#[test]
fn a_constant_stored_on_the_stack_keeps_its_width() {
    checked(
        &Aarch64,
        &little(&[
            0xd100_43ff, // sub sp, sp, #0x10
            0xb900_0be1, // str w1, [sp, #0x8]
            0x1282_2fe8, // mov w8, #-0x1180
            0xb900_07e8, // str w8, [sp, #0x4]
            0xb940_0be0, // ldr w0, [sp, #0x8]
            0x9100_43ff, // add sp, sp, #0x10
            0xd65f_03c0, // ret
        ]),
    );
}

/// A callee of MIPS reads its arguments after the delay slot of the call.
#[test]
fn an_argument_set_in_the_delay_slot_shows_what_the_slot_sets() {
    let words: [u32; 8] = [
        0x27bd_ffe0, // addiu sp, sp, -0x20
        0xafbf_001c, // sw ra, 0x1c(sp)
        0x0320_f809, // jalr t9
        0x00a0_2025, // or a0, a1, zero
        0x8c82_0000, // lw v0, 0(a0)
        0x8fbf_001c, // lw ra, 0x1c(sp)
        0x03e0_0008, // jr ra
        0x27bd_0020, // addiu sp, sp, 0x20
    ];
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
    let lines = checked(&Mips32::BIG, &code);
    assert!(lines.iter().any(|line| line.contains("t9(arg2")), "{lines:#?}");
}

/// Where the stack pointer moves by a register on one path, the code after
/// the paths meet names `sp`, and a line of the other path says where it
/// points.
#[test]
fn a_stack_pointer_known_on_one_path_alone_keeps_its_place() {
    checked(
        &Aarch64,
        &little(&[
            0xa9bf_7bfd, // stp x29, x30, [sp, #-0x10]!
            0x9100_03fd, // mov x29, sp
            0xb400_0040, // cbz x0, $+0x8
            0xcb21_63ff, // sub sp, sp, x1
            0x9100_03e0, // mov x0, sp
            0x9400_0100, // bl $+0x400
            0x9100_03bf, // mov sp, x29
            0xa8c1_7bfd, // ldp x29, x30, [sp], #0x10
            0xd65f_03c0, // ret
        ]),
    );
}

/// A write of `dh` sets a part of the third argument, so the call names all
/// of it.
#[test]
fn a_write_of_a_high_byte_sets_a_part_of_an_argument() {
    let lines = checked(
        &X86::BITS64,
        &[
            0x50, // push rax
            0x89, 0xf2, // mov edx, esi
            0xb6, 0x01, // mov dh, 1
            0xbf, 0x02, 0x00, 0x00, 0x00, // mov edi, 2
            0xe8, 0xfb, 0x03, 0x00, 0x00, // call $+0x400
            0x59, // pop rcx
            0xc3, // ret
        ],
    );
    assert!(!lines.iter().any(|line| line.contains("(2, arg2, dh")), "{lines:#?}");
}

/// A write of `ch` sets a part of `rcx`, so a store of `cx` is no store of
/// what `ch` took.
#[test]
fn a_write_of_a_high_byte_folds_into_no_wider_read() {
    checked(
        &X86::BITS64,
        &[
            0x89, 0xf3, // mov ebx, esi
            0x0f, 0xb6, 0x0f, // movzx ecx, byte ptr [rdi]
            0x88, 0xdd, // mov ch, bl
            0x66, 0x89, 0x0a, // mov word ptr [rdx], cx
            0xc3, // ret
        ],
    );
}

/// The A32 `addls pc, pc, r0, lsl #2` jumps into the branches after it, so
/// the code of each case has the frame of the function.
#[test]
fn a_table_of_branches_leads_to_its_cases() {
    let lines = checked(
        &Arm32,
        &little(&[
            0xe92d_4010, // push {r4, lr}
            0xe24d_d008, // sub sp, sp, #8
            0xe350_0001, // cmp r0, #1
            0x908f_f100, // addls pc, pc, r0, lsl #2
            0xea00_0006, // b $+0x20
            0xea00_0000, // b $+0x8
            0xea00_0002, // b $+0x10
            0xe1a0_000d, // mov r0, sp
            0xeb00_0100, // bl $+0x408
            0xea00_0001, // b $+0xc
            0xe28d_0004, // add r0, sp, #4
            0xeb00_0100, // bl $+0x408
            0xe28d_d008, // add sp, sp, #8
            0xe8bd_8010, // pop {r4, pc}
        ]),
    );
    assert!(lines.iter().any(|line| line.contains("(&var_10")), "{lines:#?}");
}

/// The A32 `pop {r1}` names its list alone, and moves the stack pointer.
#[test]
fn a_pop_of_one_register_moves_the_frame() {
    checked(
        &Arm32,
        &little(&[
            0xe92d_4012, // push {r1, r4, lr}
            0xe49d_1004, // pop {r1}
            0xe24d_d00c, // sub sp, sp, #0xc
            0xe28d_0004, // add r0, sp, #4
            0xeb00_0100, // bl $+0x408
            0xe28d_d00c, // add sp, sp, #0xc
            0xe8bd_8010, // pop {r4, pc}
        ]),
    );
}

/// A place that takes a copy of a saved register on one path and another
/// value on the other is no save, so both stores show.
#[test]
fn a_place_that_two_values_share_is_no_save() {
    let lines = checked(
        &X86::BITS64,
        &[
            0x53, // push rbx
            0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
            0x49, 0x89, 0xd8, // mov r8, rbx
            0x85, 0xff, // test edi, edi
            0x74, 0x07, // je $+0x9
            0x48, 0x89, 0x74, 0x24, 0x08, // mov [rsp + 8], rsi
            0xeb, 0x05, // jmp $+0x7
            0x4c, 0x89, 0x44, 0x24, 0x08, // mov [rsp + 8], r8
            0xe8, 0xfb, 0x03, 0x00, 0x00, // call $+0x400
            0x4c, 0x8b, 0x44, 0x24, 0x08, // mov r8, [rsp + 8]
            0x49, 0x8b, 0x00, // mov rax, [r8]
            0x48, 0x83, 0xc4, 0x10, // add rsp, 0x10
            0x5b, // pop rbx
            0xc3, // ret
        ],
    );
    let stores = lines.iter().filter(|line| line.starts_with("var_10 = ")).count();
    assert_eq!(stores, 2, "{lines:#?}");
}

/// The x86 `cmove rcx, rax` keeps `rcx` where the condition fails, so the
/// setting before it stays.
#[test]
fn a_conditional_move_reads_what_it_can_keep() {
    checked(
        &X86::BITS64,
        &[
            0x48, 0x8b, 0x0f, // mov rcx, [rdi]
            0x8b, 0x41, 0x30, // mov eax, [rcx + 0x30]
            0x85, 0xc0, // test eax, eax
            0xb8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0
            0x48, 0x0f, 0x44, 0xc8, // cmove rcx, rax
            0x48, 0x89, 0xc8, // mov rax, rcx
            0xc3, // ret
        ],
    );
}

/// The instruction that a branch goes to can write the register that the
/// compare before the branch reads.
#[test]
fn a_compare_before_a_jump_is_forgotten_where_its_register_changes() {
    checked(
        &Aarch64,
        &little(&[
            0x7100_041f, // cmp w0, #1
            0x1400_0002, // b $+0x8
            0xd65f_03c0, // ret
            0x5280_00a0, // mov w0, #5
            0x5400_0049, // b.ls $+0x8
            0x5280_00e0, // mov w0, #7
            0xd65f_03c0, // ret
        ]),
    );
}

/// `adc` reads the carry of the `adds` before it, and folds past no other
/// write of the flags.
#[test]
fn an_add_with_carry_stays_before_the_next_write_of_the_flags() {
    checked(
        &Arm32,
        &little(&[
            0xe093_3001, // adds r3, r3, r1
            0xe2a2_c000, // adc ip, r2, #0
            0xe050_2001, // subs r2, r0, r1
            0xe580_c00c, // str ip, [r0, #0xc]
            0xe1a0_0002, // mov r0, r2
            0xe12f_ff1e, // bx lr
        ]),
    );
}

/// An address by its distance from `rip` counts from its own instruction,
/// so the load stays there.
#[test]
fn a_load_from_rip_folds_into_no_later_line() {
    let lines = checked(
        &X86::BITS64,
        &[
            0x48, 0x8b, 0x05, 0x00, 0x20, 0x00, 0x00, // mov rax, [rip + 0x2000]
            0x48, 0x89, 0x07, // mov [rdi], rax
            0xc3, // ret
        ],
    );
    assert_eq!(lines.len(), 3, "{lines:#?}");
}

/// A trap ends the run of both views, and a line that shows no trap differs.
#[test]
fn a_trap_ends_the_run() {
    let trap = [
        0x0f, 0x0b, // ud2
        0xc3, // ret
    ];
    checked(&X86::BITS64, &trap);
    let of = |code: &[u8]| {
        let (insns, _) = hereticus_recovery::arch::decode_all(&X86::BITS64, code, 0x1000);
        Program::il(&X86::BITS64, code, &insns, None).expect("the registers are known")
    };
    let setup = Setup { inputs: Inputs::Any, returns: Returns::Value };
    let verdict = check(&of(&trap), &of(&trap[2..]), setup, 0);
    assert!(
        match verdict {
            Verdict::Differ { .. } => true,
            Verdict::Agree | Verdict::Undecided { .. } => false,
        },
        "{verdict:?}"
    );
}
