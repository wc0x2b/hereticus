//! What the views show for one instruction of each kind that no operator
//! or role of the lifts names. The bytes are those that `llvm-mc` gives.

use hereticus_arch::Arch;
use hereticus_il::arch::aarch64::Aarch64;
use hereticus_il::arch::arm32::Arm32;
use hereticus_il::arch::mips::Mips32;
use hereticus_il::arch::powerpc::PowerPc;
use hereticus_il::arch::thumb::Thumb2;
use hereticus_il::arch::x86::X86;
use hereticus_recovery::arch::decode_all;
use rstest::rstest;

use crate::{il_lines, il_trees_in};

/// The lines of the IL of `code`, none of which holds a part as text.
fn lines(arch: &dyn Arch, code: &[u8]) -> Vec<String> {
    let (insns, _) = decode_all(arch, code, 0x1000);
    for (_, line) in il_trees_in(arch, code, &insns, None) {
        assert_eq!(line.raw_parts(), 0, "{line} holds text");
    }
    il_lines(arch, code, &insns)
}

/// The bytes of the words of big-endian code.
fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

#[rstest]
#[case::mul(&[0xf7, 0xe1], "edx:eax = eax u* ecx")]
#[case::imul(&[0x48, 0xf7, 0xea], "rdx:rax = rax * rdx")]
#[case::idiv(&[0xf7, 0x3f], "eax, edx = idiv(edx:eax, load.32 [rdi])")]
#[case::bswap(&[0x0f, 0xc8], "eax = bswap(eax)")]
#[case::swap(&[0x45, 0x87, 0xe1], "r9d, r12d = xchg(r9d, r12d)")]
#[case::swap_bytes(&[0x86, 0xe0], "al, ah = xchg(al, ah)")]
#[case::setnp(&[0x0f, 0x9b, 0xc0], "al = !parity(flags)")]
#[case::cmov(&[0x0f, 0x45, 0x46, 0x04], "eax = flags.NotEqual ? load.32 [rsi + 0x4] : eax")]
#[case::set_memory(&[0x0f, 0x94, 0x07], "store.8 [rdi] = flags.Equal")]
#[case::string_move(
    &[0xa5],
    "store.32 [rdi] = load.32 [rsi]; rsi = rsi + 4; rdi = rdi + 4"
)]
#[case::compare(&[0x66, 0x0f, 0x2e, 0xc1], "flags = compare(xmm0, xmm1)")]
#[case::zero(&[0x66, 0x0f, 0xef, 0xc0], "xmm0 = 0")]
#[case::and_not(&[0x66, 0x0f, 0xdf, 0xca], "xmm1 = ~xmm1 & xmm2")]
#[case::add(&[0x66, 0x0f, 0xd4, 0x07], "xmm0 = paddq(xmm0, load.128 [rdi])")]
#[case::shuffle(&[0x66, 0x0f, 0x70, 0xca, 0x4e], "xmm1 = pshufd(xmm2, 0x4e)")]
#[case::predicate(&[0xf2, 0x0f, 0xc2, 0xd8, 0x06], "xmm3 = cmpnlesd(xmm3, xmm0)")]
#[case::test(&[0x66, 0x0f, 0x38, 0x17, 0xc1], "flags = ptest(xmm0, xmm1)")]
#[case::general_and_not(&[0xc4, 0xe2, 0x78, 0xf2, 0xf9], "edi = ~eax & ecx")]
#[case::and_not_of_memory(&[0xc4, 0xe2, 0x78, 0xf2, 0x39], "edi = ~eax & load.32 [rcx]")]
#[case::pop_of_the_stack_pointer(&[0x5c], "rsp = load.64 [rsp]")]
#[case::counted_loop(&[0xe1, 0x0a], "loope $+0xc")]
#[case::convert(&[0xf2, 0x48, 0x0f, 0x2c, 0x00], "rax = cvttsd2si(load.64 [rax])")]
fn an_x86_instruction_reads_as_what_it_does(#[case] code: &[u8], #[case] line: &str) {
    assert_eq!(lines(&X86::BITS64, code), [line]);
}

/// The marks for indirect branches do nothing.
#[test]
fn a_branch_mark_of_x86_does_not_show() {
    assert_eq!(lines(&X86::BITS64, &[0xf3, 0x0f, 0x1e, 0xfa]), Vec::<String>::new());
}

#[rstest]
#[case::load(&[0xdd, 0x00], "top = top - 1; st0 = load.64 [eax]")]
#[case::store(&[0xd9, 0x5c, 0x24, 0x04], "store.32 [esp + 0x4] = st0; top = top + 1")]
#[case::add(&[0xde, 0xc1], "st1 = st1 + st0; top = top + 1")]
#[case::subtract(&[0xde, 0xe9], "st1 = st1 - st0; top = top + 1")]
#[case::reverse(&[0xde, 0xe1], "st1 = st0 - st1; top = top + 1")]
#[case::exchange(&[0xd9, 0xc9], "st0, st1 = fxch(st0, st1)")]
#[case::integer(&[0xdb, 0x04, 0x24], "top = top - 1; st0 = fild(load.32 [esp])")]
#[case::to_integer(&[0xdb, 0x1c, 0x24], "store.32 [esp] = fistp(st0); top = top + 1")]
#[case::compare(&[0xdf, 0xe9], "flags = compare(st0, st1); top = top + 1")]
#[case::control(&[0xd9, 0x2c, 0x24], "fpcw = load.16 [esp]")]
#[case::status(&[0xdf, 0xe0], "ax = fpsw")]
#[case::choose(&[0xda, 0xd1], "st0 = flags.UnsignedLessOrEqual ? st1 : st0")]
fn an_x87_instruction_names_the_stack_it_moves(#[case] code: &[u8], #[case] line: &str) {
    assert_eq!(lines(&X86::BITS32, code), [line]);
}

#[rstest]
#[case::whole(0x7d80_0026, "r12 = cr")]
#[case::one_field(0x7d92_0026, "r12 = cr & 0xf00000")]
#[case::to_one_field(0x7d92_0120, "cr2 = (r12 u>> 20) & 0xf")]
#[case::to_first_field(0x7d98_0120, "cr0 = (r12 u>> 28) & 0xf")]
#[case::to_all(0x7d8f_f120, "cr = r12")]
#[case::clear(0x4cc6_3182, "cr1.eq = 0")]
#[case::and(0x4c01_1202, "cr0.lt = cr0.gt & cr0.eq")]
#[case::nor(0x4c85_3042, "cr1.lt = !(cr1.gt | cr1.eq)")]
#[case::carry(0x7cc6_0194, "r6 = r6 + carry")]
#[case::borrow(0x7c64_01d0, "r3 = ~r4 + carry - 1")]
#[case::reversed_load(0x7d00_242c, "r8 = bswap32(load.32 [r4])")]
#[case::reversed_store(0x7d03_272c, "store.16 [r3 + r4] = bswap16(r8)")]
#[case::nor_word(0x7c83_28f8, "r3 = ~(r4 | r5)")]
#[case::record_compare(0x11a0_0c06, "v13, cr6 = vcmpequb(v0, v1)")]
#[case::move_word(0x7c23_01a6, "vs1 = mtvsrwa(r3)")]
#[case::zero(0xf021_0cd0, "vs1 = 0")]
#[case::add(0xf022_1900, "vs1 = vs2 + vs3")]
#[case::compare(0xf381_1118, "cr7 = compare(vs1, vs2)")]
#[case::fused(0xf022_1908, "vs1 = xsmaddadp(vs1, vs2, vs3)")]
#[case::record_vsx(0xf085_3718, "vs4, cr6 = xvcmpeqdp(vs5, vs6)")]
#[case::swap(0xf000_0250, "vs0 = xxswapd(vs0)")]
#[case::select(0xf022_1930, "vs1 = xxsel(vs2, vs3, vs4)")]
#[case::or_not(0xf022_1d50, "vs1 = vs2 | ~vs3")]
#[case::not_or(0xf022_1d10, "vs1 = ~(vs2 | vs3)")]
#[case::shift(0xf022_1a10, "vs1 = xxsldwi(vs2, vs3, 2)")]
#[case::splat(0xf020_3ad1, "vs33 = xxspltib(7)")]
#[case::lane(0xf023_1290, "vs1 = xxspltw(vs2, 3)")]
fn a_powerpc_instruction_reads_as_what_it_does(#[case] word: u32, #[case] line: &str) {
    assert_eq!(lines(&PowerPc::BIG64, &words(&[word])), [line]);
}

#[rstest]
#[case::movn(0x0064_100b, "v0 = a0 != 0 ? v1 : v0")]
#[case::movz(0x0064_100a, "v0 = a0 == 0 ? v1 : v0")]
fn a_conditional_move_of_mips_names_its_test(#[case] word: u32, #[case] line: &str) {
    assert_eq!(lines(&Mips32::BIG, &words(&[word])), [line]);
}

const LWL: u32 = 0x8864_0004; // lwl a0, 0x4(v1)
const LWR: u32 = 0x9864_0007; // lwr a0, 0x7(v1)
const SWL: u32 = 0xa824_0000; // swl a0, 0x0(at)
const SWR: u32 = 0xb824_0003; // swr a0, 0x3(at)
const ADD_A0: u32 = 0x2484_0001; // addiu a0, a0, 1
const ADD_V0: u32 = 0x2442_0001; // addiu v0, v0, 1

/// The two halves of an access to a word read as one, where nothing
/// between them tells them from it.
#[rstest]
#[case::load(&[LWL, LWR], &["a0 = load.32 [v1 + 0x4]"])]
#[case::either_order(&[LWR, LWL], &["a0 = load.32 [v1 + 0x4]"])]
#[case::store(&[SWL, SWR], &["store.32 [at] = a0"])]
#[case::work_between(&[SWL, ADD_V0, SWR], &["v0 = v0 + 1", "store.32 [at] = a0"])]
#[case::changed_between(
    &[SWL, ADD_A0, SWR],
    &["[at] = swl(a0)", "a0 = a0 + 1", "[at + 0x3] = swr(a0)"]
)]
#[case::store_between(
    &[LWL, SWL, LWR],
    &["a0 = lwl(a0, [v1 + 0x4])", "[at] = swl(a0)", "a0 = lwr(a0, [v1 + 0x7])"]
)]
#[case::alone(&[LWL], &["a0 = lwl(a0, [v1 + 0x4])"])]
fn the_halves_of_an_access_to_a_word_are_one(#[case] code: &[u32], #[case] shown: &[&str]) {
    assert_eq!(lines(&Mips32::BIG, &words(code)), shown);
}

/// MIPS64 keeps the sign of a word above it in the register, as `lw` does.
#[test]
fn the_halves_of_a_load_of_mips64_give_a_signed_word() {
    assert_eq!(lines(&Mips32::BIG_N64, &words(&[LWL, LWR])), ["a0 = sload.32 [v1 + 0x4]"]);
}

/// Little-endian code keeps the left half at the higher address, so the
/// halves of big-endian code are no one access there.
#[test]
fn the_halves_of_an_access_follow_the_byte_order() {
    let code = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<_>>();
    // lwl a0, 0x7(v1); lwr a0, 0x4(v1)
    let whole = code(&[0x8864_0007, 0x9864_0004]);
    assert_eq!(lines(&Mips32::LITTLE, &whole), ["a0 = load.32 [v1 + 0x4]"]);
    assert_eq!(lines(&Mips32::LITTLE, &code(&[LWL, LWR])).len(), 2);
}

#[rstest]
#[case::address(0xe28f_2004, "r2 = @0x100c")]
#[case::address_before(0xe24f_2020, "r2 = @0xfe8")]
#[case::shifted(0xe1e0_1312, "r1 = ~(r2 lsl r3)")]
#[case::wide(0xe0c1_0392, "r1:r0 = r2 * r3")]
#[case::unsigned_divide(0xe730_f211, "r0 = r1 u/ r2")]
#[case::signed_divide(0xe710_f211, "r0 = r1 / r2")]
#[case::shift_by_32(0xe1a0_0021, "r0 = r1 u>> 0x20")]
#[case::rotate_through_carry(0xe1a0_0061, "r0 = rrx(r1)")]
#[case::subtract_shifted_by_32(0xe040_0021, "r0 = r0 - (r1 lsr 32)")]
#[case::index_shifted_down(0xe713_2627, "r2 = load.32 [r3 - (r7 lsr 12)]")]
#[case::moved_base(0xe1f5_10d1, "r1 = sload.8 [r5 + 0x1]; r5 = r5 + 0x1")]
#[case::overwritten_index(0xe7b3_c00c, "r3 = r3 + ip; ip = load.32 [r3]")]
#[case::kept_index(0xe7b3_200c, "r2 = load.32 [r3 + ip]; r3 = r3 + ip")]
fn an_a32_instruction_reads_as_what_it_does(#[case] word: u32, #[case] line: &str) {
    assert_eq!(lines(&Arm32, &word.to_le_bytes()), [line]);
}

/// The IL has no statement for the NEON code of ARM, which reads as the
/// code prints it.
#[test]
fn an_a64_negate_reads_as_what_it_does() {
    assert_eq!(lines(&Aarch64, &0x4b13_03e1_u32.to_le_bytes()), ["w1 = -w19"]);
    let add = 0x4ea2_8420_u32.to_le_bytes();
    let (insns, _) = decode_all(&Aarch64, &add, 0x1000);
    assert_eq!(il_lines(&Aarch64, &add, &insns), ["add v0.4s, v1.4s, v2.4s"]);
}

#[rstest]
#[case::unsigned_divide(0x9ac3_0908, "x8 = x8 u/ x3")]
#[case::signed_divide(0x1ac2_0c22, "w2 = w1 / w2")]
#[case::subtract_of_itself_shifted(0x4b0a_1549, "w9 = w10 - (w10 lsl 5)")]
#[case::subtract_of_itself(0x4b0a_0149, "w9 = 0")]
#[case::wide_mask(0xf278_5c1f, "flags = x0 & 0xffffff00")]
#[case::xor_with_inverted(0x4a20_0043, "w3 = w2 ^ ~w0")]
#[case::atomic_add(0xb820_003f, "store.32 [x1] = (load.32 [x1]) + w0")]
#[case::atomic_clear(0xf820_103f, "store.64 [x1] = (load.64 [x1]) & ~x0")]
#[case::atomic_set_of_a_byte(0x3820_303f, "store.8 [x1] = (load.8 [x1]) | w0")]
#[case::atomic_maximum(0xb820_403f, "store.32 [x1] = smax(load.32 [x1], w0)")]
fn an_a64_instruction_reads_as_what_it_does(#[case] word: u32, #[case] line: &str) {
    assert_eq!(lines(&Aarch64, &word.to_le_bytes()), [line]);
}

/// The code starts at 0x1000, and the second `adr` at 0x1002, whose program
/// counter reads as 0x1004.
#[rstest]
#[case::store_list(&[0x07, 0xc3], &["store.32 [r3] = r0, r1, r2; r3 = r3 + 0xc"])]
#[case::address(&[0x02, 0xa2, 0x02, 0xa1], &["r2 = @0x100c", "r1 = @0x100c"])]
#[case::unsigned_divide(&[0xb1, 0xfb, 0xf2, 0xf0], &["r0 = r1 u/ r2"])]
#[case::rotate(&[0x4f, 0xea, 0x30, 0x29], &["sb = r0 ror 8"])]
#[case::shift_by_32(&[0x4f, 0xea, 0x11, 0x00], &["r0 = r1 u>> 0x20"])]
#[case::add_rotated_through_carry(&[0x01, 0xeb, 0x32, 0x00], &["r0 = r1 + rrx(r2)"])]
fn a_t32_instruction_reads_as_what_it_does(#[case] code: &[u8], #[case] shown: &[&str]) {
    assert_eq!(lines(&Thumb2, code), shown);
}

#[rstest]
#[case::load_list(0xbba1_000c, "r29, r30, r31 = load.32 [r1 + 0xc]")]
#[case::store_list(0xbfa1_0014, "store.32 [r1 + 0x14] = r29, r30, r31")]
#[case::unsigned_divide(0x7d28_5396, "r9 = r8 u/ r10")]
#[case::signed_divide(0x7d23_4bd6, "r9 = r3 / r9")]
#[case::overwritten_index(0x7c85_226e, "r5 = r5 + r4; r4 = load.16 [r5]")]
fn a_32_bit_powerpc_instruction_reads_as_what_it_does(#[case] word: u32, #[case] line: &str) {
    assert_eq!(lines(&PowerPc::BIG, &words(&[word])), [line]);
}
