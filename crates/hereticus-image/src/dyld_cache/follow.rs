//! Follow the code that stands between a call and its callee.
//!
//! The builder of a cache puts all images at fixed distances, so it can bind
//! a stub: a load from a pointer slot becomes the address itself. It also
//! adds jumps of its own where a callee is too far for a `bl`. Neither has a
//! name, so the only way to the callee is to read what the code does.

/// The most stubs and jumps in a row that lead to a callee.
const MOST_HOPS: usize = 4;
/// The most instructions of one stub.
const LONGEST_STUB: usize = 8;

/// What the mapped bytes of a cache hold.
pub(super) trait CodeAndPointers {
    fn code_at(&self, address: u64) -> Option<&[u8]>;
    fn pointer_at(&self, address: u64) -> Option<u64>;
}

/// Where a stub leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Destination {
    pub(super) address: u64,
    /// The selector that a stub of `objc_msgSend` puts in `x1`, by the
    /// address of its text.
    pub(super) selector: Option<u64>,
}

/// The instruction set of a cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Code {
    Aarch64,
    X86_64,
}

/// Where the code at `address` leads: the first place that `is_end` accepts
/// or that is no stub.
pub(super) fn follow<Cache: CodeAndPointers, IsEnd: Fn(u64) -> bool>(
    cache: &Cache,
    code: Code,
    address: u64,
    is_end: IsEnd,
) -> Destination {
    let mut found = Destination { address, selector: None };
    for _ in 0..MOST_HOPS {
        if is_end(found.address) {
            break;
        }
        let next = match code {
            Code::Aarch64 => aarch64_stub(cache, found.address),
            Code::X86_64 => x86_64_stub(cache, found.address),
        };
        let Some(next) = next else { break };
        found = Destination { address: next.address, selector: found.selector.or(next.selector) };
    }
    found
}

/// Read a stub of A64: some of `adrp`, `add` and `ldr`, then a jump.
///
/// The bound form of a stub is `adrp x16`, `add x16`, `br x16`, and the form
/// that loads is `adrp x17`, `add x17`, `ldr x16, [x17]`, `braa x16, x17`. The
/// code only counts as a stub where nothing else comes before the jump.
fn aarch64_stub<Cache: CodeAndPointers>(cache: &Cache, address: u64) -> Option<Destination> {
    const NOP: u32 = 0xd503_201f;
    const BTI_C: u32 = 0xd503_245f;
    const SELECTOR: usize = 1;
    let code = cache.code_at(address)?;
    let mut held: [Option<u64>; 32] = [None; 32];
    let register = |word: u32, low: u32| (word >> low & 0x1f) as usize;
    for (index, &bytes) in code.as_chunks().0.iter().take(LONGEST_STUB).enumerate() {
        let word = u32::from_le_bytes(bytes);
        let pc = address.wrapping_add(4 * index as u64);
        let jump = |target| Some(Destination { address: target, selector: held[SELECTOR] });
        if word & 0x9f00_0000 == 0x9000_0000 {
            // adrp: 21 bits of pages, signed.
            let pages = u64::from(word >> 5 & 0x7_ffff) << 2 | u64::from(word >> 29 & 3);
            let pages = (pages << 43) as i64 >> 43;
            held[register(word, 0)] = Some((pc & !0xfff).wrapping_add((pages << 12) as u64));
        } else if word & 0xffc0_0000 == 0x9100_0000 {
            // add, 64-bit, of an immediate that is not shifted.
            let low = u64::from(word >> 10 & 0xfff);
            held[register(word, 0)] = Some(held[register(word, 5)]?.wrapping_add(low));
        } else if word & 0xffc0_0000 == 0xf940_0000 {
            // ldr, 64-bit, from an offset in words.
            let slot = held[register(word, 5)]?.wrapping_add(u64::from(word >> 10 & 0xfff) * 8);
            held[register(word, 0)] = Some(cache.pointer_at(slot)?);
        } else if word & 0xfc00_0000 == 0x1400_0000 {
            // b: 26 bits of words, signed.
            let words = (u64::from(word & 0x3ff_ffff) << 38) as i64 >> 38;
            return jump(pc.wrapping_add((words * 4) as u64));
        } else if word & 0xffff_fc1f == 0xd61f_0000 || word & 0xfeff_f800 == 0xd61f_0800 {
            // br, or one of braa, brab, braaz and brabz.
            return jump(held[register(word, 5)]?);
        } else if word != NOP && word != BTI_C {
            return None;
        }
    }
    None
}

/// Read a stub of x86-64: `jmp *slot(%rip)`, or a jump to an address.
fn x86_64_stub<Cache: CodeAndPointers>(cache: &Cache, address: u64) -> Option<Destination> {
    let code = cache.code_at(address)?;
    let relative = |at: usize| -> Option<u64> {
        let distance = i32::from_le_bytes(code.get(at..at + 4)?.try_into().ok()?);
        let end = address.wrapping_add(at as u64 + 4);
        Some(end.wrapping_add(i64::from(distance) as u64))
    };
    let address = match code {
        [0xff, 0x25, ..] => cache.pointer_at(relative(2)?)?,
        [0xe9, ..] => relative(1)?,
        _ => return None,
    };
    Some(Destination { address, selector: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes at an address, whose words are pointers as they read.
    struct Flat(u64, Vec<u8>);

    impl CodeAndPointers for Flat {
        fn code_at(&self, address: u64) -> Option<&[u8]> {
            self.1.get(usize::try_from(address.checked_sub(self.0)?).ok()?..)
        }

        fn pointer_at(&self, address: u64) -> Option<u64> {
            Some(u64::from_le_bytes(*self.code_at(address)?.first_chunk()?))
        }
    }

    /// No place ends the search.
    fn nowhere(_: u64) -> bool {
        false
    }

    fn a64(words: &[u32]) -> Flat {
        let mut bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        bytes.resize(0x2100, 0);
        bytes[0x2018..0x2020].copy_from_slice(&0x9000_u64.to_le_bytes());
        Flat(0x1000, bytes)
    }

    /// Encodings from `llvm-mc --triple=arm64e-apple-ios --show-encoding`.
    const ADRP_X16_2_PAGES: u32 = 0xd000_0010;
    const ADRP_X17_2_PAGES: u32 = 0xd000_0011;
    const ADRP_X1_2_PAGES: u32 = 0xd000_0001;
    const ADD_X16_X16_0X18: u32 = 0x9100_6210;
    const ADD_X17_X17_0X18: u32 = 0x9100_6231;
    const LDR_X16_X16_0X18: u32 = 0xf940_0e10;
    const LDR_X16_X17: u32 = 0xf940_0230;
    const LDR_X1_X1_0X18: u32 = 0xf940_0c21;
    const BR_X16: u32 = 0xd61f_0200;
    const BRAA_X16_X17: u32 = 0xd71f_0a11;
    const RET: u32 = 0xd65f_03c0;

    fn target(words: &[u32]) -> u64 {
        follow(&a64(words), Code::Aarch64, 0x1000, nowhere).address
    }

    #[test]
    fn a_stub_leads_to_its_callee_bound_or_not() {
        assert_eq!(target(&[ADRP_X16_2_PAGES, LDR_X16_X16_0X18, BR_X16]), 0x9000);
        let signed = [ADRP_X17_2_PAGES, ADD_X17_X17_0X18, LDR_X16_X17, BRAA_X16_X17];
        assert_eq!(target(&signed), 0x9000);
        assert_eq!(target(&[ADRP_X16_2_PAGES, ADD_X16_X16_0X18, BR_X16]), 0x3018);
    }

    #[test]
    fn a_jump_to_a_stub_is_followed_through_both() {
        // b $+8; ret; then a stub.
        let words = [0x1400_0002, RET, ADRP_X16_2_PAGES, LDR_X16_X16_0X18, BR_X16];
        assert_eq!(target(&words), 0x9000);
        // b $-4 goes before the bytes there are.
        assert_eq!(target(&[0x17ff_ffff]), 0xffc);
    }

    #[test]
    fn a_place_with_a_name_ends_the_search() {
        // b $+8; ret; b $+8.
        let code = a64(&[0x1400_0002, RET, 0x1400_0002]);
        let found = follow(&code, Code::Aarch64, 0x1000, |address| address == 0x1008);
        assert_eq!(found.address, 0x1008);
        let first = follow(&code, Code::Aarch64, 0x1000, |_| true);
        assert_eq!(first.address, 0x1000);
    }

    #[test]
    fn a_function_leads_nowhere_else() {
        assert_eq!(target(&[RET]), 0x1000);
        assert_eq!(target(&[ADD_X16_X16_0X18, BR_X16]), 0x1000, "a register it does not set");
        // An endless jump to itself ends.
        assert_eq!(target(&[0x1400_0000]), 0x1000);
    }

    #[test]
    fn a_message_stub_gives_its_selector() {
        let words = [ADRP_X1_2_PAGES, LDR_X1_X1_0X18, ADRP_X16_2_PAGES, ADD_X16_X16_0X18, BR_X16];
        let found = follow(&a64(&words), Code::Aarch64, 0x1000, nowhere);
        assert_eq!(found, Destination { address: 0x3018, selector: Some(0x9000) });
    }

    #[test]
    fn an_x86_64_stub_leads_through_its_slot() {
        // jmp *0x12(%rip), then the slot at 0x1018.
        let mut bytes = vec![0xff, 0x25, 0x12, 0, 0, 0];
        bytes.resize(0x18, 0);
        bytes.extend(0x7000_u64.to_le_bytes());
        assert_eq!(follow(&Flat(0x1000, bytes), Code::X86_64, 0x1000, nowhere).address, 0x7000);
        let jump = Flat(0x1000, vec![0xe9, 0xfb, 0xff, 0xff, 0xff]);
        assert_eq!(follow(&jump, Code::X86_64, 0x1000, nowhere).address, 0x1000);
        assert_eq!(
            follow(&Flat(0, vec![0xff, 0x25]), Code::X86_64, 0, nowhere).address,
            0,
            "cut off"
        );
    }

    #[test]
    fn any_code_is_followed_to_an_end() {
        bolero::check!().with_type::<(Vec<u8>, bool)>().for_each(|(bytes, is_arm)| {
            let code = if *is_arm { Code::Aarch64 } else { Code::X86_64 };
            follow(&Flat(0x1000, bytes.clone()), code, 0x1000, nowhere);
        });
    }
}
