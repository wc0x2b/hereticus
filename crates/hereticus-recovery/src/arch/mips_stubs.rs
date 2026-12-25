//! The lazy binding stubs of MIPS.
//!
//! A MIPS executable calls an import through a stub that GNU `ld` writes
//! into `.MIPS.stubs`, one for each import, in MIPS32 even where the code
//! around it is MIPS16e:
//!
//! ```text
//! lw    t9, -0x7ff0(gp)   ; the lazy resolver
//! move  t7, ra
//! jalr  t9
//! li    t8, index         ; the dynamic symbol it resolves, in the delay slot
//! ```
//!
//! n64 code loads the resolver with `ld`, and `daddiu` or `ori` loads the
//! index. `t7` of o32 is register 15, which n32 and n64 name `t3`.
//!
//! `sstrip` removes the section headers, so nothing names the stubs. Read
//! as MIPS16e they decode as nothing a compiler emits, and run together;
//! read by their order, an import added moves every stub after it.

use super::LazyStub;
use hereticus_il::arch::mips::{Mips32, Mode};

/// The words of a stub, but for the last.
const LOAD_RESOLVER: u32 = 0x8f99_8010;
/// `ld t9, -0x7ff0(gp)`.
const LOAD_RESOLVER_64: u32 = 0xdf99_8010;
/// `move t7, ra`, written as `or` by newer `ld`, as `addu` or `daddu` by
/// older.
const SAVE_RETURN: [u32; 3] = [0x03e0_7825, 0x03e0_7821, 0x03e0_782d];
const CALL_RESOLVER: u32 = 0x0320_f809;
/// `li t8, index` as `addiu t8, zero, index`, as `ori t8, zero, index`, or
/// as `daddiu t8, zero, index`, with the index in the low half.
const LOAD_INDEX: [u32; 3] = [0x2418_0000, 0x3418_0000, 0x6418_0000];
/// The bytes of a stub.
const STUB_LENGTH: u64 = 16;

/// Every lazy binding stub in `code`, at `base`, in address order.
pub(super) fn lazy_stubs(base: u64, code: &[u8], arch: Mips32) -> Vec<LazyStub> {
    let load_resolver = match arch.mode() {
        Mode::N64 => LOAD_RESOLVER_64,
        Mode::Bits32 | Mode::N32 => LOAD_RESOLVER,
    };
    let word = |offset: usize| -> Option<u32> {
        let bytes: [u8; 4] = code.get(offset..offset + 4)?.try_into().ok()?;
        Some(arch.order().read_word(bytes))
    };
    // Stubs are aligned to their words, so only aligned offsets are tried.
    let first = ((4 - base % 4) % 4) as usize;
    (first..code.len())
        .step_by(4)
        .filter_map(|offset| {
            let load_index = word(offset + 12)?;
            let is_stub = word(offset)? == load_resolver
                && SAVE_RETURN.contains(&word(offset + 4)?)
                && word(offset + 8)? == CALL_RESOLVER
                && LOAD_INDEX.contains(&(load_index & 0xffff_0000));
            let address = base + offset as u64;
            is_stub.then(|| LazyStub {
                range: address..address + STUB_LENGTH,
                symbol: u64::from(load_index & 0xffff),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hereticus_il::arch::ByteOrder;

    fn words(words: &[u32], order: ByteOrder) -> Vec<u8> {
        words
            .iter()
            .flat_map(|word| match order {
                ByteOrder::Little => word.to_le_bytes(),
                ByteOrder::Big => word.to_be_bytes(),
            })
            .collect()
    }

    /// Two stubs after a word of other code, in both byte orders, and a
    /// stub cut short at the end.
    #[test]
    fn finds_each_stub_and_its_symbol() {
        let code = [
            0x0000_0000,
            LOAD_RESOLVER,
            SAVE_RETURN[0],
            CALL_RESOLVER,
            0x2418_0012,
            LOAD_RESOLVER,
            SAVE_RETURN[1],
            CALL_RESOLVER,
            0x3418_0013,
            LOAD_RESOLVER,
            SAVE_RETURN[0],
        ];
        for arch in [Mips32::BIG, Mips32::LITTLE, Mips32::BIG_N32, Mips32::LITTLE_N32] {
            let found = lazy_stubs(0x1000, &words(&code, arch.order()), arch);
            assert_eq!(
                found,
                [
                    LazyStub { range: 0x1004..0x1014, symbol: 0x12 },
                    LazyStub { range: 0x1014..0x1024, symbol: 0x13 },
                ]
            );
        }
    }

    /// The stubs of n64, as GNU `ld` 2.44 writes them, and one of n32 code,
    /// which n64 code holds none of.
    #[test]
    fn finds_the_stubs_of_n64() {
        let code = [
            LOAD_RESOLVER_64,
            SAVE_RETURN[0],
            CALL_RESOLVER,
            0x6418_0074,
            LOAD_RESOLVER,
            SAVE_RETURN[0],
            CALL_RESOLVER,
            0x2418_0070,
        ];
        for arch in [Mips32::BIG_N64, Mips32::LITTLE_N64] {
            let found = lazy_stubs(0x1000, &words(&code, arch.order()), arch);
            assert_eq!(found, [LazyStub { range: 0x1000..0x1010, symbol: 0x74 }]);
        }
    }

    /// A call through the resolver slot in a function, with another word
    /// after `jalr`, is no stub.
    #[test]
    fn a_plain_call_is_no_stub() {
        let code = [LOAD_RESOLVER, SAVE_RETURN[0], CALL_RESOLVER, 0x0000_0000];
        assert!(lazy_stubs(0, &words(&code, ByteOrder::Big), Mips32::BIG).is_empty());
        assert!(lazy_stubs(0, &[], Mips32::BIG).is_empty());
    }
}
