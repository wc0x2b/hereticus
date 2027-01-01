//! The calls that one function of a binary makes, and what each one reaches.
//!
//! [`xrefs_to`](crate::xrefs::xrefs_to) goes the other way: it lists the
//! places that refer to one address.
//!
//! # Example
//!
//! Find what a function calls:
//!
//! ```
//! use hereticus_image::{Binary, Isa};
//! use hereticus_match::call_sites::{CallSite, Destination, call_sites_of};
//! use hereticus_match::xrefs::XrefKind;
//!
//! let code: Vec<u8> = [0x9400_0002_u32, 0xd65f_03c0, 0xd65f_03c0] // bl $+0x8; ret; ret
//!     .iter()
//!     .flat_map(|word| word.to_le_bytes())
//!     .collect();
//! let binary = Binary::parse_raw(&code, 0x1000, Isa::Aarch64).expect("the code reads");
//! let calls = call_sites_of(&binary, 0).expect("each address names one place");
//! let to = Destination::Function(1);
//! assert_eq!(calls, [CallSite { from: 0x1000, kind: XrefKind::Call, to }]);
//! ```

use core::ops::Range;
use std::collections::BTreeMap;

use hereticus_arch::Arch;
use hereticus_il::Operand;
use hereticus_il::arch::{Insn, lift_named};
use hereticus_image::{Binary, stable_name};
use hereticus_memory::Contents;
use hereticus_recovery::arch::{CallTarget, decode_all};

use crate::xrefs::{
    Reader, XrefError, XrefKind, code_address, function_at, local_entry, range_of, target_of,
    transfer_kind,
};

/// One place in a function that calls another, or that jumps to it as a tail
/// call does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallSite {
    /// The address of the instruction.
    pub from: u64,
    /// [`XrefKind::Call`], or [`XrefKind::Jump`] or [`XrefKind::Branch`] for
    /// a tail call.
    pub kind: XrefKind,
    pub to: Destination,
}

/// What a call reaches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// A function of the same binary, by its index.
    Function(usize),
    /// A function of another binary, by the name that the linker uses.
    Import(String),
    /// Code that is in no function of the binary, as a ROM routine that a
    /// firmware image calls.
    Address(u64),
}

/// The calls and tail calls of the function `index` of `binary`, in the order
/// of their addresses.
///
/// A call through a pointer whose value the code does not show is left out. A
/// call through a stub or a slot of the global offset table gives the function
/// behind it.
///
/// # Panics
///
/// Panics if `binary` has no function `index`.
pub fn call_sites_of(binary: &Binary, index: usize) -> Result<Vec<CallSite>, XrefError> {
    Ok(calls_from(Reader::new(binary)?, index))
}

/// [`call_sites_of`], for a binary that is open to read.
pub(crate) fn calls_from(reader: Reader, index: usize) -> Vec<CallSite> {
    let binary = reader.binary;
    let function = &binary.functions[index];
    let arch = binary.isa_of(function).arch();
    let (insns, _) = decode_all(arch, &function.code, function.address);
    if arch.contents(&function.code, &insns, &binary.addresses) == Contents::Data {
        return Vec::new();
    }
    let register_slots = arch.register_call_slots(&insns);
    let targets = register_slots
        .into_iter()
        .map(|(at, slot)| (at, CallTarget::Slot(slot)))
        .chain(arch.call_targets(&insns).into_iter().filter_map(|(at, to)| Some((at, to?))))
        .collect();
    let caller = Caller {
        reader,
        arch,
        range: range_of(function),
        formed: reader.formed_addresses(arch, function, &insns),
        targets,
        insns: &insns,
    };
    (0..insns.len()).filter_map(|at| caller.call_at(at)).collect()
}

/// The code of the function whose calls are asked for.
struct Caller<'a> {
    reader: Reader<'a>,
    arch: &'a dyn Arch,
    range: Range<u64>,
    insns: &'a [Insn],
    /// The address that each instruction forms.
    formed: Vec<Option<u64>>,
    /// Where each call goes, by the index of its instruction.
    targets: BTreeMap<usize, CallTarget>,
}

impl Caller<'_> {
    fn call_at(&self, index: usize) -> Option<CallSite> {
        let insn = &self.insns[index];
        let kind = transfer_kind(insn)?;
        let to = match self.reader.relocation_at(insn) {
            Some(name) => self.relocated(insn, name?)?,
            None => self.reached_from(index, kind)?,
        };
        Some(CallSite { from: insn.address, kind, to })
    }

    /// What `insn` of an unlinked object reaches, where a relocation in it
    /// names `name`.
    fn relocated(&self, insn: &Insn, name: &str) -> Option<Destination> {
        // In `call [rip + handler]`, the relocation names the pointer and not
        // the function that it holds.
        let reads_pointer = target_of(insn).is_none()
            && lift_named(insn).is_some_and(|named| {
                named
                    .lifted
                    .operands
                    .iter()
                    .any(|operand| matches!(operand, Operand::Memory { .. }))
            });
        match self.named(name) {
            Destination::Import(_) if reads_pointer => None,
            to => Some(to),
        }
    }

    fn reached_from(&self, index: usize, kind: XrefKind) -> Option<Destination> {
        let insn = &self.insns[index];
        let target = target_of(insn);
        let stays = target.is_some_and(|target| self.range.contains(&target));
        if stays && kind != XrefKind::Call {
            return None;
        }
        self.targets
            .get(&index)
            .and_then(|&callee| self.reached_by(index, callee))
            .or_else(|| self.reached_by(index, CallTarget::Address(target?)))
            .or_else(|| {
                // A call into its own function only reads the program counter.
                let target = target.filter(|_| kind == XrefKind::Call && !stays)?;
                Some(Destination::Address(code_address(self.reader.binary, target)))
            })
    }

    /// The function that a call at `index` to `callee` reaches.
    fn reached_by(&self, index: usize, callee: CallTarget) -> Option<Destination> {
        let links = &self.reader.binary.links;
        match callee {
            CallTarget::Address(address) => self
                .reader
                .table_stub_callee(self.arch, self.insns, &self.formed, (index, address))
                .or_else(|| links.stub_callee(self.arch, address))
                .map(|name| self.named(name))
                .or_else(|| self.entered_at(links.stub_target(self.arch, address)?))
                .or_else(|| self.entered_at(address)),
            CallTarget::Slot(slot) => self.held_at(slot),
            CallTarget::PageOffset { slot, offset } => {
                let page = self.reader.word_at(slot)?;
                self.entered_at((page as u32).wrapping_add(offset as u32).into())
            }
        }
    }

    /// The function that the word at `slot` points at, as the loader leaves
    /// it.
    fn held_at(&self, slot: u64) -> Option<Destination> {
        let links = &self.reader.binary.links;
        let named = links.slot_name(slot).map(|name| self.named(name));
        match named {
            Some(Destination::Function(index)) => Some(Destination::Function(index)),
            // Before the loader runs, the word of an import points at the
            // stub that binds it.
            Some(import) => {
                links.slot_address(slot).and_then(|at| self.entered_at(at)).or(Some(import))
            }
            None => links
                .slot_address(slot)
                .or_else(|| self.reader.word_at(slot))
                .and_then(|at| self.entered_at(at)),
        }
    }

    /// The function that the linker calls `name`.
    fn named(&self, name: &str) -> Destination {
        let name = stable_name(name);
        self.reader
            .binary
            .functions
            .iter()
            .position(|function| {
                function.name == name && self.reader.is_linked_by_name(function.address)
            })
            .map_or_else(|| Destination::Import(name.to_string()), Destination::Function)
    }

    /// The function that a call to `address` enters. Of aliases, the first.
    fn entered_at(&self, address: u64) -> Option<Destination> {
        let binary = self.reader.binary;
        let address = code_address(binary, address);
        let index = function_at(&binary.functions, address)?;
        let function = &binary.functions[index];
        let is_entry =
            function.address == address || local_entry(binary, function) == Some(address);
        is_entry.then_some(Destination::Function(index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xrefs::xrefs_to;
    use XrefKind::{Branch, Call, Jump};
    use hereticus_image::{Isa, Links};
    use hereticus_memory::{AddressSpace, Function};

    const BASE: u64 = 0x1000;
    const RET: u32 = 0xd65f_03c0;

    fn bytes(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    fn function(name: &str, address: u64, code: &[u32]) -> Function {
        Function { name: name.to_string(), address, code: bytes(code) }
    }

    /// A raw AArch64 image with `functions` in it.
    fn image(functions: Vec<Function>) -> Binary {
        let code: Vec<u8> =
            functions.iter().flat_map(|function| function.code.iter().copied()).collect();
        let binary = Binary::parse_raw(&code, BASE, Isa::Aarch64).expect("the code reads");
        Binary { functions, ..binary }
    }

    fn calls(binary: &Binary, index: usize) -> Vec<(u64, XrefKind, Destination)> {
        let calls = call_sites_of(binary, index).expect("each address names one place");
        calls.into_iter().map(|call| (call.from, call.kind, call.to)).collect()
    }

    #[test]
    fn calls_and_tail_calls_leave_the_function() {
        let binary = image(vec![
            function(
                "caller",
                BASE,
                &[
                    0x9400_0006, // 0x1000 bl 0x1018
                    0x3400_00a0, // 0x1004 cbz w0, 0x1018
                    0x3400_0040, // 0x1008 cbz w0, 0x1010
                    0xd63f_0100, // 0x100c blr x8
                    0x97ff_fffc, // 0x1010 bl 0x1000
                    0x1400_0001, // 0x1014 b 0x1018
                ],
            ),
            function("callee", BASE + 0x18, &[RET]),
        ]);
        let callee = || Destination::Function(1);
        assert_eq!(
            calls(&binary, 0),
            [
                (0x1000, Call, callee()),
                (0x1004, Branch, callee()),
                (0x1010, Call, Destination::Function(0)),
                (0x1014, Jump, callee()),
            ]
        );
        assert_eq!(calls(&binary, 1), []);
    }

    #[test]
    fn a_loop_and_a_read_of_the_program_counter_stay_in_the_function() {
        let binary = image(vec![function(
            "f",
            BASE,
            &[
                0x9400_0001, // 0x1000 bl 0x1004
                0x35ff_ffe0, // 0x1004 cbnz w0, 0x1000
                RET,
            ],
        )]);
        assert_eq!(calls(&binary, 0), []);
    }

    /// A tail jump into the middle of a function is no call of it.
    #[test]
    fn only_a_call_reaches_code_in_no_function() {
        let binary = image(vec![
            function("caller", BASE, &[0x9400_0400, 0x1400_0002]), // bl 0x2000; b 0x100c
            function("other", BASE + 8, &[0xd503_201f, RET]),
        ]);
        assert_eq!(calls(&binary, 0), [(BASE, Call, Destination::Address(0x2000))]);
    }

    /// A static function can have the name of an import.
    #[test]
    fn a_slot_names_an_import_or_an_exported_function() {
        let code = [0xff, 0x15, 0x02, 0, 0, 0, 0xc3]; // call [rip + 2], a slot at 0x1008; ret
        let mut binary = Binary::parse_raw(&code, BASE, Isa::X86_64).expect("the code reads");
        binary.functions = vec![
            Function { name: "caller".into(), address: BASE, code: code.to_vec() },
            Function { name: "alpha".into(), address: 0x2000, code: vec![0xc3] },
        ];
        let slots = BTreeMap::from([(BASE + 8, "alpha".to_string())]);
        binary.links = Links::of_parts(vec![(BASE + 8, vec![0; 8])], slots);
        assert_eq!(calls(&binary, 0), [(BASE, Call, Destination::Import("alpha".into()))]);
        binary.exported.insert(0x2000);
        assert_eq!(calls(&binary, 0), [(BASE, Call, Destination::Function(1))]);
    }

    /// The relocation of the first call names a pointer, whose function is
    /// not known, and that of the second names the callee.
    #[test]
    fn a_relocation_names_a_callee_or_a_pointer() {
        let code = [0xff, 0x15, 0, 0, 0, 0, 0xe8, 0xfc, 0xff, 0xff, 0xff, 0xc3]; // call [rip]; call $+1; ret
        let binary = Binary::parse_raw(&code, 0, Isa::X86_64).expect("the code reads");
        let sites = BTreeMap::from([(2, "handler".to_string()), (7, "report".to_string())]);
        let binary = Binary {
            functions: vec![Function { name: "f".into(), address: 0, code: code.to_vec() }],
            addresses: AddressSpace::none(),
            links: Links::default().with_sites(sites),
            ..binary
        };
        assert_eq!(calls(&binary, 0), [(6, Call, Destination::Import("report".into()))]);
    }

    #[test]
    fn an_unlinked_object_gives_the_calls_it_holds_whole() {
        let functions = vec![
            function("f", 0, &[0x9400_0000, RET]), // a `bl` that a linker has yet to fill
            function("g", 8, &[0x97ff_fffe, RET]), // bl 0
        ];
        let unlinked = |functions| Binary {
            functions,
            addresses: AddressSpace::none(),
            links: Default::default(),
            ..image(vec![function("f", BASE, &[RET])])
        };
        let binary = unlinked(functions);
        assert_eq!(calls(&binary, 0), []);
        assert_eq!(calls(&binary, 1), [(8, Call, Destination::Function(0))]);
        let clashing = unlinked(vec![function("f", 0, &[RET]), function("g", 0, &[0x9400_0000])]);
        assert_eq!(call_sites_of(&clashing, 0), Err(XrefError::SharedAddresses));
    }

    /// `xrefs_to` finds each call that `call_sites_of` gives, in any code.
    #[test]
    fn each_call_is_a_reference_to_its_callee() {
        const ISAS: [Isa; 8] = [
            Isa::Arm32,
            Isa::Thumb2,
            Isa::Aarch64,
            Isa::Mips32,
            Isa::Mips16,
            Isa::X86,
            Isa::PowerPc64Le,
            Isa::RiscV64,
        ];
        bolero::check!().with_type::<(Vec<u8>, u8)>().for_each(|(code, isa)| {
            let isa = ISAS[usize::from(*isa) % ISAS.len()];
            let Ok(binary) = Binary::parse_raw(code, BASE, isa) else { return };
            for index in 0..binary.functions.len() {
                for (from, kind, to) in calls(&binary, index) {
                    let Destination::Function(callee) = to else { continue };
                    let xrefs = xrefs_to(&binary, binary.functions[callee].address)
                        .expect("the callee is loaded");
                    assert!(
                        xrefs.iter().any(|xref| (xref.from, xref.kind) == (from, kind)),
                        "{kind:?} at {from:#x}: {xrefs:x?}"
                    );
                }
            }
        });
    }
}
