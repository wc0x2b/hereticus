//! What one function of a binary refers to: the functions that it calls, and
//! the addresses that its code forms.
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
//! use hereticus_match::references::{Reference, Destination, call_sites_of};
//! use hereticus_match::xrefs::XrefKind;
//!
//! let code: Vec<u8> = [0x9400_0002_u32, 0xd65f_03c0, 0xd65f_03c0] // bl $+0x8; ret; ret
//!     .iter()
//!     .flat_map(|word| word.to_le_bytes())
//!     .collect();
//! let binary = Binary::parse_raw(&code, 0x1000, Isa::Aarch64).expect("the code reads");
//! let calls = call_sites_of(&binary, 0).expect("each address names one place");
//! let to = Destination::Function(1);
//! assert_eq!(calls, [Reference { from: 0x1000, kind: XrefKind::Call, to }]);
//! ```

use core::ops::Range;
use std::collections::BTreeMap;

use hereticus_arch::Arch;
use hereticus_il::Operand;
use hereticus_il::arch::{Insn, lift_named};
use hereticus_image::{Binary, Isa, stable_name};
use hereticus_memory::Contents;
use hereticus_recovery::arch::{CallTarget, decode_all};

use crate::xrefs::{
    Reader, XrefError, XrefKind, code_address, function_at, joined_half, loads_from, local_entry,
    predecessors, range_of, reads_whole_pool_words, target_of, transfer_kind,
};

/// One place in a function that refers to an address or to a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    /// The address of the instruction.
    pub from: u64,
    /// [`XrefKind::Call`], [`XrefKind::Jump`] or [`XrefKind::Branch`] for a
    /// call or a tail call, and [`XrefKind::Address`] for code that forms an
    /// address, or that reads or writes there.
    pub kind: XrefKind,
    pub to: Destination,
}

/// What a reference goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// A function of the same binary, by its index.
    Function(usize),
    /// A function or a variable of another binary, by the name that the linker
    /// uses.
    Import(String),
    /// Data, or code that is in no function of the binary, as a ROM routine
    /// that a firmware image calls. In an unlinked object, data has no
    /// address yet, so this is where a view places it: see
    /// [`Links::unlinked`](hereticus_image::Links::unlinked).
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
pub fn call_sites_of(binary: &Binary, index: usize) -> Result<Vec<Reference>, XrefError> {
    Ok(calls_from(Reader::new(binary)?, index))
}

/// [`call_sites_of`], for a binary that is open to read.
pub(crate) fn calls_from(reader: Reader, index: usize) -> Vec<Reference> {
    let (insns, contents) = decode(reader.binary, index);
    if contents == Contents::Data {
        return Vec::new();
    }
    let caller = Caller::new(reader, index, &insns);
    (0..insns.len()).filter_map(|at| caller.call_at(at)).collect()
}

/// Everything that the code of the function `index` of `binary` refers to, in
/// the order of the addresses of its instructions, one for each.
///
/// This gives what [`call_sites_of`] gives, and each instruction that forms an
/// address or reaches memory there. A load of a slot that the loader fills
/// gives what the slot points at. Jumps inside the function are left out, and
/// so is the load of a callee just before its call, as PIC code of MIPS does.
///
/// # Panics
///
/// Panics if `binary` has no function `index`.
pub fn references_of(binary: &Binary, index: usize) -> Result<Vec<Reference>, XrefError> {
    let (insns, contents) = decode(binary, index);
    if contents == Contents::Data {
        return Ok(Vec::new());
    }
    let caller = Caller::new(Reader::new(binary)?, index, &insns);
    let addresses = Addresses::new(&caller);
    let mut references: Vec<Reference> = Vec::new();
    for at in 0..insns.len() {
        if let Some(call) = caller.call_at(at) {
            let is_transfer = |before: &Reference| before.kind != XrefKind::Address;
            let since_call = references.iter().rposition(is_transfer).map_or(0, |last| last + 1);
            let loads_callee = |before: &Reference| before.to == call.to;
            if let Some(load) = references[since_call..].iter().rposition(loads_callee) {
                references.remove(since_call + load);
            }
            references.push(call);
        } else if let Some(address) = addresses.reference_at(at) {
            references.push(address);
        }
    }
    Ok(references)
}

fn decode(binary: &Binary, index: usize) -> (Vec<Insn>, Contents) {
    let function = &binary.functions[index];
    let arch = binary.isa_of(function).arch();
    let (insns, _) = decode_all(arch, &function.code, function.address);
    let contents = arch.contents(&function.code, &insns, &binary.addresses);
    (insns, contents)
}

/// The code of the function whose references are asked for.
struct Caller<'a> {
    reader: Reader<'a>,
    isa: Isa,
    arch: &'a dyn Arch,
    range: Range<u64>,
    insns: &'a [Insn],
    /// The address that each instruction forms.
    formed: Vec<Option<u64>>,
    /// Where each call goes, by the index of its instruction.
    targets: BTreeMap<usize, CallTarget>,
}

impl<'a> Caller<'a> {
    fn new(reader: Reader<'a>, index: usize, insns: &'a [Insn]) -> Self {
        let binary = reader.binary;
        let function = &binary.functions[index];
        let isa = binary.isa_of(function);
        let arch: &dyn Arch = isa.arch();
        let register_slots = arch.register_call_slots(insns);
        let targets = register_slots
            .into_iter()
            .map(|(at, slot)| (at, CallTarget::Slot(slot)))
            .chain(arch.call_targets(insns).into_iter().filter_map(|(at, to)| Some((at, to?))))
            .collect();
        Self {
            reader,
            isa,
            arch,
            range: range_of(function),
            insns,
            formed: reader.formed_addresses(arch, function, insns),
            targets,
        }
    }

    fn call_at(&self, index: usize) -> Option<Reference> {
        let insn = &self.insns[index];
        let kind = transfer_kind(insn)?;
        let to = match self.reader.relocation_at(insn) {
            Some(name) => self.relocated(insn, name?)?,
            None => self.reached_from(index, kind)?,
        };
        Some(Reference { from: insn.address, kind, to })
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

/// The addresses that the code of a function forms.
struct Addresses<'a> {
    caller: &'a Caller<'a>,
    /// The address that each instruction forms from the global offset table.
    from_table: Vec<Option<u64>>,
    /// The word of a literal pool that an instruction loads, by its index.
    pools: BTreeMap<usize, u64>,
    /// The instructions that can run just before each one, where the code can
    /// join two halves of an address across a branch.
    predecessors: Option<Vec<Vec<usize>>>,
}

impl<'a> Addresses<'a> {
    fn new(caller: &'a Caller<'a>) -> Self {
        let Caller { reader, isa, arch, insns, .. } = *caller;
        let binary = reader.binary;
        let pools = match reads_whole_pool_words(isa) {
            true => arch.counter_loads(insns),
            false => Vec::new(),
        };
        let index_of = |from: u64| insns.binary_search_by_key(&from, |insn| insn.address).ok();
        Self {
            caller,
            from_table: arch.addresses_from_table(
                insns,
                &binary.addresses,
                binary.links.global_table(),
            ),
            pools: pools.into_iter().filter_map(|(at, pool)| Some((index_of(at)?, pool))).collect(),
            predecessors: reader.splits_addresses(isa).then(|| predecessors(arch, insns)),
        }
    }

    fn reference_at(&self, index: usize) -> Option<Reference> {
        let to = match self.pools.get(&index) {
            Some(&pool) => self.pointed_at_by(pool).or_else(|| self.address_in(pool))?,
            None => self.place(index)?,
        };
        let from = self.caller.insns[index].address;
        Some(Reference { from, kind: XrefKind::Address, to })
    }

    /// What the instruction at `index` forms the address of, or loads from a
    /// slot that the loader fills.
    fn place(&self, index: usize) -> Option<Destination> {
        let Caller { reader, isa, insns, .. } = *self.caller;
        let insn = &insns[index];
        let links = &reader.binary.links;
        let address = self.caller.formed[index]
            .filter(|&address| reader.is_address(isa, insn, address))
            .or(self.from_table[index])
            .or_else(|| reader.displacement(isa, insn))
            .or_else(|| self.joined_address(index))?;
        // PIC code makes the address of the table only to reach what is in it.
        // The global pointer of MIPS can be past all that is loaded.
        let is_place = reader.is_unlinked() || reader.is_loaded(address);
        if !is_place || links.global_table() == Some(address) {
            return None;
        }
        if loads_from(isa, insn) {
            if let Some(held) = self.pointed_at_by(address) {
                return Some(held);
            }
            if self.loads_page(index, address) {
                return None;
            }
        }
        // A32 code can make the address of a slot, and load through it later.
        let import = links.slot_name(address).map(|name| self.caller.named(name));
        match import {
            Some(import @ Destination::Import(_)) => Some(import),
            Some(Destination::Function(_) | Destination::Address(_)) | None => {
                Some(self.at(address))
            }
        }
    }

    /// Whether the MIPS instruction at `index` loads from `slot` the page of a
    /// local address, which an instruction after it adds the lower half to.
    fn loads_page(&self, index: usize, slot: u64) -> bool {
        /// How far ahead the other half can be, as a compiler schedules
        /// other code between.
        const LOOK_AHEAD: usize = 16;
        let Caller { reader, isa, insns, .. } = *self.caller;
        let has_pages = matches!(
            isa,
            Isa::Mips32
                | Isa::Mips32Be
                | Isa::Mips16
                | Isa::Mips16Be
                | Isa::Mips64
                | Isa::Mips64Be
                | Isa::MipsN32
                | Isa::MipsN32Be
        );
        if !has_pages || reader.word_at(slot).is_none_or(|page| page & 0xffff != 0) {
            return false;
        }
        let writes = lift_named(&insns[index]).map(|named| named.lifted.writes);
        (index + 1..insns.len()).take(LOOK_AHEAD).any(|at| {
            self.caller.formed[at].is_some()
                && joined_half(&insns[at])
                    .is_some_and(|(base, _)| writes.as_ref().is_some_and(|to| to.contains(base)))
        })
    }

    /// What the loader makes the word at `slot` point at.
    fn pointed_at_by(&self, slot: u64) -> Option<Destination> {
        let links = &self.caller.reader.binary.links;
        match (links.slot_address(slot), links.slot_name(slot)) {
            (Some(address), _) => Some(self.at(address)),
            (None, Some(name)) => Some(self.caller.named(name)),
            (None, None) => None,
        }
    }

    /// What the word `pool` of a literal pool is the address of. Where the
    /// binary loads at 0, a small number looks the same as an address.
    fn address_in(&self, pool: u64) -> Option<Destination> {
        let reader = self.caller.reader;
        let address = reader.word_at(pool).filter(|&address| reader.is_loaded(address))?;
        reader.binary.addresses.starts_high().then(|| self.at(address))
    }

    fn at(&self, address: u64) -> Destination {
        self.caller.entered_at(address).unwrap_or(Destination::Address(address))
    }

    /// The address whose lower half the instruction at `index` adds to an
    /// upper half made before a branch, where each path makes the same one.
    fn joined_address(&self, index: usize) -> Option<u64> {
        let Caller { reader, isa, insns, .. } = *self.caller;
        let predecessors = self.predecessors.as_ref()?;
        let (base, low) = joined_half(&insns[index])?;
        let uppers =
            reader.upper_halves(isa, insns, &self.caller.formed, predecessors, (index, base));
        let (&upper, others) = uppers.split_first()?;
        let address = u64::from(upper.wrapping_add(low));
        // A variable that holds 0 until the code sets it is no upper half.
        (upper != 0 && others.iter().all(|&other| other == upper)).then_some(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xrefs::xrefs_to;
    use XrefKind::{Branch, Call, Jump};
    use hereticus_image::Links;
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

    fn addresses(binary: &Binary, index: usize) -> Vec<(u64, Destination)> {
        let references = references_of(binary, index).expect("each address names one place");
        let formed = references.into_iter().filter(|at| at.kind == XrefKind::Address);
        formed.map(|at| (at.from, at.to)).collect()
    }

    #[test]
    fn code_refers_to_data_and_to_functions() {
        let mut binary = image(vec![
            function(
                "caller",
                BASE,
                &[
                    0x9000_0000, // 0x1000 adrp x0, 0x1000
                    0x9100_5000, // 0x1004 add x0, x0, #0x14
                    0x9000_0001, // 0x1008 adrp x1, 0x1000
                    0x9100_6021, // 0x100c add x1, x1, #0x18
                    RET,
                ],
            ),
            function("callee", BASE + 0x14, &[RET]),
            function("text", BASE + 0x18, &[0x7478_6574]),
        ]);
        binary.functions.pop();
        assert_eq!(
            addresses(&binary, 0),
            [(0x1004, Destination::Function(1)), (0x100c, Destination::Address(0x1018))]
        );
        assert_eq!(calls(&binary, 0), []);
    }

    /// An image of `isa` at `base` that holds `code`, with its first `length`
    /// bytes as the one function.
    fn one_function(isa: Isa, base: u64, code: &[u8], length: usize) -> Binary {
        let mut binary = Binary::parse_raw(code, base, isa).expect("the code reads");
        let code = code[..length].to_vec();
        binary.functions = vec![Function { name: "f".into(), address: base, code }];
        binary
    }

    #[test]
    fn a_literal_pool_holds_an_address_or_a_number() {
        const HIGH: u64 = 0x4008_0000;
        let pool = |word: u32| bytes(&[0x5800_0040, RET, word, 0, 0]); // ldr x0, $+0x8; ret
        let held = one_function(Isa::Aarch64, HIGH, &pool(0x4008_0010), 8);
        assert_eq!(addresses(&held, 0), [(HIGH, Destination::Address(0x4008_0010))]);
        let number = one_function(Isa::Aarch64, HIGH, &pool(0x10), 8);
        assert_eq!(addresses(&number, 0), []);
        let small = one_function(Isa::Aarch64, 0, &pool(0x10), 8);
        assert_eq!(addresses(&small, 0), [], "a number in code that loads at 0");
    }

    #[test]
    fn halves_of_an_address_join_where_each_path_makes_one_upper_half() {
        const KERNEL: u64 = 0x8001_0000;
        let mut code = [
            0x3c06_8001, // 0x00 lui a2, 0x8001
            0x1080_0003, // 0x04 beqz a0, 0x14
            0x0000_0000, // 0x08 nop
            0x03e0_0008, // 0x0c jr ra
            0x2406_0000, // 0x10 li a2, 0
            0x03e0_0008, // 0x14 jr ra
            0x24c6_0020, // 0x18 addiu a2, a2, 0x20
            0,           // 0x1c
            0,           // 0x20 the target
        ];
        let joined = |code: &[u32]| {
            addresses(&one_function(Isa::Mips32, KERNEL, &bytes(code), 0x1c), 0)
                .into_iter()
                .filter(|(from, _)| *from == KERNEL + 0x18)
                .collect::<Vec<_>>()
        };
        assert_eq!(joined(&code), [(KERNEL + 0x18, Destination::Address(KERNEL + 0x20))]);
        code[2] = 0x2406_0000; // li a2, 0, in the delay slot
        assert_eq!(joined(&code), []);
    }

    #[test]
    fn an_index_into_a_table_of_x86_refers_to_the_table() {
        const KERNEL: u64 = 0xc100_0000;
        let code = [0x0f, 0xb6, 0x89, 0x10, 0, 0, 0xc1, 0xc3]; // movzx ecx, [ecx + 0xc1000010]; ret
        let image = [code.as_slice(), &[0; 0x20]].concat();
        let binary = one_function(Isa::X86, KERNEL, &image, code.len());
        assert_eq!(addresses(&binary, 0), [(KERNEL, Destination::Address(KERNEL + 0x10))]);
    }

    /// PIC code of MIPS loads the callee from its slot before the call.
    #[test]
    fn a_load_of_a_callee_is_part_of_its_call() {
        let code = [0x48, 0x8b, 0x05, 1, 0, 0, 0, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0]; // mov rax, [rip + 1]; ret
        let call = [0x48, 0x8b, 0x05, 9, 0, 0, 0, 0xff, 0x15, 3, 0, 0, 0, 0xc3]; // the same; call [rip + 3]; ret
        let references = |code: &[u8], slot: u64| {
            let mut binary = Binary::parse_raw(code, BASE, Isa::X86_64).expect("the code reads");
            binary.functions =
                vec![Function { name: "f".into(), address: BASE, code: code.to_vec() }];
            let slots = BTreeMap::from([(slot, "alpha".to_string())]);
            binary.links = Links::of_parts(vec![(slot, vec![0; 8])], slots);
            references_of(&binary, 0).expect("each address names one place")
        };
        let to = || Destination::Import("alpha".into());
        let load = Reference { from: BASE, kind: XrefKind::Address, to: to() };
        assert_eq!(references(&code[..8], BASE + 8), [load]);
        let call_of_it = Reference { from: BASE + 7, kind: Call, to: to() };
        assert_eq!(references(&call, BASE + 16), [call_of_it]);
    }

    /// `xrefs_to` finds each reference that `references_of` gives, in any
    /// code.
    #[test]
    fn each_reference_is_one_to_its_destination() {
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
                let references =
                    references_of(&binary, index).expect("each address names one place");
                for Reference { from, kind, to } in references {
                    let address = match to {
                        Destination::Function(to) => binary.functions[to].address,
                        Destination::Address(to) => to,
                        Destination::Import(_) => continue,
                    };
                    // A call can go to code that the image does not hold.
                    let Ok(xrefs) = xrefs_to(&binary, address) else {
                        assert_eq!(kind, Call, "{from:#x} refers to {address:#x}");
                        continue;
                    };
                    assert!(
                        xrefs.iter().any(|xref| (xref.from, xref.kind) == (from, kind)),
                        "{kind:?} at {from:#x}: {xrefs:x?}"
                    );
                }
            }
        });
    }
}
