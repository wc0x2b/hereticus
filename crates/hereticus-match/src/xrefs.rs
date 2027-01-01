//! The references of one binary to an address of it: each instruction that
//! calls it, jumps to it or forms it, and each word of data that holds it.
//!
//! # Example
//!
//! Find the call of a function:
//!
//! ```
//! use hereticus_image::{Binary, Isa};
//! use hereticus_match::xrefs::{Xref, XrefKind, xrefs_to};
//!
//! let code: Vec<u8> = [0x9400_0002_u32, 0xd65f_03c0, 0xd65f_03c0] // bl $+0x8; ret; ret
//!     .iter()
//!     .flat_map(|word| word.to_le_bytes())
//!     .collect();
//! let binary = Binary::parse_raw(&code, 0x1000, Isa::Aarch64).expect("the code reads");
//! let xrefs = xrefs_to(&binary, 0x1008).expect("the address is loaded");
//! assert_eq!(xrefs, [Xref { from: 0x1000, kind: XrefKind::Call, function: Some(0) }]);
//! ```

use core::cmp::Reverse;
use core::ops::Range;
use std::collections::{BTreeMap, BTreeSet};

use hereticus_arch::Arch;
use hereticus_il::arch::{Insn, InsnKind, lift_named};
use hereticus_il::flow::successors;
use hereticus_il::{AccessKind, Op, Operand, Reg};
use hereticus_image::{Binary, Function, Isa, stable_name};
use hereticus_memory::{AddressSpace, Contents};
use hereticus_recovery::arch::{CallTarget, Memory, decode_all};
use rayon::prelude::*;

/// How a place refers to an address.
///
/// The order is the order of choice where one instruction refers to an
/// address in two ways.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum XrefKind {
    /// It calls the address, directly or through a stub or a slot of the
    /// global offset table.
    Call,
    /// It always jumps to the address, or can through a table of cases.
    Jump,
    /// It branches to the address on a condition.
    Branch,
    /// It forms the address, reads or writes there, or loads the address
    /// from a literal pool or from a word of data.
    Address,
    /// It is a word of data that holds the address.
    Pointer,
}

/// One reference to an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xref {
    /// The address of the instruction or of the word of data that refers.
    pub from: u64,
    pub kind: XrefKind,
    /// The index of the function that holds `from`, where one does.
    pub function: Option<usize>,
}

/// Why the references to an address cannot be found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XrefError {
    /// The binary loads nothing at the address.
    NotLoaded(u64),
    /// The binary is an unlinked object, whose data has no address yet, and
    /// no code is at the address.
    NoCodeAt(u64),
    /// The binary is an unlinked object in which two sections of code start
    /// at the same address, so an address names no one place.
    SharedAddresses,
}

impl core::fmt::Display for XrefError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotLoaded(address) => write!(f, "the binary loads nothing at {address:#x}"),
            Self::NoCodeAt(address) => write!(
                f,
                "no function holds {address:#x}, and only code has an address in an unlinked \
                 object"
            ),
            Self::SharedAddresses => write!(
                f,
                "two code sections of this unlinked object start at the same address, so an \
                 address names no one place; link the object first"
            ),
        }
    }
}

impl core::error::Error for XrefError {}

/// Whether the linker gave the addresses of a binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Linkage {
    Linked,
    /// An object whose relocations a linker still has to apply.
    Unlinked,
}

impl Linkage {
    fn of(binary: &Binary) -> Self {
        // A linked binary and a raw image always occupy addresses.
        match binary.addresses == AddressSpace::none() {
            true => Self::Unlinked,
            false => Self::Linked,
        }
    }
}

/// The references to `address` in `binary`, sorted by where they are, one
/// for each place.
///
/// A reference is to the address exactly: a branch into the middle of a
/// function is no reference to its start. Bit 0 of a pointer to T32 or
/// MIPS16e code says only the instruction set, so [`code_address`] drops it
/// from `address`, and a pointer with it set still refers to the code.
///
/// A call of the PLT stub of a function that the same binary defines refers
/// to the stub and to the function. An unlinked object gives no
/// [`XrefKind::Pointer`], as a linker still has to place its data.
pub fn xrefs_to(binary: &Binary, address: u64) -> Result<Vec<Xref>, XrefError> {
    let reader = Reader::new(binary)?;
    let address = reader.loaded_address(address)?;
    Ok(Targets::new(reader, vec![address]).references().remove(&address).unwrap_or_default())
}

/// The address of the code that a pointer `address` names in `binary`:
/// `address` without bit 0, where that bit says only the instruction set.
pub fn code_address(binary: &Binary, address: u64) -> u64 {
    match points_with_bit_0(binary, address & !1) {
        true => address & !1,
        false => address,
    }
}

/// Whether a pointer to `address` can have bit 0 set, as one to T32 or
/// MIPS16e code has.
fn points_with_bit_0(binary: &Binary, address: u64) -> bool {
    binary.isa.other_set().is_some() && function_at(&binary.functions, address).is_some()
}

pub(crate) fn range_of(function: &Function) -> Range<u64> {
    function.address..function.address.saturating_add(function.code.len() as u64)
}

/// The index of the function of `functions`, sorted by address, that holds
/// `address` and starts nearest before it. Of aliases, the first.
pub fn function_at(functions: &[Function], address: u64) -> Option<usize> {
    let end = functions.partition_point(|function| function.address <= address);
    let start = functions.get(end.checked_sub(1)?)?.address;
    let first = functions.partition_point(|function| function.address < start);
    (first..end).find(|&index| range_of(&functions[index]).contains(&address))
}

/// The functions of `functions`, sorted by address, that start at `address`:
/// more than one where a function has aliases.
pub(crate) fn functions_starting_at(functions: &[Function], address: u64) -> &[Function] {
    let first = functions.partition_point(|function| function.address < address);
    let end = functions.partition_point(|function| function.address <= address);
    &functions[first..end]
}

/// `ranges` in order, with those that overlap or touch joined.
fn merged_ranges<Ranges: Iterator<Item = Range<u64>>>(ranges: Ranges) -> Vec<Range<u64>> {
    let mut ranges: Vec<Range<u64>> = ranges.collect();
    ranges.sort_unstable_by_key(|range| range.start);
    ranges.into_iter().fold(Vec::new(), |mut merged, range| {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
        merged
    })
}

/// Whether one of `ranges`, as [`merged_ranges`] gives them, holds `address`.
fn holds(ranges: &[Range<u64>], address: u64) -> bool {
    let after = ranges.partition_point(|range| range.start <= address);
    after.checked_sub(1).is_some_and(|at| ranges[at].contains(&address))
}

/// Report whether two functions of an unlinked object hold different code at
/// one address, as those of two sections that both start at zero do.
fn share_addresses(functions: &[Function]) -> bool {
    let mut furthest: Option<&Function> = None;
    functions.iter().any(|function| {
        let clashes = furthest.is_some_and(|before| {
            let offset = usize::try_from(function.address - before.address).unwrap_or(usize::MAX);
            before
                .code
                .get(offset..)
                .is_some_and(|rest| rest.iter().zip(&function.code).any(|(one, two)| one != two))
        });
        if furthest.is_none_or(|before| range_of(before).end < range_of(function).end) {
            furthest = Some(function);
        }
        clashes
    })
}

/// A binary whose code is read for the addresses that it refers to.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a> {
    pub(crate) binary: &'a Binary,
    linkage: Linkage,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(binary: &'a Binary) -> Result<Self, XrefError> {
        let linkage = Linkage::of(binary);
        if linkage == Linkage::Unlinked && share_addresses(&binary.functions) {
            return Err(XrefError::SharedAddresses);
        }
        Ok(Self { binary, linkage })
    }

    /// `address` as [`code_address`] gives it, where the binary has something
    /// there.
    pub(crate) fn loaded_address(self, address: u64) -> Result<u64, XrefError> {
        let address = code_address(self.binary, address);
        let in_code = function_at(&self.binary.functions, address).is_some();
        match self.linkage {
            Linkage::Unlinked if !in_code => Err(XrefError::NoCodeAt(address)),
            Linkage::Linked if !in_code && !self.is_loaded(address) => {
                Err(XrefError::NotLoaded(address))
            }
            Linkage::Linked | Linkage::Unlinked => Ok(address),
        }
    }

    pub(crate) fn is_unlinked(self) -> bool {
        self.linkage == Linkage::Unlinked
    }

    /// The address that each of `insns`, the code of `function`, forms.
    pub(crate) fn formed_addresses(
        self,
        arch: &dyn Arch,
        function: &Function,
        insns: &[Insn],
    ) -> Vec<Option<u64>> {
        let context = hereticus_view::Context {
            links: &self.binary.links,
            space: &self.binary.addresses,
            functions: &self.binary.functions,
            paired: None,
            abi: self.binary.abi,
            calls: None,
        };
        hereticus_view::formed_addresses_in(arch, &function.code, insns, context)
    }

    /// Whether the linker uses the name of the function at `address` for
    /// that function alone. A name that no other binary sees can be the name
    /// of two functions.
    pub(crate) fn is_linked_by_name(self, address: u64) -> bool {
        self.linkage == Linkage::Unlinked || is_exported(self.binary, address)
    }

    pub(crate) fn word_at(self, address: u64) -> Option<u64> {
        let isa = self.binary.isa;
        self.binary.links.word_at(address, isa.address_width(), isa.byte_order())
    }

    /// The symbol that a relocation gives the transfer `insn` of an unlinked
    /// object, or `Some(None)` where one is there but names nothing known,
    /// so that the target `insn` holds is no target.
    pub(crate) fn relocation_at(self, insn: &Insn) -> Option<Option<&'a str>> {
        if self.linkage == Linkage::Linked {
            return None;
        }
        let end = insn.address + insn.bytes_len as u64;
        if let Some(name) = self.binary.links.site_name_in(insn.address, end) {
            return Some(Some(name));
        }
        is_unfilled(insn, target_of(insn)?).then_some(None)
    }

    /// The name of the function that the call at `index` of `insns` reaches
    /// through `stub`, where the stub reads the table that its caller holds,
    /// as the PIC stubs of 32-bit PowerPC do. The last write of the table
    /// register before the call forms the address of the table.
    pub(crate) fn table_stub_callee(
        self,
        arch: &dyn Arch,
        insns: &[Insn],
        formed: &[Option<u64>],
        (index, stub): (usize, u64),
    ) -> Option<&'a str> {
        let links = &self.binary.links;
        let register = arch.stub_table_register()?;
        links.bytes_at(stub).and_then(|code| arch.stub_table_offset(code))?;
        let writes = |insn: &Insn| {
            lift_named(insn).is_some_and(|named| named.lifted.writes.contains(register))
        };
        let table = (0..index).rev().find_map(|at| formed[at].filter(|_| writes(&insns[at])))?;
        links.stub_callee_through(arch, stub, table)
    }

    /// Whether `address`, which `insn` seems to form, is an address and not
    /// a number that is the same by chance.
    pub(crate) fn is_address(self, isa: Isa, insn: &Insn, address: u64) -> bool {
        if self.linkage == Linkage::Unlinked {
            return !is_unfilled(insn, address);
        }
        // x86 code that loads at 0 is PIC, so it holds an address only as
        // a distance from `rip` or from the global offset table.
        let holds_whole_addresses =
            !matches!(isa, Isa::X86 | Isa::X86_64) || self.binary.addresses.starts_high();
        holds_whole_addresses || reads_from_counter(insn)
    }

    /// Whether the binary loads data at `address`.
    pub(crate) fn is_loaded(self, address: u64) -> bool {
        self.binary.addresses.contains_formed(address)
            || self.binary.links.bytes_at(address).is_some()
    }

    /// The address in the operand of the x86 instruction `insn` that reaches
    /// memory there plus a register, as `movzx ecx, byte ptr [ecx + table]`
    /// reads a table at an index.
    pub(crate) fn displacement(self, isa: Isa, insn: &Insn) -> Option<u64> {
        // A displacement of 64-bit code is 32 bits with a sign, and one of
        // 32-bit code wraps.
        let mask = match isa {
            Isa::X86 => u64::from(u32::MAX),
            Isa::Arm32
            | Isa::Thumb2
            | Isa::Arm32Be8
            | Isa::Thumb2Be8
            | Isa::Arm32Be32
            | Isa::Thumb2Be32
            | Isa::Aarch64
            | Isa::Mips32
            | Isa::Mips32Be
            | Isa::Mips16
            | Isa::Mips16Be
            | Isa::X86_64
            | Isa::PowerPc
            | Isa::PowerPcLe
            | Isa::PowerPc64
            | Isa::PowerPc64Le
            | Isa::RiscV32
            | Isa::RiscV64
            | Isa::Mips64
            | Isa::Mips64Be
            | Isa::MipsN32
            | Isa::MipsN32Be => u64::MAX,
        };
        // PIC code, which loads at 0, adds a distance or a small number.
        let holds_addresses = matches!(isa, Isa::X86 | Isa::X86_64)
            && self.linkage == Linkage::Linked
            && self.binary.addresses.starts_high();
        if !holds_addresses {
            return None;
        }
        lift_named(insn)?.lifted.operands.iter().find_map(|operand| match *operand {
            Operand::Memory { base, offset: Some(offset), .. }
                if base != Some(Reg::ProgramCounter) =>
            {
                let address = offset as u64 & mask;
                self.is_loaded(address).then_some(address)
            }
            Operand::Reg(_)
            | Operand::Zero
            | Operand::Const(_)
            | Operand::Shifted { .. }
            | Operand::Memory { .. }
            | Operand::Target(_)
            | Operand::RegisterList(_)
            | Operand::Other => None,
        })
    }

    /// Whether code of `isa` can make the two halves of an address on two
    /// sides of a branch.
    pub(crate) fn splits_addresses(self, isa: Isa) -> bool {
        matches!(
            isa,
            Isa::Mips32
                | Isa::Mips32Be
                | Isa::MipsN32
                | Isa::MipsN32Be
                | Isa::PowerPc
                | Isa::PowerPcLe
        ) && self.linkage == Linkage::Linked
    }

    /// The upper halves of addresses that `register` can hold as the
    /// instruction at `index` of `insns` starts: on each path, what its last
    /// write makes, or loads from the global offset table.
    pub(crate) fn upper_halves(
        self,
        isa: Isa,
        insns: &[Insn],
        formed: &[Option<u64>],
        predecessors: &[Vec<usize>],
        (index, register): (usize, Reg),
    ) -> Vec<u32> {
        let mut uppers = Vec::new();
        let mut seen = vec![false; insns.len()];
        let mut ahead = predecessors[index].clone();
        while let Some(at) = ahead.pop() {
            if core::mem::replace(&mut seen[at], true) {
                continue;
            }
            let Some(named) = lift_named(&insns[at]) else { continue };
            if !named.lifted.writes.contains(register) {
                ahead.extend(&predecessors[at]);
                continue;
            }
            uppers.extend(self.upper_half(isa, &insns[at], formed[at]));
        }
        uppers
    }

    /// The upper half of an address that `insn`, which forms the address
    /// `formed`, leaves in the register that it writes.
    fn upper_half(self, isa: Isa, insn: &Insn, formed: Option<u64>) -> Option<u32> {
        let named = lift_named(insn)?;
        let upper = match (named.lifted.op, named.lifted.operands.as_slice()) {
            // PowerPC gives the constant shifted, and MIPS as `lui` holds it.
            (Op::Address, &[_, Operand::Const(half)]) => match isa {
                Isa::PowerPc | Isa::PowerPcLe => half as u32,
                _ => (half as u32) << 16,
            },
            (Op::Load, _) => self.word_at(formed?)? as u32,
            _ => return None,
        };
        (upper & 0xffff == 0).then_some(upper)
    }
}

/// The addresses whose references are asked for, and what names them.
pub(crate) struct Targets<'a> {
    reader: Reader<'a>,
    /// Sorted, with no address twice.
    addresses: Vec<u64>,
    /// The target of each place where a call from the same module enters a
    /// function past its start.
    local_entries: BTreeMap<u64, u64>,
    /// The targets that the linker calls by each name.
    names: BTreeMap<&'a str, Vec<u64>>,
    /// The loaded bytes, for the addresses that code loads.
    regions: Vec<(u64, &'a [u8])>,
}

impl<'a> Targets<'a> {
    pub(crate) fn new(reader: Reader<'a>, mut addresses: Vec<u64>) -> Self {
        addresses.sort_unstable();
        addresses.dedup();
        let mut local_entries = BTreeMap::new();
        let mut names: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
        for &address in &addresses {
            let here = functions_starting_at(&reader.binary.functions, address);
            if let Some(entry) = here.first().and_then(|first| local_entry(reader.binary, first)) {
                local_entries.insert(entry, address);
            }
            if here.iter().any(|function| !function.name.is_empty())
                && reader.is_linked_by_name(address)
            {
                for function in here.iter().filter(|function| !function.name.is_empty()) {
                    names.entry(&function.name).or_default().push(address);
                }
            }
        }
        Self { reader, addresses, local_entries, names, regions: reader.binary.links.regions() }
    }

    /// The references to each target that has one, sorted by where they are,
    /// one for each place.
    pub(crate) fn references(&self) -> BTreeMap<u64, Vec<Xref>> {
        let functions = &self.reader.binary.functions;
        let read: Vec<(Vec<Reference>, Contents)> =
            (0..functions.len()).into_par_iter().map(|index| self.read_function(index)).collect();
        let code = merged_ranges(
            functions
                .iter()
                .zip(&read)
                .filter(|(_, (_, contents))| *contents == Contents::Code)
                .map(|(function, _)| range_of(function)),
        );
        let mut found: Vec<Reference> = read.into_iter().flat_map(|(found, _)| found).collect();
        if self.reader.linkage == Linkage::Linked {
            found.extend(self.pointers(&code));
        }
        // Two symbols can cover one instruction, as an alias does. The
        // function that starts nearest before it names the place.
        let start_of = |xref: &Xref| Reverse(xref.function.map(|index| functions[index].address));
        found.par_sort_by_key(|Reference { to, xref }| {
            (*to, xref.from, xref.kind, start_of(xref), xref.function)
        });
        found.dedup_by_key(|Reference { to, xref }| (*to, xref.from));
        let mut references: BTreeMap<u64, Vec<Xref>> = BTreeMap::new();
        for Reference { to, xref } in found {
            references.entry(to).or_default().push(xref);
        }
        references
    }

    /// `address`, where it is a target.
    fn exactly(&self, address: u64) -> Option<u64> {
        // Most numbers are no address at all, and this runs for each word of
        // data.
        let is_near = (self.addresses.first()..=self.addresses.last()).contains(&Some(&address));
        (is_near && self.addresses.binary_search(&address).is_ok()).then_some(address)
    }

    /// The targets that a pointer that holds `value` points at.
    fn at(&self, value: u64) -> impl Iterator<Item = u64> + use<'a> {
        let without_bit_0 = (value & 1 == 1)
            .then(|| self.exactly(value & !1))
            .flatten()
            .filter(|&address| points_with_bit_0(self.reader.binary, address));
        self.exactly(value).into_iter().chain(without_bit_0)
    }

    /// The targets that a call or a jump to `address` enters.
    fn entered_at(&self, address: u64) -> impl Iterator<Item = u64> + use<'a> {
        self.at(address).chain(self.local_entries.get(&address).copied())
    }

    fn named(&self, name: &str) -> impl Iterator<Item = u64> + use<'_, 'a> {
        self.names.get(stable_name(name)).into_iter().flatten().copied()
    }

    /// The targets that the word at `slot`, as the loader leaves it, points
    /// at.
    fn held_at(&self, slot: u64) -> impl Iterator<Item = u64> + use<'_, 'a> {
        let links = &self.reader.binary.links;
        let by_name = links.slot_name(slot).into_iter().flat_map(|name| self.named(name));
        let by_address = links.slot_address(slot).into_iter().chain(self.reader.word_at(slot));
        by_name.chain(by_address.flat_map(|address| self.at(address)))
    }

    /// The targets that a call that goes to `callee` reaches.
    fn reached_by(&self, arch: &dyn Arch, callee: CallTarget) -> Vec<u64> {
        let links = &self.reader.binary.links;
        match callee {
            CallTarget::Address(address) => {
                let by_name = links.stub_callee(arch, address);
                let by_address = links.stub_target(arch, address);
                self.entered_at(address)
                    .chain(by_name.into_iter().flat_map(|name| self.named(name)))
                    .chain(by_address.into_iter().flat_map(|value| self.at(value)))
                    .collect()
            }
            CallTarget::Slot(slot) => self.held_at(slot).collect(),
            CallTarget::PageOffset { slot, offset } => self
                .reader
                .word_at(slot)
                .into_iter()
                .flat_map(|page| self.at((page as u32).wrapping_add(offset as u32).into()))
                .collect(),
        }
    }

    /// The targets whose stub the conditional branch at `index` of `insns`
    /// goes to, as a tail call after a test does. A stub lies outside the
    /// function, and most branches stay inside, so few need a look.
    fn reached_by_branch(
        &self,
        arch: &dyn Arch,
        insns: &[Insn],
        index: usize,
        target: u64,
    ) -> Vec<u64> {
        let leaves = insns.first().is_none_or(|first| target < first.address)
            || insns.last().is_none_or(|last| target > last.address);
        match insns[index].kind.is_branch() && leaves {
            true => self.reached_by(arch, CallTarget::Address(target)),
            false => Vec::new(),
        }
    }

    /// The targets that the call at `index` of `insns` reaches through a stub
    /// that reads the table that its caller holds.
    fn reached_from_table(
        &self,
        arch: &dyn Arch,
        insns: &[Insn],
        formed: &[Option<u64>],
        (index, callee): (usize, CallTarget),
    ) -> impl Iterator<Item = u64> + use<'_, 'a> {
        // Most calls go to no stub, and the search for the table is long.
        let name = match callee {
            CallTarget::Address(stub) if !self.names.is_empty() => {
                self.reader.table_stub_callee(arch, insns, formed, (index, stub))
            }
            CallTarget::Address(_) | CallTarget::Slot(_) | CallTarget::PageOffset { .. } => None,
        };
        name.into_iter().flat_map(|name| self.named(name))
    }

    /// The references of the function `index`, and what the function holds.
    fn read_function(&self, index: usize) -> (Vec<Reference>, Contents) {
        let function = &self.reader.binary.functions[index];
        let isa = self.reader.binary.isa_of(function);
        let arch = isa.arch();
        let (insns, _) = decode_all(arch, &function.code, function.address);
        let contents = arch.contents(&function.code, &insns, &self.reader.binary.addresses);
        if contents == Contents::Data {
            return (Vec::new(), contents);
        }
        let formed = self.reader.formed_addresses(arch, function, &insns);
        let found = self
            .transfers(arch, &insns, &formed)
            .chain(self.table_jumps(arch, function, &insns))
            .chain(self.addresses(isa, &insns, &formed))
            .chain(self.split_addresses(isa, &insns, &formed))
            .chain(self.displacements(isa, &insns))
            .map(|(to, from, kind)| Reference {
                to,
                xref: Xref { from, kind, function: Some(index) },
            })
            .collect();
        (found, contents)
    }

    /// The calls, jumps and branches of `insns` that go to a target.
    fn transfers(
        &self,
        arch: &dyn Arch,
        insns: &[Insn],
        formed: &[Option<u64>],
    ) -> impl Iterator<Item = Found> + use<'a> {
        let register_slots = arch.register_call_slots(insns);
        let through = arch
            .call_targets(insns)
            .into_iter()
            .filter_map(|(index, callee)| Some((index, callee?)))
            .chain(register_slots.into_iter().map(|(index, slot)| (index, CallTarget::Slot(slot))))
            .filter(|&(index, _)| self.reader.relocation_at(&insns[index]).is_none())
            .flat_map(|(index, callee)| {
                let reached = self.reached_by(arch, callee);
                let from_table = self.reached_from_table(arch, insns, formed, (index, callee));
                reached.into_iter().chain(from_table).map(move |to| (to, index))
            });
        let direct = (0..insns.len()).flat_map(|index| {
            let reached: Vec<u64> = match self.reader.relocation_at(&insns[index]) {
                Some(name) => name.into_iter().flat_map(|name| self.named(name)).collect(),
                None => target_of(&insns[index])
                    .into_iter()
                    .flat_map(|target| {
                        self.entered_at(target)
                            .chain(self.reached_by_branch(arch, insns, index, target))
                    })
                    .collect(),
            };
            reached.into_iter().map(move |to| (to, index))
        });
        let found: Vec<Found> = through
            .chain(direct)
            .filter_map(|(to, index)| {
                Some((to, insns[index].address, transfer_kind(&insns[index])?))
            })
            .collect();
        found.into_iter()
    }

    /// The jumps of `function` through a table with a case at a target.
    fn table_jumps(
        &self,
        arch: &dyn Arch,
        function: &Function,
        insns: &[Insn],
    ) -> impl Iterator<Item = Found> {
        // The function holds a table that follows its jump, and an unlinked
        // object keeps no other bytes.
        let mut regions = self.regions.clone();
        regions.push((function.address, &function.code));
        arch.jump_tables(&Memory::new(&regions), range_of(function), insns).into_iter().flat_map(
            |table| {
                let jump = table.jump;
                let cases = table.targets.into_iter().flat_map(|case| self.at(case));
                cases.map(move |to| (to, jump, XrefKind::Jump))
            },
        )
    }

    /// The instructions of `insns` that form the address of a target, as
    /// `formed` gives it, or load it. A call or a jump through a slot that
    /// holds it is of its own kind.
    fn addresses(
        &self,
        isa: Isa,
        insns: &[Insn],
        formed: &[Option<u64>],
    ) -> impl Iterator<Item = Found> {
        let arch = isa.arch();
        let from_table = arch.addresses_from_table(
            insns,
            &self.reader.binary.addresses,
            self.reader.binary.links.global_table(),
        );
        let mut found: Vec<Found> = Vec::new();
        for (insn, (&formed, from_table)) in insns.iter().zip(formed.iter().zip(from_table)) {
            let formed = formed.filter(|&address| self.reader.is_address(isa, insn, address));
            let Some(address) = formed.or(from_table) else { continue };
            found.extend(self.at(address).map(|to| (to, insn.address, XrefKind::Address)));
            let kind = match transfer_kind(insn) {
                Some(kind) if target_of(insn).is_none() => kind,
                None if loads_from(isa, insn) => XrefKind::Address,
                _ => continue,
            };
            let held = self.held_at(address).filter(|&to| !self.at(address).any(|at| at == to));
            found.extend(held.map(|to| (to, insn.address, kind)));
        }
        found.extend(self.pool_loads(isa, insns));
        found.into_iter()
    }

    /// The instructions of x86 that reach memory at the address of a target
    /// plus a register.
    fn displacements(&self, isa: Isa, insns: &[Insn]) -> impl Iterator<Item = Found> {
        insns
            .iter()
            .filter_map(move |insn| Some((insn.address, self.reader.displacement(isa, insn)?)))
            .flat_map(|(from, address)| {
                self.at(address).map(move |to| (to, from, XrefKind::Address))
            })
    }

    /// The instructions of `insns` that add the lower half of the address of
    /// a target to an upper half made on another path, as 32-bit MIPS and
    /// PowerPC code does where a branch lies between the two.
    ///
    /// The readers of `formed` follow the code down only. Only an instruction
    /// that gives the address of a target with an upper half that the
    /// function makes needs the search back for that half.
    fn split_addresses(
        &self,
        isa: Isa,
        insns: &[Insn],
        formed: &[Option<u64>],
    ) -> impl Iterator<Item = Found> + use<'a> {
        let is_split = self.reader.splits_addresses(isa);
        let uppers: BTreeSet<u32> = (0..insns.len())
            .filter(|_| is_split)
            .filter_map(|index| self.reader.upper_half(isa, &insns[index], formed[index]))
            .collect();
        let joins: Vec<(usize, Reg, u32, u64)> = (0..insns.len())
            .filter(|&index| !uppers.is_empty() && formed[index].is_none())
            .filter_map(|index| Some((index, joined_half(&insns[index])?)))
            .flat_map(|(index, (base, low))| {
                uppers.iter().filter_map(move |&upper| {
                    let to = self.exactly(upper.wrapping_add(low).into())?;
                    Some((index, base, upper, to))
                })
            })
            .collect();
        let predecessors = match joins.is_empty() {
            true => Vec::new(),
            false => predecessors(isa.arch(), insns),
        };
        let found: Vec<Found> = joins
            .into_iter()
            .filter(|&(index, base, upper, _)| {
                self.reader
                    .upper_halves(isa, insns, formed, &predecessors, (index, base))
                    .contains(&upper)
            })
            .map(|(index, .., to)| (to, insns[index].address, XrefKind::Address))
            .collect();
        found.into_iter()
    }

    /// The loads of a word of a literal pool that is a target, and, in
    /// A64 and MIPS16e code, of one that holds its address. For A32 and T32,
    /// `formed` has the address already.
    fn pool_loads(&self, isa: Isa, insns: &[Insn]) -> impl Iterator<Item = Found> {
        let reads_whole = reads_whole_pool_words(isa);
        isa.arch().counter_loads(insns).into_iter().flat_map(move |(from, pool)| {
            let held = reads_whole.then(|| self.held_at(pool)).into_iter().flatten();
            let reached = self.exactly(pool).into_iter().chain(held);
            reached.map(move |to| (to, from, XrefKind::Address))
        })
    }

    /// The words of data that hold the address of a target, where `code`
    /// is where the functions are.
    fn pointers(&self, code: &[Range<u64>]) -> impl Iterator<Item = Reference> {
        let isa = self.reader.binary.isa;
        let links = &self.reader.binary.links;
        let named =
            links.named_slots().flat_map(|(slot, name)| self.named(name).map(move |to| (to, slot)));
        links
            .words(isa.address_width(), isa.byte_order())
            .chain(links.slot_addresses())
            .flat_map(|(from, value)| self.at(value).map(move |to| (to, from)))
            .chain(named)
            .filter(|&(_, from)| !holds(code, from) && !links.is_in_loader_table(from))
            .map(|(to, from)| Reference {
                to,
                xref: Xref {
                    from,
                    kind: XrefKind::Pointer,
                    function: function_at(&self.reader.binary.functions, from),
                },
            })
    }
}

/// A reference, with the target that it refers to.
struct Reference {
    to: u64,
    xref: Xref,
}

/// A target, the instruction that refers to it, and how.
type Found = (u64, u64, XrefKind);

/// Whether a load from a literal pool in code of `isa` gives only the word in
/// the pool. For A32 and T32, the address that the load forms is that word.
pub(crate) fn reads_whole_pool_words(isa: Isa) -> bool {
    match isa {
        Isa::Aarch64 | Isa::Mips16 | Isa::Mips16Be => true,
        Isa::Arm32
        | Isa::Thumb2
        | Isa::Arm32Be8
        | Isa::Thumb2Be8
        | Isa::Arm32Be32
        | Isa::Thumb2Be32
        | Isa::Mips32
        | Isa::Mips32Be
        | Isa::X86_64
        | Isa::X86
        | Isa::PowerPc
        | Isa::PowerPcLe
        | Isa::PowerPc64
        | Isa::PowerPc64Le
        | Isa::RiscV32
        | Isa::RiscV64
        | Isa::Mips64
        | Isa::Mips64Be
        | Isa::MipsN32
        | Isa::MipsN32Be => false,
    }
}

/// The register and the lower half of an address that `insn` adds to it, as
/// `addiu a2, a2, 0x18f0` does, or as a load or a store at a distance does.
pub(crate) fn joined_half(insn: &Insn) -> Option<(Reg, u32)> {
    let named = lift_named(insn)?;
    match (named.lifted.op, named.lifted.operands.as_slice()) {
        (Op::Add, &[_, Operand::Reg(base), Operand::Const(low)]) => Some((base, low as u32)),
        // The upper half has zeros there, so this adds too.
        (Op::Or, &[_, Operand::Reg(base), Operand::Const(low)]) => Some((base, low as u32)),
        (Op::Load | Op::Store, operands) => operands.iter().find_map(|operand| match *operand {
            Operand::Memory { base: Some(base), offset: Some(low), index: None, .. } => {
                Some((base, low as u32))
            }
            Operand::Reg(_)
            | Operand::Zero
            | Operand::Const(_)
            | Operand::Shifted { .. }
            | Operand::Memory { .. }
            | Operand::Target(_)
            | Operand::RegisterList(_)
            | Operand::Other => None,
        }),
        _ => None,
    }
}

/// The instructions that can run just before each of `insns`, code of `arch`.
pub(crate) fn predecessors(arch: &dyn Arch, insns: &[Insn]) -> Vec<Vec<usize>> {
    let mut before = vec![Vec::new(); insns.len()];
    for (index, after) in successors(insns, |insn| arch.delay_slots(insn)).iter().enumerate() {
        for &next in after {
            before[next].push(index);
        }
    }
    before
}

/// Whether another binary can name the function at `address`. The symbol of
/// an ELFv1 function of 64-bit PowerPC gives a descriptor, whose first word
/// is the address of the code.
fn is_exported(binary: &Binary, address: u64) -> bool {
    let (width, order) = (binary.isa.address_width(), binary.isa.byte_order());
    let describes =
        |&descriptor: &u64| binary.links.word_at(descriptor, width, order) == Some(address);
    binary.exported.contains(&address)
        || (binary.isa == Isa::PowerPc64 && binary.exported.iter().any(describes))
}

/// Where a call from its own module enters `function`, where that is not its
/// start: an ELFv2 function of 64-bit PowerPC opens with two instructions
/// that make the TOC, which such a call jumps over.
pub(crate) fn local_entry(binary: &Binary, function: &Function) -> Option<u64> {
    /// The bytes of the two instructions.
    const GLOBAL_ENTRY: usize = 8;
    let isa = binary.isa_of(function);
    if !matches!(isa, Isa::PowerPc64 | Isa::PowerPc64Le) {
        return None;
    }
    let opening = function.code.get(..GLOBAL_ENTRY)?;
    let (insns, _) = decode_all(isa.arch(), opening, function.address);
    isa.arch().is_function_entry(&insns).then_some(function.address + GLOBAL_ENTRY as u64)
}

/// The kind of reference that `insn` makes to where it goes, where it goes
/// anywhere.
pub(crate) fn transfer_kind(insn: &Insn) -> Option<XrefKind> {
    match insn.kind {
        InsnKind::Call { .. } => Some(XrefKind::Call),
        InsnKind::Jump { .. } => Some(XrefKind::Jump),
        InsnKind::Branch { .. } => Some(XrefKind::Branch),
        InsnKind::Normal | InsnKind::Unknown | InsnKind::Return => None,
    }
}

/// Where `insn` goes, where the code shows it.
pub(crate) fn target_of(insn: &Insn) -> Option<u64> {
    match insn.kind {
        InsnKind::Call { target: None } => interworking_target(insn),
        InsnKind::Call { target } | InsnKind::Jump { target } | InsnKind::Branch { target } => {
            target
        }
        InsnKind::Normal | InsnKind::Unknown | InsnKind::Return => None,
    }
}

/// The T32 code that the A32 call `insn` goes to, as `blx 0x171cc` does.
///
/// The decoder gives such a call no target: a scan of a raw image would take
/// each word of data that reads as one for a call, and find functions that
/// are not there. Its offset is from `pc`, which reads 8 bytes ahead.
fn interworking_target(insn: &Insn) -> Option<u64> {
    const PC_BIAS: u64 = 8;
    let named = lift_named(insn)?;
    named.lifted.operands.iter().find_map(|operand| match operand {
        Operand::Target(Some(offset)) => {
            Some(insn.address.wrapping_add(PC_BIAS).wrapping_add_signed(*offset))
        }
        Operand::Reg(_)
        | Operand::Zero
        | Operand::Const(_)
        | Operand::Shifted { .. }
        | Operand::Memory { .. }
        | Operand::Target(_)
        | Operand::RegisterList(_)
        | Operand::Other => None,
    })
}

/// Whether `address`, which `insn` of an unlinked object holds, is what a
/// field that a linker still has to fill gives: the instruction itself, or
/// the end of it.
fn is_unfilled(insn: &Insn, address: u64) -> bool {
    address == insn.address || address == insn.address + insn.bytes_len as u64
}

/// Whether `insn` has an operand in memory at a distance from the program
/// counter.
fn reads_from_counter(insn: &Insn) -> bool {
    lift_named(insn).is_some_and(|named| {
        named.lifted.operands.iter().any(|operand| match operand {
            Operand::Memory { base: Some(Reg::ProgramCounter), .. } => true,
            Operand::Reg(_)
            | Operand::Zero
            | Operand::Const(_)
            | Operand::Shifted { .. }
            | Operand::Memory { .. }
            | Operand::Target(_)
            | Operand::RegisterList(_)
            | Operand::Other => false,
        })
    })
}

/// Whether `insn`, code of `isa`, loads a pointer from the address it forms.
/// The address of a load from a literal pool of ARM is the word it loads, so
/// such a load reads no pointer there.
pub(crate) fn loads_from(isa: Isa, insn: &Insn) -> bool {
    let has_pools = isa.other_set().is_some();
    let loads_pointer =
        lift_named(insn).and_then(|named| named.lifted.memory).is_some_and(|memory| {
            memory.kind == AccessKind::Load
                && memory.width.is_none_or(|width| {
                    u64::from(width.bits()) == 8 * isa.address_width().bytes() as u64
                })
        });
    loads_pointer && !(has_pools && reads_from_counter(insn))
}

#[cfg(test)]
mod tests {
    use super::*;
    use XrefKind::{Address, Branch, Call, Jump, Pointer};

    const BASE: u64 = 0x1000;

    fn bytes(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    fn aarch64(words: &[u32]) -> Binary {
        Binary::parse_raw(&bytes(words), BASE, Isa::Aarch64).expect("the code reads")
    }

    fn places(binary: &Binary, address: u64) -> Vec<(u64, XrefKind)> {
        let xrefs = xrefs_to(binary, address).expect("the address is loaded");
        xrefs.into_iter().map(|xref| (xref.from, xref.kind)).collect()
    }

    fn function(name: &str, address: u64, code: &[u32]) -> Function {
        Function { name: name.to_string(), address, code: bytes(code) }
    }

    /// `functions` as those of an unlinked object, which has no addresses
    /// but those of its code.
    fn unlinked(functions: Vec<Function>) -> Binary {
        let binary = aarch64(&[0xd65f_03c0]);
        Binary { functions, addresses: AddressSpace::none(), links: Default::default(), ..binary }
    }

    #[test]
    fn each_transfer_has_its_kind() {
        let binary = aarch64(&[
            0x9400_0004, // 0x1000 bl 0x1010
            0x3400_0060, // 0x1004 cbz w0, 0x1010
            0x1400_0002, // 0x1008 b 0x1010
            0xd65f_03c0, // 0x100c ret
            0xd65f_03c0, // 0x1010 ret
        ]);
        assert_eq!(places(&binary, 0x1010), [(0x1000, Call), (0x1004, Branch), (0x1008, Jump)]);
        assert_eq!(places(&binary, 0x100c), [], "the address is exact");
    }

    /// The `adrp` alone forms the page, which is another address.
    #[test]
    fn an_address_is_formed_where_it_is_whole() {
        let binary = aarch64(&[
            0x9000_0000, // 0x1000 adrp x0, 0x1000
            0x9100_3000, // 0x1004 add x0, x0, #0xc
            0xd65f_03c0, // 0x1008 ret
            0xd503_201f, // 0x100c nop
        ]);
        assert_eq!(places(&binary, 0x100c), [(0x1004, Address)]);
        assert_eq!(places(&binary, 0x1000), []);
    }

    #[test]
    fn a_word_of_data_points_and_a_word_of_code_does_not() {
        let mut binary = aarch64(&[0xd503_201f, 0xd65f_03c0, BASE as u32, 0]);
        binary.functions = vec![function("f", BASE, &[0xd503_201f, 0xd65f_03c0])];
        let xrefs = xrefs_to(&binary, BASE).expect("the address is loaded");
        assert_eq!(xrefs, [Xref { from: BASE + 8, kind: Pointer, function: None }]);
        binary.functions[0].code = bytes(&[0xd503_201f, 0xd65f_03c0, BASE as u32, 0]);
        assert_eq!(places(&binary, BASE), []);
    }

    #[test]
    fn a_call_from_a32_to_t32_has_a_target() {
        let code = bytes(&[
            0xfb00_0001, // 0x1000 blx 0x100e
            0xe12f_ff1e, // 0x1004 bx lr
            0x4770_4770, // 0x1008 bx lr; bx lr
            0x4770_4770, // 0x100c bx lr; bx lr
        ]);
        let mut binary = Binary::parse_raw(&code, BASE, Isa::Arm32).expect("the code reads");
        binary.functions = vec![
            Function { name: "f".into(), address: BASE, code: code[..8].to_vec() },
            Function { name: "g".into(), address: 0x100e, code: code[14..].to_vec() },
        ];
        binary.other_set = BTreeSet::from([0x100e]);
        assert_eq!(places(&binary, 0x100e), [(BASE, Call)]);
    }

    /// `bl` of T32, and a pointer with bit 0 set, both name the function.
    #[test]
    fn bit_0_of_a_pointer_says_only_the_instruction_set() {
        let mut code: Vec<u8> = [0xf000_u16, 0xf802, 0x4770, 0xbf00, 0x4770, 0xbf00]
            .iter() // bl 0x1008; bx lr; nop; bx lr; nop
            .flat_map(|half| half.to_le_bytes())
            .collect();
        code.extend(0x1009_u32.to_le_bytes());
        let mut binary = Binary::parse_raw(&code, BASE, Isa::Thumb2).expect("the code reads");
        binary.functions = vec![
            Function { name: "f".into(), address: BASE, code: code[..8].to_vec() },
            Function { name: "g".into(), address: 0x1008, code: code[8..12].to_vec() },
        ];
        let wanted = [(0x1000, Call), (0x100c, Pointer)];
        assert_eq!(places(&binary, 0x1008), wanted);
        assert_eq!(places(&binary, 0x1009), wanted, "a pointer asks for the same code");
        assert_eq!(code_address(&binary, 0x100d), 0x100d, "data has an odd address");
    }

    /// A load from a pool refers to the word of the pool, and, where the word
    /// holds an address, to the address.
    #[test]
    fn a_load_from_a_pool_refers_to_the_word_and_to_what_it_holds() {
        let a32 = [
            0xe59f_0000, // 0x1000 ldr r0, [pc]
            0xe12f_ff1e, // 0x1004 bx lr
            0x0000_1010, // 0x1008 the pool
            0,
            0,
        ];
        let a64 = [
            0x5800_0040, // 0x1000 ldr x0, 0x1008
            0xd65f_03c0, // 0x1004 ret
            0x0000_1010, // 0x1008 the pool
            0,
            0,
        ];
        for (isa, words) in [(Isa::Arm32, a32), (Isa::Aarch64, a64)] {
            let mut binary = Binary::parse_raw(&bytes(&words), BASE, isa).expect("the code reads");
            binary.functions = vec![function("f", BASE, &words[..4])];
            assert_eq!(places(&binary, 0x1008), [(BASE, Address)], "{isa:?}");
            assert_eq!(places(&binary, 0x1010), [(BASE, Address)], "{isa:?}");
        }
    }

    /// The branch jumps over the return between the halves, and the lower
    /// half is in its delay slot in MIPS code.
    #[test]
    fn halves_of_an_address_join_across_a_branch() {
        let mips = [
            0x3c06_0000, // 0x1000 lui a2, 0
            0x1080_0003, // 0x1004 beqz a0, 0x1014
            0x0000_0000, // 0x1008 nop
            0x03e0_0008, // 0x100c jr ra
            0x2406_0000, // 0x1010 li a2, 0
            0x03e0_0008, // 0x1014 jr ra
            0x24c6_1020, // 0x1018 addiu a2, a2, 0x1020
            0,           // 0x101c
            0,           // 0x1020 the target
        ];
        let mut binary =
            Binary::parse_raw(&bytes(&mips), BASE, Isa::Mips32).expect("the code reads");
        binary.functions = vec![function("f", BASE, &mips[..7])];
        assert_eq!(places(&binary, 0x1020), [(0x1018, Address)]);

        // Another write on the one path to the lower half makes another sum.
        let mut other = mips;
        other[2] = 0x2406_0000; // 0x1008 li a2, 0, in the delay slot
        let mut binary =
            Binary::parse_raw(&bytes(&other), BASE, Isa::Mips32).expect("the code reads");
        binary.functions = vec![function("f", BASE, &other[..7])];
        assert_eq!(places(&binary, 0x1020), []);
    }

    /// The first load is that of `kallsyms_expand_symbol` in Linux 4.2.8.
    #[test]
    fn an_index_into_a_table_of_x86_refers_to_the_table() {
        const KERNEL: u64 = 0xc100_0000;
        let mut code = vec![
            0x0f, 0xb6, 0x89, 0x20, 0x00, 0x00,
            0xc1, // movzx ecx, byte ptr [ecx + 0xc1000020]
            0x8d, 0xb8, 0x21, 0x00, 0x00, 0xc1, //       lea edi, [eax + 0xc1000021]
            0x8d, 0x84, 0x06, 0x20, 0x00, 0x00, 0xc1, // lea eax, [esi + eax + 0xc1000020]
            0xc3, //                                     ret
        ];
        let length = code.len();
        code.resize(0x40, 0);
        let binary_at = |base: u64| {
            let mut binary = Binary::parse_raw(&code, base, Isa::X86).expect("the code reads");
            let code = code[..length].to_vec();
            binary.functions = vec![Function { name: "f".into(), address: base, code }];
            binary
        };
        let binary = binary_at(KERNEL);
        assert_eq!(places(&binary, KERNEL + 0x20), [(KERNEL, Address), (KERNEL + 13, Address)]);
        assert_eq!(places(&binary, KERNEL + 0x21), [(KERNEL + 7, Address)], "one byte in");
        assert_eq!(places(&binary, KERNEL + 0x24), []);

        // A small offset from a register in PIC code is a field.
        let field = [0x8b, 0x43, 0x10, 0xc3]; // mov eax, [ebx + 0x10]; ret
        let image = [field.as_slice(), &[0; 0x20]].concat();
        let mut binary = Binary::parse_raw(&image, 0, Isa::X86).expect("the code reads");
        binary.functions = vec![Function { name: "f".into(), address: 0, code: field.to_vec() }];
        assert_eq!(places(&binary, 0x10), []);
    }

    /// 64-bit code holds the 32 low bits of the address, with their sign.
    #[test]
    fn an_index_into_a_table_of_x86_64_refers_to_the_table() {
        const KERNEL: u64 = 0xffff_ffff_8100_0000;
        let code = [0x0f, 0xb6, 0x88, 0x10, 0x00, 0x00, 0x81, 0xc3]; // movzx ecx, [rax - 0x7efffff0]
        let image = [code.as_slice(), &[0; 0x20]].concat();
        let mut binary = Binary::parse_raw(&image, KERNEL, Isa::X86_64).expect("the code reads");
        binary.functions =
            vec![Function { name: "f".into(), address: KERNEL, code: code.to_vec() }];
        assert_eq!(places(&binary, KERNEL + 0x10), [(KERNEL, Address)]);
    }

    #[test]
    fn an_alias_gives_no_second_reference() {
        let mut binary = aarch64(&[0x9400_0002, 0xd65f_03c0, 0xd65f_03c0]);
        let caller = [0x9400_0002, 0xd65f_03c0];
        binary.functions = vec![
            function("a", BASE, &caller),
            function("b", BASE, &caller),
            function("c", BASE + 8, &[0xd65f_03c0]),
        ];
        let xrefs = xrefs_to(&binary, BASE + 8).expect("the address is loaded");
        assert_eq!(xrefs, [Xref { from: BASE, kind: Call, function: Some(0) }]);
    }

    #[test]
    fn an_address_that_nothing_loads_is_an_error() {
        let binary = aarch64(&[0xd65f_03c0]);
        let error = xrefs_to(&binary, 0x9000_0000).expect_err("nothing is there");
        assert_eq!(error, XrefError::NotLoaded(0x9000_0000));
        assert_eq!(error.to_string(), "the binary loads nothing at 0x90000000");
    }

    /// A linker has yet to fill the `bl` at 0, which holds an offset of 0,
    /// and the one at 8 goes to its target.
    #[test]
    fn an_unlinked_object_gives_the_calls_it_holds_whole() {
        let binary = unlinked(vec![
            function("f", 0, &[0x9400_0000, 0xd65f_03c0]),
            function("g", 8, &[0x97ff_fffe, 0xd65f_03c0]),
        ]);
        assert_eq!(places(&binary, 0), [(8, Call)]);
        assert_eq!(xrefs_to(&binary, 0x7000_0000), Err(XrefError::NoCodeAt(0x7000_0000)));
    }

    #[test]
    fn two_sections_at_one_address_are_an_error() {
        let one = function("f", 0, &[0xd503_201f, 0xd65f_03c0]);
        let other = function("g", 0, &[0xd65f_03c0]);
        let alias = Function { name: "h".into(), ..one.clone() };
        let clashing = unlinked(vec![one.clone(), other]);
        assert_eq!(xrefs_to(&clashing, 0), Err(XrefError::SharedAddresses));
        assert_eq!(xrefs_to(&unlinked(vec![one, alias]), 0), Ok(vec![]));
    }

    #[test]
    fn merged_ranges_hold_what_the_ranges_hold() {
        bolero::check!().with_type::<(Vec<(u8, u8)>, u8)>().for_each(|(ranges, address)| {
            let ranges = || {
                ranges
                    .iter()
                    .map(|&(start, length)| u64::from(start)..u64::from(start) + u64::from(length))
            };
            let address = u64::from(*address);
            let expected = ranges().any(|range| range.contains(&address));
            assert_eq!(holds(&merged_ranges(ranges()), address), expected);
        });
    }

    /// Any bytes give references in order, one for each place, and none from
    /// outside the image.
    #[test]
    fn the_references_of_any_code_are_in_order() {
        const ISAS: [Isa; 9] = [
            Isa::Arm32,
            Isa::Thumb2,
            Isa::Aarch64,
            Isa::Mips32,
            Isa::Mips16,
            Isa::X86,
            Isa::PowerPc64Le,
            Isa::Mips64,
            Isa::MipsN32Be,
        ];
        bolero::check!().with_type::<(Vec<u8>, u8, u8)>().for_each(|(code, isa, offset)| {
            let isa = ISAS[usize::from(*isa) % ISAS.len()];
            let Ok(binary) = Binary::parse_raw(code, BASE, isa) else { return };
            let Ok(xrefs) = xrefs_to(&binary, BASE + u64::from(*offset)) else { return };
            assert!(xrefs.is_sorted_by(|one, next| one.from < next.from), "{xrefs:x?}");
            let image = BASE..BASE + code.len() as u64;
            assert!(xrefs.iter().all(|xref| image.contains(&xref.from)), "{xrefs:x?}");
        });
    }
}
