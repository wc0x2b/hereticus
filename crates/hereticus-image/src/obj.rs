//! Read binaries and find the functions in them.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use object::elf::PF_X;
use object::{
    Object, ObjectKind, ObjectSection, ObjectSegment, ObjectSymbol, SegmentFlags, SymbolKind,
};

use crate::Links;
use crate::kernel::{KernelNames, Placement};
use crate::links::{ByteOrder, Width};
use crate::syscalls::syscall_tables;
use hereticus_arch::{Arch, CodeSet, LocalRegisters, UnsizedSymbol};
use hereticus_il::arch::aarch64::Aarch64;
use hereticus_il::arch::arm32::Arm32;
use hereticus_il::arch::mips::Mips32;
use hereticus_il::arch::powerpc::PowerPc;
use hereticus_il::arch::riscv::RiscV;
use hereticus_il::arch::thumb::Thumb2;
use hereticus_il::arch::x86::X86;
use hereticus_memory::AddressSpace;
pub use hereticus_memory::Function;
use hereticus_recovery::dynamic::{Dynamic, Export};
use hereticus_recovery::scan;
use hereticus_recovery::unwind;

/// Why a binary could not be read.
#[derive(Debug)]
pub enum ObjError {
    /// The bytes are not an object file this crate can read.
    Parse(object::Error),
    /// The file is a valid object, but not for an architecture `hereticus` knows.
    UnsupportedArch(object::Architecture),
    /// The file is a universal binary that does not hold the slice asked for.
    NoSlice(Slice),
    /// The file holds no executable code.
    NoCode,
    /// The file holds code, but no function could be found in it.
    ///
    /// Reported rather than returning nothing, because an empty result would
    /// read as "nothing changed" when the truth is "nothing was examined".
    NoFunctions,
}

impl core::fmt::Display for ObjError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Parse(err) => write!(f, "cannot parse object: {err}"),
            Self::UnsupportedArch(arch) => write!(f, "unsupported architecture: {arch:?}"),
            Self::NoSlice(slice) => write!(f, "universal binary has no {slice} slice"),
            Self::NoCode => write!(f, "object has no executable code"),
            Self::NoFunctions => {
                write!(f, "object has code, but no function could be found in it")
            }
        }
    }
}

impl core::error::Error for ObjError {}

impl From<object::Error> for ObjError {
    fn from(err: object::Error) -> Self {
        Self::Parse(err)
    }
}

/// The slices of a universal ("fat") Mach-O binary that `hereticus` can read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slice {
    /// arm64 or arm64e.
    Aarch64,
    X86_64,
}

impl Slice {
    /// The slices to read where no one asks for one, the first choice first.
    pub(crate) const PREFERRED: [Self; 2] = [Self::Aarch64, Self::X86_64];
}

impl core::fmt::Display for Slice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86-64",
        })
    }
}

/// The architectures `hereticus` can decode.
///
/// More variants arrive as more decoders do. Keeping this an enum rather than
/// a boxed trait object lets the matcher check that two binaries agree on
/// architecture before it compares them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Isa {
    Arm32,
    /// ARM32 in Thumb-2 mode, as most Cortex-M firmware and much ARM user
    /// space is built.
    Thumb2,
    /// ARM32 big endian, BE8: the instructions little endian, as for
    /// [`Isa::Arm32`], and the data big endian. Some networking parts run
    /// it.
    Arm32Be8,
    /// Thumb-2 of BE8.
    Thumb2Be8,
    /// ARM32 big endian, BE32: both instructions and data big endian, as
    /// older ARM cores before ARMv6 shipped it.
    Arm32Be32,
    /// Thumb-2 of BE32.
    Thumb2Be32,
    /// ARMv8-A in AArch64 mode, 64-bit.
    Aarch64,
    /// MIPS32, little endian, as a desktop-built object usually is.
    Mips32,
    /// MIPS32, big endian, as most shipped firmware is.
    Mips32Be,
    /// MIPS16e, little endian, which much MIPS user space is built as.
    Mips16,
    /// MIPS16e, big endian.
    Mips16Be,
    /// x86-64, as desktop and server code is built.
    X86_64,
    /// 32-bit x86.
    X86,
    /// 32-bit PowerPC, big endian, as routers and automotive controllers
    /// run it.
    PowerPc,
    /// 32-bit PowerPC, little endian.
    PowerPcLe,
    /// 64-bit PowerPC, big endian, with the ELFv1 ABI.
    PowerPc64,
    /// 64-bit PowerPC, little endian, with the ELFv2 ABI, as Linux on
    /// POWER8 and later runs it.
    PowerPc64Le,
    /// 32-bit RISC-V, little endian, as microcontrollers run it.
    RiscV32,
    /// 64-bit RISC-V, little endian, as Linux runs on it.
    RiscV64,
    /// MIPS64, little endian, with the n64 ABI.
    Mips64,
    /// MIPS64, big endian, with the n64 ABI, as routers and gateways with a
    /// Cavium Octeon run it.
    Mips64Be,
    /// MIPS64, little endian, with the n32 ABI, whose addresses have 32
    /// bits.
    MipsN32,
    /// MIPS64, big endian, with the n32 ABI.
    MipsN32Be,
}

impl Isa {
    /// The decoder for this architecture.
    ///
    /// Returned behind the trait so that everything above [`hereticus_arch`]
    /// works on any architecture. Adding a variant here must not oblige a
    /// caller to change.
    pub fn arch(self) -> &'static dyn Arch {
        match self {
            Self::Arm32 => &Arm32,
            Self::Thumb2 => &Thumb2,
            Self::Arm32Be8 => &hereticus_il::arch::arm32::ARM32_BE8,
            Self::Thumb2Be8 => &hereticus_il::arch::thumb::THUMB2_BE8,
            Self::Arm32Be32 => &hereticus_il::arch::arm32::ARM32_BE32,
            Self::Thumb2Be32 => &hereticus_il::arch::thumb::THUMB2_BE32,
            Self::Aarch64 => &Aarch64,
            Self::Mips32 => &Mips32::LITTLE,
            Self::Mips32Be => &Mips32::BIG,
            Self::Mips16 => &hereticus_il::arch::mips16::Mips16::LITTLE,
            Self::Mips16Be => &hereticus_il::arch::mips16::Mips16::BIG,
            Self::X86_64 => &X86::BITS64,
            Self::X86 => &X86::BITS32,
            Self::PowerPc => &PowerPc::BIG,
            Self::PowerPcLe => &PowerPc::LITTLE,
            Self::PowerPc64 => &PowerPc::BIG64,
            Self::PowerPc64Le => &PowerPc::LITTLE64,
            Self::RiscV32 => &RiscV::BITS32,
            Self::RiscV64 => &RiscV::BITS64,
            Self::Mips64 => &Mips32::LITTLE_N64,
            Self::Mips64Be => &Mips32::BIG_N64,
            Self::MipsN32 => &Mips32::LITTLE_N32,
            Self::MipsN32Be => &Mips32::BIG_N32,
        }
    }

    /// The instruction set of a function in `set`, in a binary read as this
    /// one.
    pub fn in_set(self, set: CodeSet) -> Self {
        match (self, set) {
            (Self::Arm32 | Self::Thumb2, CodeSet::Compact) => Self::Thumb2,
            (Self::Arm32 | Self::Thumb2, CodeSet::Full) => Self::Arm32,
            (Self::Mips32 | Self::Mips16, CodeSet::Compact) => Self::Mips16,
            (Self::Mips32 | Self::Mips16, CodeSet::Full) => Self::Mips32,
            (Self::Mips32Be | Self::Mips16Be, CodeSet::Compact) => Self::Mips16Be,
            (Self::Mips32Be | Self::Mips16Be, CodeSet::Full) => Self::Mips32Be,
            (Self::Arm32Be8 | Self::Thumb2Be8, CodeSet::Compact) => Self::Thumb2Be8,
            (Self::Arm32Be8 | Self::Thumb2Be8, CodeSet::Full) => Self::Arm32Be8,
            (Self::Arm32Be32 | Self::Thumb2Be32, CodeSet::Compact) => Self::Thumb2Be32,
            (Self::Arm32Be32 | Self::Thumb2Be32, CodeSet::Full) => Self::Arm32Be32,
            (
                Self::Aarch64
                | Self::X86_64
                | Self::X86
                | Self::PowerPc
                | Self::PowerPcLe
                | Self::PowerPc64
                | Self::PowerPc64Le
                | Self::RiscV32
                | Self::RiscV64
                | Self::Mips64
                | Self::Mips64Be
                | Self::MipsN32
                | Self::MipsN32Be,
                _,
            ) => self,
        }
    }

    /// The other instruction set of a core that runs two, as ARM runs A32 and
    /// Thumb-2, or `None`.
    pub fn other_set(self) -> Option<Self> {
        match self {
            Self::Arm32 => Some(Self::Thumb2),
            Self::Thumb2 => Some(Self::Arm32),
            Self::Arm32Be8 => Some(Self::Thumb2Be8),
            Self::Thumb2Be8 => Some(Self::Arm32Be8),
            Self::Arm32Be32 => Some(Self::Thumb2Be32),
            Self::Thumb2Be32 => Some(Self::Arm32Be32),
            Self::Mips32 => Some(Self::Mips16),
            Self::Mips16 => Some(Self::Mips32),
            Self::Mips32Be => Some(Self::Mips16Be),
            Self::Mips16Be => Some(Self::Mips32Be),
            Self::Aarch64
            | Self::X86_64
            | Self::X86
            | Self::PowerPc
            | Self::PowerPcLe
            | Self::PowerPc64
            | Self::PowerPc64Le
            | Self::RiscV32
            | Self::RiscV64
            | Self::Mips64
            | Self::Mips64Be
            | Self::MipsN32
            | Self::MipsN32Be => None,
        }
    }

    /// The width of an address.
    pub fn address_width(self) -> Width {
        match self {
            Self::Aarch64
            | Self::X86_64
            | Self::PowerPc64
            | Self::PowerPc64Le
            | Self::Mips64
            | Self::Mips64Be => Width::Bits64,
            Self::RiscV64 => Width::Bits64,
            Self::Arm32
            | Self::Thumb2
            | Self::Arm32Be8
            | Self::Thumb2Be8
            | Self::Arm32Be32
            | Self::Thumb2Be32
            | Self::Mips32
            | Self::Mips32Be
            | Self::Mips16
            | Self::Mips16Be
            | Self::X86
            | Self::PowerPc
            | Self::PowerPcLe
            | Self::RiscV32
            | Self::MipsN32
            | Self::MipsN32Be => Width::Bits32,
        }
    }

    /// The order of the bytes of a word of data.
    pub fn byte_order(self) -> ByteOrder {
        match self {
            Self::Mips32Be
            | Self::Mips16Be
            | Self::Arm32Be8
            | Self::Thumb2Be8
            | Self::Arm32Be32
            | Self::Thumb2Be32
            | Self::PowerPc
            | Self::PowerPc64
            | Self::Mips64Be
            | Self::MipsN32Be => ByteOrder::Big,
            Self::Arm32
            | Self::Thumb2
            | Self::Aarch64
            | Self::Mips32
            | Self::Mips16
            | Self::X86_64
            | Self::X86
            | Self::PowerPcLe
            | Self::PowerPc64Le
            | Self::RiscV32
            | Self::RiscV64
            | Self::Mips64
            | Self::MipsN32 => ByteOrder::Little,
        }
    }

    /// The decoder for what `file` says it holds, where one reads it.
    pub(crate) fn of_file(file: &object::File<'_>) -> Option<Self> {
        Self::from_object(file.architecture(), file.is_little_endian(), file.flags()).ok()
    }

    /// Choose a decoder for what an object file says it holds.
    ///
    /// `little_endian` decides which decoder, as MIPS ships in both orders,
    /// and ARM in both for its data. A big-endian ARM file is BE8, as every
    /// ARMv6 and later core runs it, where its ELF header sets
    /// `EF_ARM_BE8`, and BE32, as older cores run it, where not. PowerPC is
    /// read in both.
    fn from_object(
        arch: object::Architecture,
        little_endian: bool,
        flags: object::FileFlags,
    ) -> Result<Self, ObjError> {
        match arch {
            object::Architecture::Arm if little_endian => Ok(Self::Arm32),
            object::Architecture::Arm => match flags {
                object::FileFlags::Elf { e_flags, .. }
                    if !e_flags.contains(object::elf::EF_ARM_BE8) =>
                {
                    Ok(Self::Arm32Be32)
                }
                _ => Ok(Self::Arm32Be8),
            },
            object::Architecture::Aarch64 => Ok(Self::Aarch64),
            object::Architecture::Mips if little_endian => Ok(Self::Mips32),
            object::Architecture::Mips => Ok(Self::Mips32Be),
            object::Architecture::Mips64 if little_endian => Ok(Self::Mips64),
            object::Architecture::Mips64 => Ok(Self::Mips64Be),
            object::Architecture::Mips64_N32 if little_endian => Ok(Self::MipsN32),
            object::Architecture::Mips64_N32 => Ok(Self::MipsN32Be),
            object::Architecture::X86_64 => Ok(Self::X86_64),
            object::Architecture::I386 => Ok(Self::X86),
            object::Architecture::PowerPc if little_endian => Ok(Self::PowerPcLe),
            object::Architecture::PowerPc => Ok(Self::PowerPc),
            object::Architecture::PowerPc64 if little_endian => Ok(Self::PowerPc64Le),
            object::Architecture::PowerPc64 => Ok(Self::PowerPc64),
            object::Architecture::Riscv32 if little_endian => Ok(Self::RiscV32),
            object::Architecture::Riscv64 if little_endian => Ok(Self::RiscV64),
            _ => Err(ObjError::UnsupportedArch(arch)),
        }
    }
}

/// Where a word lies, as [`Coverage::place_of`] tells.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Place {
    /// Outside every function.
    #[default]
    Outside,
    /// Inside a function: code, a literal pool, or data that a scan of a
    /// raw image took for the end of a function.
    InFunction,
}

/// The extent of the functions of a binary.
struct Coverage {
    /// The start of each function in order, and the furthest end of it
    /// and every function before it, so that one search answers.
    starts_and_ends: Vec<(u64, u64)>,
}

impl Coverage {
    fn of(functions: &[Function]) -> Self {
        let mut starts_and_ends: Vec<(u64, u64)> = functions
            .iter()
            .map(|function| (function.address, function.address + function.code.len() as u64))
            .collect();
        starts_and_ends.sort_unstable();
        let mut furthest = 0;
        for (_, end) in &mut starts_and_ends {
            furthest = furthest.max(*end);
            *end = furthest;
        }
        Self { starts_and_ends }
    }

    /// Where `address` lies.
    fn place_of(&self, address: u64) -> Place {
        let after = self.starts_and_ends.partition_point(|&(start, _)| start <= address);
        match after.checked_sub(1).map(|last| self.starts_and_ends[last].1) {
            Some(end) if address < end => Place::InFunction,
            _ => Place::Outside,
        }
    }
}

/// A run of addresses of functions that may make a table.
#[derive(Default)]
struct Run {
    functions: Vec<usize>,
    /// Inside a function where any word of the run is.
    place: Place,
}

impl Run {
    /// Add the function whose address lies at `place`.
    fn push(&mut self, function: usize, place: Place) {
        self.functions.push(function);
        if place == Place::InFunction {
            self.place = place;
        }
    }

    /// The table this run makes, if any, and start a new run.
    ///
    /// Two addresses make a table outside every function. Inside one, as
    /// in a literal pool, it takes three: two words of code can read as
    /// addresses by chance. Measured on tinyxml2 for Thumb-2 as a raw image
    /// loaded at zero, such pairs paired four functions wrong. A scan of a
    /// raw kernel takes its data for the end of a function, so its tables
    /// count as inside too.
    fn end(&mut self) -> Option<Vec<usize>> {
        let shortest = match self.place {
            Place::InFunction => 3,
            Place::Outside => 2,
        };
        let run = core::mem::take(self);
        (run.functions.len() >= shortest).then_some(run.functions)
    }
}

/// Where the functions of a binary came from.
///
/// A caller should treat a scanned binary more carefully than one read from a
/// symbol table: boundaries found by scanning can be wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoundBy {
    /// The symbol table named every function.
    Symbols,
    /// The binary is stripped, so the functions were recovered from the code,
    /// or from what the linker left, as the `LC_FUNCTION_STARTS` of Mach-O.
    /// Only the names of what the binary exports are left.
    Scanning,
}

/// A text in a record of the data beside a function: see
/// [`Binary::row_texts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RowText<'a> {
    pub text: &'a str,
    /// How many words after the address of the function the address of
    /// the text sits; less than zero where it sits before.
    pub slots: i8,
}

/// The most words between a function and a text of its record: see
/// [`Binary::row_texts`].
///
/// nng keeps `{name, get, set}`, two words from the text to the setter.
pub const ROW_REACH: usize = 3;

/// A slot of a C++ vtable whose type information names its class: see
/// [`Binary::virtual_slots`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtualSlot<'a> {
    /// The name of the class as its type information keeps it, mangled
    /// without the `_ZTS` of its symbol, as `N8tinyxml27XMLNodeE`.
    pub class: &'a str,
    /// The place of the function in the vtable, from 0.
    pub slot: u16,
    /// How many slots the vtable holds. A release that adds a virtual
    /// function to a class moves the slots after it, so a slot of a vtable
    /// of another length is another slot.
    pub length: u16,
}

/// The most a vtable is from the start of its object, in bytes: the
/// offset of a base class, which a vtable stores negated before its type
/// information. More than any class holds, and far less than an address.
const FARTHEST_BASE: u64 = 1 << 24;

/// The addresses of the functions `file` exports: its defined global
/// dynamic symbols of code, and the exports of a PE file. Bit 0 of a T32
/// address is left out, as a function holds it.
pub(crate) fn exported_functions(file: &object::File<'_>) -> BTreeSet<u64> {
    use object::{Object, ObjectSymbol};
    let symbols = file
        .dynamic_symbols()
        .filter(|symbol| {
            symbol.is_definition()
                && symbol.is_global()
                && symbol.kind() == object::SymbolKind::Text
        })
        .map(|symbol| symbol.address());
    let exports = file.exports().into_iter().flatten().filter_map(Result::ok).filter_map(
        |export| match export.target() {
            object::ExportTarget::Address { address } => Some(address),
            _ => None,
        },
    );
    symbols.chain(exports).flat_map(|address| [address, address & !1]).collect()
}

/// The family of ABIs that a binary of `format` keeps.
fn abi_of(format: object::BinaryFormat) -> hereticus_arch::Abi {
    match format {
        object::BinaryFormat::Pe | object::BinaryFormat::Coff => hereticus_arch::Abi::Windows,
        _ => hereticus_arch::Abi::Unix,
    }
}

#[cfg(test)]
#[test]
fn a_pe_file_keeps_the_abis_of_windows() {
    assert_eq!(abi_of(object::BinaryFormat::Pe), hereticus_arch::Abi::Windows);
    assert_eq!(abi_of(object::BinaryFormat::Elf), hereticus_arch::Abi::Unix);
    assert_eq!(abi_of(object::BinaryFormat::MachO), hereticus_arch::Abi::Unix);
}

/// What the calls of a binary tell of their callees, which no one callee
/// tells by its own code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallFacts {
    /// The addresses of the functions whose result no call reads.
    pub unread_results: std::collections::HashSet<u64>,
    /// The fewest arguments, by the name of the callee, that a call of it
    /// sets, of the calls that set any.
    pub fewest_set: HashMap<String, usize>,
    /// The arguments that the code of each function reads, by its
    /// address, as the view reads them where it needs them.
    pub arities: ArityCache<(usize, ArgumentBound, LocalRegisters)>,
    /// The arguments that each callee reads, by its address, as its own
    /// code and the code of the functions it calls say. The high IL of each
    /// function that calls it needs this, so it is read once.
    pub callee_arities: ArityCache<(usize, ArgumentBound, LocalRegisters)>,
    /// The bytes of arguments that each function pops from the stack as it
    /// returns, by its address, as `ret 4` of 32-bit x86 pops the hidden
    /// pointer to a result it gives back. The high IL of each function that
    /// calls it needs this, so it is read once.
    pub popped: ArityCache<u16>,
    /// The functions whose code, with the code of each function it calls,
    /// writes no second result register, by their address, as `x1` of
    /// AArch64: the compiler can keep a value there over a call of one.
    pub keeps_result_high: ArityCache<()>,
    /// The addresses of the functions by their own label, as
    /// [`Function::label`] gives it, each list from the lowest. The view
    /// finds a callee by its name for each call, and a search of every
    /// function took most of the time of the high IL of a kernel.
    pub by_label: HashMap<String, Vec<u64>>,
    /// The addresses of the functions that never return: their code holds
    /// no return and no jump out of the function, as Rust's
    /// `core::panicking::panic`.
    pub never_return: std::collections::HashSet<u64>,
    /// The two instruction sets of a binary that mixes them, as A32 and
    /// T32: see [`MixedSets`].
    pub mixed: Option<MixedSets>,
}

/// The two instruction sets of a binary that mixes them, and the functions
/// in the second, as [`Binary::isa_of`] reads them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MixedSets {
    /// The instruction set of the binary.
    pub isa: Isa,
    /// The other instruction set.
    pub other: Isa,
    /// The addresses of the functions in `other`.
    pub other_set: BTreeSet<u64>,
}

impl CallFacts {
    /// The instruction set of the function at `address`, where the binary
    /// mixes two.
    pub fn isa_at(&self, address: u64) -> Option<Isa> {
        let mixed = self.mixed.as_ref()?;
        Some(match mixed.other_set.contains(&address) {
            true => mixed.other,
            false => mixed.isa,
        })
    }
}

/// By the address of a function, how many arguments its own code reads
/// where it says an exact count, and the registers a local function of
/// 32-bit x86 takes the first of them in: a call of it passes no more. Each entry
/// is read where a view first needs it, as reading every function of a
/// kernel takes seconds.
#[derive(Debug)]
pub struct ArityCache<T = (usize, LocalRegisters)>(std::sync::Mutex<HashMap<u64, Option<T>>>);

/// Whether a count of arguments is all that a function reads, or the
/// fewest, as `printf` reads more where its format names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgumentBound {
    Exact,
    AtLeast,
}

impl<T> Default for ArityCache<T> {
    fn default() -> Self {
        Self(std::sync::Mutex::default())
    }
}

impl<T: Copy> ArityCache<T> {
    /// The entry of the function at `address`, which `read` gives where the
    /// cache holds none yet.
    pub fn get_or_read<Read: FnOnce() -> Option<T>>(&self, address: u64, read: Read) -> Option<T> {
        let lock = || self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(found) = lock().get(&address) {
            return *found;
        }
        // The read runs with no lock held, so that threads read apart.
        let found = read();
        lock().insert(address, found);
        found
    }
}

impl<T: Clone> Clone for ArityCache<T> {
    fn clone(&self) -> Self {
        let held = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Self(std::sync::Mutex::new(held.clone()))
    }
}

/// Two caches compare equal: what each holds follows from the binary.
impl<T> PartialEq for ArityCache<T> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<T> Eq for ArityCache<T> {}

/// A binary, with the functions found in it.
#[derive(Clone, Debug)]
pub struct Binary {
    pub isa: Isa,
    pub functions: Vec<Function>,
    /// How the functions were found.
    pub found_by: FoundBy,
    /// Where the binary sits in memory, which tells an address from a number.
    pub addresses: AddressSpace,
    /// What the linker left that names the callee of each call.
    pub links: Links,
    /// The family of ABIs the binary keeps, which its format tells.
    pub abi: hereticus_arch::Abi,
    /// What the calls of the binary tell of their callees, which a view
    /// works out once, where it needs it.
    pub calls: std::sync::OnceLock<CallFacts>,
    /// The addresses of the functions the binary exports, which code of
    /// other binaries can call.
    pub exported: BTreeSet<u64>,
    /// The addresses of the functions in [`Isa::other_set`] of `isa`.
    ///
    /// An ARM library can mix A32 and Thumb-2 functions, and bit 0 of each
    /// symbol says which a function is. `isa` is the set most of them are
    /// in. Empty where the binary holds one set, or where nothing says.
    pub other_set: BTreeSet<u64>,
}

impl Binary {
    /// The instruction set `function`, one of this binary's, is in.
    pub fn isa_of(&self, function: &Function) -> Isa {
        match self.isa.other_set() {
            Some(other) if self.other_set.contains(&function.address) => other,
            _ => self.isa,
        }
    }

    /// The tables of functions the data holds, each as the indices of its
    /// functions in order: runs of words in a row, each the address of a
    /// function, as a C++ vtable or a C table of handlers.
    ///
    /// Bit 0 of an address is dropped, since on ARM and MIPS it only says
    /// the function runs as Thumb-2 or MIPS16e.
    pub fn function_tables(&self) -> Vec<Vec<usize>> {
        let starts: HashMap<u64, usize> = self
            .functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.address, index))
            .collect();
        let covered = Coverage::of(&self.functions);
        let width = self.isa.address_width().bytes() as u64;
        let mut tables = Vec::new();
        let mut run = Run::default();
        let mut next = None;
        for (address, value) in self.links.words(self.isa.address_width(), self.isa.byte_order()) {
            // A zero word is a null pointer, even where a function starts
            // at zero.
            let function = (value != 0)
                .then(|| starts.get(&scan::symbol_address(self.isa.arch(), value)).copied())
                .flatten();
            if next != Some(address) || function.is_none() {
                tables.extend(run.end());
            }
            if let Some(index) = function {
                run.push(index, covered.place_of(address));
            }
            next = Some(address + width);
        }
        tables.extend(run.end());
        tables
    }

    /// The texts that sit beside each function in a record of the data,
    /// by the index of the function: each text, and how many words after
    /// the address of the function its address sits, from
    /// −[`ROW_REACH`] to [`ROW_REACH`].
    ///
    /// A C table of options or commands holds a record for each, as
    /// `{"recv-size-max", get, set}` in nng or `{"sin", math_sin}` in
    /// Lua. The text names the function where its code cannot: nng's
    /// getters of two options can be the same instructions.
    ///
    /// See RESEARCH.md, entry 19.
    pub fn row_texts(&self) -> Vec<Vec<RowText<'_>>> {
        let starts: HashMap<u64, usize> = self
            .functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.address, index))
            .collect();
        let width = self.isa.address_width().bytes() as u64;
        let words: Vec<(u64, u64)> =
            self.links.words(self.isa.address_width(), self.isa.byte_order()).collect();
        let mut rows = vec![Vec::new(); self.functions.len()];
        for (at, &(address, value)) in words.iter().enumerate() {
            let Some(&function) = (value != 0)
                .then(|| starts.get(&scan::symbol_address(self.isa.arch(), value)))
                .flatten()
            else {
                continue;
            };
            let low = at.saturating_sub(ROW_REACH);
            let high = (at + ROW_REACH + 1).min(words.len());
            for (other, &(other_address, other_value)) in words[low..high].iter().enumerate() {
                let slots = (low + other) as i64 - at as i64;
                // Only words of one record, with no gap between them.
                let same_record =
                    other_address.wrapping_sub(address) as i64 == slots * width as i64;
                if slots == 0 || !same_record {
                    continue;
                }
                // The address of another function, as in a vtable, can
                // read as a short text by chance.
                let is_function =
                    starts.contains_key(&scan::symbol_address(self.isa.arch(), other_value));
                if let Some(text) = self.links.text_at(other_value)
                    && !is_function
                    && self.links.is_sure_text(other_value, text)
                {
                    rows[function].push(RowText { text, slots: slots as i8 });
                }
            }
        }
        for texts in &mut rows {
            texts.sort_unstable();
            texts.dedup();
        }
        rows
    }

    /// The slots of C++ vtables that each function fills, by the index of
    /// the function, each with the name of its class.
    ///
    /// In the Itanium C++ ABI, which GCC and clang use on each target
    /// here, a vtable holds the offset of its object, then the address of
    /// the type information of its class, then the virtual functions in the
    /// order the source declares them. The type information holds the
    /// address of the name of the class, which stripping keeps. Template
    /// copies and destructors can be the same instructions in many classes,
    /// and the name tells them apart: `MemPoolT<52>::Free` and
    /// `MemPoolT<60>::Free` of tinyxml2.
    ///
    /// A slot counts only from a run of functions with no gap, so a slot
    /// after one that holds no function of this binary, as
    /// `__cxa_pure_virtual`, names nothing.
    ///
    /// See RESEARCH.md, entry 21.
    pub fn virtual_slots(&self) -> Vec<Vec<VirtualSlot<'_>>> {
        let starts: HashMap<u64, usize> = self
            .functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.address, index))
            .collect();
        let width = self.isa.address_width();
        let words: Vec<(u64, u64)> = self.links.words(width, self.isa.byte_order()).collect();
        let function_at = |value: u64| {
            (value != 0)
                .then(|| starts.get(&scan::symbol_address(self.isa.arch(), value)).copied())
                .flatten()
        };
        let in_a_row = |pair: &[(u64, u64)]| pair[1].0 == pair[0].0 + width.bytes() as u64;
        let mut slots = vec![Vec::new(); self.functions.len()];
        for (at, window) in words.windows(3).enumerate() {
            let [(_, offset), (_, type_info), (_, first)] = *window else {
                unreachable!("a window of three words")
            };
            let ends_header = is_object_offset(offset, width)
                && window.windows(2).all(in_a_row)
                && function_at(first).is_some();
            let Some(class) = ends_header.then(|| self.class_name(type_info)).flatten() else {
                continue;
            };
            let run = words[at + 2..]
                .iter()
                .zip(&words[at + 1..])
                .take_while(|&(&this, &before)| in_a_row(&[before, this]))
                .map_while(|(&(_, value), _)| function_at(value))
                .take(usize::from(u16::MAX));
            let run: Vec<usize> = run.collect();
            let length = run.len() as u16;
            for (slot, &function) in run.iter().enumerate() {
                slots[function].push(VirtualSlot { class, slot: slot as u16, length });
            }
        }
        for held in &mut slots {
            held.sort_unstable();
            held.dedup();
        }
        slots
    }

    /// The name of the class whose type information is at `type_info`,
    /// where the name reads as a type of the Itanium C++ ABI.
    fn class_name(&self, type_info: u64) -> Option<&str> {
        let width = self.isa.address_width();
        let name_at = type_info.checked_add(width.bytes() as u64)?;
        let name = self.links.word_at(name_at, width, self.isa.byte_order())?;
        let text = self.links.text_at(name)?;
        is_type_name(text).then_some(text)
    }

    /// Read a binary and find the functions in it.
    ///
    /// The symbol table comes first, because a name is exact. A stripped
    /// binary has none, so the functions are recovered from the code instead.
    /// See [`hereticus_recovery::scan`] for how, and for what that costs in accuracy.
    ///
    /// A universal Mach-O binary is read as its AArch64 slice, or as its
    /// x86-64 slice where it has no other. [`Binary::parse_slice`] chooses.
    pub fn parse(data: &[u8]) -> Result<Self, ObjError> {
        Self::parse_thin(crate::macho::slice_of(data, None)?)
    }

    /// Read `slice` of a universal Mach-O binary, as [`Binary::parse`] reads
    /// a binary. A file that is not universal is read whole, whatever its
    /// architecture.
    pub fn parse_slice(data: &[u8], slice: Slice) -> Result<Self, ObjError> {
        Self::parse_thin(crate::macho::slice_of(data, Some(slice))?)
    }

    /// Read a file that holds one architecture.
    fn parse_thin(data: &[u8]) -> Result<Self, ObjError> {
        let data = &*with_filled_calls(data)?;
        let file = object::File::parse(data)?;
        let isa = Isa::from_object(file.architecture(), file.is_little_endian(), file.flags())?;
        let isa = match isa.other_set() {
            Some(_) => isa.in_set(most_functions_encoded(&file, isa.arch())),
            None => isa,
        };

        if let object::File::MachO64(macho) = &file
            && let Some((functions, found_by)) =
                crate::macho::fileset_functions(macho).or_else(|| crate::macho::functions(macho))
        {
            return Ok(Self {
                isa,
                functions,
                found_by,
                addresses: address_space(&file),
                links: Links::of_object(&file),
                other_set: BTreeSet::new(),
                abi: abi_of(file.format()),
                calls: std::sync::OnceLock::new(),
                exported: exported_functions(&file),
            });
        }

        let mut functions = Vec::new();
        let mut other_set = BTreeSet::new();
        let unsized_ends = unsized_function_ends(&file, isa);
        // A COFF symbol has no size, and LLD gives no symbol to the code that
        // loads a DLL on its first call. The thunk before that code would thus
        // be too long. The scan below uses each symbol of a PE file as a start.
        let sized_symbols = file.symbols().filter(|_| file.format() != object::BinaryFormat::Pe);
        let dotted = dotted_code_symbols(&file);
        for symbol in sized_symbols {
            let size = match symbol.size() {
                0 => unsized_ends.get(&symbol.address()).map_or(0, |end| end - symbol.address()),
                size => size,
            };
            if symbol.kind() != SymbolKind::Text || size == 0 {
                continue;
            }

            let own = isa.in_set(encoding_of(isa.arch(), &symbol));
            let entry = isa.arch().descriptor_entry(&file, &symbol);
            if entry.is_some_and(|(_, entry)| {
                dotted.contains(&(entry, symbol.name().unwrap_or_default()))
            }) {
                continue;
            }
            let address = match entry {
                Some((_, entry)) => entry,
                None => own.arch().function_address(symbol.address()),
            };
            if own != isa {
                other_set.insert(address);
            }
            let code = match entry {
                Some((section, entry)) => section_code(&file, section, entry, size),
                None => symbol_code(&file, &symbol, address, size),
            };
            let Some(code) = code else { continue };
            let name = stable_name(symbol.name().unwrap_or_default());
            functions.push(Function {
                name: powerpc_stub_callee(name)
                    .map_or_else(|| name.to_string(), |callee| format!("{callee}@plt")),
                address,
                code,
            });
        }

        if file.kind() == ObjectKind::Relocatable
            && (covers_little_code(&file, &functions) || has_renamed_locals(&functions))
        {
            return Self::parse_module(&file, isa);
        }
        // A kernel can keep a few symbols and name the rest of its code in a
        // table of its own, so the few are not the whole answer.
        let kernel = match covers_little_code(&file, &functions) {
            true => Placement::of_object(&file)
                .map(|placement| {
                    let tables = || syscall_tables(&Links::of_object(&file), isa);
                    KernelNames::find(data, isa, &placement, tables)
                })
                .unwrap_or_default(),
            false => KernelNames::default(),
        };
        if !functions.is_empty() && kernel.is_empty() {
            // A stable order keeps output and snapshots reproducible; the
            // symbol table order is not guaranteed.
            functions.sort_by_key(|function| (function.address, function.name.clone()));
            let addresses = address_space(&file);
            let links = Links::of_object(&file);
            return Ok(Self {
                isa,
                functions,
                found_by: FoundBy::Symbols,
                addresses,
                links,
                other_set,
                abi: abi_of(file.format()),
                calls: std::sync::OnceLock::new(),
                exported: exported_functions(&file),
            });
        }

        if !has_code_section(&file) {
            return Self::parse_segments(&file, isa);
        }

        // Stripping keeps the dynamic symbol table, which names what the
        // library exports, so those functions keep their names, and their
        // instruction sets.
        let mut exported: BTreeMap<u64, &str> = BTreeMap::new();
        let mut other_set = BTreeSet::new();
        for symbol in file.dynamic_symbols() {
            if symbol.kind() == SymbolKind::Text
                && symbol.size() > 0
                && let Ok(name) = symbol.name()
            {
                // ARM marks a Thumb function by setting bit 0 of its address.
                let address = scan::symbol_address(isa.arch(), symbol.address());
                if isa.in_set(encoding_of(isa.arch(), &symbol)) != isa {
                    other_set.insert(address);
                }
                let name_of = exported.entry(address).or_insert(name);
                // Aliases share an address. The first by name keeps the
                // result the same whatever order the table lists them in.
                *name_of = (*name_of).min(name);
            }
        }
        // A PE file names its exports in a directory of its own, and each
        // function in its symbols, where it keeps them.
        let pe_names =
            hereticus_recovery::pe::exports(&file).into_iter().chain(pe_symbol_names(&file, isa));
        for (address, name) in pe_names {
            let name_of = exported.entry(address).or_insert(name);
            *name_of = (*name_of).min(name);
        }
        let links = Links::of_object(&file);
        let mut known = scan::Linked::default();
        kernel.add_to(&mut known);
        known.in_other_set.clone_from(&other_set);
        for function in &functions {
            let end = function.address + function.code.len() as u64;
            known.exported.push(function.address..end);
            exported.entry(function.address).or_insert(&function.name);
        }
        let found = scan::recover_functions_with(data, isa.arch(), known);
        // The scan tells the code in the other set apart, and reads the PLT
        // of a Thumb-2 library as A32.
        other_set.extend(starts_in_other_set(&found));
        let scanned: Vec<Function> = found
            .into_iter()
            .map(unnamed)
            .map(|function| {
                let name = exported.get(&function.address).copied();
                match name.or_else(|| kernel.name_at(function.address)) {
                    Some(name) => Function { name: stable_name(name).to_string(), ..function },
                    None => name_stub(function, isa.arch(), &links),
                }
            })
            .collect();

        // Code that yields no functions means the scan failed, not that the
        // binary is empty. Saying so beats reporting that nothing changed.
        if scanned.is_empty() {
            return Err(ObjError::NoFunctions);
        }
        // A PE file whose symbols name every function the scan finds is
        // read as one with symbols.
        let named_by_symbols = file.format() == object::BinaryFormat::Pe
            && file.symbols().next().is_some()
            && scanned.iter().all(|function| !function.name.is_empty());
        let found_by = match named_by_symbols {
            true => FoundBy::Symbols,
            false => FoundBy::Scanning,
        };

        Ok(Self {
            isa,
            functions: scanned,
            found_by,
            addresses: address_space(&file),
            links,
            other_set,
            abi: abi_of(file.format()),
            calls: std::sync::OnceLock::new(),
            exported: exported_functions(&file),
        })
    }

    /// Read an unlinked object whose symbols name little of its code, or
    /// name it by numbers, as a kernel module OpenWrt ships.
    ///
    /// OpenWrt's `strip-kmod.sh` keeps only the symbols that relocations
    /// need, and renames the local ones to numbers, as `_7`: measured on
    /// `ltq_ptm_vr9.ko` of 24.10.3, 8 symbols named 1.5 KiB of 12 KiB of
    /// code. On ARM more are kept, but named `_41` in one build and `_43`
    /// in the next for one function. So the code is scanned as a stripped
    /// binary's, with each function a symbol bounds as a start, and only
    /// the names that are not numbers kept. An unlinked object
    /// starts every section at zero, so each code section is placed after
    /// the one before it.
    fn parse_module(file: &object::File<'_>, isa: Isa) -> Result<Self, ObjError> {
        /// The least alignment of a section, so that a function starts
        /// where it would in the module.
        const LEAST_ALIGNMENT: u64 = 16;

        let arch = isa.arch();
        let mut bases: BTreeMap<usize, u64> = BTreeMap::new();
        let mut code: Vec<(u64, &[u8])> = Vec::new();
        let mut next: u64 = 0;
        for section in file.sections() {
            if section.kind() != object::SectionKind::Text || section.size() == 0 {
                continue;
            }
            let Ok(data) = section.data() else { continue };
            let base = next.next_multiple_of(section.align().max(LEAST_ALIGNMENT));
            bases.insert(section.index().0, base);
            code.push((base, data));
            next = base + data.len() as u64;
        }
        if code.is_empty() {
            return Err(ObjError::NoCode);
        }

        let mut named: BTreeMap<u64, &str> = BTreeMap::new();
        let mut exported = Vec::new();
        let mut other_set = BTreeSet::new();
        for symbol in file.symbols() {
            let Ok(name) = symbol.name() else { continue };
            let Some(base) = symbol.section_index().and_then(|index| bases.get(&index.0)) else {
                continue;
            };
            if symbol.kind() != SymbolKind::Text || symbol.size() == 0 {
                continue;
            }
            // A local renamed to a number still bounds its function, but
            // its name says nothing.
            let start = base + scan::symbol_address(arch, symbol.address());
            if isa.in_set(encoding_of(arch, &symbol)) != isa {
                other_set.insert(start);
            }
            exported.push(start..start + symbol.size());
            if !name.is_empty() && !crate::links::is_renamed_local(name) {
                named.insert(start, name);
            }
        }
        // `code_pointers` drops the tables of a `switch` itself, so each
        // pointer is a run of its own.
        let pointers =
            code_pointers(file, &bases).into_iter().map(|pointer| vec![pointer]).collect();
        let linked =
            scan::Linked { exported, pointers, in_other_set: other_set, ..Default::default() };
        let memory = hereticus_recovery::arch::Memory::new(&code);
        let found =
            scan::recover_in_memory(&code, &[], &linked, scan::Regions::CodeOnly, arch, &memory);
        let other_set = starts_in_other_set(&found).collect();
        let functions: Vec<Function> = found
            .into_iter()
            .map(unnamed)
            .map(|function| match named.get(&function.address) {
                Some(name) => Function { name: stable_name(name).to_string(), ..function },
                None => function,
            })
            .collect();
        if functions.is_empty() {
            return Err(ObjError::NoFunctions);
        }
        Ok(Self {
            isa,
            functions,
            found_by: FoundBy::Scanning,
            addresses: AddressSpace::none(),
            links: Links::of_module(file, arch, &bases),
            other_set,
            abi: abi_of(file.format()),
            calls: std::sync::OnceLock::new(),
            exported: exported_functions(file),
        })
    }

    /// Read an ELF file with no section headers through its segments.
    ///
    /// `sstrip`, which OpenWrt runs on every binary it ships, removes the
    /// section headers as well as the symbols. What the loader maps is still
    /// there, so each executable segment is read as a raw image at the
    /// address it loads at, with every loaded segment as the memory the code
    /// reads.
    ///
    /// Such a segment holds the headers and the read-only data as well as
    /// the code. The dynamic segment says where the code lies: `DT_INIT`
    /// opens it and `DT_FINI` comes last, so only what lies between is
    /// read. `.fini` is left out, as `crti` and `crtn` of the C library
    /// make it the same in every program.
    fn parse_segments(file: &object::File<'_>, isa: Isa) -> Result<Self, ObjError> {
        /// The tags of the dynamic segment that give where `.init` and
        /// `.fini` start.
        const DT_INIT: u64 = 12;
        const DT_FINI: u64 = 13;

        let arch = isa.arch();
        let dynamic = Dynamic::of(file);
        let init = dynamic.as_ref().and_then(|dynamic| dynamic.value(DT_INIT));
        let fini = dynamic.as_ref().and_then(|dynamic| dynamic.value(DT_FINI));
        let loaded: Vec<(u64, &[u8])> = file
            .segments()
            .filter_map(|segment| Some((segment.address(), segment.data().ok()?)))
            .filter(|(_, data)| !data.is_empty())
            .collect();
        let executable: Vec<(u64, &[u8])> = file
            .segments()
            .filter(|segment| {
                matches!(segment.flags(), SegmentFlags::Elf { p_flags, .. } if p_flags.0 & PF_X.0 != 0)
            })
            .filter_map(|segment| Some((segment.address(), segment.data().ok()?)))
            .collect();
        let code: Vec<(u64, &[u8])> = executable
            .iter()
            .map(|&(base, data)| match (init, fini) {
                (Some(init), Some(fini)) => clip(base, data, init..fini),
                _ => (base, data),
            })
            .filter(|(_, data)| data.len() >= arch.instruction_width())
            .collect();
        if code.is_empty() {
            return Err(ObjError::NoCode);
        }
        // The lazy binding stubs of MIPS are read apart, as MIPS32 whatever
        // the code around them is, and named for the import each resolves.
        let stubs: Vec<_> =
            code.iter().flat_map(|&(base, data)| arch.lazy_stubs(base, data)).collect();
        let code = without(&code, stubs.iter().map(|stub| stub.range.clone()));

        // The index of ARM lies after the code, so the whole segment is
        // searched for it. The call frame information of the others is
        // found the same way.
        let order = match file.is_little_endian() {
            true => unwind::ByteOrder::Little,
            false => unwind::ByteOrder::Big,
        };
        // The stubs of a PLT are found by their shape, as in a raw image.
        let index: Vec<scan::IndexEntry> = executable
            .iter()
            .flat_map(|&(base, data)| {
                let mut index = scan::find_exception_index(data, base, arch);
                if index.is_empty() {
                    let ranges = unwind::find_function_ranges(data, base, order);
                    index = scan::index_from_ranges(&ranges, arch);
                }
                let listed: BTreeSet<u64> = index.iter().map(|entry| entry.address).collect();
                let plt = scan::raw_plt_index(data, base, arch);
                index.extend(plt.into_iter().filter(|entry| !listed.contains(&entry.address)));
                index.sort_by_key(|entry| entry.address);
                index
            })
            .collect();
        let exports = dynamic.as_ref().map(|dynamic| dynamic.exports()).unwrap_or_default();
        let is_in_other_set = |export: &Export<'_>| {
            isa.in_set(arch.symbol_encoding(export.address, export.other)) != isa
        };
        let mut other_set: BTreeSet<u64> = exports
            .iter()
            .filter(|export| is_in_other_set(export))
            .map(|export| scan::symbol_address(arch, export.address))
            .collect();
        let linked = scan::Linked {
            exported: exports
                .iter()
                .map(|export| scan::symbol_range(isa.arch(), export.address, export.size))
                .collect(),
            pointers: Vec::new(),
            slot_names: dynamic
                .as_ref()
                .map(|dynamic| dynamic.slot_names(isa.arch()))
                .unwrap_or_default(),
            in_other_set: other_set.clone(),
        };
        let found = scan::recover_in_memory(
            &code,
            &index,
            &linked,
            scan::Regions::CodeAndData,
            arch,
            &hereticus_recovery::arch::Memory::new(&loaded),
        );
        other_set.extend(starts_in_other_set(&found));
        let functions: Vec<Function> = found.into_iter().map(unnamed).collect();
        if functions.is_empty() {
            return Err(ObjError::NoFunctions);
        }

        // The dynamic symbol table names what the file exports, as for a
        // file stripped the usual way.
        let mut exported: BTreeMap<u64, &str> = BTreeMap::new();
        for export in &exports {
            let address = scan::symbol_address(isa.arch(), export.address);
            let name_of = exported.entry(address).or_insert(export.name);
            *name_of = (*name_of).min(export.name);
        }
        let links = Links::of_object(file);
        let mut functions: Vec<Function> = functions
            .into_iter()
            .map(|function| match exported.get(&function.address) {
                Some(name) => Function { name: stable_name(name).to_string(), ..function },
                None => name_stub(function, arch, &links),
            })
            .collect();
        for stub in &stubs {
            let Some(bytes) = loaded.iter().find_map(|&(base, data)| {
                let start = usize::try_from(stub.range.start.checked_sub(base)?).ok()?;
                data.get(start..start + usize::try_from(stub.range.end - stub.range.start).ok()?)
            }) else {
                continue;
            };
            let name = dynamic
                .as_ref()
                .and_then(|dynamic| dynamic.symbol_name(stub.symbol))
                .map(|name| format!("{name}@plt"))
                .unwrap_or_default();
            // A stub is MIPS32, so in MIPS16e code it is in the other set.
            if isa.in_set(CodeSet::Full) != isa {
                other_set.insert(stub.range.start);
            }
            functions.push(Function { name, address: stub.range.start, code: bytes.to_vec() });
        }
        functions.extend(plt_stubs_after(arch, &executable, &code, &links));
        functions.sort_by_key(|function| function.address);

        Ok(Self {
            isa,
            functions,
            found_by: FoundBy::Scanning,
            addresses: AddressSpace::from_ranges(
                file.segments()
                    .map(|segment| segment.address()..segment.address() + segment.size()),
            ),
            links,
            other_set,
            abi: abi_of(file.format()),
            calls: std::sync::OnceLock::new(),
            exported: exported_functions(file),
        })
    }

    /// Read a blob that carries no container format.
    ///
    /// A flash dump is bytes and nothing else. There is no header to say what
    /// architecture the code is for, and no section table to say where it
    /// loads, so the caller states both.
    ///
    /// The whole blob is treated as code. Data mixed into it decodes as
    /// instructions, which is wrong but harmless: those words become opaque or
    /// meaningless entries that the matcher compares by content, so they
    /// affect one function's score rather than derailing the comparison.
    ///
    /// Boundaries are less reliable than in an object file. A raw image has no
    /// exception index, so recovery falls back to call targets and to the code
    /// after a return, which splits some functions at an internal return. See
    /// [`hereticus_recovery::scan`].
    pub fn parse_raw(data: &[u8], base: u64, isa: Isa) -> Result<Self, ObjError> {
        // Too short to hold one instruction. Without this the scanner reports
        // a "function" of two or three bytes that can never decode.
        if data.len() < isa.arch().instruction_width() {
            return Err(ObjError::NoCode);
        }

        let regions = [(base, data)];
        let mut index = scan::find_exception_index(data, base, isa.arch());
        if index.is_empty() {
            let order = match isa.byte_order() {
                ByteOrder::Big => unwind::ByteOrder::Big,
                ByteOrder::Little => unwind::ByteOrder::Little,
            };
            let ranges = unwind::find_function_ranges(data, base, order);
            index = scan::index_from_ranges(&ranges, isa.arch());
        }
        // Where the unwind index lists a function at the end of a PLT, its
        // entry closes the last stub already.
        let plt = scan::raw_plt_index(data, base, isa.arch());
        let listed: BTreeSet<u64> = index.iter().map(|entry| entry.address).collect();
        index.extend(plt.iter().filter(|entry| !listed.contains(&entry.address)));
        index.sort_by_key(|entry| entry.address);
        // The PLT of a Thumb-2 image is A32, but for the prefix that
        // switches a stub that T32 code calls.
        let mut other_set: BTreeSet<u64> = match isa.arch().stub_arch() {
            Some(_) => plt
                .iter()
                .filter(|entry| entry.unwinding == scan::Unwinding::Listed)
                .map(|entry| entry.address)
                .filter(|&address| {
                    let offset = usize::try_from(address - base).unwrap_or(usize::MAX);
                    let code = data.get(offset..).unwrap_or_default();
                    isa.arch().switch_at_start(code, address).is_none()
                })
                .collect(),
            None => BTreeSet::new(),
        };
        let links = Links::of_raw_image(base, data, isa);
        let placement = Placement::of_raw_image(base, data.len() as u64);
        let kernel = KernelNames::find(data, isa, &placement, || syscall_tables(&links, isa));
        let mut linked = scan::Linked::default();
        kernel.add_to(&mut linked);
        let found = scan::recover_in_memory(
            &regions,
            &index,
            &linked,
            scan::Regions::CodeAndData,
            isa.arch(),
            &hereticus_recovery::arch::Memory::new(&regions),
        );
        other_set.extend(starts_in_other_set(&found));
        let functions: Vec<Function> = found
            .into_iter()
            .map(unnamed)
            .map(|function| match kernel.name_at(function.address) {
                Some(name) => Function { name: stable_name(name).to_string(), ..function },
                None => name_stub(function, isa.arch(), &links),
            })
            .collect();

        if functions.is_empty() {
            return Err(ObjError::NoFunctions);
        }

        let addresses = AddressSpace::of_raw_image(base, data.len() as u64);
        Ok(Self {
            isa,
            functions,
            found_by: FoundBy::Scanning,
            addresses,
            links,
            abi: hereticus_arch::Abi::Unix,
            calls: std::sync::OnceLock::new(),
            exported: BTreeSet::new(),
            other_set,
        })
    }
}

/// `data`, with a distance of -4 in each empty call and jump of an x86 object.
///
/// An x86-64 ELF object keeps that distance in the relocation of the call and
/// 0 in the call itself. Such a call reads as `call $+5`, with which PIC code
/// reads the program counter, and such a jump seems to go to the instruction
/// after it. A 32-bit ELF object has the -4 in the code.
fn with_filled_calls(data: &[u8]) -> Result<Cow<'_, [u8]>, ObjError> {
    const DISTANCE: [u8; 4] = (-4_i32).to_le_bytes();

    let file = object::File::parse(data)?;
    let is_x86 = matches!(
        file.architecture(),
        object::Architecture::I386
            | object::Architecture::X86_64
            | object::Architecture::X86_64_X32
    );
    if !is_x86 || file.kind() != ObjectKind::Relocatable {
        return Ok(Cow::Borrowed(data));
    }
    let mut filled = Cow::Borrowed(data);
    for section in file.sections().filter(|section| section.kind() == object::SectionKind::Text) {
        let Some((start, size)) = section.file_range() else { continue };
        for (offset, relocation) in section.relocations() {
            let is_relative = matches!(
                relocation.kind(),
                object::RelocationKind::Relative | object::RelocationKind::PltRelative
            );
            let field = offset..offset.saturating_add(DISTANCE.len() as u64);
            if !is_relative || field.end > size {
                continue;
            }
            let at = |offset: u64| usize::try_from(start.checked_add(offset)?).ok();
            let (Some(code), Some(from), Some(to)) = (at(0), at(field.start), at(field.end)) else {
                continue;
            };
            let opens_transfer = match data.get(code..from) {
                Some([.., 0x0f, 0x80..=0x8f] | [.., 0xe8 | 0xe9]) => true,
                Some(_) | None => false,
            };
            if opens_transfer && data.get(from..to) == Some(&[0; 4]) {
                filled.to_mut()[from..to].copy_from_slice(&DISTANCE);
            }
        }
    }
    Ok(filled)
}

/// Copy out the bytes a symbol covers.
/// A symbol name without the part that changes when unrelated code does.
///
/// LLVM gives a local function it makes visible across a module a suffix
/// `.llvm.` and a hash of the module, so any edit to the module renames all
/// of them. Measured on smallvec built by Rust for ARM at `-Os`, the fix
/// renamed `SmallVec::reserve`, and each unedited caller of it read as calling
/// a different function. GCC's `.constprop.0` and `.isra.0` count clones in
/// order, so they stay.
pub fn stable_name(name: &str) -> &str {
    match name.rsplit_once(".llvm.") {
        Some((stem, hash))
            if !hash.is_empty() && hash.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            stem
        }
        _ => name,
    }
}

/// The callee of a PowerPC call stub, by the name of its symbol.
///
/// LLD and GNU `ld` write a stub for each call from PowerPC code to another
/// library, in `.text`, and name it by the distance of the PIC register from
/// its table, then the callee: `00000000.plt_pic32.memcpy` for LLD,
/// `00008000.got2.plt_pic32.memcpy` for GNU `ld`, and `plt_call32` in
/// place of `plt_pic32` for code that is not PIC. Each object that calls
/// gets a stub of its own, so a name repeats.
pub(crate) fn powerpc_stub_callee(name: &str) -> Option<&str> {
    let (distance, rest) = name.split_once('.')?;
    let is_distance = distance.len() == 8 && distance.bytes().all(|byte| byte.is_ascii_hexdigit());
    let rest = rest.strip_prefix("got2.").unwrap_or(rest);
    let callee = rest.strip_prefix("plt_pic32.").or_else(|| rest.strip_prefix("plt_call32."))?;
    (is_distance && !callee.is_empty()).then_some(callee)
}

/// The `size` bytes of `section` from `address` on.
fn section_code(
    file: &object::File<'_>,
    section: object::SectionIndex,
    address: u64,
    size: u64,
) -> Option<Vec<u8>> {
    let section = file.section_by_index(section).ok()?;
    let start = usize::try_from(address.checked_sub(section.address())?).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    section.data().ok()?.get(start..end).map(<[u8]>::to_vec)
}

fn symbol_code(
    file: &object::File<'_>,
    symbol: &object::Symbol<'_, '_>,
    address: u64,
    size: u64,
) -> Option<Vec<u8>> {
    let section = file.section_by_index(symbol.section_index()?).ok()?;
    let data = section.data().ok()?;

    // Symbol addresses are absolute; section data starts at the section
    // address, so rebase before slicing.
    let start = address.checked_sub(section.address())? as usize;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    data.get(start..end).map(<[u8]>::to_vec)
}

/// The address of the code that each symbol `.name` names, with `name`.
///
/// The first compilers for ELFv1 named the code of a function `.name` and
/// its descriptor `name`, as in the kernel of Debian 8. The size of the
/// descriptor is then its own, 24 bytes, so only `.name` tells where the code
/// ends.
fn dotted_code_symbols<'data>(file: &object::File<'data>) -> BTreeSet<(u64, &'data str)> {
    file.symbols()
        .filter(|symbol| symbol.kind() == SymbolKind::Text && symbol.size() != 0)
        .filter_map(|symbol| Some((symbol.address(), symbol.name().ok()?.strip_prefix('.')?)))
        .collect()
}

/// The end of each x86 function whose symbol gives no size, by its start:
/// the next symbol of code in its section, or the end of the section, with
/// the padding before it left out.
///
/// GCC writes `__x86.get_pc_thunk.bx` and the other thunks of 32-bit PIC
/// with no size once they are linked, and they are functions all the same:
/// left out, each thunk read as code of the function before it. On another
/// architecture a symbol of code with no size marks no function.
fn unsized_function_ends(file: &object::File<'_>, isa: Isa) -> BTreeMap<u64, u64> {
    if isa.arch().unsized_symbol() == UnsizedSymbol::MarksNothing
        || file.kind() == ObjectKind::Relocatable
    {
        return BTreeMap::new();
    }
    let starts: BTreeSet<u64> = file
        .symbols()
        .filter(|symbol| symbol.kind() == SymbolKind::Text)
        .map(|symbol| symbol.address())
        .collect();
    file.symbols()
        .filter(|symbol| symbol.kind() == SymbolKind::Text && symbol.size() == 0)
        .filter_map(|symbol| {
            let section = file.section_by_index(symbol.section_index()?).ok()?;
            let section_end = section.address() + section.size();
            let start = symbol.address();
            let next = starts.range(start + 1..).next().copied().unwrap_or(section_end);
            let data = section.data().ok()?;
            let from = usize::try_from(start.checked_sub(section.address())?).ok()?;
            let to = usize::try_from(next.min(section_end) - section.address()).ok()?;
            let code = isa.arch().trim_padding(data.get(from..to)?);
            (!code.is_empty()).then(|| (start, start + code.len() as u64))
        })
        .collect()
}

/// The start and the name of each function the symbols of the PE file
/// `file` name. Empty where `file` is no PE file.
fn pe_symbol_names<'data>(file: &object::File<'data>, isa: Isa) -> Vec<(u64, &'data str)> {
    if file.format() != object::BinaryFormat::Pe {
        return Vec::new();
    }
    file.symbols()
        .filter(|symbol| symbol.kind() == SymbolKind::Text)
        .filter_map(|symbol| {
            let name = symbol.name().ok().filter(|name| !name.is_empty())?;
            let name = isa.arch().undecorated_name(name);
            Some((symbol.address(), name))
        })
        .collect()
}

/// The encoding of the function a symbol names, as `arch` reads its
/// address and, in an ELF file, its `st_other` field.
fn encoding_of(arch: &dyn Arch, symbol: &object::Symbol<'_, '_>) -> CodeSet {
    let other = match symbol.flags() {
        object::SymbolFlags::Elf { st_other, .. } => st_other.0,
        _ => 0,
    };
    arch.symbol_encoding(symbol.address(), other)
}

/// The encoding of most functions of a file, as their symbols say.
///
/// The symbol table says it where there is one, and the dynamic symbol
/// table where it was stripped, through the dynamic segment where `sstrip`
/// removed the section headers too. Where neither is left, as in stripped
/// firmware, a MIPS file says in its header that it holds MIPS16e code.
/// Else the addresses of code that relocations store say it, as each keeps
/// bit 0 of the function it points at: a library that exports nothing has
/// no entry point, but its tables of pointers to functions are relocated.
/// Where no relocation stores one, bit 0 of the entry point says which set
/// the code runs in. The entry of a MIPS16e program is MIPS32 code of the C
/// library.
fn most_functions_encoded(file: &object::File<'_>, arch: &dyn Arch) -> CodeSet {
    /// The functions `crti` and `crtn` of the C library make, in the full
    /// set whatever set the program is built in. An executable exports
    /// little more, so they would outvote it.
    const FROM_THE_C_LIBRARY: [&str; 2] = ["_init", "_fini"];

    let count = |symbols: &mut dyn Iterator<Item = object::Symbol<'_, '_>>| {
        symbols
            .filter(|symbol| symbol.kind() == SymbolKind::Text && symbol.size() > 0)
            .filter(|symbol| !symbol.name().is_ok_and(|name| FROM_THE_C_LIBRARY.contains(&name)))
            .fold((0usize, 0usize), |(compact, all), symbol| {
                let found = usize::from(encoding_of(arch, &symbol) == CodeSet::Compact);
                (compact + found, all + 1)
            })
    };
    // A file with no section headers keeps its dynamic symbols only in the
    // dynamic segment.
    let exported = || {
        let exports = Dynamic::of(file).map(|dynamic| dynamic.exports());
        let exports = exports.unwrap_or_default();
        let ours = exports.iter().filter(|export| !FROM_THE_C_LIBRARY.contains(&export.name));
        ours.fold((0usize, 0usize), |(compact, all), export| {
            let encoding = arch.symbol_encoding(export.address, export.other);
            (compact + usize::from(encoding == CodeSet::Compact), all + 1)
        })
    };
    let (compact, all) = match count(&mut file.symbols()) {
        (_, 0) => match count(&mut file.dynamic_symbols()) {
            (_, 0) => exported(),
            counted => counted,
        },
        counted => counted,
    };
    let most_of = |(compact, all): (usize, usize)| compact * 2 > all;
    let most = match all {
        0 => match code_pointers_encoded(file) {
            _ if holds_compact_code(file, arch) => true,
            (_, 0) => file.entry() & 1 == 1,
            pointers => most_of(pointers),
        },
        _ => most_of((compact, all)),
    };
    match most {
        true => CodeSet::Compact,
        false => CodeSet::Full,
    }
}

/// How many of the addresses of code that the relocations of `file` store
/// have bit 0 set, and how many there are.
fn code_pointers_encoded(file: &object::File<'_>) -> (usize, usize) {
    let code: Vec<core::ops::Range<u64>> = file
        .sections()
        .filter(|section| section.kind() == object::SectionKind::Text)
        .map(|section| section.address()..section.address() + section.size())
        .collect();
    crate::links::stored_addresses(file)
        .filter(|&address| code.iter().any(|range| range.contains(&(address & !1))))
        .fold((0, 0), |(compact, all), address| (compact + usize::from(address & 1 == 1), all + 1))
}

/// The starts of the functions of `found` in the other set of the binary.
fn starts_in_other_set(found: &[scan::Recovered]) -> impl Iterator<Item = u64> {
    found
        .iter()
        .filter(|function| function.set == scan::InstructionSet::Other)
        .map(|function| function.address)
}

/// The function the scan found, with no name yet.
fn unnamed(found: scan::Recovered) -> Function {
    Function { name: String::new(), address: found.address, code: found.code }
}

/// `function`, named for its callee where it is a PLT stub whose slot a
/// relocation names. Every stub is the same code but for its slot, so
/// without the name, stubs pair by their order, which a new import moves.
fn name_stub(function: Function, arch: &dyn Arch, links: &Links) -> Function {
    match links.stub_name(arch, &function) {
        Some(name) => Function { name, ..function },
        None => function,
    }
}

/// The PLT stubs in `executable` past the end of `code`, each named for
/// its callee, where a relocation names the slot it jumps through.
///
/// GNU `ld` puts the PLT of a MIPS16e executable that is not PIC after
/// `.fini`, which the scan of the code between `DT_INIT` and `DT_FINI`
/// does not reach. The stubs lie in a row, so each runs to the next.
fn plt_stubs_after(
    arch: &dyn Arch,
    executable: &[(u64, &[u8])],
    code: &[(u64, &[u8])],
    links: &Links,
) -> Vec<Function> {
    /// Each stub starts on a word.
    const STUB_ALIGNMENT: u64 = 4;
    /// More bytes than any PLT stub holds.
    const STUB_BYTES: u64 = 16;

    let code_end = code.iter().map(|&(base, data)| base + data.len() as u64).max().unwrap_or(0);
    let starts: Vec<(u64, &[u8])> = executable
        .iter()
        .flat_map(|&(base, data)| {
            let end = base + data.len() as u64;
            let first = code_end.max(base).next_multiple_of(STUB_ALIGNMENT);
            (first..end).step_by(STUB_ALIGNMENT as usize).filter_map(move |address| {
                let offset = usize::try_from(address - base).ok()?;
                let stub = &data[offset..(offset + STUB_BYTES as usize).min(data.len())];
                arch.stub_slot(stub, address).and_then(|slot| links.slot_name(slot))?;
                Some((address, stub))
            })
        })
        .collect();
    let next_starts = starts.iter().skip(1).map(|&(address, _)| Some(address)).chain([None]);
    starts
        .iter()
        .zip(next_starts)
        .filter_map(|(&(address, stub), next)| {
            let length = next.map_or(STUB_BYTES, |next| (next - address).min(STUB_BYTES));
            let code = stub.get(..usize::try_from(length).ok()?).unwrap_or(stub).to_vec();
            let function = Function { name: String::new(), address, code };
            Some(Function { name: links.stub_name(arch, &function)?, ..function })
        })
        .collect()
}

/// The parts of `regions` outside every one of `cuts`, which are sorted.
fn without<'a, Cuts: Iterator<Item = core::ops::Range<u64>> + Clone>(
    regions: &[(u64, &'a [u8])],
    cuts: Cuts,
) -> Vec<(u64, &'a [u8])> {
    let mut parts = Vec::new();
    for &(base, data) in regions {
        let end = base + data.len() as u64;
        let mut from = base;
        for cut in cuts.clone().filter(|cut| cut.start < end && cut.end > base) {
            if cut.start > from {
                parts.push((from, &data[(from - base) as usize..(cut.start - base) as usize]));
            }
            from = from.max(cut.end.min(end));
        }
        if from < end {
            parts.push((from, &data[(from - base) as usize..]));
        }
    }
    parts
}

/// The bytes of `data`, at `base`, that lie in `range`, where the two
/// overlap. Where they do not, all of `data`.
fn clip(base: u64, data: &[u8], range: core::ops::Range<u64>) -> (u64, &[u8]) {
    let start = range.start.max(base);
    let end = range.end.min(base + data.len() as u64);
    if start >= end {
        return (base, data);
    }
    (start, &data[(start - base) as usize..(end - base) as usize])
}

/// Report whether the header of `file` says that it holds code of the
/// compact set of `arch`.
fn holds_compact_code(file: &object::File<'_>, arch: &dyn Arch) -> bool {
    match file.flags() {
        object::FileFlags::Elf { e_flags, .. } => arch.holds_compact_code(e_flags.0),
        _ => false,
    }
}

/// The addresses a linked file occupies: each section it loads, `.bss`
/// included.
///
/// An unlinked object gets none. Its sections all start at zero, and the code
/// holds zeros where the linker will write addresses, so nothing in it is an
/// address yet.
fn address_space(file: &object::File<'_>) -> AddressSpace {
    if file.kind() == ObjectKind::Relocatable {
        return AddressSpace::none();
    }
    AddressSpace::from_ranges(
        file.sections()
            .filter(|section| section.address() != 0)
            .map(|section| section.address()..section.address().saturating_add(section.size())),
    )
}

/// The addresses in code, as `bases` places each code section, that the
/// data of the unlinked `file` points at: a table of callbacks, as the
/// `net_device_ops` of a driver, holds the address of each, and a
/// relocation of the table names the section and the offset in it.
///
/// The table a `switch` jumps through points into code too, at each case.
/// Its words lie in a row and point into one function, where a table of
/// callbacks has gaps, or points at functions far apart. Measured on
/// `ltq_ptm_vr9.ko`, the cases of the `ioctl` handler cut it in eight.
fn code_pointers(file: &object::File<'_>, bases: &BTreeMap<usize, u64>) -> Vec<u64> {
    let order = if file.is_little_endian() {
        crate::links::ByteOrder::Little
    } else {
        crate::links::ByteOrder::Big
    };
    let width: u64 = if file.is_64() { 8 } else { 4 };
    let mut pointers = Vec::new();
    for section in file.sections().filter(|section| section.kind() != object::SectionKind::Text) {
        let data = section.data().unwrap_or_default();
        // Each word that points into code, by its offset in the section.
        let words: Vec<(u64, u64)> = section
            .relocations()
            .filter_map(|(offset, relocation)| {
                let object::RelocationTarget::Symbol(index) = relocation.target() else {
                    return None;
                };
                let symbol = file.symbol_by_index(index).ok()?;
                let base = bases.get(&symbol.section_index()?.0)?;
                let addend = match relocation.has_implicit_addend() {
                    true => {
                        let start = usize::try_from(offset).ok()?;
                        order.read(data.get(start..start + width as usize)?)
                    }
                    false => relocation.addend() as u64,
                };
                Some((offset, base.wrapping_add(symbol.address()).wrapping_add(addend)))
            })
            .collect();
        pointers.extend(without_switch_tables(words, width));
    }
    pointers.sort_unstable();
    pointers.dedup();
    pointers
}

/// The targets of `words`, each `(offset, target)` of one section, but for
/// those of a run that looks like the table of a `switch`: see
/// [`code_pointers`].
fn without_switch_tables(mut words: Vec<(u64, u64)>, width: u64) -> Vec<u64> {
    /// A table this long, of words in a row, may be a `switch`.
    const LEAST_CASES: usize = 4;
    /// Wider than the cases of any `switch` in one function.
    const WIDEST_CASES: u64 = 0x800;

    words.sort_unstable();
    words
        .chunk_by(|before, after| after.0 == before.0 + width)
        .filter(|run| {
            let (low, high) = run.iter().fold((u64::MAX, 0), |(low, high), &(_, target)| {
                (low.min(target), high.max(target))
            });
            run.len() < LEAST_CASES || high - low >= WIDEST_CASES
        })
        .flatten()
        .map(|&(_, target)| target)
        .collect()
}

/// Report whether any of `functions` is named by a local that OpenWrt's
/// `strip-kmod.sh` renamed to a number: see [`crate::links::is_renamed_local`].
fn has_renamed_locals(functions: &[Function]) -> bool {
    functions.iter().any(|function| crate::links::is_renamed_local(&function.name))
}

/// Report whether `functions`, read from the symbols of `file`, cover less
/// than half of its code.
fn covers_little_code(file: &object::File<'_>, functions: &[Function]) -> bool {
    let code: u64 = file
        .sections()
        .filter(|section| section.kind() == object::SectionKind::Text)
        .map(|section| section.size())
        .sum();
    let covered: u64 = functions.iter().map(|function| function.code.len() as u64).sum();
    covered * 2 < code
}

/// Report whether `word` can be the offset of a vtable in its object, the
/// first word of its header: zero, or the negated offset of a base class.
fn is_object_offset(word: u64, width: Width) -> bool {
    let negated = match width {
        Width::Bits32 => u64::from((word as u32).wrapping_neg()),
        Width::Bits64 => word.wrapping_neg(),
    };
    negated < FARTHEST_BASE && negated % width.bytes() as u64 == 0
}

/// Report whether `text` reads as the name a type information of the
/// Itanium C++ ABI keeps for a class: a length and an identifier, as
/// `3Foo`, a nested name, as `N8tinyxml27XMLNodeE`, a name in `std`, as
/// `St9exception`, or a class local to a function, as `Z4mainE3Foo`.
/// GCC marks the name of a class of internal linkage with `*`.
///
/// The name of a class is a C++ identifier, so a text of other bytes is a
/// pointer that only looks like a vtable.
fn is_type_name(text: &str) -> bool {
    let name = text.strip_prefix('*').unwrap_or(text);
    let bytes = name.as_bytes();
    let first = bytes.first().copied().unwrap_or_default();
    let valid_bytes = bytes.iter().all(|&byte| byte.is_ascii_alphanumeric() || byte == b'_');
    let well_formed = match first {
        b'1'..=b'9' => {
            let digits = bytes.iter().take_while(|byte| byte.is_ascii_digit()).count();
            let length: usize = name[..digits].parse().unwrap_or(usize::MAX);
            length <= bytes.len() - digits
        }
        b'N' | b'Z' => bytes.len() > 2 && bytes.contains(&b'E'),
        b'S' => bytes.len() > 2,
        _ => false,
    };
    valid_bytes && well_formed
}

fn has_code_section(file: &object::File<'_>) -> bool {
    file.sections().any(|section| section.kind() == object::SectionKind::Text && section.size() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mixed_binary_names_the_set_of_each_function() {
        let mut facts = CallFacts::default();
        assert_eq!(facts.isa_at(0x1000), None, "one instruction set");
        facts.mixed = Some(MixedSets {
            isa: Isa::Arm32,
            other: Isa::Thumb2,
            other_set: [0x2000].into_iter().collect(),
        });
        assert_eq!(facts.isa_at(0x1000), Some(Isa::Arm32));
        assert_eq!(facts.isa_at(0x2000), Some(Isa::Thumb2));
    }

    #[test]
    fn a_powerpc_call_stub_is_named_by_its_callee() {
        assert_eq!(powerpc_stub_callee("00000000.plt_pic32.memcpy"), Some("memcpy"));
        assert_eq!(powerpc_stub_callee("00008000.got2.plt_pic32.inflate"), Some("inflate"));
        assert_eq!(powerpc_stub_callee("00000000.plt_call32.puts"), Some("puts"));
        assert_eq!(powerpc_stub_callee("0000.plt_pic32.memcpy"), None, "8 hex digits");
        assert_eq!(powerpc_stub_callee("zzzzzzzz.plt_pic32.memcpy"), None);
        assert_eq!(powerpc_stub_callee("00000000.plt_pic32."), None, "no callee");
        assert_eq!(powerpc_stub_callee("memcpy"), None);
        assert_eq!(powerpc_stub_callee("deflate.constprop.0"), None);
    }

    #[test]
    fn rejects_bytes_that_are_not_an_object() {
        assert!(matches!(Binary::parse(b"not an elf"), Err(ObjError::Parse(_))));
    }

    /// A table is two or more addresses of functions in a row, or three
    /// inside a function. A null, a word that is no function, or a gap ends
    /// one, and bit 0 of an address is dropped.
    #[test]
    fn a_table_is_a_run_of_function_addresses() {
        let functions: Vec<Function> = (0..3)
            .map(|index| Function {
                name: String::new(),
                address: 0x1000 + index * 0x10,
                code: vec![0; if index == 2 { 0x18 } else { 4 }],
            })
            .collect();
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        let memory = vec![
            (0x2000, words(&[0x1000, 0x1011, 0x5555, 0x1020, 0x1000, 0, 0x1010, 0x1020])),
            // One address alone, then a table that the gap before it ends.
            (0x3000, words(&[0x1000])),
            (0x3008, words(&[0x1010, 0x1000])),
            // Inside the function at 0x1020: two are not enough, three are.
            (0x1020, words(&[0x1000, 0x1010, 0, 0x1000, 0x1010, 0x1000])),
        ];
        let binary = Binary {
            isa: Isa::Arm32,
            functions,
            found_by: FoundBy::Symbols,
            addresses: AddressSpace::none(),
            links: Links::of_parts(memory, BTreeMap::new()),
            other_set: BTreeSet::new(),
            abi: hereticus_arch::Abi::Unix,
            calls: std::sync::OnceLock::new(),
            exported: BTreeSet::new(),
        };
        assert_eq!(
            binary.function_tables(),
            [vec![0, 1], vec![2, 0], vec![1, 2], vec![1, 0], vec![0, 1, 0]]
        );
    }

    /// A text in a record names each function of the record, by how many
    /// words from it the text sits. A word that points at a function, a
    /// gap between words, or a text past [`ROW_REACH`] names nothing.
    #[test]
    fn a_row_text_names_the_functions_of_its_record() {
        let functions: Vec<Function> = (0..4)
            .map(|index| Function {
                name: String::new(),
                address: 0x1000 + index * 0x10,
                code: vec![0; 4],
            })
            .collect();
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        let texts = b"\0recv-size-max\0frag-size-limit\0".to_vec();
        let (recv, frag) = (0x5001, 0x500f);
        let memory = vec![
            (0x5000, texts),
            // {name, get, set}, as nng keeps its options.
            (0x2000, words(&[recv, 0x1000, 0x1011])),
            // {set, name}: the text after the function.
            (0x3000, words(&[0x1020, frag])),
            // A gap between the text and the function.
            (0x4000, words(&[frag])),
            (0x4010, words(&[0x1030])),
            // Too far: four words from the text.
            (0x6000, words(&[recv, 0, 0, 0, 0x1030])),
        ];
        let binary = Binary {
            isa: Isa::Arm32,
            functions,
            found_by: FoundBy::Symbols,
            addresses: AddressSpace::none(),
            links: Links::of_parts(memory, BTreeMap::new()),
            other_set: BTreeSet::new(),
            abi: hereticus_arch::Abi::Unix,
            calls: std::sync::OnceLock::new(),
            exported: BTreeSet::new(),
        };
        let row = |text, slots| RowText { text, slots };
        assert_eq!(
            binary.row_texts(),
            [
                vec![row("recv-size-max", -1)],
                vec![row("recv-size-max", -2)],
                vec![row("frag-size-limit", 1)],
                vec![],
            ]
        );
    }

    /// A vtable after its header names the class of each of its slots: the
    /// type information it points to holds the name of the class. A
    /// header whose first word is no offset, a name that is no type, or a
    /// gap names nothing, and a run ends at a word that is no function.
    #[test]
    fn a_vtable_names_the_class_of_each_slot() {
        let functions: Vec<Function> = (0..4)
            .map(|index| Function {
                name: String::new(),
                address: 0x1000 + index * 0x10,
                code: vec![0; 4],
            })
            .collect();
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        let names = b"\0N3foo4NodeE\x003Bar\0not a type\0".to_vec();
        let (node, bar, not_a_type) = (0x5001, 0x500d, 0x5012);
        // Each type information: the vtable of its kind, then the name.
        let type_infos = words(&[0, node, 0, bar, 0, not_a_type]);
        let (node_info, bar_info, bad_info) = (0x6000, 0x6008, 0x6010);
        let memory = vec![
            (0x5000, names),
            (0x6000, type_infos),
            // Node: its offset, its type, then three functions and a null.
            (0x2000, words(&[0, node_info, 0x1000, 0x1011, 0x1020, 0, 0x1030])),
            // Bar, as a base class 8 bytes into its object.
            (0x3000, words(&[(-8i32) as u32, bar_info, 0x1020])),
            // An offset too large, a name that is no type, and a gap.
            (0x4000, words(&[0x10_0000, node_info, 0x1030])),
            (0x4100, words(&[0, bad_info, 0x1030])),
            (0x4200, words(&[0, node_info])),
            (0x4210, words(&[0x1030])),
        ];
        let binary = Binary {
            isa: Isa::Arm32,
            functions,
            found_by: FoundBy::Symbols,
            addresses: AddressSpace::none(),
            links: Links::of_parts(memory, BTreeMap::new()),
            other_set: BTreeSet::new(),
            abi: hereticus_arch::Abi::Unix,
            calls: std::sync::OnceLock::new(),
            exported: BTreeSet::new(),
        };
        let slot = |class, slot, length| VirtualSlot { class, slot, length };
        assert_eq!(
            binary.virtual_slots(),
            [
                vec![slot("N3foo4NodeE", 0, 3)],
                vec![slot("N3foo4NodeE", 1, 3)],
                vec![slot("3Bar", 0, 1), slot("N3foo4NodeE", 2, 3)],
                vec![],
            ]
        );
    }

    #[test]
    fn a_type_name_is_a_mangled_class() {
        for name in
            ["3Foo", "N8tinyxml27XMLNodeE", "St9exception", "Z4mainE3Foo", "*N12_GLOBAL__N_13FooE"]
        {
            assert!(is_type_name(name), "{name}");
        }
        for name in [
            "",
            "*",
            "Foo",
            "4Foo",
            "0Foo",
            "N",
            "NE",
            "St",
            "N3foo",
            "3Foo bar",
            "%d",
            "99999999999999999999x",
        ] {
            assert!(!is_type_name(name), "{name}");
        }
    }

    /// Any text reads as a type name or not without a panic, and a length
    /// and an identifier of that length always reads as one.
    #[test]
    fn any_text_reads_as_a_type_name_without_a_panic() {
        bolero::check!().with_type::<String>().for_each(|text| {
            let _ = is_type_name(text);
            let identifier: String = text.chars().filter(char::is_ascii_alphabetic).collect();
            if !identifier.is_empty() {
                assert!(is_type_name(&format!("{}{identifier}", identifier.len())));
            }
        });
    }

    #[test]
    fn an_object_offset_is_zero_or_a_small_negative_word() {
        assert!(is_object_offset(0, Width::Bits64));
        assert!(is_object_offset((-16i64) as u64, Width::Bits64));
        assert!(is_object_offset(u64::from((-8i32) as u32), Width::Bits32));
        assert!(!is_object_offset((-4i64) as u64, Width::Bits64), "not a multiple of a word");
        assert!(!is_object_offset(8, Width::Bits64), "a base is after the start");
        assert!(!is_object_offset(0x1000, Width::Bits32), "an address");
        assert!(!is_object_offset((-(1i64 << 30)) as u64, Width::Bits64), "too far");
    }

    /// Cuts take their bytes out of the regions they overlap, and a cut
    /// that covers a whole region removes it.
    #[test]
    fn without_cuts_out_ranges() {
        let data = [0u8, 1, 2, 3, 4, 5, 6, 7];
        let regions = [(0x100, &data[..]), (0x200, &data[..4])];
        let parts = without(&regions, [0x102..0x104, 0x106..0x10a, 0x200..0x204].into_iter());
        assert_eq!(parts, [(0x100, &data[..2]), (0x104, &data[4..6])]);
        assert_eq!(without(&regions, core::iter::empty()), regions);
    }

    /// A run of four or more words in a row that point close together is
    /// the table of a `switch`; a table of callbacks has gaps, or points
    /// far apart.
    #[test]
    fn a_switch_table_points_at_no_function() {
        let switch: Vec<(u64, u64)> = (0..4).map(|case| (case * 4, 0x2700 + case * 0x20)).collect();
        assert!(without_switch_tables(switch, 4).is_empty());
        let callbacks = vec![(0x80, 0x100), (0x90, 0x2000), (0x94, 0x2100), (0x98, 0x2200)];
        assert_eq!(without_switch_tables(callbacks, 4), [0x100, 0x2000, 0x2100, 0x2200]);
        let far: Vec<(u64, u64)> = (0..4).map(|slot| (slot * 4, slot * 0x1000)).collect();
        assert_eq!(without_switch_tables(far, 4), [0, 0x1000, 0x2000, 0x3000]);
    }

    /// An unlinked object whose functions are named by numbers, as a kernel
    /// module OpenWrt ships, reads with the symbols as bounds and no names
    /// but the real ones.
    #[test]
    fn a_kernel_module_keeps_no_name_that_is_a_number() {
        use object::write::{Object as Written, Symbol, SymbolSection};
        let mut written = Written::new(
            object::BinaryFormat::Elf,
            object::Architecture::Arm,
            object::Endianness::Little,
        );
        let text = written.section_id(object::write::StandardSection::Text);
        // mov r0, #1; bx lr, and mov r0, #2; bx lr.
        let code: Vec<u8> = [0xe3a0_0001_u32, 0xe12f_ff1e, 0xe3a0_0002, 0xe12f_ff1e]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        written.append_section_data(text, &code, 4);
        for (name, value, scope) in [
            ("_3", 0, object::SymbolScope::Compilation),
            ("tun_init", 8, object::SymbolScope::Dynamic),
        ] {
            written.add_symbol(Symbol {
                name: name.as_bytes().to_vec(),
                value,
                size: 8,
                kind: SymbolKind::Text,
                scope,
                weak: false,
                section: SymbolSection::Section(text),
                flags: object::SymbolFlags::None,
            });
        }
        let binary = Binary::parse(&written.write().expect("the object writes")).expect("parses");
        let found: Vec<(u64, &str)> = binary
            .functions
            .iter()
            .map(|function| (function.address, function.name.as_str()))
            .collect();
        assert_eq!(found, [(0, ""), (8, "tun_init")]);
        assert_eq!(binary.found_by, FoundBy::Scanning);
    }

    #[test]
    fn rejects_empty_input() {
        assert!(Binary::parse(&[]).is_err());
    }

    #[test]
    fn a_name_loses_the_hash_of_its_module() {
        assert_eq!(stable_name("_RNvMs_reserve.llvm.17076722752549331491"), "_RNvMs_reserve");
        assert_eq!(stable_name("inflate"), "inflate");
        assert_eq!(stable_name("deflate.constprop.0"), "deflate.constprop.0");
        assert_eq!(stable_name("odd.llvm."), "odd.llvm.", "no hash");
        assert_eq!(stable_name("odd.llvm.12a"), "odd.llvm.12a", "not a hash");
        assert_eq!(stable_name(""), "");
    }

    const EVERY_ISA: [Isa; 21] = [
        Isa::Arm32,
        Isa::Thumb2,
        Isa::Arm32Be8,
        Isa::Thumb2Be8,
        Isa::Arm32Be32,
        Isa::Thumb2Be32,
        Isa::Aarch64,
        Isa::Mips32,
        Isa::Mips32Be,
        Isa::Mips16,
        Isa::Mips16Be,
        Isa::PowerPc,
        Isa::PowerPcLe,
        Isa::PowerPc64,
        Isa::PowerPc64Le,
        Isa::RiscV32,
        Isa::RiscV64,
        Isa::Mips64,
        Isa::Mips64Be,
        Isa::MipsN32,
        Isa::MipsN32Be,
    ];

    #[test]
    fn clip_keeps_what_lies_in_the_range() {
        let data = [0u8, 1, 2, 3, 4, 5, 6, 7];
        assert_eq!(clip(0x100, &data, 0x102..0x106), (0x102, &data[2..6]));
        assert_eq!(clip(0x100, &data, 0x0..0x104), (0x100, &data[..4]));
        assert_eq!(clip(0x100, &data, 0x106..0x200), (0x106, &data[6..]));
        assert_eq!(clip(0x100, &data, 0x200..0x300), (0x100, &data[..]), "no overlap");
        assert_eq!(clip(0x100, &data, 0x104..0x104), (0x100, &data[..]), "empty range");
    }

    /// The ELF header flags of an ARM file whose `e_flags` are `e_flags`.
    fn arm_flags(e_flags: u32) -> object::FileFlags {
        object::FileFlags::Elf {
            e_flags: object::elf::FileFlags(e_flags),
            abi_version: 0,
            os_abi: object::elf::OsAbi::default(),
        }
    }

    /// A big-endian ARM file is read as BE8 where its header says so, and
    /// each set of BE8 keeps to BE8: only the data is big endian there.
    #[test]
    fn a_big_endian_arm_file_reads_as_be8() {
        let be8 = arm_flags(object::elf::EF_ARM_EABI_VER5.0 | object::elf::EF_ARM_BE8.0);
        assert!(matches!(
            Isa::from_object(object::Architecture::Arm, false, be8),
            Ok(Isa::Arm32Be8)
        ));
        assert!(matches!(
            Isa::from_object(object::Architecture::Arm, true, arm_flags(0)),
            Ok(Isa::Arm32)
        ));
        assert_eq!(Isa::Arm32Be8.in_set(CodeSet::Compact), Isa::Thumb2Be8);
        assert_eq!(Isa::Thumb2Be8.byte_order(), ByteOrder::Big);
        assert_eq!(Isa::Thumb2.byte_order(), ByteOrder::Little);
        let word = [0x00, 0x01, 0x02, 0x03];
        assert_eq!(Isa::Arm32Be8.arch().read_pointer(&word), 0x0001_0203);
        assert_eq!(Isa::Arm32.arch().read_pointer(&word), 0x0302_0100);
    }

    /// A big-endian ARM file with no `EF_ARM_BE8` is BE32, and each set of
    /// BE32 keeps to BE32. A file of no ELF has no such flag, so it stays
    /// BE8, as before.
    #[test]
    fn a_big_endian_arm_file_without_be8_reads_as_be32() {
        let be32 = arm_flags(object::elf::EF_ARM_EABI_VER5.0);
        assert!(matches!(
            Isa::from_object(object::Architecture::Arm, false, be32),
            Ok(Isa::Arm32Be32)
        ));
        assert!(matches!(
            Isa::from_object(object::Architecture::Arm, false, object::FileFlags::None),
            Ok(Isa::Arm32Be8)
        ));
        assert_eq!(Isa::Arm32Be32.in_set(CodeSet::Compact), Isa::Thumb2Be32);
        assert_eq!(Isa::Thumb2Be32.in_set(CodeSet::Full), Isa::Arm32Be32);
        assert_eq!(Isa::Thumb2Be32.byte_order(), ByteOrder::Big);
        let word = [0x00, 0x01, 0x02, 0x03];
        assert_eq!(Isa::Arm32Be32.arch().read_pointer(&word), 0x0001_0203);
    }

    /// The ABI and the byte order of a MIPS64 file pick its set, and an
    /// address of n32 has 32 bits.
    #[test]
    fn a_mips64_file_reads_with_its_abi() {
        use object::Architecture::{Mips64, Mips64_N32};
        let read = |arch, little| Isa::from_object(arch, little, object::FileFlags::None).ok();
        assert_eq!(read(Mips64, true), Some(Isa::Mips64));
        assert_eq!(read(Mips64, false), Some(Isa::Mips64Be));
        assert_eq!(read(Mips64_N32, true), Some(Isa::MipsN32));
        assert_eq!(read(Mips64_N32, false), Some(Isa::MipsN32Be));
        let word = [0, 1, 2, 3, 4, 5, 6, 7];
        assert_eq!(Isa::Mips64Be.arch().read_pointer(&word), 0x0001_0203_0405_0607);
        assert_eq!(Isa::MipsN32Be.arch().read_pointer(&word[..4]), 0x0001_0203);
        assert_eq!(Isa::Mips64.byte_order(), ByteOrder::Little);
        assert_eq!(Isa::Mips64Be.other_set(), None, "MIPS16e is code of MIPS32 here");
    }

    #[test]
    fn the_other_set_of_the_other_set_is_the_set() {
        for isa in EVERY_ISA {
            if let Some(other) = isa.other_set() {
                assert_ne!(other, isa);
                assert_eq!(other.other_set(), Some(isa), "{isa:?}");
            }
        }
    }

    #[test]
    fn a_symbol_keeps_to_the_sets_of_its_binary() {
        for isa in EVERY_ISA {
            for encoding in [CodeSet::Full, CodeSet::Compact] {
                let own = isa.in_set(encoding);
                assert!(own == isa || isa.other_set() == Some(own), "{isa:?} {encoding:?}");
                assert_eq!(own.in_set(encoding), own, "{isa:?} {encoding:?}");
            }
        }
        assert_eq!(Isa::Mips32.in_set(CodeSet::Compact), Isa::Mips16);
        assert_eq!(Isa::Mips16Be.in_set(CodeSet::Full), Isa::Mips32Be);
        assert_eq!(Isa::Arm32.in_set(CodeSet::Compact), Isa::Thumb2);
        assert_eq!(Isa::Aarch64.in_set(CodeSet::Compact), Isa::Aarch64);
    }

    /// The `st_other` value of an ELF symbol that names a MIPS16e function.
    const STO_MIPS16: u8 = 0xf0;

    /// How a MIPS object marks a MIPS16e function.
    #[derive(Clone, Copy, Debug)]
    enum Marking {
        /// As an unlinked object does.
        StOther,
        /// As a linked file does.
        Bit0,
    }

    /// A MIPS object with one function in each set: `full` at 0, and
    /// `compact` at 8, marked as `marking` says.
    fn mips_object(marking: Marking) -> Vec<u8> {
        use object::write::{Object, Symbol, SymbolSection};
        let mut object = Object::new(
            object::BinaryFormat::Elf,
            object::Architecture::Mips,
            object::Endianness::Little,
        );
        let text = object.section_id(object::write::StandardSection::Text);
        // `jr ra` and its delay slot, then MIPS16e `jrc ra`, `nop`, padded.
        let code =
            [0x08, 0x00, 0xe0, 0x03, 0, 0, 0, 0, 0xa0, 0xe8, 0x00, 0x65, 0x00, 0x65, 0x00, 0x65];
        object.append_section_data(text, &code, 4);
        let mut add = |name: &str, value: u64, size: u64, st_other: u8| {
            object.add_symbol(Symbol {
                name: name.as_bytes().to_vec(),
                value,
                size,
                kind: object::SymbolKind::Text,
                scope: object::SymbolScope::Linkage,
                weak: false,
                section: SymbolSection::Section(text),
                flags: object::SymbolFlags::Elf {
                    st_info: object::elf::SymbolInfo::new(
                        object::elf::STB_GLOBAL,
                        object::elf::STT_FUNC,
                    ),
                    st_other: object::elf::SymbolOther(st_other),
                },
            });
        };
        add("full", 0, 8, 0);
        match marking {
            Marking::StOther => add("compact", 8, 4, STO_MIPS16),
            Marking::Bit0 => add("compact", 9, 4, 0),
        }
        object.write().expect("a small object writes")
    }

    #[test]
    fn a_mips16_function_is_found_by_st_other_or_by_bit_0() {
        for marking in [Marking::StOther, Marking::Bit0] {
            let binary = Binary::parse(&mips_object(marking)).expect("the object parses");
            let set = |name: &str| {
                let function =
                    binary.functions.iter().find(|function| function.name == name).unwrap();
                binary.isa_of(function)
            };
            assert_eq!(set("full"), Isa::Mips32, "{marking:?}");
            assert_eq!(set("compact"), Isa::Mips16, "{marking:?}");
            let compact = binary.functions.iter().find(|function| function.name == "compact");
            assert_eq!(compact.map(|function| function.address), Some(8), "{marking:?}");
        }
    }

    /// An ELFv1 object whose descriptor `run` names the code at 0, and whose
    /// code symbol has the name `code_name`.
    fn descriptor_object(code_name: &str) -> Vec<u8> {
        use object::write::{Object, Relocation, StandardSection, Symbol, SymbolSection};
        let mut object = Object::new(
            object::BinaryFormat::Elf,
            object::Architecture::PowerPc64,
            object::Endianness::Big,
        );
        let text = object.section_id(StandardSection::Text);
        // `li r3, 0`, then `blr`, and as many bytes as a descriptor has.
        let code = [0x38, 0x60, 0, 0, 0x4e, 0x80, 0, 0x20];
        object.append_section_data(text, &[code, [0; 8], [0; 8]].concat(), 4);
        let opd = object.add_section(vec![], b".opd".to_vec(), object::SectionKind::Data);
        object.append_section_data(opd, &[0; 24], 8);
        let mut add = |name: &str, size, section| {
            object.add_symbol(Symbol {
                name: name.as_bytes().to_vec(),
                value: 0,
                size,
                kind: object::SymbolKind::Text,
                scope: object::SymbolScope::Linkage,
                weak: false,
                section: SymbolSection::Section(section),
                flags: object::SymbolFlags::None,
            })
        };
        add("run", 24, opd);
        let code = add(code_name, 8, text);
        let relocation = Relocation {
            offset: 0,
            symbol: code,
            addend: 0,
            flags: object::RelocationFlags::Elf { r_type: object::elf::R_PPC64_ADDR64 },
        };
        object.add_relocation(opd, relocation).expect("the relocation is known");
        object.write().expect("a small object writes")
    }

    #[test]
    fn a_descriptor_and_its_dotted_code_are_one_function() {
        let functions = |code_name: &str| {
            let binary = Binary::parse(&descriptor_object(code_name)).expect("the object parses");
            let mut found: Vec<(String, usize)> = binary
                .functions
                .iter()
                .map(|function| (function.name.clone(), function.code.len()))
                .collect();
            found.sort();
            found
        };
        assert_eq!(functions(".run"), [(".run".to_string(), 8)]);
        // A symbol with another name is an alias, which stays.
        let names: Vec<String> = functions(".walk").into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, [".walk", "run"]);
    }
}
