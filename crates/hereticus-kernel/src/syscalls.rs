//! The tables that a kernel calls the handler of each syscall through.
//!
//! No symbol is needed. A retired syscall keeps its number for ever, and its
//! slot holds the address of `sys_ni_syscall`, which only returns an error.
//! So the slots that hold one same address say what the table is:
//!
//! - [`Abi::retired`] gives the numbers that no kernel since Linux 2.6
//!   implements. Their slots hold one address.
//! - Each kernel implements `read`, `write` and a few more. Their slots hold
//!   other addresses, all different.
//!
//! Nothing here reads the version of the kernel or decodes code.

use core::ops::RangeInclusive;
use std::collections::{HashMap, HashSet};

/// Syscalls that no configuration of the kernel leaves out.
///
/// `mmap` also tells the two ABIs of ARM apart, because EABI retired it.
const ALWAYS_PRESENT: [&str; 20] = [
    "brk", "chdir", "clone", "close", "dup", "execve", "exit", "fcntl", "getcwd", "getpid",
    "getppid", "ioctl", "kill", "lseek", "mmap", "munmap", "read", "umask", "wait4", "write",
];

/// Of the retired slots, one in this many can hold another address, as where
/// a vendor put a syscall of its own in one.
const RETIRED_PER_REUSED: usize = 8;

/// How far past the first handlers a later one can lie: this part of the code
/// that they span, or `LEAST_MARGIN` bytes where that is more.
const SPAN_PER_MARGIN: u64 = 16;
const LEAST_MARGIN: u64 = 0x1_0000;

/// In address order, fewer than one handler in this many is below the one
/// before it.
const STEPS_PER_DESCENT: usize = 8;

/// How many slots past the last known syscall a newer kernel can have.
const MOST_NEW_SYSCALLS: usize = 64;

/// One syscall of an [`Abi`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syscall {
    pub number: usize,
    pub name: &'static str,
    /// The function that handles it, where that is not `sys_` and the name.
    handler: Option<&'static str>,
}

impl Syscall {
    /// The name that Linux gives the function that handles the syscall, as
    /// `sys_newstat` for `stat`.
    ///
    /// A few functions had another name in an old kernel, as `sys_futex` for
    /// `sys_futex_time32`.
    pub fn handler_name(self) -> String {
        self.handler.map_or_else(|| format!("sys_{}", self.name), str::to_string)
    }
}

/// The numbers and the calling convention of a set of syscalls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Abi {
    Aarch64,
    ArmEabi,
    /// The ABI of ARM before EABI.
    ArmOabi,
    MipsO32,
    PowerPc,
    PowerPc64,
    X86,
    /// The numbers from 512 on are those of x32.
    X86_64,
}

impl Abi {
    pub fn name(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::ArmEabi => "arm-eabi",
            Self::ArmOabi => "arm-oabi",
            Self::MipsO32 => "mips-o32",
            Self::PowerPc => "powerpc",
            Self::PowerPc64 => "powerpc64",
            Self::X86 => "x86",
            Self::X86_64 => "x86-64",
        }
    }

    /// Each syscall, in the order of the numbers.
    pub fn syscalls(self) -> impl Iterator<Item = Syscall> {
        let list = match self {
            Self::Aarch64 => include_str!("syscalls/names/aarch64.txt"),
            Self::ArmEabi => include_str!("syscalls/names/arm-eabi.txt"),
            Self::ArmOabi => include_str!("syscalls/names/arm-oabi.txt"),
            Self::MipsO32 => include_str!("syscalls/names/mips-o32.txt"),
            Self::PowerPc => include_str!("syscalls/names/powerpc.txt"),
            Self::PowerPc64 => include_str!("syscalls/names/powerpc64.txt"),
            Self::X86 => include_str!("syscalls/names/x86.txt"),
            Self::X86_64 => include_str!("syscalls/names/x86-64.txt"),
        };
        list.lines().map(|line| {
            let mut words = line.split(' ');
            let number = words.next().and_then(|word| word.parse().ok());
            Syscall {
                number: number.expect("a line starts with a number"),
                name: words.next().expect("a name follows the number"),
                handler: words.next(),
            }
        })
    }

    /// The slots that each table has. They reach the lowest and the highest
    /// handlers, which are in the scheduler and in the network code.
    fn fewest_slots(self) -> usize {
        // ARM numbers the network syscalls late, up to `recvmsg`, 297.
        const ARM: usize = 298;
        match self {
            Self::ArmEabi | Self::ArmOabi => ARM,
            Self::Aarch64
            | Self::MipsO32
            | Self::PowerPc
            | Self::PowerPc64
            | Self::X86
            | Self::X86_64 => self.retired().last().map_or(0, |last| last + 1),
        }
    }

    /// The numbers whose slots hold `sys_ni_syscall` in each kernel from
    /// Linux 2.6.26 on, in order.
    fn retired(self) -> &'static [usize] {
        match self {
            Self::Aarch64 => &[
                42, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255, 256, 257, 258, 259,
            ],
            Self::ArmEabi => &[
                7, 13, 17, 18, 22, 25, 27, 28, 30, 31, 32, 35, 44, 48, 53, 56, 58, 59, 68, 69, 76,
                82, 84, 89, 90, 98, 101, 102, 109, 110, 112, 113, 117, 123, 127, 130, 137, 166,
                167, 169, 188, 189, 222, 223, 254, 255,
            ],
            Self::ArmOabi => &[
                7, 17, 18, 28, 31, 32, 35, 44, 48, 53, 56, 58, 59, 68, 69, 84, 98, 101, 109, 110,
                112, 123, 127, 130, 137, 166, 167, 169, 188, 189, 222, 223, 254, 255,
            ],
            Self::MipsO32 => &[
                17, 18, 28, 31, 32, 35, 44, 48, 53, 56, 58, 82, 84, 86, 98, 101, 110, 112, 113,
                123, 127, 130, 137, 150, 187, 189, 208, 209, 221, 268, 269, 270, 277, 279, 287,
            ],
            Self::PowerPc => &[
                17, 31, 32, 35, 44, 53, 56, 58, 98, 101, 110, 112, 113, 123, 127, 130, 137, 166,
                168, 187, 188, 201, 224, 225, 257,
            ],
            Self::PowerPc64 => &[35, 44, 56, 89, 112, 113, 168, 196, 197, 224, 225, 226, 254],
            Self::X86 => &[
                17, 31, 32, 35, 44, 53, 56, 58, 98, 112, 127, 130, 137, 167, 188, 189, 222, 223,
                251, 273, 285,
            ],
            Self::X86_64 => &[134, 174, 177, 178, 181, 182, 183, 184, 185, 205, 211, 214, 215, 236],
        }
    }
}

/// What lies between the slots of a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spacing {
    Adjacent,
    /// Each second word is a slot. 64-bit PowerPC before Linux 5.0 puts the
    /// slots of its 32-bit table between, and old MIPS kernels the number of
    /// arguments.
    EverySecond,
}

impl Spacing {
    /// The words from one slot to the next.
    pub fn words(self) -> usize {
        match self {
            Self::Adjacent => 1,
            Self::EverySecond => 2,
        }
    }
}

/// One table of syscalls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyscallTable {
    pub abi: Abi,
    /// The index of the first slot in the words.
    pub start: usize,
    pub spacing: Spacing,
    /// The address in each slot, by the number of the syscall.
    pub handlers: Vec<u64>,
    /// The address of `sys_ni_syscall`, which the slot of each syscall that
    /// the kernel does not implement holds.
    pub not_implemented: u64,
}

impl SyscallTable {
    /// Report whether a slot that the signature of one table reads is in
    /// the other.
    fn shares_slots(&self, other: &Self) -> bool {
        let is_interleaved = self.spacing == Spacing::EverySecond
            && other.spacing == Spacing::EverySecond
            && self.start.abs_diff(other.start) % 2 == 1;
        let reach = |table: &Self| {
            table.start..table.start + table.abi.fewest_slots() * table.spacing.words()
        };
        let (one, two) = (reach(self), reach(other));
        !is_interleaved && one.start < two.end && two.start < one.end
    }
}

/// Find the tables of `abis` in `words`, the pointers of one run of memory
/// after relocation, in the order of memory.
///
/// `is_loaded` reports whether an address is in the image. A table ends at the
/// first word that is no address near the other handlers. Pointers to code
/// that follow a table can thus read as a few more slots.
pub fn find<F>(words: &[u64], abis: &[Abi], is_loaded: F) -> Vec<SyscallTable>
where
    F: Fn(u64) -> bool,
{
    let mut candidates: Vec<Candidate> = abis
        .iter()
        .flat_map(|&abi| {
            let signature = Signature::new(abi);
            [Spacing::Adjacent, Spacing::EverySecond]
                .map(|spacing| signature.candidates(words, spacing, &is_loaded))
        })
        .flatten()
        .collect();
    // The retired slots of AArch64 are side by side, so the table also fits
    // one slot off, but with more slots that look reused.
    candidates.sort_by_key(|candidate| candidate.reused);
    let mut tables: Vec<SyscallTable> = Vec::new();
    for Candidate { table, .. } in candidates {
        if !tables.iter().any(|better| better.shares_slots(&table)) {
            tables.push(table);
        }
    }
    tables.sort_by_key(|table| table.start);
    end_at_the_next(&mut tables);
    tables
}

/// End each table where the next one starts, as the table of another ABI
/// often follows.
fn end_at_the_next(tables: &mut [SyscallTable]) {
    let starts: Vec<usize> = tables.iter().map(|table| table.start).collect();
    for table in tables {
        let step = table.spacing.words();
        // One that starts before the second slot lies between the slots.
        if let Some(next) = starts.iter().find(|&&start| start >= table.start + step) {
            table.handlers.truncate((next - table.start).div_ceil(step));
        }
    }
}

/// Words that fit the signature of an ABI.
struct Candidate {
    table: SyscallTable,
    /// How many retired slots hold another address than the rest.
    reused: usize,
}

/// What the slots of a table of one ABI must hold.
struct Signature {
    abi: Abi,
    present: Vec<usize>,
    /// The most slots that a table can have.
    longest: usize,
}

impl Signature {
    fn new(abi: Abi) -> Self {
        let numbers: HashMap<&str, usize> = abi
            .syscalls()
            // x32 has a second number for some.
            .filter(|syscall| syscall.number < abi.fewest_slots())
            .map(|syscall| (syscall.name, syscall.number))
            .collect();
        let present = ALWAYS_PRESENT.iter().filter_map(|name| numbers.get(name).copied()).collect();
        let last = abi.syscalls().last().map_or(0, |syscall| syscall.number);
        Self { abi, present, longest: last + 1 + MOST_NEW_SYSCALLS }
    }

    fn candidates<F>(&self, words: &[u64], spacing: Spacing, is_loaded: &F) -> Vec<Candidate>
    where
        F: Fn(u64) -> bool,
    {
        let fewest = self.abi.fewest_slots();
        (0..words.len())
            .filter_map(|start| {
                let slots = Slots { words: &words[start..], step: spacing.words() };
                let (not_implemented, reused) = self.not_implemented(slots, is_loaded)?;
                if !self.has_present(slots, not_implemented, is_loaded) {
                    return None;
                }
                let first: Vec<u64> = (0..fewest)
                    .map_while(|number| slots.get(number).filter(|&word| is_loaded(word)))
                    .collect();
                if first.len() < fewest || is_sorted_by_address(&first) {
                    return None;
                }
                let code = near(&first)?;
                let later = (fewest..self.longest).map_while(|number| {
                    slots.get(number).filter(|word| code.contains(word) && is_loaded(*word))
                });
                let handlers = first.iter().copied().chain(later).collect();
                let table =
                    SyscallTable { abi: self.abi, start, spacing, handlers, not_implemented };
                Some(Candidate { table, reused })
            })
            .collect()
    }

    /// The address that the retired slots share, and how many hold another,
    /// or `None` where too many do.
    fn not_implemented<F>(&self, slots: Slots<'_>, is_loaded: &F) -> Option<(u64, usize)>
    where
        F: Fn(u64) -> bool,
    {
        let retired = self.abi.retired();
        let most_reused = retired.len() / RETIRED_PER_REUSED;
        // With so few reused slots, one of the first holds the address.
        (0..=most_reused).find_map(|index| {
            let shared = slots.get(retired[index]).filter(|&word| is_loaded(word))?;
            let reused = retired
                .iter()
                .filter(|&&number| slots.get(number) != Some(shared))
                .take(most_reused + 1)
                .count();
            (reused <= most_reused).then_some((shared, reused))
        })
    }

    /// Report whether each syscall that is always present has a handler of
    /// its own.
    fn has_present<F>(&self, slots: Slots<'_>, not_implemented: u64, is_loaded: &F) -> bool
    where
        F: Fn(u64) -> bool,
    {
        let mut seen = HashSet::from([not_implemented]);
        self.present.iter().all(|&number| {
            slots.get(number).is_some_and(|word| is_loaded(word) && seen.insert(word))
        })
    }
}

/// Report whether `handlers` are in the order of their addresses, or almost.
///
/// `sys_ni_syscall` has many names, so the addresses that kallsyms holds in
/// this order repeat it and can read as a table.
fn is_sorted_by_address(handlers: &[u64]) -> bool {
    let descents = handlers.windows(2).filter(|pair| pair[1] < pair[0]).count();
    descents * STEPS_PER_DESCENT < handlers.len()
}

/// The addresses among and close to `handlers`, or `None` where there are none.
fn near(handlers: &[u64]) -> Option<RangeInclusive<u64>> {
    let lowest = *handlers.iter().min()?;
    let highest = *handlers.iter().max()?;
    let margin = ((highest - lowest) / SPAN_PER_MARGIN).max(LEAST_MARGIN);
    Some(lowest.saturating_sub(margin)..=highest.saturating_add(margin))
}

/// The words from a possible first slot on.
#[derive(Clone, Copy)]
struct Slots<'w> {
    words: &'w [u64],
    step: usize,
}

impl Slots<'_> {
    fn get(self, number: usize) -> Option<u64> {
        self.words.get(number * self.step).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Abi; 8] = [
        Abi::Aarch64,
        Abi::ArmEabi,
        Abi::ArmOabi,
        Abi::MipsO32,
        Abi::PowerPc,
        Abi::PowerPc64,
        Abi::X86,
        Abi::X86_64,
    ];
    const NOT_IMPLEMENTED: u64 = 0x8000;
    const FIRST_HANDLER: u64 = 0x9000;

    fn is_loaded(address: u64) -> bool {
        (0x8000..0x2_0000).contains(&address)
    }

    /// The slots of a kernel that implements all but the retired syscalls.
    fn slots(abi: Abi, count: usize) -> Vec<u64> {
        (0..count)
            .map(|number| match abi.retired().contains(&number) {
                true => NOT_IMPLEMENTED,
                false => FIRST_HANDLER + 16 * (number as u64 * 7919 % 1009),
            })
            .collect()
    }

    fn table(abi: Abi, start: usize, spacing: Spacing, handlers: Vec<u64>) -> SyscallTable {
        SyscallTable { abi, start, spacing, handlers, not_implemented: NOT_IMPLEMENTED }
    }

    #[test]
    fn each_abi_names_its_syscalls_in_order() {
        for abi in ALL {
            let numbers: Vec<usize> = abi.syscalls().map(|syscall| syscall.number).collect();
            assert!(numbers.is_sorted_by(|one, next| one < next), "{abi:?}");
            assert!(abi.retired().is_sorted_by(|one, next| one < next), "{abi:?}");
            assert!(Signature::new(abi).present.len() >= ALWAYS_PRESENT.len() - 1, "{abi:?}");
        }
    }

    #[test]
    fn the_table_of_each_abi_is_found_as_no_other() {
        for abi in ALL {
            let handlers = slots(abi, 300);
            let words = [vec![1, 2, 3], handlers.clone(), vec![0, 7]].concat();
            let found = find(&words, &ALL, is_loaded);
            assert_eq!(found, [table(abi, 3, Spacing::Adjacent, handlers)], "{abi:?}");
        }
    }

    #[test]
    fn a_table_ends_where_the_next_one_starts() {
        let native = slots(Abi::X86_64, 300);
        let compat = slots(Abi::X86, 310);
        let found =
            find(&[native.clone(), compat.clone()].concat(), &[Abi::X86_64, Abi::X86], is_loaded);
        let expected = [
            table(Abi::X86_64, 0, Spacing::Adjacent, native),
            table(Abi::X86, 300, Spacing::Adjacent, compat),
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn a_table_ends_at_a_pointer_far_from_the_handlers() {
        let handlers = slots(Abi::X86, 300);
        let far = 0x9_0000;
        let words = [handlers.clone(), vec![far, far + 8]].concat();
        let found = find(&words, &[Abi::X86], |address| is_loaded(address) || address >= far);
        assert_eq!(found, [table(Abi::X86, 0, Spacing::Adjacent, handlers)]);
    }

    #[test]
    fn interleaved_tables_are_two() {
        let native = slots(Abi::PowerPc64, 300);
        let compat = slots(Abi::PowerPc, 300);
        let words: Vec<u64> =
            native.iter().zip(&compat).flat_map(|(&native, &compat)| [native, compat]).collect();
        let found = find(&words, &[Abi::PowerPc64, Abi::PowerPc], is_loaded);
        let expected = [
            table(Abi::PowerPc64, 0, Spacing::EverySecond, native),
            table(Abi::PowerPc, 1, Spacing::EverySecond, compat),
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn a_count_of_arguments_can_follow_each_slot() {
        let handlers = slots(Abi::MipsO32, 300);
        let words: Vec<u64> = handlers.iter().flat_map(|&handler| [handler, 3]).collect();
        let found = find(&words, &[Abi::MipsO32], is_loaded);
        assert_eq!(found, [table(Abi::MipsO32, 0, Spacing::EverySecond, handlers)]);
    }

    #[test]
    fn a_vendor_can_reuse_one_retired_slot() {
        for reused in [134, 236] {
            let mut handlers = slots(Abi::X86_64, 300);
            handlers[reused] = 0x1_f000;
            let found = find(&handlers, &[Abi::X86_64], is_loaded);
            assert_eq!(found, [table(Abi::X86_64, 0, Spacing::Adjacent, handlers)]);
        }
    }

    #[test]
    fn a_table_that_leaves_out_exit_is_not_one_of_syscalls() {
        // The syscalls that code on an SPE of a Cell processor can use.
        let mut handlers = slots(Abi::PowerPc, 300);
        handlers[1] = NOT_IMPLEMENTED;
        assert_eq!(find(&handlers, &[Abi::PowerPc], is_loaded), []);
    }

    #[test]
    fn addresses_in_order_are_no_table() {
        let mut handlers = slots(Abi::Aarch64, 300);
        for (number, handler) in handlers.iter_mut().enumerate() {
            if *handler != NOT_IMPLEMENTED {
                *handler = FIRST_HANDLER + 16 * number as u64;
            }
        }
        assert_eq!(find(&handlers, &[Abi::Aarch64], is_loaded), []);
    }

    #[test]
    fn no_table_is_found_in_other_words() {
        assert_eq!(find(&[], &ALL, is_loaded), []);
        assert_eq!(find(&[NOT_IMPLEMENTED; 2000], &ALL, is_loaded), []);
        assert_eq!(find(&[0; 2000], &ALL, is_loaded), []);
        let all_different: Vec<u64> = (0x8000..0x9000).collect();
        assert_eq!(find(&all_different, &ALL, is_loaded), []);
        assert_eq!(find(&slots(Abi::X86_64, 200), &ALL, is_loaded), []);
    }

    #[test]
    fn a_found_table_is_inside_any_words() {
        bolero::check!().with_type::<(Vec<u8>, u16, u16)>().for_each(|(noise, at, value)| {
            let mut words: Vec<u64> = noise.iter().map(|&byte| u64::from(byte) << 8).collect();
            words.extend(slots(Abi::X86, 300));
            let at = usize::from(*at) % words.len();
            words[at] = u64::from(*value);
            for table in find(&words, &ALL, is_loaded) {
                let last = table.start + (table.handlers.len() - 1) * table.spacing.words();
                assert!(last < words.len());
                assert!(table.handlers.iter().all(|&handler| is_loaded(handler)));
            }
        });
    }
}
