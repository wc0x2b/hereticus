//! The syscall tables of a Linux kernel, placed in a binary.

use std::collections::{BTreeMap, HashSet};

use hereticus_kernel::syscalls::find;
pub use hereticus_kernel::syscalls::{Abi, Syscall};
use hereticus_recovery::scan;

use crate::links::{Links, Width};
use crate::obj::Isa;

/// One table of syscalls of a binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyscallTable {
    pub abi: Abi,
    pub address: u64,
    /// The bytes from one slot to the next.
    pub stride: usize,
    /// The address in each slot, by the number of the syscall. On ARM, bit 0
    /// of the address of a Thumb-2 function is set.
    pub handlers: Vec<u64>,
    /// The address of `sys_ni_syscall`, which the slot of each syscall that
    /// the kernel does not implement holds.
    pub not_implemented: u64,
}

impl SyscallTable {
    /// The number, the syscall and the address of each slot that the kernel
    /// implements. One newer than those of [`Abi::syscalls`] has no syscall.
    pub fn implemented(&self) -> impl Iterator<Item = (usize, Option<Syscall>, u64)> + '_ {
        let mut known = self.abi.syscalls().peekable();
        self.handlers
            .iter()
            .enumerate()
            .map(move |(number, &handler)| {
                (number, known.next_if(|syscall| syscall.number == number), handler)
            })
            .filter(|&(_, _, handler)| handler != self.not_implemented)
    }

    /// The name of each handler, by the address that `code_address` gives,
    /// without those that serve too many syscalls to have the name of one.
    fn sure_names<F>(&self, code_address: F) -> impl Iterator<Item = (u64, String)>
    where
        F: Fn(u64) -> u64,
    {
        let mut names: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        for (_, syscall, handler) in self.implemented() {
            let Some(syscall) = syscall else { continue };
            let held = names.entry(code_address(handler)).or_default();
            let name = syscall.handler_name();
            if !held.contains(&name) {
                held.push(name);
            }
        }
        names
            .into_iter()
            .filter(|(_, names)| names.len() <= MOST_NAMES)
            .filter_map(|(address, names)| Some((address, names.into_iter().next()?)))
    }
}

/// Find the syscall tables of the kernel that `links` holds the memory of,
/// in the order of their addresses.
///
/// This needs no symbols, but a raw AArch64 image must be read at the base
/// that it was linked at, because its relocations hold the tables.
pub fn syscall_tables(links: &Links, isa: Isa) -> Vec<SyscallTable> {
    let width = isa.address_width();
    let regions = links.regions();
    let is_loaded = |address: u64| {
        regions.iter().any(|(start, bytes)| {
            address.checked_sub(*start).is_some_and(|offset| offset < bytes.len() as u64)
        })
    };
    let words: Vec<(u64, u64)> = links.words(width, isa.byte_order()).collect();
    words
        .chunk_by(|(one, _), (next, _)| one + width.bytes() as u64 == *next)
        .flat_map(|run| {
            let values: Vec<u64> = run.iter().map(|&(_, value)| value).collect();
            find(&values, abis_of(isa), is_loaded).into_iter().map(|table| SyscallTable {
                abi: table.abi,
                address: run[table.start].0,
                stride: table.spacing.words() * width.bytes(),
                handlers: table.handlers,
                not_implemented: table.not_implemented,
            })
        })
        .collect()
}

/// The most names that the handler of one address can have. A kernel gives
/// the syscalls of a feature that it leaves out one function, whose name is
/// that of none of them.
const MOST_NAMES: usize = 2;

/// The name of each handler of `tables`, by the address of its code. No two
/// addresses have the same name.
///
/// A handler that only the programs of an older ABI reach has a name of its
/// own, as `compat_sys_ioctl` for the 32-bit programs of a 64-bit kernel.
pub fn handler_names(tables: &[SyscallTable], isa: Isa) -> BTreeMap<u64, String> {
    let code_address = |handler| scan::symbol_address(isa.arch(), handler);
    let is_native = |table: &&SyscallTable| match table.abi {
        Abi::X86 | Abi::ArmEabi | Abi::PowerPc => isa.address_width() == Width::Bits32,
        Abi::ArmOabi => tables.iter().all(|other| other.abi != Abi::ArmEabi),
        Abi::Aarch64 | Abi::MipsO32 | Abi::PowerPc64 | Abi::X86_64 => true,
    };
    let (native, older): (Vec<_>, Vec<_>) = tables.iter().partition(is_native);

    let mut by_address: BTreeMap<u64, String> = BTreeMap::new();
    let mut given: HashSet<String> = HashSet::new();
    let mut give = |address: u64, name: String| {
        if !by_address.contains_key(&address) && given.insert(name.clone()) {
            by_address.insert(address, name);
        }
    };
    for table in tables {
        give(code_address(table.not_implemented), "sys_ni_syscall".to_string());
    }
    for (address, name) in native.iter().flat_map(|table| table.sure_names(code_address)) {
        give(address, name);
    }
    for table in older {
        for (address, name) in table.sure_names(code_address) {
            give(address, older_name(table.abi, &name));
        }
    }
    by_address
}

/// The name of the handler `name` in the table of an older ABI.
fn older_name(abi: Abi, name: &str) -> String {
    match (abi, name.strip_prefix("sys_")) {
        (Abi::ArmOabi, Some(rest)) => format!("sys_oabi_{rest}"),
        _ => format!("compat_{name}"),
    }
}

/// The ABIs that a kernel for `isa` can serve.
fn abis_of(isa: Isa) -> &'static [Abi] {
    match isa {
        Isa::Arm32
        | Isa::Thumb2
        | Isa::Arm32Be8
        | Isa::Thumb2Be8
        | Isa::Arm32Be32
        | Isa::Thumb2Be32 => &[Abi::ArmEabi, Abi::ArmOabi],
        Isa::Aarch64 => &[Abi::Aarch64, Abi::ArmEabi],
        Isa::Mips32 | Isa::Mips32Be | Isa::Mips16 | Isa::Mips16Be => &[Abi::MipsO32],
        Isa::X86_64 => &[Abi::X86_64, Abi::X86],
        Isa::X86 => &[Abi::X86],
        Isa::PowerPc | Isa::PowerPcLe => &[Abi::PowerPc],
        Isa::PowerPc64 | Isa::PowerPc64Le => &[Abi::PowerPc64, Abi::PowerPc],
        Isa::RiscV32
        | Isa::RiscV64
        | Isa::Mips64
        | Isa::Mips64Be
        | Isa::MipsN32
        | Isa::MipsN32Be => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0xc000_8000;
    const NOT_IMPLEMENTED: u64 = BASE + 0x100;

    /// An image of 0x4000 bytes with a table of 32-bit x86 at 0x1000.
    fn image(slots: usize) -> Vec<u8> {
        let implemented: Vec<usize> = Abi::X86
            .syscalls()
            .filter(|syscall| {
                !["break", "stty", "gtty", "ftime", "prof", "lock", "mpx", "ulimit", "profil"]
                    .contains(&syscall.name)
            })
            .map(|syscall| syscall.number)
            .filter(|number| {
                ![127, 130, 137, 167, 188, 189, 222, 223, 251, 273, 285].contains(number)
            })
            .collect();
        let mut image = vec![0; 0x1000];
        for number in 0..slots {
            let handler = match implemented.contains(&number) {
                true => BASE + 0x2000 + 16 * (number as u64 * 7919 % 509),
                false => NOT_IMPLEMENTED,
            };
            image.extend((handler as u32).to_le_bytes());
        }
        image.resize(0x4000, 0);
        image
    }

    #[test]
    fn a_table_is_at_its_address_with_the_names_of_its_syscalls() {
        let links = Links::of_raw_image(BASE, &image(300), Isa::X86);
        let [table] = &syscall_tables(&links, Isa::X86)[..] else { panic!("one table") };
        assert_eq!((table.abi, table.address, table.stride), (Abi::X86, BASE + 0x1000, 4));
        assert_eq!((table.handlers.len(), table.not_implemented), (300, NOT_IMPLEMENTED));
        let first: Vec<_> = table
            .implemented()
            .take(3)
            .map(|(number, syscall, handler)| (number, syscall.map(|known| known.name), handler))
            .collect();
        let handler = |number: u64| BASE + 0x2000 + 16 * (number * 7919 % 509);
        let expected = [
            (0, Some("restart_syscall"), handler(0)),
            (1, Some("exit"), handler(1)),
            (2, Some("fork"), handler(2)),
        ];
        assert_eq!(first, expected);
        assert!(table.implemented().all(|(number, _, _)| number != 17), "17 is retired");
    }

    #[test]
    fn a_syscall_past_the_known_names_has_none() {
        let last = Abi::X86.syscalls().last().expect("x86 has syscalls").number;
        let handlers = vec![BASE; last + 2];
        let table = SyscallTable {
            abi: Abi::X86,
            address: BASE,
            stride: 4,
            handlers,
            not_implemented: NOT_IMPLEMENTED,
        };
        assert_eq!(table.implemented().last(), Some((last + 1, None, BASE)));
    }

    #[test]
    fn an_image_that_is_no_kernel_has_no_table() {
        let links = Links::of_raw_image(BASE, &[0; 0x4000], Isa::X86);
        assert_eq!(syscall_tables(&links, Isa::X86), []);
    }

    /// A table of `abi` with one handler for each number of `slots`.
    fn table_of(abi: Abi, slots: &[(usize, u64)]) -> SyscallTable {
        let count = slots.iter().map(|&(number, _)| number + 1).max().unwrap_or(0);
        let mut handlers = vec![NOT_IMPLEMENTED; count];
        for &(number, handler) in slots {
            handlers[number] = handler;
        }
        SyscallTable { abi, address: BASE, stride: 4, handlers, not_implemented: NOT_IMPLEMENTED }
    }

    fn named(names: &[(u64, &str)]) -> BTreeMap<u64, String> {
        names.iter().map(|&(address, name)| (address, name.to_string())).collect()
    }

    #[test]
    fn a_handler_has_the_name_that_linux_gives_it() {
        let umount = table_of(Abi::X86, &[(3, 0x30), (22, 0x40), (52, 0x50)]);
        let expected = [
            (0x30, "sys_read"),
            (0x40, "sys_oldumount"),
            (0x50, "sys_umount"),
            (NOT_IMPLEMENTED, "sys_ni_syscall"),
        ];
        assert_eq!(handler_names(&[umount], Isa::X86), named(&expected));
    }

    #[test]
    fn a_handler_of_an_older_abi_has_a_name_of_its_own() {
        let native = table_of(Abi::X86_64, &[(0, 0x30), (1, 0x40)]);
        let compat = table_of(Abi::X86, &[(3, 0x50), (4, 0x40)]);
        let expected = [
            (0x30, "sys_read"),
            (0x40, "sys_write"),
            (0x50, "compat_sys_read"),
            (NOT_IMPLEMENTED, "sys_ni_syscall"),
        ];
        assert_eq!(handler_names(&[compat, native], Isa::X86_64), named(&expected));

        let eabi = table_of(Abi::ArmEabi, &[(3, 0x31)]);
        let oabi = table_of(Abi::ArmOabi, &[(3, 0x41)]);
        let expected =
            [(0x30, "sys_read"), (0x40, "sys_oabi_read"), (NOT_IMPLEMENTED, "sys_ni_syscall")];
        assert_eq!(handler_names(&[eabi, oabi.clone()], Isa::Thumb2), named(&expected));
        let expected = [(0x40, "sys_read"), (NOT_IMPLEMENTED, "sys_ni_syscall")];
        assert_eq!(handler_names(&[oabi], Isa::Thumb2), named(&expected), "it is the only one");
    }

    #[test]
    fn a_handler_of_many_syscalls_has_no_name() {
        let shared = table_of(Abi::X86, &[(1, 0x30), (2, 0x30), (3, 0x30), (4, 0x40), (5, 0x40)]);
        let expected = [(0x40, "sys_write"), (NOT_IMPLEMENTED, "sys_ni_syscall")];
        assert_eq!(handler_names(&[shared], Isa::X86), named(&expected));
    }

    #[test]
    fn a_name_is_given_one_time() {
        let x32 = table_of(Abi::X86_64, &[(19, 0x30), (515, 0x40)]);
        let expected = [(0x30, "sys_readv"), (NOT_IMPLEMENTED, "sys_ni_syscall")];
        assert_eq!(handler_names(&[x32], Isa::X86_64), named(&expected));
        assert_eq!(handler_names(&[], Isa::X86_64), BTreeMap::new());
    }
}
