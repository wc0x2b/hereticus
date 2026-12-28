//! The syscall tables of a Linux kernel, placed in a binary.

pub use hereticus_kernel::syscalls::Abi;
use hereticus_kernel::syscalls::find;

use crate::links::Links;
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
    /// The number, the name and the address of each syscall that the kernel
    /// implements. A syscall newer than the names of
    /// [`Abi::syscalls`] has none.
    pub fn implemented(&self) -> impl Iterator<Item = (usize, Option<&'static str>, u64)> + '_ {
        let mut names = self.abi.syscalls().peekable();
        self.handlers
            .iter()
            .enumerate()
            .map(move |(number, &handler)| {
                let name = names.next_if(|&(named, _)| named == number).map(|(_, name)| name);
                (number, name, handler)
            })
            .filter(|&(_, _, handler)| handler != self.not_implemented)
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
            .filter(|(_, name)| {
                !["break", "stty", "gtty", "ftime", "prof", "lock", "mpx", "ulimit", "profil"]
                    .contains(name)
            })
            .map(|(number, _)| number)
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
        let first: Vec<_> = table.implemented().take(3).collect();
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
        let last = Abi::X86.syscalls().last().expect("x86 has syscalls").0;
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
}
