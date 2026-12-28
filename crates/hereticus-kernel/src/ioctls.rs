//! The numbers of the commands that a driver takes through `ioctl`.
//!
//! The macros `_IO`, `_IOR`, `_IOW` and `_IOWR` of Linux pack four fields in a
//! number: a letter that the driver chose, the number of the command, the
//! size of the argument, and which way the argument goes. `_IOR('R', 0, int)`
//! is `0x80045200`. An older command, as `TCGETS`, is a plain number of 16
//! bits with no size.

/// How an architecture packs the fields of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// 14 bits of size and 2 of direction, on each architecture that
    /// [`Encoding::Wide`] does not list.
    Generic,
    /// 13 bits of size and 3 of direction, on MIPS, PowerPC, SPARC and
    /// Alpha.
    Wide,
}

impl Encoding {
    /// The bits of the size field.
    const fn size_bits(self) -> u32 {
        match self {
            Self::Generic => 14,
            Self::Wide => 13,
        }
    }

    /// The largest size that the field holds.
    const fn largest_size(self) -> u32 {
        (1 << self.size_bits()) - 1
    }
}

/// Which way the argument of a command goes, as user space sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// The command has no argument, or does not say which way it goes.
    None,
    /// User space reads what the kernel writes.
    Read,
    /// User space writes what the kernel reads.
    Write,
    ReadWrite,
}

impl Direction {
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Read => "read",
            Self::Write => "write",
            Self::ReadWrite => "read-write",
        }
    }
}

/// The number of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Command {
    pub raw: u32,
    pub encoding: Encoding,
}

impl Command {
    /// The bits below the size: the number and the type, 8 bits each.
    const SIZE_SHIFT: u32 = 16;

    /// The number of the command among those of its type.
    pub fn number(self) -> u8 {
        self.raw as u8
    }

    /// The type, which is most often a letter, as `T` for a terminal.
    pub fn kind(self) -> u8 {
        (self.raw >> 8) as u8
    }

    /// The size of the argument in bytes, or 0 where the command gives none.
    pub fn size(self) -> u32 {
        (self.raw >> Self::SIZE_SHIFT) & self.encoding.largest_size()
    }

    /// Which way the argument goes, or `None` where the bits are those of no
    /// macro.
    pub fn direction(self) -> Option<Direction> {
        let bits = self.raw >> (Self::SIZE_SHIFT + self.encoding.size_bits());
        match (self.encoding, bits) {
            // A command from before the macros has no bit set.
            (_, 0) | (Encoding::Wide, 1) => Some(Direction::None),
            (Encoding::Generic, 1) | (Encoding::Wide, 4) => Some(Direction::Write),
            (_, 2) => Some(Direction::Read),
            (Encoding::Generic, 3) | (Encoding::Wide, 6) => Some(Direction::ReadWrite),
            _ => None,
        }
    }

    /// Whether the fields agree with each other: a command has a size exactly
    /// where its argument goes some way.
    ///
    /// A small negative number fills the size field, so that size is none.
    pub fn is_consistent(self) -> bool {
        let size = self.size();
        match self.direction() {
            Some(Direction::None) => size == 0,
            Some(Direction::Read | Direction::Write | Direction::ReadWrite) => {
                size != 0 && size != self.encoding.largest_size()
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The direction, type, number and size of `raw`.
    fn fields(raw: u32, encoding: Encoding) -> (Option<Direction>, u8, u8, u32) {
        let command = Command { raw, encoding };
        (command.direction(), command.kind(), command.number(), command.size())
    }

    #[test]
    fn a_command_has_the_fields_that_its_macro_packed() {
        use Direction::{None, Read, ReadWrite, Write};
        use Encoding::{Generic, Wide};
        let cases = [
            // RNDGETENTCNT, RNDADDTOENTCNT and RNDZAPENTCNT.
            (0x8004_5200, Generic, (Some(Read), b'R', 0, 4)),
            (0x4004_5201, Generic, (Some(Write), b'R', 1, 4)),
            (0x5204, Generic, (Some(None), b'R', 4, 0)),
            (0x4004_5200, Wide, (Some(Read), b'R', 0, 4)),
            (0x8004_5201, Wide, (Some(Write), b'R', 1, 4)),
            (0x2000_5204, Wide, (Some(None), b'R', 4, 0)),
            // FIFREEZE.
            (0xc004_5877, Generic, (Some(ReadWrite), b'X', 0x77, 4)),
            (0xc004_5877, Wide, (Some(ReadWrite), b'X', 0x77, 4)),
            // TCGETS and SIOCGIFADDR.
            (0x5401, Generic, (Some(None), b'T', 1, 0)),
            (0x8915, Generic, (Some(None), 0x89, 0x15, 0)),
        ];
        for (raw, encoding, expected) in cases {
            assert_eq!(fields(raw, encoding), expected, "{raw:#x}");
            assert!(Command { raw, encoding }.is_consistent(), "{raw:#x}");
        }
    }

    #[test]
    fn a_number_that_no_macro_gives_is_not_consistent() {
        let cases = [
            // A size with no direction, and a direction with no size.
            (0x0004_5200, Encoding::Generic),
            (0x8000_5200, Encoding::Generic),
            (0x2004_5204, Encoding::Wide),
            // -EINVAL.
            (0xffff_ffea, Encoding::Generic),
            (0xffff_ffea, Encoding::Wide),
        ];
        for (raw, encoding) in cases {
            assert!(!Command { raw, encoding }.is_consistent(), "{raw:#x}");
        }
        assert_eq!(Command { raw: 0x6004_5200, encoding: Encoding::Wide }.direction(), None);
    }
}
