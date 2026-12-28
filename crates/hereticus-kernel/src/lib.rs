//! Read the names that a Linux kernel image holds of its own functions.
//!
//! A stripped or raw kernel has no ELF symbols, but it can still name its
//! code, for its own use:
//!
//! - [`kallsyms`] names each function, for a stack trace. A kernel built
//!   without `CONFIG_KALLSYMS` has none.
//! - [`exports`] names each function that a module can call. A kernel that
//!   loads modules has these, with kallsyms or without.
//!
//! Neither needs the address that the image loads at: see [`Position`].
//!
//! [`syscalls`] finds the tables of syscalls, which name the handler of each,
//! and [`ioctls`] reads the number of an `ioctl` command.

pub mod exports;
pub mod ioctls;
pub mod kallsyms;
pub mod syscalls;
mod words;

use core::fmt;

/// How the words of an image are stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub width: Width,
    pub order: ByteOrder,
}

/// The width of a pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    Bits32,
    Bits64,
}

impl Width {
    pub fn bytes(self) -> usize {
        match self {
            Self::Bits32 => 4,
            Self::Bits64 => 8,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

/// Where a symbol is, as its table gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Position {
    /// The address that the kernel is linked at.
    Address(u64),
    /// This many bytes after `_text`, the start of the kernel, where the
    /// table does not hold the address of `_text`.
    AfterText(u64),
    /// This many bytes after the start of the image, where the table holds
    /// distances from its own entries. In a file that is not flat, as an
    /// ELF, the offset goes on past the ends of the part of the file that
    /// holds the table, and it wraps below zero for a symbol before it.
    InImage(u64),
}

/// One name of a kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub position: Position,
    /// The letter that `nm` prints for the symbol, as `T` for a global
    /// function, where the table gives one.
    pub letter: Option<char>,
    pub name: String,
}

/// The symbols of one table, in the order of the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    pub symbols: Vec<Symbol>,
    /// Where the parts of the table are in the image, to report and to
    /// check, as `("kallsyms_names", 0x8e61c4)`.
    pub parts: Vec<(&'static str, usize)>,
    /// The address that the first byte of the image loads at, where the
    /// table shows it. In a file that is not flat, as an ELF, this holds
    /// only for the part of the file that the table is in.
    pub base: Option<u64>,
}

/// Why an image gives no table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindError {
    /// Nothing in the image reads as the table.
    Absent,
    /// The part of this name was found at `offset`, but the parts that
    /// must agree with it were not found.
    Incomplete { part: &'static str, offset: usize },
}

impl fmt::Display for FindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => write!(f, "the image holds no such table"),
            Self::Incomplete { part, offset } => {
                write!(
                    f,
                    "{part} is at offset {offset:#x}, but the rest of the table does not read"
                )
            }
        }
    }
}

impl core::error::Error for FindError {}
