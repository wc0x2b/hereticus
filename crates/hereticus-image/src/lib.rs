//! Read a binary: an ELF, Mach-O or PE file, or a raw image, and the functions
//! in it.
//!
//! [`Binary::parse`] takes the functions from the symbols where the binary
//! has them, and from a scan of the code where it is stripped. [`Links`]
//! reads what the linker left: the texts, the slots of the global offset
//! table, and the stubs that jump through them.
//!
//! # Example
//!
//! Read a raw image of AArch64 code that loads at 0x1000:
//!
//! ```
//! use hereticus_image::{Binary, Isa};
//!
//! let code: Vec<u8> = [0x1100_4020_u32, 0xd65f_03c0] // add w0, w1, #0x10; ret
//!     .iter()
//!     .flat_map(|word| word.to_le_bytes())
//!     .collect();
//! let binary = Binary::parse_raw(&code, 0x1000, Isa::Aarch64).expect("the code reads");
//! assert_eq!(binary.functions.len(), 1);
//! assert_eq!(binary.functions[0].address, 0x1000);
//! assert_eq!(binary.functions[0].label(), "sub_1000");
//! ```

pub mod dyld_cache;
mod kernel;
pub mod links;
mod macho;
pub mod obj;
pub mod syscalls;
pub mod unlinked;

use macho::{apply_chained_fixups, indirect_names};

pub use kernel::kernel_base;
pub use links::Links;
pub use obj::{
    ArgumentBound, ArityCache, Binary, CallFacts, FoundBy, Function, Isa, MixedSets, ObjError,
    ROW_REACH, RowText, Slice, VirtualSlot, stable_name,
};
