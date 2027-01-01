//! Recover function boundaries from stripped binaries.
//!
//! The instructions that make up a function, and the addresses they refer to,
//! are what `hereticus` compares between two builds. When a binary has no
//! symbol table, the only way to find those functions is to read the code and
//! look for the patterns that only a function starts: prologues, calls, and
//! the words that follow a return.
//!
//! A scan asks an architecture through the [`arch::Recovery`] trait, which
//! [`arch`] implements for each instruction set.
//!
//! # Example
//!
//! Find the functions of AArch64 code that loads at 0x1000, with no
//! symbols and no container:
//!
//! ```
//! use hereticus_il::arch::aarch64::Aarch64;
//! use hereticus_recovery::scan::recover_from_regions;
//!
//! // Two functions, each with a frame:
//! // stp x29, x30, [sp, #-0x10]!; mov x29, sp; ldp x29, x30, [sp], #0x10; ret
//! let function = [0xa9bf_7bfd_u32, 0x9100_03fd, 0xa8c1_7bfd, 0xd65f_03c0];
//! let code: Vec<u8> = function
//!     .iter()
//!     .chain(&function)
//!     .flat_map(|word| word.to_le_bytes())
//!     .collect();
//! let functions = recover_from_regions(&[(0x1000, code.as_slice())], &[], &Aarch64);
//! let starts: Vec<u64> = functions.iter().map(|function| function.address).collect();
//! assert_eq!(starts, [0x1000, 0x1010]);
//! ```

pub mod arch;
pub mod dynamic;
pub mod gopclntab;
pub mod pe;
pub mod raw;
pub mod scan;
mod sets;
pub mod unwind;
