//! Library for binary and firmware analysis and diffing.
//!
//! Two builds of the same source can produce very different machine code. The
//! same function at `-O0` and `-O2` shares almost no bytes. `hereticus` finds the
//! functions that changed in behavior, and ignores the ones that only changed
//! in compilation.
//!
//! # Example
//!
//! Compare two builds of a function, and show the pair as the high IL:
//!
//! ```
//! use hereticus::matching::{DiffLine, View, diff, instruction_diff_in};
//! use hereticus::obj::{Binary, Isa};
//!
//! let read = |words: [u32; 2]| {
//!     let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
//!     Binary::parse_raw(&code, 0x1000, Isa::Aarch64).expect("the code reads")
//! };
//! let before = read([0x1100_4020, 0xd65f_03c0]); // add w0, w1, #0x10; ret
//! let after = read([0x1100_8020, 0xd65f_03c0]); // add w0, w1, #0x20; ret
//! let result = diff(&before, &after);
//! let pair = &result.matched[0];
//! let lines = instruction_diff_in(View::Hil, None, &before, pair.before, &after, pair.after);
//! let changed = DiffLine::Changed {
//!     before: "w0 = arg2.32 + 0x10".to_string(),
//!     after: "w0 = arg2.32 + 0x20".to_string(),
//! };
//! assert_eq!(lines, [changed, DiffLine::Same("return".to_string())]);
//! ```

pub use hereticus_arch as arch;
/// The callee of each call, and what the linker left to name it.
pub mod callee {
    pub use hereticus_callees::*;
    pub use hereticus_image::Links;
}
/// The statements of the IL and the high IL as a tree: see [`hereticus_hil`].
pub use hereticus_hil as hil;
/// The `ioctl` handlers of a Linux kernel: see [`hereticus_hil::ioctls`].
pub use hereticus_hil::ioctls;
/// The IL each architecture lifts to: see [`hereticus_il`].
pub use hereticus_il as il;
/// Read an image of a dyld shared cache: see [`hereticus_image::dyld_cache`].
pub use hereticus_image::dyld_cache;
/// Read a binary, and the functions in it: see [`hereticus_image`].
pub mod obj {
    pub use hereticus_image::kernel_base;
    pub use hereticus_image::obj::*;
}
/// The syscall tables of a Linux kernel: see [`hereticus_image::syscalls`].
pub use hereticus_image::syscalls;
pub use hereticus_match::{matching, norm, reach, references, xrefs};
/// Where each address of a binary leads: see [`hereticus_memory`].
pub mod address {
    pub use hereticus_memory::{AddressSpace, ConstantKind, Contents};
}
/// The scan that finds functions: see [`hereticus_recovery`].
pub use hereticus_recovery as recovery;
pub use hereticus_recovery::{dynamic, raw, scan, unwind};
pub use hereticus_unpack as unpack;
pub use hereticus_view as view;
