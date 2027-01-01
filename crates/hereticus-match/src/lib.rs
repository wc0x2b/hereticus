//! Pair the functions of two binaries, and say which changed in behavior.
//!
//! [`norm`] rewrites each instruction to what a rebuild cannot change.
//! [`matching`] pairs the functions of two binaries on those forms, and
//! reports what changed in each pair. [`xrefs`] lists what refers to one
//! address of a binary, and [`references`] what one function refers to.
//! [`reach`] follows calls in both directions, through more than one.
//!
//! # Example
//!
//! Pair the functions of two builds, and show what changed in the pair:
//!
//! ```
//! use hereticus_image::{Binary, Isa};
//! use hereticus_match::matching::{DiffLine, View, diff, instruction_diff_in};
//!
//! let read = |words: [u32; 2]| {
//!     let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
//!     Binary::parse_raw(&code, 0x1000, Isa::Aarch64).expect("the code reads")
//! };
//! let before = read([0x1100_4020, 0xd65f_03c0]); // add w0, w1, #0x10; ret
//! let after = read([0x1100_8020, 0xd65f_03c0]); // add w0, w1, #0x20; ret
//! let result = diff(&before, &after);
//! assert_eq!(result.matched.len(), 1);
//! let pair = &result.matched[0];
//! let lines = instruction_diff_in(View::Il, None, &before, pair.before, &after, pair.after);
//! let changed = DiffLine::Changed {
//!     before: "w0 = w1 + 0x10".to_string(),
//!     after: "w0 = w1 + 0x20".to_string(),
//! };
//! assert_eq!(lines, [changed, DiffLine::Same("return".to_string())]);
//! ```

pub mod matching;
pub mod norm;
pub mod reach;
pub mod references;
pub mod xrefs;

pub use hereticus_view::PairedLabels;
