//! The statements of the IL and the high IL as a tree.
//!
//! The IL view shows each instruction as a statement, as `w0 = w1 +
//! 0x10`, and the high IL folds those statements into one another. Both
//! views print text today. This crate holds the tree that the two views
//! are moving to, so that a fold works on values and not on text (see
//! "Build the high IL as a tree" in `TODO.md`): [`tree`] holds the tree and
//! how it prints, and [`parse`] reads the text of a line back as a tree.

#![warn(missing_docs)]

pub mod parse;
pub mod tree;
