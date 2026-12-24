//! The table of every symbol, as `/proc/kallsyms` shows it.

use crate::{FindError, Layout, Table};

/// Find and read the kallsyms of `image`, a kernel that is not compressed.
pub fn find(_image: &[u8], _layout: Layout) -> Result<Table, FindError> {
    Err(FindError::Absent)
}
