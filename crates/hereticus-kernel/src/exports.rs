//! The table of the symbols that modules can use, as `EXPORT_SYMBOL` makes
//! it.

use crate::{FindError, Layout, Table};

/// Find and read the exported symbols of `image`, a kernel that is not
/// compressed.
pub fn find(_image: &[u8], _layout: Layout) -> Result<Table, FindError> {
    Err(FindError::Absent)
}
