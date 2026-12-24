//! Read the words of an image, at any alignment.

use crate::{ByteOrder, Layout, Width};

/// The bytes of an image, with how its words are stored.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Words<'i> {
    pub image: &'i [u8],
    pub layout: Layout,
}

impl Words<'_> {
    fn bytes<const N: usize>(&self, at: usize) -> Option<[u8; N]> {
        self.image.get(at..at.checked_add(N)?)?.try_into().ok()
    }

    pub fn half(&self, at: usize) -> Option<u16> {
        self.bytes(at).map(|bytes| match self.layout.order {
            ByteOrder::Little => u16::from_le_bytes(bytes),
            ByteOrder::Big => u16::from_be_bytes(bytes),
        })
    }

    pub fn word(&self, at: usize) -> Option<u32> {
        self.bytes(at).map(|bytes| match self.layout.order {
            ByteOrder::Little => u32::from_le_bytes(bytes),
            ByteOrder::Big => u32::from_be_bytes(bytes),
        })
    }

    pub fn double(&self, at: usize) -> Option<u64> {
        self.bytes(at).map(|bytes| match self.layout.order {
            ByteOrder::Little => u64::from_le_bytes(bytes),
            ByteOrder::Big => u64::from_be_bytes(bytes),
        })
    }

    /// The value of `width` at `at`.
    pub fn sized(&self, width: Width, at: usize) -> Option<u64> {
        match width {
            Width::Bits32 => self.word(at).map(u64::from),
            Width::Bits64 => self.double(at),
        }
    }

    pub fn pointer(&self, at: usize) -> Option<u64> {
        self.sized(self.layout.width, at)
    }
}
