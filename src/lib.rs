//! bdilib — Binary Data Interchange Library.
//!
//! Wire bytes flow through framing, optional delta reconstruction, and an
//! optional TLV header stage before user-visible payload bytes are emitted.

mod context;
mod delta;
pub mod framing;
pub mod header;

pub use context::{Context, Output};

/// Public status codes mirrored by the C port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Truncated,
    Corrupt,
    Nomem,
    Depth,
}

impl Status {
    pub fn is_ok(self) -> bool {
        matches!(self, Status::Ok)
    }
}
