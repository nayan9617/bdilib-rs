//! bdilib — Binary Data Interchange Library.
//!
//! Wire bytes flow through the framing layer (including fragment reassembly)
//! before user-visible payload bytes are emitted.

mod context;
pub mod framing;

pub use context::{Context, Output};

/// Public status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Truncated,
    Corrupt,
    Nomem,
    Depth,
    Unsupported,
}

impl Status {
    pub fn is_ok(self) -> bool {
        matches!(self, Status::Ok)
    }
}
