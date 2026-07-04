//! Session context: feed bytes, reassemble frames, flush output.

use crate::framing::{self, Reasm, DEFAULT_MAX_MESSAGE};
use crate::Status;

/// Decoded output buffer.
#[derive(Default, Clone)]
pub struct Output {
    pub data: Vec<u8>,
}

/// Streaming decoder session.
pub struct Context {
    buf: Vec<u8>,
    out: Vec<u8>,
    reasm: Reasm,
    max_message_size: u32,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Context {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            out: Vec::new(),
            reasm: Reasm::default(),
            max_message_size: DEFAULT_MAX_MESSAGE,
        }
    }

    /// Append wire bytes to the session buffer and parse complete frames.
    pub fn feed(&mut self, data: &[u8]) -> Status {
        self.buf.extend_from_slice(data);
        match framing::consume(
            &mut self.reasm,
            &self.buf,
            self.max_message_size,
            &mut self.out,
        ) {
            Ok(n) => {
                self.buf.drain(..n);
                Status::Ok
            }
            Err(e) => e,
        }
    }

    /// Take any bytes emitted since the last flush.
    pub fn flush(&mut self) -> Result<Output, Status> {
        let data = std::mem::take(&mut self.out);
        Ok(Output { data })
    }

    /// Reset session state.
    pub fn reset(&mut self) {
        self.buf.clear();
        self.out.clear();
        self.reasm.clear();
    }
}
