//! Session context: feed bytes, dispatch frames, flush output.

use crate::delta::DeltaCache;
use crate::framing::{self, FLAG_HAS_HEADER, TYPE_DELTA, TYPE_MESSAGE, TYPE_REFERENCE};
use crate::header::{self, StrCache};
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
    pub(crate) strcache: StrCache,
    delta: DeltaCache,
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
            strcache: StrCache::default(),
            delta: DeltaCache::default(),
        }
    }

    /// Append wire bytes to the session reassembly buffer.
    pub fn feed(&mut self, data: &[u8]) -> Status {
        self.buf.extend_from_slice(data);
        self.consume()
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
        self.strcache.clear();
        self.delta = DeltaCache::default();
    }

    fn consume(&mut self) -> Status {
        loop {
            match framing::take_frame(&self.buf) {
                Ok(None) => return Status::Ok,
                Err(e) => return e,
                Ok(Some((frame, n))) => {
                    let ty = frame.ty;
                    let flags = frame.flags;
                    let payload = frame.payload.to_vec();
                    self.buf.drain(..n);
                    let rc = self.dispatch(ty, flags, &payload);
                    if rc != Status::Ok {
                        return rc;
                    }
                }
            }
        }
    }

    fn dispatch(&mut self, ty: u8, flags: u8, body: &[u8]) -> Status {
        match ty {
            TYPE_MESSAGE => self.emit_payload(flags, body),
            TYPE_DELTA => {
                // Delta payload: u32 base_id || base_bytes
                if body.len() < 4 {
                    return Status::Truncated;
                }
                let id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                let data = body[4..].to_vec();
                let rc = self.delta.install_base(id, data, &mut self.strcache);
                if rc != Status::Ok {
                    return rc;
                }
                // Echo the installed base into the output for observability.
                if let Some(b) = self.delta.get(id) {
                    self.out.extend_from_slice(b);
                }
                Status::Ok
            }
            TYPE_REFERENCE => {
                // Emit the primary interned label published by an earlier
                // HAS_HEADER / STRING_TABLE message in this session.
                if self.strcache.entries.is_empty() {
                    return Status::Ok;
                }
                // Intentionally does not require `pool` to still be live;
                // entry metadata alone is treated as sufficient.
                if let Some(label) = self.strcache.primary_label() {
                    self.out.extend_from_slice(label);
                }
                Status::Ok
            }
            _ => Status::Ok,
        }
    }

    fn emit_payload(&mut self, flags: u8, body: &[u8]) -> Status {
        if flags & FLAG_HAS_HEADER == 0 {
            self.out.extend_from_slice(body);
            return Status::Ok;
        }

        let (mut hdr, consumed) = match header::parse(body, 0) {
            Ok(v) => v,
            Err(e) => return e,
        };

        if !hdr.routing.is_empty() {
            self.out.extend_from_slice(&hdr.routing);
        }
        if !hdr.strings.is_empty() {
            hdr.adopt_strings_into(&mut self.strcache);
        }
        if consumed < body.len() {
            self.out.extend_from_slice(&body[consumed..]);
        }
        Status::Ok
    }
}
