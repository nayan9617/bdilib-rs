//! BDI packet framing + fragment reassembly.
//!
//! Wire layout of a single physical frame (little-endian):
//!
//! ```text
//! offset  size  field
//!    0      2   magic          0x1FBD
//!    2      1   version        1
//!    3      1   flags          FRAG_FIRST / FRAG_CONT / FRAG_LAST / …
//!    4      1   type
//!    5      1   depth_hint
//!    6      2   seq
//!    8      4   payload_len
//!   12      4   total_length   full reassembled size (first fragment)
//!   16      4   crc32
//!   20    …     payload
//! ```

use std::alloc::{alloc, dealloc, Layout};
use std::ptr;

use crate::Status;

pub const MAGIC: u16 = 0x1FBD;
pub const VERSION: u8 = 1;
pub const FRAME_HDR_LEN: usize = 20;

/// Extra bytes reserved past `total_length` so the pipeline can append a small
/// sentinel/pad after reassembly without a second allocation.
pub const REASM_SLACK: u32 = 16;

pub const FF_FRAG_FIRST: u8 = 0x01;
pub const FF_FRAG_CONT: u8 = 0x02;
pub const FF_FRAG_LAST: u8 = 0x04;

pub const DEFAULT_MAX_MESSAGE: u32 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct FrameHeader {
    pub magic: u16,
    pub version: u8,
    pub flags: u8,
    pub ty: u8,
    pub depth_hint: u8,
    pub seq: u16,
    pub payload_len: u32,
    pub total_length: u32,
    pub crc32: u32,
}

/// Reassembly state for a multi-fragment message.
pub struct Reasm {
    buf: *mut u8,
    layout: Option<Layout>,
    pub cap: usize,
    pub fill: usize,
    pub expected: u32,
    pub next_seq: u16,
    pub ty: u8,
    pub flags: u8,
    pub active: bool,
}

impl Default for Reasm {
    fn default() -> Self {
        Self {
            buf: ptr::null_mut(),
            layout: None,
            cap: 0,
            fill: 0,
            expected: 0,
            next_seq: 0,
            ty: 0,
            flags: 0,
            active: false,
        }
    }
}

impl Drop for Reasm {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Reasm {
    pub fn clear(&mut self) {
        if let Some(layout) = self.layout.take() {
            if !self.buf.is_null() {
                unsafe { dealloc(self.buf, layout) };
            }
        }
        self.buf = ptr::null_mut();
        self.cap = 0;
        self.fill = 0;
        self.expected = 0;
        self.next_seq = 0;
        self.ty = 0;
        self.flags = 0;
        self.active = false;
    }

    /// Borrow the bytes accumulated so far (only valid while `active`).
    pub fn bytes(&self) -> &[u8] {
        if self.buf.is_null() || self.fill == 0 {
            return &[];
        }
        unsafe { std::slice::from_raw_parts(self.buf, self.fill) }
    }
}

fn rd_u16(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}

fn rd_u32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

/// Decode a frame header. Returns `FRAME_HDR_LEN` on success.
pub fn parse_header(data: &[u8]) -> Result<FrameHeader, Status> {
    if data.len() < FRAME_HDR_LEN {
        return Err(Status::Truncated);
    }
    let hdr = FrameHeader {
        magic: rd_u16(&data[0..2]),
        version: data[2],
        flags: data[3],
        ty: data[4],
        depth_hint: data[5],
        seq: rd_u16(&data[6..8]),
        payload_len: rd_u32(&data[8..12]),
        total_length: rd_u32(&data[12..16]),
        crc32: rd_u32(&data[16..20]),
    };
    if hdr.magic != MAGIC {
        return Err(Status::Corrupt);
    }
    if hdr.version != VERSION {
        return Err(Status::Unsupported);
    }
    Ok(hdr)
}

/// Begin a fresh fragment run. The first fragment promises the full message
/// size in `total_length`; we size the reassembly buffer from it up front.
pub fn reasm_begin(r: &mut Reasm, hdr: &FrameHeader, max_message_size: u32) -> Status {
    if r.active {
        r.clear();
    }

    // Reserve room for the promised payload plus a little slack.
    let needed = hdr.total_length.wrapping_add(REASM_SLACK);
    if needed > max_message_size {
        return Status::Corrupt;
    }

    let layout = match Layout::from_size_align(needed as usize, 1) {
        Ok(l) => l,
        Err(_) => return Status::Nomem,
    };
    let buf = unsafe { alloc(layout) };
    if buf.is_null() {
        return Status::Nomem;
    }

    r.buf = buf;
    r.layout = Some(layout);
    r.cap = needed as usize;
    r.fill = 0;
    r.expected = hdr.total_length;
    r.next_seq = hdr.seq;
    r.ty = hdr.ty;
    r.flags = hdr.flags;
    r.active = true;
    Status::Ok
}

/// Append a fragment's payload to the reassembly buffer.
pub fn reasm_append(r: &mut Reasm, hdr: &FrameHeader, payload: &[u8]) -> Status {
    if !r.active {
        return Status::Corrupt;
    }
    if hdr.seq != r.next_seq {
        return Status::Corrupt;
    }

    // Never accept more than the message promised in its first fragment.
    if (r.fill as u64) + (hdr.payload_len as u64) > r.expected as u64 {
        return Status::Corrupt;
    }

    if payload.len() < hdr.payload_len as usize {
        return Status::Truncated;
    }

    unsafe {
        ptr::copy_nonoverlapping(
            payload.as_ptr(),
            r.buf.add(r.fill),
            hdr.payload_len as usize,
        );
    }
    r.fill += hdr.payload_len as usize;
    r.next_seq = r.next_seq.wrapping_add(1);
    Status::Ok
}

/// Handle one fully present physical frame. Completed messages are pushed to
/// `out`.
pub fn handle_frame(
    reasm: &mut Reasm,
    hdr: &FrameHeader,
    payload: &[u8],
    max_message_size: u32,
    out: &mut Vec<u8>,
) -> Status {
    let frag_first = hdr.flags & FF_FRAG_FIRST != 0;
    let frag_cont = hdr.flags & FF_FRAG_CONT != 0;
    let frag_last = hdr.flags & FF_FRAG_LAST != 0;

    if !frag_first && !frag_cont {
        // Self-contained message.
        out.extend_from_slice(&payload[..hdr.payload_len as usize]);
        return Status::Ok;
    }

    if frag_first {
        let rc = reasm_begin(reasm, hdr, max_message_size);
        if rc != Status::Ok {
            return rc;
        }
        return reasm_append(reasm, hdr, payload);
    }

    // Continuation / final fragment.
    let rc = reasm_append(reasm, hdr, payload);
    if rc != Status::Ok {
        return rc;
    }

    if frag_last {
        out.extend_from_slice(reasm.bytes());
        reasm.clear();
    }
    Status::Ok
}

/// Drive the framing layer over `data`. Complete logical messages are
/// appended to `out`. Returns the number of bytes consumed.
pub fn consume(
    reasm: &mut Reasm,
    data: &[u8],
    max_message_size: u32,
    out: &mut Vec<u8>,
) -> Result<usize, Status> {
    let mut off = 0usize;

    while off + FRAME_HDR_LEN <= data.len() {
        let hdr = match parse_header(&data[off..]) {
            Ok(h) => h,
            Err(Status::Truncated) => break,
            Err(e) => return Err(e),
        };

        let frame_end = off
            .checked_add(FRAME_HDR_LEN)
            .and_then(|o| o.checked_add(hdr.payload_len as usize));
        let frame_end = match frame_end {
            Some(n) if n <= data.len() => n,
            _ => break,
        };

        let payload = &data[off + FRAME_HDR_LEN..frame_end];
        let rc = handle_frame(reasm, &hdr, payload, max_message_size, out);
        if rc != Status::Ok && rc != Status::Corrupt {
            return Err(rc);
        }
        // Fragment faults are recoverable; keep scanning the stream.
        off = frame_end;
    }

    Ok(off)
}

/// Encode a physical frame into `out` (helper for tests / PoCs).
pub fn encode_frame(
    flags: u8,
    ty: u8,
    seq: u16,
    total_length: u32,
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(VERSION);
    out.push(flags);
    out.push(ty);
    out.push(0); // depth_hint
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&total_length.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // crc32
    out.extend_from_slice(payload);
}
