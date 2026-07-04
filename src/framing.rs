//! Frame codec.
//!
//! Each physical frame is:
//!
//! ```text
//! magic:u32 = 0x4244_4952 ("BDIR")
//! version:u8 = 1
//! type:u8
//! flags:u8
//! reserved:u8
//! length:u32
//! payload:[u8; length]
//! ```

use crate::Status;

pub const MAGIC: u32 = 0x4244_4952;
pub const VERSION: u8 = 1;

pub const TYPE_MESSAGE: u8 = 0x01;
pub const TYPE_DELTA: u8 = 0x02;
pub const TYPE_REFERENCE: u8 = 0x03;

pub const FLAG_HAS_HEADER: u8 = 0x01;

pub struct Frame<'a> {
    pub ty: u8,
    pub flags: u8,
    pub payload: &'a [u8],
}

fn rd_u32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

/// Pull one complete frame from `buf`. Returns `(frame, bytes_consumed)`.
pub fn take_frame(buf: &[u8]) -> Result<Option<(Frame<'_>, usize)>, Status> {
    if buf.len() < 12 {
        return Ok(None);
    }
    let magic = rd_u32(&buf[0..4]);
    if magic != MAGIC {
        return Err(Status::Corrupt);
    }
    let version = buf[4];
    if version != VERSION {
        return Err(Status::Corrupt);
    }
    let ty = buf[5];
    let flags = buf[6];
    let length = rd_u32(&buf[8..12]) as usize;
    if buf.len() < 12 + length {
        return Ok(None);
    }
    let payload = &buf[12..12 + length];
    Ok(Some((
        Frame { ty, flags, payload },
        12 + length,
    )))
}

/// Encode a frame into `out`.
pub fn encode(ty: u8, flags: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(VERSION);
    out.push(ty);
    out.push(flags);
    out.push(0);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
}
