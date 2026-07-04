//! TLV header parser.
//!
//! A payload may be prefixed by a TLV block. Supported tags include ROUTING,
//! TIMESTAMP, PRIORITY, and STRING_TABLE. The STRING_TABLE is materialised
//! into a flat NUL-terminated pool so callers can treat entries as C strings.

use std::alloc::{alloc, dealloc, Layout};

use crate::Status;

pub const TAG_END: u16 = 0x0000;
pub const TAG_ROUTING: u16 = 0x0001;
pub const TAG_TIMESTAMP: u16 = 0x0002;
pub const TAG_PRIORITY: u16 = 0x0003;
pub const TAG_STRING_TABLE: u16 = 0x0006;

pub const MAX_STRING_LEN: u32 = 256;
pub const MAX_EXT_DEPTH: u32 = 8;

/// Interned string-table storage shared across messages in a session.
pub struct StrCache {
    /// Pointers into `pool`. After the pool is retired these may dangle.
    pub entries: Vec<*const u8>,
    pub pool: *mut u8,
    pub pool_layout: Option<Layout>,
}

// Safety: StrCache is only used from a single-threaded Context.
unsafe impl Send for StrCache {}

impl Default for StrCache {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            pool: std::ptr::null_mut(),
            pool_layout: None,
        }
    }
}

impl StrCache {
    /// Release pool and entry metadata together.
    pub fn clear(&mut self) {
        self.entries.clear();
        if let Some(layout) = self.pool_layout.take() {
            if !self.pool.is_null() {
                unsafe { dealloc(self.pool, layout) };
            }
        }
        self.pool = std::ptr::null_mut();
    }

    /// Primary interned label, if any.
    pub fn primary_label(&self) -> Option<&[u8]> {
        let p = *self.entries.first()?;
        if p.is_null() {
            return None;
        }
        // Read a NUL-terminated label from the intern pool.
        Some(unsafe {
            let mut len = 0usize;
            while *p.add(len) != 0 {
                len += 1;
                if len > 4096 {
                    break;
                }
            }
            std::slice::from_raw_parts(p, len)
        })
    }
}

impl Drop for StrCache {
    fn drop(&mut self) {
        self.clear();
    }
}

pub struct Header {
    pub routing: Vec<u8>,
    pub timestamp: Option<u64>,
    pub priority: Option<u8>,
    /// Owned string pool (NUL-terminated entries).
    pub string_pool: *mut u8,
    pub string_pool_layout: Option<Layout>,
    /// Pointers into `string_pool`.
    pub strings: Vec<*const u8>,
}

impl Default for Header {
    fn default() -> Self {
        Self {
            routing: Vec::new(),
            timestamp: None,
            priority: None,
            string_pool: std::ptr::null_mut(),
            string_pool_layout: None,
            strings: Vec::new(),
        }
    }
}

impl Drop for Header {
    fn drop(&mut self) {
        if let Some(layout) = self.string_pool_layout.take() {
            if !self.string_pool.is_null() {
                unsafe { dealloc(self.string_pool, layout) };
            }
        }
        self.string_pool = std::ptr::null_mut();
        self.strings.clear();
    }
}

impl Header {
    /// Move string-table storage into a session cache. After this call the
    /// header no longer owns the pool.
    pub fn adopt_strings_into(&mut self, cache: &mut StrCache) {
        cache.clear();
        cache.entries = std::mem::take(&mut self.strings);
        cache.pool = self.string_pool;
        cache.pool_layout = self.string_pool_layout.take();
        self.string_pool = std::ptr::null_mut();
    }
}

fn rd_u16(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}

fn rd_u32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

fn rd_u64_be(p: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in &p[..8] {
        v = (v << 8) | u64::from(b);
    }
    v
}

fn handle_string_table(h: &mut Header, v: &[u8]) -> Status {
    if v.len() < 2 {
        return Status::Truncated;
    }
    let count = rd_u16(&v[0..2]) as usize;
    let mut pos = 2usize;

    // Pool is addressed with a compact 16-bit running offset, so the whole
    // pool is capped at 64 KiB. Reserve the worst-case footprint in one shot.
    let pool_need = (count as u32).saturating_mul(MAX_STRING_LEN);
    if pool_need > 65535 {
        return Status::Corrupt;
    }
    let pool_bytes = pool_need as usize;
    let alloc_size = if pool_bytes == 0 { 1 } else { pool_bytes };

    let layout = match Layout::from_size_align(alloc_size, 1) {
        Ok(l) => l,
        Err(_) => return Status::Nomem,
    };
    let pool = unsafe { alloc(layout) };
    if pool.is_null() {
        return Status::Nomem;
    }

    let mut strings: Vec<*const u8> = Vec::with_capacity(count.max(1));
    let mut off: u32 = 0;

    for _ in 0..count {
        if pos + 1 > v.len() {
            unsafe { dealloc(pool, layout) };
            return Status::Truncated;
        }
        let slen = v[pos] as u32;
        pos += 1;
        if pos + slen as usize > v.len() {
            unsafe { dealloc(pool, layout) };
            return Status::Truncated;
        }
        if off + slen + 1 > pool_bytes as u32 {
            unsafe { dealloc(pool, layout) };
            return Status::Corrupt;
        }

        unsafe {
            let dst = pool.add(off as usize);
            std::ptr::copy_nonoverlapping(v.as_ptr().add(pos), dst, slen as usize);
            *dst.add(slen as usize) = 0;
            strings.push(dst);
        }
        off += slen + 1;
        pos += slen as usize;
    }

    h.string_pool = pool;
    h.string_pool_layout = Some(layout);
    h.strings = strings;
    Status::Ok
}

/// Parse a TLV header block. On success returns the number of bytes consumed.
pub fn parse(data: &[u8], depth: u32) -> Result<(Header, usize), Status> {
    if depth > MAX_EXT_DEPTH {
        return Err(Status::Depth);
    }

    let mut h = Header::default();
    let mut pos = 0usize;

    while pos + 6 <= data.len() {
        let tag = rd_u16(&data[pos..]);
        let vlen = rd_u32(&data[pos + 2..]) as usize;
        pos += 6;

        if tag == TAG_END {
            break;
        }
        if pos + vlen > data.len() {
            return Err(Status::Truncated);
        }
        let v = &data[pos..pos + vlen];

        let rc = match tag {
            TAG_ROUTING => {
                h.routing = v.to_vec();
                Status::Ok
            }
            TAG_TIMESTAMP => {
                if v.len() < 8 {
                    Status::Truncated
                } else {
                    h.timestamp = Some(rd_u64_be(v));
                    Status::Ok
                }
            }
            TAG_PRIORITY => {
                if v.is_empty() {
                    Status::Truncated
                } else {
                    h.priority = Some(v[0]);
                    Status::Ok
                }
            }
            TAG_STRING_TABLE => handle_string_table(&mut h, v),
            _ => Status::Ok,
        };
        if rc != Status::Ok {
            return Err(rc);
        }
        pos += vlen;
    }

    Ok((h, pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_header() {
        let (h, n) = parse(&[], 0).unwrap();
        assert_eq!(n, 0);
        assert!(h.strings.is_empty());
    }
}
