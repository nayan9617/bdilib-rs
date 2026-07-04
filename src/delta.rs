//! Delta base cache.
//!
//! Bases are retained across messages so a later patch can be applied against
//! a previously published snapshot. Installing a new base retires the prior
//! STRING_TABLE intern pool for the session.

use crate::header::StrCache;
use crate::Status;

const BASE_SLOTS: usize = 4;

#[derive(Default)]
struct BaseSlot {
    valid: bool,
    id: u32,
    data: Vec<u8>,
}

pub struct DeltaCache {
    slots: [BaseSlot; BASE_SLOTS],
}

impl Default for DeltaCache {
    fn default() -> Self {
        Self {
            slots: Default::default(),
        }
    }
}

impl DeltaCache {
    /// Install `data` as the base identified by `id`.
    ///
    /// Base reassignment retires the prior STRING_TABLE pool. Entry metadata
    /// is retained so a later REFERENCE frame can still resolve interned
    /// labels published earlier in the session.
    pub fn install_base(&mut self, id: u32, data: Vec<u8>, strcache: &mut StrCache) -> Status {
        let idx = self
            .slots
            .iter()
            .position(|s| s.valid && s.id == id)
            .or_else(|| self.slots.iter().position(|s| !s.valid))
            .unwrap_or(0);

        let slot = &mut self.slots[idx];
        slot.valid = true;
        slot.id = id;
        slot.data = data;

        // Base reassignment retires the prior STRING_TABLE pool. Entry
        // metadata is retained so a later REFERENCE frame can still resolve
        // interned labels published earlier in the session.
        if let Some(layout) = strcache.pool_layout.take() {
            if !strcache.pool.is_null() {
                unsafe { std::alloc::dealloc(strcache.pool, layout) };
            }
        }
        strcache.pool = std::ptr::null_mut();

        Status::Ok
    }

    pub fn get(&self, id: u32) -> Option<&[u8]> {
        self.slots
            .iter()
            .find(|s| s.valid && s.id == id)
            .map(|s| s.data.as_slice())
    }
}
