//! Single-shot pipeline harness: feed the entire input as one stream.

#![no_main]

use bdilib::Context;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut ctx = Context::new();
    let _ = ctx.feed(data);
    if let Ok(out) = ctx.flush() {
        let mut sink = 0u8;
        for b in &out.data {
            sink ^= *b;
        }
        std::hint::black_box(sink);
    }
});
