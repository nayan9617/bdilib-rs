//! Regression harness for delta sequencing: input split in half and fed as
//! two consecutive streams (base establishment / header, then follow-up).

#![no_main]

use bdilib::Context;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut ctx = Context::new();
    let split = data.len() / 2;

    // First stream: intended to carry a header / base-producing frame.
    let _ = ctx.feed(&data[..split]);
    let _ = ctx.flush();

    // Second stream: intended to carry a delta and/or REFERENCE frame that
    // touches session state established by the first half.
    let _ = ctx.feed(&data[split..]);
    if let Ok(out) = ctx.flush() {
        let mut sink = 0u8;
        for b in &out.data {
            sink ^= *b;
        }
        std::hint::black_box(sink);
    }
});
