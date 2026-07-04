//! Regression harness for the framing / fragment-reassembly pipeline.
#![no_main]

use libfuzzer_sys::fuzz_target;

use bdilib::Context;

fuzz_target!(|data: &[u8]| {
    let mut ctx = Context::new();
    let _ = ctx.feed(data);
    let _ = ctx.flush();

    // Streaming replay in 7-byte chunks on a second session.
    let mut ctx2 = Context::new();
    let mut off = 0usize;
    while off < data.len() {
        let n = (data.len() - off).min(7);
        let _ = ctx2.feed(&data[off..off + n]);
        off += n;
    }
    let _ = ctx2.flush();
});
