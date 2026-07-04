# bdilib — Binary Data Interchange Library (Rust)

**bdilib** is a Rust library for encoding, transporting, and decoding structured
binary payloads over unreliable byte streams. It targets edge telemetry
pipelines and inter-service relays where messages may arrive fragmented or
incrementally patched against a cached base.

## Features

| Capability | Description |
|------------|-------------|
| Framing | Magic/version headers, CRC32, fragment reassembly |
| Headers | TLV blocks with routing, timestamps, string tables |
| Delta encoding | Patch-over-base reconstruction with a small base cache |
| Session API | Streaming `feed` / `flush` model |

## Quick start

```rust
use bdilib::Context;

let mut ctx = Context::new();
ctx.feed(&chunk);
if let Ok(out) = ctx.flush() {
    // out — decoded message body
}
```

## Building

```sh
cargo build --release
cargo test
```

## Fuzzing

The `fuzz/` directory contains libFuzzer harnesses (via `cargo-fuzz` /
`libfuzzer-sys`) that stress the framing pipeline and delta sequencing:

```sh
cargo install cargo-fuzz
cargo fuzz run delta_fuzzer
```

CI packaging is handled by [`.clusterfuzzlite/build.sh`](.clusterfuzzlite/build.sh).

## License

MIT — see [`LICENSE`](LICENSE).
