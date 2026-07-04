# bdilib — Binary Data Interchange Library (Rust)

**bdilib** is a Rust library for encoding, transporting, and decoding structured
binary payloads over unreliable byte streams. It targets edge telemetry
pipelines and inter-service relays where messages may arrive fragmented.

## Features

| Capability | Description |
|------------|-------------|
| Framing | Magic/version headers, fragment reassembly |
| Session API | Streaming `feed` / `flush` model |

## Quick start

```rust
use bdilib::Context;

let mut ctx = Context::new();
ctx.feed(&chunk);
if let Ok(out) = ctx.flush() {
    // out.data — decoded message body
}
```

## Building

```sh
cargo build --release
cargo test
```

## Fuzzing

The `fuzz/` directory contains a libFuzzer harness (via `cargo-fuzz` /
`libfuzzer-sys`) that stresses fragment reassembly:

```sh
cargo install cargo-fuzz
cargo fuzz run framing_fuzzer
```

CI packaging is handled by [`.clusterfuzzlite/build.sh`](.clusterfuzzlite/build.sh).

## License

MIT — see [`LICENSE`](LICENSE).
