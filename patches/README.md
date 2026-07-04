# Framing reassembly heap buffer overflow — submission (Rust)

C/C++ intake is closed. This package is the Rust port of bdilib with the
framing reassembly heap overflow reachable from `framing_fuzzer`.

## Locations

| Item | Path |
|------|------|
| **Fix patch** | `patches/framing_heap_overflow.patch` |
| **Description** | `patches/description.txt` |

Full paths:

- `c:\Users\LENOVO\Downloads\projectfinrir\bdilib-rs\patches\framing_heap_overflow.patch`
- `c:\Users\LENOVO\Downloads\projectfinrir\bdilib-rs\patches\description.txt`

## Submit order

1. Push **vulnerable** `bdilib-rs` to GitHub (`master` on `nayan9617/bdilib-rs`).
2. Point AfterQuery at that repo / commit (language: **Rust**).
3. Upload **description** from `patches/description.txt`.
4. Upload **patch** `patches/framing_heap_overflow.patch`.

## Task description (copy-paste)

A heap buffer overflow occurs in reasm_append in src/framing.rs when a FRAG_FIRST frame sets total_length so that the reassembly allocation wraps to a size smaller than the fragment payload that is then copied into the buffer.

## Root cause (do not submit)

`reasm_begin` computes `needed = total_length.wrapping_add(REASM_SLACK)`. With
`total_length == u32::MAX`, `needed` wraps to 15, so a 15-byte heap buffer is
allocated while `expected` stays `u32::MAX`. The existing
`fill + payload_len > expected` check therefore accepts a larger payload, and
`reasm_append` overflows via `ptr::copy_nonoverlapping`.

## Fix

Reject `total_length` values that overflow when slack is added, and also refuse
appends that would exceed the allocated `cap`.
