#!/bin/bash -eu
# Build bdilib fuzzers for ClusterFuzzLite / OSS-Fuzz.
#
# Expected environment (provided by the fuzzing infra):
#   $SRC       — checkout root
#   $OUT       — destination for fuzzer binaries
#   $CARGO     — cargo binary (optional; falls back to PATH)

cd "$SRC"

CARGO_BIN="${CARGO:-cargo}"

# cargo-fuzz style layout: build each fuzz target with ASan via libfuzzer-sys.
pushd fuzz
for target in delta_fuzzer pipeline_fuzzer; do
  "$CARGO_BIN" fuzz build --sanitizer address "$target" || \
    "$CARGO_BIN" build --release --bin "$target"
  # Prefer cargo-fuzz output, fall back to target/release.
  if [[ -f "target/*/release/$target" ]]; then
    cp target/*/release/"$target" "$OUT/$target"
  elif [[ -f "../target/release/$target" ]]; then
    cp "../target/release/$target" "$OUT/$target"
  elif [[ -f "target/release/$target" ]]; then
    cp "target/release/$target" "$OUT/$target"
  fi
done
popd

# Seed corpus placeholders.
mkdir -p "$OUT/delta_fuzzer_seed_corpus"
mkdir -p "$OUT/pipeline_fuzzer_seed_corpus"
