# @typeberry/reed-solomon

Reed-Solomon erasure coding (`reed-solomon-simd`) with optional hardware-SIMD native N-API bindings for Node.js (`darwin-arm64`, `linux-arm64-gnu`, `linux-x64-gnu`) and automatic WASM fallback for browsers and unsupported targets.

## Architecture

- `core/` (`reed-solomon-core`): pure Rust Reed-Solomon encoding/decoding (`reed-solomon-simd` 3.1.0 — AVX2/SSSE3 on x86_64, NEON on aarch64, scalar on WASM) with panic-free validation and cooperative cancellation.
- `wasm-binding/` (`reed-solomon-wasm`): `wasm-bindgen` cdylib exposing `ShardsCollection`, `encode`, and `decode`.
- `native-binding/` (`reed-solomon-native`): `napi-rs` cdylib exposing sync (`encode`, `decode`) and off-event-loop `AsyncTask` (`encodeAsync`, `decodeAsync`) bindings with `AbortSignal` support.
- `src/`: TypeScript wrapper auto-loading the platform `.node` package with WASM fallback and ephemeral `AbortController` bridging.
- `npm/<platform>/`: per-platform optional npm packages published alongside `@typeberry/native`.

## API

- `new ShardsCollection(shardLen, data, indices?)` — container for fixed-size concatenated shards (`take_indices()`, `take_data()`, `free()`).
- `encode(recoveryCount, shards)` / `encodeAsync(recoveryCount, shards, { signal? })` — generate `recoveryCount` parity shards.
- `decode(originalCount, recoveryCount, shards)` / `decodeAsync(originalCount, recoveryCount, shards, { signal? })` — restore missing original shards.

## Development

```bash
npm run lint -w @typeberry/reed-solomon
npm run test -w @typeberry/reed-solomon
npm run build:native -w @typeberry/reed-solomon
npm run test:native -w @typeberry/reed-solomon
npm run bench:native -w @typeberry/reed-solomon
```
