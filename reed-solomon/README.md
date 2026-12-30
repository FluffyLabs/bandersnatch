# @typeberry/reed-solomon

Reed-Solomon erasure coding (`reed-solomon-simd`) with optional hardware-SIMD native N-API bindings for Node.js (`darwin-arm64`, `linux-arm64-gnu`, `linux-x64-gnu`) and automatic WASM fallback for browsers and unsupported targets.

## Architecture

- `core/` (`reed-solomon-core`): pure Rust Reed-Solomon encoding/decoding (`reed-solomon-simd` 3.1.0 — AVX2/SSSE3 on x86_64, NEON on aarch64, scalar on WASM) with panic-free validation and cooperative cancellation.
- `wasm-binding/` (`reed-solomon-wasm`): `wasm-bindgen` cdylib exposing `ShardsCollection`, `encode`, and `decode`.
- `native-binding/` (`reed-solomon-native`): `napi-rs` cdylib exposing sync (`encode`, `decode`) and off-event-loop `AsyncTask` (`encodeAsync`, `decodeAsync`) bindings with `AbortSignal` support.
- `src/`: TypeScript wrapper auto-loading the platform `.node` package with WASM fallback, concurrency-safe `init()`, and ephemeral `AbortController` bridging (safe when sharing one `AbortSignal` across sibling native addons).
- `npm/<platform>/`: per-platform optional npm packages published alongside `@typeberry/native`.

## API

- `init(options?)`, `isInitialized()`, `isNativeBinding()`, `getNativeBindingError()` — initialization and backend inspection.
- `new ShardsCollection(shardLen, data, indices?)` — container for fixed-size concatenated shards (`take_indices()`, `take_data()`, `free()`).
- `encode(recoveryCount, shards)` / `encodeAsync(recoveryCount, shards, { signal? })` — generate `recoveryCount` parity shards (consumes `shards` and snapshots input bytes). On native platforms `encodeAsync` runs off the Node.js event loop; on WASM fallback it yields once via `setTimeout(0)` and runs the synchronous codec on the event loop.
- `decode(originalCount, recoveryCount, shards)` / `decodeAsync(originalCount, recoveryCount, shards, { signal? })` — restore missing original shards with the same input-consumption and native/WASM execution semantics.

## Development

```bash
npm run lint -w @typeberry/reed-solomon
npm run test -w @typeberry/reed-solomon
npm run build:native -w @typeberry/reed-solomon
npm run test:native -w @typeberry/reed-solomon
npm run bench:native -w @typeberry/reed-solomon
```
