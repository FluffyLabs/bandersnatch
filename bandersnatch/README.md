# @typeberry/bandersnatch

Bandersnatch VRF and Ring VRF primitives (`ark-vrf`) with optional multi-threaded native N-API bindings for Node.js (`darwin-arm64`, `linux-arm64-gnu`, `linux-x64-gnu`) and automatic single-threaded WASM fallback for browsers and unsupported targets.

## Architecture

- `core/` (`bandersnatch-core`): pure Rust IETF VRF and Ring VRF prover/verifier with an opt-in `parallel` feature (`ark-vrf/parallel` + `rayon` + `common/pool`).
- `wasm-binding/` (`bandersnatch-wasm`): `wasm-bindgen` cdylib built without `parallel` (zero `rayon` / native pool deps).
- `native-binding/` (`bandersnatch-native`): `napi-rs` cdylib enabling `bandersnatch-core/parallel` and exposing sync + off-event-loop `AsyncTask` batch APIs.
- `src/`: TypeScript wrapper auto-loading the platform `.node` package with WASM fallback, concurrency-safe `init()`, and ephemeral `AbortController` bridging (safe when sharing one `AbortSignal` across sibling native addons).
- `npm/<platform>/`: per-platform optional npm packages published alongside `@typeberry/native`.

## API

- `init(options?)`, `isInitialized()`, `isNativeBinding()`, `getNativeBindingError()` — initialization and backend inspection.
- `derivePublicKey`, `ringCommitment`, `generateSeal`, `verifySeal`, `verifyHeaderSeals`, `vrfOutputHash` — IETF VRF and ring commitment primitives.
- `generateRingVrf`, `batchGenerateRingVrf`, `batchGenerateRingVrfForValidators`, `batchVerifyTickets` — synchronous Ring VRF APIs.
- `batchGenerateRingVrfForValidatorsAsync(..., { maxThreads?, signal? })` — async multi-threaded Ring VRF generation off the Node.js event loop on native platforms (WASM fallback snapshots inputs, yields once via `setTimeout(0)`, and runs synchronously on the event loop; `maxThreads` is ignored).
- `batchVerifyTicketsAsync(..., { maxThreads?, signal? })` — async multi-threaded batched Ring VRF verification off the Node.js event loop on native platforms (same WASM fallback semantics).

## Development

```bash
npm run lint -w @typeberry/bandersnatch
npm run test -w @typeberry/bandersnatch
npm run build:native -w @typeberry/bandersnatch
npm run test:native -w @typeberry/bandersnatch
npm run bench:native -w @typeberry/bandersnatch
```
