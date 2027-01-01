# Typeberry Native

Rust cryptographic and erasure-coding libraries for the typeberry JAM client, compiled to WASM for browsers and Node.js fallback, with optional native N-API bindings (`darwin-arm64`, `linux-arm64-gnu`, `linux-x64-gnu`) for Bandersnatch, Ed25519, and Reed-Solomon.

## Architecture

Each native-accelerated library (`bandersnatch/`, `ed25519/`, `reed-solomon/`) is organized as a standalone Cargo workspace + TypeScript wrapper:

- `core/`: pure Rust implementation shared between WASM and native builds (optional `parallel` feature using `rayon` + `common/pool` is enabled only for native builds; WASM builds exclude `rayon` and `common/pool`).
- `wasm-binding/`: `wasm-bindgen` cdylib for browsers and Node.js fallback.
- `native-binding/`: `napi-rs` cdylib exposing synchronous and off-event-loop `AsyncTask` APIs.
- `src/`: TypeScript wrapper that auto-loads the platform `.node` package in Node.js and falls back to WASM otherwise, with concurrency-safe `init()` and ephemeral `AbortController` bridging (safe when sharing a single `AbortSignal` across sibling native addons).
- `npm/<platform>/`: per-platform optional npm packages published alongside `@typeberry/native`.
- `common/pool/` (`typeberry-native-pool`): shared bounded MRU Rayon sub-pool cache (up to 4 distinct thread counts per crate). Capped calls (`options.maxThreads`) clamp against `std::thread::available_parallelism()` and avoid initializing Rayon's global pool on the normal path.

## Sub-packages

### 1. Ed25519 (`@typeberry/ed25519`)

Strict ZIP-215 Ed25519 signature verification and batch verification backed by `ed25519-consensus`, auto-loading native N-API bindings on `darwin-arm64`, `linux-arm64-gnu`, and `linux-x64-gnu`, with automatic WASM fallback in browsers and unsupported environments. See [ed25519/README.md](ed25519/README.md) for package details.

#### Async Multi-Threaded Ed25519 Verification

Use `verifyEd25519Async` (per-signature `Uint8Array` of `0`/`1`) and `verifyEd25519BatchAsync` (all-or-nothing `boolean`) to run heavy verification batches off the Node.js event loop on native platforms (the synchronous `verify_ed25519` / `verify_ed25519_batch` APIs and camelCase aliases `verifyEd25519` / `verifyEd25519Batch` remain available). On native platforms, `ed25519-core` enables the `parallel` Cargo feature (`rayon` + `typeberry-native-pool`) and runs strict ZIP-215 individual verification across Rayon's shared global pool (when `options.maxThreads` is omitted) or a bounded MRU sub-pool cache of up to 4 sizes clamped to `available_parallelism()` (running sequentially on the worker thread without spawning a pool when clamped to `1`), with lock-free early exit on the first invalid signature and cooperative `AbortSignal` cancellation. WASM builds exclude `rayon` and stay single-threaded.

```ts
import { initAll, ed25519 } from "@typeberry/native";

await initAll();

const controller = new AbortController();
const options = { maxThreads: 8, signal: controller.signal }; // BatchAsyncOptions

const results = await ed25519.verifyEd25519Async(data, options);
const allValid = await ed25519.verifyEd25519BatchAsync(data, options);
```

- **Wire format**: concatenated `[key (32B), signature (64B), message_length (1B), message (message_length B)]*` records.
- **ZIP-215 batch strategy**: although `ed25519_consensus::batch::Verifier` is ZIP-215 compliant, `verifyEd25519BatchAsync` uses Rayon-parallelized individual `VerificationKey::verify` checks so verification stays 100% deterministic with zero CSPRNG dependencies, exits immediately on the first invalid record, and checks `AbortSignal` per signature.
- **Errors & cancellation**: both async methods reject on uninitialized binding (`Error`), invalid `maxThreads` (must be an integer in `1..=0xffffffff`, `RangeError`), or `AbortSignal` cancellation (`signal.reason` or `AbortError`).
- **WASM fallback**: snapshots input bytes (`new Uint8Array(data)`), yields once via `setTimeout(0)` (abort-aware), and then runs the synchronous WASM verifier on the JS event loop (so large batches can still block the event loop when falling back to WASM); `maxThreads` is ignored.

### 2. Reed-Solomon (`@typeberry/reed-solomon`)

Reed-Solomon erasure-coding encoder and decoder backed by `reed-solomon-simd`, auto-loading hardware-SIMD native N-API bindings (AVX2/SSSE3 on x86_64, NEON on aarch64) on `darwin-arm64`, `linux-arm64-gnu`, and `linux-x64-gnu`, with automatic WASM fallback in browsers and unsupported environments. See [reed-solomon/README.md](reed-solomon/README.md) for package details.

#### Async Hardware-SIMD Erasure Coding

Use `encodeAsync` and `decodeAsync` with `{ signal? }` to run large erasure-coding workloads (e.g. JAM 342→681 shards) off the Node.js event loop on the **native** backend, while preserving synchronous `encode` / `decode` and `ShardsCollection` compatibility.

```ts
import { initAll, reedSolomon } from "@typeberry/native";

await initAll();

const { ShardsCollection, encodeAsync, decodeAsync } = reedSolomon;
const controller = new AbortController();

const parity = await encodeAsync(681, new ShardsCollection(684, originalData), {
  signal: controller.signal,
});
const indices = parity.take_indices();
const restored = await decodeAsync(
  342,
  681,
  new ShardsCollection(684, parity.take_data(), indices),
  { signal: controller.signal },
);
```

- **Input consumption & snapshots**: both sync and async `encode`/`decode` consume the input `ShardsCollection` (`take_indices()` / `take_data()`) and snapshot bytes at invocation time so mutating caller buffers afterward does not affect in-flight work.
- **Errors & cancellation**: rejects on uninitialized binding (`Error`), invalid `u16` counts (`RangeError`), malformed shard sizes/indices/codec errors (`Error`), or `AbortSignal` cancellation (`signal.reason` or `AbortError`).
- **WASM fallback**: snapshots input buffers, yields once via `setTimeout(0)` (abort-aware), and then runs the synchronous WASM codec on the JS event loop, so large workloads may still block the event loop when falling back to WASM.

### 3. Bandersnatch (`@typeberry/bandersnatch`)

Bandersnatch VRF and Ring VRF primitives backed by `ark-vrf`, auto-loading native N-API bindings on `darwin-arm64`, `linux-arm64-gnu`, and `linux-x64-gnu`, with automatic WASM fallback in browsers and unsupported environments. See [bandersnatch/README.md](bandersnatch/README.md) for package details.

#### Async Ring VRF Batch Generation and Verification

Use `batchGenerateRingVrfForValidatorsAsync` and `batchVerifyTicketsAsync` to run heavy Ring VRF workloads off the Node.js event loop on native platforms (the synchronous methods remain available for compatibility). On native platforms, `bandersnatch-core` enables the `parallel` Cargo feature (`ark-vrf/parallel` + `rayon` + `typeberry-native-pool`) and runs work inside Rayon's shared global pool (when `options.maxThreads` is omitted) or a bounded MRU sub-pool cache of up to 4 sizes clamped to `available_parallelism()` (confining both outer loops and nested `ark-vrf/parallel` tasks to the cap without initializing the global pool on the normal path). WASM builds exclude `rayon` and stay single-threaded.

```ts
import { initAll, bandersnatch } from "@typeberry/native";

await initAll();

const controller = new AbortController();
const options = { maxThreads: 8, signal: controller.signal }; // BatchAsyncOptions

const generated = await bandersnatch.batchGenerateRingVrfForValidatorsAsync(
  ringKeys,
  proverKeyIndices, // Uint32Array | readonly number[]
  secretSeedsData,
  secretSeedDataLen,
  inputsData,
  vrfInputDataLen,
  options,
);

const verified = await bandersnatch.batchVerifyTicketsAsync(
  ringSize,
  commitment,
  ticketsData,
  vrfInputDataLen,
  options,
);
```

- **Generation output layout**: validator-major, then input-major (`validator_0/input_0`, `validator_0/input_1`, ..., `validator_1/input_0`, ...). Each record is `status (0x00 = Ok, 0x01 = Error) || signature (784 bytes)`.
- **Verification output layout**: all-or-nothing `[0x00, entropyHash_0 (32B), ...]` on success or `[0x01, 0x00 * (numTickets * 32)]` on failure.
- **ZK randomness**: for `Ok` generated records, `record[0..193]` (status, VRF output, Pedersen proof) is deterministic, while the Plonk ring proof tail (`record[193..785]`) uses fresh ZK hiding randomness on every call.
- **Errors**: for generation, malformed metadata (`secretSeedDataLen === 0`, misaligned seeds, mismatched validator/seed counts) resolves with `[0x01]`; empty validators or inputs resolve with `Uint8Array(0)`; out-of-range key indices, `vrfInputDataLen === 0`, truncated chunks, or empty `ringKeys` resolve with `[0x01, 0x00 * 784]` records. Both async methods reject on uninitialized binding (`Error`), invalid `maxThreads` (integer in `1..=0xffffffff`) or invalid `proverKeyIndices` (`RangeError`), or `AbortSignal` cancellation (`signal.reason` or `AbortError`).
- **WASM fallback**: snapshots input buffers, yields once via `setTimeout(0)` (abort-aware), and then runs the synchronous WASM implementation on the JS event loop (so heavy batches may still block the event loop when falling back to WASM); `maxThreads` is ignored.

## Development

```bash
cargo fmt --manifest-path common/pool/Cargo.toml --all --check -q
npm run lint --workspaces --if-present

cargo test --manifest-path common/pool/Cargo.toml
npm run test -w @typeberry/bandersnatch
npm run test -w @typeberry/ed25519
npm run test -w @typeberry/reed-solomon

npm run build:native -w @typeberry/bandersnatch
npm run build:native -w @typeberry/ed25519
npm run build:native -w @typeberry/reed-solomon

npm run test:native -w @typeberry/bandersnatch
npm run test:native -w @typeberry/ed25519
npm run test:native -w @typeberry/reed-solomon

npm run bench:native -w @typeberry/bandersnatch
npm run bench:native -w @typeberry/ed25519
npm run bench:native -w @typeberry/reed-solomon
```

Full WASM and bundle builds (`npm run build --workspaces --if-present`, `npm run build`, `npm run test:bundle`) additionally require `wasm-pack` and the `wasm32-unknown-unknown` Rust target.

## Release publishing

Publishing uses npm Trusted Publishing (OIDC) from `.github/workflows/publish.yml` — no npm token is stored in CI. Before the first CI publish of a new package name, a maintainer must configure its trusted publisher once, locally and logged in to npm:

```bash
.github/scripts/setup-trusted-publishers.sh
```

`npm trust` requires the package to already exist, so a brand-new package name must first be published once with an authenticated `npm publish` (from the built artifacts); the script then configures its trusted publisher. Without that step the first CI publish of a new package is rejected by the registry, even though existing packages publish fine.

## License

This project is licensed under MPL-2.0.
