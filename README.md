# Typeberry Native

Rust cryptographic libraries for the typeberry JAM client, compiled to WASM for browsers and Node.js fallback, with optional native N-API bindings for Bandersnatch, Ed25519, and Reed-Solomon.

## Sub-packages

### 1. Ed25519

Strict ZIP-215 Ed25519 signature verification and batch verification (`@typeberry/ed25519`, backed by `ed25519-consensus`), auto-loading native N-API bindings on `darwin-arm64`, `linux-arm64-gnu`, and `linux-x64-gnu`, with automatic WASM fallback in browsers and other environments.

#### Async Multi-Threaded Ed25519 Verification

Use `verifyEd25519Async` (per-signature `Uint8Array` of `0`/`1`) and `verifyEd25519BatchAsync` (all-or-nothing `boolean`) to run heavy verification batches off the Node.js event loop (the synchronous `verify_ed25519` / `verify_ed25519_batch` APIs remain available for compatibility). On native platforms, `ed25519-core` enables the `parallel` Cargo feature (`rayon`) and runs strict ZIP-215 individual verification across a shared global Rayon thread pool (or a bounded MRU cache of up to 4 sub-pools when `options.maxThreads` is strictly smaller than the global pool) with lock-free early exit on the first invalid signature and cooperative `AbortSignal` cancellation. WASM builds exclude `rayon` and stay single-threaded.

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
- **Errors & cancellation**: both async methods reject on uninitialized binding (`Error`), invalid `maxThreads < 1` (`RangeError`), or `AbortSignal` cancellation (`signal.reason` or `AbortError`).
- **WASM fallback**: snapshots input bytes, yields once via `setTimeout(0)` (abort-aware), and runs the synchronous WASM implementation; `maxThreads` is ignored.

### 2. Reed-Solomon

Reed-Solomon erasure-coding encoder and decoder (`@typeberry/reed-solomon`, backed by `reed-solomon-simd`), auto-loading hardware-SIMD native N-API bindings (AVX2/SSSE3 on x86_64, NEON on aarch64) on `darwin-arm64`, `linux-arm64-gnu`, and `linux-x64-gnu`, with automatic WASM fallback in browsers and other environments.

Use `encodeAsync` and `decodeAsync` with `{ signal? }` to run large erasure-coding workloads (e.g. JAM 342→681 shards) off the Node.js event loop while preserving synchronous `encode` / `decode` and `ShardsCollection` compatibility.

### 3. Bandersnatch

Bandersnatch VRF and Ring VRF primitives (`@typeberry/bandersnatch`), auto-loading native N-API bindings on `darwin-arm64`, `linux-arm64-gnu`, and `linux-x64-gnu`, with automatic WASM fallback in browsers and other environments.

#### Async Ring VRF Batch Generation and Verification

Use `batchGenerateRingVrfForValidatorsAsync` and `batchVerifyTicketsAsync` to run heavy Ring VRF workloads off the Node.js event loop (the synchronous methods remain available for compatibility). On native platforms, `bandersnatch-core` enables the `parallel` Cargo feature (`ark-vrf/parallel` + `rayon`) and runs work inside a shared global Rayon thread pool (or a bounded MRU cache of up to 4 sub-pools when `options.maxThreads` is strictly smaller than the global pool). WASM builds exclude `rayon` and stay single-threaded.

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
- **Errors**: for generation, malformed metadata (`secretSeedDataLen === 0`, misaligned seeds, mismatched validator/seed counts) resolves with `[0x01]`; empty validators or inputs resolve with `Uint8Array(0)`; out-of-range key indices, `vrfInputDataLen === 0`, truncated chunks, or empty `ringKeys` resolve with `[0x01, 0x00 * 784]` records. Both async methods reject on uninitialized binding (`Error`), invalid `maxThreads < 1` (or invalid `proverKeyIndices` for generation, `RangeError`), or `AbortSignal` cancellation (`signal.reason` or `AbortError`).
- **WASM fallback**: yields once via `setTimeout(0)` (abort-aware) and runs the synchronous WASM implementation; `maxThreads` is ignored.

## Development

```bash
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

## License

This project is licensed under MIT.
