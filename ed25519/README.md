# @typeberry/ed25519

Strict ZIP-215 Ed25519 signature verification (`ed25519-consensus`) with optional multi-threaded native N-API bindings for Node.js (`darwin-arm64`, `linux-arm64-gnu`, `linux-x64-gnu`) and automatic single-threaded WASM fallback for browsers and unsupported targets.

## Architecture

- `core/` (`ed25519-core`): pure Rust ZIP-215 verification + zero-copy wire framing (`ChunkIter`), with an opt-in `parallel` feature (`rayon` + bounded MRU sub-pool cache).
- `wasm-binding/` (`ed25519-wasm`): `wasm-bindgen` cdylib built without `parallel` (zero `rayon` / native deps).
- `native-binding/` (`ed25519-native`): `napi-rs` cdylib enabling `ed25519-core/parallel` and exposing sync + off-event-loop `AsyncTask` bindings.
- `src/`: TypeScript wrapper auto-loading the platform `.node` package with WASM fallback and ephemeral `AbortController` bridging (safe when sharing one `AbortSignal` across sibling native addons).
- `npm/<platform>/`: per-platform optional npm packages published alongside `@typeberry/native`.

## Wire Format

Concatenated records of:

```
[key (32B), signature (64B), message_length (1B), message (message_length B)]*
```

## API

- `verify_ed25519(data)` / `verifyEd25519(data)` — synchronous per-signature verification returning `Uint8Array` (`1` = valid, `0` = invalid or trailing truncated record).
- `verify_ed25519_batch(data)` / `verifyEd25519Batch(data)` — synchronous all-or-nothing batch verification returning `boolean`.
- `verifyEd25519Async(data, { maxThreads?, signal? })` — async multi-threaded per-signature verification off the Node.js event loop (WASM fallback snapshots input and yields once via `setTimeout(0)`).
- `verifyEd25519BatchAsync(data, { maxThreads?, signal? })` — async multi-threaded all-or-nothing verification with lock-free early exit and cooperative `AbortSignal` cancellation.

## Development

```bash
npm run lint -w @typeberry/ed25519
npm run test -w @typeberry/ed25519
npm run build:native -w @typeberry/ed25519
npm run test:native -w @typeberry/ed25519
npm run bench:native -w @typeberry/ed25519
```
