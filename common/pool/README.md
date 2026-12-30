# `typeberry-native-pool`

Internal shared Rust crate providing a bounded MRU Rayon sub-pool cache (`MAX_CACHED_POOLS = 4`) for `@typeberry/native` native-binding crates (`bandersnatch-core`, `ed25519-core`).

- **Uncapped calls (`max_threads = None`)** run on Rayon's shared global thread pool.
- **Capped calls (`max_threads = Some(cap)`)** clamp `target` against `std::thread::available_parallelism()` and run inside a cached bounded sub-pool without initializing or reading Rayon's global pool on the normal path:
  - `BoundedPoolCache::run_in_pool` installs even `target == 1` into a 1-thread sub-pool so nested Rayon tasks inside dependencies (e.g. `ark-vrf/parallel`) remain confined to the cap.
  - `BoundedPoolCache::run_in_pool_or_sequential` executes `target <= 1` directly on the caller thread without spawning a sub-pool (for workloads with no nested Rayon parallelism, such as `ed25519-core`).
- Excluded from all WASM crates (`*-wasm`).

```bash
cargo fmt --manifest-path common/pool/Cargo.toml --all --check -q
cargo test --manifest-path common/pool/Cargo.toml
```
