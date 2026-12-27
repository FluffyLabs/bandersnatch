//! Ed25519 Core Library
//!
//! Pure Rust implementation of strict ZIP-215 Ed25519 verification backed by
//! `ed25519-consensus`, without any binding-specific code. This crate is shared
//! by both WASM (single-threaded, no `rayon`) and native N-API bindings
//! (opt-in `parallel` feature with `rayon`).

use ed25519_consensus::{Signature, VerificationKey};

#[cfg(test)]
mod test;

/// Size of an Ed25519 public key in bytes.
pub const KEY_LENGTH: usize = 32;

/// Size of an Ed25519 signature in bytes.
pub const SIGNATURE_LENGTH: usize = 64;

/// Fixed header length per record: `key (32B) || signature (64B) || message_length (1B)`.
const HEADER_LENGTH: usize = KEY_LENGTH + SIGNATURE_LENGTH + 1;

/// Error returned when an interruptible parallel Ed25519 verification is cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchCancelError {
    /// Verification was cancelled via the caller's cancellation flag.
    Cancelled,
}

#[derive(Clone, Copy, Debug)]
struct CompleteChunk<'a> {
    key: &'a [u8; KEY_LENGTH],
    signature: &'a [u8; SIGNATURE_LENGTH],
    message: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
enum RawChunk<'a> {
    Complete(CompleteChunk<'a>),
    Truncated,
}

/// Zero-copy framing parser for the wire format:
/// `[key (32B), signature (64B), message_length (1B), message (message_length B)]*`.
///
/// Matches legacy `Cursor::read_exact` semantics: a trailing truncated header or
/// truncated message emits a single `RawChunk::Truncated` entry and stops parsing.
fn parse_chunks(data: &[u8]) -> Vec<RawChunk<'_>> {
    let mut chunks = Vec::new();
    let mut offset = 0;

    while offset < data.len() {
        let remaining = &data[offset..];
        if remaining.len() < HEADER_LENGTH {
            chunks.push(RawChunk::Truncated);
            break;
        }

        let key: &[u8; KEY_LENGTH] = remaining[..KEY_LENGTH].try_into().unwrap();
        let signature: &[u8; SIGNATURE_LENGTH] = remaining
            [KEY_LENGTH..KEY_LENGTH + SIGNATURE_LENGTH]
            .try_into()
            .unwrap();
        let msg_len = remaining[KEY_LENGTH + SIGNATURE_LENGTH] as usize;
        let chunk_len = HEADER_LENGTH + msg_len;

        if remaining.len() < chunk_len {
            chunks.push(RawChunk::Truncated);
            break;
        }

        let message = &remaining[HEADER_LENGTH..chunk_len];
        chunks.push(RawChunk::Complete(CompleteChunk {
            key,
            signature,
            message,
        }));
        offset += chunk_len;
    }

    chunks
}

/// Zero-copy framing parser for all-or-nothing batch verification.
///
/// Returns `None` immediately on any truncated trailing header or message,
/// avoiding cryptographic work when the wire payload is malformed.
#[cfg(feature = "parallel")]
fn parse_complete_chunks(data: &[u8]) -> Option<Vec<CompleteChunk<'_>>> {
    let mut chunks = Vec::new();
    let mut offset = 0;

    while offset < data.len() {
        let remaining = &data[offset..];
        if remaining.len() < HEADER_LENGTH {
            return None;
        }

        let key: &[u8; KEY_LENGTH] = remaining[..KEY_LENGTH].try_into().unwrap();
        let signature: &[u8; SIGNATURE_LENGTH] = remaining
            [KEY_LENGTH..KEY_LENGTH + SIGNATURE_LENGTH]
            .try_into()
            .unwrap();
        let msg_len = remaining[KEY_LENGTH + SIGNATURE_LENGTH] as usize;
        let chunk_len = HEADER_LENGTH + msg_len;

        if remaining.len() < chunk_len {
            return None;
        }

        let message = &remaining[HEADER_LENGTH..chunk_len];
        chunks.push(CompleteChunk {
            key,
            signature,
            message,
        });
        offset += chunk_len;
    }

    Some(chunks)
}

#[inline]
fn verify_complete_chunk(chunk: &CompleteChunk<'_>) -> bool {
    let Ok(key) = VerificationKey::try_from(*chunk.key) else {
        return false;
    };
    let signature = Signature::from(*chunk.signature);
    key.verify(&signature, chunk.message).is_ok()
}

#[inline]
fn verify_raw_chunk(chunk: &RawChunk<'_>) -> bool {
    match chunk {
        RawChunk::Complete(complete) => verify_complete_chunk(complete),
        RawChunk::Truncated => false,
    }
}

#[cfg(feature = "parallel")]
pub(crate) mod pool {
    use std::sync::{Arc, Mutex, OnceLock};

    pub(crate) const MAX_CACHED_POOLS: usize = 4;

    pub(crate) struct PoolCache {
        entries: Vec<(usize, Arc<rayon::ThreadPool>)>,
        max_entries: usize,
    }

    impl PoolCache {
        pub(crate) fn new(max_entries: usize) -> Self {
            Self {
                entries: Vec::new(),
                max_entries,
            }
        }

        pub(crate) fn get_or_create(&mut self, threads: usize) -> Option<Arc<rayon::ThreadPool>> {
            if let Some(pos) = self.entries.iter().position(|(size, _)| *size == threads) {
                let entry = self.entries.remove(pos);
                let pool = Arc::clone(&entry.1);
                self.entries.insert(0, entry);
                return Some(pool);
            }

            let built = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(move |idx| format!("ed25519-{threads}-{idx}"))
                .build()
                .ok()?;
            let pool = Arc::new(built);
            self.entries.insert(0, (threads, Arc::clone(&pool)));
            if self.entries.len() > self.max_entries {
                self.entries.pop();
            }
            Some(pool)
        }

        #[cfg(test)]
        pub(crate) fn len(&self) -> usize {
            self.entries.len()
        }

        #[cfg(test)]
        pub(crate) fn sizes(&self) -> Vec<usize> {
            self.entries.iter().map(|(size, _)| *size).collect()
        }
    }

    static CACHED_POOLS: OnceLock<Mutex<PoolCache>> = OnceLock::new();

    fn cache() -> &'static Mutex<PoolCache> {
        CACHED_POOLS.get_or_init(|| Mutex::new(PoolCache::new(MAX_CACHED_POOLS)))
    }

    pub(crate) fn get_or_create_pool(threads: usize) -> Option<Arc<rayon::ThreadPool>> {
        let mut pools = cache().lock().ok()?;
        pools.get_or_create(threads)
    }

    /// Execute `f` on Rayon's shared global pool, or on a cached bounded
    /// sub-pool when `max_threads` is strictly smaller than the global pool.
    pub(crate) fn run_in_pool<R: Send>(
        max_threads: Option<usize>,
        f: impl FnOnce() -> R + Send,
    ) -> R {
        let global_threads = rayon::current_num_threads();
        if let Some(cap) = max_threads {
            let target = cap.max(1);
            if target < global_threads
                && let Some(pool) = get_or_create_pool(target)
            {
                return pool.install(f);
            }
        }
        f()
    }
}

pub mod ffi {
    //! FFI-ready functions shared by both WASM and native N-API bindings.

    use super::*;

    /// Verify Ed25519 signatures one by one under strict ZIP-215 rules
    /// (`ed25519-consensus`).
    ///
    /// Wire format: `[key (32B), signature (64B), message_length (1B), message (message_length B)]*`.
    /// Returns a `Vec<u8>` with `1` for each valid record and `0` for each invalid
    /// or trailing truncated record.
    pub fn verify_ed25519(data: &[u8]) -> Vec<u8> {
        parse_chunks(data)
            .iter()
            .map(|chunk| u8::from(verify_raw_chunk(chunk)))
            .collect()
    }

    /// Verify all Ed25519 signatures in a batch under strict ZIP-215 rules
    /// (`ed25519-consensus`), exiting early on the first invalid or truncated record.
    ///
    /// Returns `true` for empty input or when every record is well-formed and valid,
    /// and `false` otherwise.
    pub fn verify_ed25519_batch(data: &[u8]) -> bool {
        let mut offset = 0;

        while offset < data.len() {
            let remaining = &data[offset..];
            if remaining.len() < HEADER_LENGTH {
                return false;
            }

            let key: &[u8; KEY_LENGTH] = remaining[..KEY_LENGTH].try_into().unwrap();
            let signature: &[u8; SIGNATURE_LENGTH] = remaining
                [KEY_LENGTH..KEY_LENGTH + SIGNATURE_LENGTH]
                .try_into()
                .unwrap();
            let msg_len = remaining[KEY_LENGTH + SIGNATURE_LENGTH] as usize;
            let chunk_len = HEADER_LENGTH + msg_len;

            if remaining.len() < chunk_len {
                return false;
            }

            let chunk = CompleteChunk {
                key,
                signature,
                message: &remaining[HEADER_LENGTH..chunk_len],
            };
            if !verify_complete_chunk(&chunk) {
                return false;
            }

            offset += chunk_len;
        }

        true
    }

    /// Parallel, cancellable per-signature Ed25519 verification under strict ZIP-215 rules.
    ///
    /// Runs on Rayon's shared global thread pool (or a cached bounded sub-pool
    /// when `max_threads` is strictly smaller than the global pool). Produces
    /// byte-for-byte identical output to [`verify_ed25519`]. Cancellation returns
    /// `Err(BatchCancelError::Cancelled)` without exposing partial results.
    #[cfg(feature = "parallel")]
    pub fn verify_ed25519_parallel(
        data: &[u8],
        max_threads: Option<usize>,
        cancelled: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<u8>, BatchCancelError> {
        use rayon::prelude::*;
        use std::sync::atomic::Ordering;

        let is_cancelled = || {
            cancelled
                .map(|flag| flag.load(Ordering::Acquire))
                .unwrap_or(false)
        };

        if is_cancelled() {
            return Err(BatchCancelError::Cancelled);
        }

        let chunks = parse_chunks(data);
        if chunks.is_empty() {
            return Ok(Vec::new());
        }

        if is_cancelled() {
            return Err(BatchCancelError::Cancelled);
        }

        crate::pool::run_in_pool(max_threads, || -> Result<Vec<u8>, BatchCancelError> {
            if is_cancelled() {
                return Err(BatchCancelError::Cancelled);
            }

            let mut results = vec![0u8; chunks.len()];
            let pool_threads = rayon::current_num_threads();

            if pool_threads <= 1 || chunks.len() == 1 {
                for (chunk, out) in chunks.iter().zip(results.iter_mut()) {
                    if is_cancelled() {
                        return Err(BatchCancelError::Cancelled);
                    }
                    *out = u8::from(verify_raw_chunk(chunk));
                }
            } else {
                chunks.par_iter().zip(results.par_iter_mut()).try_for_each(
                    |(chunk, out)| -> Result<(), BatchCancelError> {
                        if is_cancelled() {
                            return Err(BatchCancelError::Cancelled);
                        }
                        *out = u8::from(verify_raw_chunk(chunk));
                        Ok(())
                    },
                )?;
            }

            if is_cancelled() {
                return Err(BatchCancelError::Cancelled);
            }

            Ok(results)
        })
    }

    /// Parallel, cancellable all-or-nothing Ed25519 batch verification under strict ZIP-215 rules.
    ///
    /// ## Design note: parallel individual strict checks vs `ed25519_consensus::batch::Verifier`
    ///
    /// `ed25519-consensus` 2.1.0 provides `ed25519_consensus::batch::Verifier`, which *is*
    /// ZIP-215 compliant (it checks canonical `s < l`, decompresses `A` and `R` allowing
    /// non-canonical encodings, and verifies `check.mul_by_cofactor().is_identity()`).
    /// However, this implementation intentionally uses Rayon-parallelized individual strict
    /// `VerificationKey::verify` checks with lock-free early exit instead:
    ///
    /// 1. **Zero CSPRNG dependency**: `batch::Verifier::verify` requires a `CryptoRng` for
    ///    random 128-bit linear combination scalars, whereas individual verification is 100%
    ///    deterministic with no RNG calls or probabilistic soundness margin.
    /// 2. **Immediate early-exit on invalid records**: Rayon's `try_for_each` short-circuits
    ///    all workers as soon as any signature fails, avoiding full-batch hashing/MSM work on
    ///    malformed or adversarial P2P batches (assurances, guarantees, disputes).
    /// 3. **Sub-millisecond cooperative cancellation**: `AbortSignal` is checked before every
    ///    individual signature rather than waiting for an entire MSM chunk to finish.
    /// 4. **Parity & simplicity**: shares the exact same verification code path as
    ///    [`verify_ed25519`], [`verify_ed25519_batch`], and the WASM build.
    #[cfg(feature = "parallel")]
    pub fn verify_ed25519_batch_parallel(
        data: &[u8],
        max_threads: Option<usize>,
        cancelled: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<bool, BatchCancelError> {
        use rayon::prelude::*;
        use std::sync::atomic::Ordering;

        enum BatchStop {
            Cancelled,
            Invalid,
        }

        let is_cancelled = || {
            cancelled
                .map(|flag| flag.load(Ordering::Acquire))
                .unwrap_or(false)
        };

        if is_cancelled() {
            return Err(BatchCancelError::Cancelled);
        }

        let Some(chunks) = parse_complete_chunks(data) else {
            if is_cancelled() {
                return Err(BatchCancelError::Cancelled);
            }
            return Ok(false);
        };

        if chunks.is_empty() {
            return Ok(true);
        }

        if is_cancelled() {
            return Err(BatchCancelError::Cancelled);
        }

        crate::pool::run_in_pool(max_threads, || -> Result<bool, BatchCancelError> {
            if is_cancelled() {
                return Err(BatchCancelError::Cancelled);
            }

            let pool_threads = rayon::current_num_threads();
            let outcome = if pool_threads <= 1 || chunks.len() == 1 {
                let mut result = Ok(());
                for chunk in &chunks {
                    if is_cancelled() {
                        result = Err(BatchStop::Cancelled);
                        break;
                    }
                    if !verify_complete_chunk(chunk) {
                        result = Err(BatchStop::Invalid);
                        break;
                    }
                }
                result
            } else {
                chunks.par_iter().try_for_each(|chunk| {
                    if is_cancelled() {
                        return Err(BatchStop::Cancelled);
                    }
                    if !verify_complete_chunk(chunk) {
                        return Err(BatchStop::Invalid);
                    }
                    Ok(())
                })
            };

            if is_cancelled() {
                return Err(BatchCancelError::Cancelled);
            }

            match outcome {
                Ok(()) => Ok(true),
                Err(BatchStop::Invalid) => Ok(false),
                Err(BatchStop::Cancelled) => Err(BatchCancelError::Cancelled),
            }
        })
    }
}
