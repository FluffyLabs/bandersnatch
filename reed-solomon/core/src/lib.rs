//! Reed-Solomon Erasure Coding Core Library
//!
//! Pure Rust Reed-Solomon encoding and decoding backed by `reed-solomon-simd`
//! (hardware AVX2/SSSE3 on x86_64, NEON on aarch64, portable scalar on WASM),
//! without any binding-specific code.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

use reed_solomon_simd::{Error as CodecError, ReedSolomonDecoder, ReedSolomonEncoder};

#[cfg(test)]
mod test;

/// Errors returned by Reed-Solomon core operations.
#[derive(Debug, Clone, PartialEq)]
pub enum CoreError {
    /// Underlying `reed-solomon-simd` codec error.
    Codec(CodecError),
    /// Shard length was zero.
    InvalidShardSize(u16),
    /// Input data byte length is not a multiple of `shard_len`.
    UnalignedData { data_len: usize, shard_len: u16 },
    /// Provided `indices` length does not match shard count.
    IndicesLengthMismatch {
        indices_len: usize,
        shards_len: usize,
    },
    /// Encoded `indices` byte slice length was not even.
    UnalignedIndicesBytes { bytes_len: usize },
    /// Input shards for encoding were not provided in sequential order `0..length`.
    OutOfOrderShard { expected: u16, got: u16 },
    /// Operation was cancelled via the caller's cancellation flag.
    Cancelled,
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(err) => write!(f, "{err}"),
            Self::InvalidShardSize(len) => write!(f, "Invalid shard length: {len}"),
            Self::UnalignedData {
                data_len,
                shard_len,
            } => write!(
                f,
                "Data length ({data_len}) is not a multiple of shard length ({shard_len})"
            ),
            Self::IndicesLengthMismatch {
                indices_len,
                shards_len,
            } => write!(
                f,
                "Mismatching indices ({indices_len}) and shards ({shards_len}) length"
            ),
            Self::UnalignedIndicesBytes { bytes_len } => {
                write!(f, "Indices byte length ({bytes_len}) must be even")
            }
            Self::OutOfOrderShard { expected, got } => write!(
                f,
                "Input shards must be in order: expected index {expected}, got {got}"
            ),
            Self::Cancelled => write!(f, "AbortError"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<CodecError> for CoreError {
    fn from(value: CodecError) -> Self {
        Self::Codec(value)
    }
}

/// Collection of fixed-size Reed-Solomon shards with optional shard indices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsShardsCollection {
    pub length: usize,
    pub shard_len: u16,
    pub data: Vec<u8>,
    pub indices: Option<Vec<u16>>,
}

impl RsShardsCollection {
    /// Construct and validate a shard collection from concatenated shard bytes and optional indices.
    pub fn try_new(
        shard_len: u16,
        data: Vec<u8>,
        indices: Option<Vec<u16>>,
    ) -> Result<Self, CoreError> {
        if shard_len == 0 {
            return Err(CoreError::InvalidShardSize(shard_len));
        }
        let shard_size = usize::from(shard_len);
        if !data.len().is_multiple_of(shard_size) {
            return Err(CoreError::UnalignedData {
                data_len: data.len(),
                shard_len,
            });
        }
        let length = data.len() / shard_size;
        if let Some(ref idx) = indices
            && idx.len() != length
        {
            return Err(CoreError::IndicesLengthMismatch {
                indices_len: idx.len(),
                shards_len: length,
            });
        }
        Ok(Self {
            length,
            shard_len,
            data,
            indices,
        })
    }

    /// Get shard data of chunk at position `index`.
    pub fn chunk_at(&self, index: usize) -> &[u8] {
        let shard_size = usize::from(self.shard_len);
        let begin = index * shard_size;
        let end = begin + shard_size;
        &self.data[begin..end]
    }

    /// Retrieve the logical shard index of chunk at position `index`.
    pub fn chunk_index_at(&self, index: usize) -> u16 {
        self.indices
            .as_ref()
            .map(|v| v[index])
            .unwrap_or(index as u16)
    }
}

/// Decode little-endian `u16` shard indices from a raw byte slice.
pub fn decode_indices_le(bytes: &[u8]) -> Result<Vec<u16>, CoreError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(CoreError::UnalignedIndicesBytes {
            bytes_len: bytes.len(),
        });
    }
    Ok(bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&chunk| u16::from_le_bytes(chunk))
        .collect())
}

/// Encode `u16` shard indices as little-endian bytes.
pub fn encode_indices_le(indices: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(indices.len() * 2);
    for &idx in indices {
        out.extend_from_slice(&idx.to_le_bytes());
    }
    out
}

#[inline]
fn is_cancelled(flag: Option<&AtomicBool>) -> bool {
    flag.map(|f| f.load(Ordering::Acquire)).unwrap_or(false)
}

/// Encode `shards` into `recovery_count` parity shards.
///
/// Cooperative cancellation is checked before start, while feeding shards,
/// before running the SIMD encoder, and before copying output shards.
pub fn rs_encode(
    recovery_count: usize,
    shards: &RsShardsCollection,
    cancelled: Option<&AtomicBool>,
) -> Result<RsShardsCollection, CoreError> {
    if is_cancelled(cancelled) {
        return Err(CoreError::Cancelled);
    }

    if shards.shard_len == 0 {
        return Err(CoreError::InvalidShardSize(shards.shard_len));
    }

    let mut encoder =
        ReedSolomonEncoder::new(shards.length, recovery_count, usize::from(shards.shard_len))?;

    for i in 0..shards.length {
        if is_cancelled(cancelled) {
            return Err(CoreError::Cancelled);
        }
        let expected = i as u16;
        let got = shards.chunk_index_at(i);
        if got != expected {
            return Err(CoreError::OutOfOrderShard { expected, got });
        }
        encoder.add_original_shard(shards.chunk_at(i))?;
    }

    if is_cancelled(cancelled) {
        return Err(CoreError::Cancelled);
    }

    let result = encoder.encode()?;

    if is_cancelled(cancelled) {
        return Err(CoreError::Cancelled);
    }

    let mut data = Vec::with_capacity(recovery_count * usize::from(shards.shard_len));
    let mut indices = Vec::with_capacity(recovery_count);
    for (idx, chunk) in result.recovery_iter().enumerate() {
        indices.push((shards.length + idx) as u16);
        data.extend_from_slice(chunk);
    }

    Ok(RsShardsCollection {
        length: recovery_count,
        shard_len: shards.shard_len,
        data,
        indices: Some(indices),
    })
}

/// Decode missing original shards from any combination of original and recovery shards.
///
/// Cooperative cancellation is checked before start, while feeding shards,
/// before running the SIMD decoder, and before copying restored shards.
pub fn rs_decode(
    original_count: usize,
    recovery_count: usize,
    shards: &RsShardsCollection,
    cancelled: Option<&AtomicBool>,
) -> Result<RsShardsCollection, CoreError> {
    if is_cancelled(cancelled) {
        return Err(CoreError::Cancelled);
    }

    if shards.shard_len == 0 {
        return Err(CoreError::InvalidShardSize(shards.shard_len));
    }

    let mut decoder = ReedSolomonDecoder::new(
        original_count,
        recovery_count,
        usize::from(shards.shard_len),
    )?;

    for i in 0..shards.length {
        if is_cancelled(cancelled) {
            return Err(CoreError::Cancelled);
        }
        let idx = usize::from(shards.chunk_index_at(i));
        let data = shards.chunk_at(i);
        if idx < original_count {
            decoder.add_original_shard(idx, data)?;
        } else {
            decoder.add_recovery_shard(idx - original_count, data)?;
        }
    }

    if is_cancelled(cancelled) {
        return Err(CoreError::Cancelled);
    }

    let decoding_result = decoder.decode()?;

    if is_cancelled(cancelled) {
        return Err(CoreError::Cancelled);
    }

    let mut indices = Vec::new();
    let mut data = Vec::new();
    for (idx, shard) in decoding_result.restored_original_iter() {
        indices.push(idx as u16);
        data.extend_from_slice(shard);
    }

    Ok(RsShardsCollection {
        length: indices.len(),
        shard_len: shards.shard_len,
        indices: Some(indices),
        data,
    })
}
