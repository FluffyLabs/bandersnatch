//! Bandersnatch VRF Core Library
//!
//! Pure Rust implementation of Bandersnatch VRF functionality without any
//! binding-specific code. This crate can be used by both WASM and native bindings.

use ark_vrf::ietf::Prover;
use ark_vrf::reexports::ark_serialize::{self, CanonicalDeserialize, CanonicalSerialize};
use ark_vrf::suites::bandersnatch;
use bandersnatch::{
    BandersnatchSha512Ell2, IetfProof, Input, Output, Public, RingProof, RingProofParams,
    RingProver, RingVerifier, Secret,
};

#[cfg(test)]
mod test;

/// Size of supported rings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingSize {
    /// Tiny ring for testing (6 members)
    Tiny,
    /// Full ring for production (1023 members)
    Full,
}

impl RingSize {
    /// Returns the number of members in the ring.
    pub fn size(&self) -> usize {
        match *self {
            RingSize::Tiny => 6,
            RingSize::Full => 1023,
        }
    }

    /// Create a RingSize from a numeric size.
    pub fn from_size(size: usize) -> Self {
        if size == Self::Full.size() {
            RingSize::Full
        } else {
            RingSize::Tiny
        }
    }
}

/// IETF VRF signature as described in section 2.2 of the Bandersnatch VRFs specification.
#[derive(CanonicalSerialize, CanonicalDeserialize)]
pub struct IetfVrfSignature {
    pub output: Output,
    pub proof: IetfProof,
}

/// Ring VRF signature as described in section 4.2 of the Bandersnatch VRFs specification.
#[derive(CanonicalSerialize, CanonicalDeserialize)]
pub struct RingVrfSignature {
    pub output: Output,
    /// Contains both the Pedersen proof and actual ring proof.
    pub proof: RingProof,
}

fn build_ring_proof_params_direct(size: usize) -> RingProofParams {
    use bandersnatch::PcsParams;
    let buf = include_bytes!("../../data/zcash-srs-2-11-uncompressed.bin");
    let pcs_params =
        PcsParams::deserialize_uncompressed_unchecked(&mut &buf[..]).expect("binary data invalid");
    RingProofParams::from_pcs_params(size, pcs_params).expect("invalid ring proof params")
}

#[cfg(feature = "parallel")]
pub(crate) fn build_ring_proof_params(size: usize) -> RingProofParams {
    // Run initialization on an isolated 1-thread Rayon pool via `spawn` + blocking
    // channel receive (not `install`). Calling `install` from a Rayon worker uses
    // `in_worker_cross`, which can steal another task waiting on the same `OnceLock`
    // and self-deadlock while parallel FFTs run inside `from_pcs_params`.
    let Ok(init_pool) = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .thread_name(|_| "bandersnatch-init".to_string())
        .panic_handler(|_| {})
        .build()
    else {
        return build_ring_proof_params_direct(size);
    };

    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    init_pool.spawn(move || {
        let _ = tx.send(build_ring_proof_params_direct(size));
    });
    rx.recv().expect("ring proof params init thread panicked")
}

#[cfg(not(feature = "parallel"))]
fn build_ring_proof_params(size: usize) -> RingProofParams {
    build_ring_proof_params_direct(size)
}

/// Get or initialize ring proof parameters for the given ring size.
pub fn ring_proof_params(ring_size: RingSize) -> &'static RingProofParams {
    use std::sync::OnceLock;
    static PARAMS_TINY: OnceLock<RingProofParams> = OnceLock::new();
    static PARAMS_FULL: OnceLock<RingProofParams> = OnceLock::new();

    match ring_size {
        RingSize::Tiny => PARAMS_TINY.get_or_init(|| build_ring_proof_params(ring_size.size())),
        RingSize::Full => PARAMS_FULL.get_or_init(|| build_ring_proof_params(ring_size.size())),
    }
}

/// Build a ring verifier from pre-initialized ring parameters and a commitment.
fn build_ring_verifier_with(
    ring_params: &RingProofParams,
    commitment: RingCommitment,
) -> RingVerifier {
    let verifier_key = ring_params.verifier_key_from_commitment(commitment);
    ring_params.verifier(verifier_key)
}

/// Build a ring verifier from a commitment for the given ring size.
///
/// The verifier key is reconstructed from the commitment and the constant
/// verifier key component of the SRS. Constructing the verifier clones the full
/// `PiopParams` (sized to the ring's domain), so callers verifying many
/// signatures against the same ring should build it once and reuse it.
fn build_ring_verifier(ring_size: RingSize, commitment: RingCommitment) -> RingVerifier {
    build_ring_verifier_with(ring_proof_params(ring_size), commitment)
}

/// Construct VRF Input Point from arbitrary data (section 1.2).
pub fn vrf_input_point(vrf_input_data: &[u8]) -> Result<Input, Error> {
    Input::new(vrf_input_data).ok_or(Error::InvalidPointData)
}

/// Error returned when an interruptible batch Ring VRF operation is cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchCancelError {
    /// Generation was cancelled via the caller's cancellation flag.
    Cancelled,
}

/// Errors that can occur during VRF operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Invalid point data provided.
    InvalidPointData,
    /// Invalid signature format.
    InvalidSignature,
    /// Signature verification failed.
    VerificationFailure,
}

/// Ring commitment type alias.
pub type RingCommitment = ark_vrf::ring::RingCommitment<BandersnatchSha512Ell2>;

/// Size of a public key in bytes.
pub const PUBLIC_KEY_SIZE: usize = 32;

/// Size of an IETF VRF signature in bytes.
pub const IETF_SIGNATURE_SIZE: usize = 96;

/// Size of a Ring VRF signature in bytes.
pub const RING_SIGNATURE_SIZE: usize = 784;

/// Deserialize a public key from bytes, returning the padding point on failure.
pub fn deserialize_public_key(chunk: &[u8]) -> Public {
    Public::deserialize_compressed_unchecked(chunk)
        .unwrap_or_else(|_| Public::from_affine(RingProofParams::padding_point()))
}

/// Extract VRF output hash from output.
pub fn copy_vrf_output_hash(output: Output) -> [u8; 32] {
    let mut vrf_output_hash = [0u8; 32];
    vrf_output_hash.copy_from_slice(&output.hash()[..32]);
    vrf_output_hash
}

/// Verifier for VRF signatures.
pub struct Verifier;

impl Verifier {
    /// Anonymous VRF signature verification.
    ///
    /// Used for tickets verification.
    ///
    /// On success returns the VRF output hash.
    pub fn ring_vrf_verify(
        ring_size: RingSize,
        commitment: RingCommitment,
        vrf_input_data: &[u8],
        aux_data: &[u8],
        signature: &[u8],
    ) -> Result<[u8; 32], Error> {
        let verifier = build_ring_verifier(ring_size, commitment);
        Self::ring_vrf_verify_with(&verifier, vrf_input_data, aux_data, signature)
    }

    /// Verify a single ring VRF signature against a pre-built verifier.
    ///
    /// Building the verifier clones the full `PiopParams` (sized to the ring's
    /// domain), so when verifying many signatures against the same ring the
    /// verifier should be built once via [`build_ring_verifier`] and reused
    /// here, rather than rebuilt per signature.
    fn ring_vrf_verify_with(
        verifier: &RingVerifier,
        vrf_input_data: &[u8],
        aux_data: &[u8],
        signature: &[u8],
    ) -> Result<[u8; 32], Error> {
        use ark_vrf::ring::Verifier as _;

        let signature = RingVrfSignature::deserialize_compressed_unchecked(signature)
            .map_err(|_| Error::InvalidSignature)?;

        let input = vrf_input_point(vrf_input_data)?;
        let output = signature.output;

        if Public::verify(input, output, aux_data, &signature.proof, verifier).is_err() {
            return Err(Error::VerificationFailure);
        }

        Ok(copy_vrf_output_hash(output))
    }

    /// Non-Anonymous VRF signature verification.
    ///
    /// Used for ticket claim verification during block import.
    ///
    /// On success returns the VRF output hash.
    pub fn ietf_vrf_verify(
        vrf_input_data: &[u8],
        aux_data: &[u8],
        signature: &[u8],
        signer_public_key: Public,
    ) -> Result<[u8; 32], Error> {
        use ark_vrf::ietf::Verifier as _;

        let signature = IetfVrfSignature::deserialize_compressed_unchecked(signature)
            .map_err(|_| Error::InvalidSignature)?;

        let input = vrf_input_point(vrf_input_data)?;
        let output = signature.output;

        if signer_public_key
            .verify(input, output, aux_data, &signature.proof)
            .is_err()
        {
            return Err(Error::VerificationFailure);
        }

        Ok(copy_vrf_output_hash(output))
    }
}

/// Generate ring commitment given a slice of public keys.
pub fn compute_ring_commitment(keys: &[Public], ring_size: RingSize) -> Result<Vec<u8>, Error> {
    let pts: Vec<_> = keys.iter().map(|pk| pk.0).collect();
    let verifier_key = ring_proof_params(ring_size).verifier_key(&pts);
    let commitment = verifier_key.commitment();
    let mut buf = Vec::new();
    commitment
        .serialize_compressed(&mut buf)
        .map_err(|_| Error::InvalidSignature)?;
    Ok(buf)
}

/// Derive a public key from a seed.
pub fn derive_public_key_from_seed(seed: &[u8]) -> Result<Vec<u8>, Error> {
    let secret = Secret::from_seed(seed);
    let mut buf = Vec::new();
    secret
        .public()
        .serialize_compressed(&mut buf)
        .map_err(|_| Error::InvalidSignature)?;
    Ok(buf)
}

/// Generate an IETF VRF seal (signature).
pub fn generate_ietf_seal(
    secret_seed: &[u8],
    input: &[u8],
    aux_data: &[u8],
) -> Result<Vec<u8>, Error> {
    let secret = Secret::from_seed(secret_seed);
    let input_point = Input::new(input).ok_or(Error::InvalidPointData)?;

    let output = secret.output(input_point);
    let proof = secret.prove(input_point, output, aux_data);

    let sig = IetfVrfSignature { output, proof };
    let mut result = Vec::new();
    sig.serialize_compressed(&mut result)
        .map_err(|_| Error::InvalidSignature)?;
    Ok(result)
}

/// Compute VRF output hash from a secret seed and input data.
pub fn compute_vrf_output_hash(secret_seed: &[u8], input: &[u8]) -> Result<[u8; 32], Error> {
    let secret = Secret::from_seed(secret_seed);
    let input_point = Input::new(input).ok_or(Error::InvalidPointData)?;
    let output = secret.output(input_point);
    Ok(copy_vrf_output_hash(output))
}

/// Verify both header seal and entropy source in a single call.
pub fn verify_header_seals_impl(
    signer_key: &[u8],
    seal_data: &[u8],
    seal_payload: &[u8],
    unsealed_header: &[u8],
    entropy_data: &[u8],
    entropy_prefix: &[u8],
) -> Result<([u8; 32], [u8; 32]), Error> {
    let public_key = deserialize_public_key(signer_key);

    let seal = Verifier::ietf_vrf_verify(seal_payload, unsealed_header, seal_data, public_key)?;

    let mut entropy_payload = Vec::with_capacity(entropy_prefix.len() + seal.len());
    entropy_payload.extend_from_slice(entropy_prefix);
    entropy_payload.extend_from_slice(&seal);

    let entropy = Verifier::ietf_vrf_verify(&entropy_payload, &[], entropy_data, public_key)?;

    Ok((seal, entropy))
}

/// Verify a seal and return the VRF output hash.
pub fn verify_seal_impl(
    signer_key: &[u8],
    seal_data: &[u8],
    payload: &[u8],
    aux_data: &[u8],
) -> Result<[u8; 32], Error> {
    let public_key = deserialize_public_key(signer_key);
    Verifier::ietf_vrf_verify(payload, aux_data, seal_data, public_key)
}

fn input_chunk_count(inputs_data: &[u8], vrf_input_data_len: usize) -> usize {
    if vrf_input_data_len == 0 {
        return 1;
    }
    inputs_data.len().div_ceil(vrf_input_data_len)
}

fn ring_vrf_error_results(count: usize, error: Error) -> Vec<Result<Vec<u8>, Error>> {
    vec![Err(error); count]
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
                .thread_name(move |idx| format!("bandersnatch-{threads}-{idx}"))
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

    /// Execute `f` on Rayon's shared global pool (`max_threads == None`), or inside
    /// a cached bounded sub-pool when `max_threads` is `Some(cap)`.
    ///
    /// Capped calls determine `target` from `std::thread::available_parallelism()` and
    /// run inside a dedicated sub-pool (including `target == 1`, so `ark-vrf/parallel`
    /// inner tasks stay confined to the cap) without initializing or reading the global
    /// Rayon pool on the normal path. If building the sub-pool fails, `f(false)` runs
    /// outer loops sequentially on the caller thread (note: inner `ark-vrf/parallel`
    /// calls may still fall back to Rayon's global pool on that rare error path).
    pub(crate) fn run_in_pool<R: Send>(
        max_threads: Option<usize>,
        f: impl FnOnce(bool) -> R + Send,
    ) -> R {
        if let Some(cap) = max_threads {
            let host_threads = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1);
            let target = cap.min(host_threads).max(1);
            return match get_or_create_pool(target) {
                Some(pool) => pool.install(|| f(true)),
                None => f(false),
            };
        }
        f(true)
    }
}

#[cfg(feature = "parallel")]
fn parse_vrf_inputs(inputs_data: &[u8], vrf_input_data_len: usize) -> Vec<Result<Input, Error>> {
    if vrf_input_data_len == 0 {
        return vec![Err(Error::InvalidPointData)];
    }

    inputs_data
        .chunks(vrf_input_data_len)
        .map(|vrf_input_data| {
            if vrf_input_data.len() < vrf_input_data_len {
                return Err(Error::InvalidPointData);
            }
            vrf_input_point(vrf_input_data)
        })
        .collect()
}

fn generate_ring_vrf_signatures_with_prover(
    secret: &Secret,
    prover: &RingProver,
    inputs_data: &[u8],
    vrf_input_data_len: usize,
) -> Vec<Result<Vec<u8>, Error>> {
    if vrf_input_data_len == 0 {
        return ring_vrf_error_results(1, Error::InvalidPointData);
    }

    inputs_data
        .chunks(vrf_input_data_len)
        .map(|vrf_input_data| {
            if vrf_input_data.len() < vrf_input_data_len {
                return Err(Error::InvalidPointData);
            }

            let input = vrf_input_point(vrf_input_data)?;
            let output = secret.output(input);

            let proof = ark_vrf::ring::Prover::prove(secret, input, output, &[], prover);

            let sig = RingVrfSignature { output, proof };
            let mut signature = Vec::new();
            sig.serialize_compressed(&mut signature)
                .map_err(|_| Error::InvalidSignature)?;
            Ok(signature)
        })
        .collect()
}

/// Generate one anonymous ring VRF signature for a concrete input.
///
/// Callers that model ticket attempts in the input bytes can use this to
/// generate an exact attempt, instead of generating the whole `0..X` range.
pub fn generate_ring_vrf_impl(
    ring_keys: &[Public],
    prover_key_index: usize,
    secret_seed: &[u8],
    vrf_input_data: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut results = batch_generate_ring_vrf_impl(
        ring_keys,
        prover_key_index,
        secret_seed,
        vrf_input_data,
        vrf_input_data.len(),
    );

    results.pop().unwrap_or(Err(Error::InvalidPointData))
}

/// Batch generate anonymous ring VRF signatures.
pub fn batch_generate_ring_vrf_impl(
    ring_keys: &[Public],
    prover_key_index: usize,
    secret_seed: &[u8],
    inputs_data: &[u8],
    vrf_input_data_len: usize,
) -> Vec<Result<Vec<u8>, Error>> {
    let ring_size = RingSize::from_size(ring_keys.len());
    let secret = Secret::from_seed(secret_seed);
    let ring_params = ring_proof_params(ring_size);
    let pts: Vec<_> = ring_keys.iter().map(|pk| pk.0).collect();
    let num_inputs = input_chunk_count(inputs_data, vrf_input_data_len);

    if prover_key_index >= ring_keys.len() {
        return ring_vrf_error_results(num_inputs, Error::InvalidSignature);
    }

    let prover_key = ring_params.prover_key(&pts);
    let prover = ring_params.prover(prover_key, prover_key_index);

    generate_ring_vrf_signatures_with_prover(&secret, &prover, inputs_data, vrf_input_data_len)
}

/// Batch generate anonymous ring VRF signatures for multiple validators.
///
/// Results are returned validator-major, then input-major:
/// `validator_0/input_0`, `validator_0/input_1`, ..., `validator_1/input_0`, ...
///
/// This reuses the ring prover key across validators and reuses each validator's
/// prover across all inputs, so it avoids the setup churn of calling
/// [`batch_generate_ring_vrf_impl`] once per validator.
pub fn batch_generate_ring_vrf_for_validators_impl(
    ring_keys: &[Public],
    prover_key_indices: &[usize],
    secret_seeds: &[&[u8]],
    inputs_data: &[u8],
    vrf_input_data_len: usize,
) -> Result<Vec<Result<Vec<u8>, Error>>, Error> {
    if prover_key_indices.len() != secret_seeds.len() {
        return Err(Error::InvalidSignature);
    }

    if prover_key_indices.is_empty() {
        return Ok(Vec::new());
    }

    let num_inputs = input_chunk_count(inputs_data, vrf_input_data_len);
    if ring_keys.is_empty() {
        return Ok(ring_vrf_error_results(
            prover_key_indices.len() * num_inputs,
            Error::InvalidSignature,
        ));
    }

    let ring_size = RingSize::from_size(ring_keys.len());
    let ring_params = ring_proof_params(ring_size);
    let pts: Vec<_> = ring_keys.iter().map(|pk| pk.0).collect();
    let prover_key = ring_params.prover_key(&pts);

    let mut results = Vec::with_capacity(prover_key_indices.len() * num_inputs);
    for (&prover_key_index, secret_seed) in prover_key_indices.iter().zip(secret_seeds.iter()) {
        if prover_key_index >= ring_keys.len() {
            results.extend(ring_vrf_error_results(num_inputs, Error::InvalidSignature));
            continue;
        }

        let secret = Secret::from_seed(secret_seed);
        let prover = ring_params.prover(prover_key.clone(), prover_key_index);
        results.extend(generate_ring_vrf_signatures_with_prover(
            &secret,
            &prover,
            inputs_data,
            vrf_input_data_len,
        ));
    }

    Ok(results)
}

/// Batch verify multiple tickets against a single ring.
///
/// All tickets are aggregated into a single `ark_vrf::ring::BatchVerifier` and
/// checked with one amortized pairing + MSM, instead of one pairing per ticket.
/// Batch verification is inherently all-or-nothing: it yields a single pass/fail
/// for the whole batch and cannot attribute a failure to a specific ticket.
///
/// On success the per-ticket VRF output hashes (entropy) are returned in input
/// order. The call fails as a whole if the commitment or any signature is
/// malformed, any VRF input point is invalid, or the batch check does not pass.
pub fn batch_verify_tickets_impl(
    ring_size: RingSize,
    commitment_bytes: &[u8],
    tickets_data: &[u8],
    vrf_input_data_len: usize,
) -> Result<Vec<[u8; 32]>, Error> {
    use ark_vrf::ring::BatchVerifier;

    let commitment = RingCommitment::deserialize_compressed_unchecked(commitment_bytes)
        .map_err(|_| Error::InvalidSignature)?;

    // Build the ring verifier once for the whole batch. Construction clones the
    // full `PiopParams` (sized to the ring's domain, ~2048 for the full ring),
    // so building it per ticket would cause O(ring_size) allocation churn that
    // scales with the validator set and could exhaust memory on a full ring.
    let verifier = build_ring_verifier(ring_size, commitment);
    let mut batch = BatchVerifier::new(verifier);

    let chunk_size = vrf_input_data_len + RING_SIGNATURE_SIZE;
    let mut entropy = Vec::with_capacity(tickets_data.len() / chunk_size.max(1));

    for chunk in tickets_data.chunks(chunk_size) {
        if chunk.len() < chunk_size {
            return Err(Error::InvalidSignature);
        }

        let signature_bytes = &chunk[0..RING_SIGNATURE_SIZE];
        let vrf_input_data = &chunk[RING_SIGNATURE_SIZE..];

        let signature = RingVrfSignature::deserialize_compressed_unchecked(signature_bytes)
            .map_err(|_| Error::InvalidSignature)?;
        let input = vrf_input_point(vrf_input_data)?;
        let output = signature.output;

        // The output hash is only trustworthy once the batch verifies; we record
        // it here and return it only after `batch.verify()` succeeds below.
        entropy.push(copy_vrf_output_hash(output));
        batch.push(input, output, &[], &signature.proof);
    }

    batch.verify().map_err(|_| Error::VerificationFailure)?;

    Ok(entropy)
}

pub mod ffi {
    //! FFI-ready functions that return `Vec<u8>` with status byte prefix.
    //! These are used by both WASM and native bindings.

    use super::*;

    const RESULT_OK: u8 = 0;
    const RESULT_ERR: u8 = 1;
    #[cfg(feature = "parallel")]
    const RING_VRF_RECORD_SIZE: usize = 1 + RING_SIGNATURE_SIZE;

    pub fn ring_commitment(keys: &[u8]) -> Vec<u8> {
        let ring_size = if keys.len() / PUBLIC_KEY_SIZE == RingSize::Full.size() {
            RingSize::Full
        } else {
            RingSize::Tiny
        };

        let public_keys: Vec<_> = keys
            .chunks(PUBLIC_KEY_SIZE)
            .map(deserialize_public_key)
            .collect();

        match compute_ring_commitment(&public_keys, ring_size) {
            Ok(commitment) => {
                let mut result = vec![RESULT_OK];
                result.extend(commitment);
                result
            }
            Err(_) => vec![RESULT_ERR],
        }
    }

    pub fn derive_public_key(seed: &[u8]) -> Vec<u8> {
        match derive_public_key_from_seed(seed) {
            Ok(key) => {
                let mut result = vec![RESULT_OK];
                result.extend(key);
                result
            }
            Err(_) => vec![RESULT_ERR],
        }
    }

    pub fn verify_header_seals(
        signer_key: &[u8],
        seal_data: &[u8],
        seal_payload: &[u8],
        unsealed_header: &[u8],
        entropy_data: &[u8],
        entropy_prefix: &[u8],
    ) -> Vec<u8> {
        match verify_header_seals_impl(
            signer_key,
            seal_data,
            seal_payload,
            unsealed_header,
            entropy_data,
            entropy_prefix,
        ) {
            Ok((seal, entropy)) => {
                let mut result = Vec::with_capacity(1 + 32 + 32);
                result.push(RESULT_OK);
                result.extend_from_slice(&seal);
                result.extend_from_slice(&entropy);
                result
            }
            Err(_) => {
                let mut result = vec![RESULT_ERR];
                result.extend([0u8; 64]);
                result
            }
        }
    }

    pub fn verify_seal(
        signer_key: &[u8],
        seal_data: &[u8],
        payload: &[u8],
        aux_data: &[u8],
    ) -> Vec<u8> {
        match verify_seal_impl(signer_key, seal_data, payload, aux_data) {
            Ok(entropy) => {
                let mut result = vec![RESULT_OK];
                result.extend(entropy);
                result
            }
            Err(_) => {
                let mut result = vec![RESULT_ERR];
                result.extend([0u8; 32]);
                result
            }
        }
    }

    pub fn generate_seal(secret_seed: &[u8], input: &[u8], aux_data: &[u8]) -> Vec<u8> {
        match generate_ietf_seal(secret_seed, input, aux_data) {
            Ok(seal) => {
                let mut result = vec![RESULT_OK];
                result.extend(seal);
                result
            }
            Err(_) => vec![RESULT_ERR],
        }
    }

    pub fn vrf_output_hash(secret_seed: &[u8], input: &[u8]) -> Vec<u8> {
        match compute_vrf_output_hash(secret_seed, input) {
            Ok(hash) => {
                let mut result = vec![RESULT_OK];
                result.extend_from_slice(&hash);
                result
            }
            Err(_) => vec![RESULT_ERR],
        }
    }

    fn encode_ring_vrf_generation_results(results: Vec<Result<Vec<u8>, Error>>) -> Vec<u8> {
        results.into_iter().fold(Vec::new(), |mut acc, result| {
            match result {
                Ok(signature) => {
                    acc.push(RESULT_OK);
                    acc.extend_from_slice(&signature);
                }
                Err(_) => {
                    acc.push(RESULT_ERR);
                    acc.extend([0u8; RING_SIGNATURE_SIZE]);
                }
            }
            acc
        })
    }

    fn decode_prover_key_indices(prover_key_indices: &[u8]) -> Result<Vec<usize>, Error> {
        if !prover_key_indices.len().is_multiple_of(4) {
            return Err(Error::InvalidSignature);
        }

        Ok(prover_key_indices
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&chunk| u32::from_le_bytes(chunk) as usize)
            .collect())
    }

    struct DecodedValidatorBatch<'a> {
        prover_key_indices: Vec<usize>,
        secret_seeds: Vec<&'a [u8]>,
    }

    fn decode_validator_batch<'a>(
        prover_key_indices: &[u8],
        secret_seeds_data: &'a [u8],
        secret_seed_data_len: u32,
    ) -> Result<DecodedValidatorBatch<'a>, Error> {
        let secret_seed_data_len = secret_seed_data_len as usize;
        if secret_seed_data_len == 0
            || !secret_seeds_data.len().is_multiple_of(secret_seed_data_len)
        {
            return Err(Error::InvalidSignature);
        }

        let prover_key_indices = decode_prover_key_indices(prover_key_indices)?;
        let secret_seeds: Vec<_> = secret_seeds_data.chunks(secret_seed_data_len).collect();
        if prover_key_indices.len() != secret_seeds.len() {
            return Err(Error::InvalidSignature);
        }

        Ok(DecodedValidatorBatch {
            prover_key_indices,
            secret_seeds,
        })
    }

    pub fn generate_ring_vrf(
        ring_keys: &[u8],
        prover_key_index: u32,
        secret_seed: &[u8],
        vrf_input_data: &[u8],
    ) -> Vec<u8> {
        let public_keys: Vec<_> = ring_keys
            .chunks(PUBLIC_KEY_SIZE)
            .map(deserialize_public_key)
            .collect();

        let result = generate_ring_vrf_impl(
            &public_keys,
            prover_key_index as usize,
            secret_seed,
            vrf_input_data,
        );

        encode_ring_vrf_generation_results(vec![result])
    }

    pub fn batch_generate_ring_vrf(
        ring_keys: &[u8],
        prover_key_index: u32,
        secret_seed: &[u8],
        inputs_data: &[u8],
        vrf_input_data_len: u32,
    ) -> Vec<u8> {
        let public_keys: Vec<_> = ring_keys
            .chunks(PUBLIC_KEY_SIZE)
            .map(deserialize_public_key)
            .collect();

        let results = batch_generate_ring_vrf_impl(
            &public_keys,
            prover_key_index as usize,
            secret_seed,
            inputs_data,
            vrf_input_data_len as usize,
        );

        encode_ring_vrf_generation_results(results)
    }

    pub fn batch_generate_ring_vrf_for_validators(
        ring_keys: &[u8],
        prover_key_indices: &[u8],
        secret_seeds_data: &[u8],
        secret_seed_data_len: u32,
        inputs_data: &[u8],
        vrf_input_data_len: u32,
    ) -> Vec<u8> {
        let DecodedValidatorBatch {
            prover_key_indices,
            secret_seeds,
        } = match decode_validator_batch(
            prover_key_indices,
            secret_seeds_data,
            secret_seed_data_len,
        ) {
            Ok(batch) => batch,
            Err(_) => return vec![RESULT_ERR],
        };

        let public_keys: Vec<_> = ring_keys
            .chunks(PUBLIC_KEY_SIZE)
            .map(deserialize_public_key)
            .collect();

        let results = match batch_generate_ring_vrf_for_validators_impl(
            &public_keys,
            &prover_key_indices,
            &secret_seeds,
            inputs_data,
            vrf_input_data_len as usize,
        ) {
            Ok(results) => results,
            Err(_) => return vec![RESULT_ERR],
        };

        encode_ring_vrf_generation_results(results)
    }

    #[cfg(feature = "parallel")]
    fn fill_ring_vrf_error_records(buf: &mut [u8]) {
        for record in buf.as_chunks_mut::<RING_VRF_RECORD_SIZE>().0 {
            record[0] = RESULT_ERR;
            record[1..].fill(0);
        }
    }

    #[cfg(feature = "parallel")]
    fn write_ring_vrf_record(
        secret: &Secret,
        prover: &RingProver,
        input: Result<Input, Error>,
        out: &mut [u8; RING_VRF_RECORD_SIZE],
    ) {
        let Ok(input) = input else {
            out[0] = RESULT_ERR;
            out[1..].fill(0);
            return;
        };

        let output = secret.output(input);
        let proof = ark_vrf::ring::Prover::prove(secret, input, output, &[], prover);
        let sig = RingVrfSignature { output, proof };
        let mut cursor = &mut out[1..];
        if sig.serialize_compressed(&mut cursor).is_ok() && cursor.is_empty() {
            out[0] = RESULT_OK;
        } else {
            out[0] = RESULT_ERR;
            out[1..].fill(0);
        }
    }

    #[cfg(feature = "parallel")]
    #[allow(clippy::too_many_arguments)]
    fn write_validator_records(
        ring_params: &RingProofParams,
        prover_key: &ark_vrf::ring::RingProverKey<BandersnatchSha512Ell2>,
        valid_limit: usize,
        prover_key_index: usize,
        secret_seed: &[u8],
        parsed_inputs: &[Result<Input, Error>],
        validator_out: &mut [u8],
        is_cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<(), BatchCancelError> {
        if is_cancelled() {
            return Err(BatchCancelError::Cancelled);
        }

        if prover_key_index >= valid_limit {
            fill_ring_vrf_error_records(validator_out);
            return Ok(());
        }

        let secret = Secret::from_seed(secret_seed);
        let prover = ring_params.prover(prover_key.clone(), prover_key_index);
        for (&input, record_out) in parsed_inputs
            .iter()
            .zip(validator_out.as_chunks_mut::<RING_VRF_RECORD_SIZE>().0)
        {
            if is_cancelled() {
                return Err(BatchCancelError::Cancelled);
            }
            write_ring_vrf_record(&secret, &prover, input, record_out);
        }

        Ok(())
    }

    /// Parallel, cancellable multi-validator batch ring VRF generation.
    ///
    /// Runs on Rayon's shared global thread pool (or a cached bounded sub-pool
    /// when `max_threads` is smaller than the global pool), enabling both
    /// `prover_key` / intra-proof parallelism from `ark-vrf/parallel` and outer
    /// parallelism across validators or `(validator, input)` pairs.
    ///
    /// Produces the exact same wire format as [`batch_generate_ring_vrf_for_validators`]:
    /// validator-major, then input-major records of `status || signature (784 bytes)`.
    /// Invalid metadata returns `Ok(vec![RESULT_ERR])`; cancellation returns
    /// `Err(BatchCancelError::Cancelled)` without exposing partial output.
    #[cfg(feature = "parallel")]
    #[allow(clippy::too_many_arguments)]
    pub fn batch_generate_ring_vrf_for_validators_parallel(
        ring_keys: &[u8],
        prover_key_indices: &[u8],
        secret_seeds_data: &[u8],
        secret_seed_data_len: u32,
        inputs_data: &[u8],
        vrf_input_data_len: u32,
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

        let DecodedValidatorBatch {
            prover_key_indices,
            secret_seeds,
        } = match decode_validator_batch(
            prover_key_indices,
            secret_seeds_data,
            secret_seed_data_len,
        ) {
            Ok(batch) => batch,
            Err(_) => return Ok(vec![RESULT_ERR]),
        };

        let num_validators = prover_key_indices.len();
        if num_validators == 0 {
            return Ok(Vec::new());
        }

        let parsed_inputs = parse_vrf_inputs(inputs_data, vrf_input_data_len as usize);
        let num_inputs = parsed_inputs.len();
        if num_inputs == 0 {
            return Ok(Vec::new());
        }

        let Some(total_records) = num_validators.checked_mul(num_inputs) else {
            return Ok(vec![RESULT_ERR]);
        };
        let Some(total_bytes) = total_records.checked_mul(RING_VRF_RECORD_SIZE) else {
            return Ok(vec![RESULT_ERR]);
        };
        let mut output = vec![0u8; total_bytes];

        let public_keys: Vec<_> = ring_keys
            .chunks(PUBLIC_KEY_SIZE)
            .map(deserialize_public_key)
            .collect();

        if public_keys.is_empty()
            || prover_key_indices
                .iter()
                .all(|&idx| idx >= public_keys.len())
            || parsed_inputs.iter().all(Result::is_err)
        {
            fill_ring_vrf_error_records(&mut output);
            return Ok(output);
        }

        if is_cancelled() {
            return Err(BatchCancelError::Cancelled);
        }

        let ring_size = RingSize::from_size(public_keys.len());
        let ring_params = ring_proof_params(ring_size);
        let valid_limit = public_keys.len().min(ring_params.max_ring_size());
        if prover_key_indices.iter().all(|&idx| idx >= valid_limit) {
            fill_ring_vrf_error_records(&mut output);
            return Ok(output);
        }

        if is_cancelled() {
            return Err(BatchCancelError::Cancelled);
        }

        crate::pool::run_in_pool(
            max_threads,
            |use_parallel| -> Result<Vec<u8>, BatchCancelError> {
                let pts: Vec<_> = public_keys.iter().map(|pk| pk.0).collect();
                let prover_key = ring_params.prover_key(&pts);

                if is_cancelled() {
                    return Err(BatchCancelError::Cancelled);
                }

                let pool_threads = if use_parallel {
                    rayon::current_num_threads()
                } else {
                    1
                };
                let worker_count = pool_threads.min(total_records).max(1);

                if worker_count == 1 {
                    for ((&prover_key_index, &secret_seed), validator_out) in prover_key_indices
                        .iter()
                        .zip(secret_seeds.iter())
                        .zip(output.chunks_exact_mut(num_inputs * RING_VRF_RECORD_SIZE))
                    {
                        write_validator_records(
                            ring_params,
                            &prover_key,
                            valid_limit,
                            prover_key_index,
                            secret_seed,
                            &parsed_inputs,
                            validator_out,
                            &is_cancelled,
                        )?;
                    }
                } else if num_validators >= worker_count || num_inputs == 1 {
                    prover_key_indices
                        .par_iter()
                        .zip(secret_seeds.par_iter())
                        .zip(output.par_chunks_exact_mut(num_inputs * RING_VRF_RECORD_SIZE))
                        .try_for_each(|((&prover_key_index, &secret_seed), validator_out)| {
                            write_validator_records(
                                ring_params,
                                &prover_key,
                                valid_limit,
                                prover_key_index,
                                secret_seed,
                                &parsed_inputs,
                                validator_out,
                                &is_cancelled,
                            )
                        })?;
                } else {
                    let provers = prover_key_indices
                    .par_iter()
                    .zip(secret_seeds.par_iter())
                    .map(
                        |(&prover_key_index, &secret_seed)| -> Result<Option<(Secret, RingProver)>, BatchCancelError> {
                            if is_cancelled() {
                                return Err(BatchCancelError::Cancelled);
                            }
                            if prover_key_index >= valid_limit {
                                Ok(None)
                            } else {
                                let secret = Secret::from_seed(secret_seed);
                                let prover =
                                    ring_params.prover(prover_key.clone(), prover_key_index);
                                Ok(Some((secret, prover)))
                            }
                        },
                    )
                    .collect::<Result<Vec<_>, _>>()?;

                    output
                        .as_chunks_mut::<RING_VRF_RECORD_SIZE>()
                        .0
                        .par_iter_mut()
                        .enumerate()
                        .try_for_each(
                            |(record_index, record_out)| -> Result<(), BatchCancelError> {
                                if is_cancelled() {
                                    return Err(BatchCancelError::Cancelled);
                                }

                                let validator_idx = record_index / num_inputs;
                                let input_idx = record_index % num_inputs;
                                match &provers[validator_idx] {
                                    Some((secret, prover)) => {
                                        write_ring_vrf_record(
                                            secret,
                                            prover,
                                            parsed_inputs[input_idx],
                                            record_out,
                                        );
                                    }
                                    None => {
                                        record_out[0] = RESULT_ERR;
                                        record_out[1..].fill(0);
                                    }
                                }
                                Ok(())
                            },
                        )?;
                }

                if is_cancelled() {
                    return Err(BatchCancelError::Cancelled);
                }

                Ok(output)
            },
        )
    }

    /// Batch verify tickets and encode the result.
    ///
    /// Batch verification is all-or-nothing, so the response is a single status
    /// byte followed by one 32-byte VRF output hash (entropy) per ticket:
    ///
    /// - `[RESULT_OK, entropy_0 (32B), entropy_1 (32B), ...]` when every ticket
    ///   verifies.
    /// - `[RESULT_ERR, 0u8; num_tickets * 32]` when the batch fails for any
    ///   reason; the entropy region is zero-filled and must be ignored.
    ///
    /// `num_tickets` is derived from the input the same way the caller computes
    /// it (`tickets_data.len() / (vrf_input_data_len + RING_SIGNATURE_SIZE)`),
    /// so the response length is identical on success and failure.
    pub fn batch_verify_tickets(
        ring_size: u32,
        commitment: &[u8],
        tickets_data: &[u8],
        vrf_input_data_len: u32,
    ) -> Vec<u8> {
        let ring_size = RingSize::from_size(ring_size as usize);
        let chunk_size = vrf_input_data_len as usize + RING_SIGNATURE_SIZE;
        let num_tickets = tickets_data.len() / chunk_size;

        match batch_verify_tickets_impl(
            ring_size,
            commitment,
            tickets_data,
            vrf_input_data_len as usize,
        ) {
            Ok(entropies) => {
                let mut result = Vec::with_capacity(1 + entropies.len() * 32);
                result.push(RESULT_OK);
                for entropy in entropies {
                    result.extend_from_slice(&entropy);
                }
                result
            }
            Err(_) => {
                let mut result = vec![RESULT_ERR];
                result.resize(1 + num_tickets * 32, 0);
                result
            }
        }
    }

    /// Parallel, cancellable batch ticket verification.
    ///
    /// Runs inside Rayon's shared global thread pool (or a cached bounded
    /// sub-pool when `max_threads` is smaller than the global pool). Tickets
    /// are prepared in bounded windows using `BatchVerifier::prepare` in
    /// parallel, accumulated sequentially, and finalized with `batch.verify()`
    /// (parallel MSMs via `ark-vrf/parallel`).
    ///
    /// Preserves the exact wire format of [`batch_verify_tickets`]:
    /// `[RESULT_OK, entropy_0 (32B), ...]` on success and
    /// `[RESULT_ERR, 0u8; num_tickets * 32]` on failure. Cancellation returns
    /// `Err(BatchCancelError::Cancelled)`.
    #[cfg(feature = "parallel")]
    pub fn batch_verify_tickets_parallel(
        ring_size: u32,
        commitment: &[u8],
        tickets_data: &[u8],
        vrf_input_data_len: u32,
        max_threads: Option<usize>,
        cancelled: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<u8>, BatchCancelError> {
        use ark_vrf::ring::BatchVerifier;
        use rayon::prelude::*;
        use std::sync::atomic::Ordering;

        const VERIFY_PREPARE_WINDOW: usize = 64;

        enum VerifyPrepError {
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

        let Some(chunk_size) = (vrf_input_data_len as usize).checked_add(RING_SIGNATURE_SIZE)
        else {
            return Ok(vec![RESULT_ERR]);
        };
        let num_tickets = tickets_data.len() / chunk_size;
        let err_response = || {
            let mut result = vec![RESULT_ERR];
            result.resize(1 + num_tickets * 32, 0);
            result
        };

        if !tickets_data.len().is_multiple_of(chunk_size) {
            return Ok(err_response());
        }

        let Ok(commitment) = RingCommitment::deserialize_compressed_unchecked(commitment) else {
            return Ok(err_response());
        };

        let ring_size = RingSize::from_size(ring_size as usize);
        let ring_params = ring_proof_params(ring_size);

        if is_cancelled() {
            return Err(BatchCancelError::Cancelled);
        }

        crate::pool::run_in_pool(
            max_threads,
            |use_parallel| -> Result<Vec<u8>, BatchCancelError> {
                if is_cancelled() {
                    return Err(BatchCancelError::Cancelled);
                }

                let verifier = build_ring_verifier_with(ring_params, commitment);
                let mut batch = BatchVerifier::new(verifier);
                let mut result = Vec::with_capacity(1 + num_tickets * 32);
                result.push(RESULT_OK);

                for window in tickets_data.chunks(chunk_size.saturating_mul(VERIFY_PREPARE_WINDOW))
                {
                    if is_cancelled() {
                        return Err(BatchCancelError::Cancelled);
                    }

                    let prepare_chunk = |chunk: &[u8]| {
                        if is_cancelled() {
                            return Err(VerifyPrepError::Cancelled);
                        }

                        let signature_bytes = &chunk[0..RING_SIGNATURE_SIZE];
                        let vrf_input_data = &chunk[RING_SIGNATURE_SIZE..];
                        let signature =
                            RingVrfSignature::deserialize_compressed_unchecked(signature_bytes)
                                .map_err(|_| VerifyPrepError::Invalid)?;
                        let input = vrf_input_point(vrf_input_data)
                            .map_err(|_| VerifyPrepError::Invalid)?;
                        let output = signature.output;
                        let entropy = copy_vrf_output_hash(output);
                        let item = batch.prepare(input, output, &[], &signature.proof);
                        Ok((entropy, item))
                    };

                    let prepared = if use_parallel {
                        window
                            .par_chunks_exact(chunk_size)
                            .map(prepare_chunk)
                            .collect::<Result<Vec<_>, VerifyPrepError>>()
                    } else {
                        window
                            .chunks_exact(chunk_size)
                            .map(prepare_chunk)
                            .collect::<Result<Vec<_>, VerifyPrepError>>()
                    };

                    match prepared {
                        Err(VerifyPrepError::Cancelled) => return Err(BatchCancelError::Cancelled),
                        Err(VerifyPrepError::Invalid) => {
                            if is_cancelled() {
                                return Err(BatchCancelError::Cancelled);
                            }
                            return Ok(err_response());
                        }
                        Ok(items) => {
                            for (entropy, item) in items {
                                if is_cancelled() {
                                    return Err(BatchCancelError::Cancelled);
                                }
                                result.extend_from_slice(&entropy);
                                batch.push_prepared(item);
                            }
                        }
                    }
                }

                if is_cancelled() {
                    return Err(BatchCancelError::Cancelled);
                }

                let verified = batch.verify();
                if is_cancelled() {
                    return Err(BatchCancelError::Cancelled);
                }

                match verified {
                    Ok(()) => Ok(result),
                    Err(_) => Ok(err_response()),
                }
            },
        )
    }
}
