use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use bandersnatch_core::{BatchCancelError, ffi};
use napi::bindgen_prelude::*;
use napi_derive::napi;

#[napi]
pub fn ring_commitment(keys: Buffer) -> Buffer {
    ffi::ring_commitment(keys.as_ref()).into()
}

#[napi]
pub fn derive_public_key(seed: Buffer) -> Buffer {
    ffi::derive_public_key(seed.as_ref()).into()
}

#[napi]
pub fn verify_header_seals(
    signer_key: Buffer,
    seal_data: Buffer,
    seal_payload: Buffer,
    unsealed_header: Buffer,
    entropy_data: Buffer,
    entropy_prefix: Buffer,
) -> Buffer {
    ffi::verify_header_seals(
        signer_key.as_ref(),
        seal_data.as_ref(),
        seal_payload.as_ref(),
        unsealed_header.as_ref(),
        entropy_data.as_ref(),
        entropy_prefix.as_ref(),
    )
    .into()
}

#[napi]
pub fn verify_seal(
    signer_key: Buffer,
    seal_data: Buffer,
    payload: Buffer,
    aux_data: Buffer,
) -> Buffer {
    ffi::verify_seal(
        signer_key.as_ref(),
        seal_data.as_ref(),
        payload.as_ref(),
        aux_data.as_ref(),
    )
    .into()
}

#[napi]
pub fn generate_seal(secret_seed: Buffer, input: Buffer, aux_data: Buffer) -> Buffer {
    ffi::generate_seal(secret_seed.as_ref(), input.as_ref(), aux_data.as_ref()).into()
}

#[napi]
pub fn vrf_output_hash(secret_seed: Buffer, input: Buffer) -> Buffer {
    ffi::vrf_output_hash(secret_seed.as_ref(), input.as_ref()).into()
}

#[napi]
pub fn generate_ring_vrf(
    ring_keys: Buffer,
    prover_key_index: u32,
    secret_seed: Buffer,
    vrf_input_data: Buffer,
) -> Buffer {
    ffi::generate_ring_vrf(
        ring_keys.as_ref(),
        prover_key_index,
        secret_seed.as_ref(),
        vrf_input_data.as_ref(),
    )
    .into()
}

#[napi]
pub fn batch_generate_ring_vrf(
    ring_keys: Buffer,
    prover_key_index: u32,
    secret_seed: Buffer,
    inputs_data: Buffer,
    vrf_input_data_len: u32,
) -> Buffer {
    ffi::batch_generate_ring_vrf(
        ring_keys.as_ref(),
        prover_key_index,
        secret_seed.as_ref(),
        inputs_data.as_ref(),
        vrf_input_data_len,
    )
    .into()
}

#[napi]
pub fn batch_generate_ring_vrf_for_validators(
    ring_keys: Buffer,
    prover_key_indices: Buffer,
    secret_seeds_data: Buffer,
    secret_seed_data_len: u32,
    inputs_data: Buffer,
    vrf_input_data_len: u32,
) -> Buffer {
    ffi::batch_generate_ring_vrf_for_validators(
        ring_keys.as_ref(),
        prover_key_indices.as_ref(),
        secret_seeds_data.as_ref(),
        secret_seed_data_len,
        inputs_data.as_ref(),
        vrf_input_data_len,
    )
    .into()
}

fn register_abort_flag(signal: &Option<AbortSignal>) -> Arc<AtomicBool> {
    let cancelled = Arc::new(AtomicBool::new(false));
    if let Some(sig) = signal {
        let flag = Arc::clone(&cancelled);
        sig.on_abort(move || {
            flag.store(true, Ordering::Release);
        });
    }
    cancelled
}

fn validate_max_threads(max_threads: Option<u32>) -> Result<Option<usize>> {
    match max_threads {
        Some(0) => Err(Error::new(
            Status::InvalidArg,
            "maxThreads must be a positive integer",
        )),
        Some(n) => Ok(Some(n as usize)),
        None => Ok(None),
    }
}

fn reject_task_error<T>(env: Env, err: Error) -> Result<T> {
    if err.status == Status::Cancelled {
        let mut js_err = env.create_error(Error::new(Status::Cancelled, "AbortError"))?;
        js_err.set_named_property("name", "AbortError")?;
        return Err(Error::from_unknown_without_coercion(js_err.to_unknown()));
    }
    Err(err)
}

pub struct BatchGenerateRingVrfForValidatorsTask {
    ring_keys: Vec<u8>,
    prover_key_indices: Vec<u8>,
    secret_seeds_data: Vec<u8>,
    secret_seed_data_len: u32,
    inputs_data: Vec<u8>,
    vrf_input_data_len: u32,
    max_threads: Option<u32>,
    cancelled: Arc<AtomicBool>,
}

impl Task for BatchGenerateRingVrfForValidatorsTask {
    type Output = Vec<u8>;
    type JsValue = Buffer;

    fn compute(&mut self) -> Result<Self::Output> {
        let max_threads = validate_max_threads(self.max_threads)?;

        ffi::batch_generate_ring_vrf_for_validators_parallel(
            &self.ring_keys,
            &self.prover_key_indices,
            &self.secret_seeds_data,
            self.secret_seed_data_len,
            &self.inputs_data,
            self.vrf_input_data_len,
            max_threads,
            Some(&self.cancelled),
        )
        .map_err(|BatchCancelError::Cancelled| Error::new(Status::Cancelled, "AbortError"))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output.into())
    }

    fn reject(&mut self, env: Env, err: Error) -> Result<Self::JsValue> {
        reject_task_error(env, err)
    }
}

#[allow(clippy::too_many_arguments)]
#[napi]
pub fn batch_generate_ring_vrf_for_validators_async(
    ring_keys: BufferSlice<'_>,
    prover_key_indices: BufferSlice<'_>,
    secret_seeds_data: BufferSlice<'_>,
    secret_seed_data_len: u32,
    inputs_data: BufferSlice<'_>,
    vrf_input_data_len: u32,
    max_threads: Option<u32>,
    signal: Option<AbortSignal>,
) -> AsyncTask<BatchGenerateRingVrfForValidatorsTask> {
    let cancelled = register_abort_flag(&signal);

    let task = BatchGenerateRingVrfForValidatorsTask {
        ring_keys: ring_keys.as_ref().to_vec(),
        prover_key_indices: prover_key_indices.as_ref().to_vec(),
        secret_seeds_data: secret_seeds_data.as_ref().to_vec(),
        secret_seed_data_len,
        inputs_data: inputs_data.as_ref().to_vec(),
        vrf_input_data_len,
        max_threads,
        cancelled,
    };

    AsyncTask::with_optional_signal(task, signal)
}

pub struct BatchVerifyTicketsTask {
    ring_size: u32,
    commitment: Vec<u8>,
    tickets_data: Vec<u8>,
    vrf_input_data_len: u32,
    max_threads: Option<u32>,
    cancelled: Arc<AtomicBool>,
}

impl Task for BatchVerifyTicketsTask {
    type Output = Vec<u8>;
    type JsValue = Buffer;

    fn compute(&mut self) -> Result<Self::Output> {
        let max_threads = validate_max_threads(self.max_threads)?;

        ffi::batch_verify_tickets_parallel(
            self.ring_size,
            &self.commitment,
            &self.tickets_data,
            self.vrf_input_data_len,
            max_threads,
            Some(&self.cancelled),
        )
        .map_err(|BatchCancelError::Cancelled| Error::new(Status::Cancelled, "AbortError"))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output.into())
    }

    fn reject(&mut self, env: Env, err: Error) -> Result<Self::JsValue> {
        reject_task_error(env, err)
    }
}

#[napi]
pub fn batch_verify_tickets_async(
    ring_size: u32,
    commitment: BufferSlice<'_>,
    tickets_data: BufferSlice<'_>,
    vrf_input_data_len: u32,
    max_threads: Option<u32>,
    signal: Option<AbortSignal>,
) -> AsyncTask<BatchVerifyTicketsTask> {
    let cancelled = register_abort_flag(&signal);

    let task = BatchVerifyTicketsTask {
        ring_size,
        commitment: commitment.as_ref().to_vec(),
        tickets_data: tickets_data.as_ref().to_vec(),
        vrf_input_data_len,
        max_threads,
        cancelled,
    };

    AsyncTask::with_optional_signal(task, signal)
}

#[napi]
pub fn batch_verify_tickets(
    ring_size: u32,
    commitment: Buffer,
    tickets_data: Buffer,
    vrf_input_data_len: u32,
) -> Buffer {
    ffi::batch_verify_tickets(
        ring_size,
        commitment.as_ref(),
        tickets_data.as_ref(),
        vrf_input_data_len,
    )
    .into()
}
