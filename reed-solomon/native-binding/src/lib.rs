use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use napi::bindgen_prelude::*;
use napi_derive::napi;
use reed_solomon_core::{
    CoreError, RsShardsCollection, decode_indices_le, encode_indices_le, rs_decode, rs_encode,
};

#[napi(object)]
pub struct NativeShardsResult {
    pub shard_len: u16,
    pub data: Buffer,
    pub indices: Buffer,
}

fn map_core_error(err: CoreError) -> Error {
    match err {
        CoreError::Cancelled => Error::new(Status::Cancelled, "AbortError"),
        other => Error::new(Status::GenericFailure, other.to_string()),
    }
}

fn to_native_result(res: RsShardsCollection) -> NativeShardsResult {
    let indices_bytes = res
        .indices
        .as_deref()
        .map(encode_indices_le)
        .unwrap_or_default();
    NativeShardsResult {
        shard_len: res.shard_len,
        data: res.data.into(),
        indices: indices_bytes.into(),
    }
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

fn reject_task_error<T>(env: Env, err: Error) -> Result<T> {
    if err.status == Status::Cancelled {
        let mut js_err = env.create_error(Error::new(Status::Cancelled, "AbortError"))?;
        js_err.set_named_property("name", "AbortError")?;
        return Err(Error::from_unknown_without_coercion(js_err.to_unknown()));
    }
    Err(err)
}

#[napi]
pub fn encode(
    recovery_count: u16,
    shard_len: u16,
    data: Buffer,
    indices: Option<Buffer>,
) -> Result<NativeShardsResult> {
    let decoded_indices = indices
        .as_deref()
        .map(decode_indices_le)
        .transpose()
        .map_err(map_core_error)?;
    let shards = RsShardsCollection::try_new(shard_len, data.as_ref().to_vec(), decoded_indices)
        .map_err(map_core_error)?;
    let result = rs_encode(usize::from(recovery_count), &shards, None).map_err(map_core_error)?;
    Ok(to_native_result(result))
}

#[napi]
pub fn decode(
    original_count: u16,
    recovery_count: u16,
    shard_len: u16,
    data: Buffer,
    indices: Option<Buffer>,
) -> Result<NativeShardsResult> {
    let decoded_indices = indices
        .as_deref()
        .map(decode_indices_le)
        .transpose()
        .map_err(map_core_error)?;
    let shards = RsShardsCollection::try_new(shard_len, data.as_ref().to_vec(), decoded_indices)
        .map_err(map_core_error)?;
    let result = rs_decode(
        usize::from(original_count),
        usize::from(recovery_count),
        &shards,
        None,
    )
    .map_err(map_core_error)?;
    Ok(to_native_result(result))
}

pub struct EncodeTask {
    recovery_count: u16,
    shard_len: u16,
    data: Vec<u8>,
    indices: Option<Vec<u8>>,
    cancelled: Arc<AtomicBool>,
}

impl Task for EncodeTask {
    type Output = RsShardsCollection;
    type JsValue = NativeShardsResult;

    fn compute(&mut self) -> Result<Self::Output> {
        let decoded_indices = self
            .indices
            .as_deref()
            .map(decode_indices_le)
            .transpose()
            .map_err(map_core_error)?;
        let shards = RsShardsCollection::try_new(
            self.shard_len,
            std::mem::take(&mut self.data),
            decoded_indices,
        )
        .map_err(map_core_error)?;
        rs_encode(
            usize::from(self.recovery_count),
            &shards,
            Some(&self.cancelled),
        )
        .map_err(map_core_error)
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(to_native_result(output))
    }

    fn reject(&mut self, env: Env, err: Error) -> Result<Self::JsValue> {
        reject_task_error(env, err)
    }
}

#[napi]
pub fn encode_async(
    recovery_count: u16,
    shard_len: u16,
    data: BufferSlice<'_>,
    indices: Option<BufferSlice<'_>>,
    signal: Option<AbortSignal>,
) -> AsyncTask<EncodeTask> {
    let cancelled = register_abort_flag(&signal);

    let task = EncodeTask {
        recovery_count,
        shard_len,
        data: data.as_ref().to_vec(),
        indices: indices.map(|buf| buf.as_ref().to_vec()),
        cancelled,
    };

    AsyncTask::with_optional_signal(task, signal)
}

pub struct DecodeTask {
    original_count: u16,
    recovery_count: u16,
    shard_len: u16,
    data: Vec<u8>,
    indices: Option<Vec<u8>>,
    cancelled: Arc<AtomicBool>,
}

impl Task for DecodeTask {
    type Output = RsShardsCollection;
    type JsValue = NativeShardsResult;

    fn compute(&mut self) -> Result<Self::Output> {
        let decoded_indices = self
            .indices
            .as_deref()
            .map(decode_indices_le)
            .transpose()
            .map_err(map_core_error)?;
        let shards = RsShardsCollection::try_new(
            self.shard_len,
            std::mem::take(&mut self.data),
            decoded_indices,
        )
        .map_err(map_core_error)?;
        rs_decode(
            usize::from(self.original_count),
            usize::from(self.recovery_count),
            &shards,
            Some(&self.cancelled),
        )
        .map_err(map_core_error)
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(to_native_result(output))
    }

    fn reject(&mut self, env: Env, err: Error) -> Result<Self::JsValue> {
        reject_task_error(env, err)
    }
}

#[napi]
pub fn decode_async(
    original_count: u16,
    recovery_count: u16,
    shard_len: u16,
    data: BufferSlice<'_>,
    indices: Option<BufferSlice<'_>>,
    signal: Option<AbortSignal>,
) -> AsyncTask<DecodeTask> {
    let cancelled = register_abort_flag(&signal);

    let task = DecodeTask {
        original_count,
        recovery_count,
        shard_len,
        data: data.as_ref().to_vec(),
        indices: indices.map(|buf| buf.as_ref().to_vec()),
        cancelled,
    };

    AsyncTask::with_optional_signal(task, signal)
}
