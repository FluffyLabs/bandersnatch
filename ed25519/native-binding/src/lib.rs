use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use ed25519_core::{BatchCancelError, ffi};
use napi::bindgen_prelude::*;
use napi_derive::napi;

#[napi]
pub fn verify_ed25519(data: Buffer) -> Buffer {
    ffi::verify_ed25519(data.as_ref()).into()
}

#[napi]
pub fn verify_ed25519_batch(data: Buffer) -> bool {
    ffi::verify_ed25519_batch(data.as_ref())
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

pub struct VerifyEd25519Task {
    data: Vec<u8>,
    max_threads: Option<u32>,
    cancelled: Arc<AtomicBool>,
}

impl Task for VerifyEd25519Task {
    type Output = Vec<u8>;
    type JsValue = Buffer;

    fn compute(&mut self) -> Result<Self::Output> {
        let max_threads = validate_max_threads(self.max_threads)?;

        ffi::verify_ed25519_parallel(&self.data, max_threads, Some(&self.cancelled))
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
pub fn verify_ed25519_async(
    data: BufferSlice<'_>,
    max_threads: Option<u32>,
    signal: Option<AbortSignal>,
) -> AsyncTask<VerifyEd25519Task> {
    let cancelled = register_abort_flag(&signal);

    let task = VerifyEd25519Task {
        data: data.as_ref().to_vec(),
        max_threads,
        cancelled,
    };

    AsyncTask::with_optional_signal(task, signal)
}

pub struct VerifyEd25519BatchTask {
    data: Vec<u8>,
    max_threads: Option<u32>,
    cancelled: Arc<AtomicBool>,
}

impl Task for VerifyEd25519BatchTask {
    type Output = bool;
    type JsValue = bool;

    fn compute(&mut self) -> Result<Self::Output> {
        let max_threads = validate_max_threads(self.max_threads)?;

        ffi::verify_ed25519_batch_parallel(&self.data, max_threads, Some(&self.cancelled))
            .map_err(|BatchCancelError::Cancelled| Error::new(Status::Cancelled, "AbortError"))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(output)
    }

    fn reject(&mut self, env: Env, err: Error) -> Result<Self::JsValue> {
        reject_task_error(env, err)
    }
}

#[napi]
pub fn verify_ed25519_batch_async(
    data: BufferSlice<'_>,
    max_threads: Option<u32>,
    signal: Option<AbortSignal>,
) -> AsyncTask<VerifyEd25519BatchTask> {
    let cancelled = register_abort_flag(&signal);

    let task = VerifyEd25519BatchTask {
        data: data.as_ref().to_vec(),
        max_threads,
        cancelled,
    };

    AsyncTask::with_optional_signal(task, signal)
}
