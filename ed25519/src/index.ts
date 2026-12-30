import type * as WasmBinding from "../wasm-binding/pkg/ed25519_wasm.js";
import loadLocalWasm from "./local-wasm.js";
import type { NativeBinding } from "./native.js";

type WasmBindingType = typeof WasmBinding;

let wasmBinding: WasmBindingType | null = null;
let nativeBinding: NativeBinding | null = null;
let nativeBindingError: string | null = null;
let initPromise: Promise<Ed25519Api> | null = null;

function isNode(): boolean {
  return (
    typeof process !== "undefined" && process.versions != null && process.versions.node != null
  );
}

async function loadNativeBinding(): Promise<NativeBinding | null> {
  if (!isNode()) {
    nativeBindingError = 'Invalid environment';
    return null;
  }

  try {
    const native = await import("./native.js");
    return await native.loadNativeBinding();
  } catch (e) {
    nativeBindingError = `${e}`;
    return null;
  }
}

async function loadWasmBinding(
  wasmModule?: WasmBinding.InitInput | Promise<WasmBinding.InitInput>
): Promise<WasmBindingType> {
  const wasmBindingModule = await import("../wasm-binding/pkg/ed25519_wasm.js");
  if (wasmModule === undefined && isNode()) {
    wasmModule = await loadLocalWasm();
  }
  await wasmBindingModule.default({ module_or_path: wasmModule });
  return wasmBindingModule;
}

export type BatchAsyncOptions = {
  /**
   * Maximum number of native worker threads to use for this operation.
   * Defaults to the shared global Rayon thread pool. Ignored by the WASM fallback.
   */
  maxThreads?: number;
  /**
   * Optional AbortSignal to cancel the operation before start or between work units.
   */
  signal?: AbortSignal;
};

export type VerifyEd25519Options = BatchAsyncOptions;
export type VerifyEd25519BatchOptions = BatchAsyncOptions;

export type Ed25519Api = {
  isNativeBinding: () => boolean;
  verify_ed25519: (data: Uint8Array) => Uint8Array;
  verify_ed25519_batch: (data: Uint8Array) => boolean;
  verifyEd25519: (data: Uint8Array) => Uint8Array;
  verifyEd25519Batch: (data: Uint8Array) => boolean;
  verifyEd25519Async: (data: Uint8Array, options?: VerifyEd25519Options) => Promise<Uint8Array>;
  verifyEd25519BatchAsync: (
    data: Uint8Array,
    options?: VerifyEd25519BatchOptions
  ) => Promise<boolean>;
};

function createApi(): Ed25519Api {
  return {
    isNativeBinding,
    verify_ed25519,
    verify_ed25519_batch,
    verifyEd25519,
    verifyEd25519Batch,
    verifyEd25519Async,
    verifyEd25519BatchAsync,
  };
}

export type InitOptions = {
  module_or_path?: WasmBinding.InitInput | Promise<WasmBinding.InitInput>;
};

export default async function init(options?: InitOptions): Promise<Ed25519Api> {
  if (wasmBinding !== null || nativeBinding !== null) {
    return createApi();
  }

  if (initPromise !== null) {
    return initPromise;
  }

  initPromise = (async () => {
    const native = await loadNativeBinding();
    if (native) {
      nativeBinding = native;
      return createApi();
    }

    wasmBinding = await loadWasmBinding(options?.module_or_path);
    return createApi();
  })().catch((err) => {
    initPromise = null;
    throw err;
  });

  return initPromise;
}

/**
 * Check if the binding is initialized already.
 */
export function isInitialized(): boolean {
  return wasmBinding !== null || nativeBinding !== null;
}

/**
 * Returns true if native binding is used.
 */
export function isNativeBinding(): boolean {
  return nativeBinding !== null;
}

/**
 * Returns native binding initialisation error (if any).
 */
export function getNativeBindingError(): string | null {
  return nativeBindingError;
}

function assertInitialized(): void {
  if (!isInitialized()) {
    throw new Error("Ed25519 binding not initialized. Call init() first.");
  }
}

/**
 * Verify Ed25519 signatures one by one under strict ZIP-215 rules.
 *
 * Wire format: `[key (32B), signature (64B), message_length (1B), message (message_length B)]*`.
 * Returns a `Uint8Array` with `1` for each valid record and `0` for each invalid
 * or trailing truncated record.
 */
export function verify_ed25519(data: Uint8Array): Uint8Array {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.verifyEd25519(data);
  }
  return wasmBinding!.verify_ed25519(data);
}

/**
 * CamelCase alias for `verify_ed25519`.
 */
export function verifyEd25519(data: Uint8Array): Uint8Array {
  return verify_ed25519(data);
}

/**
 * Verify all Ed25519 signatures in a batch under strict ZIP-215 rules.
 *
 * Wire format: `[key (32B), signature (64B), message_length (1B), message (message_length B)]*`.
 * Returns `true` for empty input or when every record is well-formed and valid,
 * and `false` otherwise.
 */
export function verify_ed25519_batch(data: Uint8Array): boolean {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.verifyEd25519Batch(data);
  }
  return wasmBinding!.verify_ed25519_batch(data);
}

/**
 * CamelCase alias for `verify_ed25519_batch`.
 */
export function verifyEd25519Batch(data: Uint8Array): boolean {
  return verify_ed25519_batch(data);
}

function validateMaxThreads(maxThreads: number | undefined): number | undefined {
  if (maxThreads === undefined) {
    return undefined;
  }
  if (!Number.isInteger(maxThreads) || maxThreads < 1 || maxThreads > 0xffffffff) {
    throw new RangeError(`Invalid maxThreads value: ${maxThreads}`);
  }
  return maxThreads;
}

function createAbortError(signal?: AbortSignal): unknown {
  if (signal?.reason !== undefined) {
    return signal.reason;
  }
  const error = new Error("The operation was aborted.");
  error.name = "AbortError";
  return error;
}

function yieldToEventLoop(signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(createAbortError(signal));
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, 0);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function withBridgedAbortSignal<T>(
  signal: AbortSignal | undefined,
  invoke: (internalSignal?: AbortSignal) => Promise<T>
): Promise<T> {
  // Bridge through an ephemeral controller so:
  // 1. napi-rs does not mutate caller-owned `signal.onabort` or retain entries on it.
  // 2. Callers can share one `AbortSignal` across sibling native addons (e.g. bandersnatch + ed25519),
  //    which napi-rs 3.18+ otherwise rejects because `napi_unwrap` checks per-addon stack ownership.
  let internalController: AbortController | undefined;
  let onAbort: (() => void) | undefined;
  if (signal) {
    internalController = new AbortController();
    onAbort = () => internalController!.abort();
    signal.addEventListener("abort", onAbort, { once: true });
  }

  try {
    const result = await invoke(internalController?.signal);
    if (signal?.aborted) {
      throw createAbortError(signal);
    }
    return result;
  } catch (err) {
    if (signal?.aborted) {
      throw createAbortError(signal);
    }
    throw err;
  } finally {
    if (signal && onAbort) {
      signal.removeEventListener("abort", onAbort);
    }
  }
}

/**
 * Asynchronously verify Ed25519 signatures one by one under strict ZIP-215 rules.
 *
 * Uses the native multi-threaded N-API `AsyncTask` backend backed by a shared
 * bounded Rayon thread pool so the Node.js event loop is not blocked, and falls
 * back to yielding once before invoking the WASM implementation in browsers or
 * environments without native bindings.
 *
 * Wire format and output match `verify_ed25519` byte-for-byte:
 * `[key (32B), signature (64B), message_length (1B), message (message_length B)]*`
 * returning `1` per valid record and `0` per invalid or trailing truncated record.
 *
 * The returned Promise rejects when:
 * - The binding has not been initialized (`Error`).
 * - `options.maxThreads` is not a positive uint32 integer (`RangeError`).
 * - `options.signal` is aborted before start or mid-batch (rejects with
 *   `signal.reason` when defined, else an `Error` with `name = "AbortError"`).
 *
 * Caller input bytes are snapshotted at invocation time on both the native and
 * WASM backends, so mutating `data` after calling this function does not affect
 * the result.
 */
export async function verifyEd25519Async(
  data: Uint8Array,
  options?: VerifyEd25519Options
): Promise<Uint8Array> {
  assertInitialized();
  const maxThreads = validateMaxThreads(options?.maxThreads);
  const signal = options?.signal;
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  if (nativeBinding) {
    return withBridgedAbortSignal(signal, (internalSignal) =>
      nativeBinding!.verifyEd25519Async(data, maxThreads, internalSignal)
    );
  }

  // Use `new Uint8Array(...)` rather than `.slice()` because Node.js `Buffer.prototype.slice()` returns a view.
  const dataSnapshot = new Uint8Array(data);

  await yieldToEventLoop(signal);
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  return wasmBinding!.verify_ed25519(dataSnapshot);
}

/**
 * Asynchronously verify all Ed25519 signatures in a batch under strict ZIP-215 rules.
 *
 * Uses the native multi-threaded N-API `AsyncTask` backend backed by a shared
 * bounded Rayon thread pool with lock-free early exit on the first invalid
 * signature so the Node.js event loop is not blocked, and falls back to yielding
 * once before invoking the WASM implementation in browsers or environments
 * without native bindings.
 *
 * Wire format and result match `verify_ed25519_batch` identically: returns
 * `true` for empty input or when every record is well-formed and valid, and
 * `false` otherwise.
 *
 * The returned Promise rejects when:
 * - The binding has not been initialized (`Error`).
 * - `options.maxThreads` is not a positive uint32 integer (`RangeError`).
 * - `options.signal` is aborted before start or mid-batch (rejects with
 *   `signal.reason` when defined, else an `Error` with `name = "AbortError"`).
 *
 * Caller input bytes are snapshotted at invocation time on both the native and
 * WASM backends, so mutating `data` after calling this function does not affect
 * the result.
 */
export async function verifyEd25519BatchAsync(
  data: Uint8Array,
  options?: VerifyEd25519BatchOptions
): Promise<boolean> {
  assertInitialized();
  const maxThreads = validateMaxThreads(options?.maxThreads);
  const signal = options?.signal;
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  if (nativeBinding) {
    return withBridgedAbortSignal(signal, (internalSignal) =>
      nativeBinding!.verifyEd25519BatchAsync(data, maxThreads, internalSignal)
    );
  }

  // Use `new Uint8Array(...)` rather than `.slice()` because Node.js `Buffer.prototype.slice()` returns a view.
  const dataSnapshot = new Uint8Array(data);

  await yieldToEventLoop(signal);
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  return wasmBinding!.verify_ed25519_batch(dataSnapshot);
}
