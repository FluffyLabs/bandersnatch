import type * as WasmBinding from "../wasm-binding/pkg/reed_solomon_wasm.js";
import loadLocalWasm from "./local-wasm.js";
import type { NativeBinding, NativeShardsResult } from "./native.js";

type WasmBindingType = typeof WasmBinding;

let wasmBinding: WasmBindingType | null = null;
let nativeBinding: NativeBinding | null = null;
let nativeBindingError: string | null = null;
let initPromise: Promise<ReedSolomonApi> | null = null;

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
  const wasmBindingModule = await import("../wasm-binding/pkg/reed_solomon_wasm.js");
  if (wasmModule === undefined && isNode()) {
    wasmModule = await loadLocalWasm();
  }
  await wasmBindingModule.default({ module_or_path: wasmModule });
  return wasmBindingModule;
}

export type ReedSolomonAsyncOptions = {
  /**
   * Optional AbortSignal to cancel the operation before start or between codec stages.
   */
  signal?: AbortSignal;
};

/**
 * Collection of fixed-size Reed-Solomon shards with optional shard indices.
 *
 * Mirrors the legacy WASM `ShardsCollection` interface so callers work
 * identically across native N-API and WASM backends.
 */
export class ShardsCollection {
  readonly length: number;
  readonly shard_len: number;
  #data: Uint8Array | null;
  #indices: Uint16Array | undefined;

  constructor(shard_len: number, data: Uint8Array, indices?: Uint16Array | null) {
    if (!Number.isInteger(shard_len) || shard_len < 1 || shard_len > 0xffff) {
      throw new RangeError(`Invalid shard_len value: ${shard_len}`);
    }
    if (data.length % shard_len !== 0) {
      throw new RangeError(
        `Data length (${data.length}) is not a multiple of shard_len (${shard_len})`
      );
    }
    const length = data.length / shard_len;
    if (indices != null && indices.length !== length) {
      throw new RangeError("Mismatching indices and data length.");
    }

    this.length = length;
    this.shard_len = shard_len;
    this.#data = data;
    this.#indices = indices ?? undefined;
  }

  /**
   * Extract the `indices` from this shards container.
   * Subsequent calls return `undefined`.
   */
  take_indices(): Uint16Array | undefined {
    const indices = this.#indices;
    this.#indices = undefined;
    return indices;
  }

  /**
   * Take the underlying `data` buffer, consuming this collection.
   * Call `take_indices()` first if indices are also needed.
   */
  take_data(): Uint8Array {
    if (this.#data === null) {
      throw new Error("ShardsCollection data has already been taken.");
    }
    const data = this.#data;
    this.#data = null;
    this.#indices = undefined;
    return data;
  }

  /**
   * No-op kept for backwards compatibility with wasm-bindgen `ShardsCollection.free()`.
   */
  free(): void {
    this.#data = null;
    this.#indices = undefined;
  }
}

export type ReedSolomonApi = {
  isNativeBinding: () => boolean;
  ShardsCollection: typeof ShardsCollection;
  encode: (recoveryCount: number, shards: ShardsCollection) => ShardsCollection;
  decode: (
    originalCount: number,
    recoveryCount: number,
    shards: ShardsCollection
  ) => ShardsCollection;
  encodeAsync: (
    recoveryCount: number,
    shards: ShardsCollection,
    options?: ReedSolomonAsyncOptions
  ) => Promise<ShardsCollection>;
  decodeAsync: (
    originalCount: number,
    recoveryCount: number,
    shards: ShardsCollection,
    options?: ReedSolomonAsyncOptions
  ) => Promise<ShardsCollection>;
};

function createApi(): ReedSolomonApi {
  return {
    isNativeBinding,
    ShardsCollection,
    encode,
    decode,
    encodeAsync,
    decodeAsync,
  };
}

export type InitOptions = {
  module_or_path?: WasmBinding.InitInput | Promise<WasmBinding.InitInput>;
};

export default async function init(options?: InitOptions): Promise<ReedSolomonApi> {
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
    throw new Error("Reed-Solomon binding not initialized. Call init() first.");
  }
}

function validateU16(name: string, value: number): number {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new RangeError(`Invalid ${name} value: ${value}`);
  }
  return value;
}

function encodeIndicesLe(indices: Uint16Array | undefined): Uint8Array | undefined {
  if (indices === undefined) {
    return undefined;
  }
  const bytes = new Uint8Array(indices.length * 2);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let i = 0; i < indices.length; i++) {
    view.setUint16(i * 2, indices[i], true);
  }
  return bytes;
}

function decodeIndicesLe(bytes: Uint8Array): Uint16Array {
  const count = bytes.length / 2;
  const indices = new Uint16Array(count);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let i = 0; i < count; i++) {
    indices[i] = view.getUint16(i * 2, true);
  }
  return indices;
}

function fromNativeResult(res: NativeShardsResult): ShardsCollection {
  return new ShardsCollection(res.shardLen, new Uint8Array(res.data), decodeIndicesLe(res.indices));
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
  // 2. Callers can share one `AbortSignal` across sibling native addons
  //    (bandersnatch + ed25519 + reed-solomon).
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
 * Synchronously encode original shards into `recoveryCount` recovery (parity) shards.
 *
 * Uses hardware SIMD (`reed-solomon-simd` AVX2/SSSE3/NEON) on native platforms and
 * falls back to WASM in browsers or unsupported targets. Consumes `shards`.
 */
export function encode(recoveryCount: number, shards: ShardsCollection): ShardsCollection {
  assertInitialized();
  validateU16("recoveryCount", recoveryCount);
  const shardLen = shards.shard_len;
  const indices = shards.take_indices();
  const data = shards.take_data();

  if (nativeBinding) {
    const res = nativeBinding.encode(recoveryCount, shardLen, data, encodeIndicesLe(indices));
    return fromNativeResult(res);
  }

  const wasmShards = new wasmBinding!.ShardsCollection(shardLen, data, indices);
  const wasmRes = wasmBinding!.encode(recoveryCount, wasmShards);
  const resIndices = wasmRes.take_indices();
  const resData = wasmRes.take_data();
  return new ShardsCollection(shardLen, resData, resIndices);
}

/**
 * Synchronously recover missing original shards from any combination of original
 * and recovery shards. Consumes `shards`.
 */
export function decode(
  originalCount: number,
  recoveryCount: number,
  shards: ShardsCollection
): ShardsCollection {
  assertInitialized();
  validateU16("originalCount", originalCount);
  validateU16("recoveryCount", recoveryCount);
  const shardLen = shards.shard_len;
  const indices = shards.take_indices();
  const data = shards.take_data();

  if (nativeBinding) {
    const res = nativeBinding.decode(
      originalCount,
      recoveryCount,
      shardLen,
      data,
      encodeIndicesLe(indices)
    );
    return fromNativeResult(res);
  }

  const wasmShards = new wasmBinding!.ShardsCollection(shardLen, data, indices);
  const wasmRes = wasmBinding!.decode(originalCount, recoveryCount, wasmShards);
  const resIndices = wasmRes.take_indices();
  const resData = wasmRes.take_data();
  return new ShardsCollection(shardLen, resData, resIndices);
}

/**
 * Asynchronously encode original shards into `recoveryCount` recovery shards.
 *
 * On native platforms, runs off the Node.js event loop via N-API `AsyncTask`
 * with hardware SIMD. On the WASM fallback (browsers or unsupported Node.js
 * targets), yields once via `setTimeout(0)` and then runs the synchronous WASM
 * codec on the event loop (so large workloads may still block it). Snapshots
 * input bytes at invocation time and supports cooperative `AbortSignal`
 * cancellation.
 */
export async function encodeAsync(
  recoveryCount: number,
  shards: ShardsCollection,
  options?: ReedSolomonAsyncOptions
): Promise<ShardsCollection> {
  assertInitialized();
  validateU16("recoveryCount", recoveryCount);
  const signal = options?.signal;
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  const shardLen = shards.shard_len;
  const indices = shards.take_indices();
  const data = shards.take_data();

  if (nativeBinding) {
    const indicesBytes = encodeIndicesLe(indices);
    const res = await withBridgedAbortSignal(signal, (internalSignal) =>
      nativeBinding!.encodeAsync(recoveryCount, shardLen, data, indicesBytes, internalSignal)
    );
    return fromNativeResult(res);
  }

  // Use `new Uint8Array(...)` rather than `.slice()` because Node.js `Buffer.prototype.slice()` returns a view.
  const dataSnapshot = new Uint8Array(data);
  const indicesSnapshot = indices ? new Uint16Array(indices) : undefined;

  await yieldToEventLoop(signal);
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  const wasmShards = new wasmBinding!.ShardsCollection(shardLen, dataSnapshot, indicesSnapshot);
  const wasmRes = wasmBinding!.encode(recoveryCount, wasmShards);
  const resIndices = wasmRes.take_indices();
  const resData = wasmRes.take_data();
  return new ShardsCollection(shardLen, resData, resIndices);
}

/**
 * Asynchronously recover missing original shards from any combination of original
 * and recovery shards.
 *
 * On native platforms, runs off the Node.js event loop via N-API `AsyncTask`
 * with hardware SIMD. On the WASM fallback (browsers or unsupported Node.js
 * targets), yields once via `setTimeout(0)` and then runs the synchronous WASM
 * codec on the event loop (so large workloads may still block it). Snapshots
 * input bytes at invocation time and supports cooperative `AbortSignal`
 * cancellation.
 */
export async function decodeAsync(
  originalCount: number,
  recoveryCount: number,
  shards: ShardsCollection,
  options?: ReedSolomonAsyncOptions
): Promise<ShardsCollection> {
  assertInitialized();
  validateU16("originalCount", originalCount);
  validateU16("recoveryCount", recoveryCount);
  const signal = options?.signal;
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  const shardLen = shards.shard_len;
  const indices = shards.take_indices();
  const data = shards.take_data();

  if (nativeBinding) {
    const indicesBytes = encodeIndicesLe(indices);
    const res = await withBridgedAbortSignal(signal, (internalSignal) =>
      nativeBinding!.decodeAsync(
        originalCount,
        recoveryCount,
        shardLen,
        data,
        indicesBytes,
        internalSignal
      )
    );
    return fromNativeResult(res);
  }

  // Use `new Uint8Array(...)` rather than `.slice()` because Node.js `Buffer.prototype.slice()` returns a view.
  const dataSnapshot = new Uint8Array(data);
  const indicesSnapshot = indices ? new Uint16Array(indices) : undefined;

  await yieldToEventLoop(signal);
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  const wasmShards = new wasmBinding!.ShardsCollection(shardLen, dataSnapshot, indicesSnapshot);
  const wasmRes = wasmBinding!.decode(originalCount, recoveryCount, wasmShards);
  const resIndices = wasmRes.take_indices();
  const resData = wasmRes.take_data();
  return new ShardsCollection(shardLen, resData, resIndices);
}
