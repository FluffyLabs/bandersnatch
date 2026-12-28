import type * as WasmBinding from "../wasm-binding/pkg/bandersnatch_wasm.js";
import loadLocalWasm from "./local-wasm.js";
import type { NativeBinding } from "./native.js";

type WasmBindingType = typeof WasmBinding;

let wasmBinding: WasmBindingType | null = null;
let nativeBinding: NativeBinding | null = null;
let nativeBindingError: string | null = null;
let initPromise: Promise<BandersnatchApi> | null = null;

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
  const wasmBindingModule = await import("../wasm-binding/pkg/bandersnatch_wasm.js");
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

export type BatchGenerateRingVrfOptions = BatchAsyncOptions;
export type BatchVerifyTicketsOptions = BatchAsyncOptions;

export type BandersnatchApi = {
  isNativeBinding: () => boolean;
  ringCommitment: (keys: Uint8Array) => Uint8Array;
  derivePublicKey: (seed: Uint8Array) => Uint8Array;
  verifyHeaderSeals: (
    signerKey: Uint8Array,
    sealData: Uint8Array,
    sealPayload: Uint8Array,
    unsealedHeader: Uint8Array,
    entropyData: Uint8Array,
    entropyPrefix: Uint8Array
  ) => Uint8Array;
  verifySeal: (
    signerKey: Uint8Array,
    sealData: Uint8Array,
    payload: Uint8Array,
    auxData: Uint8Array
  ) => Uint8Array;
  generateSeal: (secretSeed: Uint8Array, input: Uint8Array, auxData: Uint8Array) => Uint8Array;
  vrfOutputHash: (secretSeed: Uint8Array, input: Uint8Array) => Uint8Array;
  generateRingVrf: (
    ringKeys: Uint8Array,
    proverKeyIndex: number,
    secretSeed: Uint8Array,
    vrfInputData: Uint8Array
  ) => Uint8Array;
  batchGenerateRingVrf: (
    ringKeys: Uint8Array,
    proverKeyIndex: number,
    secretSeed: Uint8Array,
    inputsData: Uint8Array,
    vrfInputDataLen: number
  ) => Uint8Array;
  batchGenerateRingVrfForValidators: (
    ringKeys: Uint8Array,
    proverKeyIndices: Uint32Array | readonly number[],
    secretSeedsData: Uint8Array,
    secretSeedDataLen: number,
    inputsData: Uint8Array,
    vrfInputDataLen: number
  ) => Uint8Array;
  batchGenerateRingVrfForValidatorsAsync: (
    ringKeys: Uint8Array,
    proverKeyIndices: Uint32Array | readonly number[],
    secretSeedsData: Uint8Array,
    secretSeedDataLen: number,
    inputsData: Uint8Array,
    vrfInputDataLen: number,
    options?: BatchGenerateRingVrfOptions
  ) => Promise<Uint8Array>;
  batchVerifyTickets: (
    ringSize: number,
    commitment: Uint8Array,
    ticketsData: Uint8Array,
    vrfInputDataLen: number
  ) => Uint8Array;
  batchVerifyTicketsAsync: (
    ringSize: number,
    commitment: Uint8Array,
    ticketsData: Uint8Array,
    vrfInputDataLen: number,
    options?: BatchVerifyTicketsOptions
  ) => Promise<Uint8Array>;
};

function createApi(): BandersnatchApi {
  return {
    isNativeBinding,
    ringCommitment,
    derivePublicKey,
    verifyHeaderSeals,
    verifySeal,
    generateSeal,
    vrfOutputHash,
    generateRingVrf,
    batchGenerateRingVrf,
    batchGenerateRingVrfForValidators,
    batchGenerateRingVrfForValidatorsAsync,
    batchVerifyTickets,
    batchVerifyTicketsAsync,
  };
}

export type InitOptions = {
  module_or_path?: WasmBinding.InitInput | Promise<WasmBinding.InitInput>;
};

export default async function init(options?: InitOptions): Promise<BandersnatchApi> {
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
    throw new Error("Bandersnatch binding not initialized. Call init() first.");
  }
}

export function ringCommitment(keys: Uint8Array): Uint8Array {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.ringCommitment(keys);
  }
  return wasmBinding!.ring_commitment(keys);
}

export function derivePublicKey(seed: Uint8Array): Uint8Array {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.derivePublicKey(seed);
  }
  return wasmBinding!.derive_public_key(seed);
}

export function verifyHeaderSeals(
  signerKey: Uint8Array,
  sealData: Uint8Array,
  sealPayload: Uint8Array,
  unsealedHeader: Uint8Array,
  entropyData: Uint8Array,
  entropyPrefix: Uint8Array
): Uint8Array {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.verifyHeaderSeals(
      signerKey,
      sealData,
      sealPayload,
      unsealedHeader,
      entropyData,
      entropyPrefix
    );
  }
  return wasmBinding!.verify_header_seals(
    signerKey,
    sealData,
    sealPayload,
    unsealedHeader,
    entropyData,
    entropyPrefix
  );
}

export function verifySeal(
  signerKey: Uint8Array,
  sealData: Uint8Array,
  payload: Uint8Array,
  auxData: Uint8Array
): Uint8Array {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.verifySeal(signerKey, sealData, payload, auxData);
  }
  return wasmBinding!.verify_seal(signerKey, sealData, payload, auxData);
}

export function generateSeal(
  secretSeed: Uint8Array,
  input: Uint8Array,
  auxData: Uint8Array
): Uint8Array {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.generateSeal(secretSeed, input, auxData);
  }
  return wasmBinding!.generate_seal(secretSeed, input, auxData);
}

export function vrfOutputHash(secretSeed: Uint8Array, input: Uint8Array): Uint8Array {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.vrfOutputHash(secretSeed, input);
  }
  return wasmBinding!.vrf_output_hash(secretSeed, input);
}

/**
 * Generate one ring VRF ticket for a concrete VRF input.
 *
 * This is the single-attempt form of `batchGenerateRingVrf`: callers encode the
 * desired attempt into `vrfInputData` and receive one `status || signature`
 * record, where the signature is 784 bytes.
 */
export function generateRingVrf(
  ringKeys: Uint8Array,
  proverKeyIndex: number,
  secretSeed: Uint8Array,
  vrfInputData: Uint8Array
): Uint8Array {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.generateRingVrf(ringKeys, proverKeyIndex, secretSeed, vrfInputData);
  }
  return wasmBinding!.generate_ring_vrf(ringKeys, proverKeyIndex, secretSeed, vrfInputData);
}

export function batchGenerateRingVrf(
  ringKeys: Uint8Array,
  proverKeyIndex: number,
  secretSeed: Uint8Array,
  inputsData: Uint8Array,
  vrfInputDataLen: number
): Uint8Array {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.batchGenerateRingVrf(
      ringKeys,
      proverKeyIndex,
      secretSeed,
      inputsData,
      vrfInputDataLen
    );
  }
  return wasmBinding!.batch_generate_ring_vrf(
    ringKeys,
    proverKeyIndex,
    secretSeed,
    inputsData,
    vrfInputDataLen
  );
}

function encodeProverKeyIndices(indices: Uint32Array | readonly number[]): Uint8Array {
  const result = new Uint8Array(indices.length * 4);
  const view = new DataView(result.buffer, result.byteOffset, result.byteLength);

  for (let i = 0; i < indices.length; i++) {
    const index = indices[i];
    if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) {
      throw new RangeError(`Invalid prover key index at position ${i}: ${index}`);
    }
    view.setUint32(i * 4, index, true);
  }

  return result;
}

/**
 * Batch-generate ring VRF tickets for multiple validators.
 *
 * `secretSeedsData` is fixed-width concatenated seed data, split by
 * `secretSeedDataLen`. `proverKeyIndices` and secret seeds must have the same
 * count. The returned records are ordered validator-major, then input-major:
 * `validator_0/input_0`, `validator_0/input_1`, ..., `validator_1/input_0`, ...
 *
 * Each record is `status byte || signature (784 bytes)`. If the validator
 * metadata is malformed, the function returns a single error status byte.
 */
export function batchGenerateRingVrfForValidators(
  ringKeys: Uint8Array,
  proverKeyIndices: Uint32Array | readonly number[],
  secretSeedsData: Uint8Array,
  secretSeedDataLen: number,
  inputsData: Uint8Array,
  vrfInputDataLen: number
): Uint8Array {
  assertInitialized();
  const proverKeyIndicesData = encodeProverKeyIndices(proverKeyIndices);
  if (nativeBinding) {
    return nativeBinding.batchGenerateRingVrfForValidators(
      ringKeys,
      proverKeyIndicesData,
      secretSeedsData,
      secretSeedDataLen,
      inputsData,
      vrfInputDataLen
    );
  }
  return wasmBinding!.batch_generate_ring_vrf_for_validators(
    ringKeys,
    proverKeyIndicesData,
    secretSeedsData,
    secretSeedDataLen,
    inputsData,
    vrfInputDataLen
  );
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
  // 1. napi-rs does not overwrite caller-owned `signal.onabort` or retain references in its AbortSignalStack.
  // 2. Callers can share one `AbortSignal` across sibling native addons (e.g. bandersnatch + ed25519).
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
 * Asynchronously batch-generate ring VRF tickets for multiple validators.
 *
 * Uses the native multi-threaded N-API `AsyncTask` backend backed by a shared
 * bounded Rayon thread pool (including intra-proof and `proverKey` parallelism)
 * so the Node.js event loop is not blocked, and falls back to yielding once
 * before invoking the WASM implementation in browsers or environments without
 * native bindings.
 *
 * Output layout and error semantics match `batchGenerateRingVrfForValidators`:
 * - Validator-major, then input-major: `validator_0/input_0`,
 *   `validator_0/input_1`, ..., `validator_1/input_0`, ...
 * - Each record is `status byte (0x00 = Ok, 0x01 = Error) || signature (784 bytes)`.
 * - For each `Ok` record, the status byte, VRF output, and Pedersen proof
 *   (`record[0..193]`) are deterministic, while the Plonk ring proof
 *   (`record[193..785]`) uses fresh ZK hiding randomness on every call.
 * - Malformed metadata (`secretSeedDataLen === 0`, misaligned
 *   `secretSeedsData`, or mismatched validator/seed counts) resolves with `[0x01]`.
 * - Empty validators or empty inputs (with `vrfInputDataLen > 0`) resolves with
 *   an empty `Uint8Array`.
 * - Out-of-range `proverKeyIndex`, `vrfInputDataLen === 0`, trailing partial
 *   input chunk, or empty `ringKeys` resolves with per-record error entries
 *   (`[0x01, 0x00 * 784]`).
 *
 * The returned Promise rejects when:
 * - The binding has not been initialized (`Error`).
 * - Any entry in `proverKeyIndices` is not a valid uint32 (`RangeError`).
 * - `options.maxThreads` is not a positive uint32 integer (`RangeError`).
 * - `options.signal` is aborted before start or mid-batch (rejects with
 *   `signal.reason` when defined, else an `Error` with `name = "AbortError"`).
 *
 * Caller input buffers are snapshotted at invocation time on both the native
 * and WASM backends, so mutating them after calling this function does not
 * affect the result.
 */
export async function batchGenerateRingVrfForValidatorsAsync(
  ringKeys: Uint8Array,
  proverKeyIndices: Uint32Array | readonly number[],
  secretSeedsData: Uint8Array,
  secretSeedDataLen: number,
  inputsData: Uint8Array,
  vrfInputDataLen: number,
  options?: BatchGenerateRingVrfOptions
): Promise<Uint8Array> {
  assertInitialized();
  const maxThreads = validateMaxThreads(options?.maxThreads);
  const signal = options?.signal;
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  const proverKeyIndicesData = encodeProverKeyIndices(proverKeyIndices);
  if (nativeBinding) {
    return withBridgedAbortSignal(signal, (internalSignal) =>
      nativeBinding!.batchGenerateRingVrfForValidatorsAsync(
        ringKeys,
        proverKeyIndicesData,
        secretSeedsData,
        secretSeedDataLen,
        inputsData,
        vrfInputDataLen,
        maxThreads,
        internalSignal
      )
    );
  }

  // Use `new Uint8Array(...)` rather than `.slice()` because Node.js `Buffer.prototype.slice()` returns a view.
  const ringKeysSnapshot = new Uint8Array(ringKeys);
  const secretSeedsSnapshot = new Uint8Array(secretSeedsData);
  const inputsSnapshot = new Uint8Array(inputsData);

  await yieldToEventLoop(signal);
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  return wasmBinding!.batch_generate_ring_vrf_for_validators(
    ringKeysSnapshot,
    proverKeyIndicesData,
    secretSeedsSnapshot,
    secretSeedDataLen,
    inputsSnapshot,
    vrfInputDataLen
  );
}

/**
 * Batch-verify ring VRF tickets against a single ring commitment.
 *
 * Verification is all-or-nothing: every ticket is aggregated into one batched
 * pairing check, so the result reports a single pass/fail for the whole batch
 * (an individual failing ticket cannot be identified).
 *
 * `ticketsData` is the concatenation of `signature (784 bytes) || vrfInput
 * (vrfInputDataLen bytes)` per ticket. The returned buffer is:
 *
 * - On success: `[0x00, entropyHash_0 (32B), entropyHash_1 (32B), ...]` — the
 *   status byte followed by one VRF output hash per ticket, in input order.
 * - On failure: `[0x01, 0x00 * (numTickets * 32)]` — the status byte followed
 *   by a zero-filled region of the same length; the hashes must be ignored.
 *
 * `numTickets` equals `ticketsData.length / (vrfInputDataLen + 784)`, so the
 * response length is identical for success and failure.
 */
export function batchVerifyTickets(
  ringSize: number,
  commitment: Uint8Array,
  ticketsData: Uint8Array,
  vrfInputDataLen: number
): Uint8Array {
  assertInitialized();
  if (nativeBinding) {
    return nativeBinding.batchVerifyTickets(ringSize, commitment, ticketsData, vrfInputDataLen);
  }
  return wasmBinding!.batch_verify_tickets(ringSize, commitment, ticketsData, vrfInputDataLen);
}

/**
 * Asynchronously batch-verify ring VRF tickets against a single ring commitment.
 *
 * Uses the native multi-threaded N-API `AsyncTask` backend backed by the shared
 * bounded Rayon thread pool (two-phase parallel `prepare` in bounded windows
 * followed by parallel MSM verification) so the Node.js event loop is not
 * blocked. Falls back to yielding once before invoking the WASM implementation
 * in browsers or environments without native bindings.
 *
 * Output layout matches `batchVerifyTickets` byte-for-byte:
 * - On success: `[0x00, entropyHash_0 (32B), entropyHash_1 (32B), ...]`.
 * - On failure: `[0x01, 0x00 * (numTickets * 32)]` (all-or-nothing; hashes must
 *   be ignored).
 *
 * The returned Promise rejects when:
 * - The binding has not been initialized (`Error`).
 * - `options.maxThreads` is not a positive uint32 integer (`RangeError`).
 * - `options.signal` is aborted before start or mid-batch (rejects with
 *   `signal.reason` when defined, else an `Error` with `name = "AbortError"`).
 *
 * Caller input buffers are snapshotted at invocation time on both the native
 * and WASM backends, so mutating them after calling this function does not
 * affect the result.
 */
export async function batchVerifyTicketsAsync(
  ringSize: number,
  commitment: Uint8Array,
  ticketsData: Uint8Array,
  vrfInputDataLen: number,
  options?: BatchVerifyTicketsOptions
): Promise<Uint8Array> {
  assertInitialized();
  const maxThreads = validateMaxThreads(options?.maxThreads);
  const signal = options?.signal;
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  if (nativeBinding) {
    return withBridgedAbortSignal(signal, (internalSignal) =>
      nativeBinding!.batchVerifyTicketsAsync(
        ringSize,
        commitment,
        ticketsData,
        vrfInputDataLen,
        maxThreads,
        internalSignal
      )
    );
  }

  // Use `new Uint8Array(...)` rather than `.slice()` because Node.js `Buffer.prototype.slice()` returns a view.
  const commitmentSnapshot = new Uint8Array(commitment);
  const ticketsSnapshot = new Uint8Array(ticketsData);

  await yieldToEventLoop(signal);
  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  return wasmBinding!.batch_verify_tickets(
    ringSize,
    commitmentSnapshot,
    ticketsSnapshot,
    vrfInputDataLen
  );
}
