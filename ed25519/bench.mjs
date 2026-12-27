import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import os from "node:os";
import { performance } from "node:perf_hooks";
import { loadNativeBinding } from "./src/native.ts";

const cpuCount = os.availableParallelism?.() ?? os.cpus().length;
const MSG_LEN = 45; // Matches JAM guarantee signing payload length.

function extractRawPublicKey(publicKey) {
  const der = publicKey.export({ format: "der", type: "spki" });
  return der.subarray(der.length - 32);
}

function makeBatch(count) {
  const recLen = 32 + 64 + 1 + MSG_LEN;
  const batch = new Uint8Array(count * recLen);
  for (let i = 0; i < count; i++) {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const msg = new Uint8Array(MSG_LEN);
    new DataView(msg.buffer).setUint32(0, i, true);
    msg.fill(0xab, 4);
    const sig = sign(null, msg, privateKey);

    const offset = i * recLen;
    batch.set(extractRawPublicKey(publicKey), offset);
    batch.set(sig, offset + 32);
    batch[offset + 96] = MSG_LEN;
    batch.set(msg, offset + 97);
  }
  return batch;
}

async function tryLoadWasm() {
  const wasmJsUrl = new URL("./wasm-binding/pkg/ed25519_wasm.js", import.meta.url);
  const wasmBinUrl = new URL("./wasm-binding/pkg/ed25519_wasm_bg.wasm", import.meta.url);
  if (!existsSync(wasmJsUrl) || !existsSync(wasmBinUrl)) {
    return null;
  }
  const wasmMod = await import(wasmJsUrl.href);
  const wasmBytes = await readFile(wasmBinUrl);
  await wasmMod.default({ module_or_path: wasmBytes });
  return wasmMod;
}

async function timeRuns(label, runs, fn) {
  let totalMs = 0;
  for (let i = 0; i < runs; i++) {
    const start = performance.now();
    await fn();
    totalMs += performance.now() - start;
  }
  const avgMs = totalMs / runs;
  console.log(`  ${label.padEnd(32)} ${avgMs.toFixed(2).padStart(9)} ms (avg of ${runs})`);
  return avgMs;
}

const native = await loadNativeBinding();
const wasm = await tryLoadWasm();

console.log(`Host CPUs: ${cpuCount}`);
console.log(`WASM build available: ${wasm ? "yes" : "no (run npm run build:wasm to compare)"}`);

// Warm up native Rayon pool and WASM JIT.
const warm = makeBatch(16);
assert.equal(native.verifyEd25519Batch(warm), true);
assert.equal(await native.verifyEd25519BatchAsync(warm), true);
if (wasm) {
  assert.equal(wasm.verify_ed25519_batch(warm), true);
}

for (const count of [100, 500, 1023]) {
  const runs = count <= 100 ? 15 : 10;
  const batch = makeBatch(count);

  console.log(`\n${count} signatures (${MSG_LEN}B message) — verifyEd25519Batch`);
  let wasmBatchMs = null;
  if (wasm) {
    wasmBatchMs = await timeRuns("wasm sync", runs, () => {
      assert.equal(wasm.verify_ed25519_batch(batch), true);
    });
  }
  const nativeSyncBatchMs = await timeRuns("native sync (1T)", runs, () => {
    assert.equal(native.verifyEd25519Batch(batch), true);
  });
  const nativeAsync1Ms = await timeRuns("native async (maxThreads: 1)", runs, async () => {
    assert.equal(await native.verifyEd25519BatchAsync(batch, 1), true);
  });
  const nativeAsync8Ms = await timeRuns("native async (maxThreads: 8)", runs, async () => {
    assert.equal(await native.verifyEd25519BatchAsync(batch, 8), true);
  });
  const nativeAsyncDefaultMs = await timeRuns(`native async (default ${cpuCount})`, runs, async () => {
    assert.equal(await native.verifyEd25519BatchAsync(batch), true);
  });

  const wasmPart = wasmBatchMs !== null ? `vs wasm: ${(wasmBatchMs / nativeAsyncDefaultMs).toFixed(2)}x, ` : "";
  console.log(
    `  speedup (${wasmPart}vs native sync): maxThreads=1 ${(nativeSyncBatchMs / nativeAsync1Ms).toFixed(2)}x, maxThreads=8 ${(nativeSyncBatchMs / nativeAsync8Ms).toFixed(2)}x, default ${(nativeSyncBatchMs / nativeAsyncDefaultMs).toFixed(2)}x`,
  );

  console.log(`\n${count} signatures (${MSG_LEN}B message) — verifyEd25519 (per-sig)`);
  let wasmPerMs = null;
  if (wasm) {
    wasmPerMs = await timeRuns("wasm sync", runs, () => {
      const out = wasm.verify_ed25519(batch);
      assert.equal(out.length, count);
    });
  }
  const nativeSyncPerMs = await timeRuns("native sync (1T)", runs, () => {
    const out = native.verifyEd25519(batch);
    assert.equal(out.length, count);
  });
  const nativeAsyncPer8Ms = await timeRuns("native async (maxThreads: 8)", runs, async () => {
    const out = await native.verifyEd25519Async(batch, 8);
    assert.equal(out.length, count);
  });
  const nativeAsyncPerDefaultMs = await timeRuns(`native async (default ${cpuCount})`, runs, async () => {
    const out = await native.verifyEd25519Async(batch);
    assert.equal(out.length, count);
  });

  const wasmPerPart = wasmPerMs !== null ? `vs wasm: ${(wasmPerMs / nativeAsyncPerDefaultMs).toFixed(2)}x, ` : "";
  console.log(
    `  speedup (${wasmPerPart}vs native sync): maxThreads=8 ${(nativeSyncPerMs / nativeAsyncPer8Ms).toFixed(2)}x, default ${(nativeSyncPerMs / nativeAsyncPerDefaultMs).toFixed(2)}x`,
  );
}
