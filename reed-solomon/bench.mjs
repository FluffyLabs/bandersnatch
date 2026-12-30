import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { performance } from "node:perf_hooks";
import { loadNativeBinding } from "./src/native.ts";

function makeShards(count, shardLen) {
  const data = new Uint8Array(count * shardLen);
  for (let i = 0; i < data.length; i++) {
    data[i] = (i * 31 + 7) & 0xff;
  }
  return data;
}

function decodeIndicesLe(bytes) {
  const count = bytes.length / 2;
  const indices = new Uint16Array(count);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let i = 0; i < count; i++) {
    indices[i] = view.getUint16(i * 2, true);
  }
  return indices;
}

function encodeIndicesLe(indices) {
  const bytes = new Uint8Array(indices.length * 2);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < indices.length; i++) {
    view.setUint16(i * 2, indices[i], true);
  }
  return bytes;
}

async function tryLoadWasm() {
  const wasmJsUrl = new URL("./wasm-binding/pkg/reed_solomon_wasm.js", import.meta.url);
  const wasmBinUrl = new URL("./wasm-binding/pkg/reed_solomon_wasm_bg.wasm", import.meta.url);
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
  console.log(`  ${label.padEnd(28)} ${avgMs.toFixed(2).padStart(9)} ms (avg of ${runs})`);
  return avgMs;
}

const native = await loadNativeBinding();
const wasm = await tryLoadWasm();
console.log(`WASM build available: ${wasm ? "yes" : "no (run npm run build:wasm to compare)"}`);

const cases = [
  { name: "JAM tiny (2+4 x 684B)", orig: 2, rec: 4, shardLen: 684, runs: 50 },
  { name: "JAM segment (342+681 x 12B)", orig: 342, rec: 681, shardLen: 12, runs: 30 },
  { name: "JAM chunk (342+681 x 684B)", orig: 342, rec: 681, shardLen: 684, runs: 15 },
  { name: "JAM work-pkg (342+681 x 4104B)", orig: 342, rec: 681, shardLen: 4104, runs: 10 },
];

for (const c of cases) {
  const data = makeShards(c.orig, c.shardLen);
  const enc = native.encode(c.rec, c.shardLen, data);
  const allIndices = decodeIndicesLe(enc.indices);
  const parityBytes = new Uint8Array(enc.data);
  const subsetData = new Uint8Array(c.orig * c.shardLen);
  const subsetIndices = new Uint16Array(c.orig);
  for (let i = 0; i < c.orig; i++) {
    subsetData.set(parityBytes.subarray(i * c.shardLen, (i + 1) * c.shardLen), i * c.shardLen);
    subsetIndices[i] = allIndices[i];
  }
  const subsetIndicesLe = encodeIndicesLe(subsetIndices);

  console.log(`\n${c.name} — encode`);
  let wasmEncMs = null;
  if (wasm) {
    wasmEncMs = await timeRuns("wasm sync", c.runs, () => {
      const out = wasm.encode(c.rec, new wasm.ShardsCollection(c.shardLen, data));
      out.take_data();
    });
  }
  const nativeEncMs = await timeRuns("native sync (SIMD)", c.runs, () => {
    const out = native.encode(c.rec, c.shardLen, data);
    assert.equal(out.data.length, c.rec * c.shardLen);
  });
  await timeRuns("native async (SIMD)", c.runs, async () => {
    const out = await native.encodeAsync(c.rec, c.shardLen, data);
    assert.equal(out.data.length, c.rec * c.shardLen);
  });
  if (wasmEncMs !== null) {
    console.log(`  native SIMD speedup vs wasm: ${(wasmEncMs / nativeEncMs).toFixed(2)}x`);
  }

  console.log(`\n${c.name} — decode (all original missing)`);
  let wasmDecMs = null;
  if (wasm) {
    wasmDecMs = await timeRuns("wasm sync", c.runs, () => {
      const out = wasm.decode(c.orig, c.rec, new wasm.ShardsCollection(c.shardLen, subsetData, subsetIndices));
      out.take_data();
    });
  }
  const nativeDecMs = await timeRuns("native sync (SIMD)", c.runs, () => {
    const out = native.decode(c.orig, c.rec, c.shardLen, subsetData, subsetIndicesLe);
    assert.equal(out.data.length, c.orig * c.shardLen);
  });
  await timeRuns("native async (SIMD)", c.runs, async () => {
    const out = await native.decodeAsync(c.orig, c.rec, c.shardLen, subsetData, subsetIndicesLe);
    assert.equal(out.data.length, c.orig * c.shardLen);
  });
  if (wasmDecMs !== null) {
    console.log(`  native SIMD speedup vs wasm: ${(wasmDecMs / nativeDecMs).toFixed(2)}x`);
  }
}
