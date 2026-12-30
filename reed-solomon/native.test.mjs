import assert from "node:assert/strict";
import { test } from "node:test";
import { getNativePackageName, loadNativeBinding } from "./src/native.ts";

function encodeIndicesLe(indices) {
  const bytes = new Uint8Array(indices.length * 2);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < indices.length; i++) {
    view.setUint16(i * 2, indices[i], true);
  }
  return bytes;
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

function makeShards(count, shardLen) {
  const data = new Uint8Array(count * shardLen);
  for (let i = 0; i < data.length; i++) {
    data[i] = (i * 31 + 7) & 0xff;
  }
  return data;
}

test("maps supported platforms to native package names", () => {
  assert.equal(getNativePackageName("darwin", "arm64"), "@typeberry/reed-solomon-native-darwin-arm64");
  assert.equal(getNativePackageName("linux", "arm64"), "@typeberry/reed-solomon-native-linux-arm64-gnu");
  assert.equal(getNativePackageName("linux", "x64"), "@typeberry/reed-solomon-native-linux-x64-gnu");
  assert.equal(getNativePackageName("win32", "x64"), undefined);
});

test("native sync and async encode/decode round-trip tiny and JAM full (342+681) parameters", async () => {
  const native = await loadNativeBinding();

  // Tiny 3 + 5 shards of 64B
  const tinyData = Uint8Array.from({ length: 3 * 64 }, (_, i) => i);
  const syncEnc = native.encode(5, 64, tinyData);
  const asyncEnc = await native.encodeAsync(5, 64, tinyData);
  assert.equal(syncEnc.shardLen, 64);
  assert.deepEqual(new Uint8Array(asyncEnc.data), new Uint8Array(syncEnc.data));
  assert.deepEqual(new Uint8Array(asyncEnc.indices), new Uint8Array(syncEnc.indices));
  assert.deepEqual(decodeIndicesLe(syncEnc.indices), Uint16Array.from([3, 4, 5, 6, 7]));

  const syncDec = native.decode(3, 5, 64, syncEnc.data, syncEnc.indices);
  const asyncDec = await native.decodeAsync(3, 5, 64, asyncEnc.data, asyncEnc.indices);
  assert.deepEqual(new Uint8Array(syncDec.data), tinyData);
  assert.deepEqual(new Uint8Array(asyncDec.data), tinyData);
  assert.deepEqual(decodeIndicesLe(syncDec.indices), Uint16Array.from([0, 1, 2]));

  // JAM full spec: 342 original -> 681 recovery shards of 684B
  const origCount = 342;
  const recCount = 681;
  const shardLen = 684;
  const jamData = makeShards(origCount, shardLen);
  const jamSyncEnc = native.encode(recCount, shardLen, jamData);
  const jamAsyncEnc = await native.encodeAsync(recCount, shardLen, jamData);
  assert.deepEqual(new Uint8Array(jamAsyncEnc.data), new Uint8Array(jamSyncEnc.data));

  // Recover strictly from 342 parity shards
  const parityBytes = new Uint8Array(jamSyncEnc.data);
  const parityIndices = decodeIndicesLe(jamSyncEnc.indices);
  const subsetData = new Uint8Array(origCount * shardLen);
  const subsetIndices = new Uint16Array(origCount);
  for (let i = 0; i < origCount; i++) {
    const pick = i * 2 < recCount ? i * 2 : 1;
    subsetData.set(parityBytes.subarray(pick * shardLen, (pick + 1) * shardLen), i * shardLen);
    subsetIndices[i] = parityIndices[pick];
  }
  const jamDec = await native.decodeAsync(origCount, recCount, shardLen, subsetData, encodeIndicesLe(subsetIndices));
  assert.deepEqual(new Uint8Array(jamDec.data), jamData);
});

test("native async isolates mutated buffers, handles subarrays, validates errors, and supports AbortSignal", async () => {
  const native = await loadNativeBinding();
  const data = makeShards(6, 128);
  const expected = native.encode(10, 128, data);

  // Mutation isolation
  const mutData = new Uint8Array(data);
  const pendingEnc = native.encodeAsync(10, 128, mutData);
  mutData.fill(0xff);
  assert.deepEqual(new Uint8Array((await pendingEnc).data), new Uint8Array(expected.data));

  // Subarray with non-zero byteOffset
  const pad = 11;
  const padded = new Uint8Array(data.length + pad * 2);
  padded.fill(0xaa);
  padded.set(data, pad);
  const sub = padded.subarray(pad, pad + data.length);
  assert.deepEqual(new Uint8Array((await native.encodeAsync(10, 128, sub)).data), new Uint8Array(expected.data));

  // Invalid inputs throw / reject cleanly without panicking
  assert.throws(() => native.encode(5, 0, data));
  assert.throws(() => native.encode(5, 64, data.subarray(0, 65)));
  assert.throws(() => native.encode(5, 128, data, encodeIndicesLe([1, 0, 2, 3, 4, 5])));
  assert.throws(() => native.encode(5, 63, makeShards(6, 63))); // odd shard size
  assert.throws(() => native.decode(6, 10, 128, data, new Uint8Array([0, 1, 2]))); // odd indices byte length
  assert.throws(() => native.decode(6, 10, 128, data, encodeIndicesLe([0, 0, 1, 2, 3, 4]))); // duplicate index
  await assert.rejects(() => native.encodeAsync(5, 0, data));
  await assert.rejects(() => native.decodeAsync(6, 10, 128, data.subarray(0, 128), encodeIndicesLe([0])));

  // Concurrent overlapping encodeAsync and decodeAsync calls via Promise.all
  const [encA, encB, decA, decB] = await Promise.all([
    native.encodeAsync(10, 128, data),
    native.encodeAsync(10, 128, data),
    native.decodeAsync(6, 10, 128, expected.data.subarray(0, 6 * 128), expected.indices.subarray(0, 6 * 2)),
    native.decodeAsync(6, 10, 128, expected.data.subarray(0, 6 * 128), expected.indices.subarray(0, 6 * 2)),
  ]);
  assert.deepEqual(new Uint8Array(encA.data), new Uint8Array(expected.data));
  assert.deepEqual(new Uint8Array(encB.data), new Uint8Array(expected.data));
  assert.deepEqual(new Uint8Array(decA.data), data);
  assert.deepEqual(new Uint8Array(decB.data), data);

  // Mixed original + recovery decode (only 1 missing shard restored)
  const mixedData = new Uint8Array(6 * 128);
  mixedData.set(data.subarray(0, 5 * 128), 0); // original shards 0..4
  mixedData.set(expected.data.subarray(0, 128), 5 * 128); // recovery shard 6
  const mixedRes = await native.decodeAsync(6, 10, 128, mixedData, encodeIndicesLe([0, 1, 2, 3, 4, 6]));
  assert.deepEqual(decodeIndicesLe(mixedRes.indices), Uint16Array.from([5]));
  assert.deepEqual(new Uint8Array(mixedRes.data), data.subarray(5 * 128, 6 * 128));

  // Pre-aborted AbortSignal
  const preAborted = new AbortController();
  preAborted.abort();
  await assert.rejects(
    () => native.encodeAsync(10, 128, data, null, preAborted.signal),
    (err) => err?.name === "AbortError",
  );
  await assert.rejects(
    () => native.decodeAsync(6, 10, 128, expected.data, expected.indices, preAborted.signal),
    (err) => err?.name === "AbortError",
  );

  // Non-blocking event loop on heavy multi-MB encode (342 original -> 681 recovery x 4104B = ~4.2MB)
  const heavyData = makeShards(342, 4104);
  let ticks = 0;
  const interval = setInterval(() => {
    ticks++;
  }, 1);
  try {
    const res = await native.encodeAsync(681, 4104, heavyData);
    assert.equal(res.data.length, 681 * 4104);
  } finally {
    clearInterval(interval);
  }
  assert.ok(ticks >= 1, `Expected event-loop ticks during heavy encode, got ${ticks}`);
});
