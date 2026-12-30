import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { availableParallelism } from "node:os";
import { test } from "node:test";
import { getNativePackageName, loadNativeBinding } from "./src/native.ts";

// SPKI DER prefix for Ed25519 public key is 12 bytes, followed by 32-byte raw key.
function extractRawPublicKey(publicKey) {
  const der = publicKey.export({ format: "der", type: "spki" });
  return der.subarray(der.length - 32);
}

function makeRecord(message) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const rawPub = extractRawPublicKey(publicKey);
  const sig = sign(null, message, privateKey);
  assert.equal(rawPub.length, 32);
  assert.equal(sig.length, 64);
  assert.ok(message.length <= 255);

  const record = new Uint8Array(32 + 64 + 1 + message.length);
  record.set(rawPub, 0);
  record.set(sig, 32);
  record[96] = message.length;
  record.set(message, 97);
  return record;
}

function makeBatch(count, msgLen = 45) {
  const recLen = 32 + 64 + 1 + msgLen;
  const batch = new Uint8Array(count * recLen);
  for (let i = 0; i < count; i++) {
    const msg = new Uint8Array(msgLen);
    for (let j = 0; j < msgLen; j++) {
      msg[j] = (i + j) & 0xff;
    }
    batch.set(makeRecord(msg), i * recLen);
  }
  return { batch, recLen };
}

test("maps supported platforms to native package names", () => {
  assert.equal(getNativePackageName("darwin", "arm64"), "@typeberry/ed25519-native-darwin-arm64");
  assert.equal(getNativePackageName("linux", "arm64"), "@typeberry/ed25519-native-linux-arm64-gnu");
  assert.equal(getNativePackageName("linux", "x64"), "@typeberry/ed25519-native-linux-x64-gnu");
  assert.equal(getNativePackageName("win32", "x64"), undefined);
});

test("loads the native binding and verifies RFC 8032 and JAM vectors", async () => {
  const native = await loadNativeBinding();
  const rfc8032 = Buffer.from(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" +
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" +
      "00",
    "hex",
  );
  assert.deepEqual(new Uint8Array(native.verifyEd25519(rfc8032)), Uint8Array.of(1));
  assert.equal(native.verifyEd25519Batch(rfc8032), true);

  const tampered = new Uint8Array(rfc8032);
  tampered[32] ^= 1;
  assert.deepEqual(new Uint8Array(native.verifyEd25519(tampered)), Uint8Array.of(0));
  assert.equal(native.verifyEd25519Batch(tampered), false);

  // Single-record async path + ZIP-215 small-order acceptance & non-canonical s >= l rejection.
  assert.deepEqual(new Uint8Array(await native.verifyEd25519Async(rfc8032, 2)), Uint8Array.of(1));
  assert.equal(await native.verifyEd25519BatchAsync(rfc8032, 2), true);
  assert.deepEqual(new Uint8Array(await native.verifyEd25519Async(tampered, 2)), Uint8Array.of(0));
  assert.equal(await native.verifyEd25519BatchAsync(tampered, 2), false);

  const zip215SmallOrder = new Uint8Array(32 + 64 + 1 + 4);
  zip215SmallOrder[0] = 1; // A = identity point
  zip215SmallOrder[32] = 1; // R = identity point, s = 0
  zip215SmallOrder[96] = 4;
  zip215SmallOrder.set(Buffer.from("test"), 97);
  assert.deepEqual(new Uint8Array(await native.verifyEd25519Async(zip215SmallOrder, 2)), Uint8Array.of(1));
  assert.equal(await native.verifyEd25519BatchAsync(zip215SmallOrder, 2), true);

  const nonCanonicalS = new Uint8Array(zip215SmallOrder);
  nonCanonicalS.set(Buffer.from("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", "hex"), 64);
  assert.deepEqual(new Uint8Array(await native.verifyEd25519Async(nonCanonicalS, 2)), Uint8Array.of(0));
  assert.equal(await native.verifyEd25519BatchAsync(nonCanonicalS, 2), false);

  // Mixed variable-length messages (0B, 1B, 45B, 255B) in a single batch.
  const varRecs = [0, 1, 45, 255].map((len, i) => {
    const msg = new Uint8Array(len).fill(i + 1);
    return makeRecord(msg);
  });
  const varBatch = Buffer.concat(varRecs);
  assert.deepEqual(new Uint8Array(await native.verifyEd25519Async(varBatch, 2)), Uint8Array.of(1, 1, 1, 1));
  assert.equal(await native.verifyEd25519BatchAsync(varBatch, 2), true);
});

test("verifyEd25519Async and verifyEd25519BatchAsync match sync across valid, invalid, mixed, and truncated inputs", async () => {
  const native = await loadNativeBinding();
  const { batch, recLen } = makeBatch(100, 45);

  const expectedSync = new Uint8Array(native.verifyEd25519(batch));
  assert.equal(expectedSync.length, 100);
  assert.ok(expectedSync.every((v) => v === 1));
  assert.equal(native.verifyEd25519Batch(batch), true);

  for (const maxThreads of [undefined, 1, 2, 4]) {
    assert.deepEqual(new Uint8Array(await native.verifyEd25519Async(batch, maxThreads)), expectedSync);
    assert.equal(await native.verifyEd25519BatchAsync(batch, maxThreads), true);
  }

  // Mixed invalid signatures + invalid public key
  const mixed = new Uint8Array(batch);
  mixed[0 * recLen + 32] ^= 0xff; // invalid sig at 0
  mixed[50 * recLen + 0] ^= 0xff; // corrupted key at 50
  mixed[99 * recLen + 97] ^= 0xff; // corrupted message at 99
  const expectedMixed = new Uint8Array(native.verifyEd25519(mixed));
  assert.equal(expectedMixed[0], 0);
  assert.equal(expectedMixed[50], 0);
  assert.equal(expectedMixed[99], 0);
  assert.equal(expectedMixed[1], 1);

  for (const maxThreads of [undefined, 1, 4]) {
    assert.deepEqual(new Uint8Array(await native.verifyEd25519Async(mixed, maxThreads)), expectedMixed);
    assert.equal(await native.verifyEd25519BatchAsync(mixed, maxThreads), false);
  }

  // Edge cases: empty, short header, valid + truncated header, valid + truncated message
  const cases = [
    new Uint8Array(0),
    batch.subarray(0, 10),
    batch.subarray(0, recLen + 15),
    batch.subarray(0, recLen * 2 - 5),
  ];
  for (const data of cases) {
    const syncPer = new Uint8Array(native.verifyEd25519(data));
    const syncBatch = native.verifyEd25519Batch(data);
    assert.deepEqual(new Uint8Array(await native.verifyEd25519Async(data, 2)), syncPer);
    assert.equal(await native.verifyEd25519BatchAsync(data, 2), syncBatch);
  }

  // maxThreads === 0 rejects cleanly
  await assert.rejects(() => native.verifyEd25519Async(batch, 0), /maxThreads/);
  await assert.rejects(() => native.verifyEd25519BatchAsync(batch, 0), /maxThreads/);
});

test("async verification isolates mutated buffers, handles subarray offsets, and supports concurrency", async () => {
  const native = await loadNativeBinding();
  const { batch } = makeBatch(64, 32);
  const expected = new Uint8Array(native.verifyEd25519(batch));

  // Caller mutation isolation
  const mutA = new Uint8Array(batch);
  const mutB = new Uint8Array(batch);
  const pA = native.verifyEd25519Async(mutA, 2);
  const pB = native.verifyEd25519BatchAsync(mutB, 2);
  mutA.fill(0xff);
  mutB.fill(0xff);
  assert.deepEqual(new Uint8Array(await pA), expected);
  assert.equal(await pB, true);

  // Non-zero byteOffset subarray
  const pad = 9;
  const padded = new Uint8Array(batch.length + pad * 2);
  padded.fill(0xaa);
  padded.set(batch, pad);
  const sub = padded.subarray(pad, pad + batch.length);
  assert.deepEqual(new Uint8Array(await native.verifyEd25519Async(sub, 2)), expected);
  assert.equal(await native.verifyEd25519BatchAsync(sub, 2), true);

  // Concurrent overlapping calls via Promise.all
  const [resPer1, resPer2, resBatch1, resBatch2] = await Promise.all([
    native.verifyEd25519Async(batch, 2),
    native.verifyEd25519Async(batch, 4),
    native.verifyEd25519BatchAsync(batch, 2),
    native.verifyEd25519BatchAsync(batch, 4),
  ]);
  assert.deepEqual(new Uint8Array(resPer1), expected);
  assert.deepEqual(new Uint8Array(resPer2), expected);
  assert.equal(resBatch1, true);
  assert.equal(resBatch2, true);
});

test("async verification does not block the event loop and supports AbortSignal cancellation", async () => {
  const native = await loadNativeBinding();
  // Repeat 1023 valid records to create a heavy multi-millisecond workload on 1 thread.
  const { batch: base } = makeBatch(1023, 45);
  const heavy = new Uint8Array(base.length * 4);
  for (let i = 0; i < 4; i++) {
    heavy.set(base, i * base.length);
  }

  let ticks = 0;
  const interval = setInterval(() => {
    ticks++;
  }, 5);
  try {
    const ok = await native.verifyEd25519BatchAsync(heavy, 1);
    assert.equal(ok, true);
  } finally {
    clearInterval(interval);
  }
  assert.ok(ticks >= 2, `Expected multiple event-loop ticks during verification, got ${ticks}`);

  // Pre-aborted signal
  const preAborted = new AbortController();
  preAborted.abort();
  await assert.rejects(
    () => native.verifyEd25519Async(base, 2, preAborted.signal),
    (err) => err?.name === "AbortError",
  );
  await assert.rejects(
    () => native.verifyEd25519BatchAsync(base, 2, preAborted.signal),
    (err) => err?.name === "AbortError",
  );

  // Mid-batch cancellation on heavy single-threaded workload
  const midBatchPer = new AbortController();
  const timerPer = setTimeout(() => midBatchPer.abort(), 5);
  try {
    await assert.rejects(
      () => native.verifyEd25519Async(heavy, 1, midBatchPer.signal),
      (err) => err?.name === "AbortError",
    );
  } finally {
    clearTimeout(timerPer);
  }

  const midBatchAll = new AbortController();
  const timerAll = setTimeout(() => midBatchAll.abort(), 5);
  try {
    await assert.rejects(
      () => native.verifyEd25519BatchAsync(heavy, 1, midBatchAll.signal),
      (err) => err?.name === "AbortError",
    );
  } finally {
    clearTimeout(timerAll);
  }
});

test("concurrent cold-start async Ed25519 verification with maxThreads does not deadlock", () => {
  const { batch } = makeBatch(64, 45);
  const payload = Buffer.from(batch).toString("base64");
  const subPoolThreads = Math.max(1, Math.min(4, availableParallelism() - 1));
  const threadCaps = [...new Set([subPoolThreads, 1, 2, 4])];
  const nodeArgs = [...process.execArgv.filter((arg) => arg !== "--test"), "--input-type=module", "-e"];

  const script = `
    import assert from "node:assert/strict";
    import fs from "node:fs";
    import { loadNativeBinding } from "./src/native.ts";
    const native = await loadNativeBinding();
    const data = Buffer.from(fs.readFileSync(0, "utf8"), "base64");
    const maxThreads = Number(process.env.MAX_THREADS);
    const [perA, perB, allA, allB] = await Promise.all([
      native.verifyEd25519Async(data, maxThreads),
      native.verifyEd25519Async(data, maxThreads),
      native.verifyEd25519BatchAsync(data, maxThreads),
      native.verifyEd25519BatchAsync(data, maxThreads),
    ]);
    assert.equal(perA.length, 64);
    assert.equal(perB.length, 64);
    assert.ok(perA.every((v) => v === 1));
    assert.ok(perB.every((v) => v === 1));
    assert.equal(allA, true);
    assert.equal(allB, true);
  `;

  for (let trial = 0; trial < 4; trial++) {
    const maxThreads = threadCaps[trial % threadCaps.length];
    const res = spawnSync(process.execPath, [...nodeArgs, script], {
      cwd: new URL(".", import.meta.url),
      input: payload,
      encoding: "utf8",
      timeout: 15_000,
      env: { ...process.env, MAX_THREADS: String(maxThreads) },
    });
    assert.equal(res.error, undefined, `trial ${trial} failed: ${res.error?.message}`);
    assert.equal(res.signal, null, `trial ${trial} terminated by ${res.signal}\n${res.stderr}`);
    assert.equal(res.status, 0, `trial ${trial} exited ${res.status}\n${res.stderr}`);
  }
});
