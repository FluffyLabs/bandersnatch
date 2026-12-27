import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { availableParallelism } from "node:os";
import { test } from "node:test";
import { getNativePackageName, loadNativeBinding } from "./src/native.ts";

const RING_SIGNATURE_SIZE = 784;
const RECORD_SIZE = 1 + RING_SIGNATURE_SIZE;
// status (1B) + VRF output (32B) + Pedersen proof (160B) are deterministic;
// the trailing Plonk ring proof (592B) includes fresh ZK hiding randomness per call.
const DETERMINISTIC_PREFIX_LEN = 1 + 32 + 160;
const INPUT_LEN = 36;
const SEED_LEN = 32;

function assertBatchParity(native, ringSize, ringKeys, inputsData, numInputs, actual, expected) {
  const actualBytes = new Uint8Array(actual);
  const expectedBytes = new Uint8Array(expected);
  assert.equal(actualBytes.length, expectedBytes.length);
  assert.equal(actualBytes.length % RECORD_SIZE, 0);

  const numRecords = actualBytes.length / RECORD_SIZE;
  const okIndices = [];
  for (let i = 0; i < numRecords; i++) {
    const offset = i * RECORD_SIZE;
    const actualRec = actualBytes.subarray(offset, offset + RECORD_SIZE);
    const expectedRec = expectedBytes.subarray(offset, offset + RECORD_SIZE);
    assert.equal(actualRec[0], expectedRec[0], `status mismatch at record ${i}`);
    if (actualRec[0] === 1) {
      assert.deepEqual(actualRec, expectedRec, `error record mismatch at record ${i}`);
    } else {
      assert.equal(actualRec[0], 0, `unexpected status byte ${actualRec[0]} at record ${i}`);
      assert.deepEqual(
        actualRec.subarray(0, DETERMINISTIC_PREFIX_LEN),
        expectedRec.subarray(0, DETERMINISTIC_PREFIX_LEN),
        `deterministic prefix mismatch at record ${i}`,
      );
      okIndices.push(i);
    }
  }

  if (okIndices.length === 0) {
    return;
  }

  const commitmentResult = native.ringCommitment(ringKeys);
  assert.equal(commitmentResult[0], 0);
  const commitment = commitmentResult.subarray(1);
  const itemSize = RING_SIGNATURE_SIZE + INPUT_LEN;
  const actualTickets = new Uint8Array(okIndices.length * itemSize);
  const expectedTickets = new Uint8Array(okIndices.length * itemSize);
  for (let pos = 0; pos < okIndices.length; pos++) {
    const recIdx = okIndices[pos];
    const srcOffset = recIdx * RECORD_SIZE;
    const dstOffset = pos * itemSize;
    const inputOffset = (recIdx % numInputs) * INPUT_LEN;
    actualTickets.set(actualBytes.subarray(srcOffset + 1, srcOffset + RECORD_SIZE), dstOffset);
    actualTickets.set(inputsData.subarray(inputOffset, inputOffset + INPUT_LEN), dstOffset + RING_SIGNATURE_SIZE);
    expectedTickets.set(expectedBytes.subarray(srcOffset + 1, srcOffset + RECORD_SIZE), dstOffset);
    expectedTickets.set(inputsData.subarray(inputOffset, inputOffset + INPUT_LEN), dstOffset + RING_SIGNATURE_SIZE);
  }

  const actualVerify = new Uint8Array(native.batchVerifyTickets(ringSize, commitment, actualTickets, INPUT_LEN));
  const expectedVerify = new Uint8Array(native.batchVerifyTickets(ringSize, commitment, expectedTickets, INPUT_LEN));
  assert.equal(actualVerify[0], 0);
  assert.equal(expectedVerify[0], 0);
  assert.deepEqual(actualVerify, expectedVerify);
}

function makeRingFixture(native, ringSize, proverIndices, numInputs) {
  const seeds = Array.from({ length: ringSize }, (_, i) => {
    const seed = new Uint8Array(SEED_LEN);
    new DataView(seed.buffer).setUint32(0, i, true);
    return seed;
  });

  const ringKeys = new Uint8Array(ringSize * 32);
  for (let i = 0; i < ringSize; i++) {
    const derived = native.derivePublicKey(seeds[i]);
    assert.equal(derived[0], 0);
    ringKeys.set(derived.subarray(1), i * 32);
  }

  const proverKeyIndicesData = new Uint8Array(proverIndices.length * 4);
  const indicesView = new DataView(proverKeyIndicesData.buffer);
  const secretSeedsData = new Uint8Array(proverIndices.length * SEED_LEN);
  for (let i = 0; i < proverIndices.length; i++) {
    const idx = proverIndices[i];
    indicesView.setUint32(i * 4, idx, true);
    secretSeedsData.set(seeds[idx % ringSize], i * SEED_LEN);
  }

  const inputsData = new Uint8Array(numInputs * INPUT_LEN);
  for (let attempt = 0; attempt < numInputs; attempt++) {
    const offset = attempt * INPUT_LEN;
    inputsData.fill(0xcd, offset, offset + 32);
    new DataView(inputsData.buffer, offset + 32, 4).setUint32(0, attempt, true);
  }

  return {
    ringKeys,
    proverKeyIndicesData,
    secretSeedsData,
    inputsData,
    numInputs,
  };
}

test("maps supported platforms to native package names", () => {
  assert.equal(getNativePackageName("darwin", "arm64"), "@typeberry/bandersnatch-native-darwin-arm64");
  assert.equal(getNativePackageName("linux", "arm64"), "@typeberry/bandersnatch-native-linux-arm64-gnu");
  assert.equal(getNativePackageName("linux", "x64"), "@typeberry/bandersnatch-native-linux-x64-gnu");
  assert.equal(getNativePackageName("win32", "x64"), undefined);
});

test("loads the native binding for the current host and verifies a seal", async () => {
  const native = await loadNativeBinding();
  const encoder = new TextEncoder();
  const seed = encoder.encode("example seed");
  const input = encoder.encode("example input");
  const aux = encoder.encode("example aux data");

  const pubKeyResult = native.derivePublicKey(seed);
  assert.equal(pubKeyResult[0], 0);
  assert.equal(pubKeyResult.length, 1 + 32);

  const sealResult = native.generateSeal(seed, input, aux);
  assert.equal(sealResult[0], 0);
  assert.equal(sealResult.length, 1 + 96);

  const verifyResult = native.verifySeal(pubKeyResult.subarray(1), sealResult.subarray(1), input, aux);
  assert.equal(verifyResult[0], 0);
  assert.equal(verifyResult.length, 1 + 32);

  const outputHash = native.vrfOutputHash(seed, input);
  assert.deepEqual(new Uint8Array(verifyResult), new Uint8Array(outputHash));
});

test("batchGenerateRingVrfForValidatorsAsync matches sync output and verifies", async () => {
  const native = await loadNativeBinding();
  const indices = [0, 1, 2, 3, 4, 5];
  const fx = makeRingFixture(native, 6, indices, 2);
  const expected = native.batchGenerateRingVrfForValidators(
    fx.ringKeys,
    fx.proverKeyIndicesData,
    fx.secretSeedsData,
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
  );

  assert.equal(expected.length, indices.length * fx.numInputs * RECORD_SIZE);
  for (const maxThreads of [undefined, 1, 4]) {
    const actual = await native.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      fx.proverKeyIndicesData,
      fx.secretSeedsData,
      SEED_LEN,
      fx.inputsData,
      INPUT_LEN,
      maxThreads,
    );
    assertBatchParity(native, 6, fx.ringKeys, fx.inputsData, fx.numInputs, actual, expected);
  }

  // Single validator across multiple inputs exercises the fine-grained work queue.
  const single = makeRingFixture(native, 6, [2], 3);
  const expectedSingle = native.batchGenerateRingVrfForValidators(
    single.ringKeys,
    single.proverKeyIndicesData,
    single.secretSeedsData,
    SEED_LEN,
    single.inputsData,
    INPUT_LEN,
  );
  const actualSingle = await native.batchGenerateRingVrfForValidatorsAsync(
    single.ringKeys,
    single.proverKeyIndicesData,
    single.secretSeedsData,
    SEED_LEN,
    single.inputsData,
    INPUT_LEN,
    3,
  );
  assertBatchParity(native, 6, single.ringKeys, single.inputsData, single.numInputs, actualSingle, expectedSingle);
});

test("batchGenerateRingVrfForValidatorsAsync handles invalid inputs and errors", async () => {
  const native = await loadNativeBinding();
  const fx = makeRingFixture(native, 6, [1, 3], 2);

  // Zero seed length, misaligned seeds, mismatched counts, and misaligned indices return [0x01].
  const badCases = [
    [fx.proverKeyIndicesData, fx.secretSeedsData, 0],
    [fx.proverKeyIndicesData, fx.secretSeedsData.subarray(0, fx.secretSeedsData.length - 1), SEED_LEN],
    [fx.proverKeyIndicesData.subarray(0, 4), fx.secretSeedsData, SEED_LEN],
    [fx.proverKeyIndicesData.subarray(0, fx.proverKeyIndicesData.length - 1), fx.secretSeedsData, SEED_LEN],
  ];

  for (const [indicesData, seedsData, seedLen] of badCases) {
    const syncRes = native.batchGenerateRingVrfForValidators(
      fx.ringKeys,
      indicesData,
      seedsData,
      seedLen,
      fx.inputsData,
      INPUT_LEN,
    );
    const asyncRes = await native.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      indicesData,
      seedsData,
      seedLen,
      fx.inputsData,
      INPUT_LEN,
      2,
    );
    assert.deepEqual(new Uint8Array(syncRes), Uint8Array.of(1));
    assert.deepEqual(new Uint8Array(asyncRes), Uint8Array.of(1));
  }

  // Out-of-range prover key index produces per-record error matching sync.
  const oob = makeRingFixture(native, 6, [1, 99, 3], 2);
  const oobSync = native.batchGenerateRingVrfForValidators(
    oob.ringKeys,
    oob.proverKeyIndicesData,
    oob.secretSeedsData,
    SEED_LEN,
    oob.inputsData,
    INPUT_LEN,
  );
  const oobAsync = await native.batchGenerateRingVrfForValidatorsAsync(
    oob.ringKeys,
    oob.proverKeyIndicesData,
    oob.secretSeedsData,
    SEED_LEN,
    oob.inputsData,
    INPUT_LEN,
    4,
  );
  assertBatchParity(native, 6, oob.ringKeys, oob.inputsData, oob.numInputs, oobAsync, oobSync);
  assert.equal(oobAsync[0], 0);
  assert.equal(oobAsync[2 * RECORD_SIZE], 1);
  assert.equal(oobAsync[3 * RECORD_SIZE], 1);
  assert.equal(oobAsync[4 * RECORD_SIZE], 0);

  // maxThreads === 0 rejects cleanly.
  await assert.rejects(
    () =>
      native.batchGenerateRingVrfForValidatorsAsync(
        fx.ringKeys,
        fx.proverKeyIndicesData,
        fx.secretSeedsData,
        SEED_LEN,
        fx.inputsData,
        INPUT_LEN,
        0,
      ),
    /maxThreads/,
  );
});

test("batchGenerateRingVrfForValidatorsAsync does not block the event loop", async () => {
  const native = await loadNativeBinding();
  const indices = Array.from({ length: 16 }, (_, i) => i);
  const fx = makeRingFixture(native, 1023, indices, 2);

  let ticks = 0;
  const interval = setInterval(() => {
    ticks++;
  }, 5);
  try {
    const result = await native.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      fx.proverKeyIndicesData,
      fx.secretSeedsData,
      SEED_LEN,
      fx.inputsData,
      INPUT_LEN,
      4,
    );
    assert.equal(result.length, indices.length * fx.numInputs * RECORD_SIZE);
    for (let i = 0; i < indices.length * fx.numInputs; i++) {
      assert.equal(result[i * RECORD_SIZE], 0);
    }
  } finally {
    clearInterval(interval);
  }

  assert.ok(ticks >= 2, `Expected multiple event-loop ticks while generating, got ${ticks}`);
});

test("batchGenerateRingVrfForValidatorsAsync supports AbortSignal cancellation", async () => {
  const native = await loadNativeBinding();
  const indices = Array.from({ length: 64 }, (_, i) => i);
  const fx = makeRingFixture(native, 1023, indices, 2);

  const preAborted = new AbortController();
  preAborted.abort();
  await assert.rejects(
    () =>
      native.batchGenerateRingVrfForValidatorsAsync(
        fx.ringKeys,
        fx.proverKeyIndicesData,
        fx.secretSeedsData,
        SEED_LEN,
        fx.inputsData,
        INPUT_LEN,
        2,
        preAborted.signal,
      ),
    (err) => err?.name === "AbortError",
  );

  const midBatch = new AbortController();
  const timer = setTimeout(() => midBatch.abort(), 25);
  try {
    await assert.rejects(
      () =>
        native.batchGenerateRingVrfForValidatorsAsync(
          fx.ringKeys,
          fx.proverKeyIndicesData,
          fx.secretSeedsData,
          SEED_LEN,
          fx.inputsData,
          INPUT_LEN,
          2,
          midBatch.signal,
        ),
      (err) => err?.name === "AbortError",
    );
  } finally {
    clearTimeout(timer);
  }
});

function buildTicketsData(ringBatchOutput, inputsData, numInputs) {
  const numRecords = ringBatchOutput.length / RECORD_SIZE;
  const itemSize = RING_SIGNATURE_SIZE + INPUT_LEN;
  const ticketsData = new Uint8Array(numRecords * itemSize);
  for (let i = 0; i < numRecords; i++) {
    const srcOffset = i * RECORD_SIZE;
    assert.equal(ringBatchOutput[srcOffset], 0, `record ${i} failed`);
    const dstOffset = i * itemSize;
    const inputOffset = (i % numInputs) * INPUT_LEN;
    ticketsData.set(ringBatchOutput.subarray(srcOffset + 1, srcOffset + RECORD_SIZE), dstOffset);
    ticketsData.set(inputsData.subarray(inputOffset, inputOffset + INPUT_LEN), dstOffset + RING_SIGNATURE_SIZE);
  }
  return ticketsData;
}

test("batchGenerateRingVrfForValidatorsAsync handles empty, mutated, subarray, and concurrent calls", async () => {
  const native = await loadNativeBinding();
  const fx = makeRingFixture(native, 6, [0, 2, 4], 2);

  // Empty validators and empty inputs (with non-zero input len) yield empty buffers.
  const emptyValidators = await native.batchGenerateRingVrfForValidatorsAsync(
    fx.ringKeys,
    new Uint8Array(0),
    new Uint8Array(0),
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
    2,
  );
  assert.equal(emptyValidators.length, 0);

  const emptyInputs = await native.batchGenerateRingVrfForValidatorsAsync(
    fx.ringKeys,
    fx.proverKeyIndicesData,
    fx.secretSeedsData,
    SEED_LEN,
    new Uint8Array(0),
    INPUT_LEN,
    2,
  );
  assert.equal(emptyInputs.length, 0);

  const expected = native.batchGenerateRingVrfForValidators(
    fx.ringKeys,
    fx.proverKeyIndicesData,
    fx.secretSeedsData,
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
  );

  // Caller mutation isolation: inputs are snapshotted before returning the Promise.
  const mutRingKeys = new Uint8Array(fx.ringKeys);
  const mutIndices = new Uint8Array(fx.proverKeyIndicesData);
  const mutSeeds = new Uint8Array(fx.secretSeedsData);
  const mutInputs = new Uint8Array(fx.inputsData);
  const pendingMutated = native.batchGenerateRingVrfForValidatorsAsync(
    mutRingKeys,
    mutIndices,
    mutSeeds,
    SEED_LEN,
    mutInputs,
    INPUT_LEN,
    2,
  );
  mutRingKeys.fill(0xff);
  mutIndices.fill(0xff);
  mutSeeds.fill(0xff);
  mutInputs.fill(0xff);
  const mutResult = await pendingMutated;
  assertBatchParity(native, 6, fx.ringKeys, fx.inputsData, fx.numInputs, mutResult, expected);

  // Non-zero byteOffset subarrays.
  const wrapWithPadding = (bytes, pad = 7) => {
    const buf = new Uint8Array(bytes.length + pad * 2);
    buf.fill(0xaa);
    buf.set(bytes, pad);
    return buf.subarray(pad, pad + bytes.length);
  };
  const subResult = await native.batchGenerateRingVrfForValidatorsAsync(
    wrapWithPadding(fx.ringKeys),
    wrapWithPadding(fx.proverKeyIndicesData),
    wrapWithPadding(fx.secretSeedsData),
    SEED_LEN,
    wrapWithPadding(fx.inputsData),
    INPUT_LEN,
    2,
  );
  assertBatchParity(native, 6, fx.ringKeys, fx.inputsData, fx.numInputs, subResult, expected);

  // Concurrent overlapping calls via Promise.all.
  const [resA, resB] = await Promise.all([
    native.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      fx.proverKeyIndicesData,
      fx.secretSeedsData,
      SEED_LEN,
      fx.inputsData,
      INPUT_LEN,
      2,
    ),
    native.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      fx.proverKeyIndicesData,
      fx.secretSeedsData,
      SEED_LEN,
      fx.inputsData,
      INPUT_LEN,
      2,
    ),
  ]);
  assertBatchParity(native, 6, fx.ringKeys, fx.inputsData, fx.numInputs, resA, expected);
  assertBatchParity(native, 6, fx.ringKeys, fx.inputsData, fx.numInputs, resB, expected);
});

test("batchVerifyTicketsAsync matches sync, handles edge cases, concurrency, event loop, and cancellation", async () => {
  const native = await loadNativeBinding();
  const fx = makeRingFixture(native, 6, [0, 1, 2, 3, 4, 5], 2);
  const generated = await native.batchGenerateRingVrfForValidatorsAsync(
    fx.ringKeys,
    fx.proverKeyIndicesData,
    fx.secretSeedsData,
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
    4,
  );
  const commitment = native.ringCommitment(fx.ringKeys).subarray(1);
  const ticketsData = buildTicketsData(generated, fx.inputsData, fx.numInputs);
  const expected = native.batchVerifyTickets(6, commitment, ticketsData, INPUT_LEN);
  assert.equal(expected[0], 0);
  assert.equal(expected.length, 1 + 12 * 32);

  for (const maxThreads of [undefined, 1, 4]) {
    const actual = await native.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, maxThreads);
    assert.deepEqual(new Uint8Array(actual), new Uint8Array(expected));
  }

  // Tampered ticket, invalid commitment, truncated bytes, and empty batches match sync byte-for-byte.
  const tampered = new Uint8Array(ticketsData);
  tampered[tampered.length - 1] ^= 0xff;
  const badCommitment = new Uint8Array(16).fill(0xab);
  const truncated = ticketsData.subarray(0, ticketsData.length - 5);
  for (const [comm, data] of [
    [commitment, tampered],
    [badCommitment, ticketsData],
    [commitment, truncated],
    [commitment, new Uint8Array(0)],
    [badCommitment, new Uint8Array(0)],
  ]) {
    const syncCase = native.batchVerifyTickets(6, comm, data, INPUT_LEN);
    const asyncCase = await native.batchVerifyTicketsAsync(6, comm, data, INPUT_LEN, 2);
    assert.deepEqual(new Uint8Array(asyncCase), new Uint8Array(syncCase));
  }

  // maxThreads === 0 rejects cleanly.
  await assert.rejects(() => native.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, 0), /maxThreads/);

  // Caller mutation isolation.
  const mutComm = new Uint8Array(commitment);
  const mutTickets = new Uint8Array(ticketsData);
  const pendingMut = native.batchVerifyTicketsAsync(6, mutComm, mutTickets, INPUT_LEN, 2);
  mutComm.fill(0xff);
  mutTickets.fill(0xff);
  assert.deepEqual(new Uint8Array(await pendingMut), new Uint8Array(expected));

  // Non-zero byteOffset subarrays.
  const wrapWithPadding = (bytes, pad = 5) => {
    const buf = new Uint8Array(bytes.length + pad * 2);
    buf.fill(0xee);
    buf.set(bytes, pad);
    return buf.subarray(pad, pad + bytes.length);
  };
  const subVerified = await native.batchVerifyTicketsAsync(
    6,
    wrapWithPadding(commitment),
    wrapWithPadding(ticketsData),
    INPUT_LEN,
    2,
  );
  assert.deepEqual(new Uint8Array(subVerified), new Uint8Array(expected));

  // Concurrent overlapping calls via Promise.all.
  const [verA, verB] = await Promise.all([
    native.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, 2),
    native.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, 2),
  ]);
  assert.deepEqual(new Uint8Array(verA), new Uint8Array(expected));
  assert.deepEqual(new Uint8Array(verB), new Uint8Array(expected));

  // Pre-aborted AbortSignal rejects with AbortError.
  const preAborted = new AbortController();
  preAborted.abort();
  await assert.rejects(
    () => native.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, 2, preAborted.signal),
    (err) => err?.name === "AbortError",
  );

  // Full-ring batch: non-blocking event loop + mid-batch AbortSignal cancellation.
  const fullIndices = Array.from({ length: 128 }, (_, i) => i);
  const fullFx = makeRingFixture(native, 1023, fullIndices, 2);
  const fullGen = await native.batchGenerateRingVrfForValidatorsAsync(
    fullFx.ringKeys,
    fullFx.proverKeyIndicesData,
    fullFx.secretSeedsData,
    SEED_LEN,
    fullFx.inputsData,
    INPUT_LEN,
  );
  const fullCommitment = native.ringCommitment(fullFx.ringKeys).subarray(1);
  const fullTickets = buildTicketsData(fullGen, fullFx.inputsData, fullFx.numInputs);

  let ticks = 0;
  const interval = setInterval(() => {
    ticks++;
  }, 5);
  try {
    const res = await native.batchVerifyTicketsAsync(1023, fullCommitment, fullTickets, INPUT_LEN, 1);
    assert.equal(res[0], 0);
    assert.equal(res.length, 1 + fullIndices.length * 2 * 32);
  } finally {
    clearInterval(interval);
  }
  assert.ok(ticks >= 1, `Expected event-loop ticks during verification, got ${ticks}`);

  const midBatch = new AbortController();
  const timer = setTimeout(() => midBatch.abort(), 15);
  try {
    await assert.rejects(
      () => native.batchVerifyTicketsAsync(1023, fullCommitment, fullTickets, INPUT_LEN, 1, midBatch.signal),
      (err) => err?.name === "AbortError",
    );
  } finally {
    clearTimeout(timer);
  }
});

test("concurrent cold-start async batch generation and verification with maxThreads do not deadlock", async () => {
  const native = await loadNativeBinding();
  const fx = makeRingFixture(native, 1023, [0], 1);
  const commitment = native.ringCommitment(fx.ringKeys).subarray(1);
  const generated = native.batchGenerateRingVrfForValidators(
    fx.ringKeys,
    fx.proverKeyIndicesData,
    fx.secretSeedsData,
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
  );
  const ticket = buildTicketsData(generated, fx.inputsData, fx.numInputs);

  const payload = JSON.stringify({
    ringKeys: Buffer.from(fx.ringKeys).toString("base64"),
    proverKeyIndicesData: Buffer.from(fx.proverKeyIndicesData).toString("base64"),
    secretSeedsData: Buffer.from(fx.secretSeedsData).toString("base64"),
    inputsData: Buffer.from(fx.inputsData).toString("base64"),
    commitment: Buffer.from(commitment).toString("base64"),
    ticket: Buffer.from(ticket).toString("base64"),
  });

  const subPoolThreads = Math.max(1, Math.min(4, availableParallelism() - 1));
  const threadCaps = [...new Set([subPoolThreads, 2, 4, 8])];
  const nodeArgs = [...process.execArgv.filter((arg) => arg !== "--test"), "--input-type=module", "-e"];

  const generateScript = `
    import assert from "node:assert/strict";
    import fs from "node:fs";
    import { loadNativeBinding } from "./src/native.ts";
    const native = await loadNativeBinding();
    const data = JSON.parse(fs.readFileSync(0, "utf8"));
    const ringKeys = Buffer.from(data.ringKeys, "base64");
    const proverKeyIndicesData = Buffer.from(data.proverKeyIndicesData, "base64");
    const secretSeedsData = Buffer.from(data.secretSeedsData, "base64");
    const inputsData = Buffer.from(data.inputsData, "base64");
    const maxThreads = Number(process.env.MAX_THREADS);
    const results = await Promise.all(
      [0, 1, 2, 3].map(() =>
        native.batchGenerateRingVrfForValidatorsAsync(
          ringKeys,
          proverKeyIndicesData,
          secretSeedsData,
          ${SEED_LEN},
          inputsData,
          ${INPUT_LEN},
          maxThreads,
        ),
      ),
    );
    for (const res of results) {
      assert.equal(res.length, ${RECORD_SIZE});
      assert.equal(res[0], 0);
    }
  `;

  const verifyScript = `
    import assert from "node:assert/strict";
    import fs from "node:fs";
    import { loadNativeBinding } from "./src/native.ts";
    const native = await loadNativeBinding();
    const data = JSON.parse(fs.readFileSync(0, "utf8"));
    const commitment = Buffer.from(data.commitment, "base64");
    const ticket = Buffer.from(data.ticket, "base64");
    const maxThreads = Number(process.env.MAX_THREADS);
    const results = await Promise.all(
      [0, 1, 2, 3].map(() =>
        native.batchVerifyTicketsAsync(1023, commitment, ticket, ${INPUT_LEN}, maxThreads),
      ),
    );
    for (const res of results) {
      assert.equal(res.length, 33);
      assert.equal(res[0], 0);
    }
  `;

  for (const [label, script] of [
    ["generate", generateScript],
    ["verify", verifyScript],
  ]) {
    for (let trial = 0; trial < 8; trial++) {
      const maxThreads = threadCaps[trial % threadCaps.length];
      const res = spawnSync(process.execPath, [...nodeArgs, script], {
        cwd: new URL(".", import.meta.url),
        input: payload,
        encoding: "utf8",
        timeout: 15_000,
        env: { ...process.env, MAX_THREADS: String(maxThreads) },
      });
      assert.equal(
        res.error,
        undefined,
        `${label} trial ${trial} (maxThreads=${maxThreads}) failed: ${res.error?.message}`,
      );
      assert.equal(
        res.signal,
        null,
        `${label} trial ${trial} (maxThreads=${maxThreads}) terminated by ${res.signal}\n${res.stderr}`,
      );
      assert.equal(
        res.status,
        0,
        `${label} trial ${trial} (maxThreads=${maxThreads}) exited ${res.status}\n${res.stderr}`,
      );
    }
  }
});
