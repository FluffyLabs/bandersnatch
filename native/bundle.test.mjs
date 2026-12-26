import assert from "node:assert/strict";
import { cp, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { bandersnatch, ed25519, initAll, reedSolomon } from "../dist/index.js";
import bundle from "../dist/package.json" with { type: "json" };
import workspace from "../package.json" with { type: "json" };
import bandersnatchPkg from "../bandersnatch/package.json" with { type: "json" };
import darwin from "../bandersnatch/npm/darwin-arm64/package.json" with { type: "json" };
import linuxArm64 from "../bandersnatch/npm/linux-arm64-gnu/package.json" with { type: "json" };
import linuxX64 from "../bandersnatch/npm/linux-x64-gnu/package.json" with { type: "json" };

await initAll();

test("optional native packages use the exact release version", () => {
  for (const platform of [darwin, linuxArm64, linuxX64]) {
    assert.equal(platform.version, bundle.version);
    assert.equal(bundle.optionalDependencies[platform.name], platform.version);
    assert.equal(bandersnatchPkg.optionalDependencies[platform.name], platform.version);
    assert.equal(workspace.optionalDependencies[platform.name], platform.version);
  }
});

test("Bandersnatch init() loads local WASM in Node without the native package", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "bandersnatch-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  for (const path of [
    "bandersnatch/package.json",
    "bandersnatch/dist",
    "bandersnatch/wasm-binding/pkg",
    "dist",
  ]) {
    await cp(new URL(`../${path}`, import.meta.url), join(dir, path), { recursive: true });
  }
  const standalone = await import(pathToFileURL(join(dir, "bandersnatch/dist/index.js")));
  const bundled = await import(pathToFileURL(join(dir, "dist/index.js")));
  const seed = new Uint8Array(32);
  const expected = new Uint8Array(bandersnatch.derivePublicKey(seed));
  for (const init of [standalone.default, bundled.bandersnatch.default]) {
    const api = await init();
    assert.equal(api.isNativeBinding(), false);
    assert.deepEqual(api.derivePublicKey(seed), expected);
  }
});

test("native and standalone WASM bundles produce the same JAM seal", async (t) => {
  assert.equal(bandersnatch.isNativeBinding(), true, bandersnatch.getNativeBindingError());

  // Load a second copy outside the workspace without the optional native package.
  const dir = await mkdtemp(join(tmpdir(), "typeberry-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await cp(new URL("../dist/", import.meta.url), dir, { recursive: true });
  const wasm = await import(pathToFileURL(join(dir, "index.js")));
  await wasm.initAll();
  assert.equal(wasm.bandersnatch.isNativeBinding(), false);

  const encoder = new TextEncoder();
  const seed = encoder.encode("example seed");
  const input = encoder.encode("example input");
  const aux = encoder.encode("example aux data");
  const seal = bandersnatch.generateSeal(seed, input, aux);
  assert.equal(seal[0], 0);
  assert.equal(seal.length, 1 + 96);
  assert.deepEqual(wasm.bandersnatch.generateSeal(seed, input, aux), new Uint8Array(seal));
});

test("native and WASM async multi-validator batch Ring VRF match sync output and errors", async (t) => {
  const RING_SIGNATURE_SIZE = 784;
  const RECORD_SIZE = 1 + RING_SIGNATURE_SIZE;
  // status (1B) + VRF output (32B) + Pedersen proof (160B) are deterministic;
  // the trailing Plonk ring proof (592B) includes fresh ZK hiding randomness per call.
  const DETERMINISTIC_PREFIX_LEN = 1 + 32 + 160;
  const SEED_LEN = 32;
  const INPUT_LEN = 36;

  const assertBatchParity = (api, ringSize, ringKeys, inputsData, numInputs, actual, expected) => {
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

    const commitmentResult = api.ringCommitment(ringKeys);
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

    const actualVerify = new Uint8Array(api.batchVerifyTickets(ringSize, commitment, actualTickets, INPUT_LEN));
    const expectedVerify = new Uint8Array(api.batchVerifyTickets(ringSize, commitment, expectedTickets, INPUT_LEN));
    assert.equal(actualVerify[0], 0);
    assert.equal(expectedVerify[0], 0);
    assert.deepEqual(actualVerify, expectedVerify);
  };

  const makeFixture = (api, ringSize, indices, numInputs) => {
    const seeds = Array.from({ length: ringSize }, (_, i) => {
      const seed = new Uint8Array(SEED_LEN);
      new DataView(seed.buffer).setUint32(0, i, true);
      return seed;
    });
    const ringKeys = new Uint8Array(ringSize * 32);
    for (let i = 0; i < ringSize; i++) {
      const derived = api.derivePublicKey(seeds[i]);
      assert.equal(derived[0], 0);
      ringKeys.set(derived.subarray(1), i * 32);
    }
    const secretSeedsData = new Uint8Array(indices.length * SEED_LEN);
    for (let i = 0; i < indices.length; i++) {
      secretSeedsData.set(seeds[indices[i] % ringSize], i * SEED_LEN);
    }
    const inputsData = new Uint8Array(numInputs * INPUT_LEN);
    for (let attempt = 0; attempt < numInputs; attempt++) {
      const offset = attempt * INPUT_LEN;
      inputsData.fill(0xcd, offset, offset + 32);
      new DataView(inputsData.buffer, offset + 32, 4).setUint32(0, attempt, true);
    }
    return { ringKeys, indices: Uint32Array.from(indices), secretSeedsData, inputsData };
  };

  // Load a second copy outside the workspace without the optional native package.
  const dir = await mkdtemp(join(tmpdir(), "typeberry-async-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await cp(new URL("../dist/", import.meta.url), dir, { recursive: true });
  const wasm = await import(pathToFileURL(join(dir, "index.js")));
  const wasmApi = await wasm.bandersnatch.default();
  assert.equal(wasmApi.isNativeBinding(), false);
  assert.equal(bandersnatch.isNativeBinding(), true);

  const fx = makeFixture(bandersnatch, 6, [0, 2, 4], 2);
  const nativeSync = bandersnatch.batchGenerateRingVrfForValidators(
    fx.ringKeys,
    fx.indices,
    fx.secretSeedsData,
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
  );
  const nativeAsync = await bandersnatch.batchGenerateRingVrfForValidatorsAsync(
    fx.ringKeys,
    fx.indices,
    fx.secretSeedsData,
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
    { maxThreads: 2 },
  );
  const wasmSync = wasmApi.batchGenerateRingVrfForValidators(
    fx.ringKeys,
    fx.indices,
    fx.secretSeedsData,
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
  );
  const wasmAsync = await wasm.bandersnatch.batchGenerateRingVrfForValidatorsAsync(
    fx.ringKeys,
    fx.indices,
    fx.secretSeedsData,
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
  );

  assert.equal(nativeSync.length, 3 * 2 * RECORD_SIZE);
  assertBatchParity(bandersnatch, 6, fx.ringKeys, fx.inputsData, 2, nativeAsync, nativeSync);
  assertBatchParity(wasmApi, 6, fx.ringKeys, fx.inputsData, 2, wasmSync, nativeSync);
  assertBatchParity(wasmApi, 6, fx.ringKeys, fx.inputsData, 2, wasmAsync, nativeSync);

  // Verify parity on metadata errors and out-of-range key indices.
  const oob = makeFixture(bandersnatch, 6, [1, 99], 2);
  for (const api of [bandersnatch, wasmApi]) {
    const mismatch = await api.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      Uint32Array.from([0]),
      fx.secretSeedsData,
      SEED_LEN,
      fx.inputsData,
      INPUT_LEN,
    );
    assert.deepEqual(new Uint8Array(mismatch), Uint8Array.of(1));

    const zeroSeedLen = await api.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      fx.indices,
      fx.secretSeedsData,
      0,
      fx.inputsData,
      INPUT_LEN,
    );
    assert.deepEqual(new Uint8Array(zeroSeedLen), Uint8Array.of(1));

    const oobSync = api.batchGenerateRingVrfForValidators(
      oob.ringKeys,
      oob.indices,
      oob.secretSeedsData,
      SEED_LEN,
      oob.inputsData,
      INPUT_LEN,
    );
    const oobAsync = await api.batchGenerateRingVrfForValidatorsAsync(
      oob.ringKeys,
      oob.indices,
      oob.secretSeedsData,
      SEED_LEN,
      oob.inputsData,
      INPUT_LEN,
    );
    assertBatchParity(api, 6, oob.ringKeys, oob.inputsData, 2, oobAsync, oobSync);

    // Caller mutation isolation: inputs are snapshotted at invocation on both native and WASM.
    for (const wrap of [(b) => new Uint8Array(b), (b) => Buffer.from(b)]) {
      const mutRingKeys = wrap(fx.ringKeys);
      const mutIndices = new Uint32Array(fx.indices);
      const mutSeeds = wrap(fx.secretSeedsData);
      const mutInputs = wrap(fx.inputsData);
      const pendingGen = api.batchGenerateRingVrfForValidatorsAsync(
        mutRingKeys,
        mutIndices,
        mutSeeds,
        SEED_LEN,
        mutInputs,
        INPUT_LEN,
      );
      mutRingKeys.fill(0xff);
      mutIndices.fill(0xffffffff);
      mutSeeds.fill(0xff);
      mutInputs.fill(0xff);
      assertBatchParity(api, 6, fx.ringKeys, fx.inputsData, 2, await pendingGen, nativeSync);
    }

    await assert.rejects(
      () =>
        api.batchGenerateRingVrfForValidatorsAsync(
          fx.ringKeys,
          [-1],
          fx.secretSeedsData,
          SEED_LEN,
          fx.inputsData,
          INPUT_LEN,
        ),
      RangeError,
    );
    await assert.rejects(
      () =>
        api.batchGenerateRingVrfForValidatorsAsync(
          fx.ringKeys,
          fx.indices,
          fx.secretSeedsData,
          SEED_LEN,
          fx.inputsData,
          INPUT_LEN,
          { maxThreads: 0 },
        ),
      RangeError,
    );

    const customReason = new Error("custom abort reason");
    const preAborted = new AbortController();
    preAborted.abort(customReason);
    await assert.rejects(
      () =>
        api.batchGenerateRingVrfForValidatorsAsync(
          fx.ringKeys,
          fx.indices,
          fx.secretSeedsData,
          SEED_LEN,
          fx.inputsData,
          INPUT_LEN,
          { signal: preAborted.signal },
        ),
      (err) => err === customReason,
    );

    const queuedAbort = new AbortController();
    const promise = api.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      fx.indices,
      fx.secretSeedsData,
      SEED_LEN,
      fx.inputsData,
      INPUT_LEN,
      { signal: queuedAbort.signal },
    );
    queuedAbort.abort();
    await assert.rejects(
      () => promise,
      (err) => err?.name === "AbortError",
    );
  }

  // Non-blocking event loop on native async full-ring shard.
  const shardIndices = Array.from({ length: 16 }, (_, i) => i);
  const shard = makeFixture(bandersnatch, 1023, shardIndices, 2);
  let ticks = 0;
  const interval = setInterval(() => {
    ticks++;
  }, 5);
  try {
    const res = await bandersnatch.batchGenerateRingVrfForValidatorsAsync(
      shard.ringKeys,
      shard.indices,
      shard.secretSeedsData,
      SEED_LEN,
      shard.inputsData,
      INPUT_LEN,
      { maxThreads: 4 },
    );
    assert.equal(res.length, shardIndices.length * 2 * RECORD_SIZE);
  } finally {
    clearInterval(interval);
  }
  assert.ok(ticks >= 2, `Expected multiple event-loop ticks, got ${ticks}`);

  // Empty validators and empty inputs return empty Uint8Array on both native and WASM.
  for (const api of [bandersnatch, wasmApi]) {
    const emptyValidators = await api.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      Uint32Array.from([]),
      new Uint8Array(0),
      SEED_LEN,
      fx.inputsData,
      INPUT_LEN,
    );
    assert.equal(emptyValidators.length, 0);

    const emptyInputs = await api.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      fx.indices,
      fx.secretSeedsData,
      SEED_LEN,
      new Uint8Array(0),
      INPUT_LEN,
    );
    assert.equal(emptyInputs.length, 0);
  }

  // Caller signal.onabort handler is preserved on native completion and abort.
  const sentinel = () => {};
  const liveCtrl = new AbortController();
  liveCtrl.signal.onabort = sentinel;
  const completedWithSignal = await bandersnatch.batchGenerateRingVrfForValidatorsAsync(
    fx.ringKeys,
    fx.indices,
    fx.secretSeedsData,
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
    { signal: liveCtrl.signal },
  );
  assert.equal(completedWithSignal.length, 3 * 2 * RECORD_SIZE);
  assert.equal(liveCtrl.signal.onabort, sentinel);

  const abortCtrl = new AbortController();
  abortCtrl.signal.onabort = sentinel;
  abortCtrl.abort();
  await assert.rejects(
    () =>
      bandersnatch.batchGenerateRingVrfForValidatorsAsync(
        fx.ringKeys,
        fx.indices,
        fx.secretSeedsData,
        SEED_LEN,
        fx.inputsData,
        INPUT_LEN,
        { signal: abortCtrl.signal },
      ),
    (err) => err?.name === "AbortError",
  );
  assert.equal(abortCtrl.signal.onabort, sentinel);

  // Calling on an uninitialized module rejects cleanly instead of throwing synchronously.
  const uninitDir = await mkdtemp(join(tmpdir(), "typeberry-uninit-"));
  t.after(() => rm(uninitDir, { recursive: true, force: true }));
  await cp(new URL("../dist/", import.meta.url), uninitDir, { recursive: true });
  const uninit = await import(pathToFileURL(join(uninitDir, "index.js")));
  await assert.rejects(
    () =>
      uninit.bandersnatch.batchGenerateRingVrfForValidatorsAsync(
        fx.ringKeys,
        fx.indices,
        fx.secretSeedsData,
        SEED_LEN,
        fx.inputsData,
        INPUT_LEN,
      ),
    /not initialized/,
  );

  // batchVerifyTicketsAsync: parity across native/WASM sync/async, errors, AbortSignal, and non-blocking event loop.
  const commitment = bandersnatch.ringCommitment(fx.ringKeys).subarray(1);
  const itemSize = RING_SIGNATURE_SIZE + INPUT_LEN;
  const ticketsData = new Uint8Array(6 * itemSize);
  for (let i = 0; i < 6; i++) {
    const srcOffset = i * RECORD_SIZE;
    const dstOffset = i * itemSize;
    const inputOffset = (i % 2) * INPUT_LEN;
    ticketsData.set(nativeSync.subarray(srcOffset + 1, srcOffset + RECORD_SIZE), dstOffset);
    ticketsData.set(fx.inputsData.subarray(inputOffset, inputOffset + INPUT_LEN), dstOffset + RING_SIGNATURE_SIZE);
  }
  const verifyNativeSync = bandersnatch.batchVerifyTickets(6, commitment, ticketsData, INPUT_LEN);
  const verifyNativeAsync = await bandersnatch.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, { maxThreads: 2 });
  const verifyWasmSync = wasmApi.batchVerifyTickets(6, commitment, ticketsData, INPUT_LEN);
  const verifyWasmAsync = await wasm.bandersnatch.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN);
  assert.equal(verifyNativeSync[0], 0);
  assert.deepEqual(new Uint8Array(verifyNativeAsync), new Uint8Array(verifyNativeSync));
  assert.deepEqual(new Uint8Array(verifyWasmSync), new Uint8Array(verifyNativeSync));
  assert.deepEqual(new Uint8Array(verifyWasmAsync), new Uint8Array(verifyNativeSync));

  const tampered = new Uint8Array(ticketsData);
  tampered[tampered.length - 1] ^= 0xff;
  const badCommitment = new Uint8Array(16).fill(0xab);
  for (const api of [bandersnatch, wasmApi]) {
    for (const [comm, data] of [
      [commitment, tampered],
      [badCommitment, ticketsData],
      [commitment, new Uint8Array(0)],
      [badCommitment, new Uint8Array(0)],
    ]) {
      assert.deepEqual(
        new Uint8Array(await api.batchVerifyTicketsAsync(6, comm, data, INPUT_LEN)),
        new Uint8Array(api.batchVerifyTickets(6, comm, data, INPUT_LEN)),
      );
    }

    // Caller mutation isolation: inputs are snapshotted at invocation on both native and WASM.
    for (const wrap of [(b) => new Uint8Array(b), (b) => Buffer.from(b)]) {
      const mutComm = wrap(commitment);
      const mutTickets = wrap(ticketsData);
      const pendingVerify = api.batchVerifyTicketsAsync(6, mutComm, mutTickets, INPUT_LEN);
      mutComm.fill(0xff);
      mutTickets.fill(0xff);
      assert.deepEqual(new Uint8Array(await pendingVerify), new Uint8Array(verifyNativeSync));
    }

    await assert.rejects(
      () => api.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, { maxThreads: 0 }),
      RangeError,
    );

    const customReason = new Error("verify abort reason");
    const preAbortedVerify = new AbortController();
    preAbortedVerify.abort(customReason);
    await assert.rejects(
      () => api.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, { signal: preAbortedVerify.signal }),
      (err) => err === customReason,
    );

    const queuedVerifyAbort = new AbortController();
    const verifyPromise = api.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, {
      signal: queuedVerifyAbort.signal,
    });
    queuedVerifyAbort.abort();
    await assert.rejects(
      () => verifyPromise,
      (err) => err?.name === "AbortError",
    );
  }

  const verifyAbortCtrl = new AbortController();
  verifyAbortCtrl.signal.onabort = sentinel;
  await bandersnatch.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, { signal: verifyAbortCtrl.signal });
  assert.equal(verifyAbortCtrl.signal.onabort, sentinel);

  await assert.rejects(
    () => uninit.bandersnatch.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN),
    /not initialized/,
  );

  // Non-blocking event loop on native async full-ring verification.
  const verifyShardIndices = Array.from({ length: 64 }, (_, i) => i);
  const verifyShard = makeFixture(bandersnatch, 1023, verifyShardIndices, 2);
  const verifyShardGen = await bandersnatch.batchGenerateRingVrfForValidatorsAsync(
    verifyShard.ringKeys,
    verifyShard.indices,
    verifyShard.secretSeedsData,
    SEED_LEN,
    verifyShard.inputsData,
    INPUT_LEN,
  );
  const verifyShardCommitment = bandersnatch.ringCommitment(verifyShard.ringKeys).subarray(1);
  const verifyShardTickets = new Uint8Array(verifyShardIndices.length * 2 * itemSize);
  for (let i = 0; i < verifyShardIndices.length * 2; i++) {
    const srcOffset = i * RECORD_SIZE;
    const dstOffset = i * itemSize;
    const inputOffset = (i % 2) * INPUT_LEN;
    verifyShardTickets.set(verifyShardGen.subarray(srcOffset + 1, srcOffset + RECORD_SIZE), dstOffset);
    verifyShardTickets.set(verifyShard.inputsData.subarray(inputOffset, inputOffset + INPUT_LEN), dstOffset + RING_SIGNATURE_SIZE);
  }
  let verifyTicks = 0;
  const verifyInterval = setInterval(() => {
    verifyTicks++;
  }, 5);
  try {
    const verified = await bandersnatch.batchVerifyTicketsAsync(
      1023,
      verifyShardCommitment,
      verifyShardTickets,
      INPUT_LEN,
      { maxThreads: 1 },
    );
    assert.equal(verified[0], 0);
  } finally {
    clearInterval(verifyInterval);
  }
  assert.ok(verifyTicks >= 1, `Expected event-loop ticks during verification, got ${verifyTicks}`);
});

test("Ed25519 verifies the empty message from RFC 8032", () => {
  const record = Buffer.from(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" +
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" +
    "00", "hex"
  );
  assert.equal(ed25519.verify_ed25519_batch(record), true);
  record[32] ^= 1;
  assert.equal(ed25519.verify_ed25519_batch(record), false);
});

test("Reed-Solomon recovers original shards from parity alone", () => {
  const { ShardsCollection, encode, decode } = reedSolomon;
  const data = Uint8Array.from({ length: 3 * 64 }, (_, i) => i);
  const parity = encode(5, new ShardsCollection(64, data));
  const indices = parity.take_indices();
  const restored = decode(3, 5, new ShardsCollection(64, parity.take_data(), indices));
  assert.deepEqual(restored.take_data(), data);
});
