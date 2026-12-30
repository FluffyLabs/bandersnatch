import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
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
import ed25519Pkg from "../ed25519/package.json" with { type: "json" };
import ed25519Darwin from "../ed25519/npm/darwin-arm64/package.json" with { type: "json" };
import ed25519LinuxArm64 from "../ed25519/npm/linux-arm64-gnu/package.json" with { type: "json" };
import ed25519LinuxX64 from "../ed25519/npm/linux-x64-gnu/package.json" with { type: "json" };
import reedSolomonPkg from "../reed-solomon/package.json" with { type: "json" };
import reedSolomonDarwin from "../reed-solomon/npm/darwin-arm64/package.json" with { type: "json" };
import reedSolomonLinuxArm64 from "../reed-solomon/npm/linux-arm64-gnu/package.json" with { type: "json" };
import reedSolomonLinuxX64 from "../reed-solomon/npm/linux-x64-gnu/package.json" with { type: "json" };

await initAll();

test("optional native packages use the exact release version", () => {
  for (const platform of [darwin, linuxArm64, linuxX64]) {
    assert.equal(platform.version, bundle.version);
    assert.equal(bundle.optionalDependencies[platform.name], platform.version);
    assert.equal(bandersnatchPkg.optionalDependencies[platform.name], platform.version);
    assert.equal(workspace.optionalDependencies[platform.name], platform.version);
  }
  for (const platform of [ed25519Darwin, ed25519LinuxArm64, ed25519LinuxX64]) {
    assert.equal(platform.version, bundle.version);
    assert.equal(bundle.optionalDependencies[platform.name], platform.version);
    assert.equal(ed25519Pkg.optionalDependencies[platform.name], platform.version);
    assert.equal(workspace.optionalDependencies[platform.name], platform.version);
  }
  for (const platform of [reedSolomonDarwin, reedSolomonLinuxArm64, reedSolomonLinuxX64]) {
    assert.equal(platform.version, bundle.version);
    assert.equal(bundle.optionalDependencies[platform.name], platform.version);
    assert.equal(reedSolomonPkg.optionalDependencies[platform.name], platform.version);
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
    for (const invalidMaxThreads of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 0x1_0000_0000]) {
      await assert.rejects(
        () =>
          api.batchGenerateRingVrfForValidatorsAsync(
            fx.ringKeys,
            fx.indices,
            fx.secretSeedsData,
            SEED_LEN,
            fx.inputsData,
            INPUT_LEN,
            { maxThreads: invalidMaxThreads },
          ),
        RangeError,
      );
    }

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

    for (const invalidMaxThreads of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 0x1_0000_0000]) {
      await assert.rejects(
        () => api.batchVerifyTicketsAsync(6, commitment, ticketsData, INPUT_LEN, { maxThreads: invalidMaxThreads }),
        RangeError,
      );
    }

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
  const [bsInitA, bsInitB] = await Promise.all([
    uninit.bandersnatch.default(),
    uninit.bandersnatch.default(),
  ]);
  assert.equal(bsInitA.isNativeBinding(), false);
  assert.equal(bsInitB.isNativeBinding(), false);
  assert.equal(uninit.bandersnatch.isInitialized(), true);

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

test("Ed25519 init() loads local WASM in Node without the native package", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "ed25519-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  for (const path of [
    "ed25519/package.json",
    "ed25519/dist",
    "ed25519/wasm-binding/pkg",
    "dist",
  ]) {
    await cp(new URL(`../${path}`, import.meta.url), join(dir, path), { recursive: true });
  }
  const standalone = await import(pathToFileURL(join(dir, "ed25519/dist/index.js")));
  const bundled = await import(pathToFileURL(join(dir, "dist/index.js")));
  const record = Buffer.from(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" +
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" +
    "00",
    "hex",
  );
  for (const init of [standalone.default, bundled.ed25519.default]) {
    const api = await init();
    assert.equal(api.isNativeBinding(), false);
    assert.deepEqual(new Uint8Array(api.verify_ed25519(record)), Uint8Array.of(1));
    assert.equal(api.verify_ed25519_batch(record), true);
  }
});

test("Ed25519 verifies the empty message from RFC 8032", () => {
  assert.equal(ed25519.isNativeBinding(), true, ed25519.getNativeBindingError());
  const record = Buffer.from(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" +
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" +
    "00", "hex"
  );
  assert.equal(ed25519.verify_ed25519_batch(record), true);
  assert.deepEqual(new Uint8Array(ed25519.verify_ed25519(record)), Uint8Array.of(1));
  record[32] ^= 1;
  assert.equal(ed25519.verify_ed25519_batch(record), false);
  assert.deepEqual(new Uint8Array(ed25519.verify_ed25519(record)), Uint8Array.of(0));
});

test("native and WASM async Ed25519 batch verification match sync, errors, AbortSignal, and event loop", async (t) => {
  const makeBatch = (count, msgLen = 45) => {
    const recLen = 32 + 64 + 1 + msgLen;
    const data = new Uint8Array(count * recLen);
    for (let i = 0; i < count; i++) {
      const { publicKey, privateKey } = generateKeyPairSync("ed25519");
      const der = publicKey.export({ format: "der", type: "spki" });
      const rawPub = der.subarray(der.length - 32);
      const msg = new Uint8Array(msgLen);
      for (let j = 0; j < msgLen; j++) {
        msg[j] = (i + j) & 0xff;
      }
      const sig = sign(null, msg, privateKey);
      const offset = i * recLen;
      data.set(rawPub, offset);
      data.set(sig, offset + 32);
      data[offset + 96] = msgLen;
      data.set(msg, offset + 97);
    }
    return { data, recLen };
  };

  const dir = await mkdtemp(join(tmpdir(), "typeberry-ed25519-async-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await cp(new URL("../dist/", import.meta.url), dir, { recursive: true });
  const wasm = await import(pathToFileURL(join(dir, "index.js")));
  const wasmApi = await wasm.ed25519.default();
  assert.equal(wasmApi.isNativeBinding(), false);
  assert.equal(ed25519.isNativeBinding(), true);

  const { data: validBatch, recLen } = makeBatch(32, 45);
  const mixedBatch = new Uint8Array(validBatch);
  mixedBatch[0 * recLen + 32] ^= 0xff;
  mixedBatch[15 * recLen + 0] ^= 0xff;
  const truncatedBatch = validBatch.subarray(0, recLen * 2 + 17);

  // Independently verify expected outputs before comparing across sync/async/WASM backends.
  const expectedValidPer = new Uint8Array(32).fill(1);
  const expectedMixedPer = new Uint8Array(32).fill(1);
  expectedMixedPer[0] = 0;
  expectedMixedPer[15] = 0;

  const samples = [
    { data: new Uint8Array(0), expectedPer: new Uint8Array(0), expectedAll: true },
    { data: validBatch, expectedPer: expectedValidPer, expectedAll: true },
    { data: mixedBatch, expectedPer: expectedMixedPer, expectedAll: false },
    { data: truncatedBatch, expectedPer: Uint8Array.of(1, 1, 0), expectedAll: false },
  ];

  for (const { data: sample, expectedPer, expectedAll } of samples) {
    assert.deepEqual(new Uint8Array(ed25519.verify_ed25519(sample)), expectedPer);
    assert.equal(ed25519.verify_ed25519_batch(sample), expectedAll);
    assert.deepEqual(new Uint8Array(ed25519.verifyEd25519(sample)), expectedPer);
    assert.equal(ed25519.verifyEd25519Batch(sample), expectedAll);
    assert.deepEqual(new Uint8Array(await ed25519.verifyEd25519Async(sample, { maxThreads: 2 })), expectedPer);
    assert.equal(await ed25519.verifyEd25519BatchAsync(sample, { maxThreads: 2 }), expectedAll);

    assert.deepEqual(new Uint8Array(wasmApi.verify_ed25519(sample)), expectedPer);
    assert.equal(wasmApi.verify_ed25519_batch(sample), expectedAll);
    assert.deepEqual(new Uint8Array(await wasmApi.verifyEd25519Async(sample)), expectedPer);
    assert.equal(await wasmApi.verifyEd25519BatchAsync(sample), expectedAll);
  }

  const expectedValid = expectedValidPer;
  for (const api of [ed25519, wasmApi]) {
    // Caller mutation isolation on both Uint8Array and Node Buffer.
    for (const wrap of [(b) => new Uint8Array(b), (b) => Buffer.from(b)]) {
      const mutPer = wrap(validBatch);
      const mutAll = wrap(validBatch);
      const pPer = api.verifyEd25519Async(mutPer);
      const pAll = api.verifyEd25519BatchAsync(mutAll);
      mutPer.fill(0xff);
      mutAll.fill(0xff);
      assert.deepEqual(new Uint8Array(await pPer), expectedValid);
      assert.equal(await pAll, true);
    }

    for (const invalidMaxThreads of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 0x1_0000_0000]) {
      await assert.rejects(() => api.verifyEd25519Async(validBatch, { maxThreads: invalidMaxThreads }), RangeError);
      await assert.rejects(() => api.verifyEd25519BatchAsync(validBatch, { maxThreads: invalidMaxThreads }), RangeError);
    }

    const customReason = new Error("ed25519 abort reason");
    const preAborted = new AbortController();
    preAborted.abort(customReason);
    await assert.rejects(
      () => api.verifyEd25519Async(validBatch, { signal: preAborted.signal }),
      (err) => err === customReason,
    );
    await assert.rejects(
      () => api.verifyEd25519BatchAsync(validBatch, { signal: preAborted.signal }),
      (err) => err === customReason,
    );

    const queuedPer = new AbortController();
    const pPer = api.verifyEd25519Async(validBatch, { signal: queuedPer.signal });
    queuedPer.abort();
    await assert.rejects(() => pPer, (err) => err?.name === "AbortError");

    const queuedAll = new AbortController();
    const pAll = api.verifyEd25519BatchAsync(validBatch, { signal: queuedAll.signal });
    queuedAll.abort();
    await assert.rejects(() => pAll, (err) => err?.name === "AbortError");
  }

  // Caller signal.onabort handler is preserved on native completion and abort.
  const sentinel = () => {};
  const liveCtrl = new AbortController();
  liveCtrl.signal.onabort = sentinel;
  assert.equal(await ed25519.verifyEd25519BatchAsync(validBatch, { signal: liveCtrl.signal }), true);
  assert.equal(liveCtrl.signal.onabort, sentinel);

  const abortCtrl = new AbortController();
  abortCtrl.signal.onabort = sentinel;
  abortCtrl.abort();
  await assert.rejects(
    () => ed25519.verifyEd25519Async(validBatch, { signal: abortCtrl.signal }),
    (err) => err?.name === "AbortError",
  );
  assert.equal(abortCtrl.signal.onabort, sentinel);

  // Sharing a single AbortSignal across sibling native addons (bandersnatch + ed25519) succeeds.
  const sharedCtrl = new AbortController();
  const [sharedEd25519, sharedBandersnatch] = await Promise.all([
    ed25519.verifyEd25519BatchAsync(validBatch, { signal: sharedCtrl.signal }),
    bandersnatch.batchVerifyTicketsAsync(6, new Uint8Array(16), new Uint8Array(0), 36, { signal: sharedCtrl.signal }),
  ]);
  assert.equal(sharedEd25519, true);
  assert.equal(sharedBandersnatch[0], 1);

  // Calling on an uninitialized module throws on sync, rejects on async, and concurrent init() is idempotent.
  const uninitDir = await mkdtemp(join(tmpdir(), "typeberry-ed25519-uninit-"));
  t.after(() => rm(uninitDir, { recursive: true, force: true }));
  await cp(new URL("../dist/", import.meta.url), uninitDir, { recursive: true });
  const uninit = await import(pathToFileURL(join(uninitDir, "index.js")));
  assert.throws(() => uninit.ed25519.verify_ed25519(validBatch), /not initialized/);
  assert.throws(() => uninit.ed25519.verify_ed25519_batch(validBatch), /not initialized/);
  await assert.rejects(() => uninit.ed25519.verifyEd25519Async(validBatch), /not initialized/);
  await assert.rejects(() => uninit.ed25519.verifyEd25519BatchAsync(validBatch), /not initialized/);
  const [edInitA, edInitB] = await Promise.all([
    uninit.ed25519.default(),
    uninit.ed25519.default(),
  ]);
  assert.equal(edInitA.isNativeBinding(), false);
  assert.equal(edInitB.isNativeBinding(), false);
  assert.equal(uninit.ed25519.isInitialized(), true);

  // Non-blocking event loop on native async verification.
  const { data: base1023 } = makeBatch(1023, 45);
  const heavy = new Uint8Array(base1023.length * 3);
  for (let i = 0; i < 3; i++) {
    heavy.set(base1023, i * base1023.length);
  }
  let ticks = 0;
  const interval = setInterval(() => {
    ticks++;
  }, 5);
  try {
    assert.equal(await ed25519.verifyEd25519BatchAsync(heavy, { maxThreads: 1 }), true);
  } finally {
    clearInterval(interval);
  }
  assert.ok(ticks >= 1, `Expected event-loop ticks during Ed25519 verification, got ${ticks}`);
});

test("Reed-Solomon init() loads local WASM in Node without the native package", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "reed-solomon-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  for (const path of [
    "reed-solomon/package.json",
    "reed-solomon/dist",
    "reed-solomon/wasm-binding/pkg",
    "dist",
  ]) {
    await cp(new URL(`../${path}`, import.meta.url), join(dir, path), { recursive: true });
  }
  const standalone = await import(pathToFileURL(join(dir, "reed-solomon/dist/index.js")));
  const bundled = await import(pathToFileURL(join(dir, "dist/index.js")));
  const data = Uint8Array.from({ length: 3 * 64 }, (_, i) => i);
  for (const init of [standalone.default, bundled.reedSolomon.default]) {
    const api = await init();
    assert.equal(api.isNativeBinding(), false);
    const parity = api.encode(5, new api.ShardsCollection(64, data));
    const indices = parity.take_indices();
    const restored = api.decode(3, 5, new api.ShardsCollection(64, parity.take_data(), indices));
    assert.deepEqual(restored.take_data(), data);
  }
});

test("Reed-Solomon recovers original shards across native and WASM sync/async, AbortSignal, and event loop", async (t) => {
  assert.equal(reedSolomon.isNativeBinding(), true, reedSolomon.getNativeBindingError());
  const { ShardsCollection, encode, decode, encodeAsync, decodeAsync } = reedSolomon;
  const data = Uint8Array.from({ length: 3 * 64 }, (_, i) => i);
  const parity = encode(5, new ShardsCollection(64, data));
  const indices = parity.take_indices();
  const parityData = parity.take_data();
  const restored = decode(3, 5, new ShardsCollection(64, parityData, indices));
  assert.deepEqual(restored.take_data(), data);

  const dir = await mkdtemp(join(tmpdir(), "typeberry-rs-async-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await cp(new URL("../dist/", import.meta.url), dir, { recursive: true });
  const wasm = await import(pathToFileURL(join(dir, "index.js")));
  const wasmApi = await wasm.reedSolomon.default();
  assert.equal(wasmApi.isNativeBinding(), false);

  for (const api of [reedSolomon, wasmApi]) {
    const encAsync = await api.encodeAsync(5, new api.ShardsCollection(64, data));
    const encIndices = encAsync.take_indices();
    const encData = encAsync.take_data();
    assert.deepEqual(encIndices, indices);
    assert.deepEqual(encData, parityData);

    const decAsync = await api.decodeAsync(3, 5, new api.ShardsCollection(64, encData, encIndices));
    assert.deepEqual(decAsync.take_data(), data);

    // Mutation isolation on Uint8Array and Buffer.
    for (const wrap of [(b) => new Uint8Array(b), (b) => Buffer.from(b)]) {
      const mutData = wrap(data);
      const pending = api.encodeAsync(5, new api.ShardsCollection(64, mutData));
      mutData.fill(0xff);
      assert.deepEqual((await pending).take_data(), parityData);
    }

    // Pre-aborted and queued AbortSignal.
    const customReason = new Error("rs abort reason");
    const preAborted = new AbortController();
    preAborted.abort(customReason);
    await assert.rejects(
      () => api.encodeAsync(5, new api.ShardsCollection(64, data), { signal: preAborted.signal }),
      (err) => err === customReason,
    );
    await assert.rejects(
      () => api.decodeAsync(3, 5, new api.ShardsCollection(64, parityData, indices), { signal: preAborted.signal }),
      (err) => err === customReason,
    );

    const queued = new AbortController();
    const pendingAbort = api.encodeAsync(5, new api.ShardsCollection(64, data), { signal: queued.signal });
    queued.abort();
    await assert.rejects(() => pendingAbort, (err) => err?.name === "AbortError");

    // ShardsCollection validation, double-take, and free() semantics.
    assert.throws(() => new api.ShardsCollection(0, data), RangeError);
    assert.throws(() => new api.ShardsCollection(-2, data), RangeError);
    assert.throws(() => new api.ShardsCollection(0x1_0000, data), RangeError);
    assert.throws(() => new api.ShardsCollection(64, data.subarray(0, 65)), RangeError);
    assert.throws(() => new api.ShardsCollection(64, data, Uint16Array.from([0])), RangeError);

    const consumable = new api.ShardsCollection(64, data, Uint16Array.from([0, 1, 2]));
    assert.deepEqual(consumable.take_indices(), Uint16Array.from([0, 1, 2]));
    assert.equal(consumable.take_indices(), undefined);
    assert.deepEqual(consumable.take_data(), data);
    assert.throws(() => consumable.take_data(), /already been taken/);

    const freed = new api.ShardsCollection(64, data);
    freed.free();
    assert.throws(() => freed.take_data(), /already been taken/);

    // Invalid u16 counts throw/reject with RangeError.
    for (const invalidCount of [-1, 1.5, Number.NaN, 0x1_0000]) {
      assert.throws(() => api.encode(invalidCount, new api.ShardsCollection(64, data)), RangeError);
      assert.throws(() => api.decode(invalidCount, 5, new api.ShardsCollection(64, parityData, indices)), RangeError);
      await assert.rejects(() => api.encodeAsync(invalidCount, new api.ShardsCollection(64, data)), RangeError);
      await assert.rejects(
        () => api.decodeAsync(3, invalidCount, new api.ShardsCollection(64, parityData, indices)),
        RangeError,
      );
    }
  }

  // Caller signal.onabort handler is preserved on native completion and abort.
  const sentinel = () => {};
  const liveCtrl = new AbortController();
  liveCtrl.signal.onabort = sentinel;
  assert.deepEqual((await encodeAsync(5, new ShardsCollection(64, data), { signal: liveCtrl.signal })).take_data(), parityData);
  assert.equal(liveCtrl.signal.onabort, sentinel);

  const abortCtrl = new AbortController();
  abortCtrl.signal.onabort = sentinel;
  abortCtrl.abort();
  await assert.rejects(
    () => decodeAsync(3, 5, new ShardsCollection(64, parityData, indices), { signal: abortCtrl.signal }),
    (err) => err?.name === "AbortError",
  );
  assert.equal(abortCtrl.signal.onabort, sentinel);

  // Shared AbortSignal across all three sibling native addons simultaneously.
  const sharedCtrl = new AbortController();
  const [rsRes, edRes, bsRes] = await Promise.all([
    encodeAsync(5, new ShardsCollection(64, data), { signal: sharedCtrl.signal }),
    ed25519.verifyEd25519BatchAsync(new Uint8Array(0), { signal: sharedCtrl.signal }),
    bandersnatch.batchVerifyTicketsAsync(6, new Uint8Array(16), new Uint8Array(0), 36, { signal: sharedCtrl.signal }),
  ]);
  assert.deepEqual(rsRes.take_data(), parityData);
  assert.equal(edRes, true);
  assert.equal(bsRes[0], 1);

  // Non-blocking event loop on native async heavy JAM work-package encode (342+681 x 4104B).
  const heavyData = new Uint8Array(342 * 4104);
  for (let i = 0; i < heavyData.length; i += 64) {
    heavyData[i] = i & 0xff;
  }
  let rsTicks = 0;
  const rsInterval = setInterval(() => {
    rsTicks++;
  }, 1);
  try {
    const heavyRes = await encodeAsync(681, new ShardsCollection(4104, heavyData));
    assert.equal(heavyRes.length, 681);
    assert.equal(heavyRes.take_data().length, 681 * 4104);
  } finally {
    clearInterval(rsInterval);
  }
  assert.ok(rsTicks >= 1, `Expected event-loop ticks during Reed-Solomon encode, got ${rsTicks}`);

  // Uninitialized module throws on sync and rejects on async, and concurrent init() is idempotent.
  const uninitDir = await mkdtemp(join(tmpdir(), "typeberry-rs-uninit-"));
  t.after(() => rm(uninitDir, { recursive: true, force: true }));
  await cp(new URL("../dist/", import.meta.url), uninitDir, { recursive: true });
  const uninit = await import(pathToFileURL(join(uninitDir, "index.js")));
  assert.throws(() => uninit.reedSolomon.encode(5, new uninit.reedSolomon.ShardsCollection(64, data)), /not initialized/);
  assert.throws(
    () => uninit.reedSolomon.decode(3, 5, new uninit.reedSolomon.ShardsCollection(64, parityData, indices)),
    /not initialized/,
  );
  await assert.rejects(
    () => uninit.reedSolomon.encodeAsync(5, new uninit.reedSolomon.ShardsCollection(64, data)),
    /not initialized/,
  );
  await assert.rejects(
    () => uninit.reedSolomon.decodeAsync(3, 5, new uninit.reedSolomon.ShardsCollection(64, parityData, indices)),
    /not initialized/,
  );
  const [initA, initB] = await Promise.all([
    uninit.reedSolomon.default(),
    uninit.reedSolomon.default(),
  ]);
  assert.equal(initA.isNativeBinding(), false);
  assert.equal(initB.isNativeBinding(), false);
  assert.equal(uninit.reedSolomon.isInitialized(), true);
});
