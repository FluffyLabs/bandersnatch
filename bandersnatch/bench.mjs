import assert from "node:assert/strict";
import os from "node:os";
import { performance } from "node:perf_hooks";
import { loadNativeBinding } from "./src/native.ts";

const RING_SIGNATURE_SIZE = 784;
const RECORD_SIZE = 1 + RING_SIGNATURE_SIZE;
const INPUT_LEN = 36;
const SEED_LEN = 32;

const includeFullSync = process.argv.includes("--full-sync");
const cpuCount = os.availableParallelism?.() ?? os.cpus().length;

function makeFixture(native, ringSize, validatorCount, numInputs) {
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

  const proverKeyIndicesData = new Uint8Array(validatorCount * 4);
  const indicesView = new DataView(proverKeyIndicesData.buffer);
  const secretSeedsData = new Uint8Array(validatorCount * SEED_LEN);
  for (let i = 0; i < validatorCount; i++) {
    const idx = i % ringSize;
    indicesView.setUint32(i * 4, idx, true);
    secretSeedsData.set(seeds[idx], i * SEED_LEN);
  }

  const inputsData = new Uint8Array(numInputs * INPUT_LEN);
  for (let attempt = 0; attempt < numInputs; attempt++) {
    const offset = attempt * INPUT_LEN;
    inputsData.fill(0xcd, offset, offset + 32);
    new DataView(inputsData.buffer, offset + 32, 4).setUint32(0, attempt, true);
  }

  return { ringKeys, proverKeyIndicesData, secretSeedsData, inputsData, validatorCount, numInputs };
}

function assertAllOk(output, expectedRecords) {
  assert.equal(output.length, expectedRecords * RECORD_SIZE);
  for (let i = 0; i < expectedRecords; i++) {
    assert.equal(output[i * RECORD_SIZE], 0, `Record ${i} failed`);
  }
}

function buildTicketsData(ringBatchOutput, inputsData, numInputs) {
  const numRecords = ringBatchOutput.length / RECORD_SIZE;
  const itemSize = RING_SIGNATURE_SIZE + INPUT_LEN;
  const ticketsData = new Uint8Array(numRecords * itemSize);
  for (let i = 0; i < numRecords; i++) {
    const srcOffset = i * RECORD_SIZE;
    const dstOffset = i * itemSize;
    const inputOffset = (i % numInputs) * INPUT_LEN;
    ticketsData.set(ringBatchOutput.subarray(srcOffset + 1, srcOffset + RECORD_SIZE), dstOffset);
    ticketsData.set(inputsData.subarray(inputOffset, inputOffset + INPUT_LEN), dstOffset + RING_SIGNATURE_SIZE);
  }
  return ticketsData;
}

async function timeRuns(label, runs, fn) {
  let totalMs = 0;
  for (let i = 0; i < runs; i++) {
    const start = performance.now();
    await fn();
    totalMs += performance.now() - start;
  }
  const avgMs = totalMs / runs;
  console.log(`  ${label.padEnd(32)} ${avgMs.toFixed(1).padStart(9)} ms (avg of ${runs})`);
  return avgMs;
}

const native = await loadNativeBinding();
console.log(`Host CPUs: ${cpuCount}`);

// Warm up SRS initialization for both RingSize::Tiny (6) and RingSize::Full (1023).
const tinyWarm = makeFixture(native, 6, 1, 1);
assertAllOk(
  native.batchGenerateRingVrfForValidators(
    tinyWarm.ringKeys,
    tinyWarm.proverKeyIndicesData,
    tinyWarm.secretSeedsData,
    SEED_LEN,
    tinyWarm.inputsData,
    INPUT_LEN,
  ),
  1,
);

const fullWarm = makeFixture(native, 1023, 1, 1);
assertAllOk(
  native.batchGenerateRingVrfForValidators(
    fullWarm.ringKeys,
    fullWarm.proverKeyIndicesData,
    fullWarm.secretSeedsData,
    SEED_LEN,
    fullWarm.inputsData,
    INPUT_LEN,
  ),
  1,
);

const cases = [
  { name: "tiny (6 validators x 2)", ringSize: 6, validators: 6, attempts: 2, runs: 5, run1T: true },
  { name: "full shard (16 x 2)", ringSize: 1023, validators: 16, attempts: 2, runs: 1, run1T: true },
  { name: "full shard (64 x 2)", ringSize: 1023, validators: 64, attempts: 2, runs: 1, run1T: true },
  { name: "full all (1023 x 2)", ringSize: 1023, validators: 1023, attempts: 2, runs: 1, run1T: includeFullSync },
];

let shard64PerValidator1TMs = null;

for (const c of cases) {
  console.log(`\n${c.name} [ring=${c.ringSize}]`);
  const fx = makeFixture(native, c.ringSize, c.validators, c.attempts);
  const expectedRecords = c.validators * c.attempts;

  let singleMs = null;
  if (c.run1T) {
    singleMs = await timeRuns("async (maxThreads: 1)", c.runs, async () => {
      const out = await native.batchGenerateRingVrfForValidatorsAsync(
        fx.ringKeys,
        fx.proverKeyIndicesData,
        fx.secretSeedsData,
        SEED_LEN,
        fx.inputsData,
        INPUT_LEN,
        1,
      );
      assertAllOk(out, expectedRecords);
    });
    if (c.ringSize === 1023 && c.validators === 64) {
      shard64PerValidator1TMs = singleMs / c.validators;
    }
  } else if (shard64PerValidator1TMs !== null) {
    const est1TMs = shard64PerValidator1TMs * c.validators;
    console.log(
      `  ${"1T (estimated from 64x2)".padEnd(32)} ${est1TMs.toFixed(1).padStart(9)} ms (pass --full-sync to measure)`,
    );
  }

  let syncMs = null;
  if (c.run1T) {
    syncMs = await timeRuns("sync (main + ark-vrf/parallel)", c.runs, () => {
      const out = native.batchGenerateRingVrfForValidators(
        fx.ringKeys,
        fx.proverKeyIndicesData,
        fx.secretSeedsData,
        SEED_LEN,
        fx.inputsData,
        INPUT_LEN,
      );
      assertAllOk(out, expectedRecords);
    });
  }

  const async8Ms = await timeRuns("async (maxThreads: 8)", c.runs, async () => {
    const out = await native.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      fx.proverKeyIndicesData,
      fx.secretSeedsData,
      SEED_LEN,
      fx.inputsData,
      INPUT_LEN,
      8,
    );
    assertAllOk(out, expectedRecords);
  });

  const asyncDefaultMs = await timeRuns(`async (default ${cpuCount})`, c.runs, async () => {
    const out = await native.batchGenerateRingVrfForValidatorsAsync(
      fx.ringKeys,
      fx.proverKeyIndicesData,
      fx.secretSeedsData,
      SEED_LEN,
      fx.inputsData,
      INPUT_LEN,
    );
    assertAllOk(out, expectedRecords);
  });

  const baselineMs = singleMs ?? (shard64PerValidator1TMs !== null ? shard64PerValidator1TMs * c.validators : null);
  if (baselineMs !== null) {
    const label = singleMs !== null ? "speedup vs 1T" : "est. speedup vs 1T";
    const syncPart = syncMs !== null ? `sync ${(baselineMs / syncMs).toFixed(2)}x, ` : "";
    console.log(
      `  ${label}: ${syncPart}maxThreads=8 ${(baselineMs / async8Ms).toFixed(2)}x, default ${(baselineMs / asyncDefaultMs).toFixed(2)}x`,
    );
  }
}

// Batch ticket verification benchmarks on the full (1023) ring.
for (const ticketCount of [128, 256]) {
  const validators = ticketCount / 2;
  console.log(`\nbatchVerifyTickets (${ticketCount} tickets) [ring=1023]`);
  const fx = makeFixture(native, 1023, validators, 2);
  const generated = await native.batchGenerateRingVrfForValidatorsAsync(
    fx.ringKeys,
    fx.proverKeyIndicesData,
    fx.secretSeedsData,
    SEED_LEN,
    fx.inputsData,
    INPUT_LEN,
  );
  assertAllOk(generated, ticketCount);
  const commitment = native.ringCommitment(fx.ringKeys).subarray(1);
  const ticketsData = buildTicketsData(generated, fx.inputsData, fx.numInputs);
  const assertVerified = (out) => {
    assert.equal(out[0], 0);
    assert.equal(out.length, 1 + ticketCount * 32);
  };

  const verify1TMs = await timeRuns("async (maxThreads: 1)", 3, async () => {
    assertVerified(await native.batchVerifyTicketsAsync(1023, commitment, ticketsData, INPUT_LEN, 1));
  });
  const verifySyncMs = await timeRuns("sync (main + ark-vrf/parallel)", 3, () => {
    assertVerified(native.batchVerifyTickets(1023, commitment, ticketsData, INPUT_LEN));
  });
  const verify8Ms = await timeRuns("async (maxThreads: 8)", 3, async () => {
    assertVerified(await native.batchVerifyTicketsAsync(1023, commitment, ticketsData, INPUT_LEN, 8));
  });
  const verifyDefaultMs = await timeRuns(`async (default ${cpuCount})`, 3, async () => {
    assertVerified(await native.batchVerifyTicketsAsync(1023, commitment, ticketsData, INPUT_LEN));
  });

  console.log(
    `  speedup vs 1T: sync ${(verify1TMs / verifySyncMs).toFixed(2)}x, maxThreads=8 ${(verify1TMs / verify8Ms).toFixed(2)}x, default ${(verify1TMs / verifyDefaultMs).toFixed(2)}x`,
  );
}
