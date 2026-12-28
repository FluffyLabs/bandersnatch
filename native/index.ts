export * as bandersnatch from "@typeberry/bandersnatch";
export * as ed25519 from "@typeberry/ed25519";
export * as reedSolomon from "@typeberry/reed-solomon";

import bandersnatchInit from "@typeberry/bandersnatch";
import bandersnatchWasm from "../bandersnatch/wasm-binding/pkg/bandersnatch_wasm_bg.wasm";
import ed25519Init from "@typeberry/ed25519";
import ed25519Wasm from "../ed25519/wasm-binding/pkg/ed25519_wasm_bg.wasm";
import reedSolomonInit from "@typeberry/reed-solomon";
import reedSolomonWasm from "../reed-solomon/wasm-binding/pkg/reed_solomon_wasm_bg.wasm";


export async function initAll(): Promise<void> {
  await init.bandersnatch();
  await init.ed25519();
  await init.reedSolomon();
}

function initOnce<T>(doInit: () => Promise<T>) {
  let ready: Promise<T> | null = null;
  return async () => {
    if (ready === null) {
      ready = doInit();
    }
    return await ready;
  };
}

export const init: {
  bandersnatch: () => ReturnType<typeof bandersnatchInit>;
  ed25519: () => ReturnType<typeof ed25519Init>;
  reedSolomon: () => ReturnType<typeof reedSolomonInit>;
} = {
  bandersnatch: initOnce(async () => await bandersnatchInit({ module_or_path: await bandersnatchWasm() })),
  ed25519: initOnce(async () => await ed25519Init({ module_or_path: await ed25519Wasm() })),
  reedSolomon: initOnce(async () => await reedSolomonInit({ module_or_path: await reedSolomonWasm() })),
};
