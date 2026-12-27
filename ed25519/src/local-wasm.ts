export default async function loadLocalWasm() {
  const { readFile } = await import("node:fs/promises");
  return readFile(new URL("../wasm-binding/pkg/ed25519_wasm_bg.wasm", import.meta.url));
}
