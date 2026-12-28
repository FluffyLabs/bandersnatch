import wasm from '@rollup/plugin-wasm';
import { dts } from 'rolldown-plugin-dts';
import { defineConfig } from 'rolldown';
import { resolve } from 'path';

// Custom plugin to resolve local @typeberry packages
function resolveLocalPackages() {
  return {
    name: 'resolve-local-packages',
    resolveId(id, importer) {
      // The published bundle embeds the WASM instead of shipping a sibling file.
      if (id === './local-wasm.js' && importer === resolve('./bandersnatch/src/index.ts')) {
        return resolve('./bandersnatch/wasm-binding/pkg/bandersnatch_wasm_bg.wasm');
      }
      if (id === './local-wasm.js' && importer === resolve('./ed25519/src/index.ts')) {
        return resolve('./ed25519/wasm-binding/pkg/ed25519_wasm_bg.wasm');
      }
      if (id === './local-wasm.js' && importer === resolve('./reed-solomon/src/index.ts')) {
        return resolve('./reed-solomon/wasm-binding/pkg/reed_solomon_wasm_bg.wasm');
      }
      if (id === '@typeberry/bandersnatch') {
        return resolve('./bandersnatch/src/index.ts');
      }
      if (id === '@typeberry/ed25519') {
        return resolve('./ed25519/src/index.ts');
      }
      if (id === '@typeberry/reed-solomon') {
        return resolve('./reed-solomon/src/index.ts');
      }
      return null;
    }
  };
}

export default defineConfig({
  input: 'native/index.ts',
  external: ['module', /^@typeberry\/.*-native-.*$/],
  plugins: [
    resolveLocalPackages(),
    wasm({
      targetEnv: 'auto-inline'
    }),
    dts({ generator: 'oxc' })
  ],
  output: {
    dir: 'dist',
  },
})
