import { createRequire } from 'module';

export interface NativeShardsResult {
  shardLen: number;
  data: Uint8Array;
  indices: Uint8Array;
}

export interface NativeBinding {
  encode: (
    recoveryCount: number,
    shardLen: number,
    data: Uint8Array,
    indices?: Uint8Array | null
  ) => NativeShardsResult;
  decode: (
    originalCount: number,
    recoveryCount: number,
    shardLen: number,
    data: Uint8Array,
    indices?: Uint8Array | null
  ) => NativeShardsResult;
  encodeAsync: (
    recoveryCount: number,
    shardLen: number,
    data: Uint8Array,
    indices?: Uint8Array | null,
    signal?: AbortSignal
  ) => Promise<NativeShardsResult>;
  decodeAsync: (
    originalCount: number,
    recoveryCount: number,
    shardLen: number,
    data: Uint8Array,
    indices?: Uint8Array | null,
    signal?: AbortSignal
  ) => Promise<NativeShardsResult>;
}

const platformBindings: Record<string, Record<string, string>> = {
  darwin: {
    arm64: '@typeberry/reed-solomon-native-darwin-arm64',
  },
  linux: {
    arm64: '@typeberry/reed-solomon-native-linux-arm64-gnu',
    x64: '@typeberry/reed-solomon-native-linux-x64-gnu',
  },
};

export function getNativePackageName(platform?: string, arch?: string): string | undefined {
  return platform && arch ? platformBindings[platform]?.[arch] : undefined;
}

export async function loadNativeBinding(): Promise<NativeBinding> {
  const require = createRequire(import.meta.url);

  const platform = process?.platform;
  const arch = process?.arch;

  let nativeBinding: NativeBinding | null = null;
  let loadError: unknown = null;

  const platformArch = getNativePackageName(platform, arch);

  if (platformArch) {
    try {
      nativeBinding = require(platformArch) as NativeBinding;
    } catch (e) {
      loadError = e;
    }
  } else {
    loadError = new Error(`Unsupported platform: ${platform}-${arch}`);
  }

  if (!nativeBinding) {
    throw loadError || new Error('Failed to load native binding');
  }

  return nativeBinding;
}
