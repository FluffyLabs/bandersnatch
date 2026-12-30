import { createRequire } from 'module';

export interface NativeBinding {
  verifyEd25519: (data: Uint8Array) => Uint8Array;
  verifyEd25519Batch: (data: Uint8Array) => boolean;
  verifyEd25519Async: (
    data: Uint8Array,
    maxThreads?: number,
    signal?: AbortSignal
  ) => Promise<Uint8Array>;
  verifyEd25519BatchAsync: (
    data: Uint8Array,
    maxThreads?: number,
    signal?: AbortSignal
  ) => Promise<boolean>;
}

const platformBindings: Record<string, Record<string, string>> = {
  darwin: {
    arm64: '@typeberry/ed25519-native-darwin-arm64',
  },
  linux: {
    arm64: '@typeberry/ed25519-native-linux-arm64-gnu',
    x64: '@typeberry/ed25519-native-linux-x64-gnu',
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
