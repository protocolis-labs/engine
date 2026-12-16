// Immutable build metadata only. This module deliberately has no runtime,
// filesystem, source-release, or admission imports so a compiler stage can
// read its fixed recipe before application dependencies exist.

const LEGACY_SPEC = Object.freeze({
  toolchainImageId: 'sha256:91b66c4057326f1fd5675e6b8b8813915748420c3f59854bd7fba8819e4fce2d',
  nodeVersion: 'v22.23.1', nodeModuleAbi: '127', napiVersion: '10', compilerVersion: '12.2.0',
  flags: Object.freeze(['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC', '-Wl,-z,relro,-z,now', '-I/usr/local/include/node', '-DNAPI_VERSION=8']),
  artifacts: Object.freeze([
    Object.freeze({ name: 'peer-credentials', sourcePath: 'src/native/browser-kernel-peer-credentials.c', outputPath: 'native/peer-credentials.node', moduleName: 'apc_peer_credentials' }),
    Object.freeze({ name: 'peer-lifetime', sourcePath: 'src/native/browser-kernel-peer-lifetime.c', outputPath: 'native/peer-lifetime.node', moduleName: 'apc_peer_lifetime' }),
  ]),
});

const GUARDIAN_SPEC = Object.freeze({
  toolchainImageId: 'sha256:4e4fd95989d29b21c904285cfe15672967685f00a90b81a7ec2a97e4de979aa0',
  nodeVersion: 'v22.23.1', nodeModuleAbi: '127', napiVersion: '10', compilerVersion: '12.2.0',
  flags: Object.freeze(['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC', '-Wl,-z,relro,-z,now', '-I/usr/local/include/node', '-DNAPI_VERSION=8']),
  artifacts: Object.freeze([
    Object.freeze({ name: 'peer-credentials', sourcePath: 'src/native/browser-kernel-peer-credentials.c', outputPath: 'native/peer-credentials.node', moduleName: 'apc_peer_credentials' }),
    Object.freeze({ name: 'peer-lifetime', sourcePath: 'src/native/browser-kernel-peer-lifetime.c', outputPath: 'native/peer-lifetime.node', moduleName: 'apc_peer_lifetime' }),
    Object.freeze({ name: 'jail-retirement', sourcePath: 'src/native/browser-kernel-jail-retirement.c', outputPath: 'native/jail-retirement.node', moduleName: 'apc_jail_retirement' }),
    Object.freeze({
      name: 'network-namespace', sourcePath: 'src/native/browser-kernel-network-namespace.c',
      outputPath: 'native/network-namespace.node', moduleName: 'apc_netns_observer',
      sourceDependencies: Object.freeze([
        'src/native/browser-kernel-network-namespace-observer.inc',
        'src/native/browser-kernel-network-namespace-observer-parser.h',
      ]),
    }),
    Object.freeze({ name: 'cgroup-leaf', sourcePath: 'src/native/browser-kernel-cgroup-leaf.c', outputPath: 'native/cgroup-leaf.node', moduleName: 'apc_cgroup_leaf' }),
  ]),
});

// Separate executable recipe: never compile these with the N-API addon flags
// or silently widen the existing five-addon native ABI.
const BRIDGE_SPEC = Object.freeze({
  toolchainImageId: GUARDIAN_SPEC.toolchainImageId,
  platform: 'linux', architecture: 'arm64', compilerVersion: '12.2.0',
  flags: Object.freeze(['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pedantic', '-fPIE', '-pie', '-Wl,-z,relro,-z,now']),
  artifacts: Object.freeze([
    Object.freeze({ name: 'broker-stream-relay', sourcePath: 'src/native/browser-kernel-broker-stream-relay.c',
      outputPath: 'native/browser-kernel-broker-stream-relay' }),
    Object.freeze({ name: 'broker-vsock-listener', sourcePath: 'src/native/browser-kernel-broker-vsock-listener.c',
      outputPath: 'native/browser-kernel-broker-vsock-listener' }),
  ]),
});

export class BrowserKernelPrivateInstalledNativeReleaseError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateInstalledNativeReleaseError';
    this.code = code;
  }
}

function fail(message) {
  throw new BrowserKernelPrivateInstalledNativeReleaseError(
    'browser_kernel_private_installed_native_release_invalid', message,
  );
}

export function browserKernelPrivateNativeBuildSpec(...arguments_) {
  if (arguments_.length !== 0) fail('native build specification accepts no arguments');
  return LEGACY_SPEC;
}

export function browserKernelPrivateGuardianNativeBuildSpec(...arguments_) {
  if (arguments_.length !== 0) fail('Guardian native build specification accepts no arguments');
  return GUARDIAN_SPEC;
}

export function browserKernelPrivateBrokerBridgeNativeBuildSpec(...arguments_) {
  if (arguments_.length !== 0) fail('broker bridge build specification accepts no arguments');
  return BRIDGE_SPEC;
}
