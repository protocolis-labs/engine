// Fixed build metadata only: no filesystem, runtime, admission, or executable
// imports. This recipe is not a build receipt or installed qualification.
const SPEC = Object.freeze({
  schema: 'apc-browser-kernel-native-upstream-build-spec.v1',
  goVersion: 'go1.26.5',
  targetGOOS: 'linux',
  targetGOARCH: 'arm64',
  cgoEnabled: '0',
  gotoolchain: 'local',
  goflags: '',
  gowork: 'off',
  buildFlags: Object.freeze(['-trimpath']),
  transportProfile: 'apc-utls-chrome133-go1265-xnet059-trailer1-bodyless1.v1',
  integrityVersion: 2,
  module: 'golang.org/x/net@v0.59.0',
  originalTransportSha256: '325985fcac0a5a08e125656424c86e84955caaf642d823e855a6e9651c6fa303',
  patchedTransportSha256: '632822b353605edd853ee6680ddb9bd7fb0016fe29c8e43bd207676f064954cb',
  sourcePaths: Object.freeze([
    'src/native/browser-kernel-upstream/build.mjs',
    'src/native/browser-kernel-upstream/go.mod',
    'src/native/browser-kernel-upstream/go.sum',
    'src/native/browser-kernel-upstream/main.go',
    'src/native/browser-kernel-upstream/main_test.go',
  ]),
  outputPath: 'native/upstream',
  manifestPath: 'native/upstream-release.json',
});

export function browserKernelPrivateNativeUpstreamBuildSpec(...arguments_) {
  if (arguments_.length !== 0) {
    throw Object.assign(new Error('native upstream build specification accepts no arguments'), {
      code: 'browser_kernel_private_native_upstream_build_spec_invalid',
    });
  }
  return SPEC;
}
