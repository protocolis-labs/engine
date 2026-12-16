// Linux immediate-parent socket metadata only. The pre-Node service-manager
// and exclusive trusted-parent descriptor-custody premises are external.
// SO_PEERCRED describes the socket creator/connect peer, not every later writer
// or the upstream human. Never elevate this result to user authorization.
import { createRequire } from 'node:module';
import { readBrowserKernelPrivateInstalledNativeRelease } from './browser-kernel-private-installed-native-release.mjs';
const require = createRequire(import.meta.url);

export function readBrowserKernelPrivateInstalledParentDescriptors() {
  // The native release reader below binds each supported architecture to the
  // exact installed source flavor, measured toolchain and Node ABI before load.
  if (arguments.length !== 0 || process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch)
    || process.getuid() !== 0 || process.getgid() !== 0) {
    const error = new Error('private parent descriptor platform or invocation is invalid');
    error.code = 'browser_kernel_private_parent_descriptors_invalid'; throw error;
  }
  const parentPid = process.ppid;
  readBrowserKernelPrivateInstalledNativeRelease();
  const descriptors = require('/opt/apc/runtime/native/peer-credentials.node').inspectDescriptors();
  readBrowserKernelPrivateInstalledNativeRelease();
  for (const item of [descriptors.credential, descriptors.control]) {
    if (!Number.isSafeInteger(parentPid) || parentPid < 1 || item.pid !== parentPid
      || item.uid !== 0 || item.gid !== 0) {
      const error = new Error('private descriptors are not bound to the current root parent');
      error.code = 'browser_kernel_private_parent_descriptors_untrusted'; throw error;
    }
  }
  if (descriptors.credential.dev === descriptors.control.dev && descriptors.credential.ino === descriptors.control.ino
    || process.ppid !== parentPid) {
    const error = new Error('private descriptor pair or parent changed');
    error.code = 'browser_kernel_private_parent_descriptors_detached'; throw error;
  }
  return Object.freeze({ parentPid,
    credential: Object.freeze({ ...descriptors.credential }), control: Object.freeze({ ...descriptors.control }) });
}
