// Trusted source composition only. Linux peer metadata is socket-creator
// identity, not per-message writer identity or upstream operator authority.
import { createRequire } from 'node:module';
import { fstatSync } from 'node:fs';
import { readBrowserKernelPrivateInstalledNativeRelease } from './browser-kernel-private-installed-native-release.mjs';
const require = createRequire(import.meta.url);
export function readBrowserKernelPrivateInstalledLifetimeDescriptor() {
  // The source-selected native release verifies the architecture and ABI; this
  // wrapper keeps the same fixed FD5 custody semantics on both supported CPUs.
  if (arguments.length !== 0 || process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch)
    || process.getuid() !== 0 || process.getgid() !== 0) throw new Error('private lifetime platform invalid');
  const parentPid = process.ppid;
  readBrowserKernelPrivateInstalledNativeRelease();
  const metadata = require('/opt/apc/runtime/native/peer-lifetime.node').inspectLifetime();
  readBrowserKernelPrivateInstalledNativeRelease();
  if (metadata.pid !== parentPid || metadata.uid !== 0 || metadata.gid !== 0 || process.ppid !== parentPid) throw new Error('private lifetime parent invalid');
  const current = fstatSync(5, { bigint: true });
  if (!current.isSocket() || String(current.dev) !== metadata.dev || String(current.ino) !== metadata.ino) throw new Error('private lifetime descriptor changed');
  for (const fd of [3, 4]) {
    const other = fstatSync(fd, { bigint: true });
    if (other.dev === current.dev && other.ino === current.ino) throw new Error('private lifetime descriptor alias');
  }
  return Object.freeze({ parentPid });
}
