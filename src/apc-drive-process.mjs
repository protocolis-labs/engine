// Drop Node's eager system-CA loader before loading drive: deleting its
// environment variable after startup cannot stop the exit-thread join.
// Retain the request for lazy HTTPS trust and for HTTPS-capable children.
export async function replaceDriveProcess({ argv = process.argv, execArgv = process.execArgv,
  env = process.env, execPath = process.execPath, platform = process.platform, tls,
  execve = typeof process.execve === 'function' ? (...args) => process.execve(...args) : null } = {}) {
  if (argv[2] !== 'drive' || env.NODE_USE_SYSTEM_CA === undefined || platform === 'win32' || execve === null) return false;
  const args = [execPath, ...execArgv, ...argv.slice(1)];
  if (args.reduce((size, arg) => size + Buffer.byteLength(arg), 0) > 128 * 1024) return false;
  const ca = tls ?? await import('node:tls');
  // Older Nodes keep the original environment and trust behaviour.
  if (typeof ca.getCACertificates !== 'function' || typeof ca.setDefaultCACertificates !== 'function') return false;
  const { NODE_USE_SYSTEM_CA: original, ...clean } = env;
  clean.APC_DRIVE_SYSTEM_CA = original;
  try { execve(execPath, args, clean); return true; } catch { return false; }
}

// Only the local-socket client may discard the ambient trust request.
export function originalDriveEnvironment(env) {
  const { APC_DRIVE_SYSTEM_CA: original, ...rest } = env;
  if (original !== undefined && rest.NODE_USE_SYSTEM_CA === undefined) rest.NODE_USE_SYSTEM_CA = original;
  return rest;
}

let systemTrust;
export async function restoreDriveSystemTrust() {
  if (process.env.APC_DRIVE_SYSTEM_CA !== '1') return;
  // Shared by chooser warm-up, chooser and writer; no TLS import or system
  // store read for socket-only drives. HTTP providers can redirect to HTTPS,
  // so restore before the first provider fetch, before it can create a TLS socket.
  systemTrust ??= import('node:tls').then(tls => {
    tls.setDefaultCACertificates([...new Set([
      ...tls.getCACertificates('default'), ...tls.getCACertificates('system'),
    ])]);
  });
  await systemTrust;
}
