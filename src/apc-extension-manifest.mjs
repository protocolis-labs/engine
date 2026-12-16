import { chmodSync, existsSync, lstatSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
export const EXTENSION_ID = 'njkbemjpemimenlkfjmjdaomgglidnca';
export const NATIVE_HOST_NAME = 'local.keeweb.agent_broker';
const quote = value => `'${value.replace(/'/gu, `'"'"'`)}'`;
function directoryAt(dir) {
  if (!path.isAbsolute(dir)) throw Error('invalid_directory');
  let ancestor = dir;
  while (!existsSync(ancestor)) ancestor = path.dirname(ancestor);
  if (realpathSync(ancestor) !== ancestor) throw Error('invalid_directory');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!lstatSync(dir).isDirectory() || realpathSync(dir) !== dir) throw Error('invalid_directory');
}
// Caller selects every output location. No installed browser location is inferred or changed.
export function writeNativeHostLauncher(dir, { nodePath = process.execPath,
  entryPath = fileURLToPath(new URL('./apc-extension-host-main.mjs', import.meta.url)) } = {}) {
  directoryAt(dir);
  if (![nodePath, entryPath].every(value => path.isAbsolute(value) && !/[\r\n\0]/u.test(value))) throw Error('invalid_host_path');
  const hostPath = path.join(dir, 'apc-extension-host');
  writeFileSync(hostPath, `#!/bin/sh\nexec ${quote(nodePath)} ${quote(entryPath)} "$@"\n`, { mode: 0o700, flag: 'wx' });
  chmodSync(hostPath, 0o700);
  return hostPath;
}
export function writeNativeHostManifest(dir, { hostPath, extensionId = EXTENSION_ID }) {
  directoryAt(dir);
  if (!path.isAbsolute(hostPath) || !/^[a-p]{32}$/u.test(extensionId)
    || !lstatSync(hostPath).isFile() || realpathSync(hostPath) !== hostPath) throw Error('invalid_host_path');
  const manifestPath = path.join(dir, `${NATIVE_HOST_NAME}.json`);
  writeFileSync(manifestPath, `${JSON.stringify({ name: NATIVE_HOST_NAME, description: 'APC private browser transport',
    path: hostPath, type: 'stdio', allowed_origins: [`chrome-extension://${extensionId}/`] }, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  return manifestPath;
}
