// Private local transport state. Merely importing this module never reads a binding or unlocks a vault.
import { chmodSync, existsSync, lstatSync, mkdirSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { brokerStateRoot } from './apc-broker-binding.mjs';

export function extensionHostPaths(stateRoot = brokerStateRoot()) {
  if (typeof stateRoot !== 'string' || !path.isAbsolute(stateRoot)) throw Error('invalid_state_directory');
  const directory = path.join(stateRoot, 'extension-host');
  return { directory, bridgeSocketPath: path.join(directory, 'managed-paste-v1.sock'),
    privateSocketPath: path.join(directory, 'private-transfer-v1.sock'), lockPath: path.join(directory, 'instance.lock') };
}
export function ensureExtensionHostState(stateRoot) {
  const paths = extensionHostPaths(stateRoot);
  let ancestor = paths.directory;
  while (!existsSync(ancestor)) ancestor = path.dirname(ancestor);
  if (realpathSync(ancestor) !== ancestor) throw Error('invalid_state_directory');
  mkdirSync(paths.directory, { recursive: true, mode: 0o700 });
  const stat = lstatSync(paths.directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || realpathSync(paths.directory) !== paths.directory
    || stat.uid !== process.getuid?.()) throw Error('invalid_state_directory');
  chmodSync(paths.directory, 0o700);
  return paths;
}
