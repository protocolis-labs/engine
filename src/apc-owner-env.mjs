// 0.10.14 item 4 (a reviewer 23:16Z): the vault's variables leave the session's environment before anything can hand
// them on. APC_BROKER_PASSPHRASE, APC_BROKER_KEYFILE and APC_BROKER_VAULT reach a session owner only from its
// supervisor, or from a launcher that does not go through apc's own start path. The owner takes them into memory at the
// very top of its start (this module is its first import, so no other module has run, and nothing has copied
// process.env for Chrome: Playwright hands the browser process.env as it stands at launch when no env is given). Every
// child it starts afterwards (Chrome and its crash handlers, the document text reader, the scan reader, a helper)
// inherits an environment without them. The supervisor keeps them the same way, in memory, for the owners it restarts.
// Nothing here runs unless a process asks: takeVaultEnv() is called by the owner and the JS supervisor only.
// HOSTEDSWITCH C4: the holder is this module's FIRST import, so in the session program it is evaluated (and reads
// APC_HOSTED) before anything can remove the variable. Evaluating it on a person's machine reads nothing.
import { isHosted } from './apc-hosted.mjs';
export const VAULT_ENV_NAMES = Object.freeze(['APC_BROKER_PASSPHRASE', 'APC_BROKER_KEYFILE', 'APC_BROKER_VAULT']);
const taken = new Map();

// Moves the variables from `env` (process.env by default) into this process's memory; returns what it took.
export function takeVaultEnv(env = process.env) {
  const out = {};
  for (const name of VAULT_ENV_NAMES) {
    if (!Object.hasOwn(env, name)) continue;
    const value = env[name];
    delete env[name];
    if (typeof value === 'string' && value.length > 0) { taken.set(name, value); out[name] = value; }
  }
  return out;
}

// A vault variable as this process was given it: still in the environment (a process that never took them), or taken.
export function vaultEnv(name, env = process.env) {
  return env[name] ?? taken.get(name);
}

// HOSTEDSWITCH 10.14: the session program's own removal, called by the owner only (never the supervisor, which hands the
// switch on to the owners it restarts), after the holder has read. The switch and the record's path leave the environment,
// so no child (Chrome, a reader, a helper) is handed them. Nothing else is removed (a reviewer's final ruling on m5: the
// environment census is data, src/apc-hosted.mjs HOSTED_ENV_CENSUS). On a person's machine both are absent.
export function takeHostedSwitch(env = process.env) {
  const hosted = isHosted();
  delete env.APC_HOSTED;
  delete env.APC_HOSTED_RECORD;
  return hosted;
}
