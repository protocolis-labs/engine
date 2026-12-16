// Host-only reviewer routing, snapshotted at owner startup. This file contains
// no credentials and does not select the broker's transfer mode.
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import path from 'node:path';
import { apcSettingsPath } from './apc-settings.mjs';
import { loadBrokerReviewConfig, loadBrokerReviewChainConfig } from './apc-broker-review.mjs';
// HOSTEDSWITCH C3 / §3.7: no reviewing model on the hosted service: neither broker-review.json nor its variables are read.
import { isHosted } from './apc-hosted.mjs';

const MAX_CONFIG_BYTES = 8_192;
const ENV_KEYS = ['ENDPOINT', 'MODEL', 'API_KEY', 'TIMEOUT_MS', 'UPSTREAM']
  .map(suffix => `APC_BROKER_REVIEW_${suffix}`);
const invalid = () => Object.freeze({ enabled: false, reason: 'configuration_invalid' });

export function brokerReviewConfigPath(options = {}) {
  const paths = (options.platform ?? process.platform) === 'win32' ? path.win32 : path.posix;
  return paths.join(paths.dirname(apcSettingsPath(options)), 'broker-review.json');
}

export function loadBrokerReviewStartupConfig({ env = process.env, ...pathOptions } = {}) {
  if (isHosted()) return Object.freeze({ enabled: false, reason: 'hosted' });
  // An environment override must be complete. Never mix a partial/invalid
  // override with a different saved endpoint or silently fall back to it.
  // Any APC_BROKER_REVIEW_* variable replaces broker-review.json entirely; a
  // stray one (for example a leftover API key without endpoint and model)
  // says so explicitly, naming the variables but never their values.
  const environmentKeys = ENV_KEYS.filter(key => Object.hasOwn(env, key));
  if (environmentKeys.length) {
    if (!env.APC_BROKER_REVIEW_ENDPOINT || !env.APC_BROKER_REVIEW_MODEL) {
      return Object.freeze({ enabled: false, reason: 'environment_override_incomplete',
        environmentKeys: Object.freeze(environmentKeys) });
    }
    return loadBrokerReviewConfig(env);
  }
  let descriptor;
  let raw;
  try {
    descriptor = openSync(brokerReviewConfigPath({ ...pathOptions, env }), 'r');
    const stat = fstatSync(descriptor);
    if (!stat.isFile() || stat.size > MAX_CONFIG_BYTES) return invalid();
    const bytes = Buffer.alloc(MAX_CONFIG_BYTES + 1);
    let count = 0;
    while (count < bytes.length) {
      const read = readSync(descriptor, bytes, count, bytes.length - count, null);
      if (read === 0) break;
      count += read;
    }
    if (count > MAX_CONFIG_BYTES) return invalid();
    raw = JSON.parse(bytes.subarray(0, count).toString('utf8'));
  } catch (error) {
    return error?.code === 'ENOENT' ? loadBrokerReviewConfig({}) : invalid();
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
  if (raw?.schema === 'apc-broker-review-config.v2') return loadBrokerReviewChainConfig(raw, env);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)
    || raw.schema !== 'apc-broker-review-config.v1'
    || Object.keys(raw).some(key => !['schema', 'endpoint', 'model', 'timeoutMs', 'upstream'].includes(key))
    || (raw.timeoutMs !== undefined && (!Number.isSafeInteger(raw.timeoutMs)
      || raw.timeoutMs < 1 || raw.timeoutMs > 60_000))) return invalid();
  const config = loadBrokerReviewConfig({
    APC_BROKER_REVIEW_ENDPOINT: raw.endpoint,
    APC_BROKER_REVIEW_MODEL: raw.model,
    ...(raw.timeoutMs === undefined ? {} : { APC_BROKER_REVIEW_TIMEOUT_MS: String(raw.timeoutMs) }),
    ...(raw.upstream === undefined ? {} : { APC_BROKER_REVIEW_UPSTREAM: raw.upstream }),
  });
  return config.enabled ? config : invalid();
}
