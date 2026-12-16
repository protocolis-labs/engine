import { createHash } from 'node:crypto';
import {
  lstatSync,
  readFileSync,
  realpathSync,
} from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { canonicalJson } from './canonical-json.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const DEFAULT_PACKAGE_ROOT = fileURLToPath(new URL('..', import.meta.url));

// This is an untrusted post-load provider-off self-measurement set, not a
// production admission manifest or a proof of the already loaded code.
export const PROVIDER_OFF_CUSTODY_MEASUREMENT_PATHS = Object.freeze([
  'package.json',
  'src/apc.mjs',
  'src/authenticated-session-authority-head.mjs',
  'src/authenticated-session-authority-store.mjs',
  'src/canonical-json.mjs',
  'src/credential-broker-store.mjs',
  'src/device-authority-custody-admission.mjs',
  'src/device-authority-custody-client.mjs',
  'src/device-authority-custody-protocol.mjs',
  'src/device-authority-custody-runtime.mjs',
  'src/device-authority-custody-store.mjs',
]);

export class DeviceAuthorityCustodyAdmissionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DeviceAuthorityCustodyAdmissionError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new DeviceAuthorityCustodyAdmissionError(code, message);
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function checkedPackageRoot(packageRoot) {
  if (typeof packageRoot !== 'string' || !path.isAbsolute(packageRoot)) {
    fail('custody_artifact_measurement_failed', 'Custody package root is invalid');
  }
  const stat = lstatSync(packageRoot);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    fail('custody_artifact_measurement_failed', 'Custody package root is not a real directory');
  }
  return realpathSync(packageRoot);
}

export function measureProviderOffCustodyArtifact({
  packageRoot = DEFAULT_PACKAGE_ROOT,
} = {}) {
  const root = checkedPackageRoot(packageRoot);
  const files = [];
  for (const relativePath of PROVIDER_OFF_CUSTODY_MEASUREMENT_PATHS) {
    const absolutePath = path.join(root, relativePath);
    const relative = path.relative(root, absolutePath);
    if (relative !== relativePath || relative.startsWith('..') || path.isAbsolute(relative)) {
      fail('custody_artifact_measurement_failed', 'Custody measurement path escaped its root');
    }
    let stat;
    let bytes;
    try {
      stat = lstatSync(absolutePath);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) {
        fail(
          'custody_artifact_measurement_failed',
          'Custody measurement member is not one private regular file',
        );
      }
      bytes = readFileSync(absolutePath);
      const after = lstatSync(absolutePath);
      if (after.dev !== stat.dev || after.ino !== stat.ino || after.size !== stat.size
        || after.mtimeMs !== stat.mtimeMs || bytes.length !== stat.size) {
        fail(
          'custody_artifact_measurement_raced',
          'Custody measurement member changed while it was measured',
        );
      }
      files.push({
        path: relativePath,
        bytes: bytes.length,
        sha256: sha256(bytes),
      });
    } finally {
      bytes?.fill(0);
    }
  }
  const manifest = Object.freeze({
    schema: 'apc-provider-off-custody-artifact-measurement.v1',
    files: Object.freeze(files.map(file => Object.freeze(file))),
  });
  return Object.freeze({
    manifest,
    manifestSha256: sha256(canonicalJson(manifest)),
    admission: Object.freeze({
      admissionClass: 'untrusted_post_load_self_measurement_provider_off',
      artifactAuthority: 'untrusted_self_measurement_only',
      trustedArtifactMeasurement: false,
      authenticatedPeer: false,
      brokerSupervisedLaunch: false,
      administratorOwnedInstall: false,
      rootOwnedImmutableInstall: false,
      nativeClientShim: false,
      oneUseScopedCapabilities: false,
      privateRoot: false,
      rootApiExportAllowed: false,
      sameUidIsolation: false,
      productionReady: false,
      realOriginAllowed: false,
      privateValueUse: false,
    }),
  });
}

export function providerOffCustodyActorContextSha256(measurement) {
  if (!measurement || typeof measurement !== 'object'
    || !SHA256_HEX.test(measurement.manifestSha256 ?? '')) {
    fail('custody_artifact_measurement_failed', 'Custody artifact measurement is invalid');
  }
  return sha256(Buffer.concat([
    Buffer.from('APC-PROVIDER-OFF-CUSTODY-ACTOR-CONTEXT-SHA256-V1\0', 'utf8'),
    Buffer.from(canonicalJson({
      protocol: 'apc.authenticated-session-authority-custody.v1',
      artifactManifestSha256: measurement.manifestSha256,
      admissionClass: measurement.admission.admissionClass,
    }), 'utf8'),
  ]));
}

export const deviceAuthorityCustodyAdmissionVersion = () =>
  'provider-off-measured-custody-admission-v1';
