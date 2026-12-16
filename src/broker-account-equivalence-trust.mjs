import { createHash, createPublicKey } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
} from 'node:fs';
import { userInfo } from 'node:os';
import { dirname, join, resolve } from 'node:path';

import { canonicalJson } from './canonical-json.mjs';

const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class BrokerAccountEquivalenceTrustError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrokerAccountEquivalenceTrustError';
    this.code = code;
  }
}

export function defaultBrokerAccountEquivalenceTrustPath() {
  return join(
    userInfo().homedir,
    '.local',
    'state',
    'apc',
    'broker-account-equivalence-trust.json',
  );
}

function exactKeys(value, expected) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...expected].sort());
}

function unsafeTrustRoot() {
  return new BrokerAccountEquivalenceTrustError(
    'broker_account_equivalence_trust_unsafe',
    'the fixed broker trust root is not a private owner-controlled regular file',
  );
}

function checkedDirectory(directory, uid) {
  let info;
  try {
    info = lstatSync(directory);
  } catch {
    throw new BrokerAccountEquivalenceTrustError(
      'broker_account_equivalence_trust_unavailable',
      'the fixed broker account-equivalence trust root is unavailable',
    );
  }
  if (info.isSymbolicLink() || !info.isDirectory()
    || (uid !== null && info.uid !== uid) || (info.mode & 0o022) !== 0) {
    throw unsafeTrustRoot();
  }
  return info;
}

function privateRegularFile(info, uid) {
  return !info.isSymbolicLink() && info.isFile()
    && (uid === null || info.uid === uid) && (info.mode & 0o077) === 0
    && info.nlink === 1 && info.size >= 1 && info.size <= 64 * 1024;
}

function samePathIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino
    && left.uid === right.uid && left.mode === right.mode;
}

function sameFile(left, right) {
  return samePathIdentity(left, right)
    && left.nlink === right.nlink && left.size === right.size;
}

function sameFileGeneration(left, right) {
  return sameFile(left, right)
    && left.mtimeMs === right.mtimeMs && left.ctimeMs === right.ctimeMs;
}

function checkedAncestors(absolute, uid, fixedInstallationRoot) {
  const directories = [dirname(absolute)];
  if (fixedInstallationRoot) {
    const home = resolve(userInfo().homedir);
    const expected = resolve(defaultBrokerAccountEquivalenceTrustPath());
    if (absolute !== expected) throw unsafeTrustRoot();
    let cursor = dirname(absolute);
    while (cursor !== home) {
      if (cursor === dirname(cursor) || !cursor.startsWith(`${home}/`)) {
        throw unsafeTrustRoot();
      }
      cursor = dirname(cursor);
      directories.push(cursor);
    }
  }
  const unique = [...new Set(directories)];
  return unique.map(directory => ({
    directory,
    info: checkedDirectory(directory, uid),
  }));
}

function checkedPrivateFile(file, { fixedInstallationRoot }) {
  const absolute = resolve(file);
  let link;
  try {
    link = lstatSync(absolute);
  } catch {
    throw new BrokerAccountEquivalenceTrustError(
      'broker_account_equivalence_trust_unavailable',
      'the fixed broker account-equivalence trust root is unavailable',
    );
  }
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  const ancestors = checkedAncestors(absolute, uid, fixedInstallationRoot);
  if (!privateRegularFile(link, uid)) throw unsafeTrustRoot();
  let descriptor;
  try {
    descriptor = openSync(
      absolute,
      fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0),
    );
    const opened = fstatSync(descriptor);
    if (!privateRegularFile(opened, uid) || !sameFile(link, opened)) {
      throw unsafeTrustRoot();
    }
    return {
      absolute,
      descriptor,
      fixedInstallationRoot,
      uid,
      opened,
      ancestors,
    };
  } catch (error) {
    if (descriptor !== undefined) closeSync(descriptor);
    if (error instanceof BrokerAccountEquivalenceTrustError) throw error;
    throw unsafeTrustRoot();
  }
}

function readExact(descriptor, size) {
  const output = Buffer.alloc(size);
  let offset = 0;
  while (offset < size) {
    const count = readSync(descriptor, output, offset, size - offset, offset);
    if (count < 1) throw unsafeTrustRoot();
    offset += count;
  }
  return output;
}

function recheckOpenedPath(checked) {
  const firstPath = lstatSync(checked.absolute);
  if (!privateRegularFile(firstPath, checked.uid)
    || !sameFile(firstPath, checked.opened)) throw unsafeTrustRoot();
  const currentAncestors = checkedAncestors(
    checked.absolute,
    checked.uid,
    checked.fixedInstallationRoot,
  );
  if (currentAncestors.length !== checked.ancestors.length
    || currentAncestors.some((item, index) => item.directory !== checked.ancestors[index].directory
      || !samePathIdentity(item.info, checked.ancestors[index].info))) {
    throw unsafeTrustRoot();
  }
  const secondPath = lstatSync(checked.absolute);
  if (!privateRegularFile(secondPath, checked.uid)
    || !sameFile(secondPath, checked.opened)) throw unsafeTrustRoot();
}

export function validateBrokerAccountEquivalenceTrust(input) {
  if (!exactKeys(input, ['keys', 'schema'])
    || input.schema !== 'apc-broker-account-equivalence-trust.v1'
    || !Array.isArray(input.keys) || input.keys.length < 1 || input.keys.length > 16) {
    throw new BrokerAccountEquivalenceTrustError(
      'broker_account_equivalence_trust_invalid',
      'broker account-equivalence trust root has an invalid fixed shape',
    );
  }
  const keys = input.keys.map((record) => {
    if (!exactKeys(record, ['algorithm', 'keyId', 'publicKeySpki'])
      || record.algorithm !== 'Ed25519' || !KEY_ID.test(record.keyId ?? '')
      || typeof record.publicKeySpki !== 'string') {
      throw new BrokerAccountEquivalenceTrustError(
        'broker_account_equivalence_trust_invalid',
        'broker account-equivalence trust key is invalid',
      );
    }
    let der;
    let publicKey;
    try {
      der = Buffer.from(record.publicKeySpki, 'base64');
      publicKey = createPublicKey({ key: der, format: 'der', type: 'spki' });
    } catch {
      throw new BrokerAccountEquivalenceTrustError(
        'broker_account_equivalence_trust_invalid',
        'broker account-equivalence trust key cannot be decoded',
      );
    }
    if (der.length < 1 || der.toString('base64') !== record.publicKeySpki
      || publicKey.asymmetricKeyType !== 'ed25519'
      || !publicKey.export({ format: 'der', type: 'spki' }).equals(der)
      || record.keyId !== `uwc-ed25519:${sha256(der).slice(0, 32)}`) {
      throw new BrokerAccountEquivalenceTrustError(
        'broker_account_equivalence_trust_invalid',
        'broker account-equivalence trust key identity is stale',
      );
    }
    return { ...record };
  });
  if (new Set(keys.map(key => key.keyId)).size !== keys.length
    || new Set(keys.map(key => key.publicKeySpki)).size !== keys.length) {
    throw new BrokerAccountEquivalenceTrustError(
      'broker_account_equivalence_trust_invalid',
      'broker account-equivalence trust keys are duplicated',
    );
  }
  return {
    schema: input.schema,
    keys,
    trustedBrokerKeyIds: keys.map(key => key.keyId),
  };
}

export function loadBrokerAccountEquivalenceTrust(file = undefined) {
  const fixedInstallationRoot = file === undefined;
  const checkedFile = checkedPrivateFile(
    file ?? defaultBrokerAccountEquivalenceTrustPath(),
    { fixedInstallationRoot },
  );
  const { absolute, descriptor } = checkedFile;
  let value;
  try {
    const before = fstatSync(descriptor);
    const first = readExact(descriptor, before.size);
    const middle = fstatSync(descriptor);
    const second = readExact(descriptor, before.size);
    const after = fstatSync(descriptor);
    recheckOpenedPath(checkedFile);
    if (!sameFileGeneration(before, middle) || !sameFileGeneration(middle, after)
      || !first.equals(second)) throw unsafeTrustRoot();
    value = JSON.parse(first.toString('utf8'));
  } catch (error) {
    if (error instanceof BrokerAccountEquivalenceTrustError) throw error;
    throw new BrokerAccountEquivalenceTrustError(
      'broker_account_equivalence_trust_invalid',
      'broker account-equivalence trust root is not stable valid JSON',
    );
  } finally {
    closeSync(descriptor);
  }
  const checked = validateBrokerAccountEquivalenceTrust(value);
  return { ...checked, path: absolute };
}

export function assertBrokerAccountEquivalenceIssuer(artifact, trust) {
  const checked = validateBrokerAccountEquivalenceTrust({
    schema: trust?.schema,
    keys: trust?.keys,
  });
  const signatures = artifact?.envelope?.signatures;
  if (!Array.isArray(signatures) || signatures.length !== 1) {
    throw new BrokerAccountEquivalenceTrustError(
      'broker_account_equivalence_issuer_untrusted',
      'broker account-equivalence artifact lacks one trusted issuer',
    );
  }
  const signature = signatures[0];
  const key = checked.keys.find(item => item.keyId === signature.keyid);
  if (!key || key.publicKeySpki !== signature.publicKeySpki) {
    throw new BrokerAccountEquivalenceTrustError(
      'broker_account_equivalence_issuer_untrusted',
      'broker account-equivalence artifact issuer is absent from fixed broker trust',
    );
  }
  return signature.keyid;
}
