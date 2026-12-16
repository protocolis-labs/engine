import {
  createHash,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const SIGNING_DOMAIN = Buffer.from('APC-DEPLOYMENT-WITNESS-V1\0', 'utf8');
const IDENTITY_DOMAIN = Buffer.from('APC-DEPLOYMENT-IDENTITY-V1\0', 'utf8');
const WITNESS_ID_DOMAIN = Buffer.from('APC-DEPLOYMENT-WITNESS-ID-V1\0', 'utf8');
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const ISSUER_ID = /^apc_deployment_issuer_sha256:[a-f0-9]{64}$/u;
const WITNESS_ID = /^apc_deployment_witness_sha256:[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class DeploymentWitnessError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DeploymentWitnessError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new DeploymentWitnessError(
      'deployment_witness_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function decodePublicKey(publicKeySpki) {
  if (typeof publicKeySpki !== 'string' || publicKeySpki.length === 0
    || Buffer.byteLength(publicKeySpki, 'utf8') > 4096) {
    throw new DeploymentWitnessError(
      'deployment_witness_public_key_invalid',
      'deployment witness public key is invalid',
    );
  }
  let der;
  let publicKey;
  try {
    der = Buffer.from(publicKeySpki, 'base64');
    if (der.length === 0 || der.toString('base64') !== publicKeySpki) throw new Error('non-canonical base64');
    publicKey = createPublicKey({ key: der, format: 'der', type: 'spki' });
    if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('not Ed25519');
  } catch {
    throw new DeploymentWitnessError(
      'deployment_witness_public_key_invalid',
      'deployment witness public key is not canonical Ed25519 SPKI',
    );
  }
  const canonicalDer = publicKey.export({ format: 'der', type: 'spki' });
  if (!canonicalDer.equals(der)) {
    throw new DeploymentWitnessError(
      'deployment_witness_public_key_invalid',
      'deployment witness public key does not reproduce its SPKI encoding',
    );
  }
  return { publicKey, der };
}

function issuerIdForDer(der) {
  return `apc_deployment_issuer_sha256:${sha256(der)}`;
}

function statementBytes(statement) {
  return Buffer.concat([SIGNING_DOMAIN, Buffer.from(canonicalJson(statement), 'utf8')]);
}

function witnessIdForStatement(statement) {
  return `apc_deployment_witness_sha256:${sha256(Buffer.concat([
    WITNESS_ID_DOMAIN,
    Buffer.from(canonicalJson(statement), 'utf8'),
  ]))}`;
}

function validateStatement(statement) {
  exactKeys(statement, [
    'currentArtifactDigest', 'currentOriginDigest', 'deploymentIdentityDigest',
    'issuedAtGeneration', 'issuerId', 'rawDeploymentIdentityIncluded', 'schema',
  ], 'deployment witness statement');
  if (statement.schema !== 'apc-deployment-witness-statement.v1'
    || !ISSUER_ID.test(statement.issuerId ?? '')
    || ![statement.deploymentIdentityDigest, statement.currentArtifactDigest,
      statement.currentOriginDigest].every(value => SHA256_HEX.test(value ?? ''))
    || !Number.isInteger(statement.issuedAtGeneration) || statement.issuedAtGeneration < 1
    || statement.rawDeploymentIdentityIncluded !== false) {
    throw new DeploymentWitnessError(
      'deployment_witness_statement_invalid',
      'deployment witness statement is invalid',
    );
  }
  return statement;
}

export function createDeploymentWitnessIssuer({ privateKey, publicKey } = {}) {
  if (!privateKey || !publicKey || privateKey.asymmetricKeyType !== 'ed25519'
    || publicKey.asymmetricKeyType !== 'ed25519') {
    throw new DeploymentWitnessError(
      'deployment_witness_issuer_invalid',
      'deployment witness issuer requires an Ed25519 key pair',
    );
  }
  const derivedPublic = createPublicKey(privateKey);
  if (!derivedPublic.equals(publicKey)) {
    throw new DeploymentWitnessError(
      'deployment_witness_issuer_invalid',
      'deployment witness issuer key pair does not match',
    );
  }
  const der = publicKey.export({ format: 'der', type: 'spki' });
  return {
    issuerId: issuerIdForDer(der),
    privateKey,
    publicKey,
    publicKeySpki: der.toString('base64'),
  };
}

export function createDeploymentWitnessTrust(issuers) {
  if (!Array.isArray(issuers) || issuers.length < 1 || issuers.length > 16) {
    throw new DeploymentWitnessError(
      'deployment_witness_trust_invalid',
      'deployment witness trust requires one to sixteen issuers',
    );
  }
  const trust = {
    schema: 'apc-deployment-witness-trust.v1',
    issuers: issuers.map(issuer => ({
      issuerId: issuer.issuerId,
      algorithm: 'Ed25519',
      publicKeySpki: issuer.publicKeySpki,
    })),
  };
  validateDeploymentWitnessTrust(trust);
  return trust;
}

export function validateDeploymentWitnessTrust(trust) {
  exactKeys(trust, ['issuers', 'schema'], 'deployment witness trust');
  if (trust.schema !== 'apc-deployment-witness-trust.v1'
    || !Array.isArray(trust.issuers) || trust.issuers.length < 1 || trust.issuers.length > 16) {
    throw new DeploymentWitnessError(
      'deployment_witness_trust_invalid',
      'deployment witness trust header is invalid',
    );
  }
  const issuerIds = new Set();
  const publicKeys = new Set();
  for (const [index, issuer] of trust.issuers.entries()) {
    exactKeys(issuer, ['algorithm', 'issuerId', 'publicKeySpki'], `deployment witness issuer ${index}`);
    const { der } = decodePublicKey(issuer.publicKeySpki);
    const derivedIssuerId = issuerIdForDer(der);
    if (issuer.algorithm !== 'Ed25519' || !ISSUER_ID.test(issuer.issuerId ?? '')
      || issuer.issuerId !== derivedIssuerId || issuerIds.has(issuer.issuerId)
      || publicKeys.has(issuer.publicKeySpki)) {
      throw new DeploymentWitnessError(
        'deployment_witness_trust_invalid',
        `deployment witness issuer ${index} is invalid or duplicated`,
      );
    }
    issuerIds.add(issuer.issuerId);
    publicKeys.add(issuer.publicKeySpki);
  }
  canonicalJson(trust, { maxBytes: 128 * 1024 });
  return trust;
}

export function issueDeploymentWitness({
  deploymentIdentity,
  currentArtifactDigest,
  currentOriginDigest,
  issuedAtGeneration,
} = {}, issuer) {
  if (!UUID.test(deploymentIdentity ?? '')
    || ![currentArtifactDigest, currentOriginDigest].every(value => SHA256_HEX.test(value ?? ''))
    || !Number.isInteger(issuedAtGeneration) || issuedAtGeneration < 1) {
    throw new DeploymentWitnessError(
      'deployment_witness_issue_input_invalid',
      'deployment witness issue input is invalid',
    );
  }
  const checkedIssuer = createDeploymentWitnessIssuer(issuer);
  const statement = {
    schema: 'apc-deployment-witness-statement.v1',
    issuerId: checkedIssuer.issuerId,
    deploymentIdentityDigest: sha256(Buffer.concat([
      IDENTITY_DOMAIN,
      Buffer.from(deploymentIdentity, 'utf8'),
    ])),
    currentArtifactDigest,
    currentOriginDigest,
    issuedAtGeneration,
    rawDeploymentIdentityIncluded: false,
  };
  const witness = {
    schema: 'apc-deployment-witness.v1',
    witnessId: witnessIdForStatement(statement),
    statement,
    signature: {
      algorithm: 'Ed25519',
      value: sign(null, statementBytes(statement), checkedIssuer.privateKey).toString('base64'),
    },
  };
  verifyDeploymentWitness(witness, createDeploymentWitnessTrust([checkedIssuer]));
  return witness;
}

export function verifyDeploymentWitness(witness, trust) {
  validateDeploymentWitnessTrust(trust);
  exactKeys(witness, ['schema', 'signature', 'statement', 'witnessId'], 'deployment witness');
  exactKeys(witness.signature, ['algorithm', 'value'], 'deployment witness signature');
  validateStatement(witness.statement);
  if (witness.schema !== 'apc-deployment-witness.v1'
    || !WITNESS_ID.test(witness.witnessId ?? '')
    || witness.witnessId !== witnessIdForStatement(witness.statement)
    || witness.signature.algorithm !== 'Ed25519') {
    throw new DeploymentWitnessError(
      'deployment_witness_invalid',
      'deployment witness envelope is invalid',
    );
  }
  const trusted = trust.issuers.find(item => item.issuerId === witness.statement.issuerId);
  if (!trusted) {
    throw new DeploymentWitnessError(
      'deployment_witness_issuer_untrusted',
      'deployment witness issuer is not explicitly trusted',
    );
  }
  const { publicKey } = decodePublicKey(trusted.publicKeySpki);
  let signature;
  try {
    signature = Buffer.from(witness.signature.value, 'base64');
    if (signature.length !== 64 || signature.toString('base64') !== witness.signature.value) {
      throw new Error('invalid signature encoding');
    }
  } catch {
    throw new DeploymentWitnessError(
      'deployment_witness_signature_invalid',
      'deployment witness signature encoding is invalid',
    );
  }
  if (!verify(null, statementBytes(witness.statement), publicKey, signature)) {
    throw new DeploymentWitnessError(
      'deployment_witness_signature_invalid',
      'deployment witness signature did not verify',
    );
  }
  canonicalJson(witness, { maxBytes: 128 * 1024 });
  return witness.statement;
}
