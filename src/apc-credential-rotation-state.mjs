// The inactive root is encrypted under the current root with a purpose-specific key. KDBX
// custom data is not a user field and ordinary credential readers cannot select it. The
// current field remains readable by existing consumers throughout the rollback window.
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { refuse } from './apc-credentials-cli.mjs';
import { rotationFieldEncoding, rotationVersionState, rotationContinuityTag, withRotationCipherKey,
  unsealRotationVersion } from './apc-broker-vault.mjs';
export { rotationOperationPattern as opPattern, rotationEncodings as formats, decodeRotationField as decodeField,
  readRotationOperations as readOperations, rotationVersionState as stateOf, unsealRotationVersion as unseal,
  recordedRotationFieldMatches as recordedFieldMatches } from './apc-broker-vault.mjs';

export const transitionInvalid = () => refuse('rotation_transition_invalid', 'This transition is unavailable. Check rotation-status.');
export const conflict = () => refuse('rotation_conflict', 'The field or rotation changed. Check rotation-status before retrying.');

export function decodeFrame(bytes, encoding) {
  if (encoding === 'raw32' && bytes.length === 32) return Buffer.from(bytes);
  if (encoding !== 'raw32' && bytes.length === (encoding === 'base64' ? 44 : 43)) {
    const decoded = Buffer.from(bytes.toString('latin1'), encoding);
    if (decoded.length === 32 && bytes.equals(Buffer.from(decoded.toString(encoding)))) return decoded;
    decoded.fill(0);
  }
  refuse('rotation_frame_invalid', 'Expected exactly one canonical 32-byte key frame.');
}

const fieldText = (bytes, encoding) => bytes.toString(rotationFieldEncoding(encoding));
export const wireFrame = (bytes, encoding) => encoding === 'raw32' ? Buffer.from(bytes) : Buffer.from(bytes.toString(encoding));

const version = (entryId, label, timestamp) => ({
  scopeDigest: 'sha256:' + createHash('sha256').update(JSON.stringify(['apc.rotation.version.v1', entryId, label,
    randomBytes(24).toString('hex')])).digest('hex'), timestamp,
});
function seal(current, other, entryId, label, row) {
  return withRotationCipherKey(current, entryId, label, row, (key, context) => {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(context);
    const encrypted = Buffer.concat([cipher.update(other), cipher.final()]);
    return Buffer.concat([iv, encrypted, cipher.getAuthTag()]).toString('base64url');
  });
}

export function stageRow({entryId, label, id, encoding, timestamp, previous, current, replacement}) {
  if (current.equals(replacement)) refuse('rotation_frame_invalid', 'The replacement must differ from the current version.');
  const prior = rotationVersionState(previous).versions.current;
  const original = prior && previous.currentTag === rotationContinuityTag(current, prior) ? prior : version(entryId, label, timestamp);
  const row = {id, encoding, phase:'staged', original,
    replacement:version(entryId, label, timestamp)};
  row.currentTag = rotationContinuityTag(current, original);
  row.sealed = seal(current, replacement, entryId, label, row);
  return row;
}

export function changePhase(action, row, current, entryId, label) {
  const other = unsealRotationVersion(current, entryId, label, row);
  try {
    if (action === 'complete') {
      row.phase = 'promoted';
      row.currentTag = rotationContinuityTag(other, row.replacement);
      row.sealed = seal(other, current, entryId, label, row);
      return fieldText(other, row.encoding);
    }
    const restore = action === 'reverse' && row.phase === 'promoted';
    row.phase = action === 'reverse' ? 'reversed' : 'retired';
    delete row.sealed;
    row.currentTag = rotationContinuityTag(restore ? other : current, rotationVersionState(row).versions.current);
    return restore ? fieldText(other, row.encoding) : undefined;
  } finally { other.fill(0); }
}
