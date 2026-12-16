// Keyless header integrity and framing, not authentication or decryption.
import { createHash } from 'node:crypto';

const AES = '31c1f2e6bf714350be5805216afc5aff';
const CHACHA20 = 'd6038a2b8b6f4cb5a524339a31dbb59a';
const TWOFISH = 'ad68f29f576f4bb9a36ad47af965346c';
const ivLengths = new Map([[AES, 16], [CHACHA20, 12], [TWOFISH, 16]]);
const dictionarySizes = new Map([[0x04, 4], [0x05, 8], [0x08, 1], [0x0c, 4], [0x0d, 8]]);
function validateDictionary(bytes, invalid) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  // kdbxweb accepts any minor byte, but only major version 1.
  if (bytes.length < 2 || view.getUint16(0, true) >>> 8 !== 1) invalid();
  let offset = 2;
  const length = () => {
    if (bytes.length - offset < 4) invalid();
    const size = view.getInt32(offset, true);
    offset += 4;
    if (size < 0 || size > bytes.length - offset) invalid();
    return size;
  };
  for (;;) {
    if (offset === bytes.length) invalid();
    const type = bytes[offset++];
    // Like the stock reader, stop at the terminator. Unknown keys and
    // trailing extension bytes do not change the dictionary's framing.
    if (type === 0) return;
    const keyLength = length();
    if (keyLength === 0) invalid();
    offset += keyLength;
    const valueLength = length();
    if (dictionarySizes.has(type)) {
      if (valueLength !== dictionarySizes.get(type)) invalid();
    } else if (type !== 0x18 && type !== 0x42) invalid();
    offset += valueLength;
  }
}
export function validateKdbxStructure(bytes) {
  const invalid = () => { throw Object.assign(new Error('The file must be a structurally complete encrypted KDBX vault.'), { status: 400, code: 'invalid_vault' }); };
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 12) invalid();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint32(0, true) !== 0x9aa2d903 || view.getUint32(4, true) !== 0xb54bfb67) invalid();
  const minor = view.getUint16(8, true), major = view.getUint16(10, true);
  if (major !== 4 && !(major === 3 && minor === 1)) invalid();
  const width = major === 3 ? 2 : 4, seen = new Set();
  const required = major === 3 ? [2, 3, 4, 5, 6, 8, 9, 10] : [2, 3, 4, 11];
  const fixed = new Map([[2, 16], [3, 4], [4, 32], ...(major === 3 ? [[5, 32], [6, 8], [8, 32], [9, 32], [10, 4]] : [])]);
  let offset = 12, cipher, ivLength;
  for (;;) {
    if (bytes.length - offset < 1 + width) invalid();
    const id = bytes[offset++];
    const length = width === 2 ? view.getUint16(offset, true) : view.getUint32(offset, true);
    offset += width;
    if (length > 0x7fffffff || length > bytes.length - offset) invalid();
    if (id === 0) {
      // The sentinel value is advisory (kdbxweb writes a different marker);
      // field ID and four-byte length delimit it.
      if (length !== 4) invalid();
      offset += length;
      break;
    }
    if (required.includes(id) || id === 7) {
      if (seen.has(id) || (fixed.has(id) && length !== fixed.get(id)) || (length === 0 && id !== 7)) invalid();
      seen.add(id);
      if (id === 2) cipher = Buffer.from(bytes.subarray(offset, offset + length)).toString('hex');
      if (id === 7) ivLength = length;
    }
    if (major === 4 && (id === 11 || id === 12)) validateDictionary(bytes.subarray(offset, offset + length), invalid);
    offset += length;
  }
  if (required.some(id => !seen.has(id))) invalid();
  // Plugin ciphers may have no IV at all; enforce only known cipher sizes.
  if (ivLengths.has(cipher) && ivLength !== ivLengths.get(cipher)) invalid();
  const headerLength = offset;
  if (major === 3) {
    const payloadLength = bytes.length - offset;
    if (payloadLength < 32 || ((cipher === AES || cipher === TWOFISH) && payloadLength % 16 !== 0)) invalid();
  } else {
    // Header SHA-256 + header HMAC, then HMAC(32), length(4), data per
    // block, through the mandatory empty terminator. Never trust a length
    // before checking it against remaining bytes; no allocation is needed.
    if (bytes.length - offset < 64) invalid();
    const hash = createHash('sha256').update(bytes.subarray(0, offset)).digest();
    if (!hash.equals(bytes.subarray(offset, offset + 32))) invalid();
    offset += 64;
    let payloadLength = 0;
    for (;;) {
      if (bytes.length - offset < 36) invalid();
      const length = view.getUint32(offset + 32, true);
      offset += 36;
      if (length > 0x7fffffff || length > bytes.length - offset) invalid();
      if (length === 0) {
        if (payloadLength === 0 || offset !== bytes.length) invalid();
        // The reader concatenates block data before cipher decryption;
        // individual HMAC blocks need not align to the cipher block size.
        if ((cipher === AES || cipher === TWOFISH) && payloadLength % 16 !== 0) invalid();
        break;
      }
      payloadLength += length;
      offset += length;
    }
  }
  return { major, minor, headerLength };
}
