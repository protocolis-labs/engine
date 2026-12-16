// Binary-only outer-broker activation capsule. It carries no authority,
// descriptors, paths, or credential interpretation beyond the inherited FD3
// form-frame contract.
import { isUtf8 } from 'node:buffer';
import { types } from 'node:util';

import { snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';

const MAGIC = Buffer.from('APCBA001', 'ascii');
const FORM_MAGIC = Buffer.from('KVUWC001', 'ascii');
const HEADER_BYTES = 76;
const FORM_HEADER_BYTES = 17;
const KEY_BYTES = 32;
const MAX_USERNAME_BYTES = 4_096;
const MAX_PASSWORD_BYTES = 16_384;
const MIN_FORM_BYTES = FORM_HEADER_BYTES + 2;
const MAX_FORM_BYTES = FORM_HEADER_BYTES + MAX_USERNAME_BYTES + MAX_PASSWORD_BYTES;
const MAX_CAPSULE_BYTES = HEADER_BYTES + MAX_FORM_BYTES;
const TYPED_ARRAY_BYTE_LENGTH = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype), 'byteLength',
)?.get;

const invalid = () => { throw new TypeError('private broker activation capsule is invalid'); };
const exact = (value, keys, field) => snapshotBrowserKernelExactShallowRecord(value, keys, {
  fail: invalid, code: 'browser_kernel_private_broker_activation_invalid', field,
});

function ordinaryBuffer(value, minimum, maximum) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) invalid();
  let length;
  try { length = Reflect.apply(TYPED_ARRAY_BYTE_LENGTH, value, []); } catch { invalid(); }
  if (!Number.isSafeInteger(length) || length < minimum || length > maximum) invalid();
  const keys = Reflect.ownKeys(value);
  if (keys.length !== length || keys.some(key => typeof key !== 'string')) invalid();
  for (let index = 0; index < length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set
      || descriptor.enumerable !== true || descriptor.writable !== true || descriptor.configurable !== true) invalid();
  }
  return Object.freeze({ value, length });
}

function fixed(value) {
  return ordinaryBuffer(value, KEY_BYTES, KEY_BYTES).value;
}

function form(value) {
  const checked = ordinaryBuffer(value, MIN_FORM_BYTES, MAX_FORM_BYTES), buffer = checked.value;
  if (!buffer.subarray(0, 8).equals(FORM_MAGIC) || buffer[8] !== 3) invalid();
  const usernameLength = buffer.readUInt32BE(9), passwordLength = buffer.readUInt32BE(13);
  if (usernameLength < 1 || usernameLength > MAX_USERNAME_BYTES
    || passwordLength < 1 || passwordLength > MAX_PASSWORD_BYTES
    || FORM_HEADER_BYTES + usernameLength + passwordLength !== checked.length) invalid();
  const username = buffer.subarray(FORM_HEADER_BYTES, FORM_HEADER_BYTES + usernameLength);
  const password = buffer.subarray(FORM_HEADER_BYTES + usernameLength);
  if (!isUtf8(username) || !isUtf8(password)) invalid();
  return checked;
}

function decodedForm(value) {
  return form(value);
}

/** Returns an owned binary capsule; all inputs remain borrowed and unchanged. */
export function encodeBrowserKernelPrivateBrokerActivation(value) {
  if (arguments.length !== 1) invalid();
  const input = exact(value, ['bindingSha256', 'key', 'formBytes'], 'activation capsule input');
  const binding = fixed(input.bindingSha256), key = fixed(input.key), formBytes = form(input.formBytes);
  let ownedBinding = null, ownedKey = null, ownedForm = null, capsule = null;
  try {
    ownedBinding = Buffer.from(binding); ownedKey = Buffer.from(key); ownedForm = Buffer.from(formBytes.value);
    capsule = Buffer.alloc(HEADER_BYTES + ownedForm.length);
    MAGIC.copy(capsule, 0); ownedBinding.copy(capsule, 8); ownedKey.copy(capsule, 40);
    capsule.writeUInt32BE(ownedForm.length, 72); ownedForm.copy(capsule, HEADER_BYTES);
    return capsule;
  } catch (error) {
    capsule?.fill(0);
    throw error;
  } finally {
    ownedBinding?.fill(0); ownedKey?.fill(0); ownedForm?.fill(0);
  }
}

/** Decodes a borrowed capsule into independent owned buffers; the caller fills
 * `key` and `formBytes` after its bounded FD handoff. */
export function decodeBrowserKernelPrivateBrokerActivation(bytes, value) {
  if (arguments.length !== 2) invalid();
  const input = exact(value, ['bindingSha256'], 'activation capsule binding');
  const binding = fixed(input.bindingSha256), borrowed = ordinaryBuffer(bytes,
    HEADER_BYTES + MIN_FORM_BYTES, MAX_CAPSULE_BYTES);
  let capsule = null, key = null, formBytes = null;
  try {
    capsule = Buffer.from(borrowed.value);
    if (!capsule.subarray(0, 8).equals(MAGIC) || !capsule.subarray(8, 40).equals(binding)) invalid();
    const length = capsule.readUInt32BE(72);
    if (length < MIN_FORM_BYTES || length > MAX_FORM_BYTES || HEADER_BYTES + length !== capsule.length) invalid();
    decodedForm(capsule.subarray(HEADER_BYTES));
    key = Buffer.from(capsule.subarray(40, 72));
    formBytes = Buffer.from(capsule.subarray(HEADER_BYTES));
    return Object.freeze({ key, formBytes });
  } catch (error) {
    key?.fill(0); formBytes?.fill(0);
    throw error;
  } finally {
    capsule?.fill(0);
  }
}
