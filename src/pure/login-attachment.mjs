// Shared by the LOCAL viewer's picker and its authenticated edit handler.
export const MAX_LOGIN_ATTACHMENT_BYTES = 32 * 1024;

export function validAttachmentName(name) {
  return typeof name === 'string' && name.length > 0 && name !== '.' && name !== '..'
    && !/[/\\\p{Cc}\p{Cf}\p{Cs}]/u.test(name) && new TextEncoder().encode(name).length <= 255;
}

// The request identity binds its two slot states. Reusing the identity for a different
// edit conflicts without storing a receipt. Only the slot itself acknowledges a retry.
export function attachmentIdentity(binding, entry, name, before, after) {
  return JSON.stringify(['login-attachment-v1', binding, entry, name, before, after]);
}
