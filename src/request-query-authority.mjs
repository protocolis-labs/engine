// Recognizable authority forms only; other query values are still private and redacted in public listings.
const AUTHORITY_NAME = /(?:csrf|xsrf|token|auth|session|secret|api[-_]?key|password|credential|signature)/iu;
const AUTHORIZATION_VALUE = /(?:^|\s)(?:bearer|basic)\s+\S+/iu;
const JWT_VALUE = /(?:^|[^A-Za-z0-9_-])[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:$|[^A-Za-z0-9_-])/u;
const PRIVATE_KEY_VALUE = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/u;
export function authorityQueryEntry(name, value) {
  for (let i = 0; i < 4; i += 1) {
    if (AUTHORITY_NAME.test(name) || AUTHORIZATION_VALUE.test(value) || JWT_VALUE.test(value) || PRIVATE_KEY_VALUE.test(value)) return true;
    try {
      const decodedName = decodeURIComponent(name);
      const decodedValue = decodeURIComponent(value);
      if (decodedName === name && decodedValue === value) return false;
      name = decodedName; value = decodedValue;
    } catch { return false; }
  }
  return AUTHORITY_NAME.test(name) || AUTHORIZATION_VALUE.test(value) || JWT_VALUE.test(value) || PRIVATE_KEY_VALUE.test(value);
}
