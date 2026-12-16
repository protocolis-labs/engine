const PUBLIC_REQUEST_HEADERS = new Set(['accept', 'content-type']);

function hasOnlyPublicHeaderValues(headers, permittedHeaders) {
  return headers && typeof headers === 'object' && !Array.isArray(headers)
    && Object.getPrototypeOf(headers) === Object.prototype
    && Object.entries(headers).every(([name, value]) => (
      permittedHeaders.has(name.toLowerCase())
      && name === name.toLowerCase()
      && typeof value === 'string'
      && !/[\r\n]/u.test(value)
      && Buffer.byteLength(value, 'utf8') <= 8_192
    ));
}

export function publicRequestHeadersAreAuthorityFree(headers) {
  return hasOnlyPublicHeaderValues(headers, PUBLIC_REQUEST_HEADERS);
}
