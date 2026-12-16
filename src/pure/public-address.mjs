// Is a numeric IP address a public internet address? Plain strings in, a boolean out.
// No DNS, I/O, clocks, or retained state. See public-address.spec.md and
// tests/vectors/public-address.vectors.json.

export function isPublicIpv4(address) {
  if (typeof address !== 'string') return false;
  const octets = address.split('.').map(part => /^[0-9]{1,3}$/u.test(part) ? Number(part) : NaN);
  if (octets.length !== 4 || octets.some(value => !Number.isInteger(value) || value < 0 || value > 255)) return false;
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

export function isPublicIpv6(address) {
  if (typeof address !== 'string') return false;
  const normalized = address.toLowerCase().split('%')[0];
  if (normalized.startsWith('::ffff:')) return isPublicIpv4(normalized.slice('::ffff:'.length));
  const firstHextet = Number.parseInt(normalized.split(':', 1)[0], 16);
  if (!Number.isInteger(firstHextet) || firstHextet < 0x2000 || firstHextet > 0x3fff) return false;
  if (normalized.startsWith('2001:db8:')) return false;
  return true;
}

export function isPublicAddress(address) {
  if (typeof address !== 'string') return false;
  return address.includes(':') ? isPublicIpv6(address) : isPublicIpv4(address);
}
