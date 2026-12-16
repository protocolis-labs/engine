// EDGE-NAV K1a (ATTACK-EDGE-NAV.md B.3 rule 1): the ONE form of a page's address that is written to disk, said in a
// recovery reply, or quoted inside an error. `address` is the origin and the path, with a token-like or
// credential-shaped path segment masked and a matrix parameter (`;jsessionid=...`) cut; never a user:password part, a
// query or a fragment. `lossy` says something was withheld: such an address no longer names the page it came from, so
// nothing is ever requested from it (K4).
// The segment rules are the runtime's failed-call rules (src/browser-kernel-playwright-runtime.mjs tokenLikeAddressPart,
// CREDENTIAL_SHAPES), copied here so the owner, the runtime and the receipt projection share one pure module. One
// stricter rule than those (the builder's choice, named): a segment holding an e-mail address is masked too.

const MASK = '[masked]';
const tokenLike = value => (value.length >= 20 && /[a-z]/iu.test(value) && /\d/u.test(value))
  || (/^[A-Za-z0-9_-]{32,}$/u.test(value) && /[a-z]/u.test(value) && /[A-Z]/u.test(value))
  || /^[\w-]+\.[\w-]+\.[\w-]+$/u.test(value);
const CREDENTIAL_SHAPES = [
  /\bbearer\s+[\w.~+/=-]{8,}/iu,
  /\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}/u,
  /\b(?:sk|pk|rk)_(?:live|test)_[\w]{8,}|\bgh[pousr]_[\w]{20,}|\bgithub_pat_[\w]{20,}|\bxox[abprs]-[\w-]{10,}|\bAKIA[0-9A-Z]{16}\b|\bAIza[\w-]{30,}/u,
  /\b(?:(?:access|refresh|id|api|auth|session|client)?[_\s-]?(?:token|key|secret|password|passphrase|credential))["']?\s*[:=]\s*["']?[^\s"',;}]{4,}/iu,
  /[^\s@/]+@[^\s@/]+\.[^\s@/]+/u,
];
const secretSegment = segment => {
  let decoded = segment;
  try { decoded = decodeURIComponent(segment); } catch { /* a malformed escape is judged as written */ }
  return tokenLike(decoded) || CREDENTIAL_SHAPES.some(shape => shape.test(decoded));
};

export function savedAddress(url) {
  const text = typeof url === 'string' ? url : String(url ?? '');
  let parsed;
  try { parsed = new URL(text); } catch { return { address: '', lossy: text.length > 0 }; }
  if (parsed.href === 'about:blank') return { address: 'about:blank', lossy: false };
  const hierarchical = ['http:', 'https:', 'file:'].includes(parsed.protocol);
  // (Another scheme's whole text is its content, a data: or javascript: address above all: only its scheme is said.)
  if (!hierarchical) return { address: parsed.protocol, lossy: parsed.href !== parsed.protocol };
  const beforeHash = parsed.href.split('#')[0];
  let lossy = parsed.username !== '' || parsed.password !== '' || parsed.search !== '' || beforeHash.includes('?')
    || parsed.hash !== '' || parsed.href.includes('#');
  const segments = parsed.pathname.split('/').map(segment => {
    const cut = segment.indexOf(';');
    const kept = cut >= 0 ? segment.slice(0, cut) : segment;
    if (cut >= 0) lossy = true;
    if (kept && secretSegment(kept)) { lossy = true; return MASK; }
    return kept;
  });
  const origin = parsed.protocol === 'file:' ? `file://${parsed.host}` : parsed.origin;
  return { address: `${origin}${segments.join('/')}`, lossy };
}

// EDGE-NAV K1a (i) / A.9 r12 (2 Dec ruling 4): the ONE check on an address an agent supplies, before anything loads. It
// reads the address as the browser would: leading and trailing blanks and controls dropped, any `view-source:` taken
// off, and a scheme-relative (`//host`) or relative address resolved against `base`. `userinfo` says whether it carries a
// user name or password before its host; `address` is that address as savedAddress says it (no user name or password).
export function addressUserinfo(text, base = 'https://address.invalid/') {
  if (typeof text !== 'string') return { userinfo: false, address: '' };
  let inner = text.replace(/^[\u0000- ]+|[\u0000- ]+$/gu, '').replace(/[\t\n\r]/gu, '');
  while (/^view-source:/iu.test(inner)) inner = inner.slice('view-source:'.length).replace(/^[\u0000- ]+/u, '');
  let parsed;
  try { parsed = new URL(inner, base); } catch { return { userinfo: /@/u.test(inner) && /:\/\/|^\/\//u.test(inner), address: '' }; }
  return { userinfo: parsed.username !== '' || parsed.password !== '', address: savedAddress(parsed.href).address };
}
