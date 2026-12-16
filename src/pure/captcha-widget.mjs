// CAPTCHAHANDOFF1112 (Advisor rulings 160, 166-168) + CAPTCHAKIND1112 K1 (Revision 2, row K1.26):
// The one frozen table of checkbox/challenge captcha widget endpoints, their roles, and the SET of check kinds each
// address & role can draw.
//
// K1.26 vendor documentation citations (checked 12 Dec 2026 against current vendor docs):
//  - Google reCAPTCHA:
//    * https://developers.google.com/recaptcha/docs/faq  (CSP frame-src: https://www.google.com/recaptcha/,
//      https://recaptcha.google.com/recaptcha/ ; alternate global domain https://www.recaptcha.net/recaptcha/)
//    * https://developers.google.com/recaptcha/docs/display  (v2 checkbox anchor vs bframe challenge vs invisible badge)
//  - hCaptcha:
//    * https://docs.hcaptcha.com/  (CSP frame-src: https://newassets.hcaptcha.com, https://hcaptcha.com)
//    * https://docs.hcaptcha.com/configuration/  (checkbox vs challenge frames, invisible size; challenge frames may
//      present picture grids or drag/slide tasks — multi-kind set per K-A / K1.13)
//  - Cloudflare Turnstile:
//    * https://developers.cloudflare.com/turnstile/reference/content-security-policy/
//      (CSP frame-src: https://challenges.cloudflare.com)
//    * https://developers.cloudflare.com/turnstile/concepts/widget/
//      (Managed mode chooses between non-interactive wait and interactive tick; Non-Interactive = wait; Invisible = badge)
//
// Matched on the parsed https COMMITTED address only (exact host or dot-bounded suffix where specified, plus path
// prefix where the host is shared); never on words or titles. src/browser-page-typed-check.mjs carries an in-page copy
// of CAPTCHA_WIDGET_ENDPOINTS; tests assert the two lists are equal.

export const CAPTCHA_WIDGET_ENDPOINTS = Object.freeze([
  Object.freeze({ vendor: 'recaptcha', host: 'www.google.com', suffix: false, path: '/recaptcha/' }),
  Object.freeze({ vendor: 'recaptcha', host: 'www.recaptcha.net', suffix: false, path: '/recaptcha/' }),
  Object.freeze({ vendor: 'recaptcha', host: 'recaptcha.google.com', suffix: false, path: '/' }),
  Object.freeze({ vendor: 'hcaptcha', host: 'hcaptcha.com', suffix: true, path: '/' }),
  Object.freeze({ vendor: 'turnstile', host: 'challenges.cloudflare.com', suffix: false, path: '/' }),
]);

// The response fields those widgets fill when solved: read for presence and length only, never the value.
export const CAPTCHA_WIDGET_RESPONSE_FIELDS = Object.freeze(['g-recaptcha-response', 'h-captcha-response', 'cf-turnstile-response']);

// K1.26 role & kind-set table (Revision 2: an address gives the vendor, role, and SET of kinds that frame can be;
// badges have an empty set `[]` and are never checks).
export const CAPTCHA_WIDGET_ROLES = Object.freeze([
  Object.freeze({
    vendor: 'recaptcha', role: 'badge', kinds: Object.freeze([]),
    doc: 'https://developers.google.com/recaptcha/docs/display',
    note: 'Invisible reCAPTCHA anchor (size=invisible) renders a floating badge only, not an interactive check.',
  }),
  Object.freeze({
    vendor: 'recaptcha', role: 'box', kinds: Object.freeze(['tick']),
    doc: 'https://developers.google.com/recaptcha/docs/faq',
    note: 'reCAPTCHA /anchor frame at normal or compact size renders the verification checkbox.',
  }),
  Object.freeze({
    vendor: 'recaptcha', role: 'challenge', kinds: Object.freeze(['grid']),
    doc: 'https://developers.google.com/recaptcha/docs/faq',
    note: 'reCAPTCHA /bframe frame renders the tile-selection picture grid challenge.',
  }),
  Object.freeze({
    vendor: 'hcaptcha', role: 'badge', kinds: Object.freeze([]),
    doc: 'https://docs.hcaptcha.com/configuration/',
    note: 'hCaptcha invisible checkbox frame (size=invisible) renders no interactive check.',
  }),
  Object.freeze({
    vendor: 'hcaptcha', role: 'box', kinds: Object.freeze(['tick']),
    doc: 'https://docs.hcaptcha.com/configuration/',
    note: 'hCaptcha frame=checkbox renders the verification checkbox.',
  }),
  Object.freeze({
    vendor: 'hcaptcha', role: 'challenge', kinds: Object.freeze(['grid', 'slide']),
    doc: 'https://docs.hcaptcha.com/configuration/',
    note: 'hCaptcha frame=challenge renders either a picture grid or a drag/slide puzzle; structure picks between them.',
  }),
  Object.freeze({
    vendor: 'turnstile', role: 'badge', kinds: Object.freeze([]),
    doc: 'https://developers.cloudflare.com/turnstile/concepts/widget/',
    note: 'Cloudflare Turnstile invisible widget renders no interactive check.',
  }),
  Object.freeze({
    vendor: 'turnstile', role: 'widget', kinds: Object.freeze(['wait', 'tick']),
    doc: 'https://developers.cloudflare.com/turnstile/concepts/widget/',
    note: 'Cloudflare Turnstile Managed / Non-Interactive widget renders an automatic wait check that may escalate to a tick.',
  }),
]);

const hostMatches = (hostname, { host, suffix }) => hostname === host || (suffix && hostname.endsWith(`.${host}`));

/** The vendor of a checkbox-captcha widget at this address, or null. https only. */
export function captchaWidgetVendor(address) {
  let url;
  try { url = new URL(String(address ?? '')); } catch { return null; }
  if (url.protocol !== 'https:' || url.username || url.password) return null;
  const hostname = url.hostname.toLowerCase().replace(/\.$/u, '');
  for (const endpoint of CAPTCHA_WIDGET_ENDPOINTS) {
    if (hostMatches(hostname, endpoint) && url.pathname.startsWith(endpoint.path)) return endpoint.vendor;
  }
  return null;
}

export const isCaptchaWidgetAddress = address => captchaWidgetVendor(address) !== null;

/**
 * K1 (Revision 2, row K1.26): resolve a frame's COMMITTED https address (and optional rendered box dimensions) to its
 * vendor, role, and SET of possible check kinds.
 * Returns `null` when the address is not on the frozen vendor table.
 * Returns `{ vendor, role, kinds, badge }` when it is:
 *  - `badge === true` (`kinds: []`) means an invisible-size / sitewide badge -> NO check (K1.12).
 *  - `kinds.length === 1` means a single-kind vendor frame (e.g. reCAPTCHA anchor -> `['tick']`, bframe -> `['grid']`).
 *  - `kinds.length > 1` means a multi-kind vendor frame (e.g. hCaptcha challenge -> `['grid', 'slide']`, Turnstile ->
 *    `['wait', 'tick']`): structure inside that frame selects the exact kind, still at `certain` (Revision 2 / K-A).
 */
export function captchaWidgetRole(address, { width = null, height = null } = {}) {
  let url;
  try { url = new URL(String(address ?? '')); } catch { return null; }
  if (url.protocol !== 'https:' || url.username || url.password) return null;
  const vendor = captchaWidgetVendor(address);
  if (vendor === null) return null;

  const path = url.pathname.toLowerCase();
  const query = url.searchParams;
  const hash = (url.hash ?? '').toLowerCase();
  const sizeParam = (query.get('size') ?? '').toLowerCase();
  const isTinyBox = Number.isFinite(width) && Number.isFinite(height) && (width < 20 || height < 20);

  if (vendor === 'recaptcha') {
    if (path.includes('/bframe')) {
      return Object.freeze({ vendor, role: 'challenge', kinds: Object.freeze(['grid']), badge: false });
    }
    if (path.includes('/anchor')) {
      // Invisible reCAPTCHA badge: explicit `size=invisible` parameter, or collapsed badge size (e.g. 256x60 badge strip
      // with badge= query or tiny invisible dimensions < 20px). Normal checkbox is 304x78; compact is 164x144.
      const isBadge = sizeParam === 'invisible' || isTinyBox
        || (query.has('badge') && Number.isFinite(width) && Number.isFinite(height) && height <= 64 && width <= 260);
      return isBadge
        ? Object.freeze({ vendor, role: 'badge', kinds: Object.freeze([]), badge: true })
        : Object.freeze({ vendor, role: 'box', kinds: Object.freeze(['tick']), badge: false });
    }
    return isTinyBox
      ? Object.freeze({ vendor, role: 'badge', kinds: Object.freeze([]), badge: true })
      : Object.freeze({ vendor, role: 'widget', kinds: Object.freeze(['tick', 'grid']), badge: false });
  }

  if (vendor === 'hcaptcha') {
    const hashParams = new URLSearchParams(hash.startsWith('#') ? hash.slice(1) : hash);
    const frameRole = (hashParams.get('frame') ?? query.get('frame') ?? '').toLowerCase();
    const hSize = (hashParams.get('size') ?? sizeParam).toLowerCase();
    if (frameRole === 'challenge' || path.includes('/challenge')) {
      return Object.freeze({ vendor, role: 'challenge', kinds: Object.freeze(['grid', 'slide']), badge: false });
    }
    if (frameRole === 'checkbox' || path.includes('/checkbox')) {
      if (hSize === 'invisible' || isTinyBox) {
        return Object.freeze({ vendor, role: 'badge', kinds: Object.freeze([]), badge: true });
      }
      return Object.freeze({ vendor, role: 'box', kinds: Object.freeze(['tick']), badge: false });
    }
    if (hSize === 'invisible' || isTinyBox) {
      return Object.freeze({ vendor, role: 'badge', kinds: Object.freeze([]), badge: true });
    }
    return Object.freeze({ vendor, role: 'widget', kinds: Object.freeze(['tick', 'grid', 'slide']), badge: false });
  }

  if (vendor === 'turnstile') {
    const invisible = sizeParam === 'invisible' || path.includes('/invisible') || isTinyBox;
    if (invisible) {
      return Object.freeze({ vendor, role: 'badge', kinds: Object.freeze([]), badge: true });
    }
    return Object.freeze({ vendor, role: 'widget', kinds: Object.freeze(['wait', 'tick']), badge: false });
  }

  return null;
}
