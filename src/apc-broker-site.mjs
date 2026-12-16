import { brokerLockSite, siteLockDecision } from './apc-broker-site-lock.mjs';
export { brokerLockSite } from './apc-broker-site-lock.mjs';
import { getDomain } from 'tldts';
import { unescape as decodeDisplayPath } from 'node:querystring';
import { brokerFieldDiagnostic } from './apc-broker-field-diagnostic.mjs';
import { brokerDenialDetails, withBrokerDenial, isBrokerSafeErrorCode, brokerCheckMeaning } from './apc-broker-denial.mjs';
import { isBrokerPortCheck } from './apc-broker-browser-port-error.mjs';

const hints = Object.freeze({
  broker_site_locked: 'This credential is locked to its saved site.',
  broker_destination_mismatch: 'Site binding is on; choose an entry saved for this site.',
  // LINKTRAPS EF6: the entry IS saved for the frame the box is in; the page around it is another site.
  broker_frame_page_binding: 'Site binding is on: this entry is saved for the frame the box is in, but the page around that frame is another site; with binding on, APC fills only on the entry\'s own site\'s page. Nothing was filled.',
  broker_field_absent: 'The selected entry has no such field.',
  broker_field_reserved: 'APC\'s own fields (APC …, the broker\'s passkey among them) are never released to a page.',
  broker_reference_invalid: 'Use a valid broker host, title or id reference.',
  broker_reference_ambiguous: 'No single saved entry matches this reference; use brokerFind and name one entry by its entryId.',
  broker_locked: 'Unlock the broker first.',
});

const referenceHints = Object.freeze({
  title: Object.freeze({
    several: "Several entries match this title; use one entry's whole title, or brokerPrivateFill {entryId, field, target} (brokerFind lists ids).",
    none: "No entry's title contains these words; brokerFind {words} lists titles and ids.",
  }),
  host: Object.freeze({
    several: 'Several entries are saved for this host; use a title reference (broker://@Title/Field) or brokerPrivateFill with the entryId.',
    none: 'No entry is saved for this host; an entry is also named by its title: broker://@Title/Field (brokerFind {words} lists titles and ids).',
  }),
});

export class BrokerReferenceError extends Error {
  constructor(code, context) {
    super(hints[code] ?? code);
    this.code = code;
    Object.assign(this, brokerDenialDetails(code), { message: this.message });
    // LINKTRAPS EF6: the page and the frame, by host, for the words.
    if (code === 'broker_frame_page_binding' && typeof context?.pageHost === 'string' && typeof context?.frameHost === 'string') {
      this.pageHost = context.pageHost; this.frameHost = context.frameHost;
    }
    if (code === 'broker_reference_ambiguous'
      && ['title', 'host'].includes(context?.refKind) && ['none', 'several'].includes(context?.matched)) {
      this.refKind = context.refKind;
      this.matched = context.matched;
    }
  }
}
const fail = (code, context) => { throw new BrokerReferenceError(code, context); };

const explicitScheme = /^[a-z][a-z0-9+.-]*:\/\//iu;
const schemeLessWebUrl = /^(?:localhost|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?|127(?:\.[0-9]{1,3}){3}|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?(?:[/?#].*)?$/iu;
const loopbackHost = host => host === 'localhost' || host.endsWith('.localhost')
  || /^127(?:\.[0-9]{1,3}){3}$/u.test(host) || host === '[::1]';

// Legacy vault records occasionally contain a host (and sometimes a path)
// without a scheme. Treat that spelling as HTTPS metadata only after a strict
// host-shaped check; it must never turn arbitrary text or credentials into a URL.
function normalizedBrokerUrl(value) {
  if (typeof value !== 'string' || value.length === 0) return null;
  const input = explicitScheme.test(value) ? value : schemeLessWebUrl.test(value) ? `https://${value}` : null;
  if (input === null) return null;
  try {
    const url = new URL(input);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || !url.hostname) return null;
    return url;
  } catch { return null; }
}

function canonicalBrokerSiteOrigin(value) {
  const url = normalizedBrokerUrl(value);
  if (url === null || (url.protocol === 'http:' && !loopbackHost(url.hostname))) return null;
  return url.origin;
}

export function brokerSite(value) {
  const origin = canonicalBrokerSiteOrigin(value);
  if (origin === null) return null;
  const url = new URL(origin);
  const host = getDomain(url.hostname, { allowPrivateDomains: true }) ?? url.hostname;
  return `${url.protocol}//${host}`;
}

// The optional site-binding relation (off by default). It is deliberately
// narrow: the destination must be the saved host or one of its subdomains,
// on the same scheme, on the saved port when the saved URL names one. A
// leading www. is ignored on both sides. It never matches a sibling tenant
// (saved a.host.tld must not match b.host.tld) and never a parent of the
// saved host unless the saved host is exactly www. plus that parent.
const withoutWWWLabel = host => host.replace(/^www\./u, '');
export function sameBrokerSite(savedUrl, destinationUrl) {
  const saved = canonicalBrokerSiteOrigin(savedUrl);
  const destination = canonicalBrokerSiteOrigin(destinationUrl);
  if (saved === null || destination === null) return false;
  const savedURL = new URL(saved);
  const destinationURL = new URL(destination);
  if (savedURL.protocol !== destinationURL.protocol) return false;
  if (savedURL.port !== '' && savedURL.port !== destinationURL.port) return false;
  const savedHost = withoutWWWLabel(savedURL.hostname);
  const destinationHost = withoutWWWLabel(destinationURL.hostname);
  return destinationHost === savedHost || destinationHost.endsWith(`.${savedHost}`);
}

export function assertBrokerSite(savedUrl, destinationUrl, siteBinding = false) {
  if (siteBinding && !sameBrokerSite(savedUrl, destinationUrl)) fail('broker_destination_mismatch');
}

// The entry lock uses the PSL site (including private suffixes), whereas the
// global switch retains its existing, narrower host relation. Intersect both.
export function assertBrokerEntrySite(entry, destinationUrl, siteBinding = false) {
  try { siteLockDecision(entry, { kind: 'endpoint', url: destinationUrl }); }
  catch (error) { if (error?.code === 'broker_site_locked') fail(error.code); throw error; }
  assertBrokerSite(entry?.origin, destinationUrl, siteBinding);
}

// entry.agentOrigin (set by the vault descriptor when an agent op created or
// changed the origin) remains visible in every reviewer and person prompt.
// It restricts release with Site binding ON and is informational when OFF.
// A saved legacy HTTP URL is metadata only; live destinations remain HTTPS
// (or loopback HTTP). This permits a one-way upgrade without enabling HTTP fill.
export function brokerSavedOrigin(value) {
  return normalizedBrokerUrl(value)?.origin ?? null;
}
// Listing metadata is not a fill destination: SSH/RDP/FTP sites remain useful
// here without broadening brokerSavedOrigin or the site's release boundary.
// Keep ordinary route paths, but never matrix parameters, addresses or tokens.
export function brokerDisplaySite(value) {
  if (typeof value !== 'string' || !value) return null;
  const input = explicitScheme.test(value) ? value : schemeLessWebUrl.test(value) ? `https://${value}` : null;
  if (!input) return null;
  try {
    const url = new URL(input);
    if (url.username || url.password || !url.hostname) return null;
    const origin = `${url.protocol}//${url.host}`;
    // Decode only for classification; return the original safe path spelling.
    const segments = url.pathname.split('/').map(segment => segment.split(/;|%3b/iu)[0]);
    const decoded = segments.map(segment => {
      let text = segment;
      for (let i = 0; i < 3; i++) {
        // Tolerate literal percent signs and malformed encoded bytes while
        // still exposing encoded private markers to the redaction check.
        const next = decodeDisplayPath(text);
        if (next === text) break;
        text = next;
      }
      return text;
    });
    if (decoded.some((segment, index) => /%[0-9a-f]{2}|[@;?#=]|[a-z0-9_-]{24,}/iu.test(segment)
      || (index < decoded.length - 1 && /^(?:token|access_token|refresh_token|session|sessionid|sid|code|ticket|state)$/iu.test(segment)))) return origin;
    const pathname = segments.join('/');
    return `${origin}${pathname === '/' ? '' : pathname}`;
  } catch { return null; }
}
export function brokerVaultSource(entry, field, destinationOrigin) {
  const capturedFields = Array.isArray(entry.capturedFields) ? entry.capturedFields : [];
  return { kind: 'vault', entryId: entry.id, field,
    ...(entry.siteLocked === true ? { siteLocked: true, siteLockSite: entry.siteLockSite ?? brokerLockSite(entry.origin) } : {}),
    ...(typeof entry.type === 'string' ? { type: entry.type } : {}),
    ...(capturedFields.includes(field) ? { captured: true } : {}),
    // CARDFIX1212: a meaning the person confirmed once for this field in Personal, while the value is the one they confirmed.
    ...(entry.type === 'card' && Object.hasOwn(entry.confirmedFields ?? {}, field) && typeof entry.confirmedFields[field] === 'string' ? { confirmed: true, confirmedMeaning: entry.confirmedFields[field] } : {}),
    ...(entry.canRemember === false ? { canRemember: false } : {}),
    ...(typeof entry.adoptedOrigin === 'string' ? { adoptedOrigin: entry.adoptedOrigin } : {}),
    ...(entry.type === 'oauth-profile' && field === 'account' ? { credentialKind: 'username' } : {}),
    ...(brokerSavedOrigin(entry.origin) ? { origin: brokerSavedOrigin(entry.origin) } : {}),
    savedSite: brokerSite(entry.origin) ?? brokerSavedOrigin(entry.origin),
    ...(Array.isArray(entry.allowedRelationships) ? { allowedRelationships: structuredClone(entry.allowedRelationships) } : {}),
    ...(Array.isArray(entry.allowedOrigins) ? { allowedOrigins: [...entry.allowedOrigins] } : {}), onSavedSite: sameBrokerSite(entry.origin, destinationOrigin),
    ...(entry.agentOrigin === true ? { agentOrigin: true } : {}) };
}

// A composed expiry has one destination box and two independently governed saved fields.
export function brokerVaultFieldsSource(entry, fields, origin) {
  const source = brokerVaultSource(entry, fields[0], origin);
  const result = { ...source, fields: [...fields] };
  if (fields.length === 1) return result;
  const captured = fields.filter(field => entry.capturedFields?.includes(field));
  if (captured.length) result.captured = true;
  const meanings = fields.filter(field => Object.hasOwn(entry.confirmedFields ?? {}, field))
    .map(field => [field, entry.confirmedFields[field]]);
  if (meanings.length) {
    result.confirmedParts = Object.fromEntries(meanings);
    result.confirmed = captured.every(field => Object.hasOwn(result.confirmedParts, field));
  }
  return result;
}

// APC's own fields (its bookkeeping and the broker's passkey, D-526): "APC " in any case, read as the vault reserves a label
// (trimmed) and as the release gates read it before (as given), so no label a gate refused before is released now.
export const brokerReservedField = label => { const text = String(label ?? ''); return /^apc /iu.test(text) || /^apc /iu.test(text.trim()); };

const titleRef = /^broker:\/\/@([^/]{1,128})\/([\w \-.]{1,64})$/u;
const hostRef = /^broker:\/\/([a-z0-9.-]+(?::[0-9]+)?|\[[a-f0-9:]+\](?::[0-9]+)?)\/([\w \-.]{1,64})$/iu;
// Explicit namespace: opaque ids must never be interpreted as host names.
// Encode each component separately (not as a URL authority): KDBX ids can
// contain '/', '+', '='; field labels can contain Unicode and separators.
const idRef = /^broker:\/\/id=([^/]+)\/([^/]+)$/u;
const withoutWWW = host => host.replace(/^www\./u, '');
const referenceHost = value => {
  try {
    const url = new URL(`https://${value}`);
    if (url.host.toLowerCase() !== value.toLowerCase() && `${url.hostname}:443` !== value.toLowerCase()) return null;
    return { hostname: withoutWWW(url.hostname), port: value.match(/:(\d+)$/u)?.[1] ?? null };
  } catch { return null; }
};

// Reference selection is independent of the destination, even when binding is on.
export function brokerReferenceEntry(vault, ref, destinationOrigin, siteBinding = false) {
  if (!vault?.isOpen) fail('broker_locked');
  const id = typeof ref === 'string' && idRef.exec(ref);
  const title = typeof ref === 'string' && titleRef.exec(ref);
  const host = !id && typeof ref === 'string' && hostRef.exec(ref);
  if (!title && !host && !id) fail('broker_reference_invalid');
  const wanted = host && referenceHost(host[1]);
  if (host && !wanted) fail('broker_reference_invalid');
  let entryId, field = (title || host || id)[2];
  if (id) {
    try { entryId = decodeURIComponent(id[1]); field = decodeURIComponent(id[2]); }
    catch { fail('broker_reference_invalid'); }
    if (!entryId || !field) fail('broker_reference_invalid');
  }
  // APC's own fields — its bookkeeping and the broker's passkey (D-526) — are
  // never released to a page, whatever a reference names.
  if (brokerReservedField(field)) fail('broker_field_reserved');
  let candidates = id ? vault.list().entries.filter(entry => entry.id === entryId)
    : title ? vault.entriesByTitle(title[1]) : vault.list().entries.filter(entry => {
    const origin = brokerSavedOrigin(entry.origin);
    if (origin === null) return false;
    const url = new URL(origin);
    return withoutWWW(url.hostname) === wanted.hostname
      && (wanted.port === null || (url.port || (url.protocol === 'https:' ? '443' : '80')) === wanted.port);
  });
  if (title) {
    const normalized = value => typeof value === 'string' ? value.normalize('NFC').trim() : '';
    const wantedTitle = normalized(title[1]);
    // Strict tiers only narrow the vault lookup's existing substring candidates;
    // normalization must never introduce another entry from the vault.
    const exact = candidates.filter(entry => normalized(entry.title) === wantedTitle);
    const folded = candidates.filter(entry => normalized(entry.title).toLowerCase() === wantedTitle.toLowerCase());
    // A nonempty stricter tier decides, including duplicate exact titles.
    candidates = exact.length ? exact : folded.length ? folded : candidates;
  }
  if (candidates.length !== 1) fail('broker_reference_ambiguous', {
    refKind: id ? 'id' : title ? 'title' : 'host', matched: candidates.length ? 'several' : 'none',
  });
  const entry = candidates[0];
  assertBrokerEntrySite(entry, destinationOrigin, siteBinding);
  if (!entry.fields.some(row => row.label === field)) fail('broker_field_absent');
  return { entry, field };
}

// SELECTFILL01431: a dropdown the saved value chooses no single option of (the browser port's typed refusal). The reply
// says which of the two it is and lists the dropdown's own words: all of them (the first 64), never the ones a hidden
// value answered to. Null for any other error.
export function brokerChoiceRefusal(error, { field = null } = {}) {
  // (Ruling 1: a secret is never chosen from a page's own list. No option is listed with this one.)
  if (error?.code === 'apc_broker_browser_port_secret_custom_widget') {
    return withBrokerDenial({ ok: false, code: 'secret_custom_widget', ...(typeof field === 'string' && field.length <= 128 ? { field } : {}),
      filled: false, outcome: 'not_sent', retrySafe: false, secretExposed: false, next: brokerDenialDetails('secret_custom_widget').action });
  }
  const code = /^apc_broker_browser_port_(select_option_(?:absent|ambiguous))$/u.exec(`${error?.code ?? ''}`)?.[1];
  if (!code) return null;
  const options = (Array.isArray(error.options) ? error.options : []).filter(text => typeof text === 'string').slice(0, 64).map(text => text.slice(0, 80));
  return withBrokerDenial({ ok: false, code, ...(typeof field === 'string' && field.length <= 128 ? { field } : {}), options,
    ...(Number.isSafeInteger(error.optionCount) && error.optionCount > options.length ? { optionCount: error.optionCount } : {}),
    outcome: 'not_sent', retrySafe: true, secretExposed: false });
}
// A dropdown whose option was chosen and which the page put back (the read-back's word: lost or different). Never
// reported as filled.
export function brokerNotStuckReply({ field = null, checked = null } = {}) {
  return withBrokerDenial({ ok: false, code: 'not_stuck', filled: false, ...(typeof field === 'string' && field.length <= 128 ? { field } : {}),
    ...(['lost', 'different'].includes(checked) ? { checked } : {}), outcome: 'reverted', retrySafe: true, secretExposed: false,
    next: brokerDenialDetails('not_stuck').action });
}

// LOSTWRITE01431: a box (not a dropdown) written, whose read-back a moment later says the page did not keep the value: emptied
// ('lost') or holding other text ('different'). Never reported as filled; `holds` says which, in one word, never a value.
export const brokerHeldWord = checked => (checked === 'lost' ? 'empty' : checked === 'different' ? 'other text' : null);
export function brokerNotKeptReply({ field = null, checked = null } = {}) {
  return withBrokerDenial({ ok: false, code: 'not_kept', filled: false, ...(typeof field === 'string' && field.length <= 128 ? { field } : {}),
    ...(['lost', 'different'].includes(checked) ? { checked, holds: brokerHeldWord(checked) } : {}), outcome: 'reverted', retrySafe: true, secretExposed: false,
    next: brokerDenialDetails('not_kept').action });
}

export function brokerFillRefusal(error) {
  const fieldDiagnostic = brokerFieldDiagnostic(error);
  if (fieldDiagnostic) return withBrokerDenial({ ok: false, ...fieldDiagnostic, secretExposed: false });
  { const choice = brokerChoiceRefusal(error); if (choice) return choice; }
  if (error instanceof BrokerReferenceError && Object.hasOwn(hints, error.code)) {
    const context = error.code === 'broker_reference_ambiguous'
      && ['title', 'host'].includes(error.refKind) && ['none', 'several'].includes(error.matched)
      ? { refKind: error.refKind, matched: error.matched } : null;
    if (error.code === 'broker_frame_page_binding' && error.frameHost && error.pageHost) {
      return withBrokerDenial({ ok: false, code: error.code, error: `Site binding is on: this entry is saved for ${error.frameHost}, the frame the box is in, but the page around that frame is ${error.pageHost}; with binding on, APC fills only on the entry's own site's page. Nothing was filled.` });
    }
    return withBrokerDenial({ ok: false, code: error.code, ...context,
      error: context ? referenceHints[context.refKind][context.matched] : hints[error.code] });
  }
  // EDGEFRAMES R21 (ruling 7): the box's own focus handler replaced or moved it before the write: nothing was written.
  if (error?.code === 'apc_broker_browser_port_target_moved_on_focus') return withBrokerDenial({ ok: false, code: error.code, secretExposed: false });
  if (error?.code === 'apc_broker_browser_port_target_not_writable') {
    return withBrokerDenial({ ok: false, code: 'broker_field_not_writable',
      error: 'Check the saved entry, website and writable fields. No field values are returned.' });
  }
  // STRIPE PAYOUT (2 Dec 2026): the same refusal, with its cause (the browser port's own fixed code), the check that refused
  // (value-free) and a next step. Never the exception's text.
  const cause = isBrokerSafeErrorCode(error?.code) ? error.code.replace(/^apc_broker_browser_port_/u, '') : 'unknown';
  const check = isBrokerPortCheck(error?.check) ? error.check : null;
  return withBrokerDenial({ ok: false, code: 'broker_fill_refused', cause, ...(check ? { check, checkMeaning: brokerCheckMeaning(check) } : {}),
    error: 'Check the saved entry, website and writable fields. No field values are returned.',
    next: fillRefusalNext[cause] ?? fillRefusalNext.unknown });
}
const fillRefusalNext = {
  target_changed: 'The box was found, then a check on the way to it refused (check names which). Look with describe and call brokerFill once more; if the same check answers again, report this reply (it carries no value). brokerPrivateFill with an explicit target answers the same check.',
  origin_mismatch: 'A frame on the way to the box is not on this page\'s own site, which brokerFill does not fill by label. brokerPrivateFill reaches it with an explicit target (target.frame: each frame\'s iframe selector and exact origin, outermost first; describe names the frames).',
  // (EDGEFRAMES R5: a frame the page writes itself, srcdoc, blob: or blank, carries the page's own origin and is filled; what
  // still has none is a sandboxed frame without allow-same-origin or another opaque-origin document, or one that changed
  // document.domain.)
  origin_opaque: 'The box\'s document has no origin APC releases to (a sandboxed frame without allow-same-origin, another document with an opaque origin, or one that changed document.domain): a person types it there.',
  target_not_unique: 'Several boxes match that name; use the exact label describe shows, the box\'s name or id, or brokerPrivateFill with an explicit target.',
  target_unavailable: 'The page could not be read just then; look with describe and call brokerFill again.',
  page_unavailable: 'The page is closed or not ready; look with describe and call brokerFill again.',
  unknown: 'Look with describe; brokerPrivateFill with an explicit target names the box exactly.',
};
