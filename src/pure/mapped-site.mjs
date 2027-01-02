// A mapped site, as data. A person installs a map; the engine runs it over plain HTTP with no browser.
// The map names every origin the engine may contact, the origins that may receive the vault's values, a fixed sign-in
// exchange and named operations. It holds no credential, cookie or token: those are placeholders ({{login.password}},
// {{secret.token}}) that only the runtime fills, only for the origins the map declared. Nothing in this file touches the
// network, the vault or the disk.
import { createHash } from 'node:crypto';

export const SITE_MAP_SCHEMA = 'apc-mapped-site.v1';
// Typed outcomes. A network, DNS, TLS or 5xx failure is always
// `unavailable`, never `challenge`.
export const OUTCOMES = Object.freeze(['ok', 'signed_in', 'challenge', 'mfa', 'locked', 'reset', 'terms', 'credential_refused',
  'rate_limited', 'unavailable', 'unexpected_page', 'budget', 'login_required', 'refused', 'not_found', 'unknown']);
// Stops that latch a login until a person clears it: retrying into them risks a lockout. They are what only a person
// can settle. A challenge (a robot check, a captcha, a bot wall) is NOT one of them (it
// passes, and says nothing about the login): it ends that one request, and
// the next one may ask again within the ceilings the map already has. A rule may still latch one it names (`latch: true`).
export const LATCHED_OUTCOMES = Object.freeze(['mfa', 'locked', 'reset', 'terms', 'credential_refused']);
// Outcomes a fail rule may name. `code_refused` and `code_expired` are the sign-in's code step's own (T5): the site did not
// take the code. They never latch and never send the password again; APC answers `mfa` with that reason, keeps the challenge
// for one more try, and at two tries stops. A rule may name them on a step that declares needs: otp, nowhere else.
export const RULE_OUTCOMES = Object.freeze(['challenge', 'mfa', 'locked', 'reset', 'terms', 'credential_refused', 'rate_limited',
  'unavailable', 'unexpected_page', 'login_required', 'refused', 'not_found', 'code_refused', 'code_expired']);
export const CODE_OUTCOMES = Object.freeze(['code_refused', 'code_expired']);
const COOKIE_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/u;
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);
const SITE_RE = /^[a-z0-9][a-z0-9-]{0,62}$/u;
const NAME_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/u;
const VAR_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/u;
const HEADER_NAME_RE = /^[A-Za-z0-9-]{1,64}$/u;
// Headers a map may not set: the runtime owns the cookie header and routing.
const RESERVED_HEADERS = new Set(['cookie', 'host', 'content-length', 'connection', 'transfer-encoding', 'upgrade', 'te',
  'trailer', 'proxy-authorization', 'forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-real-ip']);
const ROOTS = new Set(['login', 'otp', 'input', 'binding', 'vars', 'secret', 'pkce', 'random', 'now']);
const FILTERS = new Set(['raw', 'url', 'form', 'base64', 'base64url', 'json', 'lower', 'upper', 'trim', 'string', 'slice']);
// Roots an expectation may compare against (never a vault value or a secret).
const EXPECTATION_ROOTS = new Set(['input', 'binding', 'vars']);
const LIMIT_DEFAULTS = Object.freeze({ timeoutMs: 30_000, maxBytes: 2_000_000, signInsPerHour: 2, maxRedirects: 10,
  minRequestIntervalMs: 0 });
// Markers of a page that IS a robot check. Cloudflare's /cdn-cgi/challenge-platform/scripts/jsd detection script is
// injected into ordinary pages, so only its challenge-page form counts.
const DEFAULT_CHALLENGE_PATTERN = 'data-sitekey|g-recaptcha|cf-turnstile|h-captcha|hcaptcha\\.com/1/api|cf-chl-|/cdn-cgi/challenge-platform/(?:h/[a-z]/)?orchestrate|challenges\\.cloudflare\\.com/turnstile';

export class SiteMapError extends Error {
  constructor(message, where = null) {
    super(where ? `${where}: ${message}` : message);
    this.name = 'SiteMapError';
    this.code = 'site_map_invalid';
  }
}
const bad = (where, message) => { throw new SiteMapError(message, where); };
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
function onlyKeys(value, keys, where) {
  if (!isObject(value)) bad(where, 'must be an object');
  for (const key of Object.keys(value)) if (!keys.includes(key)) bad(where, `unknown key "${key}"`);
}

// --------------------------------------------------------------------------------------------- canonical form
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (isObject(value)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
export const siteMapDigest = map => createHash('sha256').update(canonicalJson(map)).digest('hex');

// --------------------------------------------------------------------------------------------- origins
const LOOPBACK_V4 = /^127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/u;
export function isLoopbackHost(hostname) { return LOOPBACK_V4.test(hostname) || hostname === '[::1]'; }
/** The origin of an http(s) URL the engine may contact: https anywhere, plain http only to a literal loopback address. */
export function contactOrigin(value, where) {
  let url;
  try { url = new URL(value); } catch { bad(where, 'is not a URL'); }
  if (url.username || url.password) bad(where, 'carries credentials');
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackHost(url.hostname))) {
    bad(where, 'must be https (plain http only to a literal loopback address)');
  }
  return url.origin;
}

// --------------------------------------------------------------------------------------------- paths
/** "a.b[0].c" or 'a["x.y"]' into segments. */
export function parsePath(text, where = 'path') {
  if (typeof text !== 'string' || !text || text.length > 256) bad(where, 'must be a dotted path');
  const segments = [];
  const re = /(?:^|\.)([A-Za-z_$][A-Za-z0-9_$-]*)|\[(\d{1,6})\]|\["([^"\\]{1,128})"\]/uy;
  let at = 0;
  while (at < text.length) {
    re.lastIndex = at;
    const match = re.exec(text);
    if (!match || match.index !== at) bad(where, `"${text}" is not a dotted path`);
    segments.push(match[1] ?? (match[2] !== undefined ? Number(match[2]) : match[3]));
    at = re.lastIndex;
  }
  return segments;
}
export function getPath(value, segments) {
  let current = value;
  for (const segment of segments) {
    if (current === null || typeof current !== 'object') return undefined;
    if (typeof segment === 'number' ? !Array.isArray(current) : !Object.hasOwn(current, segment)) return undefined;
    current = current[segment];
  }
  return current;
}
export function setPath(value, segments, next) {
  let current = value;
  for (let index = 0; index < segments.length - 1; index += 1) {
    const segment = segments[index];
    if (current[segment] === null || typeof current[segment] !== 'object') current[segment] = typeof segments[index + 1] === 'number' ? [] : {};
    current = current[segment];
  }
  current[segments.at(-1)] = next;
}

// --------------------------------------------------------------------------------------------- templates
// {{root.path}}, {{root.path | filter}}, {{root.path | slice:START:END}}.
const PLACEHOLDER = /\{\{\s*([A-Za-z_][A-Za-z0-9_.\-[\]"]*)\s*(?:\|\s*([a-z0-9]+)(?::(\d{1,4}))?(?::(\d{1,4}))?\s*)?\}\}/gu;
const WHOLE = /^\{\{\s*([A-Za-z_][A-Za-z0-9_.\-[\]"]*)\s*(?:\|\s*([a-z0-9]+)(?::(\d{1,4}))?(?::(\d{1,4}))?\s*)?\}\}$/u;
/** Check every placeholder in a template string at load time; returns the roots it uses. */
export function templateRoots(text, where, allowed = ROOTS) {
  const roots = new Set();
  if (typeof text !== 'string') bad(where, 'must be a string');
  const stray = text.replace(PLACEHOLDER, '');
  if (stray.includes('{{') || stray.includes('}}')) bad(where, 'has a malformed placeholder');
  for (const match of text.matchAll(PLACEHOLDER)) {
    const segments = parsePath(match[1], where);
    const root = segments[0];
    if (!allowed.has(root)) bad(where, `placeholder root "${root}" is not available here`);
    if (segments.length < 2) bad(where, `placeholder {{${match[1]}}} names no value`);
    if (match[2] !== undefined && !FILTERS.has(match[2])) bad(where, `unknown filter "${match[2]}"`);
    if ((match[2] === 'slice') !== (match[3] !== undefined)) bad(where, 'slice takes slice:START or slice:START:END, and only slice takes numbers');
    roots.add(root);
  }
  return roots;
}
const FORM_ESCAPE = /[!'()*~]/gu;
function applyFilter(value, filter, start, end) {
  const text = typeof value === 'string' ? value : value === undefined || value === null ? '' : typeof value === 'object' ? JSON.stringify(value) : String(value);
  switch (filter) {
    case 'url': return encodeURIComponent(text);
    case 'form': return encodeURIComponent(text).replace(FORM_ESCAPE, char => `%${char.charCodeAt(0).toString(16).toUpperCase()}`).replace(/%20/gu, '+');
    case 'base64': return Buffer.from(text, 'utf8').toString('base64');
    case 'base64url': return Buffer.from(text, 'utf8').toString('base64url');
    case 'json': return JSON.stringify(value ?? null);
    case 'lower': return text.toLowerCase();
    case 'upper': return text.toUpperCase();
    case 'trim': return text.trim();
    case 'slice': return text.slice(Number(start), end === undefined ? undefined : Number(end));
    default: return text;
  }
}
/**
 * Render a template string. `resolve(segments)` returns the value for a placeholder or throws. `defaultFilter(root)`
 * chooses the encoding when the placeholder names none (a URL encodes caller input by default). Every root used is
 * added to `used`.
 */
export function renderString(text, resolve, { used = new Set(), defaultFilter = () => 'raw' } = {}) {
  return text.replace(PLACEHOLDER, (_whole, path, filter, start, end) => {
    const segments = parsePath(path);
    used.add(segments[0]);
    return applyFilter(resolve(segments), filter ?? defaultFilter(segments[0]), start, end);
  });
}
/** A JSON template: a string that is exactly one placeholder keeps the value's own type. */
export function renderJson(template, resolve, used = new Set()) {
  if (typeof template === 'string') {
    const whole = WHOLE.exec(template);
    if (whole && (whole[2] === undefined || whole[2] === 'raw')) {
      const segments = parsePath(whole[1]);
      used.add(segments[0]);
      const value = resolve(segments);
      return value === undefined ? null : structuredClone(value);
    }
    return renderString(template, resolve, { used });
  }
  if (Array.isArray(template)) return template.map(item => renderJson(item, resolve, used));
  if (isObject(template)) return Object.fromEntries(Object.entries(template).map(([key, item]) => [key, renderJson(item, resolve, used)]));
  return template;
}
function jsonTemplateRoots(template, where, allowed, roots = new Set()) {
  if (typeof template === 'string') { for (const root of templateRoots(template, where, allowed)) roots.add(root); }
  else if (Array.isArray(template)) template.forEach((item, index) => jsonTemplateRoots(item, `${where}[${index}]`, allowed, roots));
  else if (isObject(template)) for (const [key, item] of Object.entries(template)) jsonTemplateRoots(item, `${where}.${key}`, allowed, roots);
  return roots;
}

// --------------------------------------------------------------------------------------------- matchers
function checkRegex(source, where, flags = 'su') {
  if (typeof source !== 'string' || !source || source.length > 2048) bad(where, 'must be a regular expression');
  try { return new RegExp(source, flags); } catch { bad(where, 'is not a valid regular expression'); }
}
function checkStatus(value, where) {
  const list = Array.isArray(value) ? value : [value];
  if (!list.length) bad(where, 'names no status');
  for (const item of list) {
    if (!(Number.isInteger(item) && item >= 100 && item <= 599) && !(typeof item === 'string' && /^[1-5]xx$/u.test(item))) bad(where, 'takes statuses like 200 or "4xx"');
  }
  return list;
}
function checkPlace(value, where) {
  onlyKeys(value, ['origin', 'host', 'path', 'pathPattern', 'present', 'ignoreCase'], where);
  const out = {};
  if (value.ignoreCase !== undefined) { if (typeof value.ignoreCase !== 'boolean') bad(`${where}.ignoreCase`, 'is true or false'); out.ignoreCase = value.ignoreCase; }
  if (value.origin !== undefined) out.origin = contactOrigin(value.origin, `${where}.origin`);
  if (value.host !== undefined) { if (typeof value.host !== 'string' || !value.host) bad(`${where}.host`, 'must be a host'); out.host = value.host.toLowerCase(); }
  if (value.path !== undefined) { if (typeof value.path !== 'string' || !value.path.startsWith('/')) bad(`${where}.path`, 'must start with /'); out.path = value.path; }
  if (value.pathPattern !== undefined) { checkRegex(value.pathPattern, `${where}.pathPattern`, 'u'); out.pathPattern = value.pathPattern; }
  if (value.present !== undefined) { if (typeof value.present !== 'boolean') bad(`${where}.present`, 'is true or false'); out.present = value.present; }
  return out;
}
function checkValueExpectation(expected, where, allowCount) {
  onlyKeys(expected, ['exists', 'not', 'in', 'pattern', 'type', 'min', 'max', 'normalized', 'digits', 'contains', ...(allowCount ? ['count'] : [])], where);
  if (expected.pattern !== undefined) checkRegex(expected.pattern, `${where}.pattern`, 'u');
  if (expected.in !== undefined && !Array.isArray(expected.in)) bad(`${where}.in`, 'must be a list');
  if (expected.type !== undefined && !['string', 'number', 'boolean', 'object', 'array', 'null'].includes(expected.type)) bad(`${where}.type`, 'is a JSON type');
  for (const key of ['min', 'max']) if (expected[key] !== undefined && !Number.isFinite(expected[key])) bad(`${where}.${key}`, 'is a number');
  for (const key of ['not', 'normalized']) if (typeof expected[key] === 'string') templateRoots(expected[key], `${where}.${key}`, EXPECTATION_ROOTS);
  // digits: the same number written in digits, leading zeros ignored, given as a JSON string or number (an account
  // number a site writes with leading zeros and a person enrols with them).
  if (expected.digits !== undefined) {
    if (typeof expected.digits !== 'string' || !expected.digits) bad(`${where}.digits`, 'is a digit string or a template');
    templateRoots(expected.digits, `${where}.digits`, EXPECTATION_ROOTS);
  }
  // contains: a text holds this value, as written and standing on its own (textHolds).
  if (expected.contains !== undefined) {
    if (typeof expected.contains !== 'string') bad(`${where}.contains`, 'is a text or a template');
    const roots = templateRoots(expected.contains, `${where}.contains`, EXPECTATION_ROOTS);
    if (!roots.size && !longEnough(expected.contains)) bad(`${where}.contains`, `is at least ${CONTAINS_MIN} characters`);
  }
  if (expected.count !== undefined) {
    // {count: {where: {field: value | {...}}, is: N}}: how many array members match, e.g. exactly one account row.
    onlyKeys(expected.count, ['where', 'is', 'min', 'max'], `${where}.count`);
    if (!isObject(expected.count.where)) bad(`${where}.count.where`, 'maps member fields to expected values');
    for (const [field, item] of Object.entries(expected.count.where)) {
      parsePath(field, `${where}.count.where`);
      if (isObject(item)) checkValueExpectation(item, `${where}.count.where.${field}`, false);
      else if (typeof item === 'string') templateRoots(item, `${where}.count.where.${field}`, EXPECTATION_ROOTS);
    }
    if (expected.count.is === undefined && expected.count.min === undefined && expected.count.max === undefined) bad(`${where}.count`, 'names is, min or max');
  }
}
function checkJsonExpectation(value, where) {
  if (!isObject(value)) bad(where, 'maps paths to expected values');
  const out = {};
  for (const [path, expected] of Object.entries(value)) {
    if (path !== '$') parsePath(path, `${where}.${path}`); // $: the whole answer
    if (isObject(expected)) checkValueExpectation(expected, `${where}.${path}`, true);
    else if (Array.isArray(expected)) bad(`${where}.${path}`, 'use {in: [...]} for a list');
    else if (typeof expected === 'string') templateRoots(expected, `${where}.${path}`, EXPECTATION_ROOTS);
    out[path] = expected;
  }
  return out;
}
export function checkMatcher(value, where) {
  onlyKeys(value, ['status', 'contentType', 'header', 'location', 'url', 'cookie', 'noCookie', 'json', 'body', 'noBody', 'anyOf'], where);
  const out = {};
  if (value.status !== undefined) out.status = checkStatus(value.status, `${where}.status`);
  if (value.contentType !== undefined) {
    if (typeof value.contentType !== 'string' || !value.contentType) bad(`${where}.contentType`, 'is json, html, text or a media type prefix');
    out.contentType = value.contentType.toLowerCase();
  }
  if (value.header !== undefined) {
    if (!isObject(value.header)) bad(`${where}.header`, 'maps header names to patterns (or true)');
    out.header = {};
    for (const [name, pattern] of Object.entries(value.header)) {
      if (!HEADER_NAME_RE.test(name)) bad(`${where}.header`, `"${name}" is not a header name`);
      if (pattern !== true && pattern !== false) checkRegex(pattern, `${where}.header.${name}`, 'iu');
      out.header[name.toLowerCase()] = pattern;
    }
  }
  if (value.location !== undefined) out.location = checkPlace(value.location, `${where}.location`);
  if (value.url !== undefined) out.url = checkPlace(value.url, `${where}.url`);
  for (const key of ['cookie', 'noCookie']) {
    if (value[key] === undefined) continue;
    const cookie = typeof value[key] === 'string' ? { name: value[key] } : value[key];
    onlyKeys(cookie, ['name', 'host'], `${where}.${key}`);
    if (typeof cookie.name !== 'string' || !cookie.name) bad(`${where}.${key}.name`, 'names a cookie');
    out[key] = { name: cookie.name, ...(cookie.host ? { host: String(cookie.host).toLowerCase() } : {}) };
  }
  if (value.json !== undefined) out.json = checkJsonExpectation(value.json, `${where}.json`);
  // anyOf: the answer meets at least one of these (an envelope not yet seen live: {rows: [...]} or a bare list). Kept
  // after status and content type, so a stop names the first plain test that failed.
  if (value.anyOf !== undefined) {
    if (!Array.isArray(value.anyOf) || value.anyOf.length < 2 || value.anyOf.length > 4) bad(`${where}.anyOf`, 'lists 2 to 4 response tests');
    out.anyOf = value.anyOf.map((item, index) => checkMatcher(item, `${where}.anyOf[${index}]`));
  }
  for (const key of ['body', 'noBody']) {
    if (value[key] === undefined) continue;
    // One pattern, or a list that must all match (body) / none match (noBody).
    const list = Array.isArray(value[key]) ? value[key] : [value[key]];
    if (!list.length || list.length > 8) bad(`${where}.${key}`, 'is a pattern or a list of up to 8');
    list.forEach((item, index) => checkRegex(item, `${where}.${key}[${index}]`, 'isu'));
    out[key] = list;
  }
  if (!Object.keys(out).length) bad(where, 'tests nothing');
  return out;
}
function checkRules(list, where, outcomes = RULE_OUTCOMES) {
  if (!Array.isArray(list)) bad(where, 'must be a list');
  return list.map((rule, index) => {
    onlyKeys(rule, ['when', 'outcome', 'reason', 'latch'], `${where}[${index}]`);
    if (!outcomes.includes(rule.outcome)) bad(`${where}[${index}].outcome`, `is one of ${outcomes.join(', ')}`);
    if (rule.reason !== undefined && (typeof rule.reason !== 'string' || rule.reason.length > 120)) bad(`${where}[${index}].reason`, 'is a short text');
    if (rule.latch !== undefined && typeof rule.latch !== 'boolean') bad(`${where}[${index}].latch`, 'is true or false');
    // A rule may latch an outcome that does not latch by itself (a page that could be several things: a person decides).
    const latch = rule.latch === true || (LATCHED_OUTCOMES.includes(rule.outcome) && rule.latch !== false);
    if (LATCHED_OUTCOMES.includes(rule.outcome) && rule.latch === false) bad(`${where}[${index}].latch`, `${rule.outcome} always latches`);
    return { when: checkMatcher(rule.when, `${where}[${index}].when`), outcome: rule.outcome, latch, ...(rule.reason ? { reason: rule.reason } : {}) };
  });
}

/**
 * Does a response view match? `view`: { status, contentType, headers (lower-case Map-like get), url (URL), location
 * (URL|null), text() (string), json() (value|undefined), hasCookie(name, host) }.
 */
export function matches(matcher, view, render = value => value) {
  if (matcher.status && !matcher.status.some(item => typeof item === 'number' ? item === view.status : Math.floor(view.status / 100) === Number(item[0]))) return false;
  if (matcher.contentType) {
    const type = (view.contentType ?? '').toLowerCase();
    const wanted = matcher.contentType;
    const ok = wanted === 'json' ? /[/+]json\b/u.test(type) : wanted === 'html' ? type.startsWith('text/html') : wanted === 'text' ? type.startsWith('text/') : type.startsWith(wanted);
    if (!ok) return false;
  }
  if (matcher.header) {
    for (const [name, pattern] of Object.entries(matcher.header)) {
      const value = view.header(name);
      if (pattern === true ? value === null : pattern === false ? value !== null : value === null || !new RegExp(pattern, 'iu').test(value)) return false;
    }
  }
  for (const [key, place] of [['location', matcher.location], ['url', matcher.url]]) {
    if (!place) continue;
    const url = key === 'location' ? view.location : view.url;
    if (place.present === false) { if (url) return false; continue; }
    if (!url) return false;
    if (place.origin && url.origin !== place.origin) return false;
    if (place.host && url.hostname.toLowerCase() !== place.host) return false;
    if (place.path && (place.ignoreCase ? url.pathname.toLowerCase() !== place.path.toLowerCase() : url.pathname !== place.path)) return false;
    if (place.pathPattern && !new RegExp(place.pathPattern, place.ignoreCase ? 'iu' : 'u').test(url.pathname)) return false;
  }
  if (matcher.cookie && !view.hasCookie(matcher.cookie.name, matcher.cookie.host ?? view.url.hostname)) return false;
  if (matcher.noCookie && view.hasCookie(matcher.noCookie.name, matcher.noCookie.host ?? view.url.hostname)) return false;
  if (matcher.json) {
    const value = view.json();
    if (value === undefined) return false;
    for (const [path, expected] of Object.entries(matcher.json)) {
      if (!jsonValueMatches(path === '$' ? value : getPath(value, parsePath(path)), expected, render)) return false;
    }
  }
  if (matcher.body && ![].concat(matcher.body).every(pattern => new RegExp(pattern, 'isu').test(view.text()))) return false;
  if (matcher.noBody && [].concat(matcher.noBody).some(pattern => new RegExp(pattern, 'isu').test(view.text()))) return false;
  if (matcher.anyOf && !matcher.anyOf.some(item => matches(item, view, render))) return false;
  return true;
}
const scalarEqual = (actual, expected) => actual !== undefined && actual !== null && typeof actual !== 'object'
  ? String(actual) === String(expected) : actual === expected;
function jsonType(value) { return value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value; }
const normalize = value => String(value).trim().replace(/\s+/gu, ' ').toUpperCase();
// contains: a text holds a value as a word of its own. The value is compared as written (never a pattern); only runs of
// white space count as one space. A value shorter than this says too little, and the test does not hold.
const CONTAINS_MIN = 4;
const longEnough = value => [...String(value ?? '').trim()].length >= CONTAINS_MIN;
// White space, but for the byte-order mark: inside a text that is an invisible character, not a gap.
const GAP = /[^\S\uFEFF]+/gu;
// What joins the parts of a reference: hyphens and dashes, _ / and \. A line that breaks at one inside a word stays broken
// (a line break, which is no border), so neither half passes for the whole.
const JOINT = '[-\\u00AD\\u2010-\\u2015\\u2212_/\\\\]';
const ENDS_AT_JOINT = new RegExp(`[\\p{L}\\p{M}\\p{N}]${JOINT}$`, 'u');
const STARTS_AT_JOINT = new RegExp(`^${JOINT}[\\p{L}\\p{N}]`, 'u');
const oneSpaced = text => String(text).trim().replace(GAP, (gap, at, whole) => (gap.includes('\n')
  && (ENDS_AT_JOINT.test(whole.slice(Math.max(0, at - 3), at)) || STARTS_AT_JOINT.test(whole.slice(at + gap.length, at + gap.length + 3))) ? '\n' : ' '));
const MARKS = new Set('()[]{}<>"\'\u00AB\u00BB\u201C\u201D\u201E\u2018\u2019|;,.:!?#=');
const REACH = 16;
// Is there a border here? `chars` lead away from the value: the end of the text, a space, or punctuation that one of
// these follows. Before the value a label may stand close ("Ref:1234", "Ref#1234"), a digit may not ("12:1234"), and a
// number masked with ## is a part of a longer one.
function bordered(chars, { before }) {
  let label = false, last = null;
  for (const char of chars) {
    if (char === ' ') return true;
    if (!MARKS.has(char)) return before && label && /^\p{L}$/u.test(char);
    if (char === '#' && last === '#') return false;
    if (char === ':' || char === '#' || char === '=') label = true;
    last = char;
  }
  return chars.length < REACH;
}
/** Does `text` hold `value` between two borders? */
export function textHolds(text, value) {
  if (typeof text !== 'string' || !longEnough(value)) return false;
  const within = oneSpaced(text), wanted = oneSpaced(value);
  for (let at = within.indexOf(wanted); at !== -1; at = within.indexOf(wanted, at + 1)) {
    let before = [...within.slice(Math.max(0, at - REACH), at)].reverse(), end = at + wanted.length;
    // The text of a Code 39 bar code stands between two single asterisks: *1234*.
    if (before[0] === '*' && within[end] === '*' && before[1] !== '*' && within[end + 1] !== '*') { before = before.slice(1); end += 1; }
    if (bordered(before, { before: true }) && bordered([...within.slice(end, end + REACH)], { before: false })) return true;
  }
  return false;
}
// Every value the template puts in is long enough by itself: "Reference {{input.reference}}" with an empty reference
// would hold in any text that has the word.
const templateHolds = (text, template, render) => [...template.matchAll(PLACEHOLDER)].every(match => longEnough(render(match[0])))
  && textHolds(text, render(template));
function jsonValueMatches(actual, expected, render = value => value) {
  if (!isObject(expected)) return scalarEqual(actual, render(expected));
  if (expected.exists !== undefined && (actual !== undefined) !== expected.exists) return false;
  if (expected.not !== undefined && scalarEqual(actual, render(expected.not))) return false;
  if (expected.normalized !== undefined && (typeof actual !== 'string' || normalize(actual) !== normalize(render(expected.normalized)))) return false;
  if (expected.digits !== undefined) {
    const want = String(render(expected.digits));
    const got = typeof actual === 'number' && Number.isSafeInteger(actual) && actual >= 0 ? String(actual) : typeof actual === 'string' ? actual.trim() : null;
    if (got === null || !/^[0-9]{1,30}$/u.test(got) || !/^[0-9]{1,30}$/u.test(want) || got.replace(/^0+(?=.)/u, '') !== want.replace(/^0+(?=.)/u, '')) return false;
  }
  if (expected.min !== undefined && !(typeof actual === 'number' && actual >= expected.min)) return false;
  if (expected.max !== undefined && !(typeof actual === 'number' && actual <= expected.max)) return false;
  if (expected.contains !== undefined && (typeof actual !== 'string' || !templateHolds(actual, expected.contains, render))) return false;
  if (expected.count !== undefined) {
    if (!Array.isArray(actual)) return false;
    const fields = Object.entries(expected.count.where).map(([field, item]) => [parsePath(field), item]);
    const count = actual.filter(member => fields.every(([segments, item]) => jsonValueMatches(getPath(member, segments), item, render))).length;
    if (expected.count.is !== undefined && count !== expected.count.is) return false;
    if (expected.count.min !== undefined && count < expected.count.min) return false;
    if (expected.count.max !== undefined && count > expected.count.max) return false;
  }
  if (expected.in !== undefined && !expected.in.some(item => scalarEqual(actual, item))) return false;
  if (expected.pattern !== undefined && (typeof actual !== 'string' && typeof actual !== 'number' || !new RegExp(expected.pattern, 'u').test(String(actual)))) return false;
  if (expected.type !== undefined && jsonType(actual) !== expected.type) return false;
  return true;
}
/**
 * What is left of a `fail` or sign-in test for an answer that holds the PDF the map asked for. Such an answer is no page,
 * whatever its content type says, and a word found in its encoded bytes is an accident: a test that looks at the body, or
 * takes any HTML or text answer, does not apply (null). Status, address, headers, cookies and JSON are tested as ever.
 */
export function testOfDocumentAnswer(matcher, { around = false } = {}) {
  // (JSON around the file: a `body` or `noBody` test looks at what stands beside the file.)
  const words = Boolean(matcher.body || matcher.noBody);
  if (around ? !words && /^(?:html|text)/u.test(matcher.contentType ?? '') : words || /^(?:html|text)/u.test(matcher.contentType ?? '')) return null;
  if (!matcher.anyOf) return matcher;
  const anyOf = matcher.anyOf.map(item => testOfDocumentAnswer(item, { around })).filter(Boolean);
  return anyOf.length ? { ...matcher, anyOf } : null;
}
/** JSON text with one of its strings (the file in base64) taken out, however its characters were written (\/, \u002B). */
export function withoutValue(text, value) {
  let out = '', from = 0;
  for (let open = text.indexOf('"'); open !== -1;) {
    let close = open + 1;
    while (close < text.length && text[close] !== '"') close += text[close] === '\\' ? 2 : 1;
    if (close - open - 1 >= value.length) {
      let held; try { held = JSON.parse(text.slice(open, close + 1)); } catch { /* not a string of JSON */ }
      if (held === value) { out += `${text.slice(from, open)}""`; from = close + 1; }
    }
    open = text.indexOf('"', close + 1);
  }
  return out + text.slice(from);
}
/** The tests of an expectation that are about the answer itself, not about what a document in it says. */
export const answerTests = matcher => Object.fromEntries(Object.entries(matcher ?? {}).filter(([key]) => !['json', 'body', 'noBody', 'anyOf'].includes(key)));
/** First failing condition of an expectation, value-free, or null. */
export function unmet(matcher, view, render = value => value) {
  for (const key of Object.keys(matcher)) {
    if (!matches({ [key]: matcher[key] }, view, render)) {
      if (key === 'json') {
        for (const path of Object.keys(matcher.json)) if (!matches({ json: { [path]: matcher.json[path] } }, view, render)) return `json ${path}`;
      }
      return key === 'status' ? `status ${view.status}` : key;
    }
  }
  return null;
}

// --------------------------------------------------------------------------------------------- requests and steps
function checkRequest(value, where, { allowed, origins }) {
  onlyKeys(value, ['method', 'url', 'query', 'headers', 'form', 'json', 'jsonFrom', 'jsonSet', 'body', 'multipart', 'contentType'], where);
  const method = String(value.method ?? 'GET').toUpperCase();
  if (!METHODS.has(method)) bad(`${where}.method`, `is one of ${[...METHODS].join(', ')}`);
  const roots = new Set(templateRoots(value.url, `${where}.url`, allowed));
  // A vault value never rides in a URL: URLs end up in logs, referrers and redirects.
  if (roots.has('login') || roots.has('otp')) bad(`${where}.url`, 'a vault value or code cannot be placed in a URL');
  if (!/^(https?:\/\/|\{\{)/u.test(value.url)) bad(`${where}.url`, 'must be an absolute URL');
  // A URL whose origin is literal must be one of the map's origins; one built from a placeholder is checked when sent.
  const literal = /^(https?:\/\/[^/{}?#]+)/u.exec(value.url);
  if (literal && !literal[1].includes('{{')) {
    const origin = contactOrigin(literal[1], `${where}.url`);
    if (!origins.includes(origin)) bad(`${where}.url`, `origin ${origin} is not in the map's origins`);
  }
  const out = { method, url: value.url };
  if (value.query !== undefined) {
    if (!isObject(value.query)) bad(`${where}.query`, 'maps names to values');
    for (const [name, item] of Object.entries(value.query)) {
      const used = templateRoots(String(item), `${where}.query.${name}`, allowed);
      if (used.has('login') || used.has('otp')) bad(`${where}.query.${name}`, 'a vault value or code cannot be placed in a URL');
      for (const root of used) roots.add(root);
    }
    out.query = Object.fromEntries(Object.entries(value.query).map(([name, item]) => [name, String(item)]));
  }
  if (value.headers !== undefined) {
    if (!isObject(value.headers)) bad(`${where}.headers`, 'maps names to values');
    out.headers = {};
    for (const [name, item] of Object.entries(value.headers)) {
      if (!HEADER_NAME_RE.test(name)) bad(`${where}.headers`, `"${name}" is not a header name`);
      if (RESERVED_HEADERS.has(name.toLowerCase())) bad(`${where}.headers`, `"${name}" is set by the engine`);
      for (const root of templateRoots(String(item), `${where}.headers.${name}`, allowed)) roots.add(root);
      out.headers[name.toLowerCase()] = String(item);
    }
  }
  const bodies = ['form', 'json', 'jsonFrom', 'body', 'multipart'].filter(key => value[key] !== undefined);
  if (bodies.length > 1) bad(where, 'takes one of form, json, jsonFrom or body');
  if (bodies.length && ['GET', 'HEAD'].includes(method)) bad(where, `${method} sends no body`);
  if (value.form !== undefined) {
    if (!isObject(value.form)) bad(`${where}.form`, 'maps field names to values');
    for (const [name, item] of Object.entries(value.form)) for (const root of templateRoots(String(item), `${where}.form.${name}`, allowed)) roots.add(root);
    out.form = Object.fromEntries(Object.entries(value.form).map(([name, item]) => [name, String(item)]));
  }
  if (value.json !== undefined) { jsonTemplateRoots(value.json, `${where}.json`, allowed, roots); out.json = value.json; }
  if (value.jsonFrom !== undefined) {
    const segments = parsePath(value.jsonFrom, `${where}.jsonFrom`);
    if (segments[0] !== 'vars' || segments.length < 2) bad(`${where}.jsonFrom`, 'names a captured value (vars.NAME)');
    out.jsonFrom = value.jsonFrom;
  }
  if (value.jsonSet !== undefined) {
    if (value.jsonFrom === undefined) bad(`${where}.jsonSet`, 'belongs to jsonFrom');
    if (!isObject(value.jsonSet)) bad(`${where}.jsonSet`, 'maps paths to values');
    for (const [path, item] of Object.entries(value.jsonSet)) {
      parsePath(path, `${where}.jsonSet`);
      jsonTemplateRoots(item, `${where}.jsonSet.${path}`, allowed, roots);
    }
    out.jsonSet = value.jsonSet;
  }
  if (value.body !== undefined) {
    for (const root of templateRoots(value.body, `${where}.body`, allowed)) roots.add(root);
    out.body = value.body;
  }
  if (value.multipart !== undefined) {
    if (!isObject(value.multipart) || !isObject(value.multipart.file)) bad(`${where}.multipart`, 'names one file and optional fields');
    onlyKeys(value.multipart, ['file', 'fields'], `${where}.multipart`); onlyKeys(value.multipart.file, ['input', 'field', 'maxBytes', 'contentTypes', 'filename'], `${where}.multipart.file`);
    const file = value.multipart.file;
    if (typeof file.input !== 'string' || !VAR_RE.test(file.input)) bad(`${where}.multipart.file.input`, 'names a file input');
    if (typeof file.field !== 'string' || !/^[A-Za-z0-9_.-]{1,80}$/u.test(file.field)) bad(`${where}.multipart.file.field`, 'is a field name');
    if (file.maxBytes !== undefined && (!Number.isInteger(file.maxBytes) || file.maxBytes < 1 || file.maxBytes > 64_000_000)) bad(`${where}.multipart.file.maxBytes`, 'is 1 to 64000000');
    if (file.contentTypes !== undefined && (!Array.isArray(file.contentTypes) || !file.contentTypes.length || file.contentTypes.some(item => typeof item !== 'string'))) bad(`${where}.multipart.file.contentTypes`, 'lists media types');
    const fields = value.multipart.fields ?? {};
    if (!isObject(fields)) bad(`${where}.multipart.fields`, 'maps field names to templates');
    for (const [name, item] of Object.entries(fields)) for (const root of templateRoots(String(item), `${where}.multipart.fields.${name}`, allowed)) roots.add(root);
    out.multipart = { file: { input: file.input, field: file.field, ...(file.maxBytes ? { maxBytes: file.maxBytes } : {}), ...(file.contentTypes ? { contentTypes: file.contentTypes } : {}), ...(file.filename ? { filename: String(file.filename) } : {}) }, fields: Object.fromEntries(Object.entries(fields).map(([name, item]) => [name, String(item)])) };
  }
  if (value.contentType !== undefined) {
    if (typeof value.contentType !== 'string' || !/^[\x20-\x7e]{1,128}$/u.test(value.contentType)) bad(`${where}.contentType`, 'is a media type');
    out.contentType = value.contentType;
  }
  out.roots = [...roots].sort();
  return out;
}
const EXTRACT_FROM = ['body', 'json', 'html', 'header', 'cookie', 'url', 'location', 'var'];
function checkExtract(value, where) {
  if (!isObject(value)) bad(where, 'maps names to captures');
  const out = {};
  for (const [name, spec] of Object.entries(value)) {
    const at = `${where}.${name}`;
    if (!VAR_RE.test(name)) bad(at, 'a capture name is a plain identifier');
    onlyKeys(spec, ['from', 'regex', 'group', 'parse', 'path', 'input', 'name', 'query', 'pattern', 'ignoreCase', 'secret', 'optional', 'where', 'form', 'select', 'table', 'cell', 'action', 'button', 'fields'], at);
    if (!EXTRACT_FROM.includes(spec.from)) bad(`${at}.from`, `is one of ${EXTRACT_FROM.join(', ')}`);
    const item = { from: spec.from, secret: spec.secret === true, optional: spec.optional === true };
    if (spec.from === 'body') { checkRegex(spec.regex, `${at}.regex`); item.regex = spec.regex; }
    else if (spec.regex !== undefined) bad(`${at}.regex`, 'belongs to from: body');
    if (spec.group !== undefined) { if (!Number.isInteger(spec.group) || spec.group < 0 || spec.group > 9) bad(`${at}.group`, 'is 0 to 9'); item.group = spec.group; }
    if (spec.parse !== undefined) { if (!['json', 'jwt'].includes(spec.parse)) bad(`${at}.parse`, 'is json or jwt'); item.parse = spec.parse; }
    if (spec.path !== undefined) { parsePath(spec.path, `${at}.path`); item.path = spec.path; }
    if (spec.from === 'json' && spec.path === undefined) bad(`${at}.path`, 'from: json needs a path');
    if (spec.from === 'var') {
      if (spec.path === undefined) bad(`${at}.path`, 'from: var needs a path (NAME or NAME.field)');
    }
    if (spec.from === 'html') {
      if (spec.input !== undefined && (typeof spec.input !== 'string' || !spec.input)) bad(`${at}.input`, 'from: html names a form input');
      if (spec.input !== undefined) item.input = spec.input;
      for (const key of ['form', 'select', 'table', 'cell', 'action', 'button']) {
        if (spec[key] !== undefined && (typeof spec[key] !== 'string' || !spec[key])) bad(`${at}.${key}`, 'is a selector name');
        if (spec[key] !== undefined) item[key] = spec[key];
      }
      if (spec.fields !== undefined) { // the form's own input must hold each given value: a hidden record number tells rows apart
        if (!isObject(spec.fields) || Object.values(spec.fields).some(value => typeof value !== 'string' || !value)) bad(`${at}.fields`, 'maps input names to values');
        item.fields = spec.fields;
      }
      if (spec.input === undefined && spec.select === undefined && spec.table === undefined) bad(`${at}`, 'from: html names an input, select or table');
    } else if (spec.input !== undefined || spec.form !== undefined || spec.select !== undefined || spec.table !== undefined || spec.cell !== undefined || spec.action !== undefined || spec.button !== undefined || spec.fields !== undefined) bad(`${at}`, 'HTML selectors belong to from: html');
    if (['header', 'cookie'].includes(spec.from)) {
      if (typeof spec.name !== 'string' || !spec.name) bad(`${at}.name`, `from: ${spec.from} needs a name`);
      item.name = spec.from === 'header' ? spec.name.toLowerCase() : spec.name;
      if (spec.from === 'cookie' && spec.secret === undefined) item.secret = true;
    } else if (spec.name !== undefined) bad(`${at}.name`, 'belongs to from: header or cookie');
    if (spec.where !== undefined) {
      if (!['json', 'html'].includes(spec.from) || !isObject(spec.where) || Object.keys(spec.where).length !== 1) bad(`${at}.where`, 'is one field/value selector beside from: json or an HTML table');
      const [field, expected] = Object.entries(spec.where)[0];
      if (spec.from === 'json') parsePath(field, `${at}.where`);
      if (isObject(expected) || Array.isArray(expected) || typeof field !== 'string' || !field) bad(`${at}.where`, 'uses a scalar field/value');
      item.where = { [field]: expected };
    }
    if (spec.query !== undefined) {
      if (!['url', 'location'].includes(spec.from)) bad(`${at}.query`, 'belongs to url or location');
      if (typeof spec.query !== 'string' || !spec.query) bad(`${at}.query`, 'names a query parameter');
      item.query = spec.query;
    }
    if (spec.pattern !== undefined) { checkRegex(spec.pattern, `${at}.pattern`, 'u'); item.pattern = spec.pattern; }
    if (spec.ignoreCase !== undefined) {
      if (typeof spec.ignoreCase !== 'boolean' || spec.pattern === undefined) bad(`${at}.ignoreCase`, 'is true or false, beside a pattern');
      item.ignoreCase = spec.ignoreCase;
    }
    out[name] = item;
  }
  return out;
}
function checkStep(value, where, context) {
  onlyKeys(value, ['name', 'request', 'follow', 'fail', 'expect', 'extract', 'set', 'needs', 'sentTo', 'retry', 'when'], where);
  if (typeof value.name !== 'string' || !NAME_RE.test(value.name)) bad(`${where}.name`, 'is a short name');
  const step = { name: value.name };
  // A step that happens only where the step before it landed (a code step on a site that skips it for a device it
  // remembers): checked against the previous step's page as the step is reached; unmet, the step is passed over.
  if (value.when !== undefined) step.when = checkMatcher(value.when, `${where}.when`);
  // The code step (T5). needs: 'otp' (or {otp: 'person'}): the person is asked through the sign-in code lane. needs: {otp: 'vault'}:
  // the login's own one-time-code entry in the vault makes the code as it is sent, and nobody is asked.
  if (value.needs !== undefined) {
    const form = value.needs === 'otp' ? { otp: 'person' } : value.needs;
    if (!isObject(form) || Object.keys(form).length !== 1 || !['person', 'vault'].includes(form.otp)) bad(`${where}.needs`, "is otp, or {otp: 'person'} or {otp: 'vault'}");
    step.needs = 'otp';
    if (form.otp === 'vault') step.codeFrom = 'vault';
  }
  // What the page says about where the code went, masked as the site shows it ("sent to ***42"): a template over captured values,
  // never over a vault value or a secret; it is in the reply that asks for the code, and nowhere else.
  if (value.sentTo !== undefined) {
    if (step.needs !== 'otp') bad(`${where}.sentTo`, 'is written on the code step, the one that declares needs: otp');
    if (typeof value.sentTo !== 'string' || !value.sentTo.trim() || value.sentTo.length > 200) bad(`${where}.sentTo`, 'is a short template over captured values, such as "sent to {{vars.where}}"');
    const roots = templateRoots(value.sentTo, `${where}.sentTo`, context.allowed);
    if (['login', 'otp', 'secret'].some(root => roots.has(root))) bad(`${where}.sentTo`, 'is what the page shows: no vault value and no secret in it');
    step.sentTo = value.sentTo;
  }
  // The steps a person would redo before trying the code again: after a refused code the form again; after an expired one
  // asking the site for a new code. They run only there, never on the way down. Checked against the whole sign-in once its
  // steps are known.
  if (value.retry !== undefined) {
    if (step.needs !== 'otp' || !isObject(value.retry)) bad(`${where}.retry`, "maps code_refused and code_expired to lists of step names, on the code step");
    for (const reason of Object.keys(value.retry)) if (!['code_refused', 'code_expired'].includes(reason)) bad(`${where}.retry.${reason}`, 'is code_refused or code_expired: what the site answered to the code');
    step.retry = {};
    for (const [reason, names] of Object.entries(value.retry)) {
      if (!Array.isArray(names) || !names.length || names.length > 5 || names.some(name => typeof name !== 'string' || !NAME_RE.test(name))) bad(`${where}.retry.${reason}`, 'lists 1 to 5 step names');
      step.retry[reason] = [...names];
    }
  }
  if (value.set !== undefined) {
    if (value.request !== undefined) bad(where, 'a step either sets values or sends a request');
    if (!isObject(value.set)) bad(`${where}.set`, 'maps names to templates');
    step.set = {};
    for (const [name, item] of Object.entries(value.set)) {
      if (!VAR_RE.test(name)) bad(`${where}.set`, `"${name}" is not a plain identifier`);
      templateRoots(String(item), `${where}.set.${name}`, context.allowed);
      if (templateRoots(String(item), `${where}.set.${name}`, context.allowed).has('login')) bad(`${where}.set.${name}`, 'a vault value cannot be copied into a variable');
      step.set[name] = String(item);
    }
    return step;
  }
  if (value.request === undefined) bad(where, 'needs a request (or set)');
  step.request = checkRequest(value.request, `${where}.request`, context);
  if (step.request.roots.includes('otp') && step.needs !== 'otp') bad(where, 'a step that sends {{otp...}} declares needs: otp');
  if (value.follow !== undefined) {
    if (value.follow !== true && value.follow !== false && !(Number.isInteger(value.follow) && value.follow >= 0 && value.follow <= 20)) bad(`${where}.follow`, 'is true, false or a hop count');
    step.follow = value.follow === true ? context.maxRedirects : value.follow === false ? 0 : value.follow;
  } else step.follow = 0;
  if (value.fail !== undefined) {
    step.fail = checkRules(value.fail, `${where}.fail`);
    if (step.fail.some(rule => CODE_OUTCOMES.includes(rule.outcome)) && step.needs !== 'otp') bad(`${where}.fail`, 'code_refused and code_expired name what the site answered to the code: the step declares needs: otp');
    if (step.fail.some(rule => CODE_OUTCOMES.includes(rule.outcome) && rule.latch)) bad(`${where}.fail`, 'a refused or expired code never latches');
  }
  if (value.expect !== undefined) step.expect = checkMatcher(value.expect, `${where}.expect`);
  if (value.extract !== undefined) step.extract = checkExtract(value.extract, `${where}.extract`);
  return step;
}

// The code step's retry lists, once every sign-in step is known: a named step is one of this sign-in's, is not a code step
// itself, and sends no vault value (the password is never sent again for a code).
function checkRetry(codeStep, steps, where) {
  if (codeStep.retry === undefined) return;
  for (const [reason, names] of Object.entries(codeStep.retry)) {
    for (const name of names) {
      const step = steps.find(item => item.name === name);
      if (!step) bad(`${where}.retry.${reason}`, `"${name}" names another step of this sign-in`);
      if (step === codeStep) bad(`${where}.retry.${reason}`, `"${name}" is this code step: a retry is a step before the code is sent again`);
      if (step.needs !== undefined) bad(`${where}.retry.${reason}`, `"${name}" is a code step`);
      if (step.request?.roots.some(root => root === 'login' || root === 'otp')) bad(`${where}.retry.${reason}`, `"${name}" sends a vault value; the password is not sent again for a code`);
    }
  }
}

// --------------------------------------------------------------------------------------------- inputs
const INPUT_TYPES = new Set(['string', 'integer', 'number', 'boolean', 'file']);
function checkInputs(value, where) {
  if (value === undefined) return {};
  if (!isObject(value)) bad(where, 'maps input names to their types');
  const out = {};
  for (const [name, spec] of Object.entries(value)) {
    if (!VAR_RE.test(name)) bad(`${where}.${name}`, 'an input name is a plain identifier');
    const item = typeof spec === 'string' ? { type: spec } : spec;
    onlyKeys(item, ['type', 'pattern', 'min', 'max', 'maxLength', 'enum', 'optional', 'default', 'description', 'maxBytes', 'contentTypes'], `${where}.${name}`);
    if (!INPUT_TYPES.has(item.type)) bad(`${where}.${name}.type`, 'is string, integer, number, boolean or file');
    if (item.type === 'file') {
      if (item.default !== undefined || item.pattern !== undefined || item.enum !== undefined) bad(`${where}.${name}`, 'a file has no default, pattern or enum');
      if (item.maxBytes !== undefined && (!Number.isInteger(item.maxBytes) || item.maxBytes < 1 || item.maxBytes > 64_000_000)) bad(`${where}.${name}.maxBytes`, 'is 1 to 64000000');
      if (item.contentTypes !== undefined && (!Array.isArray(item.contentTypes) || !item.contentTypes.length || item.contentTypes.some(value => typeof value !== 'string'))) bad(`${where}.${name}.contentTypes`, 'lists media types');
    }
    if (item.pattern !== undefined) checkRegex(item.pattern, `${where}.${name}.pattern`, 'u');
    if (item.enum !== undefined && (!Array.isArray(item.enum) || !item.enum.length)) bad(`${where}.${name}.enum`, 'is a list');
    out[name] = { type: item.type, ...Object.fromEntries(['pattern', 'min', 'max', 'maxLength', 'enum', 'default', 'description', 'maxBytes', 'contentTypes']
      .filter(key => item[key] !== undefined).map(key => [key, item[key]])), optional: item.optional === true || item.default !== undefined };
  }
  return out;
}
export class SiteInputError extends Error {
  constructor(message) { super(message); this.name = 'SiteInputError'; this.code = 'input_invalid'; }
}
/** The caller's input, checked against an operation's declared inputs; unknown names refuse. */
export function checkOperationInput(declared, input) {
  if (input === undefined || input === null) input = {};
  if (!isObject(input)) throw new SiteInputError('input is an object of named values');
  // A wrong name is refused with the right ones beside it: names only, never a value.
  for (const name of Object.keys(input)) if (!Object.hasOwn(declared, name)) throw new SiteInputError(`unknown input "${name}": this operation takes ${Object.keys(declared).join(', ')}`);
  const out = {};
  for (const [name, spec] of Object.entries(declared)) {
    let value = Object.hasOwn(input, name) ? input[name] : spec.default;
    if (value === undefined) {
      if (spec.optional) continue;
      throw new SiteInputError(`input "${name}" is required`);
    }
    if (spec.type === 'integer' && typeof value === 'string' && /^-?\d{1,15}$/u.test(value)) value = Number(value);
    if (spec.type === 'number' && typeof value === 'string' && /^-?\d+(\.\d+)?$/u.test(value)) value = Number(value);
    if (spec.type === 'boolean' && (value === 'true' || value === 'false')) value = value === 'true';
    const ok = spec.type === 'string' ? typeof value === 'string' : spec.type === 'integer' ? Number.isSafeInteger(value)
      : spec.type === 'number' ? typeof value === 'number' && Number.isFinite(value) : spec.type === 'boolean' ? typeof value === 'boolean'
        : typeof value === 'string' && value.length > 0 && value.length <= 4096;
    if (!ok) throw new SiteInputError(`input "${name}" is a ${spec.type}`);
    if (typeof value === 'string') {
      if (/[\u0000-\u001f\u007f]/u.test(value)) throw new SiteInputError(`input "${name}" holds a control character`);
      if (value.length > (spec.maxLength ?? 2048)) throw new SiteInputError(`input "${name}" is too long`);
      if (spec.pattern !== undefined && !new RegExp(spec.pattern, 'u').test(value)) throw new SiteInputError(`input "${name}" does not have the expected form`);
    }
    if (typeof value === 'number') {
      if (spec.min !== undefined && value < spec.min) throw new SiteInputError(`input "${name}" is below ${spec.min}`);
      if (spec.max !== undefined && value > spec.max) throw new SiteInputError(`input "${name}" is above ${spec.max}`);
    }
    if (spec.enum !== undefined && !spec.enum.includes(value)) throw new SiteInputError(`input "${name}" is one of ${spec.enum.join(', ')}`);
    out[name] = value;
  }
  return out;
}

// --------------------------------------------------------------------------------------------- the map
function checkLimits(value, where) {
  if (value === undefined) return { ...LIMIT_DEFAULTS };
  onlyKeys(value, [...Object.keys(LIMIT_DEFAULTS), 'signInsPerDay'], where);
  const out = { ...LIMIT_DEFAULTS };
  // A cap on sign-in tries in any 24 hours, beside the hour's. It has no default and is carried only
  // where the map says it, so a map without it is the map it was (its digest, and with it its kept session, stay).
  if (value.signInsPerDay !== undefined) {
    if (!Number.isInteger(value.signInsPerDay) || value.signInsPerDay < 1 || value.signInsPerDay > 1000) bad(`${where}.signInsPerDay`, 'is a whole number from 1 to 1000');
    out.signInsPerDay = value.signInsPerDay;
  }
  const bounds = { timeoutMs: [1000, 300_000], maxBytes: [1024, 64_000_000], signInsPerHour: [1, 30], maxRedirects: [0, 20],
    minRequestIntervalMs: [0, 60_000] };
  for (const [key, [low, high]] of Object.entries(bounds)) {
    if (value[key] === undefined) continue;
    if (!Number.isInteger(value[key]) || value[key] < low || value[key] > high) bad(`${where}.${key}`, `is a whole number from ${low} to ${high}`);
    out[key] = value[key];
  }
  return out;
}
function checkCredential(value, where, origins) {
  if (value === undefined) return null;
  onlyKeys(value, ['origins', 'fields'], where);
  if (!Array.isArray(value.origins) || !value.origins.length) bad(`${where}.origins`, 'lists the origins that may receive vault values');
  const credentialOrigins = value.origins.map((item, index) => contactOrigin(item, `${where}.origins[${index}]`));
  for (const origin of credentialOrigins) if (!origins.includes(origin)) bad(`${where}.origins`, `${origin} is not in the map's origins`);
  const fields = value.fields === undefined ? { username: 'UserName', password: 'Password' } : value.fields;
  if (!isObject(fields) || !Object.keys(fields).length) bad(`${where}.fields`, 'maps placeholder names to vault field labels');
  for (const [name, label] of Object.entries(fields)) {
    if (!VAR_RE.test(name)) bad(`${where}.fields`, `"${name}" is not a plain identifier`);
    if (typeof label !== 'string' || !label || label.length > 64) bad(`${where}.fields.${name}`, 'is a vault field label');
    if (/^APC\b/u.test(label)) bad(`${where}.fields.${name}`, 'APC\'s own fields are never released');
  }
  return { origins: credentialOrigins, fields: { ...fields } };
}
function checkSession(value, where) {
  if (value === undefined) return { loginRequired: [], expiresFrom: null, maxAgeMinutes: null, reuse: true, keepCookies: [] };
  onlyKeys(value, ['loginRequired', 'expiresFrom', 'maxAgeMinutes', 'reuse', 'check', 'keepCookies'], where);
  if (value.check !== undefined && (typeof value.check !== 'string' || !NAME_RE.test(value.check))) bad(`${where}.check`, 'names an operation');
  const out = { loginRequired: [], expiresFrom: null, maxAgeMinutes: null, reuse: value.reuse !== false, keepCookies: [] };
  // Cookies that outlive a session (T5): a remembered device. Kept encrypted with the login's record across sign-ins, sent on
  // the next one, gone with the record (apc site remove). Only the cookies the map names, by name.
  if (value.keepCookies !== undefined) {
    if (!Array.isArray(value.keepCookies) || !value.keepCookies.length || value.keepCookies.length > 10 || value.keepCookies.some(name => typeof name !== 'string' || !COOKIE_RE.test(name))) bad(`${where}.keepCookies`, 'lists 1 to 10 cookie names');
    if (new Set(value.keepCookies).size !== value.keepCookies.length) bad(`${where}.keepCookies`, 'names each cookie once');
    out.keepCookies = [...value.keepCookies];
  }
  if (value.reuse !== undefined && typeof value.reuse !== 'boolean') bad(`${where}.reuse`, 'is true or false');
  if (value.loginRequired !== undefined) {
    if (!Array.isArray(value.loginRequired)) bad(`${where}.loginRequired`, 'is a list of response tests');
    out.loginRequired = value.loginRequired.map((item, index) => checkMatcher(item, `${where}.loginRequired[${index}]`));
  }
  if (value.expiresFrom !== undefined) {
    const segments = parsePath(value.expiresFrom, `${where}.expiresFrom`);
    if (!['secret', 'vars'].includes(segments[0]) || segments.length !== 2) bad(`${where}.expiresFrom`, 'names a captured JWT (secret.NAME or vars.NAME)');
    out.expiresFrom = value.expiresFrom;
  }
  if (value.check !== undefined) out.check = value.check;
  if (value.maxAgeMinutes !== undefined) {
    if (!Number.isInteger(value.maxAgeMinutes) || value.maxAgeMinutes < 1 || value.maxAgeMinutes > 43_200) bad(`${where}.maxAgeMinutes`, 'is 1 to 43200');
    out.maxAgeMinutes = value.maxAgeMinutes;
  }
  return out;
}
/** A read made of other reads of this map, run one after another on one session: { result name: operation }. */
function checkCombined(name, value, where) {
  onlyKeys(value, ['description', 'kind', 'input', 'combine', 'limits'], where);
  if ((value.kind ?? 'read') !== 'read') bad(`${where}.kind`, 'a combined operation is a read');
  const inputs = checkInputs(value.input, `${where}.input`);
  if (!isObject(value.combine) || !Object.keys(value.combine).length || Object.keys(value.combine).length > 10) bad(`${where}.combine`, 'maps 1 to 10 result names to read operations of this map');
  for (const [key, target] of Object.entries(value.combine)) {
    if (!VAR_RE.test(key)) bad(`${where}.combine.${key}`, 'a result name is a plain identifier');
    if (typeof target !== 'string' || !NAME_RE.test(target) || target === name) bad(`${where}.combine.${key}`, 'names another operation of this map');
  }
  const operation = { name, kind: 'read', input: inputs, request: null, combine: { ...value.combine }, follow: 0, result: { as: 'json' } };
  if (value.description !== undefined) {
    if (typeof value.description !== 'string' || value.description.length > 500) bad(`${where}.description`, 'is a short text');
    operation.description = value.description;
  }
  if (value.limits !== undefined) operation.limits = checkOperationLimits(value.limits, `${where}.limits`, inputs);
  return operation;
}
const inputPlaceholders = (template, inputs, where) => {
  for (const placeholder of JSON.stringify(template).matchAll(/\{\{\s*input\.([A-Za-z_][A-Za-z0-9_]*)/gu)) {
    if (!Object.hasOwn(inputs, placeholder[1])) bad(where, `uses undeclared input "${placeholder[1]}"`);
  }
};
/**
 * A read whose records come in pages: one request counts them, then {{page.number}} = 1..ceil(count/size) fetches
 * them, and the rows are returned only when every page is there and the total equals the count.
 */
function checkPages(value, where, { context, inputs }) {
  if (!isObject(value)) bad(where, 'names count, size and rows');
  onlyKeys(value, ['count', 'size', 'rows', 'maxRows', 'key', 'recount', 'verify'], where);
  if (!isObject(value.count)) bad(`${where}.count`, 'names the request that counts the records and the path of the count');
  onlyKeys(value.count, ['request', 'path', 'expect'], `${where}.count`);
  const request = checkRequest(value.count.request, `${where}.count.request`, { ...context, allowed: new Set(['input', 'binding', 'vars', 'secret', 'random', 'now']) });
  if (request.method !== 'GET') bad(`${where}.count.request.method`, 'a count is a GET');
  inputPlaceholders(value.count.request, inputs, `${where}.count.request`);
  if (typeof value.count.path !== 'string' || !value.count.path) bad(`${where}.count.path`, 'is the path of the count in the answer');
  parsePath(value.count.path, `${where}.count.path`);
  const count = { request, path: value.count.path };
  if (value.count.expect !== undefined) count.expect = checkMatcher(value.count.expect, `${where}.count.expect`);
  if (!Number.isInteger(value.size) || value.size < 1 || value.size > 1000) bad(`${where}.size`, 'is 1 to 1000 records per page');
  const rows = Array.isArray(value.rows) ? value.rows : [value.rows];
  if (!rows.length || rows.length > 3 || rows.some(item => typeof item !== 'string' || !item)) bad(`${where}.rows`, 'is the path of the row list in a page ($ for the page itself), or up to 3 such paths');
  for (const item of rows) if (item !== '$') parsePath(item, `${where}.rows`);
  const maxRows = value.maxRows ?? 5000;
  if (!Number.isInteger(maxRows) || maxRows < 1 || maxRows > 100_000) bad(`${where}.maxRows`, 'is 1 to 100000');
  // key: a field every row has and no two rows share (a set that moves between pages repeats or drops rows).
  if (value.key !== undefined) { if (typeof value.key !== 'string' || !value.key) bad(`${where}.key`, 'is the path of a row field'); parsePath(value.key, `${where}.key`); }
  // recount: the count is read again after the last page and must not have moved.
  if (value.recount !== undefined && typeof value.recount !== 'boolean') bad(`${where}.recount`, 'is true or false');
  if (value.key === undefined && value.recount !== true) bad(where, 'names a row key, recount: true, or both (pages alone cannot tell a moved set)');
  // verify: after the last page, pages 1..last-1 are read again and must hold the same keys in the same places: a row
  // that left above a boundary while another arrived below it moves them.
  if (value.verify !== undefined && typeof value.verify !== 'boolean') bad(`${where}.verify`, 'is true or false');
  if (value.verify === true && value.key === undefined) bad(`${where}.verify`, 'compares row keys, so the pages name a key');
  return { count, size: value.size, rows: [...rows], maxRows, ...(value.key ? { key: value.key } : {}), recount: value.recount === true, verify: value.verify === true };
}
/** document: the answer is a PDF, or holds one in base64; the tests and captures then see { pages, text }. */
function checkDocument(value, where) {
  onlyKeys(value, ['from', 'path', 'encoding'], where);
  if (!['body', 'json'].includes(value.from)) bad(`${where}.from`, 'is body or json');
  if (value.encoding !== undefined && value.encoding !== 'base64') bad(`${where}.encoding`, 'is base64');
  if (value.from === 'body') {
    if (value.path !== undefined) bad(`${where}.path`, 'belongs to from: json');
    return { from: 'body', ...(value.encoding ? { encoding: 'base64' } : {}) };
  }
  if (value.path === '$') bad(`${where}.path`, 'is a path in the answer; for the whole answer use from: body');
  parsePath(value.path, `${where}.path`);
  if (value.encoding !== 'base64') bad(`${where}.encoding`, 'is base64 for from: json');
  return { from: 'json', path: value.path, encoding: 'base64' };
}
function checkOperationStep(value, where, context) {
  onlyKeys(value, ['name', 'request', 'document', 'follow', 'fail', 'expect', 'extract', 'set', 'needs', 'commit', 'prepares', 'review', 'readBack', 'confirm'], where);
  if (typeof value.name !== 'string' || !NAME_RE.test(value.name)) bad(`${where}.name`, 'is a short name');
  if (value.request === undefined && value.set === undefined) bad(where, 'needs a request or set');
  if (value.request !== undefined && value.set !== undefined) bad(where, 'has a request or set, not both');
  const step = { name: value.name };
  if (value.needs !== undefined) { if (!['otp', 'browser'].includes(value.needs)) bad(`${where}.needs`, 'is otp or browser'); step.needs = value.needs; }
  if (step.needs === 'browser' && value.set !== undefined) bad(`${where}.needs`, 'browser steps send a request');
  if (value.set !== undefined) {
    if (!isObject(value.set)) bad(`${where}.set`, 'maps names to templates');
    step.set = {};
    for (const [name, template] of Object.entries(value.set)) {
      if (!VAR_RE.test(name)) bad(`${where}.set.${name}`, 'is a plain identifier');
      templateRoots(String(template), `${where}.set.${name}`, new Set(['input', 'binding', 'vars', 'secret', 'random', 'now']));
      step.set[name] = String(template);
    }
  } else {
    step.request = checkRequest(value.request, `${where}.request`, { ...context, allowed: new Set(['input', 'binding', 'vars', 'secret', 'random', 'now']) });
    inputPlaceholders(value.request, context.inputs, `${where}.request`);
    if (step.request.multipart && (!context.inputs[step.request.multipart.file.input] || context.inputs[step.request.multipart.file.input].type !== 'file')) bad(`${where}.request.multipart.file.input`, 'names a declared file input');
  }
  if (value.document !== undefined) {
    if (step.request?.method !== 'GET' || value.commit) bad(`${where}.document`, 'belongs to a step that reads (a GET), never to the commit');
    step.document = checkDocument(value.document, `${where}.document`);
  }
  if (value.follow !== undefined) {
    if (value.follow !== true && value.follow !== false && !(Number.isInteger(value.follow) && value.follow >= 0 && value.follow <= 20)) bad(`${where}.follow`, 'is true, false or a hop count');
    step.follow = value.follow === true ? context.maxRedirects : value.follow === false ? 0 : value.follow;
  } else step.follow = 0;
  if (value.fail !== undefined) {
    step.fail = checkRules(value.fail, `${where}.fail`);
    if (step.fail.some(rule => CODE_OUTCOMES.includes(rule.outcome))) bad(`${where}.fail`, 'code_refused and code_expired are the sign-in\'s code step\'s (a step with needs: otp in map.signIn)');
  }
  if (value.expect !== undefined) step.expect = checkMatcher(value.expect, `${where}.expect`);
  if (value.extract !== undefined) step.extract = checkExtract(value.extract, `${where}.extract`);
  for (const key of ['commit', 'prepares']) if (value[key] !== undefined) {
    if (typeof value[key] !== 'boolean') bad(`${where}.${key}`, 'is true or false'); step[key] = value[key];
  }
  if (step.commit && step.request?.method === 'GET') bad(`${where}.commit`, 'a commit sends a mutating request');
  if (step.request && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(step.request.method) && !step.commit && value.prepares !== true) bad(`${where}.prepares`, 'a mutating non-commit step says prepares: true');
  if (step.commit && value.prepares === true) bad(where, 'a commit is not prepares');
  if (value.review !== undefined) {
    if (!isObject(value.review) || !Array.isArray(value.review.fields) || !value.review.fields.length || value.review.fields.length > 20 || value.review.fields.some(item => typeof item !== 'string' || !VAR_RE.test(item))) bad(`${where}.review.fields`, 'lists named fields');
    onlyKeys(value.review, ['fields'], `${where}.review`);
    step.review = { fields: [...value.review.fields] };
  }
  if (value.confirm !== undefined) {
    if (!isObject(value.confirm)) bad(`${where}.confirm`, 'maps answer to a confirmation test');
    onlyKeys(value.confirm, ['answer'], `${where}.confirm`);
    if (!isObject(value.confirm.answer) || !Object.keys(value.confirm.answer).length) bad(`${where}.confirm.answer`, 'compares a JSON answer or confirmation text');
    onlyKeys(value.confirm.answer, ['json', 'text'], `${where}.confirm.answer`);
    const answer = {};
    if (value.confirm.answer.json !== undefined) answer.json = checkJsonExpectation(value.confirm.answer.json, `${where}.confirm.answer.json`);
    if (value.confirm.answer.text !== undefined) {
      if (typeof value.confirm.answer.text !== 'string' || !value.confirm.answer.text || /[\r\n\0]/u.test(value.confirm.answer.text)) bad(`${where}.confirm.answer.text`, 'is one line of confirmation text');
      templateRoots(value.confirm.answer.text, `${where}.confirm.answer.text`, new Set(['input', 'binding', 'vars'])); answer.text = value.confirm.answer.text;
    }
    if (!answer.json && !answer.text || !JSON.stringify(answer).includes('{{input.')) bad(`${where}.confirm.answer`, 'compares this task input (for example reference or amount)');
    step.confirm = { answer };
  }
  if (value.readBack !== undefined) {
    if (!isObject(value.readBack)) bad(`${where}.readBack`, 'maps operation and an expected answer');
    onlyKeys(value.readBack, ['operation', 'expect'], `${where}.readBack`);
    if (typeof value.readBack.operation !== 'string' || !NAME_RE.test(value.readBack.operation)) bad(`${where}.readBack.operation`, 'names a read-back operation');
    if (!isObject(value.readBack.expect) || !Object.keys(value.readBack.expect).length) bad(`${where}.readBack.expect`, 'compares at least one read-back field');
    const expect = checkJsonExpectation(value.readBack.expect, `${where}.readBack.expect`);
    if (!JSON.stringify(expect).match(/\{\{(?:input|vars|secret)\./u)) bad(`${where}.readBack.expect`, 'compares this task input or a captured value');
    step.readBack = { operation: value.readBack.operation, expect };
  }
  if (step.commit && !step.readBack && !step.confirm) bad(`${where}.readBack`, 'a commit names readBack or confirm proof');
  return step;
}
function checkOperation(name, value, where, context) {
  if (!NAME_RE.test(name)) bad(where, 'an operation name is a short name');
  if (isObject(value) && value.combine !== undefined) return checkCombined(name, value, where);
  onlyKeys(value, ['description', 'kind', 'money', 'input', 'request', 'steps', 'follow', 'fail', 'expect', 'result', 'maxBytes', 'limits', 'once', 'requires', 'pages', 'document'], where);
  if (value.steps !== undefined) {
    if (value.document !== undefined) bad(`${where}.document`, 'belongs to the step that reads it');
    if (!Array.isArray(value.steps) || !value.steps.length || value.steps.length > 16) bad(`${where}.steps`, 'lists 1 to 16 steps');
    const inputs = checkInputs(value.input, `${where}.input`);
    const steps = value.steps.map((step, index) => checkOperationStep(step, `${where}.steps[${index}]`, { ...context, inputs }));
    const names = new Set(); for (const step of steps) { if (names.has(step.name)) bad(`${where}.steps`, `step name "${step.name}" repeats`); names.add(step.name); }
    const commits = steps.filter(step => step.commit);
    if (commits.length > 1) bad(`${where}.steps`, 'has exactly one commit at most');
    if (value.money !== undefined && typeof value.money !== 'boolean') bad(`${where}.money`, 'is true or false');
    // After the commit a document is its proof (readBack), whose failure ends unknown; a later step's would not.
    if (commits.length && steps.slice(steps.indexOf(commits[0])).some(step => step.document)) bad(`${where}.steps`, 'read a document before the commit; to prove the commit, name a read operation with document as its readBack');
    if (value.result !== undefined && steps.filter(step => step.request).at(-1)?.document) bad(`${where}.result`, 'a document is never the reply; extract the values it is read for');
    const captureNames = [...new Set(steps.flatMap(step => Object.keys(step.extract ?? {})))];
    const operation = { name, kind: value.kind ?? (commits.length ? 'write' : 'read'), ...(value.money ? { money: true } : {}), input: inputs, steps, request: null, follow: 0, result: { as: 'json' }, captureNames, resultDeclared: value.result !== undefined };
    if (value.description !== undefined) { if (typeof value.description !== 'string' || value.description.length > 500) bad(`${where}.description`, 'is a short text'); operation.description = value.description; }
    if (value.result !== undefined) { onlyKeys(value.result, ['as', 'select'], `${where}.result`); if (!['json', 'text', 'bytes'].includes(value.result.as ?? 'json')) bad(`${where}.result.as`, 'is json, text or bytes'); operation.result = { as: value.result.as ?? 'json', ...(value.result.select ? { select: value.result.select } : {}) }; }
    if (value.limits !== undefined) operation.limits = checkOperationLimits(value.limits, `${where}.limits`, inputs);
    if (operation.kind === 'write' && !commits.length) bad(`${where}.kind`, 'a write has a commit step');
    if (operation.kind !== 'write' && commits.length) bad(`${where}.kind`, 'an operation with a commit step is a write');
    // The commit is followed by its proof in the same run; a pause there, or after it, would end without one.
    if (commits.length && steps.slice(steps.indexOf(commits[0])).some(step => step.review)) bad(`${where}.steps`, 'a review stands before the commit');
    return operation;
  }
  const kind = value.kind ?? 'read';
  if (value.money !== undefined && typeof value.money !== 'boolean') bad(`${where}.money`, 'is true or false');
  if (!['read', 'write'].includes(kind)) bad(`${where}.kind`, 'is read or write');
  const inputs = checkInputs(value.input, `${where}.input`);
  const paged = isObject(value) && value.pages !== undefined;
  const allowed = new Set(['input', 'binding', 'vars', 'secret', 'random', 'now', ...(paged ? ['page'] : [])]);
  const request = checkRequest(value.request, `${where}.request`, { ...context, allowed });
  inputPlaceholders(value.request, inputs, `${where}.request`);
  if (kind === 'read' && !['GET', 'HEAD', 'POST'].includes(request.method)) bad(`${where}.kind`, `a ${request.method} is a write; say kind: write`);
  // A write's success must be stated: without it a refused write could read as done.
  if (kind === 'write' && value.expect === undefined) bad(`${where}.expect`, 'a write states what success looks like');
  const operation = { name, kind, ...(value.money ? { money: true } : {}), input: inputs, request };
  if (value.description !== undefined) {
    if (typeof value.description !== 'string' || value.description.length > 500) bad(`${where}.description`, 'is a short text');
    operation.description = value.description;
  }
  if (value.follow !== undefined) {
    if (value.follow !== true && value.follow !== false && !(Number.isInteger(value.follow) && value.follow >= 0 && value.follow <= 20)) bad(`${where}.follow`, 'is true, false or a hop count');
    operation.follow = value.follow === true ? context.maxRedirects : value.follow === false ? 0 : value.follow;
  } else operation.follow = 0;
  if (value.fail !== undefined) {
    operation.fail = checkRules(value.fail, `${where}.fail`);
    // A code's answers belong to the sign-in's code step: an operation that meets "did not match" is `refused` or `unexpected_page`.
    if (operation.fail.some(rule => CODE_OUTCOMES.includes(rule.outcome))) bad(`${where}.fail`, "code_refused and code_expired are the sign-in's code step's (a step with needs: otp in map.signIn)");
  }
  if (value.expect !== undefined) operation.expect = checkMatcher(value.expect, `${where}.expect`);
  if (value.maxBytes !== undefined) {
    if (!Number.isInteger(value.maxBytes) || value.maxBytes < 1024 || value.maxBytes > 64_000_000) bad(`${where}.maxBytes`, 'is 1024 to 64000000');
    operation.maxBytes = value.maxBytes;
  }
  if (value.limits !== undefined) operation.limits = checkOperationLimits(value.limits, `${where}.limits`, inputs);
  // once: never sent twice, not even after a re-sign-in (a search the site may act on, a view request).
  if (value.once !== undefined) { if (typeof value.once !== 'boolean') bad(`${where}.once`, 'is true or false'); operation.once = value.once; }
  // requires: another operation of this session, with the same key inputs, must have answered as stated first.
  if (value.requires !== undefined) {
    onlyKeys(value.requires, ['operation', 'key', 'json'], `${where}.requires`);
    if (typeof value.requires.operation !== 'string' || !NAME_RE.test(value.requires.operation)) bad(`${where}.requires.operation`, 'names an operation');
    if (!Array.isArray(value.requires.key) || value.requires.key.some(item => !Object.hasOwn(inputs, item))) bad(`${where}.requires.key`, 'lists declared inputs');
    operation.requires = { operation: value.requires.operation, key: [...value.requires.key],
      json: value.requires.json === undefined ? null : checkJsonExpectation(value.requires.json, `${where}.requires.json`) };
  }
  if (paged) {
    if (kind !== 'read') bad(`${where}.pages`, 'pages belong to a read');
    if (value.result !== undefined) bad(`${where}.result`, 'a paged read returns {recordCount, rows}');
    if (value.once || value.requires) bad(`${where}.pages`, 'a paged read is not once and requires nothing');
    if (!request.roots.includes('page')) bad(`${where}.request`, 'a paged read sends {{page.number}}');
    for (const placeholder of JSON.stringify(value.request).matchAll(/\{\{\s*page\.([A-Za-z_][A-Za-z0-9_]*)/gu)) {
      if (!['number', 'size'].includes(placeholder[1])) bad(`${where}.request`, `{{page.${placeholder[1]}}} is not page.number or page.size`);
    }
    operation.pages = checkPages(value.pages, `${where}.pages`, { context, inputs });
  }
  if (!paged && (operation.limits?.maxRequests || operation.limits?.deadlineSeconds)) bad(`${where}.limits`, 'maxRequests and deadlineSeconds belong to paged and combined reads');
  if (value.document !== undefined) {
    if (kind !== 'read' || paged || request.method === 'HEAD') bad(`${where}.document`, 'belongs to a read of one answer');
    if (value.result !== undefined) bad(`${where}.result`, 'a document is never the reply; a read with document answers { pages }');
    operation.document = checkDocument(value.document, `${where}.document`);
  }
  const result = value.result ?? { as: 'json' };
  onlyKeys(result, ['as', 'select'], `${where}.result`);
  if (!['json', 'text', 'bytes'].includes(result.as ?? 'json')) bad(`${where}.result.as`, 'is json, text or bytes');
  operation.result = { as: result.as ?? 'json' };
  if (result.select !== undefined) {
    if (operation.result.as !== 'json') bad(`${where}.result.select`, 'belongs to as: json');
    parsePath(result.select, `${where}.result.select`);
    operation.result.select = result.select;
  }
  return operation;
}
const CLOCK_RE = /^(?:[01]\d|2[0-3]):[0-5]\d$/u;
function checkOperationLimits(value, where, inputs) {
  onlyKeys(value, ['minIntervalSeconds', 'minGapSeconds', 'perHour', 'perDay', 'perSession', 'window', 'key', 'maxRequests', 'deadlineSeconds'], where);
  const out = {};
  if (value.key !== undefined) {
    if (!Array.isArray(value.key) || !value.key.length || value.key.some(name => !Object.hasOwn(inputs, name))) bad(`${where}.key`, 'lists declared inputs');
    out.key = [...value.key];
  }
  // maxRequests / deadlineSeconds: one run of a paged or combined read sends at most this many requests and stops at
  // this many seconds, with no rows.
  for (const [key, high] of [['minIntervalSeconds', 86_400], ['minGapSeconds', 3_600], ['perHour', 10_000], ['perDay', 100_000], ['perSession', 10_000], ['maxRequests', 1_000], ['deadlineSeconds', 600]]) {
    if (value[key] === undefined) continue;
    if (!Number.isInteger(value[key]) || value[key] < 1 || value[key] > high) bad(`${where}.${key}`, `is a whole number from 1 to ${high}`);
    out[key] = value[key];
  }
  if (value.window !== undefined) {
    onlyKeys(value.window, ['from', 'to', 'timeZone'], `${where}.window`);
    if (!CLOCK_RE.test(value.window.from ?? '') || !CLOCK_RE.test(value.window.to ?? '')) bad(`${where}.window`, 'from and to are HH:MM');
    const timeZone = value.window.timeZone ?? 'UTC';
    try { new Intl.DateTimeFormat('en-US', { timeZone }); } catch { bad(`${where}.window.timeZone`, 'is an IANA time zone'); }
    out.window = { from: value.window.from, to: value.window.to, timeZone };
  }
  return out;
}
/** Is `time` (ms) inside an operation's daily window? A window may cross midnight (01:00 to 05:00, 22:00 to 02:00). */
export function insideWindow(window, time) {
  const parts = new Intl.DateTimeFormat('en-GB', { timeZone: window.timeZone, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(time));
  const clock = `${parts.find(part => part.type === 'hour').value}:${parts.find(part => part.type === 'minute').value}`;
  return window.from <= window.to ? clock >= window.from && clock < window.to : clock >= window.from || clock < window.to;
}
/** The day key of `time` in a window's time zone (per-day counts reset at local midnight). */
export function localDay(timeZone, time) {
  return new Intl.DateTimeFormat('en-CA', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(time));
}

function checkSend(value, where) {
  if (value === undefined) return null;
  onlyKeys(value, ['methods'], where);
  if (!Array.isArray(value.methods) || !value.methods.length) bad(`${where}.methods`, 'lists the methods a direct request may use');
  const methods = value.methods.map(item => String(item).toUpperCase());
  for (const method of methods) if (!METHODS.has(method)) bad(`${where}.methods`, `${method} is not a method`);
  return { methods };
}

/** Validate and normalize a map (already parsed from JSON or YAML). Throws SiteMapError with the first problem. */
export function checkSiteMap(input) {
  onlyKeys(input, ['schema', 'site', 'title', 'description', 'origins', 'credential', 'binding', 'userAgent', 'headers', 'limits',
    'detectChallenges', 'signIn', 'session', 'operations', 'send'], 'map');
  if (input.schema !== SITE_MAP_SCHEMA) bad('map.schema', `must be ${SITE_MAP_SCHEMA}`);
  if (typeof input.site !== 'string' || !SITE_RE.test(input.site)) bad('map.site', 'is a lower-case name (a-z, 0-9, -)');
  if (!Array.isArray(input.origins) || !input.origins.length || input.origins.length > 16) bad('map.origins', 'lists 1 to 16 origins');
  const origins = [...new Set(input.origins.map((item, index) => contactOrigin(item, `map.origins[${index}]`)))];
  const limits = checkLimits(input.limits, 'map.limits');
  const credential = checkCredential(input.credential, 'map.credential', origins);
  const map = { schema: SITE_MAP_SCHEMA, site: input.site, title: typeof input.title === 'string' ? input.title.slice(0, 120) : input.site, origins, credential, limits };
  if (input.description !== undefined) map.description = String(input.description).slice(0, 1000);
  if (input.userAgent !== undefined) {
    if (typeof input.userAgent !== 'string' || !/^[\x20-\x7e]{1,512}$/u.test(input.userAgent)) bad('map.userAgent', 'is printable text');
    map.userAgent = input.userAgent;
  }
  if (input.headers !== undefined) {
    if (!isObject(input.headers)) bad('map.headers', 'maps names to values');
    map.headers = {};
    for (const [name, value] of Object.entries(input.headers)) {
      if (!HEADER_NAME_RE.test(name) || RESERVED_HEADERS.has(name.toLowerCase())) bad('map.headers', `"${name}" cannot be set`);
      if (typeof value !== 'string' || /[\r\n\0]/u.test(value) || value.includes('{{')) bad(`map.headers.${name}`, 'is a fixed value');
      map.headers[name.toLowerCase()] = value;
    }
  }
  map.detectChallenges = input.detectChallenges === undefined ? DEFAULT_CHALLENGE_PATTERN : input.detectChallenges === false ? null : input.detectChallenges;
  if (map.detectChallenges !== null) checkRegex(map.detectChallenges, 'map.detectChallenges', 'iu');
  // binding: facts a person enrols with each login (an account number, an account name), not secrets and not inputs.
  map.binding = checkInputs(input.binding, 'map.binding');
  const context = { origins, maxRedirects: limits.maxRedirects };
  if (input.signIn !== undefined) {
    onlyKeys(input.signIn, ['steps', 'browser'], 'map.signIn');
    // A sign-in that needs a browser step (a robot check a person or the kernel must pass): APC adopts the signed-in
    // browser session's cookies for the map's origins, proves them with session.check, then runs over plain HTTP.
    let browser = null;
    if (input.signIn.browser !== undefined) {
      onlyKeys(input.signIn.browser, ['start'], 'map.signIn.browser');
      const start = contactOrigin(input.signIn.browser.start, 'map.signIn.browser.start');
      if (!origins.includes(start)) bad('map.signIn.browser.start', 'is not on one of the map\'s origins');
      browser = { start: new URL(input.signIn.browser.start).href };
    }
    if (input.signIn.steps === undefined && !browser) bad('map.signIn', 'has steps, a browser start, or both');
    if (input.signIn.steps !== undefined && (!Array.isArray(input.signIn.steps) || !input.signIn.steps.length || input.signIn.steps.length > 40)) bad('map.signIn.steps', 'lists 1 to 40 steps');
    const allowed = new Set(['login', 'otp', 'binding', 'vars', 'secret', 'pkce', 'random', 'now']);
    const steps = (input.signIn.steps ?? []).map((step, index) => checkStep(step, `map.signIn.steps[${index}]`, { ...context, allowed }));
    const names = new Set();
    for (const step of steps) { if (names.has(step.name)) bad('map.signIn.steps', `step name "${step.name}" repeats`); names.add(step.name); }
    const codeSteps = steps.filter(step => step.needs === 'otp');
    if (codeSteps.filter(step => step.codeFrom === 'vault').length > 1) bad('map.signIn.steps', 'one code step comes from the vault');
    for (const step of codeSteps) checkRetry(step, steps, `map.signIn.steps[${steps.indexOf(step)}]`);
    const usesLogin = steps.some(step => step.request?.roots.some(root => root === 'login' || root === 'otp'));
    if (usesLogin && !credential) bad('map.credential', 'the sign-in sends vault values, so the map declares credential.origins');
    map.signIn = { steps, ...(browser ? { browser } : {}) };
  }
  map.session = checkSession(input.session, 'map.session');
  if (map.signIn?.browser && !map.session.check) bad('map.session.check', 'a browser sign-in names the read operation that proves an adopted session');
  if (input.operations === undefined || !isObject(input.operations) || !Object.keys(input.operations).length) bad('map.operations', 'names at least one operation');
  if (Object.keys(input.operations).length > 200) bad('map.operations', 'holds at most 200 operations');
  map.operations = Object.fromEntries(Object.entries(input.operations).map(([name, value]) => [name, checkOperation(name, value, `map.operations.${name}`, context)]));
  for (const operation of Object.values(map.operations)) {
    if (operation.requires && !map.operations[operation.requires.operation]) bad(`map.operations.${operation.name}.requires.operation`, 'names no operation of this map');
    if (operation.requires && (map.operations[operation.requires.operation].pages || map.operations[operation.requires.operation].combine)) bad(`map.operations.${operation.name}.requires.operation`, 'names a single-request read');
    for (const step of operation.steps ?? []) if (step.readBack) {
      const target = map.operations[step.readBack.operation];
      if (!target || target.kind !== 'read' || target.steps || target.combine || target.pages) bad(`map.operations.${operation.name}.steps.${step.name}.readBack.operation`, 'names a single-request read operation');
      // A document proves this task only by one of this task's own values in its text: a page count, or the number the
      // landing gave for the document, holds for an older document just as well.
      if (target.document && !/\{\{\s*input\./u.test(step.readBack.expect.text?.contains ?? '')) bad(`map.operations.${operation.name}.steps.${step.name}.readBack.expect`, 'compares a document with text: {contains: "{{input.NAME}}"}');
      for (const [name, spec] of Object.entries(target.input)) if (!operation.input[name] || operation.input[name].type !== spec.type) bad(`map.operations.${operation.name}.steps.${step.name}.readBack.operation`, `the read-back input "${name}" is not declared alike here`);
    }
    for (const [key, target] of Object.entries(operation.combine ?? {})) {
      const at = `map.operations.${operation.name}.combine.${key}`;
      const part = Object.hasOwn(map.operations, target) ? map.operations[target] : null;
      if (!part) bad(at, 'names no operation of this map');
      if (part.combine || part.kind !== 'read' || part.once || part.requires || part.result.as !== 'json') bad(at, 'names a json read that runs on its own (not combined, once or requiring another)');
      for (const [input, spec] of Object.entries(part.input)) {
        if (operation.input[input]?.type !== spec.type) bad(at, `the part's input "${input}" is not declared alike here`);
      }
    }
  }
  for (const placeholder of JSON.stringify(input).matchAll(/\{\{\s*binding\.([A-Za-z_][A-Za-z0-9_]*)/gu)) {
    if (!Object.hasOwn(map.binding, placeholder[1])) bad('map', `uses undeclared binding "${placeholder[1]}"`);
  }
  if (map.session.check !== undefined) {
    const check = map.operations[map.session.check];
    if (!check || check.kind !== 'read' || !check.request || check.pages || !['GET', 'HEAD'].includes(check.request.method) || Object.values(check.input).some(spec => !spec.optional)) {
      bad('map.session.check', 'names a GET or HEAD read that needs no input');
    }
    // An adopted browser session must be the installed login's own account, not merely signed in: the check compares an
    // account field with the login's enrolled binding.
    if (map.signIn?.browser && !assertsBinding(check.expect)) {
      bad('map.session.check', 'for a browser sign-in, the check asserts the account: every answer it accepts compares a field with {{binding.…}} (not under not; in every anyOf branch)');
    }
  }
  map.send = checkSend(input.send, 'map.send');
  return map;
}

/**
 * Does every answer this (checked) matcher accepts compare a field with the login's binding? Structural, not a text
 * search: a comparison under `not` asserts nothing, a count of matches must require one
 * or more, and with `anyOf` either the part outside it asserts the binding or every branch does.
 */
export function assertsBinding(matcher) {
  if (!isObject(matcher)) return false;
  const bound = text => typeof text === 'string' && /\{\{\s*binding\./u.test(text);
  const value = expected => {
    if (!isObject(expected)) return bound(expected);
    if (bound(expected.normalized) || bound(expected.digits)) return true;
    if (expected.count && ((expected.count.is ?? 0) >= 1 || (expected.count.min ?? 0) >= 1)) {
      return Object.values(expected.count.where).some(value);
    }
    return false;
  };
  const outside = Object.values(matcher.json ?? {}).some(value);
  if (outside) return true;
  return Array.isArray(matcher.anyOf) && matcher.anyOf.length > 0 && matcher.anyOf.every(assertsBinding);
}

/** What an agent or a reviewer needs to know about a map: no templates, no patterns, nothing secret. */
export function siteMapSummary(map, digest = siteMapDigest(map)) {
  return {
    site: map.site, title: map.title, ...(map.description ? { description: map.description } : {}), mapSha256: digest,
    origins: map.origins, credentialOrigins: map.credential?.origins ?? [], credentialFields: map.credential ? Object.values(map.credential.fields) : [],
    signIn: map.signIn ? map.signIn.steps.map(step => step.name) : null,
    ...(map.signIn ? Object.assign({}, ...map.signIn.steps.filter(step => step.needs === 'otp').map(step => ({ code: { step: step.name, from: step.codeFrom ?? 'person' } }))) : {}),
    ...(map.session.keepCookies.length ? { keepCookies: [...map.session.keepCookies] } : {}),
    ...(map.signIn?.browser ? { browserSignIn: map.signIn.browser.start } : {}),
    operations: Object.values(map.operations).map(operation => ({ name: operation.name, kind: operation.kind,
      ...(operation.description ? { description: operation.description } : {}), method: operation.request?.method ?? null,
      ...(operation.combine ? { combines: { ...operation.combine } } : {}), ...(operation.steps ? { steps: operation.steps.map(step => ({ name: step.name, ...(step.commit ? { commit: true } : {}), ...(step.review ? { review: step.review.fields } : {}) })) } : {}), ...(operation.pages ? { paged: { size: operation.pages.size, maxRows: operation.pages.maxRows } } : {}),
      input: Object.fromEntries(Object.entries(operation.input).map(([name, spec]) => [name, {
        type: spec.type, ...(spec.optional ? { optional: true } : {}), ...(spec.enum ? { enum: spec.enum } : {}),
        ...(spec.description ? { description: spec.description } : {}) }])), result: operation.result.as })),
    send: map.send ? map.send.methods : null,
    binding: Object.keys(map.binding),
    limits: { signInsPerHour: map.limits.signInsPerHour, timeoutMs: map.limits.timeoutMs },
  };
}
