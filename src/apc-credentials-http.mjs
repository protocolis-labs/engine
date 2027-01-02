// KEEHTTP28: `apc credentials fill --target http` — the broker makes one HTTPS request with the saved value as its
// credential, and only to the entry's own saved origin. It replaces the retired KeeVault broker's protocol client for
// API calls (bearer tokens, basic auth, API-key headers): the agent names the request and reads the response, and the
// value never reaches it. There is no way to send a value to any other host, no redirect is followed (a redirect
// would carry the credential elsewhere), and every occurrence of the value in the response is masked.
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import path from 'node:path';
import { PATH_REFUSED_CODE, PATH_REFUSED_MESSAGE, pathRefused } from './apc-protected-paths.mjs';
import { brokerReservedField, brokerSavedOrigin, assertBrokerEntrySite } from './apc-broker-site.mjs';
import { personalEntryType } from './apc-broker-personal.mjs';

export const HTTP_SCHEMES = Object.freeze(['bearer', 'basic', 'header', 'query']);
export const HTTP_METHODS = Object.freeze(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']);
const BODY_LIMIT = 1024 * 1024;
const RESPONSE_LIMIT = 1024 * 1024;
const HEADER_LIMIT = 32;
const TIMEOUT_LIMIT_MS = 300_000;
// A value shorter than this cannot be masked reliably in a response, so it is never sent.
export const MASK_RUN = 8;
const HEADER_NAME_RE = /^[A-Za-z0-9-]{1,64}$/u;
const QUERY_NAME_RE = /^[^\u0000-\u0020\u007f&=#]{1,128}$/u;
const BASIC_KEY_POSITIONS = Object.freeze(['username', 'password']);
// Headers the caller may not set: the credential's own, and those that change where or how the request is routed or
// what a server reflects back (a server building a redirect from X-Forwarded-Host would echo the value).
const RESERVED_HEADERS = new Set(['authorization', 'proxy-authorization', 'cookie', 'host', 'content-length', 'connection',
  'transfer-encoding', 'upgrade', 'te', 'trailer', 'forwarded', 'x-original-url', 'x-rewrite-url', 'x-http-method-override',
  'x-method-override', 'x-real-ip']);
const reservedHeader = name => RESERVED_HEADERS.has(name) || name.startsWith('x-forwarded-');
// Process settings that would route the value's request through a proxy, change which certificates it trusts, or
// load code into this process (NODE_OPTIONS can carry --use-env-proxy, --use-openssl-ca or --require).
const UNSAFE_ENVIRONMENT = Object.freeze(['NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_EXTRA_CA_CERTS', 'NODE_USE_ENV_PROXY',
  'NODE_OPTIONS', 'SSL_CERT_FILE', 'SSL_CERT_DIR']);

// NODE_OPTIONS made only of flags that load no code and change no network or trust setting (the memory and warning
// flags this project's own runs set) is harmless; any other flag refuses (lander, 28 Oct: a bare NODE_OPTIONS check
// refused every run that set --max-old-space-size).
const HARMLESS_NODE_OPTION = /^(?:--max-old-space-size=\d+|--max-semi-space-size=\d+|--stack-size=\d+|--no-warnings|--no-deprecation|--trace-warnings|--enable-source-maps|--disable-warning=[A-Za-z0-9_-]+|--unhandled-rejections=(?:strict|warn|none|throw|warn-with-error-code))$/u;
const harmlessNodeOptions = value => `${value}`.trim().split(/\s+/u).every(flag => HARMLESS_NODE_OPTION.test(flag));

/** The first process setting that would weaken where or how the value's request goes, or null. */
export function unsafeEnvironment(env = process.env) {
  return UNSAFE_ENVIRONMENT.find(name => env[name] !== undefined && env[name] !== ''
    && !(name === 'NODE_TLS_REJECT_UNAUTHORIZED' && env[name] === '1')
    && !(name === 'NODE_OPTIONS' && harmlessNodeOptions(env[name]))) ?? null;
}
export const MASK = '[credential masked]';

export const USAGE_HTTP = `
  apc credentials fill --ref keevault://REF --target http --url https://SAVED-SITE/PATH
      [--scheme bearer|basic|header|query] [--header-name NAME] [--query-name NAME] [--basic-key-position username|password]
      [--field-label 'EXACT LABEL'] [--method GET|POST|PUT|PATCH|DELETE|HEAD]
      [--header 'Name: value']... [--data TEXT | --body-file /ABSOLUTE/FILE] [--content-type TYPE] [--timeout SECONDS]

The broker sends the request itself, only to the entry's saved origin (same scheme, host and port; with Site binding
off, the --url given, saved site or not; a site lock still binds), with the value as
Authorization: Bearer (bearer), Basic with the entry's user name (basic), the named header (header), or a named
query parameter (query). Basic defaults to the entry's UserName as username and the credential as password. Set
--basic-key-position username to send the credential as username with an empty password (a credential holding ':' is
refused), or password to send it as password with an empty username. The query style refuses a --url that already
carries NAME. Redirects are not followed. The receipt and the audit name the style and the origin, never the path.
The receipt carries the status, the response's content type and its body (up to 1 MiB) with every occurrence of the
value masked; the value never appears in it. It follows the broker settings like a terminal fill.
`;

// The request the caller asked for, checked before the vault is opened.
export function httpRequestOf(options, headers, refuse) {
  const scheme = options.scheme ?? 'bearer';
  if (!HTTP_SCHEMES.includes(scheme)) refuse('usage', `--scheme is one of ${HTTP_SCHEMES.join(', ')}`);
  if (scheme === 'header' && !HEADER_NAME_RE.test(options['header-name'] ?? '')) refuse('usage', '--scheme header needs --header-name NAME');
  if (scheme !== 'header' && options['header-name'] !== undefined) refuse('usage', '--header-name belongs to --scheme header');
  if (scheme === 'header' && reservedHeader(options['header-name'].toLowerCase())) refuse('usage', 'that header name is reserved');
  const queryName = options['query-name'] ?? options['query-parameter'];
  if (scheme === 'query' && !QUERY_NAME_RE.test(queryName ?? '')) refuse('usage', '--scheme query needs --query-name NAME');
  if (scheme !== 'query' && queryName !== undefined) refuse('usage', '--query-name belongs to --scheme query');
  const basicKeyPosition = options['basic-key-position'] ?? options['basic-key'];
  if (scheme === 'basic' && basicKeyPosition !== undefined && !BASIC_KEY_POSITIONS.includes(basicKeyPosition)) {
    refuse('usage', '--basic-key-position is username or password');
  }
  if (scheme !== 'basic' && basicKeyPosition !== undefined) refuse('usage', '--basic-key-position belongs to --scheme basic');
  let url;
  try { url = new URL(options.url); } catch { refuse('usage', '--url takes one https URL on the entry\'s saved site'); }
  // Plain http only to a literal loopback address: "localhost" may resolve to an address another local process holds.
  const loopback = url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !loopback) || url.username || url.password) refuse('url_invalid', '--url takes one https URL without credentials');
  // FRICTION01431 (held-out HH1): the broker adds the parameter itself; one the URL already carries would be replaced
  // without a word, so the request the caller wrote is refused instead.
  if (scheme === 'query' && url.searchParams.has(queryName)) {
    refuse('query_name_present', `--url already carries the query parameter "${queryName}"; leave it out, the broker adds it with the saved value`);
  }
  url.hash = '';
  const method = (options.method ?? 'GET').toUpperCase();
  if (!HTTP_METHODS.includes(method)) refuse('usage', `--method is one of ${HTTP_METHODS.join(', ')}`);
  const extra = {};
  if (headers.length > HEADER_LIMIT) refuse('usage', `at most ${HEADER_LIMIT} --header values`);
  for (const line of headers) {
    const match = /^([A-Za-z0-9-]{1,64}):[ \t]*([\x20-\x7e]{0,4096})$/u.exec(line);
    if (!match) refuse('usage', '--header takes "Name: value" in printable ASCII');
    const name = match[1].toLowerCase();
    if (reservedHeader(name) || (scheme === 'header' && name === options['header-name'].toLowerCase())) refuse('usage', `--header ${match[1]} is reserved`);
    extra[name] = match[2];
  }
  if (options.data !== undefined && options['body-file'] !== undefined) refuse('usage', 'pass --data or --body-file, not both');
  let body;
  if (options.data !== undefined) body = Buffer.from(options.data, 'utf8');
  if (options['body-file'] !== undefined) body = boundedBodyFile(options['body-file'], refuse);
  if (body && body.length > BODY_LIMIT) refuse('body_invalid', 'the body holds at most 1 MiB');
  if (body && ['GET', 'HEAD'].includes(method)) refuse('usage', `${method} sends no body`);
  if (options['content-type'] !== undefined) {
    if (!/^[\x20-\x7e]{1,128}$/u.test(options['content-type'])) refuse('usage', '--content-type takes up to 128 printable characters');
    if (body) extra['content-type'] = options['content-type'];
  }
  return { scheme, headerName: options['header-name'] ?? null, queryName: queryName ?? null,
    basicKeyPosition: basicKeyPosition ?? null, url, method, headers: extra, body: body ?? null };
}

// Open once and read at most one byte past the limit, so a file swapped or grown after the check is still bounded.
function boundedBodyFile(file, refuse) {
  if (!path.isAbsolute(file)) refuse('usage', '--body-file takes an absolute path');
  if (pathRefused(file)) refuse(PATH_REFUSED_CODE, PATH_REFUSED_MESSAGE);
  let fd;
  try { fd = openSync(file, 'r'); } catch { refuse('body_unreadable', 'the body file could not be read'); }
  try {
    if (!fstatSync(fd).isFile()) refuse('body_invalid', 'the body file must be a regular file');
    const buffer = Buffer.alloc(BODY_LIMIT + 1);
    let size = 0;
    for (let read; size < buffer.length && (read = readSync(fd, buffer, size, buffer.length - size, null)) > 0;) size += read;
    if (size > BODY_LIMIT) refuse('body_invalid', 'the body file holds at most 1 MiB');
    return buffer.subarray(0, size);
  } finally { closeSync(fd); }
}

export const httpTimeoutMs = requested => Math.min(requested, TIMEOUT_LIMIT_MS);

// The request goes only to the entry's own saved origin: the scheme, host and port must all match. An origin an agent
// chose is informational with Site binding OFF. Binding ON retains the existing
// agent-managed/adopted-origin condition in addition to exact-origin matching. Site binding explicitly OFF means off
// (owner, 17 Nov 2026): the request goes to the asked URL, saved site or not; a site lock still binds, a personal type
// (read as the vault reads it) keeps its gate, and APC's own fields go nowhere. Without an explicit false, as before.
export function httpDestinationGate(entry, url, siteBinding, field) {
  if (brokerReservedField(field)) return { allowed: false, error: 'broker_field_reserved', reason: 'APC\'s own fields are never released' };
  try { assertBrokerEntrySite(entry, url.href); }
  catch { return { allowed: false, error: 'broker_site_locked', reason: 'this credential is locked to its saved site' }; }
  if (siteBinding === false && !personalEntryType(entry?.type)) return { allowed: true };
  const saved = brokerSavedOrigin(entry?.origin ?? '');
  if (!saved) return { allowed: false, error: 'entry_has_no_site', reason: 'the entry has no saved site to send its credential to' };
  if (saved !== url.origin) return { allowed: false, error: 'destination_not_saved_site', reason: 'the request must go to the entry\'s saved site' };
  if (siteBinding && entry.agentOrigin && !(entry.tags ?? []).includes('agent-managed') && entry.adoptedOrigin !== url.origin) {
    return { allowed: false, error: 'site_binding_required', reason: 'an agent chose this entry\'s site; a person adopts it in apc broker first' };
  }
  return { allowed: true };
}

// Every form a server might echo the value in: as sent, JSON-escaped, base64, hex, and URL- or form-encoded.
export function secretForms(value, encodedBasic = null) {
  const utf8 = Buffer.from(value, 'utf8');
  const percent = encodeURIComponent(value);
  const escape = (text, chars) => text.replace(chars, char => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
  // Form encoding also escapes !'()*~ and writes a space as +.
  const form = escape(percent, /[!'()*~]/gu).replace(/%20/gu, '+');
  // FRICTION01431: the query style's own spelling, as URLSearchParams (and so fetch) writes it: '*' raw, '~' as %7E, a
  // space as +. And RFC 3986's, as a server re-encoding the URL may echo it (Python's quote, PHP's rawurlencode, Go):
  // '~' raw, !'()* escaped, a space as %20 or +.
  const search = new URLSearchParams({ v: value }).toString().slice(2);
  const unreserved = escape(percent, /[!'()*]/gu);
  const lower = text => text.replace(/%[0-9A-F]{2}/gu, match => match.toLowerCase());
  return [...new Set([value, JSON.stringify(value).slice(1, -1), utf8.toString('base64'), utf8.toString('base64url'),
    utf8.toString('hex'), utf8.toString('hex').toUpperCase(), percent, lower(percent), percent.replace(/%20/gu, '+'),
    form, lower(form), search, lower(search), unreserved, lower(unreserved), unreserved.replace(/%20/gu, '+'),
    lower(unreserved).replace(/%20/gu, '+'), encodedBasic].filter(item => typeof item === 'string' && item.length >= MASK_RUN))];
}

// FRICTION01431: the style a request carries its credential in, as receipts and the audit name it beside the host (the
// parameter's or header's name too; never the value, never the path or query).
export function httpStyleOf(request) {
  if (request.scheme === 'basic') {
    return { style: request.basicKeyPosition === 'username' ? 'basic-key-as-username'
      : request.basicKeyPosition === 'password' ? 'basic-key-as-password' : 'basic' };
  }
  if (request.scheme === 'query') return { style: 'query', queryName: request.queryName };
  if (request.scheme === 'header') return { style: 'header', headerName: request.headerName };
  return { style: request.scheme };
}

function markRuns(text, grams) {
  const marked = new Uint8Array(text.length);
  let hit = false;
  for (let index = 0; index + MASK_RUN <= text.length; index += 1) {
    if (grams.has(text.slice(index, index + MASK_RUN))) { marked.fill(1, index, index + MASK_RUN); hit = true; }
  }
  return { marked, hit };
}
/**
 * Mask every run of MASK_RUN or more characters that appears inside one of the forms, so partial echoes go too.
 * `references: {pattern, decode}`: the text may also write characters as references (HTML's &#x2B;). It is then looked at
 * decoded as well, and what stands for a marked character is masked where it stands, however each one is written.
 */
export function maskSecrets(text, forms, { references = null } = {}) {
  const grams = new Set();
  for (const form of forms) for (let index = 0; index + MASK_RUN <= form.length; index += 1) grams.add(form.slice(index, index + MASK_RUN));
  let { marked, hit } = markRuns(text, grams);
  const plain = references && grams.size ? references.decode(text) : text;
  if (plain !== text) {
    const inside = markRuns(plain, grams);
    if (inside.hit) {
      hit = true;
      let at = 0, from = 0;
      const copy = to => { for (; from < to; from += 1, at += 1) if (inside.marked[at]) marked[from] = 1; };
      for (const match of text.matchAll(references.pattern)) {
        copy(match.index);
        const length = references.decode(match[0]).length;
        if (inside.marked.subarray(at, at + length).includes(1)) marked.fill(1, from, from + match[0].length);
        at += length; from += match[0].length;
      }
      copy(text.length);
    }
  }
  if (!hit) return { text, masked: false };
  let out = '';
  for (let index = 0; index < text.length;) {
    if (marked[index]) { out += MASK; while (index < text.length && marked[index]) index += 1; } else { out += text[index]; index += 1; }
  }
  return { text: out, masked: true };
}

/** Send the request with the credential and resolve a value-free result; it never rejects with the value in reach. */
export async function sendHttp(request, { value, username = '', timeoutMs }, { fetchImpl = globalThis.fetch } = {}) {
  if (typeof value !== 'string' || [...value].length < MASK_RUN) return { sent: false, error: 'value_too_short_to_mask' };
  // FRICTION01431 (ruling 23:25Z): Basic's user name ends at the first ':' (RFC 7617), so a server would read part of
  // the key as the user and the rest as a password. Refused before anything is sent; the line names no value.
  if (request.scheme === 'basic' && request.basicKeyPosition === 'username' && value.includes(':')) {
    return { sent: false, error: 'key_holds_colon', message: 'the key holds ":", which Basic cannot carry as the user name; '
      + 'nothing was sent (use --basic-key-position password, --scheme header or --scheme query if the service takes one)' };
  }
  const headers = { ...request.headers };
  let encoded = null;
  if (request.scheme === 'bearer') headers.authorization = `Bearer ${value}`;
  if (request.scheme === 'basic') {
    const basic = request.basicKeyPosition === 'username' ? `${value}:`
      : request.basicKeyPosition === 'password' ? `:${value}` : `${username}:${value}`;
    encoded = Buffer.from(basic, 'utf8').toString('base64'); headers.authorization = `Basic ${encoded}`;
  }
  if (request.scheme === 'header') headers[request.headerName.toLowerCase()] = value;
  let url = request.url;
  if (request.scheme === 'query') {
    url = new URL(request.url.href);
    url.searchParams.set(request.queryName, value);
  }
  const forms = secretForms(value, encoded);
  const longest = Math.max(...forms.map(form => Buffer.byteLength(form)));
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, { method: request.method, headers, body: request.body ?? undefined,
      redirect: 'manual', signal: controller.signal });
    // Read past the limit by the longest form of the value, mask, and only then cut: a cut never splits an echo.
    const reader = response.body?.getReader?.();
    const readLimit = RESPONSE_LIMIT + longest;
    const chunks = []; let size = 0; let more = false;
    if (reader) {
      for (;;) {
        const { done, value: chunk } = await reader.read();
        if (done) break;
        size += chunk.length;
        if (size > readLimit) { more = true; chunks.push(chunk.subarray(0, chunk.length - (size - readLimit))); await reader.cancel(); break; }
        chunks.push(chunk);
      }
    }
    const read = maskSecrets(Buffer.concat(chunks.map(chunk => Buffer.from(chunk))).toString('utf8'), forms);
    // The cap is in bytes, as the read is; a multibyte character split at the edge decodes as one replacement mark.
    const maskedBytes = Buffer.from(read.text, 'utf8');
    const truncated = more || maskedBytes.length > RESPONSE_LIMIT;
    const contentType = maskSecrets(response.headers.get('content-type') ?? '', forms);
    let redirectedTo = null;
    const location = response.headers.get('location');
    if (location) { try { redirectedTo = new URL(location, url).origin; } catch { redirectedTo = null; } }
    const redirect = redirectedTo === null ? null : maskSecrets(redirectedTo, forms);
    return { sent: true, status: response.status, ok: response.ok, contentType: contentType.text || null,
      body: truncated ? maskedBytes.subarray(0, RESPONSE_LIMIT).toString('utf8') : read.text, truncated, masked: read.masked || contentType.masked || Boolean(redirect?.masked),
      ...(response.status >= 300 && response.status < 400 ? { redirectNotFollowed: true, redirectOrigin: redirect?.text ?? null } : {}) };
  } catch (error) {
    return { sent: false, timedOut: error?.name === 'AbortError', error: error?.name === 'AbortError' ? 'request_timeout' : 'request_failed' };
  } finally {
    clearTimeout(timer);
  }
}
