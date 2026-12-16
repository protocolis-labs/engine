// HOSTEDSWITCH (HOSTED-SWITCH-BUILD-BRIEF.md §4.3, 10.7; a reviewer's ruling of 1 Dec, listed move a): which pages are a
// provider's own consent or device-code page, and what an op may do on one. The pages are DATA in one file
// (hosted-listed-pages.json, beside this module), read here only, and only on the first question: a process that never
// asks (every process on a person's own machine) never reads it. Pure otherwise: no page, no browser, no clock.
import { readFileSync } from 'node:fs';

let rows = null;
function listed() {
  if (rows !== null) return rows;
  const data = JSON.parse(readFileSync(new URL('./hosted-listed-pages.json', import.meta.url), 'utf8'));
  rows = Object.freeze(data.pages.map(row => Object.freeze({ provider: row.provider, kind: row.kind, host: row.host.toLowerCase(),
    segments: Object.freeze(segmentsOf(row.path)) })));
  return rows;
}
// A path as its segments, each percent-decoded and lower-cased: "/Login/%64evice/" is "/login/device".
function segmentsOf(pathname) {
  return `${pathname}`.split('/').filter(Boolean).map(part => { try { return decodeURIComponent(part).toLowerCase(); } catch { return part.toLowerCase(); } });
}

/** The listed page `url` is, as {provider, kind: 'consent'|'device'}, or null. A query, a fragment, a trailing slash, a
 *  capitalised host or path, a default port or http in place of https is the same page; a look-alike host is not. */
export function listedPage(url) {
  let u;
  try { u = new URL(url); } catch { return null; }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  const host = u.hostname.toLowerCase().replace(/\.$/u, '');
  const segments = segmentsOf(u.pathname);
  const row = listed().find(item => item.host === host && item.segments.length <= segments.length
    && item.segments.every((part, i) => part === '*' || part === segments[i]));
  return row ? Object.freeze({ provider: row.provider, kind: row.kind }) : null;
}

// The closed list of pure reads allowed on a listed page (10.7). Each is an op the engine already calls read-only, and
// none of them steps into another op that acts.
export const LISTED_PAGE_READS = Object.freeze(['describe', 'read', 'find', 'extract', 'scan', 'document', 'waitFor', 'settle',
  'status', 'hello', 'ping', 'help']);
// Leaving a listed page (a reviewer 1 Dec, listed move a; M1 of the verify): `back`, in both its forms ({"op":"back"}, and a
// navigate to "back", which ingress makes the same step), or a `navigate` to an http or https address that is not listed.
// Every other kind of address (javascript:, data:, blob:, about:, file: ...) is refused there: it is not a way out, and a
// javascript: one would be script on the page.
export const LISTED_PAGE_LEAVES = Object.freeze(['back', 'navigate']);
const LEAVING_PROTOCOLS = Object.freeze(['http:', 'https:']);

/** Whether `op` may run while the page it acts on is `pageUrl`; `targetUrl` is where a navigate goes; `command` is the op's
 *  own command (so both forms of Back are judged alike). A page that is not listed is not judged by this rule. On a listed
 *  page: the reads, Back, and a `navigate` to an http(s) address that is not listed. */
export function listedPageAllows(op, pageUrl, targetUrl = undefined, command = undefined) {
  if (listedPage(pageUrl) === null) return true;
  if (LISTED_PAGE_READS.includes(op)) return true;
  if (op === 'back') return true;
  // m6 of the verify: closing a pop-up that shows a listed page is leaving it (the routing seat's word, 1 Dec).
  if (op === 'closePopup') return true;
  if (op === 'navigate') {
    // Back, in the navigate spellings the parser also takes: {"op":"navigate","back":true} and "url":"back".
    if (targetUrl === 'back' || command?.back === true || command?.url === 'back') return true;
    if (typeof targetUrl !== 'string') return false;
    let target;
    try { target = new URL(targetUrl); } catch { return false; }
    return LEAVING_PROTOCOLS.includes(target.protocol) && listedPage(targetUrl) === null;
  }
  return false;
}
