// EDGE-NAV K4 (ATTACK-EDGE-NAV.md B.3 r4-r7): whether a lost page may be requested again, from the facts its document
// was committed with (the runtime's documentFacts) and nothing else. Every fact must allow it: the address is not lossy
// (savedAddress), the document was a GET's answer, no redirect hop brought it, the address the page shows is the one it
// committed (no replaceState since), its answer was a 2xx HTML document that is neither no-store nor a file, it was not
// reached by brokerAuth, and it was not requested again before. Anything unknown is not requested.
// Builder's stricter choices (named): only an HTML document (text/html, application/xhtml+xml) counts as reloadable, and
// any document of an origin brokerAuth answered this session counts as "reached by brokerAuth".
//   -> { request: true } | { request: false, reason: 'lossy' | 'not_get' | 'requested_again' | 'not_reloadable' }
import { savedAddress } from './saved-address.mjs';

const withoutFragment = url => { try { const parsed = new URL(url); parsed.hash = ''; return parsed.href; } catch { return null; } };
const originOf = url => { try { return new URL(url).origin; } catch { return null; } };

export function requestAgainDecision({ url, facts = null, requestedAgain = false, brokerAuthOrigins = [] } = {}) {
  if (typeof url !== 'string' || !/^https?:\/\//u.test(url)) return { request: false, reason: 'not_reloadable' };
  if (savedAddress(url).lossy) return { request: false, reason: 'lossy' };
  if (facts === null || typeof facts !== 'object' || typeof facts.requestUrl !== 'string') return { request: false, reason: 'not_reloadable' };
  if (savedAddress(facts.requestUrl).lossy || (typeof facts.firstUrl === 'string' && savedAddress(facts.firstUrl).lossy)) {
    return { request: false, reason: 'lossy' };
  }
  if (facts.method !== 'GET') return { request: false, reason: 'not_get' };
  if (requestedAgain === true) return { request: false, reason: 'requested_again' };
  const answer = facts.answer;
  const reloadable = facts.redirected === false
    && withoutFragment(facts.requestUrl) === withoutFragment(url)
    && answer !== null && typeof answer === 'object'
    && Number.isInteger(answer.status) && answer.status >= 200 && answer.status < 300
    && answer.noStore === false && answer.file === false
    && /^(?:text\/html|application\/xhtml\+xml)$/u.test(answer.type ?? '')
    && !brokerAuthOrigins.includes(originOf(facts.requestUrl));
  return reloadable ? { request: true } : { request: false, reason: 'not_reloadable' };
}

// The words a recovery reply carries for each answer (K4: "every re-request site says it in words").
export const REQUESTED_AGAIN_NOTE = 'APC requested the address again to bring the page back: a one-time page or a confirmation may differ from what was shown before';
const NOT_REQUESTED_WHY = Object.freeze({
  lossy: 'its address carried a part APC does not keep (a query, a fragment, a token or a sign-in)',
  not_get: 'it was the answer to a form or another non-GET request',
  requested_again: 'it was already requested again once',
  not_reloadable: 'how it was loaded does not allow it (a redirect, a no-store or one-time answer, a file, a sign-in answered by brokerAuth, an address the page changed, or not known)',
});
export function notRequestedNote(reason, address) {
  return `the page was lost and APC did not request ${address || 'it'} again: ${NOT_REQUESTED_WHY[reason] ?? NOT_REQUESTED_WHY.not_reloadable}; navigate to it to load it again`;
}
