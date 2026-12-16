// EDGE-NAV K1b (ATTACK-EDGE-NAV.md A.9 rules 1-5 and 7): whether one HTTP auth challenge may be answered from a vault
// entry (`brokerAuth`), decided from the owner's facts only: the challenge as the browser's protocol reported it, the
// entry's saved origin, whether a person can be asked (a relay is running). Never the model reviewer, never page text.
//   { answer: true }             the owner answers from the vault with no person (tier one)
//   { answer: 'person', words }  only a person at the relay may let it; `words` are what that person is shown
//   { answer: false, code }      refused, nothing sent (a closed code, src/pure/failure-codes.json)
// The transfer mode (`off`, `sobriety`, `approval`) lifts nothing here: a model reviewer never clears a person's case
// (rule 7), and mode `off` never lifts rules 1-3.
// Site binding (the owner's broker.siteBinding; 2 Dec ruling 6 with a reviewer's four pins): ON (the default here) is rule 2
// as written. OFF lifts rule 2's agent-origin part, as a fill's release does with binding off (the entry's exact saved
// origin still holds, as the freeze rows hold it); and the password answers only the address this op itself names
// (target pinning): the challenge's origin and the request's origin both equal the origin of the op's own address
// (`navigateUrl`), exactly, with zero hops (`hops`:
// how many of the op's main-frame document requests came before this one; a redirect, an http->https upgrade or a later
// document of the same op is a hop). Rule 3 is not a binding rule and holds either way.

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const SCHEMES = new Set(['basic', 'digest']);

// (The URL parser folds case and punycode and drops a default port; it folds no `www.` and no trailing dot.)
const originOf = value => {
  try {
    const url = new URL(String(value ?? ''));
    return ['http:', 'https:'].includes(url.protocol) ? url.origin : null;
  } catch { return null; }
};

export function httpAuthDecision({ source, frame, resourceType, duringOp, scheme, challengeOrigin, requestUrl, entry,
  relay = false, siteBinding = true, navigateUrl, hops } = {}) {
  // Rule 1: a server's challenge for the working page's own document, while the op that asked for it runs.
  if (source !== 'Server' || frame !== 'main' || resourceType !== 'Document' || duringOp !== true) return { answer: false, code: 'http_auth_not_page' };
  // Rule 5: Basic and Digest only.
  if (!SCHEMES.has(String(scheme ?? '').toLowerCase())) return { answer: false, code: 'http_auth_scheme' };
  const challenged = originOf(challengeOrigin);
  const reasons = [];
  if (siteBinding === false) {
    // Binding OFF (target pinning): the address this op names, its origin exactly, and its own first request; and, as
    // the freeze rows hold it (stricter than "no gate on the saved origin"), the entry's saved origin exactly too. (A caller
    // with no op, such as a check of the rule alone, names no address: the entry's saved origin is the target then.)
    const saved = originOf(entry?.origin);
    const target = navigateUrl !== undefined ? originOf(navigateUrl) : saved;
    if (challenged === null || target === null || challenged !== originOf(requestUrl) || challenged !== target || challenged !== saved) {
      return { answer: false, code: 'http_auth_origin' };
    }
    if (navigateUrl !== undefined && hops !== 0) return { answer: false, code: 'http_auth_redirected' };
  } else {
    // Rule 2: the challenge's origin is the request's own and the entry's, exactly.
    const saved = originOf(entry?.origin);
    if (challenged === null || saved === null || challenged !== originOf(requestUrl) || challenged !== saved) {
      return { answer: false, code: 'http_auth_origin' };
    }
    // Rule 2: an origin the agent set needs a person, unless a person adopted this very origin at the relay.
    if (entry.agentOrigin === true && originOf(entry.adoptedOrigin) !== saved) reasons.push(`the saved site ${saved} was set by an agent, not by a person`);
  }
  const saved = challenged;
  // Rule 3: https, or http on this machine's own loopback; anything else is sent unencrypted and is a person's call every time.
  const { protocol, hostname } = new URL(saved);
  if (protocol !== 'https:' && !(protocol === 'http:' && LOOPBACK_HOSTS.has(hostname))) {
    reasons.push(`this sends the password unencrypted to ${saved}`);
  }
  if (reasons.length === 0) return { answer: true };
  if (relay !== true) return { answer: false, code: 'broker_relay_required' };
  return { answer: 'person', words: `${saved}: the site asks for a sign-in box (HTTP auth); ${reasons.join('; ')}` };
}
