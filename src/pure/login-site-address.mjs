// URLSEARCH1112 Part B (owner, 11 Dec 2026: "make these lookups a little bit faster when the agents look passwords up").
// One pasted address, or one bare host, read as a site and compared with the sites a person saved on a login. It reads
// text and compares hosts; it decides no release and no fill.
//
//  - An address is `http://` or `https://` text with no white space, or a bare host: `localhost`, a dotted name whose last
//    label holds a letter, a four-part IP address or a bracketed IPv6 one, each with an optional port and path. Anything
//    else (a word, several words, an email address, `1.2`) is not an address: the caller keeps its word search.
//  - Only the host and the port are kept. User info, path, query and fragment are dropped here and are in no answer.
//  - exact: the same host and port, whatever the scheme, a leading `www.` ignored on both sides.
//  - site: the same registrable site by the broker's own rule (tldts with private suffixes, as brokerSite and the entry
//    lock read it), so `alice.github.io` and `bob.github.io` are two sites and `my.saia.com` is saia.com's.
//  - An IP address, `localhost` and a one-label name have no registrable site: they match exactly, port included.
//  - name: the registrable site's own label (`booking` of booking.com, `saia` of my.saia.com), null where there is no
//    registrable site. The find uses it as its search word when no login is saved for the site.
import { getDomain, getDomainWithoutSuffix } from 'tldts';

const LABEL = String.raw`[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?`;
const BARE_HOST = new RegExp(String.raw`^(?:localhost|(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:${LABEL}\.)+(?=[\p{L}\p{N}-]*\p{L})${LABEL}\.?|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?(?:[/?#].*)?$`, 'iu');
const ABSOLUTE = /^https?:\/\//iu;
export const LOGIN_ADDRESS_MAX = 4096;

/** The site of one address or bare host: { host, port, exact, domain, name, origin, shown }, or null when it has none. */
export function loginSite(value) {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (!text || text.length > LOGIN_ADDRESS_MAX || /\s/u.test(text)) return null;
  const absolute = ABSOLUTE.test(text);
  if (!absolute && !BARE_HOST.test(text)) return null;
  let url;
  try { url = new URL(absolute ? text : `https://${text}`); } catch { return null; }
  if (!['https:', 'http:'].includes(url.protocol) || !url.hostname) return null;
  const host = url.hostname.toLowerCase().replace(/\.$/u, '');
  if (!host) return null;
  const domain = getDomain(host, { allowPrivateDomains: true });
  const name = domain ? host.replace(/^www\./u, '') : host;
  return Object.freeze({ host, port: url.port, exact: `${name}:${url.port}`, domain: domain ?? null,
    name: domain ? getDomainWithoutSuffix(host, { allowPrivateDomains: true }) ?? null : null,
    origin: `${url.protocol}//${host}${url.port ? `:${url.port}` : ''}`, shown: `${host}${url.port ? `:${url.port}` : ''}` });
}

/**
 * How a search text is to be read: null when it is not one address (the caller's word search stands), else { site },
 * where site is null for an address that names no site (malformed): that one matches nothing, and never by its words.
 */
export function loginAddressQuery(words) {
  if (typeof words !== 'string') return null;
  const text = words.trim();
  if (!text || /\s/u.test(text)) return null;
  if (!ABSOLUTE.test(text) && (text.length > LOGIN_ADDRESS_MAX || !BARE_HOST.test(text))) return null;
  return Object.freeze({ site: loginSite(text) });
}

/** The best match of an asked site among a login's saved sites: { rank: 2 exact | 1 same site, site: its origin }, or null. */
export function loginSiteMatch(asked, savedSites) {
  let best = null;
  for (const value of savedSites) {
    const saved = loginSite(value);
    if (saved === null) continue;
    if (saved.exact === asked.exact) return { rank: 2, site: saved.origin };
    if (best === null && saved.domain !== null && saved.domain === asked.domain) best = { rank: 1, site: saved.origin };
  }
  return best;
}
