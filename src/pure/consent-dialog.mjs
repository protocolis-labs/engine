// CONSENTFIX1112 (11 Dec 2026; a reviewer's CANNOTs on 9c496f98a and 7bfb32768, a reviewer's rule at 17:35Z): whether
// a button may answer a cookie banner. Decided in the page, never from a word that merely stands somewhere in a dialog.
//   - A dialog or consent container about terms, an agreement or conditions, signing up or subscribing, age, a purchase or
//     a payment: no generic button in it is pressed, even when it also speaks of cookies; only a button whose own words
//     name cookies or tracking may be (a reviewer's CANNOT on 9244e787a: "Terms of Service and Cookie Policy").
//   - A generic button (Accept, Accept all, Agree, OK, Continue, Got it, I understand) counts only inside a container or
//     dialog IDENTIFIED as consent: a known consent tool or pattern in its own id/class/name (cookie, consent, OneTrust,
//     Cookiebot, Didomi, Quantcast, TrustArc, Usercentrics, GDPR, CMP), or a heading (else its first block of text, links
//     and footer left out) about cookies or tracking.
//   - Without that, only a button whose OWN words name cookies or tracking counts (Accept cookies, Allow all cookies).
// Self-contained (no outer names): it runs in the page, as the driver's evaluate sends it, on the session lane
// (browser-kernel-playwright-runtime.mjs dismissConsentBanner) and the account lane (apc-identity-kernel.mjs).
export function consentButtonInPage(element) {
  const PATTERN = /cookie|consent|onetrust|optanon|cookiebot|cybot|didomi|quantcast|qc-cmp|truste|trustarc|usercentrics|gdpr|\bcmp\d*\b/iu;
  const TOPIC = /\b(?:cookies?|tracking|tracker)\b|\bconsent\b|\bgdpr\b|\bprivacy (?:settings|preferences|choices|cent(?:er|re))\b/iu;
  const NEVER = /\b(?:terms|agreements?|conditions|eula|sign[ -]?up|create (?:an |your )?account|register|registration|age|years? old|purchase|checkout|order|payment|subscri(?:be|ption))\b/iu;
  const BUTTON_NAMES_COOKIES = /\b(?:cookies?|tracking)\b/iu;
  const words = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const textWithoutLinks = node => {
    if (!node) return '';
    const copy = node.cloneNode(true);
    for (const drop of copy.querySelectorAll('a[href], footer, small, button, [role="button"]')) drop.remove();
    return words(copy.textContent);
  };
  const ownSignal = node => `${node.id ?? ''} ${node.getAttribute('class') ?? ''} ${node.getAttribute('aria-label') ?? ''}`;
  const labelledBy = node => (node.getAttribute('aria-labelledby') ?? '').split(/\s+/u).filter(Boolean)
    .map(id => document.getElementById(id)?.textContent ?? '').join(' ');
  const topicOf = node => {
    const heading = node.querySelector('h1, h2, h3, h4, [role="heading"]');
    const block = heading ?? [...node.querySelectorAll('p, div, span')].find(child => textWithoutLinks(child).length > 0) ?? null;
    return words(`${node.getAttribute('aria-label') ?? ''} ${labelledBy(node)} ${block ? textWithoutLinks(block) : ''}`);
  };
  const buttonWords = words(element.matches('input') ? element.value : (element.textContent || element.getAttribute('aria-label')));
  const namesCookies = BUTTON_NAMES_COOKIES.test(buttonWords);
  const isDialog = node => node.matches('[role~="dialog"], [role~="alertdialog"], dialog');
  // Every container that identifies itself as consent, and every dialog, from the button up to the page (a reviewer's
  // CANNOT on de0e7546e: an inner consent marker inside an outer terms container must not hide the outer one).
  const scopes = [];
  for (let node = element.parentElement; node && node !== document.body; node = node.parentElement) {
    if (isDialog(node) || PATTERN.test(ownSignal(node))) scopes.push(node);
  }
  // The deny topics win over any consent signal, at any level: only a button naming cookies may be pressed there.
  if (scopes.some(node => NEVER.test(topicOf(node)))) return namesCookies;
  if (scopes.some(node => PATTERN.test(ownSignal(node)))) return true;
  if (scopes.some(node => isDialog(node) && TOPIC.test(topicOf(node)))) return true;
  return namesCookies;
}

// The words a consent button may carry (the session lane's list, with the cookie-naming forms).
export const CONSENT_ACCEPT_LABEL = /^(?:accept( all)?( cookies)?|allow( all)?( cookies)?|accept all cookies|allow all cookies|agree|i agree|got it|ok(?:ay)?|continue|i understand)$/iu;

// The containers whose buttons are offered to the guard: the generic consent patterns and the known consent tools by their
// own ids and classes (OneTrust, Cookiebot, Didomi, Quantcast, TrustArc, Usercentrics), each to take ` button` itself.
export const CONSENT_CONTAINER_SELECTORS = Object.freeze(['[class*="cookie" i]', '[class*="consent" i]', '[id*="cookie" i]',
  '[id*="onetrust" i]', '[class*="gdpr" i]', '#onetrust-banner-sdk', '#CybotCookiebotDialog', '#didomi-notice', '.didomi-popup',
  '.qc-cmp2-container', '#truste-consent-track', '#usercentrics-root']);
