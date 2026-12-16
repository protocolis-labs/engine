import { applyGuardedIdentityInput } from './apc-identity-input.mjs';
import { SIGN_IN_SESSION_RULES, providerButtonRegexSource, oneTapContinueAsRegexSource } from './apc-signin-surface.mjs';
import { widgetFrameAtPointInDocument } from './apc-signin-fields.mjs';
import { classifyConsentText } from './pure/signin-step.mjs';

// Bind and recheck the destination, account and page class. Actual input goes
// through APC's native browser driver, never a page-script fill or click.
export async function applySignInAction(page, surface, { provider, account, username, password, providerOrigins, filledByBroker = false, savedAccountProfile = false }) {
  // GOOGLESIGNIN1212 Gate (5) (P12): basic_consent re-verified in Node with the ONE shared `classifyConsentText`
  // BEFORE delegating the button click to applyGuardedIdentityInput!
  if (surface?.kind === 'basic_consent') {
    let curOrigin = null;
    try { curOrigin = new URL(page.url()).origin; } catch { curOrigin = null; }
    if (!curOrigin || curOrigin !== surface.origin || !providerOrigins.includes(curOrigin)) {
      return { ok: false, reason: 'destination_changed' };
    }
    const snap = await page.evaluate(() => {
      const visible = el => {
        if (!el || el.getClientRects().length === 0 || el.closest('[inert]')) return false;
        for (let at = el; at; at = at.parentElement) {
          const st = getComputedStyle(at);
          if (st.visibility === 'hidden' || st.display === 'none' || st.opacity === '0') return false;
        }
        return true;
      };
      const text = (document.body?.innerText ?? '').normalize('NFKC');
      const listItems = [...document.querySelectorAll('li, [role="listitem"]')].filter(visible)
        .map(el => (el.innerText || '').trim().replace(/\s+/gu, ' ')).filter(Boolean);
      return { text, listItems };
    }).catch(() => null);
    if (!snap || classifyConsentText(snap.text, snap.listItems).kind !== 'basic') {
      return { ok: false, reason: 'requires_user_action' };
    }
  }

  // GOOGLESIGNIN1212 Part 3 + Gate (4) (a reviewer, P07, P09, P11): framed provider button (GSI button / One Tap).
  // Re-binds the EXACT frame document via `frameDocToken` (a replacement document at the same URL has NO token!),
  // re-checks committed origin & URL, re-checks exact `chosenLabel` and (for One Tap) exact `account` match, verifies
  // parent-document `widgetFrameAtPointInDocument` hit test (T5/2.9), runs trial click, then delivers one trusted click!
  if (surface?.kind === 'provider' && surface.inFrame === true) {
    if (typeof page.frames !== 'function' || !surface.frameOrigin || !surface.clickSelector || !surface.frameDocToken) {
      return { ok: false, reason: 'page_changed' };
    }
    let mainOrigin = null;
    try { mainOrigin = new URL(page.url()).origin; } catch { mainOrigin = null; }
    if (mainOrigin !== surface.origin) return { ok: false, reason: 'page_changed' };
    if (!providerOrigins.includes(surface.frameOrigin)) return { ok: false, reason: 'destination_changed' };
    const providerBtnSrc = providerButtonRegexSource(provider);
    const oneTapSrc = oneTapContinueAsRegexSource();
    if (!providerBtnSrc) return { ok: false, reason: 'page_changed' };
    const main = typeof page.mainFrame === 'function' ? page.mainFrame() : null;
    // Match EVERY attached frame at the bound origin & URL, then verify exact `frameDocToken`!
    const candidates = page.frames().filter(f => {
      if (f === main) return false;
      try {
        if (typeof f.isDetached === 'function' && f.isDetached()) return false;
        const u = f.url();
        return new URL(u).origin === surface.frameOrigin && (!surface.frameUrl || u === surface.frameUrl);
      } catch { return false; }
    });
    let targetFrame = null;
    let check = null;
    for (const f of candidates) {
      const read = await f.evaluate(({ selector, providerBtnSrc, oneTapSrc, expectedToken, expectedLabel, isOneTap, account }) => {
        if (document[Symbol.for('apc.signin.frameDocToken')] !== expectedToken) return null;
        const rows = document.querySelectorAll(selector);
        if (rows.length !== 1) return null;
        const el = rows[0];
        if (!el.isConnected || el.disabled || el.getAttribute('aria-disabled') === 'true' || el.closest('[inert]')) return null;
        const rect = el.getBoundingClientRect();
        if (!(rect.width > 0 && rect.height > 0)) return null;
        const visible = node => {
          if (!node || node.getClientRects().length === 0 || node.closest('[inert]')) return false;
          for (let at = node; at; at = at.parentElement) {
            const st = getComputedStyle(at);
            if (st.visibility === 'hidden' || st.display === 'none' || st.opacity === '0') return false;
          }
          return true;
        };
        if (!visible(el)) return null;
        const lbl = (el.getAttribute('aria-label') || el.innerText || (el.matches('input[type="submit"],input[type="button"]') ? el.value : '') || '').trim().replace(/\s+/gu, ' ');
        if (expectedLabel && lbl.slice(0, 120) !== expectedLabel) return null;
        if (isOneTap) {
          if (!new RegExp(oneTapSrc, 'iu').test(lbl)) return null;
          const wanted = typeof account === 'string' ? account.normalize('NFKC').trim().toLowerCase() : '';
          if (!wanted) return null;
          const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
          let out = ''; let n;
          while ((n = walker.nextNode())) out += visible(n.parentElement) ? ` ${n.nodeValue}` : ' ';
          const emails = (`${out} ${el.getAttribute('aria-label') ?? ''}`).match(/[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}/giu) ?? [];
          if (wanted.includes('@')) {
            if (emails.length !== 1 || emails[0].toLowerCase() !== wanted) return null;
          } else {
            // A non-email account name: the part after "Continue as" must BE the name, exactly.
            const after = lbl.replace(/^\s*(?:continue|sign[ -]?in|log[ -]?in)\s+as\s+/iu, '').normalize('NFKC').trim().toLowerCase();
            if (after !== wanted) return null;
          }
        } else if (!new RegExp(providerBtnSrc, 'iu').test(lbl)) {
          return null;
        }
        return { dx: rect.x + rect.width / 2, dy: rect.y + rect.height / 2 };
      }, {
        selector: surface.clickSelector, providerBtnSrc, oneTapSrc,
        expectedToken: surface.frameDocToken, expectedLabel: surface.chosenLabel ?? null,
        isOneTap: surface.isOneTap === true, account,
      }).catch(() => null);
      if (read) { targetFrame = f; check = read; break; }
    }
    if (!targetFrame || !check) return { ok: false, reason: 'page_changed' };
    // T5 / row 2.9 parent-document hit test on the frame element (refuses covered or swapped frames!).
    const frameEl = typeof targetFrame.frameElement === 'function' ? await targetFrame.frameElement().catch(() => null) : null;
    if (!frameEl) return { ok: false, reason: 'page_changed' };
    try {
      const hitOk = await frameEl.evaluate((el, pt) => {
        const fn = new Function('dx', 'dy', `return (${pt.src}).call(this, dx, dy);`);
        return fn.call(el, pt.dx, pt.dy) === true;
      }, { dx: check.dx, dy: check.dy, src: widgetFrameAtPointInDocument.toString() }).catch(() => false);
      if (!hitOk) return { ok: false, reason: 'page_changed' };
    } finally {
      await frameEl.dispose?.().catch(() => {});
    }
    const locator = targetFrame.locator(surface.clickSelector);
    try {
      await locator.click({ trial: true, force: false, timeout: 2_500 });
      // Final staleness check on exact frame document token right before trusted click (P09 / Gate 4)!
      const stillSame = await targetFrame.evaluate(tok => document[Symbol.for('apc.signin.frameDocToken')] === tok, surface.frameDocToken).catch(() => false);
      if (!stillSame || targetFrame.isDetached?.() || targetFrame.url() !== surface.frameUrl) return { ok: false, reason: 'page_changed' };
      await locator.click({ force: false, timeout: 4_000 });
      return { ok: true, trace: ['click'] };
    } catch {
      return { ok: false, reason: 'page_changed' };
    }
  }
  const providerBtnSrc = providerButtonRegexSource(provider);
  return applyGuardedIdentityInput(page, ({ surface: s, provider, account, providerOrigins, savedAccountProfile, sessionRules, providerBtnSrc }) => {
    const inspect = () => {
      const stop = reason => ({ ok: false, reason });
      if (location.origin !== s.origin) return stop('page_changed');
      const humanStep = () => {
        const text = (document.body?.innerText ?? '').normalize('NFKC').slice(0, 12000);
        const hasCredentials = [...document.querySelectorAll('input[type="password"],input[autocomplete="username"],input[type="email"]')].some(visible);
        return /\b(?:consent|permissions?|authorize|grant access|allow access|wants (?:to )?access|would like (?:to )?access|share my email|hide my email|share your (?:email|name))\b/iu.test(text)
        || (providerOrigins.includes(location.origin) && /\/consent(?:\/|$)/iu.test(location.pathname))
        || (providerOrigins.includes(location.origin) && (!hasCredentials || s.kind === 'persist') && (new RegExp(sessionRules.deviceTrust, 'iu').test(text)
          || new RegExp(sessionRules.securityEnrolment, 'iu').test(text)
          || (s.kind === 'persist' && new RegExp(sessionRules.securityContext, 'iu').test(text))))
        || /\b(?:verification code|security code|one.time|two.factor|2.step|authenticator|check your (?:phone|device)|approve.{0,20}(?:request|sign.in)|confirm your identity|number (?:shown|displayed)|tap (?:the number )?\d{1,3}|match.{0,12}number)\b/iu.test(text)
        || /choose how you want to sign in|choose (?:a |your )?(?:verification|sign.in) method|select (?:a |your )?verification (?:method|option)/iu.test(text)
        || (/(?:use your passkey|sign in with (?:a |your )?passkey)/iu.test(text)
          && /try another way|fingerprint|face recognition|screen lock/iu.test(text)
          && ![...document.querySelectorAll('input[type="password"],input[autocomplete="username"],input[type="email"]')].some(visible))
        || [...document.querySelectorAll('input[autocomplete="one-time-code"]')].some(visible);
      };
      if (s.kind !== 'provider' && s.kind !== 'basic_consent' && humanStep()) return stop('requires_user_action');
      if (s.kind !== 'account' && (!s.usernameSelector || s.kind === 'persist') && typeof account === 'string' && account.includes('@')) {
        const emails = (document.body?.innerText ?? '').match(/[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}/giu) ?? [];
        if (emails.length && !emails.some(email => email.toLowerCase() === account.toLowerCase())) return stop('account_mismatch');
      }
      function visible(el) {
        if (!el || !el.isConnected || !el.getClientRects().length || el.disabled || el.readOnly
          || el.getAttribute('aria-disabled') === 'true' || el.closest('[inert]')) return false;
        for (let at = el; at; at = at.parentElement) {
          const style = getComputedStyle(at);
          if (style.visibility === 'hidden' || style.display === 'none' || style.opacity === '0') return false;
        }
        return true;
      }
      const target = selector => {
        if (!selector) return null;
        const rows = document.querySelectorAll(selector);
        return rows.length === 1 && visible(rows[0]) ? rows[0] : null;
      };
      const visibleAccountText = el => {
        const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
        let value = ['INPUT', 'TEXTAREA'].includes(el?.tagName) ? el.value : '', node;
        while ((node = walker.nextNode())) value += visible(node.parentElement) ? `${value ? ' ' : ''}${node.nodeValue}` : ' ';
        return value.normalize('NFKC');
      };
      const exactAccountEmail = el => {
        if (typeof account !== 'string' || !account.includes('@')) return false;
        const wanted = account.normalize('NFKC').trim().toLowerCase();
        const emails = visibleAccountText(el).match(/[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}/giu) ?? [];
        return emails.length === 1 && emails[0].toLowerCase() === wanted;
      };
      const accountControls = () => [...document.querySelectorAll('button,input[type="submit"],input[type="button"],a,[role="button"],[role="link"]')]
        .filter(el => visible(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true');
      const emailRows = () => accountControls().filter(exactAccountEmail);
      const labelRows = () => typeof account === 'string' && account.trim() && !account.includes('@')
        ? accountControls().filter(el => {
          const label = (el.getAttribute('aria-label') || el.innerText || el.value || '').trim().replace(/\s+/gu, ' ');
          return label.toLowerCase() === account.toLowerCase();
        }) : [];
      const accountRows = () => typeof account === 'string' && account.includes('@') ? emailRows() : labelRows();
      const button = s.clickSelector ? target(s.clickSelector) : null;
      if (s.clickSelector && !button) return stop('page_changed');
      const label = button ? (button.getAttribute('aria-label') || button.innerText || button.value || '').trim().replace(/\s+/gu, ' ') : '';
      const controlLabel = el => (el.getAttribute('aria-label') || el.innerText
        || (el.matches('input[type="submit"],input[type="button"]') ? el.value : '') || '').trim().replace(/\s+/gu, ' ');
      const controls = accountControls();
      const affirmative = controls.filter(el => new RegExp(sessionRules.affirmative, 'iu').test(controlLabel(el)));
      const negative = controls.filter(el => /^no$/iu.test(controlLabel(el)));
      const headingText = [...document.querySelectorAll('h1,h2,[role="heading"]')].filter(visible)
        .map(el => el.innerText).join(' ').trim().replace(/\s+/gu, ' ');
      const credentialFields = [...document.querySelectorAll('input')].filter(el => el.getClientRects().length)
        .some(el => !['hidden', 'submit', 'button', 'checkbox', 'radio'].includes(el.type));
      const sessionPrompt = new RegExp(sessionRules.mention, 'iu').test(headingText)
        || (!credentialFields && new RegExp(sessionRules.mention, 'iu').test((document.body?.innerText ?? '').normalize('NFKC')));
      if (s.kind === 'persist') {
        // Invisible/disabled fields still participate in form submission.
        const sessionCheckbox = el => {
          if (!el.matches('input[type="checkbox"],[role="checkbox"]')) return false;
          const labelledBy = (el.getAttribute('aria-labelledby') ?? '').split(/\s+/u)
            .map(id => document.getElementById(id)?.textContent ?? '').join(' ');
          const name = (el.getAttribute('aria-label') || labelledBy.trim()
            || [...(el.labels ?? [])].map(row => row.innerText).join(' ') || el.innerText || '')
            .normalize('NFKC').trim().replace(/\s+/gu, ' ');
          return !el.checked && [null, 'false'].includes(el.getAttribute('aria-checked'))
            && new RegExp(sessionRules.checkbox, 'iu').test(name);
        };
        const formFields = [...document.querySelectorAll('input,textarea,select,[role="checkbox"]')]
          .filter(el => !el.matches('input[type="hidden"]') && el !== affirmative[0] && el !== negative[0] && !sessionCheckbox(el));
        const preferences = [...document.querySelectorAll('input,[role="checkbox"]')].filter(sessionCheckbox);
        const checked = [...document.querySelectorAll('input,[aria-checked]')]
          .some(el => el.checked || ![null, 'false'].includes(el.getAttribute('aria-checked')));
        // Only named legal links and a non-submitting troubleshooting disclosure
        // are ancillary controls. They are never clicked or treated as prompt copy.
        const ancillary = el => {
          const name = controlLabel(el).normalize('NFKC');
          const link = el.matches('a,[role="link"]');
          const disclosure = new RegExp(sessionRules.troubleshooting, 'iu').test(name)
            && (link || el.matches('button[type="button"],[role="button"]'))
            && !el.matches('input,button:not([type="button"])');
          return (link && new RegExp(sessionRules.legalLink, 'iu').test(name)) || disclosure;
        };
        const pageControls = [...document.querySelectorAll('button,a,input[type="submit"],input[type="button"],[role="button"],[role="link"],summary,[contenteditable]:not([contenteditable="false"]),[tabindex],[role]:not([role="heading"],[role="img"],[role="banner"],[role="contentinfo"],[role="main"],[role="region"],[role="group"],[role="presentation"],[role="none"])')];
        const otherControls = pageControls.some(el => el !== affirmative[0] && el !== negative[0]
          && !sessionCheckbox(el) && !ancillary(el));
        const images = [...document.querySelectorAll('img,[role="img"]')];
        const unknownImage = images.some(el => !new RegExp(sessionRules.image, 'iu')
          .test((el.getAttribute('aria-label') || el.getAttribute('alt') || '').normalize('NFKC').trim()));
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        const fragments = [], ancillaryCopy = []; let node;
        while ((node = walker.nextNode())) {
          if (node.parentElement.closest('script,style,noscript')) continue;
          fragments.push(node.nodeValue);
          const control = node.parentElement.closest('a,button,[role="link"],[role="button"]');
          ancillaryCopy.push(Boolean(control && ancillary(control)));
        }
        const allText = fragments.join(' ').normalize('NFKC');
        const targets = [...document.querySelectorAll('[href],[action],[formaction],[aria-label],[aria-description],[title],[alt]')]
          .flatMap(el => ['href', 'action', 'formaction', 'aria-label', 'aria-description', 'title', 'alt'].map(name => el.getAttribute(name) ?? '')).join(' ');
        const authorization = [sessionRules.authorization, sessionRules.deviceTrust, sessionRules.securityEnrolment]
          .some(rule => new RegExp(rule, 'iu').test(`${allText} ${targets}`));
        const knownCopy = (value, ancillaryText = false) => {
          const words = value.normalize('NFKC').trim().replace(/\s+/gu, ' ');
          return !words || words.toLowerCase() === String(account ?? '').trim().toLowerCase()
            || new RegExp(sessionRules.question, 'iu').test(words)
            || new RegExp(sessionRules.affirmative, 'iu').test(words) || /^no$/iu.test(words)
            || new RegExp(sessionRules.checkbox, 'iu').test(words)
            || new RegExp(sessionRules.copy, 'iu').test(words)
            || (ancillaryText && (new RegExp(sessionRules.legalLink, 'iu').test(words)
              || new RegExp(sessionRules.troubleshooting, 'iu').test(words) || /^(?:\.\.\.|…)$/u.test(words)));
        };
        const onlySessionCopy = fragments.every((value, index) => knownCopy(value, ancillaryCopy[index]))
          && [...document.querySelectorAll('[aria-label],[aria-description],[title],[alt]')].every(el =>
            ['aria-label', 'aria-description', 'title', 'alt'].every(attribute => {
              const value = el.getAttribute(attribute) ?? '';
              return knownCopy(value, ancillary(el)) || (el.matches('img,[role="img"]')
                && new RegExp(sessionRules.image, 'iu').test(value.normalize('NFKC').trim()));
            }));
        if (savedAccountProfile !== true || !new RegExp(sessionRules.question, 'iu').test(headingText)
          || !button || affirmative.length !== 1 || affirmative[0] !== button || negative.length !== 1
          || formFields.length || preferences.length > 1 || checked || authorization || !onlySessionCopy || otherControls || unknownImage) return stop('requires_user_action');
      } else if (s.kind !== 'provider' && s.kind !== 'basic_consent' && (sessionPrompt || (affirmative.length && negative.length)
        || (providerOrigins.includes(location.origin) && !credentialFields
          && controls.some(el => new RegExp(sessionRules.decline, 'iu').test(controlLabel(el)))
          && controls.some(el => /^(?:next|continue|yes|sign in|log in|login)$/iu.test(controlLabel(el)))))) return stop('requires_user_action');
      if (button) {
        const rows = s.kind === 'account' ? accountRows() : null;
        const providerBtnRe = providerBtnSrc ? new RegExp(providerBtnSrc, 'iu') : null;
        const valid = s.kind === 'provider'
          ? Boolean(providerBtnRe?.test(label) && (!s.chosenLabel || label.slice(0, 120) === s.chosenLabel))
          : s.kind === 'account' ? rows.length === 1 && rows[0] === button
            : s.kind === 'basic_consent' ? /^(?:continue|allow|accept|confirm|yes,?\s*continue)$/iu.test(label)
            : s.kind === 'persist' ? new RegExp(sessionRules.affirmative, 'iu').test(label)
            : /^(?:next|continue|sign in|log in|login)$/iu.test(label);
        if (!valid) return stop('page_changed');
      }
      const fields = {};
      if (s.kind === 'credentials') {
        if (!providerOrigins.includes(location.origin)) return stop('destination_changed');
        for (const [selector, type] of [[s.usernameSelector, 'username'], [s.passwordSelector, 'password']]) {
          if (!selector) continue;
          const el = target(selector);
          if (!el || el.tagName !== 'INPUT' || (type === 'password' && el.type !== 'password')
            || el.autocomplete === 'new-password') return stop('page_changed');
          fields[type] = el;
        }
      } else if (!['provider', 'account', 'continue', 'persist', 'basic_consent'].includes(s.kind)) return stop('unknown_page');
      if (s.kind !== 'provider' && !providerOrigins.includes(location.origin)) return stop('destination_changed');
      return { ok: true, fields, button };
    };
    const initial = inspect();
    if (!initial.ok) return initial;
    return { ...initial, check: () => {
      const current = inspect();
      if (!current.ok) return current;
      if (current.button !== initial.button || Object.keys(initial.fields)
        .some(name => current.fields[name] !== initial.fields[name])) return { ok: false, reason: 'page_changed' };
      return { ok: true };
    } };
  }, { surface, provider, account, providerOrigins, savedAccountProfile, sessionRules: SIGN_IN_SESSION_RULES, providerBtnSrc },
  { username, password }, { skipFilled: filledByBroker });
}
