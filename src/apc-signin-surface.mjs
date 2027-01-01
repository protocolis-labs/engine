import { classifyConsentText } from './pure/signin-step.mjs';
// Inspect routine sign-in controls. This private kernel helper returns only
// coarse states and exact selectors: never input values or page text.
// Shared with the independent action validator: accepting session persistence
// must never imply permission to trust a device or enrol a security factor.
export const SIGN_IN_SESSION_RULES = Object.freeze({
  deviceTrust: String.raw`\b(?:remember\s+(?:me|(?:(?:this|the)\s+)?(?:device|browser|computer|pc|mac|laptop|phone))|trust\s+(?:(?:this|the)\s+)?(?:device|browser|computer|pc|mac|laptop|phone)|(?:do not|don['’]?t)\s+(?:ask|prompt)(?:\s+me)?(?:\s+\w+){0,6}\s+again|won['’]?t\s+ask|skip.{0,40}(?:verification|two[ -]?step|2[ -]?step|mfa)|\d+\s+days)\b`,
  securityEnrolment: String.raw`(?:set[\s-]*up|create|add|register|enrol(?:l)?|enable|save|turn on).{0,45}(?:passkey|authenticator|security key|phone|authentication method)|(?:passkey|authenticator|security key|phone).{0,45}(?:set[\s-]*up|registration|enrol(?:l)?ment)|keep your account secure|more information required|help us protect your account|\b(?:face|fingerprint|pin|screen lock|windows hello|sign in faster|passwordless|biometrics?)\b`,
  securityContext: String.raw`\b(?:passkeys?|security keys?|authenticators?|phone|biometrics?|(?:authentication|verification|security) (?:factors?|methods?))\b`,
  question: String.raw`^(?:stay signed in|keep me signed in)\s*\??$`,
  mention: String.raw`\b(?:stay signed in|keep me signed in)\b`,
  affirmative: String.raw`^(?:yes|stay signed in|keep me signed in)$`,
  checkbox: String.raw`^don['’]t show this again$`,
  legalLink: String.raw`^(?:terms of use|privacy & cookies)$`,
  troubleshooting: String.raw`^click here for troubleshooting information$`,
  image: String.raw`^(?:organization background image|microsoft)$`,
  decline: String.raw`^(?:not now|skip(?: for now)?|maybe later|ask later|cancel|remind me later)$`,
  authorization: String.raw`\b(?:consent|permissions?|authoriz(?:e|ation)|grants?|allow access|wants (?:to )?access|would like (?:to )?access|share my email|hide my email|share your (?:email|name)|let.{0,60}(?:read|write|access|manage|delete|send))\b`,
  copy: String.raw`^(?:do this to reduce the number of times you are asked to sign in[.]?|keep your session open[.]?)$`,
});

// GOOGLESIGNIN1212 Part 3 (T2, a reviewer, P07, P08, P12): shared multilingual provider-button matcher (aligned with
// src/pure/sign-in-accounts.mjs) used by both surface inspection and the independent action validator.
export function providerButtonRegexSource(provider) {
  const names = { google: 'google(?:\\s+workspace)?', microsoft: 'microsoft', github: 'github', apple: 'apple' };
  const name = names[String(provider ?? '').toLowerCase()];
  if (!name) return null;
  const acct = '(?:personal|work(?:\\s+or\\s+school)?|school)';
  // A mark or an arrow beside the words ("Sign in with Microsoft →", an icon) is no part of the name: anything but letters
  // and digits may stand before and after it. A further word ("... Microsoft Teams") still is another button.
  const edge = '[^\\p{L}\\p{N}]*';
  return `^${edge}(?:(?:sign[ -]?in|log[ -]?in|login|continue)\\s+with|se connecter avec|continuer avec|iniciar sesi[oó]n con|continuar con|acceder con|anmelden mit|einloggen mit|weiter mit|entrar com|continuar com|acessar com)\\s+(?:(?:your|an?)\\s+)?(?:${acct}\\s+)?${name}(?:\\s+(?:${acct}\\s+)?account)?${edge}$`
    + `|^${edge}(?:${name}(?:で|として)?(?:ログイン|サインイン|続行)|使用\\s*${name}\\s*(?:登录|登入|继续))${edge}$`;
}

// Inside a provider-origin iframe (e.g. accounts.google.com/gsi/button or One Tap), generic brand buttons say
// "Continue with Google" etc., whereas personalised One Tap buttons say "Continue as <Name/Email>".
export function oneTapContinueAsRegexSource() {
  return '^(?:continue|sign[ -]?in|log[ -]?in)\\s+as\\s+(.{1,120})$';
}

export async function inspectSignInSurface(page, { provider, account, providerOrigins = [], savedAccountProfile = false, relyingOrigin = null } = {}) {
  const providerBtnSrc = providerButtonRegexSource(provider);
  const oneTapSrc = oneTapContinueAsRegexSource();
  // Inspect main document first.
  const mainResult = await page.evaluate(({ provider, account, providerOrigins, savedAccountProfile, sessionRules, providerBtnSrc }) => {
    const origin = location.origin;
    const answer = (kind, fields = {}) => ({ origin, kind, ...fields });
    const visible = el => {
      if (!el || el.getClientRects().length === 0 || el.closest('[inert]')) return false;
      for (let at = el; at; at = at.parentElement) {
        const style = getComputedStyle(at);
        if (style.visibility === 'hidden' || style.display === 'none' || style.opacity === '0') return false;
      }
      return true;
    };
    const text = (document.body?.innerText ?? '').normalize('NFKC').slice(0, 12000);
    const headings = [...document.querySelectorAll('h1,h2,[role="heading"]')].filter(visible).map(el => el.innerText).join(' ');
    const onProvider = providerOrigins.includes(origin);
    const label = el => (el.getAttribute('aria-label') || el.innerText || (el.matches('input[type="submit"],input[type="button"]') ? el.value : '') || '').trim().replace(/\s+/gu, ' ');
    const controls = [...document.querySelectorAll('button,input[type="submit"],input[type="button"],a,[role="button"],[role="link"]')]
      .filter(el => visible(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true');
    const selector = el => {
      if (!el) return null;
      const unique = value => document.querySelectorAll(value).length === 1;
      if (el.id && unique(`#${CSS.escape(el.id)}`)) return `#${CSS.escape(el.id)}`;
      const parts = [];
      for (let at = el; at && at.nodeType === 1; at = at.parentElement) {
        const tag = at.tagName.toLowerCase();
        const siblings = at.parentElement ? [...at.parentElement.children].filter(row => row.tagName === at.tagName) : [at];
        parts.unshift(`${tag}:nth-of-type(${siblings.indexOf(at) + 1})`);
        const candidate = parts.join(' > ');
        if (unique(candidate)) return candidate.length <= 1024 ? candidate : null;
      }
      return null;
    };
    const oneClick = (kind, rows, extra = {}) => {
      const clickSelector = rows.length === 1 ? selector(rows[0]) : null;
      return clickSelector ? answer(kind, { clickSelector, ...extra }) : answer('unknown');
    };

    // GOOGLESIGNIN1212 T2 (P08) + Gate (6) (P10): on a relying site, check for visible provider buttons FIRST before
    // any registration heading, new-password box, or permissions/verification marketing copy can reject the page!
    if (!onProvider) {
      if (providerBtnSrc) {
        const btnRe = new RegExp(providerBtnSrc, 'iu');
        const matches = controls.filter(el => btnRe.test(label(el)));
        if (matches.length >= 1) {
          const chosen = matches[0];
          const clickSelector = selector(chosen);
          if (clickSelector) return answer('provider', { clickSelector, chosenLabel: label(chosen).slice(0, 120), duplicateCount: matches.length });
        }
      }
      const hasCodeInput = [...document.querySelectorAll('input[autocomplete="one-time-code"],input[name*="code" i],input[name*="otp" i],input[id*="code" i],input[id*="otp" i],input[inputmode="numeric"][maxlength]')].some(el => visible(el) && !el.disabled && !el.readOnly && !['hidden', 'checkbox', 'radio', 'submit', 'button'].includes(el.type));
      const siteChallenge = hasCodeInput
        || /enter.{0,35}(?:digits|numbers?).{0,35}authenticator|enter.{0,35}(?:verification|security|one.time|authentication)?\s*code\b|\b(?:verification code|security code|one.time|check your (?:phone|device)|approve.{0,20}(?:request|sign.in)|confirm your identity|tap yes|match.{0,12}number|tap (?:the number )?\d{1,3})\b/iu.test(text);
      if (siteChallenge) return answer('unknown', { reason: 'site_second_step', hasCodeInput });
      // A sign-in METHOD chooser ("Choose how you want to sign in": authenticator app, text message, passkey...): its own
      // named step. Nothing was sent to the person yet, so it is never a prompt to approve and never a missing button.
      if (/choose how (?:you want|to) (?:sign|log) in|choose (?:a |your )?(?:verification|sign.in) method|select (?:a |your )?verification (?:method|option)/iu.test(text)) {
        return answer('unknown', { reason: 'sign_in_method', hasCodeInput: false });
      }
      const hasSignInSurface = [...document.querySelectorAll('input[type="password"],input[type="email"],input[autocomplete="username"],form')].some(visible)
        || /\b(?:sign[ -]?in|log[ -]?in)\b/iu.test(headings)
        || controls.some(el => /\b(?:sign[ -]?in|log[ -]?in)\b/iu.test(label(el)));
      return answer('unknown', { reason: hasSignInSurface ? 'provider_button_not_found' : 'entry_not_recoverable',
        signInSurfaceAbsent: !hasSignInSurface });
    }

    // Provider-origin refusals (Gate 7 / T11): ONLY specific messages earn specific labels; generic "Couldn't sign you
    // in" stays `blocked` (never mislabelled `browser_refused` unless the insecure-browser message is present!).
    if (/wrong password|incorrect password|invalid password|not the right password|the password you entered is incorrect|invalid credentials/iu.test(text)) {
      return answer('blocked', { reason: 'password_rejected' });
    }
    if (/account (?:is |has been )?(?:temporarily )?(?:locked|disabled|suspended)|too many (?:attempts|failed|tries)|unusual activity|sign.in (?:was |has been )?blocked/iu.test(text)) {
      return answer('blocked', { reason: 'locked' });
    }
    if (/this browser or app may not be secure|browser (?:is |may be )?not secure|doesn'?t meet (?:the )?security (?:requirements|standards)|not (?:a )?secure browser|use a (?:different|supported) browser|unsupported browser/iu.test(text)) {
      return answer('blocked', { reason: 'browser_refused' });
    }
    if (/couldn.t sign you in/iu.test(text)) {
      return answer('blocked');
    }
    // Provider-origin consent (Gate 5 / P12): return text + structured list items + single affirmative button selector
    // so the ONE shared `classifyConsentText` in Node decides `basic_consent` vs `consent` (extra / unreadable)!
    if (/\b(?:consent|permissions?|authorize|grant access|allow access|wants (?:to )?access|would like (?:to )?access|share my email|hide my email|share your (?:email|name))\b|sign in to .{2,80}? with (?:google|microsoft|github)|by continuing,?\s+(?:google|microsoft|github) will share/iu.test(text)
      || /\/consent(?:\/|$)/iu.test(location.pathname)) {
      const listItems = [...document.querySelectorAll('li, [role="listitem"]')].filter(visible)
        .map(el => (el.innerText || '').trim().replace(/\s+/gu, ' ')).filter(Boolean);
      const allowButtons = controls.filter(el => /^(?:continue|allow|accept|confirm|yes,?\s*continue)$/iu.test(label(el)));
      const allowSelector = allowButtons.length === 1 ? selector(allowButtons[0]) : null;
      return answer('consent', { _consentText: (document.body?.innerText ?? '').normalize('NFKC'), _consentListItems: listItems, _allowSelector: allowSelector });
    }
    const factorChoice = /choose how you want to sign in|choose (?:a |your )?(?:verification|sign.in) method|select (?:a |your )?verification (?:method|option)/iu.test(text);
    const passkeyPrompt = /(?:use your passkey|sign in with (?:a |your )?passkey)/iu.test(text)
      && /try another way|fingerprint|face recognition|screen lock/iu.test(text)
      && ![...document.querySelectorAll('button,a,[role="button"],input[type="submit"]')].some(el => visible(el)
        && new RegExp(sessionRules.decline, 'iu').test((el.getAttribute('aria-label') || el.innerText || el.value || '').trim()))
      && ![...document.querySelectorAll('input[type="password"],input[autocomplete="username"],input[type="email"]')].some(visible);
    if (factorChoice || passkeyPrompt) return answer('challenge');
    if (/enter.{0,35}(?:digits|numbers?).{0,35}authenticator|enter.{0,35}(?:verification|security|one.time|authentication)?\s*code\b|\b(?:verification code|security code|one.time|check your (?:phone|device)|approve.{0,20}(?:request|sign.in)|confirm your identity|tap yes|match.{0,12}number|number (?:shown|displayed)|select (?:the )?matching number|tap (?:the number )?\d{1,3})\b/iu.test(text)
      || [...document.querySelectorAll('input[autocomplete="one-time-code"]')].some(visible)
      || (/\b(?:two.factor|2.step|authenticator)\b/iu.test(headings)
        && !new RegExp(sessionRules.securityEnrolment, 'iu').test(headings))) return answer('challenge');
    const registration = /create (?:an? |your )?account|sign up|register|reset (?:your )?password|new password/iu.test(headings)
      || [...document.querySelectorAll('input[autocomplete="new-password"]')].some(visible);

    const accountText = el => {
      const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
      let value = ['INPUT', 'TEXTAREA'].includes(el?.tagName) ? el.value : '', node;
      while ((node = walker.nextNode())) {
        // `aria-label` can intentionally replace a row's accessible name.
        // The account selector must instead see the visible email descendants.
        value += visible(node.parentElement) ? `${value ? ' ' : ''}${node.nodeValue}` : ' ';
      }
      return value.normalize('NFKC');
    };
    const exactEmail = (el, account) => {
      const wanted = account.normalize('NFKC').trim().toLowerCase();
      const emails = accountText(el).match(/[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}/giu) ?? [];
      return emails.length === 1 && emails[0].toLowerCase() === wanted;
    };
    const emailRows = account => typeof account === 'string' && account.includes('@')
      ? controls.filter(el => exactEmail(el, account)) : [];
    const labelRows = account => typeof account === 'string' && account.trim() && !account.includes('@')
      ? controls.filter(el => label(el).toLowerCase() === account.toLowerCase()) : [];
    const accountRows = account => typeof account === 'string' && account.includes('@') ? emailRows(account) : labelRows(account);

    const affirmative = controls.filter(el => new RegExp(sessionRules.affirmative, 'iu').test(label(el)));
    const negative = controls.filter(el => /^no$/iu.test(label(el)));
    const credentialFields = [...document.querySelectorAll('input')].filter(visible)
      .some(el => !['hidden', 'submit', 'button', 'checkbox', 'radio'].includes(el.type));
    // A credential form's unchecked "Keep me signed in" checkbox is not a
    // post-credential question. Routine login leaves such controls untouched.
    const sessionPrompt = new RegExp(sessionRules.mention, 'iu').test(headings)
      || (!credentialFields && new RegExp(sessionRules.mention, 'iu').test(text));
    const pairedDecision = affirmative.length > 0 && negative.length > 0;

    const inputs = [...document.querySelectorAll('input')].filter(visible);
    const users = inputs.filter(el => el.type === 'email' || el.autocomplete === 'username'
      || /^(?:user(?:name)?|email|login|identifier)$/iu.test(el.name) || /^(?:user(?:name)?|email|login|login_field|identifier(?:Id)?)$/iu.test(el.id));
    const passwords = inputs.filter(el => el.type === 'password');
    // Trust/enrolment describe provider decisions, never the relying site's
    // marketing copy or its ordinary remember-me checkbox.
    if ((!users.length && !passwords.length || sessionPrompt) && new RegExp(sessionRules.deviceTrust, 'iu').test(text)) return answer('decision', { reason: 'device_trust' });
    if ((!users.length && !passwords.length || sessionPrompt) && new RegExp(sessionRules.securityEnrolment, 'iu').test(text)) return answer('decision', { reason: 'security_enrolment' });
    if (new RegExp(sessionRules.mention, 'iu').test(headings)
      && new RegExp(sessionRules.securityContext, 'iu').test(text)) return answer('decision', { reason: 'security_enrolment' });
    if (registration) return answer('unknown');
    const declinedDecision = !users.length && !passwords.length && controls.some(el => new RegExp(sessionRules.decline, 'iu').test(label(el)))
      && controls.some(el => /^(?:next|continue|yes|sign in|log in|login)$/iu.test(label(el)));
    if (declinedDecision) return answer('decision', { reason: 'security_enrolment' });
    // Preserve main's coarse MFA text recognition when a provider uses a
    // generic heading and a plain input rather than autocomplete=one-time-code.
    // Enrolment/decision prompts above still require the person's choice.
    if (!sessionPrompt && /\b(?:two.factor|2.step|authenticator)\b/iu.test(text)
      && !new RegExp(sessionRules.securityEnrolment, 'iu').test(text)) return answer('challenge');
    if (!sessionPrompt && !pairedDecision && !users.length && !passwords.length && typeof account === 'string' && account.trim()) {
      const rows = accountRows(account);
      if (rows.length) return oneClick('account', rows);
    }
    // A cached provider session may be showing a different email. Without
    // an editable username field, do not submit this account's password or
    // continue the other account's session. Exact chooser buttons are safe.
    const emails = text.match(/[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}/giu) ?? [];
    // GOOGLESIGNIN1212 (the Verifier's P04, the Advisor's (d)): the account the page itself names is read from its OWN
    // identifier elements (a provider identifier element, or a visible element whose whole text is one address, an
    // account chip), never from an address anywhere in its text. A page naming a different account refuses.
    const ADDRESS = /^[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}$/iu;
    // (The Verifier, 13:10Z: no pooling.) The provider's own identifier elements take precedence; a generic element whose
    // whole text is one address (a chip) counts only when the page has none. The account is identified only when that set
    // is exactly the selected address, and any other address in it refuses (contradictory evidence fails safe).
    const providerIdentifiers = [...new Set([...document.querySelectorAll('[data-email],[data-identifier],#profileIdentifier,#displayName')]
      .filter(visible).map(el => {
        const named = (el.getAttribute('data-email') || el.getAttribute('data-identifier') || '').trim();
        if (ADDRESS.test(named)) return named.toLowerCase();
        const own = (el.textContent || '').trim();
        return ADDRESS.test(own) ? own.toLowerCase() : null;
      }).filter(Boolean))];
    const chipAddresses = [...new Set([...document.querySelectorAll('div,span,a,button,li,p,strong,b')].filter(visible).map(el => {
      const own = el.children.length === 0 ? (el.textContent || '').trim() : '';
      return ADDRESS.test(own) ? own.toLowerCase() : null;
    }).filter(Boolean))];
    const identifierAddresses = providerIdentifiers.length ? providerIdentifiers : chipAddresses;
    // Refusal fails safe: the page's own identifier decides when it has one (another address mentioned in its text cannot
    // excuse it); with none, any address in its text that is not the selected account refuses, as before.
    const selected = typeof account === 'string' ? account.trim().toLowerCase() : '';
    if (!users.length && selected.includes('@') && (identifierAddresses.length
      ? identifierAddresses.some(address => address !== selected)
      : emails.length > 0 && !emails.some(email => email.toLowerCase() === selected))) {
      return answer('unknown', { reason: 'account_mismatch' });
    }
    if (sessionPrompt || pairedDecision) {
      // The question must be the page's dedicated heading, with one real
      // affirmative/No pair and no credential, code, or other action form.
      // KMSI's optional "Don't show this again" checkbox is left untouched.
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
      // Count hidden-by-style fields too. Only an unchecked, exact KMSI
      // display preference is permitted; submitting any checked field refuses.
      const preferences = [...document.querySelectorAll('input,[role="checkbox"]')].filter(sessionCheckbox);
      const checked = [...document.querySelectorAll('input,[aria-checked]')]
        .some(el => el.checked || ![null, 'false'].includes(el.getAttribute('aria-checked')));
      // Only named legal links and a non-submitting troubleshooting disclosure
      // are ancillary controls. They are never clicked or treated as prompt copy.
      const ancillary = el => {
        const name = label(el).normalize('NFKC');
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
      // A denylist alone cannot prove a page is solely about persistence.
      // Every text fragment must be the question, account, controls, or known
      // session explanation. Unknown added content requires a person.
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
      const dedicated = new RegExp(sessionRules.question, 'iu').test(headings.trim().replace(/\s+/gu, ' '))
        && affirmative.length === 1 && negative.length === 1 && !formFields.length && preferences.length <= 1 && !checked && !authorization && onlySessionCopy
        && !otherControls && !unknownImage;
      if (!dedicated) return answer('decision', { reason: 'ambiguous_prompt' });
      if (savedAccountProfile !== true) return answer('decision', { reason: 'session_persistence' });
      return oneClick('persist', affirmative);
    }
    if (users.length > 1 || passwords.length > 1 || [...users, ...passwords].some(el => el.disabled || el.readOnly)) return answer('unknown');
    const routine = controls.filter(el => /^(?:next|continue|sign in|log in|login)$/iu.test(label(el)));
    if (users.length || passwords.length) {
      // Do not fill a form we cannot unambiguously continue. A missing
      // control is a handoff, not an invitation to synthesize submission.
      if (routine.length !== 1) return answer('unknown');
      const usernameSelector = users.length ? selector(users[0]) : null;
      const passwordSelector = passwords.length ? selector(passwords[0]) : null;
      const clickSelector = selector(routine[0]);
      if ((users.length && !usernameSelector) || (passwords.length && !passwordSelector) || !clickSelector) return answer('unknown');
      // GOOGLESIGNIN1212 (the a reviewer advisor's review 1, finding 3): on a password-only page, whether the page itself shows
      // the selected account (its address, exactly). The kernel fills a password only for that, or after this account's
      // identifier step in the same transaction.
      // (The Verifier's hold 2: the page's OWN identifier for the account: a provider's identifier element, or a visible
      // element whose whole text is exactly the address, an account chip. An address merely mentioned in the page's text is
      // not account identification.)
      const wanted = typeof account === 'string' ? account.trim().toLowerCase() : '';
      const accountShown = !users.length && passwords.length > 0 && wanted.includes('@') && identifierAddresses.length === 1 && identifierAddresses[0] === wanted;
      return answer('credentials', { ...(usernameSelector ? { usernameSelector } : {}),
        ...(passwordSelector ? { passwordSelector } : {}), clickSelector, ...(passwords.length && !users.length ? { accountShown } : {}) });
    }
    if (typeof account === 'string' && account.trim()) {
      const rows = accountRows(account);
      if (rows.length) return oneClick('account', rows);
    }
    if (/choose an account|choose your account|select an account|pick an account|use another account/iu.test(text)
      || controls.some(el => /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/iu.test(accountText(el)))) {
      return answer('unknown', { reason: 'account_chooser' });
    }
    return oneClick('continue', routine);
  }, { provider, account, providerOrigins, savedAccountProfile, sessionRules: SIGN_IN_SESSION_RULES, providerBtnSrc });

  // Gate (5) ONE shared consent decision in Node (`classifyConsentText`):
  if (mainResult.kind === 'consent' && typeof mainResult._consentText === 'string') {
    const consent = classifyConsentText(mainResult._consentText, mainResult._consentListItems);
    const allowSel = mainResult._allowSelector;
    if (consent.kind === 'basic' && allowSel) {
      return { origin: mainResult.origin, kind: 'basic_consent', clickSelector: allowSel, consent };
    }
    return { origin: mainResult.origin, kind: 'consent', consent };
  }

  if (mainResult.kind !== 'unknown' || providerOrigins.includes(mainResult.origin)) {
    return mainResult;
  }

  // GOOGLESIGNIN1212 Part 3 (F1, a reviewer, Gate 4, P07, P09, P11): inspect ALL visible child frames (no 8-frame cap) whose
  // COMMITTED origin is in `providerOrigins`.
  if (providerBtnSrc && typeof page.frames === 'function') {
    const main = typeof page.mainFrame === 'function' ? page.mainFrame() : null;
    const allFrames = page.frames().filter(f => f !== main);
    let sawWrongOneTap = false, sawProviderFrame = false;
    for (const frame of allFrames) {
      try { if (typeof frame.isDetached === 'function' && frame.isDetached()) continue; } catch { continue; }
      const fUrl = typeof frame.url === 'function' ? frame.url() : '';
      let fOrigin = null;
      try { fOrigin = new URL(fUrl).origin; } catch { continue; }
      if (!providerOrigins.includes(fOrigin)) continue;
      const frameEl = typeof frame.frameElement === 'function' ? await frame.frameElement().catch(() => null) : null;
      if (!frameEl) continue;
      let frameVisible = false;
      try {
        const box = typeof frameEl.boundingBox === 'function' ? await frameEl.boundingBox().catch(() => null) : null;
        frameVisible = Boolean(box && box.width >= 20 && box.height >= 20
          && (typeof frameEl.isVisible !== 'function' || await frameEl.isVisible().catch(() => false)));
      } finally {
        await frameEl.dispose?.().catch(() => {});
      }
      if (!frameVisible) continue;
      sawProviderFrame = true;
      const hit = await frame.evaluate(({ providerBtnSrc, oneTapSrc, account }) => {
        const visible = el => {
          if (!el || el.getClientRects().length === 0 || el.closest('[inert]')) return false;
          for (let at = el; at; at = at.parentElement) {
            const style = getComputedStyle(at);
            if (style.visibility === 'hidden' || style.display === 'none' || style.opacity === '0') return false;
          }
          return true;
        };
        const label = el => (el.getAttribute('aria-label') || el.innerText || (el.matches('input[type="submit"],input[type="button"]') ? el.value : '') || '').trim().replace(/\s+/gu, ' ');
        const controls = [...document.querySelectorAll('button,input[type="submit"],input[type="button"],a,[role="button"],[role="link"]')]
          .filter(el => visible(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true');
        const genericRe = new RegExp(providerBtnSrc, 'iu');
        const oneTapRe = new RegExp(oneTapSrc, 'iu');
        const wanted = typeof account === 'string' ? account.normalize('NFKC').trim().toLowerCase() : '';
        const controlEmails = el => {
          const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
          let out = ''; let n;
          while ((n = walker.nextNode())) out += visible(n.parentElement) ? ` ${n.nodeValue}` : ' ';
          return (`${out} ${el.getAttribute('aria-label') ?? ''}`).match(/[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}/giu) ?? [];
        };

        // 1. Check personalised One Tap ("Continue as ...") FIRST: Gate (4) — press ONLY when it matches the selected
        //    account! If One Tap shows a different account and selected account is absent, refuse (`wrongOneTap`).
        const oneTaps = controls.filter(el => oneTapRe.test(label(el)));
        let chosen = null;
        let isOneTap = false;
        if (oneTaps.length > 0) {
          if (wanted) {
            const exact = oneTaps.filter(el => {
              const emails = controlEmails(el).map(e => e.toLowerCase());
              if (wanted.includes('@')) return emails.length === 1 && emails[0] === wanted;
              // A non-email account name: the part AFTER "Continue as" must BE the name (exact, whitespace-normalized),
              // never a substring of a longer name ("Al" must not take "Alice Smith").
              const after = label(el).replace(/^\s*(?:continue|sign[ -]?in|log[ -]?in)\s+as\s+/iu, '').normalize('NFKC').trim().toLowerCase();
              return after === wanted;
            });
            if (exact.length === 1) { chosen = exact[0]; isOneTap = true; }
            else return { wrongOneTap: true };
          } else {
            return { wrongOneTap: true };
          }
        }
        // 2. Generic provider button ("Continue with Google", etc.)
        if (!chosen) {
          const generics = controls.filter(el => genericRe.test(label(el)));
          if (generics.length === 0) return null;
          chosen = generics[0];
        }
        const unique = value => document.querySelectorAll(value).length === 1;
        let clickSelector = null;
        if (chosen.id && unique(`#${CSS.escape(chosen.id)}`)) clickSelector = `#${CSS.escape(chosen.id)}`;
        else {
          const parts = [];
          for (let at = chosen; at && at.nodeType === 1; at = at.parentElement) {
            const tag = at.tagName.toLowerCase();
            const siblings = at.parentElement ? [...at.parentElement.children].filter(row => row.tagName === at.tagName) : [at];
            parts.unshift(`${tag}:nth-of-type(${siblings.indexOf(at) + 1})`);
            const candidate = parts.join(' > ');
            if (unique(candidate)) { clickSelector = candidate.length <= 1024 ? candidate : null; break; }
          }
        }
        if (!clickSelector) return null;
        // Gate (4): stamp a non-enumerable per-document Symbol token on this frame's document so `applySignInAction`
        // verifies the EXACT same document instance (a replacement document at the same URL has no token!).
        const sym = Symbol.for('apc.signin.frameDocToken');
        const frameDocToken = document[sym] ?? (document[sym] = `${Date.now()}-${Math.random().toString(36).slice(2)}`);
        return { clickSelector, chosenLabel: label(chosen).slice(0, 120), isOneTap, frameDocToken };
      }, { providerBtnSrc, oneTapSrc, account }).catch(() => null);
      if (hit?.wrongOneTap) { sawWrongOneTap = true; continue; }
      if (hit?.clickSelector) {
        return {
          origin: mainResult.origin,
          kind: 'provider',
          clickSelector: hit.clickSelector,
          chosenLabel: hit.chosenLabel,
          isOneTap: hit.isOneTap === true,
          frameOrigin: fOrigin,
          frameUrl: fUrl,
          frameDocToken: hit.frameDocToken,
          inFrame: true,
        };
      }
    }
    if (sawWrongOneTap) return { origin: mainResult.origin, kind: 'unknown', reason: 'account_chooser' };
    if (sawProviderFrame) return { ...mainResult, signInSurfaceAbsent: false };
  }
  return mainResult;
}
