import { PROVIDER_EVIDENCE, providerEvidenceDestinations } from './apc-provider-evidence.mjs';
import { inspectSignInSurface } from './apc-signin-surface.mjs';
import { pageElementVisible } from './browser-page-visibility.mjs';
import { brokerVisuallyHiddenSource } from './apc-broker-browser-port.mjs';

// English-only conservative fallback. Only the sign-out anchor can name the
// holder; document-wide facts below are vetoes, never positive evidence.
export function signedInLanding(facts, { account, displayName, origin, providerOrigins, surface }) {
  if (!facts || !['unknown', 'account'].includes(surface?.kind) || surface.reason
    || (surface.kind === 'account' && facts.accountControlIsHolder !== true)
    || !providerOrigins.includes(origin) || facts.origin !== origin || !facts.hasAnchor
    || !facts.ready || facts.authFields || facts.challenge || facts.chooser || facts.ambiguousSignout
    || (facts.lang && !/^en(?:-|$)/iu.test(facts.lang))) return false;
  const fold = value => String(value ?? '').trim().replace(/\s+/gu, ' ').toLowerCase();
  const controls = (facts.controls ?? []).map(fold);
  if ([facts.title, ...(facts.headings ?? [])].map(fold).some(name => /^(?:sign[ -]?in|log[ -]?in|login)(?:\b|$)/u.test(name))) return false;
  if (/\b(?:continue as|sign in as|use another|switch(?: account)?|sign back in|sign in again)\b/iu.test(facts.text ?? '')
    || controls.some(name => /^(?:continue as|use another|switch(?: account)?|sign (?:back )?in|log (?:back )?in|login)(?:\b|$)/u.test(name))) return false;
  if (signedInContradiction(facts.text, { account, displayName })) return false;
  return holderAccountEvidence(facts, { account, displayName }).matches;
}

// A visible "Signed in as X" anywhere on the page that names somebody else
// vetoes the claim. It never confirms: only the anchor region can do that.
function signedInContradiction(text, { account, displayName }) {
  const fold = value => String(value ?? '').trim().replace(/\s+/gu, ' ').toLowerCase();
  const wanted = fold(account), bare = wanted.replace(/^@/u, ''), name = fold(displayName);
  const email = wanted.includes('@') && !wanted.startsWith('@');
  for (const match of String(text ?? '').matchAll(/\b(?:signed|logged) in(?: as\b|:)\s*((?:(?!\b(?:signed|logged) in\b).)*)/giu)) {
    const rest = fold(match[1]);
    if (name && !name.includes('@') && (rest === name || rest.startsWith(`${name} `))) continue;
    const named = rest.split(' ')[0].replace(/[.,;:!?)\]]+$/u, '').replace(/^[(@[]+/u, '');
    if (!named) continue;
    if (named === wanted || named === bare || (!email && named.includes('@') && named.split('@')[0] === bare)) continue;
    return true;
  }
  return false;
}

export function holderAccountEvidence(facts, { account, displayName }) {
  const fold = value => String(value ?? '').trim().replace(/\s+/gu, ' ').toLowerCase();
  const wanted = fold(account), name = fold(displayName), bare = wanted.replace(/^@/u, '');
  const email = wanted.includes('@') && !wanted.startsWith('@');
  const generic = /^(?:account|my account|me|profile|user|menu|settings|avatar)$/u;
  if (!wanted) return { conflict: true, matches: false };
  const escape = value => value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  // Do not compatibility-fold, split format characters, or match a name prefix.
  const token = value => new RegExp(`(^|[^\\p{L}\\p{M}\\p{N}\\p{Cf}_@.+\\-])${escape(value)}(?=$|[^\\p{L}\\p{M}\\p{N}\\p{Cf}_@.+\\-])`, 'u');
  const decoration = value => value.replace(/^[\s@()[\]{}:•·\p{Extended_Pictographic}\uFE0F]+|[\s()[\]{}:•·\p{Extended_Pictographic}\uFE0F]+$/gu, '');
  const sameProbe = value => {
    const text = fold(value);
    return text === wanted || (!email && text.includes('@') && text.split('@')[0] === bare);
  };
  if ((facts.probeAccounts ?? []).some(value => !sameProbe(value))) return { conflict: true, matches: false };
  let accountSeen = false, corroborated = false;
  for (const holder of facts.holders ?? []) {
    const value = fold(typeof holder === 'string' ? holder : holder.value);
    if (!value) continue;
    const label = fold(holder.label), opener = holder.kind === 'menu-control', editable = holder.kind === 'editable';
    if (opener && /^(?:(?:open|close) )?(?:(?:my )?(?:account|user|profile|settings|avatar)(?: menu)?|me|menu)$/u.test(value)) {
      if (decoration(value) === bare) accountSeen = true;
      continue;
    }
    const phrase = value.replace(/^(?:signed in as|logged in as|signed in:)\s+/u, '');
    const text = email ? phrase : phrase.replace(/^@/u, '');
    const exact = decoration(text) === bare || text === wanted;
    // A username must occupy a whole holder value, as in the passed reviews.
    const matched = email ? token(wanted).test(text) : exact;
    let remainder = matched ? text.replace(token(email ? wanted : bare), '$1') : text;
    if (name && !name.includes('@') && !/^(?:username|email)$/u.test(label)
      && token(name).test(remainder)) {
      remainder = remainder.replace(token(name), '$1');
      if (name !== bare && !editable) corroborated = true;
    }
    // An exact corresponding address can corroborate a generic username. It
    // cannot replace a username slot, or bless somebody else's address.
    if (!email && !matched && /^[^\s@]+@[^\s@]+$/u.test(text) && text.split('@')[0] === bare) {
      remainder = ''; if (!editable) corroborated = true;
    }
    if (/[\p{L}\p{M}\p{N}\p{Cf}_@]/u.test(remainder)) return { conflict: true, matches: false };
    accountSeen ||= matched && !editable;
  }
  return { conflict: false, matches: accountSeen && (!generic.test(bare) || email || corroborated) };
}

// Isolated-world source, composed solely from main's existing visibility rules.
export const connectLandingFacts = new Function(`return function connectLandingFacts(options = {}) {
  const rendered = (${pageElementVisible.toString()});
  const hidden = (${brokerVisuallyHiddenSource.toString()});
  return (${landingFactsSource.toString()})(el => rendered(el) && !hidden(el), options, (${landingProbeFacts.toString()}));
}`)();

function landingFactsSource(visible, { accountSelector, markerSelectors = [] } = {}, readProbe) {
  const clean = value => String(value ?? '').trim().replace(/\s+/gu, ' ');
  const slotVisible = el => {
    if (!visible(el)) return false;
    const box = el.getBoundingClientRect();
    return box.right > 0 && box.bottom > 0 && box.left < innerWidth && box.top < innerHeight;
  };
  const words = el => {
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT), parts = [];
    while (walker.nextNode()) {
      const parent = walker.currentNode.parentElement;
      if (slotVisible(parent) && !parent.closest('script,style,noscript,template')) parts.push(walker.currentNode.nodeValue);
    }
    return clean(parts.join(' '));
  };
  const named = el => clean(el.getAttribute('aria-label')
    || (el.getAttribute('aria-labelledby') ?? '').split(/\s+/u).map(id => {
      const label = document.getElementById(id); return label && slotVisible(label) ? words(label) : '';
    }).join(' ') || (el.matches('input') ? el.value : words(el)));
  const controls = [...document.querySelectorAll('button,a,input[type="submit"],input[type="button"],summary,[role="button"],[role="link"],[role="menuitem"]')]
    .filter(el => slotVisible(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true');
  const signouts = controls.filter(el => /^(?:sign out|log out|logout)$/iu.test(named(el)));
  const owners = [...document.querySelectorAll('[aria-controls],[aria-owns]')];
  const controlsRegion = (owner, region) => region.id && ['aria-controls', 'aria-owns', 'popovertarget'].some(attr =>
    (owner.getAttribute(attr) ?? '').split(/\s+/u).includes(region.id));
  const panels = '[role="menu"],[role="dialog"],[role="alertdialog"],dialog,[popover],details';
  const regions = new Map();
  const content = 'main,[role="main"],article,[role="article"]';
  const rowLike = 'tr,[role="row"]';
  const footerLike = 'footer,[role="contentinfo"]';
  // A popup's opener belongs to page chrome. One inside content or a row is a
  // per-item menu, and a region inside a footer is not the account control
  // either.
  const popupOpeners = region => [...controls, ...owners].filter(el => controlsRegion(el, region))
    .concat(region.matches('details') && region.querySelector(':scope > summary') ? [region.querySelector(':scope > summary')] : []);
  const itemScoped = el => Boolean(el.closest(`${content},${rowLike}`));
  const footerScoped = region => Boolean(region.closest(footerLike));
  // Compute each sign-out's region once, with popup precedence over landmarks.
  for (const out of signouts) {
    let region = null, rejected = false;
    for (let at = out.parentElement; at && at !== document.body; at = at.parentElement) {
      if (at.matches(panels) || owners.some(owner => owner.hasAttribute('aria-expanded')
        && controlsRegion(owner, at))) {
        if (itemScoped(at) || footerScoped(at) || popupOpeners(at).some(itemScoped)) rejected = true; else region = at;
        break;
      }
    }
    if (!region && !rejected) {
      for (let at = out.parentElement; at && at !== document.body; at = at.parentElement) {
        if (at.matches('header,nav,[role="banner"],[role="navigation"]')
          && !at.closest(`${content},${footerLike}`)) { region = at; break; }
      }
    }
    if (region && slotVisible(region)) {
      if (!regions.has(region)) regions.set(region, new Set());
      regions.get(region).add(out);
    }
  }
  const holders = [];
  let accountControlIsHolder = false, ambiguousSignout = false;
  const add = (value, kind, label) => {
    if (clean(value)) holders.push({ value: clean(value), kind, ...(label ? { label: clean(label) } : {}) });
  };
  const holderLabel = /^(?:account(?: holder)?|signed in(?: as)?|username|email)$/iu;
  const selected = accountSelector ? document.querySelector(accountSelector) : null;
  for (const [region, outs] of regions) {
    for (const out of outs) {
      const painted = words(out).replace(/\b(?:sign out|log out|logout)\b/giu, '');
      if (/[\p{L}\p{M}\p{N}_@]/u.test(painted)) ambiguousSignout = true;
      for (const child of out.querySelectorAll('[aria-label],[alt],[title],svg')) {
        const text = clean(child.getAttribute('aria-label') || child.getAttribute('alt') || child.getAttribute('title')
          || (child.matches('svg') ? child.querySelector(':scope > title')?.textContent : ''));
        if (text && !/^(?:sign out|log out|logout)$/iu.test(text) && /[\p{L}\p{M}\p{N}_@]/u.test(text)) ambiguousSignout = true;
      }
    }
    const openers = controls.filter(el => !outs.has(el) && (controlsRegion(el, region)
      || (region.matches('details') && el === region.querySelector('summary'))
      || (region.contains(el) && [...outs].some(out => el.contains(out) || controlsRegion(el, out)))));
    for (const opener of openers) {
      if (selected === opener) accountControlIsHolder = true;
      if (opener.hasAttribute('aria-label') || opener.hasAttribute('aria-labelledby')) add(named(opener), 'menu-control');
      add(words(opener).replace(/\b(?:sign out|log out|logout)\b/giu, ''), 'menu-control');
      // Native descendant names also belong to the opener's accessible name;
      // skipping the opener below must not conceal an avatar's other identity.
      for (const node of [opener, ...opener.querySelectorAll('[aria-label],[aria-labelledby],[alt],[title],svg')]) {
        if (!slotVisible(node) || [...outs].some(out => out === node || out.contains(node))) continue;
        const value = node.getAttribute('aria-label')
          || (node.getAttribute('aria-labelledby') ?? '').split(/\s+/u).map(id => {
            const label = document.getElementById(id); return label && slotVisible(label) ? words(label) : '';
          }).join(' ') || node.getAttribute('alt') || node.getAttribute('title')
          || (node.matches('svg') ? node.querySelector(':scope > title')?.textContent : '');
        add(value, 'menu-control');
      }
    }
    const openerSet = new Set(openers);
    // Read complete local text runs. A word elsewhere on the page cannot be
    // pulled in by an ancestor, aria-labelledby, or a neighbouring field.
    const visit = el => {
      if (!slotVisible(el) || outs.has(el) || openerSet.has(el)
        || el.matches('script,style,noscript,template')) return;
      const localName = clean(el.getAttribute('aria-label')
        || (el.getAttribute('aria-labelledby') ?? '').split(/\s+/u).map(id => {
          const label = document.getElementById(id); return label && region.contains(label) ? words(label) : '';
        }).join(' ') || (el.matches('img,area,input[type=\"image\"]') ? el.getAttribute('alt') : '') || el.getAttribute('title') || (el.matches('svg') ? el.querySelector(':scope > title')?.textContent : ''));
      const label = localName || [...(el.labels ?? [])].filter(node => region.contains(node) && slotVisible(node)).map(words).join(' ');
      if (el.isContentEditable) {
        if (localName && !holderLabel.test(localName)) add(localName, 'editable');
        add(words(el), 'editable'); return;
      }
      if (localName && !holderLabel.test(localName)) add(localName, 'accessible');
      if (el.matches('input,textarea,select,output')) {
        if (el.matches('input[type="image"],input[type="submit"],input[type="button"]')) {
          add(localName || el.value, 'accessible'); return;
        }
        if ((el.readOnly || el.disabled || el.matches('output')) && holderLabel.test(label)) add(el.value, 'label', label);
        return;
      }
      // Formatting spans belong to the same run, while block rows remain
      // separate values. This preserves exact names without page-wide joins.
      let run = [];
      const flush = () => { const text = clean(run.join(' ')); if (text && !holderLabel.test(text)) add(text, 'text', holderLabel.test(label) ? label : undefined); run = []; };
      for (const node of el.childNodes) {
        if (node.nodeType === Node.TEXT_NODE) run.push(node.nodeValue);
        else if (node.nodeType === Node.ELEMENT_NODE) {
          const child = node;
          if (!slotVisible(child) || outs.has(child) || openerSet.has(child)) { flush(); continue; }
          if (getComputedStyle(child).display === 'inline' && !child.matches('input,textarea,select,output,label,button,a,img,area,svg,[title],[role],[contenteditable]')
            && !child.hasAttribute('aria-label') && !child.hasAttribute('aria-labelledby')) run.push(words(child));
          else { flush(); visit(child); }
        }
      }
      flush();
    };
    visit(region);
  }
  const text = clean(document.body?.innerText);
  // The nearest non-empty lang on each anchor region or its ancestors; html
  // is the fallback. Any non-English region refuses the claim.
  const nearestLang = el => { for (let at = el; at; at = at.parentElement) { const value = (at.getAttribute('lang') ?? '').trim(); if (value) return value; } return ''; };
  const langs = [...regions.keys()].map(nearestLang);
  const lang = langs.find(value => value && !/^en(?:-|$)/iu.test(value)) ?? langs.find(Boolean) ?? document.documentElement.lang.trim();
  const inputs = [...document.querySelectorAll('input')].filter(visible);
  const challenge = /\b(?:check your (?:email|phone|device)|we sent (?:you )?(?:a |an )?(?:sign[ -]in |email )?link|we emailed|confirm it['’]s you|approve the sign[ -]in)\b/iu.test(text)
    || inputs.some(el => el.autocomplete === 'one-time-code'
      || (el.inputMode === 'numeric' && el.maxLength > 0 && el.maxLength <= 8)
      || /otp|totp|mfa|2fa|code|token/iu.test(`${el.name} ${el.id}`))
    || controls.some(el => /^verify\b/iu.test(named(el))
      && /\b(?:digits|code)\b/iu.test(words(el.closest('form,fieldset,section,[role="dialog"]') ?? el.parentElement)));
  const { probeAccounts } = readProbe({ markerSelectors });
  return { origin: location.origin, title: document.title, lang, text, holders,
    hasAnchor: regions.size > 0, accountControlIsHolder, probeAccounts, ambiguousSignout,
    ready: document.readyState === 'complete' && ![...document.querySelectorAll('[aria-busy="true"],[role="progressbar"]')].some(visible),
    authFields: inputs.some(el => el.type === 'password' || (!el.readOnly && !el.disabled && (el.type === 'email'
      || ['username', 'current-password', 'new-password'].includes(el.autocomplete)
      || /^(?:user(?:name)?|email|login|identifier(?:Id)?)$/iu.test(el.name || el.id)))),
    challenge, chooser: /\b(?:choose|select|pick) (?:an? |your )?account\b|\b(?:use another|switch(?: account)?|continue as|sign in as|sign back in|sign in again)\b/iu.test(text),
    headings: [...document.querySelectorAll('h1,h2,[role="heading"]')].filter(visible).map(words),
    controls: controls.map(named) };
}

export function landingProbeFacts({ markerSelectors = [] } = {}) {
  const clean = value => String(value ?? '').trim().replace(/\s+/gu, ' ');
  // Marker reads only veto and use the same account shapes as main's verifier.
  const probeAccounts = [...document.querySelectorAll('meta[name="user-login"],meta[name="username"],meta[name="email"]')].map(el => el.content).filter(Boolean);
  for (const marker of markerSelectors) {
    for (const el of document.querySelectorAll(marker.selector)) {
      const value = marker.attribute ? el.getAttribute(marker.attribute) : el.textContent;
      const accounts = marker.parenthesized === 'any'
        ? [...String(value ?? '').matchAll(/\(([^()]*)/gu)].map(match => match[1].split(')')[0])
        : [marker.parenthesized ? value?.match(/\(([^()]*)\)\s*$/u)?.[1] : value];
      for (const account of accounts) if (clean(account)) probeAccounts.push(clean(account));
    }
  }
  return { origin: location.origin, probeAccounts };
}

// Derive the marker shape from main's actual exact-account selectors instead
// of maintaining a second provider table. Unsupported shapes refuse fallback.
export function landingMarkerSelectors(expectedSelectors) {
  return expectedSelectors.map(expected => {
    const marker = expected.match(/^:root:has\([\s\S]*\):has\(([\s\S]*)\)$/u)?.[1];
    if (!marker) return null;
    const attribute = marker.match(/\[(content|aria-label)[*$]?=(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')\s*i?\]/u);
    if (attribute) return { selector: marker.replace(attribute[0], ''), attribute: attribute[1], parenthesized: attribute[1] === 'aria-label' ? (attribute[0].includes('*=') ? 'any' : 'suffix') : false };
    if (marker.includes(':text-matches(')) return { selector: marker.slice(0, marker.indexOf(':text-matches(')) };
    return null;
  });
}

export async function readSignedInLanding(page, options) {
  const { provider, account, signInOrigins, providerOrigins, savedAccountProfile } = options;
  const surface = options.surface ?? await inspectSignInSurface(page, { provider, account, providerOrigins: signInOrigins, savedAccountProfile });
  if (!['unknown', 'account'].includes(surface.kind) || surface.reason) return false;
  if (!options.surface && !signInOrigins.includes(options.origin)) {
    const accountSurface = await inspectSignInSurface(page, { provider, account, providerOrigins, savedAccountProfile });
    if (!['unknown', 'account'].includes(accountSurface.kind) || accountSurface.reason) return false;
    if (accountSurface.kind === 'account') Object.assign(surface, accountSurface);
  }
  const markerSelectors = options.markerSelectors ?? landingMarkerSelectors(Object.keys(PROVIDER_EVIDENCE).flatMap(key => providerEvidenceDestinations(key, { account }))
    .filter(target => target.expectedAuthenticated).map(target => target.expectedAuthenticated.selector));
  if (markerSelectors.some(marker => marker === null)) return false;
  return signedInLanding(await page.evaluate(connectLandingFacts, { accountSelector: surface.clickSelector, markerSelectors }), { ...options, surface });
}

// Main's verifier remains byte-identical. Its requested closes are deferred
// until its answer is known: success does zero extra reads, failure can inspect
// the already-open probes without a second navigation or marker probe.
export function observeLandingProbes(entry) {
  const pending = [];
  return { entry: { ...entry, context: { newPage: async () => {
    const page = await entry.context.newPage();
    pending.push(page);
    return new Proxy(page, { get(target, key) {
      if (key === 'close') return async () => {};
      const value = Reflect.get(target, key);
      return typeof value === 'function' ? value.bind(target) : value;
    } });
  } } }, async finish(observe) {
    try { if (observe) for (const page of pending) await observe(page); }
    finally { await Promise.allSettled(pending.map(page => page.close({ runBeforeUnload: false }))); }
  } };
}
