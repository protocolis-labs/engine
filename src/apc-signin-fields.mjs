// SIGNIN0104: where a saved login goes on a page, read from STRUCTURE alone.
//
// Two halves.
//  - Page side (signInFieldsInDocument, signInFrameOwnerInDocument): each is one self-contained function,
//    evaluated in APC's isolated world of one document. It returns raw facts only: tags, types, autocomplete
//    tokens, whether a box is shown, writable and empty, which form owns it, a selector checked to name one
//    element, and the page's own alert words with every box's current content cut out of them. It never
//    returns a value.
//  - Pure side (chooseSignInFields): rules R1-R6 over those facts for the page and its frames.
//
// No word list, no site name, no site key. The rules are the published structural ones (the password-type
// box, the text box before it in the same form, the form's own submit control).

/* eslint-disable no-undef -- the two page-side functions name the document's globals */

/**
 * Page side. Called on the isolated world's global object of ONE document; `argument` is unused today.
 * @returns {object} facts, JSON only
 */
export function signInFieldsInDocument(argument = null) {
  // D2 round 4 (B6-B8): { remember: 'meaning' } is the tick's re-judge at the submit: the remember box's MEANING checks only
  // (identity, the labels, refusal words, form words, aria-label, inside the form). Its LAYOUT checks (shown, opacity,
  // filter/clip/mask, covered, disabled) run before the click only: a page that dims its form or shows a "Signing in"
  // overlay from its own button handler is not tampering.
  const meaningOnly = argument?.remember === 'meaning';
  const NODE_LIMIT = 6000;
  const BOX_LIMIT = 40;
  const text = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const tokensOf = el => text(el.getAttribute('autocomplete')).toLowerCase().split(' ').filter(Boolean).slice(0, 8);
  const cssString = value => `"${`${value}`.replace(/["\\\x00-\x1f\x7f]/gu, character => `\\${character.codePointAt(0).toString(16)} `)}"`;

  // The document and every open shadow root, in the order a person meets them (a host's own tree at the host).
  const roots = [document];
  const ordered = [];
  let capped = false;
  const WANTED = 'input, textarea, select, button, [role="alert"], [aria-live="assertive"]';
  const walk = (root, depth) => {
    let all;
    try { all = root.querySelectorAll('*'); } catch { return; }
    for (const el of all) {
      if (ordered.length >= NODE_LIMIT) { capped = true; return; }
      let wanted = false;
      try { wanted = el.matches(WANTED); } catch { wanted = false; }
      if (wanted) ordered.push({ el, depth });
      if (el.shadowRoot && depth < 8 && roots.length < 64) { roots.push(el.shadowRoot); walk(el.shadowRoot, depth + 1); }
    }
  };
  walk(document, 0);

  // How many elements a selector names for a lookup that also looks into open shadow roots (the pin's does).
  const deepCount = selector => {
    let count = 0;
    for (const root of roots) {
      try { count += root.querySelectorAll(selector).length; } catch { return Infinity; }
    }
    return count;
  };
  const selectorOf = el => {
    const tag = el.localName;
    const tries = [];
    const id = el.getAttribute('id');
    if (id) tries.push(`${tag}[id=${cssString(id)}]`);
    const name = el.getAttribute('name');
    if (name) tries.push(`${tag}[name=${cssString(name)}]`);
    const type = el.getAttribute('type');
    if (name && type) tries.push(`${tag}[name=${cssString(name)}][type=${cssString(type)}]`);
    for (const candidate of tries) if (candidate.length <= 1024 && deepCount(candidate) === 1) return candidate;
    if (el.getRootNode() !== document) return null; // inside a shadow root with no unique id or name
    const parts = [];
    for (let at = el; at && at.nodeType === 1; at = at.parentElement) {
      const anchor = at !== el ? at.getAttribute('id') : null;
      if (anchor) {
        const head = `${at.localName}[id=${cssString(anchor)}]`;
        if (deepCount(head) === 1) { parts.unshift(head); break; }
      }
      const same = at.parentElement ? [...at.parentElement.children].filter(row => row.localName === at.localName) : [at];
      parts.unshift(`${at.localName}:nth-of-type(${same.indexOf(at) + 1})`);
    }
    const path = parts.join(' > ');
    if (path.length > 1024) return null;
    let found;
    try { found = document.querySelectorAll(path); } catch { return null; }
    return found.length === 1 && found[0] === el && deepCount(path) === 1 ? path : null;
  };

  const shown = el => {
    if (!el.isConnected) return false;
    try { if (el.closest('[inert], [hidden]')) return false; } catch { /* a root with no closest */ }
    if (el.getClientRects().length === 0) return false;
    const box = el.getBoundingClientRect();
    if (!(box.width >= 2 && box.height >= 2)) return false;
    // A box parked off the page's start edge can never be scrolled to: a decoy, not a field a person fills.
    if (box.right + (globalThis.scrollX || 0) <= 0 || box.bottom + (globalThis.scrollY || 0) <= 0) return false;
    if (getComputedStyle(el).visibility !== 'visible') return false;
    for (let at = el, depth = 0; at && depth < 64; depth += 1) {
      if (at.nodeType === 1 && Number(getComputedStyle(at).opacity) === 0) return false;
      const root = at.parentElement ? null : at.getRootNode?.();
      at = at.parentElement ?? root?.host ?? null;
    }
    return true;
  };
  const disabled = el => {
    let off = false;
    try { off = el.matches(':disabled'); } catch { off = el.disabled === true; }
    return off || el.getAttribute('aria-disabled') === 'true';
  };
  const labelOf = el => {
    const root = el.getRootNode?.() ?? document;
    const labelledBy = text((el.getAttribute('aria-labelledby') ?? '').split(/\s+/u).filter(Boolean).slice(0, 4)
      .map(id => (root.getElementById?.(id) ?? document.getElementById(id))?.textContent ?? '').join(' '));
    const own = text(el.getAttribute('aria-label')) || labelledBy
      || text([...(el.labels ?? [])].slice(0, 2).map(row => row.textContent ?? '').join(' '))
      || text(el.getAttribute('placeholder')) || text(el.getAttribute('title'));
    return (own || text(el.getAttribute('name')) || text(el.getAttribute('id'))).slice(0, 80);
  };
  const controlLabel = el => (text(el.getAttribute('aria-label'))
    || text(el.localName === 'input' ? el.getAttribute('value') ?? el.getAttribute('alt') : el.innerText ?? el.textContent)
    || text(el.getAttribute('title'))).slice(0, 80);
  const forms = new Map();
  const formOf = el => {
    const form = el.form ?? null;
    if (!form) return -1;
    if (!forms.has(form)) forms.set(form, forms.size);
    return forms.get(form);
  };
  const searchLike = el => {
    if (el.getAttribute('role') === 'searchbox' || el.getAttribute('inputmode') === 'search'
      || el.getAttribute('enterkeyhint') === 'search') return true;
    try { return Boolean(el.closest('[role="search"], search')); } catch { return false; }
  };
  const attribute = (el, name) => {
    const value = el.getAttribute(name);
    return value === null || value === '' ? null : text(value).slice(0, 80);
  };

  // D2 (SIGNINLANE01419; the owner 3 Dec 2026; a reviewer 14:27Z, 15:19Z): the one place this collector reads words. A
  // native checkbox that a person sees, inside the form element itself, whose ONE visible label is, whole, one of three
  // English phrases. Refused when anything about it speaks of a passkey, a factor, enrolment or a check switched off: its
  // name or id, its description, its form's own words; when an aria-label or labelledby says something else; when it is
  // disabled; when another element covers it. Judged here so that no page words leave the page: only the verdict, the
  // box's selector, its label as shown, and whether the page already ticked it.
  const REMEMBER_LABELS = ['remember this device', 'trust this device', 'recognize this device in the future'];
  // Round 3 (R3a, L15): security keys (any spelling), FIDO and U2F as well.
  const REMEMBER_REFUSED = /passkey|webauthn|security[\s_-]?keys?|fido|u2f|authenticator|two[\s_-]?step|two[\s_-]?factor|\b2fa\b|\bmfa\b|multi[\s_-]?factor|enrol|register|registration|set[\s_-]?up|turn(?:s|ing)?[\s_-]?off|switch(?:es|ing)?[\s_-]?off|disabl|skip|without (?:a |the )?(?:code|verification)/iu;
  const REMEMBER_NAME_REFUSED = /passkey|webauthn|authenticator|security.?keys?|fido|u2f|2fa|mfa|two.?factor|two.?step|skip|disable|enrol|register|otp|verif|turn.?off|factor/iu;
  const folded = value => text(value).toLowerCase();
  const remember = [];
  const rememberBox = (el, form) => {
    if (remember.length >= 8) return;
    const owner = el.form ?? null;
    if (!owner || form === -1) return;
    let inside = false;
    for (let at = el.parentElement; at; at = at.parentElement) if (at === owner) { inside = true; break; }
    // Round 5 (D1-D3): a box the browser will not post (really disabled, :disabled) is refused at the submit too; aria-disabled
    // alone is a look before the click only (D4: such a box is still posted).
    const notPosted = () => { try { return el.matches(':disabled'); } catch { return el.disabled === true; } };
    if (!inside || (meaningOnly ? notPosted() : disabled(el))) return; // a box tied by form= from outside is not in the form a person sees
    const labels = [...(el.labels ?? [])].filter(label => meaningOnly || shown(label));
    if (labels.length !== 1) return;
    const shownLabel = text(labels[0].innerText ?? labels[0].textContent);
    if (!REMEMBER_LABELS.includes(shownLabel.toLowerCase())) return;
    const root = el.getRootNode?.() ?? document;
    const byId = ids => text(`${ids ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4)
      .map(id => (root.getElementById?.(id) ?? document.getElementById(id))?.textContent ?? '').join(' '));
    const aria = folded(el.getAttribute('aria-label'));
    const labelledBy = folded(byId(el.getAttribute('aria-labelledby')));
    if ((aria && aria !== shownLabel.toLowerCase()) || (labelledBy && labelledBy !== shownLabel.toLowerCase())) return;
    if (REMEMBER_NAME_REFUSED.test(`${el.getAttribute('name') ?? ''} ${el.getAttribute('id') ?? ''}`)) return;
    if (REMEMBER_REFUSED.test(byId(el.getAttribute('aria-describedby')))) return;
    // F4 (ATTACK-D2a): what the server receives (value) and the box's own title and aria-description speak too.
    if (REMEMBER_NAME_REFUSED.test(`${el.getAttribute('value') ?? ''}`)) return;
    if (REMEMBER_REFUSED.test(`${el.getAttribute('title') ?? ''} ${el.getAttribute('aria-description') ?? ''}`)) return;
    // F4: a styled box is not ticked (a reviewer 15:19Z): an effective opacity below 0.95 anywhere up its ancestry, or a
    // filter, clip-path or mask on the box itself.
    if (!meaningOnly) try {
      let opacity = 1;
      for (let at = el, depth = 0; at && depth < 64; depth += 1) {
        if (at.nodeType === 1) opacity *= Number(getComputedStyle(at).opacity ?? 1);
        at = at.parentElement ?? (at.parentElement ? null : at.getRootNode?.()?.host) ?? null;
      }
      if (!(opacity >= 0.95)) return;
      const style = getComputedStyle(el);
      for (const property of ['filter', 'clipPath', 'clip-path', 'mask', 'maskImage', 'webkitMaskImage']) {
        const value = style?.[property] ?? (typeof style?.getPropertyValue === 'function' ? style.getPropertyValue(property) : undefined);
        if (value !== undefined && value !== null && value !== '' && value !== 'none') return;
      }
    } catch { return; }
    if (REMEMBER_REFUSED.test(text(owner.innerText ?? owner.textContent).slice(0, 4000))) return;
    // Covered by another element (an overlay): not a box a person can reach. Only where the browser can say.
    if (!meaningOnly && typeof document.elementFromPoint === 'function') {
      const rect = el.getBoundingClientRect();
      const hit = document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2);
      // F4: the input itself at its own centre, not a drawn square inside its label (null: outside the viewport, unknown).
      if (hit !== null && hit !== el) return;
    }
    // F1a: the name and id the look judged travel to the tick, which refuses a box that no longer carries them.
    remember.push({ form, selector: selectorOf(el), label: shownLabel.slice(0, 80), checked: el.checked === true,
      name: el.getAttribute('name') ?? null, id: el.getAttribute('id') ?? null });
  };

  const TEXT_TYPES = ['text', 'email', 'tel'];
  const NOT_ASKED = ['hidden', 'submit', 'button', 'image', 'reset', 'checkbox', 'radio'];
  const boxes = [];
  const submits = [];
  const asks = {};
  // One-character boxes per form: a row of them is a code entered a digit at a time (a structural sign, no words).
  const digits = {};
  // READER REMEDY (17 Nov): every box or choice the page asks a person for, by where it is and its label, never its
  // content. The op compares the look before its press with the looks after it: a NEW one is the page asking for more.
  const typed = [];
  // The boxes that ask for a one-time code, apart from the form's own boxes (nothing chooses a login's box among them).
  const codes = [];
  const CODE_NAMED = /(?:^|[^a-z])(?:otp|totp|mfa|2fa|one[\s_-]*time[\s_-]*(?:code|pass(?:word|code)?|pin)|(?:verification|security|authenticat(?:ion|or)|login|sign[\s_-]?in)[\s_-]*(?:app[\s_-]*)?code|passcode)(?:$|[^a-z])|^\s*(?:enter\s+(?:the\s+|your\s+)?)?(?:\d[\s-]*digit\s+)?code\s*[:*]?\s*$/iu;
  const codeBox = (el, form) => { if (codes.length < BOX_LIMIT && !disabled(el) && el.readOnly !== true) codes.push({ form, selector: selectorOf(el), label: labelOf(el) }); };
  // A masked box that asks for a one-time code is no password box: a password is never typed into it. ("Password or one-time
  // code", and a bank's "Passcode", stay a password's.)
  // The box's own shown label decides, and only when it says nothing but the code ("Enter OTP", "One-time password"): any
  // other word beside it, in any language ("Passwort oder OTP"), leaves it a password's, as it was before. A name or id
  // decides only where no label is shown.
  const CODE_SAID = /one[\s_-]*time[\s_-]*(?:code|pass(?:word|code)|pin)|(?:verification|authenticat(?:ion|or))[\s_-]*(?:app[\s_-]*)?code|(?<![a-z])(?:otp|totp|mfa|2fa)(?![a-z])/giu;
  const CODE_BESIDE = /(?<![a-z])(?:enter|please|your|the|an?|code|token|value|box|field|input|six|digits?)(?![a-z])|[^\p{L}]+/giu;
  const maskedCode = el => { const said = `${labelOf(el) ?? ''}`.replace(/([a-z])([A-Z])/gu, '$1 $2'), rest = said.replace(CODE_SAID, ' ');
    return rest !== said && rest.replace(CODE_BESIDE, '') === ''; };
  const hiddenPassword = [];
  const alertNodes = [];
  const contents = [];
  let otp = false;
  for (const { el, depth } of ordered) {
    const tag = el.localName;
    if (tag === 'input') {
      const type = `${el.type ?? ''}`.toLowerCase();
      const form = formOf(el);
      if (type === 'hidden') continue;
      const isShown = shown(el);
      if (type === 'password' && !isShown) { if (!hiddenPassword.includes(form)) hiddenPassword.push(form); continue; }
      if (type === 'checkbox' && meaningOnly) { rememberBox(el, form); continue; }
      if (!isShown) continue;
      if (type === 'checkbox') { rememberBox(el, form); continue; }
      if (type === 'submit' || type === 'image') {
        if (form !== -1) submits.push({ form, selector: selectorOf(el), label: controlLabel(el), disabled: disabled(el) });
        continue;
      }
      if (!['button', 'reset', 'checkbox'].includes(type) && typed.length < BOX_LIMIT && !disabled(el) && el.readOnly !== true
        && (type === 'password' || !searchLike(el))) typed.push({ form, selector: selectorOf(el), label: labelOf(el) });
      const tokens = tokensOf(el);
      if (tokens.includes('one-time-code')) { otp = true; asks[form] = (asks[form] ?? 0) + 1; if (el.getAttribute('maxlength') !== '1') codeBox(el, form); continue; }
      if (type === 'password' && !tokens.some(token => token.endsWith('-password')) && maskedCode(el)) { otp = true; asks[form] = (asks[form] ?? 0) + 1; codeBox(el, form); continue; }
      if ([...TEXT_TYPES, 'number'].includes(type) && el.getAttribute('maxlength') !== '1'
        && !tokens.some(token => token.startsWith('cc-') || token.endsWith('-password') || token === 'username')
        && [labelOf(el), attribute(el, 'name'), attribute(el, 'id'), el.getAttribute('placeholder')].some(said => CODE_NAMED.test(`${said ?? ''}`.replace(/([a-z])([A-Z])/gu, '$1 $2')))) codeBox(el, form);
      if ([...TEXT_TYPES, 'number'].includes(type) && el.getAttribute('maxlength') === '1') {
        digits[form] = (digits[form] ?? 0) + 1; asks[form] = (asks[form] ?? 0) + 1; continue;
      }
      if (type === 'password' || TEXT_TYPES.includes(type)) {
        if (boxes.length >= BOX_LIMIT) { capped = true; continue; }
        const held = typeof el.value === 'string' ? el.value : '';
        if (held.length >= 3) contents.push(held);
        // EDGEFRAMES F4: a text box masked with CSS (-webkit-text-security) shows dots as a password box does (`masked`);
        // a read-only box that is not disabled and whose own onfocus attribute may open it (`readOnly`: the write focuses it
        // and checks again); any other read-only box is not writable, as before.
        let masked = false;
        if (type !== 'password') {
          try { const mask = getComputedStyle(el).getPropertyValue('-webkit-text-security').trim(); masked = mask !== '' && mask !== 'none'; } catch { masked = false; }
        }
        boxes.push({ kind: type === 'password' ? 'password' : 'text', type, tokens,
          writable: !disabled(el) && el.readOnly !== true, empty: held.length === 0, form, shadow: depth,
          ...(masked ? { masked: true } : {}), ...(!disabled(el) && el.readOnly === true && (el.getAttribute('onfocus') !== null || el.getAttribute('onfocusin') !== null) ? { readOnly: true } : {}),
          selector: selectorOf(el), label: labelOf(el), name: attribute(el, 'name'), id: attribute(el, 'id'),
          search: type !== 'password' && searchLike(el),
          numeric: type === 'tel' || ['numeric', 'decimal'].includes(`${el.getAttribute('inputmode') ?? ''}`.toLowerCase()),
          // Whether the page marks the box invalid: its own flag, or, for a box that holds something, the browser's
          // constraint check (an e-mail box holding no e-mail address). A yes or no only: never the value or a message.
          invalid: el.getAttribute('aria-invalid') === 'true' || (held.length > 0 && (() => { try { return el.matches(':invalid'); } catch { return false; } })()) });
        const says = el.getAttribute('aria-errormessage');
        if (says && el.getAttribute('aria-invalid') === 'true') {
          const root = el.getRootNode?.() ?? document;
          for (const id of says.split(/\s+/u).filter(Boolean).slice(0, 2)) {
            const node = root.getElementById?.(id) ?? document.getElementById(id);
            if (node) alertNodes.push(node);
          }
        }
        continue;
      }
      if (!NOT_ASKED.includes(type)) asks[form] = (asks[form] ?? 0) + 1;
      continue;
    }
    if (tag === 'textarea' || tag === 'select') {
      if (shown(el)) {
        const form = formOf(el); asks[form] = (asks[form] ?? 0) + 1;
        if (tag === 'textarea' && typed.length < BOX_LIMIT && !disabled(el) && el.readOnly !== true) typed.push({ form, selector: selectorOf(el), label: labelOf(el) });
      }
      continue;
    }
    if (tag === 'button') {
      const form = formOf(el);
      if (form !== -1 && `${el.type ?? ''}`.toLowerCase() === 'submit' && shown(el)) {
        submits.push({ form, selector: selectorOf(el), label: controlLabel(el), disabled: disabled(el) });
      }
      continue;
    }
    alertNodes.push(el);
  }
  // Four or more one-character boxes in one form: a code step (real browser, 17 Nov: a provider's six digit boxes after
  // the password were read as "signed in").
  if (Object.values(digits).some(count => count >= 4)) otp = true;
  // The same without a one-character limit: four or more numeric boxes (tel, number, or a numeric keyboard) in one form
  // that holds no password box. A phone-number username is one box; split phone or date fields are three.
  const numericForms = {};
  for (const row of boxes) if (row.kind !== 'password' && row.numeric === true) numericForms[row.form] = (numericForms[row.form] ?? 0) + 1;
  const passwordForms = new Set(boxes.filter(row => row.kind === 'password').map(row => row.form));
  if (Object.entries(numericForms).some(([form, count]) => count >= 4 && !passwordForms.has(Number(form)) && !hiddenPassword.includes(Number(form)))) otp = true;

  // The page's own words for a refusal, with whatever any box holds cut out of them: a page that repeats
  // what was typed never hands it back through this read.
  const alerts = [];
  for (const node of alertNodes) {
    if (alerts.length >= 3) break;
    if (!shown(node)) continue;
    let words = text(node.innerText ?? node.textContent);
    if (!words) continue;
    for (const held of contents) {
      const lowered = held.toLowerCase();
      for (let at = words.toLowerCase().indexOf(lowered); at !== -1; at = words.toLowerCase().indexOf(lowered)) {
        words = `${words.slice(0, at)}[…]${words.slice(at + held.length)}`;
      }
    }
    words = words.slice(0, 200);
    if (!alerts.includes(words)) alerts.push(words);
  }
  // T4 (a reviewer 15:19Z point 3; F3 ruled 16:11Z): whether this page STATES that it asks to trust this device, by its own
  // narrow rule (a statement may not over-match; a refusal may): "trust" or "remember" this/the device, browser or computer
  // in a heading, legend or button; or "don't ask (me) again on this/the device, browser or computer" there or in a label.
  // Never a bare "N days", "remember me" or a bare "don't ask again"; another language says nothing. CONNECT27's refusal
  // rule (SIGN_IN_SESSION_RULES.deviceTrust) is not this rule and is unchanged. A yes or no leaves the page, never its words.
  // ATTACK-D2a round 2 (T5a, T5b): the WHOLE text of the element is the statement (a closing ? . or ! allowed), never a
  // phrase inside it ("Can I trust this browser?", "Remember this browser's choices" are not one).
  const TRUST_STATED = /^(?:trust|remember)\s+(?:this|the)\s+(?:device|browser|computer)\s*[?.!]?$/iu;
  const ASK_AGAIN_STATED = /^(?:do not|don['’]?t)\s+ask(?:\s+me)?\s+again\s+on\s+(?:this|the)\s+(?:device|browser|computer)\s*[?.!]?$/iu;
  let deviceTrust = false;
  try {
    const said = selector => [...document.querySelectorAll(selector)].slice(0, 80).filter(node => shown(node))
      .map(node => text(node.innerText ?? node.textContent));
    const statements = said('h1, h2, h3, [role="heading"], legend, button');
    deviceTrust = statements.some(words => TRUST_STATED.test(words) || ASK_AGAIN_STATED.test(words))
      || said('label').some(words => ASK_AGAIN_STATED.test(words));
  } catch { deviceTrust = false; }
  // PROVIDERHINT01428: the shown buttons and links of this document whose words name a sign-in provider ("Continue with
  // Google"), at most eight, each at most 80 characters: what signIn's own look saw, for the account offer's provider line.
  // Read only, never pressed.
  let providerControls = [];
  try {
    const named = [];
    for (const node of [...document.querySelectorAll('button, a[href], [role="button"], input[type="submit"], input[type="button"]')].slice(0, 400)) {
      const words = text(node.innerText ?? node.textContent) || text(node.value) || text(node.getAttribute('aria-label'));
      if (!words || words.length > 80 || !/\b(?:google|microsoft|github|apple)\b/iu.test(words) || named.includes(words) || !shown(node)) continue;
      named.push(words);
      if (named.length >= 8) break;
    }
    providerControls = named;
  } catch { providerControls = []; }
  // A page that says it sent a code (by text or mail) wants THAT code: an authenticator's would be a wrong one. Yes or no
  // leaves the page, never its words.
  let codeSent = false;
  if (codes.length > 0) try {
    const words = text(`${document.body?.innerText ?? ''}`.slice(0, 6_000));
    // Said outright: the site has sent one. That holds beside any mention of an authenticator app.
    const SENT = /\b(?:we(?:['\u2019]ve| have)?|has been|have been|was|were|just)\s+(?:just\s+)?(?:sent|texted|e-?mailed|messaged|called)\b|\b(?:sent|texted|e-?mailed|messaged|delivered)\b[^.!?]{0,40}\b(?:ending|ends) (?:in|with)\b|\b(?:check|open) your (?:phone|e-?mail|inbox|text messages|messages)\b/iu;
    // Any sign of a delivered code, in the languages these pages are met in. Too much of it only asks the person, as before;
    // too little types a wrong code on his account. A page that names an authenticator app is let through by these.
    const CODE = '(?:code|passcode|kode|kod|c[o\u00f3]digo|codice|\u043a\u043e\u0434|\u30b3\u30fc\u30c9|\u9a8c\u8bc1\u7801|\u9a57\u8b49\u78bc)';
    const DELIVERED = '(?:sent|send|sending|texted|e-?mailed|messaged|delivered|received|on its way|gesendet|geschickt|zugesandt|gesandt|erhalten|envoy[e\u00e9]|re[c\u00e7]u|enviad[oa]|enviamos|recibid[oa]|recebid[oa]|recebeu|recibiste|inviat[oa]|ricevut[oa]|verzonden|verstuurd|gestuurd|ontvangen|wys\u0142a|otrzyma|\u043e\u0442\u043f\u0440\u0430\u0432|\u9001\u4fe1|\u53d1\u9001|\u767c\u9001|e-?mail|mail|courriel|correo|posta)';
    const HINTS = new RegExp(`${CODE}[^.!?]{0,80}${DELIVERED}|${DELIVERED}[^.!?]{0,80}${CODE}|(?<![a-z])sms(?![a-z])|\\btext message|\\b(?:voice|phone) call\\b|\\bcalled you\\b|(?<![a-z])(?:resend|send (?:it |the code |a new code )?again|erneut senden|renvoyer|reenviar|opnieuw verzenden|invia di nuovo)(?![a-z])|[*\u2022x]{2,}[ -]?\\d{2,4}(?!\\d)`, 'iu');
    const APP = /\bauthenticat(?:or|ion)[\s-]*app|\bauthenticator\b|\bauthentifizierungs?-?app|\bauthenticatie-?app|application d['\u2019]authentification|aplicaci[o\u00f3]n de autenticaci[o\u00f3]n|aplicativo (?:de )?autentica|app di autenticazione|\bauthy\b|\btwo-factor app\b|\bcode\b[^.!?]{0,40}\b(?:from|in|by) your (?:[a-z0-9-]+ )?app\b/iu;
    // An app named only as the OTHER way (a link or button, "use your authenticator app instead") does not make it an app's page.
    let own = words;
    for (const node of [...document.querySelectorAll('a, button, [role="button"], [role="link"], option')].slice(0, 200)) { const name = text(node.innerText ?? node.textContent); if (name.length > 3) own = own.split(name).join(' . '); }
    own = own.split(/[.!?]\s/u).filter(part => !/\b(?:instead|another|other|alternativ\w*|stattdessen|andere\w*|autre|plut[o\u00f4]t|otr[ao]|en su lugar|outr[ao]|altro|invece|ander\w*)\b/iu.test(part)).join('. ');
    codeSent = SENT.test(words) || (HINTS.test(words) && !APP.test(own));
  } catch { codeSent = true; }
  return { v: 1, origin: `${globalThis.location?.origin ?? ''}`, boxes, submits, asks, hiddenPassword, ...(codes.length ? { codes, ...(codeSent ? { codeSent: true } : {}) } : {}),
    forms: forms.size, otp, alerts, capped, typed, ...(remember.length ? { remember } : {}), ...(deviceTrust ? { deviceTrust: true } : {}),
    providerControls };
}

/**
 * Page side. Called with the element that HOLDS a frame, in its parent's isolated world.
 * @returns {{selector: string|null, tag: string}} a selector checked to name that one element, else null
 */
export function signInFrameOwnerInDocument(element) {
  const cssString = value => `"${`${value}`.replace(/["\\\x00-\x1f\x7f]/gu, character => `\\${character.codePointAt(0).toString(16)} `)}"`;
  const tag = `${element?.localName ?? ''}`;
  if (tag !== 'iframe' || element.ownerDocument !== document || !element.isConnected) return { selector: null, tag };
  const roots = [document];
  for (let at = 0; at < roots.length && roots.length < 64; at += 1) {
    let all;
    try { all = roots[at].querySelectorAll('*'); } catch { continue; }
    let seen = 0;
    for (const el of all) {
      if ((seen += 1) > 6000) break;
      if (el.shadowRoot && roots.length < 64) roots.push(el.shadowRoot);
    }
  }
  const deepCount = selector => {
    let count = 0;
    for (const root of roots) {
      try { count += root.querySelectorAll(selector).length; } catch { return Infinity; }
    }
    return count;
  };
  const id = element.getAttribute('id');
  if (id) {
    const byId = `iframe[id=${cssString(id)}]`;
    if (byId.length <= 1024 && deepCount(byId) === 1) return { selector: byId, tag };
  }
  if (element.getRootNode() !== document) return { selector: null, tag };
  // Its position among its iframe siblings, down from the document (or from the nearest holder with a unique id).
  const parts = [];
  for (let at = element; at && at.nodeType === 1; at = at.parentElement) {
    const anchor = at !== element ? at.getAttribute('id') : null;
    if (anchor) {
      const head = `${at.localName}[id=${cssString(anchor)}]`;
      if (deepCount(head) === 1) { parts.unshift(head); break; }
    }
    const same = at.parentElement ? [...at.parentElement.children].filter(row => row.localName === at.localName) : [at];
    parts.unshift(`${at.localName}:nth-of-type(${same.indexOf(at) + 1})`);
  }
  const path = parts.join(' > ');
  if (path.length > 1024) return { selector: null, tag };
  let found;
  try { found = document.querySelectorAll(path); } catch { return { selector: null, tag }; }
  return { selector: found.length === 1 && found[0] === element && deepCount(path) === 1 ? path : null, tag };
}

/**
 * Page side (CAPTCHASOLVE1112 A2 and D3, 11 Dec 2026). Called in a document's isolated world with `{ selector }`, a
 * selector that names one element of that document (the sign-in press's control, or a frame's owner element): the nearest
 * ancestor of it that is a form or a dialog (`dialog`, `[role="dialog"]`, `[aria-modal="true"]`), climbing through OPEN
 * shadow roots (a closed root ends the climb), as a selector checked to name that one container. `kind` says which it is.
 * A read for the driver: nothing here admits anything, and a page that gives no answer reads as no container.
 * @returns {{kind: string|null, selector: string|null}}
 */
export function elementContainerInDocument(argument) {
  const cssString = value => `"${`${value}`.replace(/["\\\x00-\x1f\x7f]/gu, character => `\\${character.codePointAt(0).toString(16)} `)}"`;
  const roots = [document];
  for (let at = 0; at < roots.length && roots.length < 64; at += 1) {
    let all;
    try { all = roots[at].querySelectorAll('*'); } catch { continue; }
    let seen = 0;
    for (const el of all) {
      if ((seen += 1) > 6000) break;
      if (el.shadowRoot && roots.length < 64) roots.push(el.shadowRoot);
    }
  }
  const deepCount = selector => {
    let count = 0;
    for (const root of roots) {
      try { count += root.querySelectorAll(selector).length; } catch { return Infinity; }
    }
    return count;
  };
  const none = { kind: null, selector: null };
  const wanted = `${argument?.selector ?? ''}`;
  let element = null;
  if (wanted) {
    try {
      const found = roots.flatMap(root => [...root.querySelectorAll(wanted)]);
      if (found.length === 1) element = found[0];
    } catch { return none; }
  }
  if (!element) return none;
  let container = null;
  for (let at = element, depth = 0; at && depth < 64; depth += 1) {
    const found = typeof at.closest === 'function' ? at.closest('form, dialog, [role="dialog"], [aria-modal="true"]') : null;
    if (found) { container = found; break; }
    // The host of an OPEN shadow root is reached; a closed root keeps what is inside it to itself.
    const root = at.getRootNode?.();
    at = root && root.host ? root.host : null;
  }
  if (!container) return none;
  const kind = container.localName === 'form' ? 'form' : 'dialog';
  const id = container.getAttribute('id');
  if (id) {
    const byId = `${container.localName}[id=${cssString(id)}]`;
    if (byId.length <= 1024 && deepCount(byId) === 1) return { kind, selector: byId };
  }
  if (container.getRootNode() !== document) return { kind, selector: null };
  const parts = [];
  for (let at = container; at && at.nodeType === 1; at = at.parentElement) {
    const anchor = at !== container ? at.getAttribute('id') : null;
    if (anchor) {
      const head = `${at.localName}[id=${cssString(anchor)}]`;
      if (deepCount(head) === 1) { parts.unshift(head); break; }
    }
    const same = at.parentElement ? [...at.parentElement.children].filter(row => row.localName === at.localName) : [at];
    parts.unshift(`${at.localName}:nth-of-type(${same.indexOf(at) + 1})`);
  }
  const path = parts.join(' > ');
  if (path.length > 1024) return { kind, selector: null };
  let found;
  try { found = document.querySelectorAll(path); } catch { return { kind, selector: null }; }
  return { kind, selector: found.length === 1 && found[0] === container && deepCount(path) === 1 ? path : null };
}

/**
 * Page side (CAPTCHASOLVE1112 D3, the two-box pick; 11 Dec 2026). Called in the PRESSED CONTROL'S own document, in its
 * isolated world, two ways: with one argument `{ control, owner }` (two selectors of that document: the control being
 * pressed, and the frame element of the box's frame at this document's level), or on the box's own element with
 * `{ control, self: true }` when the box is in this document. Answers how their containers stand to each other: the
 * nearest form or dialog above each, through OPEN shadow roots (a closed root ends the climb).
 *   'same'          one element
 *   'nested'        one holds the other (the control in a form inside a dialog, the box's frame in the dialog)
 *   'different'     both have one, and neither holds the other
 *   'control-none'  the control has no form or dialog above it: never a match (an absent container equals nothing)
 *   'owner-none'    the box's side has none
 *   'missing'       the document does not hold what a selector names, or names it twice
 * A read for the driver: nothing here admits anything.
 * @returns {'same'|'nested'|'different'|'control-none'|'owner-none'|'missing'}
 */
export function containerRelationInDocument(first, second) {
  // (element, argument) from a locator's evaluate; (argument) from a frame reader.
  const onElement = second !== undefined && second !== null && typeof second === 'object';
  const argument = onElement ? second : first;
  const element = onElement ? first : null;
  const roots = [document];
  for (let at = 0; at < roots.length && roots.length < 64; at += 1) {
    let all;
    try { all = roots[at].querySelectorAll('*'); } catch { continue; }
    let seen = 0;
    for (const el of all) {
      if ((seen += 1) > 6000) break;
      if (el.shadowRoot && roots.length < 64) roots.push(el.shadowRoot);
    }
  }
  const one = selector => {
    const wanted = `${selector ?? ''}`;
    if (!wanted) return null;
    try {
      const found = roots.flatMap(root => [...root.querySelectorAll(wanted)]);
      return found.length === 1 ? found[0] : null;
    } catch { return null; }
  };
  const nearest = start => {
    for (let at = start, depth = 0; at && depth < 64; depth += 1) {
      const found = typeof at.closest === 'function' ? at.closest('form, dialog, [role="dialog"], [aria-modal="true"]') : null;
      if (found) return found;
      // The host of an OPEN shadow root is reached; a closed root keeps what is inside it to itself.
      const root = at.getRootNode?.();
      at = root && root.host ? root.host : null;
    }
    return null;
  };
  const control = one(argument?.control);
  const owner = argument?.self === true && element && element.isConnected ? element : one(argument?.owner);
  if (!control || !owner) return 'missing';
  const a = nearest(control);
  const b = nearest(owner);
  if (!a) return argument?.strictControl === true && b ? 'different' : 'control-none';
  if (!b) return 'owner-none';
  if (a === b) return 'same';
  return a.contains(b) || b.contains(a) ? 'nested' : 'different';
}

/**
 * Page side (CAPTCHASOLVE1112 part 2, the click-time frame check; row 2.9's correction). Called ON a frame's element, in that
 * frame's PARENT document and its isolated world (the element is reached by its backend id, so a frame element inside a CLOSED
 * shadow root is asked too, where no selector names it), with `{ dx, dy }`: the click's point in the FRAME's own viewport
 * coordinates (what a read of the box inside its frame gives, plus the point's offset inside the box). The parent does not know
 * where its frame stands on the page, so a page-viewport point could not be asked of it: the frame element's own rectangle in
 * its parent is added here, and the topmost element of the parent's document at that point must be this frame element or the
 * host it is reached through. `document.elementFromPoint` answers in the document's own tree (a node inside a shadow root is
 * answered as its host), so the element is climbed through its roots to the host that stands in the document. The page's own
 * overrides in its main world do not reach this read.
 * @returns {boolean}
 */
export function widgetFrameAtPointInDocument(dx, dy) {
  if (!Number.isFinite(dx) || !Number.isFinite(dy)) return false;
  const rect = this && typeof this.getBoundingClientRect === 'function' ? this.getBoundingClientRect() : null;
  if (!rect) return false;
  // The child's point in its own CSS pixels maps through this element's content box and the scale it is rendered at
  // (a CSS transform, the page's zoom): the content origin is the border-box origin plus the border, scaled.
  const style = typeof globalThis.getComputedStyle === 'function' ? globalThis.getComputedStyle(this) : null;
  const scaleX = this.offsetWidth > 0 ? rect.width / this.offsetWidth : 1;
  const scaleY = this.offsetHeight > 0 ? rect.height / this.offsetHeight : 1;
  const insetX = ((Number.parseFloat(style?.borderLeftWidth) || 0) + (Number.parseFloat(style?.paddingLeft) || 0)) * scaleX;
  const insetY = ((Number.parseFloat(style?.borderTopWidth) || 0) + (Number.parseFloat(style?.paddingTop) || 0)) * scaleY;
  const at = document.elementFromPoint(rect.x + insetX + dx * scaleX, rect.y + insetY + dy * scaleY);
  let outer = this;
  for (let depth = 0; depth < 8 && outer && typeof outer.getRootNode === 'function'; depth += 1) {
    const root = outer.getRootNode();
    if (!root || !root.host) break;
    outer = root.host;
  }
  return at !== null && outer !== null && at === outer;
}

/**
 * Page side (CAPTCHASOLVE1112 A4). Called ON a control, in its own document's isolated world: a selector checked to name that
 * one element (its id, else its name with its tag for a form control, else its place from the nearest holder with a unique id,
 * or from the document), and whether the control is one a press of which is known to send nothing: a link with an href, a
 * checkbox, a radio or other toggle, a text input, a textarea, a select. A button (of any type), and an input that takes Enter,
 * wait: their press may submit. A read for the driver; nothing here admits anything.
 * @returns {{selector: string|null, sendsNothing: boolean}}
 */
export function elementSelectorInDocument(element) {
  const cssString = value => `"${`${value}`.replace(/["\\\x00-\x1f\x7f]/gu, character => `\\${character.codePointAt(0).toString(16)} `)}"`;
  const isTextInput = !!element && typeof element.matches === 'function' && element.matches(
    'input[type="text"], input[type="password"], input[type="search"], input[type="email"], input[type="tel"], input[type="url"], input[type="number"], input:not([type]), textarea, select, [contenteditable="true"], [contenteditable=""]');
  const sendsNothing = isTextInput || (!!element && typeof element.matches === 'function' && element.matches(
    'a[href], input[type="checkbox"], input[type="radio"], [role="checkbox"], [role="radio"], [role="switch"], [role="toggle"], [role="tab"]'));
  if (!element || element.nodeType !== 1 || !element.isConnected) return { selector: null, sendsNothing, isTextInput };
  const roots = [document];
  for (let at = 0; at < roots.length && roots.length < 64; at += 1) {
    let all;
    try { all = roots[at].querySelectorAll('*'); } catch { continue; }
    let seen = 0;
    for (const el of all) {
      if ((seen += 1) > 6000) break;
      if (el.shadowRoot && roots.length < 64) roots.push(el.shadowRoot);
    }
  }
  const deepCount = selector => {
    let count = 0;
    for (const root of roots) {
      try { count += root.querySelectorAll(selector).length; } catch { return Infinity; }
    }
    return count;
  };
  const id = element.getAttribute('id');
  if (id) {
    const byId = `${element.localName}[id=${cssString(id)}]`;
    if (byId.length <= 1024 && deepCount(byId) === 1) return { selector: byId, sendsNothing, isTextInput };
  }
  const name = element.getAttribute('name');
  if (name) {
    const byName = `${element.localName}[name=${cssString(name)}]`;
    if (byName.length <= 1024 && deepCount(byName) === 1) return { selector: byName, sendsNothing, isTextInput };
  }
  if (element.getRootNode() !== document) return { selector: null, sendsNothing, isTextInput };
  const parts = [];
  for (let at = element; at && at.nodeType === 1; at = at.parentElement) {
    const anchor = at !== element ? at.getAttribute('id') : null;
    if (anchor) {
      const head = `${at.localName}[id=${cssString(anchor)}]`;
      if (deepCount(head) === 1) { parts.unshift(head); break; }
    }
    const same = at.parentElement ? [...at.parentElement.children].filter(row => row.localName === at.localName) : [at];
    parts.unshift(`${at.localName}:nth-of-type(${same.indexOf(at) + 1})`);
  }
  const path = parts.join(' > ');
  if (path.length > 1024) return { selector: null, sendsNothing, isTextInput };
  let found;
  try { found = document.querySelectorAll(path); } catch { return { selector: null, sendsNothing, isTextInput }; }
  return { selector: found.length === 1 && found[0] === element && deepCount(path) === 1 ? path : null, sendsNothing, isTextInput };
}

/**
 * Page side (CAPTCHASOLVE1112 A4). Selector for the element that holds focus in this document (descending through open
 * shadow roots; null when focus is on body/html or nothing), for `pressKey('Enter')` without a label. Uses the same
 * selector rules as `elementSelectorInDocument`.
 * @returns {{selector: string|null, sendsNothing: boolean}|null}
 */
export function focusedElementSelectorInDocument() {
  let active = document.activeElement;
  while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
  if (!active || active === document.body || active === document.documentElement) return null;
  const cssString = value => `"${`${value}`.replace(/["\\\x00-\x1f\x7f]/gu, character => `\\${character.codePointAt(0).toString(16)} `)}"`;
  if (active.nodeType !== 1 || !active.isConnected) return null;
  const roots = [document];
  for (let at = 0; at < roots.length && roots.length < 64; at += 1) {
    let all;
    try { all = roots[at].querySelectorAll('*'); } catch { continue; }
    let seen = 0;
    for (const el of all) {
      if ((seen += 1) > 6000) break;
      if (el.shadowRoot && roots.length < 64) roots.push(el.shadowRoot);
    }
  }
  const deepCount = selector => {
    let count = 0;
    for (const root of roots) {
      try { count += root.querySelectorAll(selector).length; } catch { return Infinity; }
    }
    return count;
  };
  const id = active.getAttribute('id');
  if (id) {
    const byId = `${active.localName}[id=${cssString(id)}]`;
    if (byId.length <= 1024 && deepCount(byId) === 1) return { selector: byId, sendsNothing: false };
  }
  const name = active.getAttribute('name');
  if (name) {
    const byName = `${active.localName}[name=${cssString(name)}]`;
    if (byName.length <= 1024 && deepCount(byName) === 1) return { selector: byName, sendsNothing: false };
  }
  if (active.getRootNode() !== document) return null;
  const parts = [];
  for (let at = active; at && at.nodeType === 1; at = at.parentElement) {
    const anchor = at !== active ? at.getAttribute('id') : null;
    if (anchor) {
      const head = `${at.localName}[id=${cssString(anchor)}]`;
      if (deepCount(head) === 1) { parts.unshift(head); break; }
    }
    const same = at.parentElement ? [...at.parentElement.children].filter(row => row.localName === at.localName) : [at];
    parts.unshift(`${at.localName}:nth-of-type(${same.indexOf(at) + 1})`);
  }
  const path = parts.join(' > ');
  if (path.length > 1024) return null;
  let found;
  try { found = document.querySelectorAll(path); } catch { return null; }
  return found.length === 1 && found[0] === active && deepCount(path) === 1 ? { selector: path, sendsNothing: false } : null;
}

/* eslint-enable no-undef */

// ---- the pure chooser ----

const normalized = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 128).toLowerCase();
// A frame the existing pin can admit: the page itself, or a direct child whose document has an origin of its own.
const admissibleOrigin = origin => {
  try {
    const url = new URL(origin);
    return url.origin === origin && (url.protocol === 'https:' || (url.protocol === 'http:'
      && (url.hostname === 'localhost' || url.hostname.endsWith('.localhost') || /^127(?:\.[0-9]{1,3}){3}$/u.test(url.hostname) || url.hostname === '[::1]')));
  } catch { return false; }
};
// R1: a sign-in password box. `autocomplete` is a token list.
const signInPassword = box => box.kind === 'password' && !box.tokens.includes('new-password')
  && !box.tokens.includes('one-time-code') && !box.tokens.some(token => token.startsWith('cc-'));

function groupsOf(frame) {
  const facts = frame.facts;
  const byForm = new Map();
  for (const [order, box] of facts.boxes.entries()) {
    if (!byForm.has(box.form)) byForm.set(box.form, { frame, form: box.form, boxes: [] });
    byForm.get(box.form).boxes.push({ ...box, order });
  }
  return [...byForm.values()].map(group => ({ ...group,
    passwords: group.boxes.filter(box => box.kind === 'password'),
    texts: group.boxes.filter(box => box.kind === 'text' && box.search !== true),
    submits: (facts.submits ?? []).filter(row => row.form === group.form),
    asks: facts.asks?.[group.form] ?? 0,
    hiddenPassword: (facts.hiddenPassword ?? []).includes(group.form) }));
}

// R3: in the password box's own form, the box that declares `username`, else the last text-like box before it.
function usernameFor(group, password) {
  const before = group.texts.filter(box => box.order < password.order);
  const declared = before.filter(box => box.tokens.includes('username'));
  const chosen = declared.length ? declared[declared.length - 1] : before[before.length - 1] ?? null;
  // (EDGEFRAMES F4: an empty read-only box whose onfocus attribute may open it is one the write may open by focusing it.)
  return chosen && (chosen.writable || (chosen.readOnly === true && chosen.empty === true)) ? chosen : null;
}
// R6: the form's own structural submit, when there is exactly one. Otherwise Enter (null).
const submitFor = group => (group.form !== -1 && group.submits.length === 1 && typeof group.submits[0].selector === 'string'
  ? group.submits[0] : null);

function frameOf(frame) {
  return { index: frame.index, main: frame.main === true, name: frame.main === true ? null : frame.name ?? null,
    origin: frame.origin ?? null, selector: frame.selector ?? null, depth: frame.depth ?? (frame.main === true ? 0 : 1),
    // LINKTRAPS (R7): a frame inside a frame is reached by its chain, outermost first (each iframe's selector and origin).
    ...(Array.isArray(frame.chain) ? { chain: frame.chain.map(level => ({ selector: level.selector, origin: level.origin })) } : {}) };
}
const boxOf = box => (box ? { selector: box.selector, label: box.label, empty: box.empty === true, writable: box.writable === true,
  kind: box.kind, invalid: box.invalid === true, ...(box.readOnly === true ? { readOnly: true } : {}) } : null);

/**
 * Where the login goes, or why the op will not choose.
 *
 * @param {{frames: Array, framesUnread?: number}} surface the runtime's read of the page and its frames
 * @param {{fields?: {username?: string, password?: string}}} [options] boxes the caller named
 * @returns {{kind: string, reason?: string, frame?: object, username?: object|null, password?: object|null,
 *   submit?: object|null, shows: Array, forms: number, otp: boolean, alerts: string[], framesUnread: number}}
 */
export function chooseSignInFields(surface, { fields = null } = {}) {
  const frames = (Array.isArray(surface?.frames) ? surface.frames : []).filter(frame => frame?.facts && Array.isArray(frame.facts.boxes));
  const framesUnread = Number.isSafeInteger(surface?.framesUnread) ? surface.framesUnread : 0;
  const groups = frames.flatMap(groupsOf);
  const shows = frames.map(frame => ({ frame: frame.main === true ? null : frame.name ?? `frame ${frame.index}`,
    labels: frame.facts.boxes.map(box => box.label).filter(Boolean).slice(0, 6) })).filter(row => row.labels.length > 0);
  const otp = frames.some(frame => frame.facts.otp === true);
  const alerts = [...new Set(frames.flatMap(frame => frame.facts.alerts ?? []))].slice(0, 3);
  const base = { shows, otp, alerts, framesUnread, forms: 0 };
  const answer = (kind, more = {}) => ({ kind, ...base, ...more });

  // The frame and the boxes must be ones the existing pin can address (contract 4a).
  const reachable = (group, boxes) => {
    const frame = group.frame;
    if (frame.main !== true) {
      // LINKTRAPS (R7): a nested frame is reachable when the look gave its whole chain (at most four levels); the broker pin
      // then checks every level's own origin (R1/R3) and the release gate decides on all of them.
      if ((frame.depth ?? 1) > 1 && !(Array.isArray(frame.chain) && frame.chain.length === frame.depth && frame.chain.length <= 4
        && frame.chain.every(level => typeof level?.selector === 'string' && admissibleOrigin(level.origin)))) return answer('nested', { frame: frameOf(frame) });
      const chained = (frame.depth ?? 1) > 1;
      if ((!chained && typeof frame.selector !== 'string') || !admissibleOrigin(frame.origin)) {
        return answer('unreachable', { frame: frameOf(frame), label: frame.name ?? `frame ${frame.index}`, what: 'frame' });
      }
    }
    for (const box of boxes) {
      if (box && typeof box.selector !== 'string') return answer('unreachable', { frame: frameOf(frame), label: box.label || box.kind, what: 'box' });
    }
    return null;
  };
  const decided = (kind, group, { username = null, password = null }) => {
    const refusal = reachable(group, [username, password]);
    if (refusal) return refusal;
    return answer(kind, { frame: frameOf(group.frame), username: boxOf(username), password: boxOf(password),
      submit: (submit => (submit ? { selector: submit.selector, label: submit.label, disabled: submit.disabled === true } : null))(submitFor(group)),
      forms: 1 });
  };

  // ---- the caller named the boxes ----
  if (fields !== null && fields !== undefined) {
    const named = {};
    for (const key of ['username', 'password']) {
      if (fields[key] === undefined) continue;
      const wanted = normalized(fields[key]);
      const matches = groups.flatMap(group => group.boxes.filter(box => wanted !== ''
        && (normalized(box.label) === wanted || normalized(box.name) === wanted || normalized(box.id) === wanted))
        .map(box => ({ group, box })));
      if (matches.length === 0) return answer('none', { reason: 'field_unmatched', field: fields[key] });
      if (matches.length > 1) return answer('ambiguous', { reason: 'field_ambiguous', field: fields[key], forms: matches.length });
      named[key] = matches[0];
    }
    // (EDGEFRAMES F4: a text box masked with CSS, named by the caller, is taken as the password box it shows itself as.)
    if (named.password && named.password.box.kind !== 'password' && named.password.box.masked !== true) return answer('none', { reason: 'field_not_password', field: fields.password });
    if (named.username && named.username.box.kind !== 'text') return answer('none', { reason: 'field_not_text', field: fields.username });
    if (named.username && named.password) {
      if (named.username.group.frame !== named.password.group.frame) return answer('ambiguous', { reason: 'fields_in_two_frames', forms: 2 });
      return decided('credentials', named.password.group, { username: named.username.box, password: named.password.box });
    }
    if (named.password) {
      const username = usernameFor(named.password.group, named.password.box);
      return decided(username ? 'credentials' : 'password_only', named.password.group, { username, password: named.password.box });
    }
    if (named.username) {
      const group = named.username.group;
      const passwords = group.passwords.filter(signInPassword);
      if (group.passwords.length === 1 && passwords.length === 1) return decided('credentials', group, { username: named.username.box, password: passwords[0] });
      return decided('username_only', group, { username: named.username.box });
    }
    return answer('none', { reason: 'field_unmatched' });
  }

  // ---- R1, R2, R4: exactly one form with exactly one sign-in password box ----
  const withPassword = groups.filter(group => group.passwords.length > 0);
  const signIn = withPassword.filter(group => group.passwords.length === 1 && signInPassword(group.passwords[0]));
  // EDGEFRAMES F6 (the sweep's sibling item): each frame among them is named as candidates name it (its own document's origin
  // and its name), so the refusal says which is which; nothing is chosen between them.
  if (signIn.length > 1) {
    const framed = signIn.filter(group => group.frame.main !== true).slice(0, 6)
      .map(group => ({ frame: typeof group.frame.origin === 'string' ? group.frame.origin : null,
        frameName: group.frame.frameName ?? group.frame.name ?? `frame ${group.frame.index}` }));
    return answer('ambiguous', { reason: 'several_forms', forms: signIn.length, ...(framed.length ? { framed } : {}) });
  }
  if (signIn.length === 1) {
    const group = signIn[0];
    const password = group.passwords[0];
    const username = usernameFor(group, password);
    return decided(username ? 'credentials' : 'password_only', group, { username, password });
  }
  // A password box is shown but none is a sign-in's (two of them, or a new-password one): never a username-only step.
  if (withPassword.length > 0) return answer('none', { reason: 'not_a_sign_in_form' });

  // ---- R5: a username-only first step. Each tier decides when it holds exactly one form. ----
  // READER REMEDY (17 Nov): the last two tiers (an e-mail box; a lone box with its one button) are as true of a
  // newsletter, a site search or a contact form as of a sign-in step. Their answer is marked `weak`: the op takes it
  // only when the engine's own reading of the page (observe: credential_form) says sign-in, or when `fields` names it.
  const lone = groups.filter(group => group.texts.length === 1 && group.texts[0].writable === true);
  const tiers = [
    lone.filter(group => group.hiddenPassword),
    lone.filter(group => group.texts[0].tokens.includes('username')),
    lone.filter(group => group.texts[0].tokens.includes('email') || group.texts[0].type === 'email'),
    lone.filter(group => group.form !== -1 && group.asks === 0 && group.submits.length === 1),
  ];
  for (const [index, tier] of tiers.entries()) {
    if (tier.length > 1) return answer('ambiguous', { reason: 'several_forms', forms: tier.length });
    if (tier.length === 1) {
      const step = decided('username_only', tier[0], { username: tier[0].texts[0] });
      return index >= 2 && step.kind === 'username_only' ? { ...step, weak: true } : step;
    }
  }
  return answer('none', { reason: 'no_sign_in_form' });
}
