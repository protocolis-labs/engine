// Shared by describe's person-help route and the image scene in the isolated world.
// Plain reads find a box, picture and container. A retained entry identifies that
// same check on later reads. Only a person's interaction samples canvas content.
export function typedCheckInPage(root, want) {
  const STRONG = /captcha|\b(?:characters?|letters|text|words?|numbers?|code)\s+(?:(?:as\s+)?shown|you\s+see|displayed|above|below|in\s+the\s+(?:image|picture))\b|\bin\s+the\s+(?:image|picture)\b|\b(?:type|enter)\s+(?:the\s+|these\s+)?(?:characters|letters|words?)\b/u;
  const WEAK = /\bverification\b|\bsecurity\s+(?:code|check|text)\b|\bhuman\s+(?:check|verification)\b/u;
  const CODE_PROMPT = /\b(?:enter|type) (?:the |your |this )?code\b/u;
  const NAMED_CHECK = /\b(?:security check|verification (?:image|picture))\b/u;
  const CAPTCHA = /(?:^|[^\p{L}\p{N}])captcha(?:$|[^\p{L}\p{N}])/iu;
  const OTHER_CODE = /\b(?:receipt|coupon|voucher|gift card|promo(?:tional)?|cvv2?|cvc|csc|qr(?:code)?)\b/u;
  const DELIVERY = /\b(?:we (?:have )?sent|we ve sent|scan (?:the |this |your )?(?:qr|quick response) code|authenticator(?: app)?|authentication app|(?:sent|delivered) to\b|sms|text message|texted|emailed|e mailed|(?:sent|delivered|receive[ds]?)\b.{0,75}?\b(?:e ?mail|inbox|phone|mobile|app)\b|(?:(?:check|open) (?:your |the )|(?:from|via|in|to) (?:your |an? |the )?)(?:e ?mail|inbox|phone|mobile|(?:authenticator )?app)\b|(?:app|e ?mail|phone|mobile) (?:verification )?(?:code|otp)\b)/u;
  const ELSEWHERE = /\b(?:e ?mail(?:ed)?|sms|texted|text message|phone|mobile|sent|authenticator|app|card|cvv2?|cvc|csc)\b/u;
  const CARD = /\b(?:card|cvv2?|cvc|csc)\b/u;
  // A picture's own name that says it is the check's.
  const CHECK_NAME = /captcha|verif|security|challenge|characters|letters|puzzle|human|robot/u;
  const SCAN = 4000, SECTION_SCAN = 400, UP = 4;
  const MIN_W = 40, MIN_H = 16, MAX_W = 800, MAX_H = 400;
  const words = value => `${value ?? ''}`.normalize('NFKC').replace(/([a-z])([A-Z])/gu, '$1 $2')
    .replace(/[_\-.:[\]()/\\|#*"']+/gu, ' ').replace(/\s+/gu, ' ').trim().toLowerCase();
  const namesCaptcha = value => /captcha/iu.test(value) && (CAPTCHA.test(value)
    || CAPTCHA.test(words(value.replace(/([A-Z])([A-Z][a-z])/gu, '$1 $2'))));
  const kindOf = text => (STRONG.test(text) ? 'strong' : WEAK.test(text) ? 'weak' : CODE_PROMPT.test(text) ? 'code' : null);
  if (want && typeof want === 'object' && typeof want.words === 'string') return kindOf(words(want.words));
  const validating = want?.result === 'current' || want?.result === 'status';
  const miss = want?.result === 'current' ? false : null;
  if (!root || typeof root.getAttribute !== 'function') return miss;
  const doc = root.ownerDocument ?? null;
  const win = (doc && doc.defaultView) || globalThis;
  const tagOf = node => `${node.localName ?? node.tagName ?? ''}`.toLowerCase();
  const attr = (node, name) => (typeof node.getAttribute === 'function' ? node.getAttribute(name) : null);
  // CAPTCHAHANDOFF1112 (Advisor rulings 166-167a): src/pure/captcha-widget.mjs's endpoints, copied because this function
  // runs in the page (tests assert the two lists are equal). Matched on the parsed https address only, never on words.
  const WIDGETS = [['www.google.com', false, '/recaptcha/'], ['www.recaptcha.net', false, '/recaptcha/'], ['recaptcha.google.com', false, '/'],
    ['hcaptcha.com', true, '/'], ['challenges.cloudflare.com', false, '/']];
  const widgetAddress = (value, base) => {
    let url;
    try { url = base ? new URL(`${value ?? ''}`, base) : new URL(`${value ?? ''}`); } catch { return false; }
    if (url.protocol !== 'https:' || url.username || url.password) return false;
    const host = url.hostname.toLowerCase().replace(/\.$/u, '');
    return WIDGETS.some(([known, suffix, path]) => (host === known || (suffix && host.endsWith(`.${known}`))) && url.pathname.startsWith(path));
  };
  if (want?.result === 'widgetEndpoints') return WIDGETS.map(([host, suffix, path]) => ({ host, suffix, path }));
  // 167a: a scan inside a widget's own document (its challenge frame has a text box and pictures) claims nothing.
  const ownAddress = doc ? (typeof doc.URL === 'string' ? doc.URL : doc.location?.href) : null;
  if (ownAddress && widgetAddress(ownAddress)) return miss;
  // K1.20 (Advisor ruling 168 + 11:17Z): registrable-site helper (matching trackerGuardRegistrable / brokerSite:
  // same-site subdomains like captcha.example.com inside www.example.com keep their typed-check picture, while a
  // genuinely cross-site frame is never a typed check's picture; loopback / IP literals compare by exact host).
  const registrableSite = hostname => {
    const clean = `${hostname ?? ''}`.toLowerCase().replace(/\.$/u, '');
    if (!clean || clean === 'localhost' || /^\d+(?:\.\d+){3}$/u.test(clean) || clean.startsWith('[')) return clean;
    const labels = clean.split('.');
    if (labels.length <= 2) return clean;
    const last = labels[labels.length - 1], second = labels[labels.length - 2];
    if ((last === 'uk' && ['co', 'org', 'me', 'ac', 'gov', 'net', 'ltd', 'plc'].includes(second))
      || (['au', 'jp', 'nz', 'za', 'kr', 'tw', 'hk', 'sg', 'my', 'th', 'ph', 'id', 'vn', 'in', 'cn', 'br', 'mx', 'ar', 'il', 'tr'].includes(last)
        && ['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne'].includes(second))) {
      return labels.slice(-3).join('.');
    }
    return labels.slice(-2).join('.');
  };
  const crossSiteFrame = (value, base) => {
    if (!base) return false;
    let docUrl, frameUrl;
    try { docUrl = new URL(base); } catch { return false; }
    if (docUrl.protocol !== 'http:' && docUrl.protocol !== 'https:') return false;
    try { frameUrl = new URL(`${value ?? ''}`, base); } catch { return false; }
    if (frameUrl.protocol !== 'http:' && frameUrl.protocol !== 'https:') return false;
    return registrableSite(frameUrl.hostname) !== registrableSite(docUrl.hostname);
  };
  // 166 + K1.20: a widget's frame or any cross-site frame is never a typed check's picture. Same-site subdomains
  // (captcha.example.com inside www.example.com) and same-origin srcdoc frames stay eligible.
  const widgetFrame = node => {
    const resolved = typeof node.src === 'string' && node.src ? node.src : null;
    const raw = attr(node, 'src');
    const base = doc?.baseURI || ownAddress || undefined;
    const addr = resolved ?? raw;
    if (widgetAddress(addr, resolved ? null : base)) return true;
    return addr ? crossSiteFrame(addr, base) : false;
  };
  const rolesOf = node => `${attr(node, 'role') ?? ''}`.trim().toLowerCase().split(/\s+/u).filter(Boolean);
  const styleOf = node => { try { return win.getComputedStyle(node); } catch (error) { return null; } };
  const rectOf = node => { try { return node.getBoundingClientRect(); } catch (error) { return null; } };
  const shown = node => {
    const rect = rectOf(node);
    if (!rect || !(rect.width > 0 && rect.height > 0)) return false;
    const style = styleOf(node);
    if (style && (style.visibility === 'hidden' || style.display === 'none')) return false;
    if (typeof node.checkVisibility === 'function') {
      try { return node.checkVisibility({ visibilityProperty: true, checkVisibilityCSS: true }); } catch (error) { return true; }
    }
    return true;
  };
  // Every element under a node, in document order (open shadow roots included), bounded.
  const elementsUnder = (start, limit) => {
    const found = [];
    const stack = [{ children: start.children ?? [], index: 0 }];
    while (stack.length && found.length < limit) {
      const current = stack[stack.length - 1];
      if (current.index >= current.children.length) { stack.pop(); continue; }
      const node = current.children[current.index++];
      found.push(node);
      if (node.shadowRoot) stack.push({ children: node.shadowRoot.children, index: 0 });
      stack.push({ children: node.children ?? [], index: 0 });
    }
    return found;
  };
  let pageElements;
  const all = () => (pageElements ??= elementsUnder(root, SCAN + 1));
  // The fixture DOM and ARIA textboxes have no native .labels. Build their lookup
  // tables once per read, including labels that sit outside the associated form.
  let index;
  const docIndex = () => {
    if (index) return index;
    const ids = new Map(), labels = new Map();
    for (const node of all()) {
      const id = attr(node, 'id');
      if (id && !ids.has(id)) ids.set(id, node);
      const target = tagOf(node) === 'label' && attr(node, 'for');
      if (target) {
        if (!labels.has(target)) labels.set(target, []);
        labels.get(target).push(node);
      }
    }
    return index = { ids, labels };
  };
  const byId = (id, node) => {
    const tree = node?.getRootNode?.() ?? doc;
    return tree?.getElementById ? tree.getElementById(id) : docIndex().ids.get(id);
  };
  const NOT_TYPED = new Set(['hidden', 'checkbox', 'radio', 'submit', 'button', 'reset', 'image', 'file', 'range', 'color']);
  const writable = node => attr(node, 'disabled') === null && attr(node, 'readonly') === null
    && attr(node, 'aria-disabled') !== 'true' && !node.matches?.(':disabled');
  // A text-entry control of any kind (the section's "no other text box" rule counts these).
  const textEntry = node => {
    const tag = tagOf(node);
    if (tag === 'input') return !NOT_TYPED.has(`${attr(node, 'type') ?? ''}`.toLowerCase());
    if (tag === 'textarea') return true;
    const editable = attr(node, 'contenteditable');
    if (editable !== null && editable !== 'false') return true;
    return rolesOf(node).some(role => ['textbox', 'searchbox', 'combobox'].includes(role));
  };
  // The check's own box: a plain text input (or a textbox role), as the person's view types into one.
  const plainBox = node => {
    const tag = tagOf(node);
    if (tag === 'input') return ['', 'text'].includes(`${attr(node, 'type') ?? ''}`.toLowerCase());
    const editable = attr(node, 'contenteditable');
    return tag !== 'textarea' && (rolesOf(node).includes('textbox') || (editable !== null && editable !== 'false'));
  };
  const textOf = node => `${node.textContent ?? ''}`;
  const labelledBy = node => (attr(node, 'aria-labelledby') ?? '').split(/\s+/u).filter(Boolean)
    .map(id => byId(id, node)).filter(Boolean).map(textOf);
  const boxWords = box => {
    const parts = [attr(box, 'name'), attr(box, 'id'), attr(box, 'aria-label'), attr(box, 'placeholder'), ...labelledBy(box)];
    if (box.labels != null) {
      for (const label of box.labels) parts.push(textOf(label));
    } else {
      const id = attr(box, 'id');
      if (id) for (const label of docIndex().labels.get(id) ?? []) parts.push(textOf(label));
      for (let at = box.parentElement; at; at = at.parentElement) {
        if (tagOf(at) === 'label') { parts.push(textOf(at)); break; }
      }
    }
    // The title supplies an accessible name only when no ARIA or HTML label does.
    if (!attr(box, 'aria-label') && !parts.slice(4).some(Boolean)) parts.push(attr(box, 'title'));
    return parts.filter(Boolean);
  };
  const CONTROL_ROLES = ['button', 'link', 'menuitem', 'tab', 'option', 'checkbox', 'radio', 'switch'];
  const inControl = (node, stop) => {
    for (let at = node; at && at !== stop; at = at.parentElement) {
      const tag = tagOf(at);
      if (tag === 'a' && attr(at, 'href') !== null) {
        const linkName = words([attr(at, 'href'), attr(at, 'id'), attr(at, 'class'),
          attr(at, 'aria-label'), attr(at, 'title'), textOf(at)].filter(Boolean).join(' '));
        if (/refresh|reload|regenerate|(?:new|another|change) (?:image|picture|captcha)/u.test(linkName)) continue;
        return true;
      }
      if (['button', 'select', 'textarea', 'input', 'summary'].includes(tag)) return true;
      if (rolesOf(at).some(role => CONTROL_ROLES.includes(role))) return true;
    }
    return false;
  };
  const backgroundUrl = node => { const style = styleOf(node); return Boolean(style && /url\(/iu.test(`${style.backgroundImage ?? ''}`)); };
  const pictureKind = node => {
    const tag = tagOf(node);
    if (tag === 'frame') return null;
    if (tag === 'iframe') return widgetFrame(node) ? null : 'iframe';
    if (['img', 'canvas'].includes(tag)) return tag;
    if (tag === 'svg') return node.parentElement && typeof node.parentElement.closest === 'function' && node.parentElement.closest('svg') ? null : 'svg';
    if (backgroundUrl(node)) return 'background';
    return rolesOf(node).includes('img') ? 'role' : null;
  };
  const pictureNames = node => {
    const src = attr(node, 'src') ?? '';
    const resourceName = /^data:/iu.test(src) ? '' : src;
    const svgTitle = tagOf(node) === 'svg' && Array.from(node.children).find(child => tagOf(child) === 'title');
    return [resourceName, svgTitle && textOf(svgTitle), attr(node, 'alt'), attr(node, 'aria-label'), ...labelledBy(node),
      attr(node, 'title'), attr(node, 'id'), attr(node, 'class')].filter(Boolean);
  };
  const pictureOf = (node, section, box, strength) => {
    if (node === box) return null;
    const kind = pictureKind(node);
    if (kind === null || (node === section && kind !== 'background')) return null;
    const rect = rectOf(node);
    if (!rect || rect.width < MIN_W || rect.height < MIN_H || rect.width > MAX_W || rect.height > MAX_H) return null;
    if (!shown(node) || inControl(node, section.parentElement)) return null;
    const name = words([attr(node, 'alt'), attr(node, 'aria-label'), attr(node, 'title')].filter(Boolean).join(' '));
    const names = pictureNames(node);
    const named = words(names.join(' '));
    const logo = /\blogo\b/u.test(named);
    const explicit = names.some(namesCaptcha) && !logo;
    if (OTHER_CODE.test(named) || (!explicit && name && !CHECK_NAME.test(name))) return null;
    const evidence = explicit || CHECK_NAME.test(named);
    if (!explicit && ((!strength && !NAMED_CHECK.test(named)) || (strength === 'code' && logo))) return null;
    if (strength !== 'strong') {
      const decorative = attr(node, 'alt') === '' || attr(node, 'aria-hidden') === 'true'
        || rolesOf(node).some(role => role === 'presentation' || role === 'none');
      if ((decorative || kind === 'svg') && !evidence) return null;
    }
    return { node, area: rect.width * rect.height, explicit };
  };
  const formOf = node => {
    // A browser's null .form is authoritative too (e.g. a dangling form attribute).
    if ('form' in node) return node.form;
    const id = attr(node, 'form');
    if (id !== null) {
      const owner = byId(id, node);
      return owner && tagOf(owner) === 'form' ? owner : null;
    }
    for (let at = node.parentElement; at; at = at.parentElement) if (tagOf(at) === 'form') return at;
    return null;
  };
  // These maps live only on the document wrapper in APC's isolated world. The key discloses
  // no page data, stays stable across reads, and changes with the document, box or picture.
  const ledgerName = Symbol.for('apc.typedCheckIdentity');
  const attached = node => {
    if (!node || node.ownerDocument !== doc) return false;
    if (typeof node.isConnected === 'boolean') return node.isConnected;
    for (let at = node; at; at = at.parentElement) {
      if (at === root) return true;
      if (!at.parentElement?.children.includes(at)) return false;
    }
    return false;
  };
  // Document-local identity is cheap enough for describe and for a pending view.
  // Scroll position is deliberately absent: revealing an offscreen box keeps its key.
  const resourceOf = picture => {
    if (tagOf(picture) === 'canvas') {
      const { width, height } = rectOf(picture);
      return [width, height, picture.width, picture.height];
    }
    const src = attr(picture, 'src') ?? '';
    const selected = picture.currentSrc || picture.src || src || styleOf(picture)?.backgroundImage || '';
    return [src, selected, attr(picture, 'srcset')];
  };
  const canvasSignature = (picture, geometry) => {
    // Never read or encode the source backing store. Draw into a detached canvas
    // at most as large as the displayed picture (also bounded by MIN/MAX above).
    const width = Math.min(MAX_W, Math.floor(geometry[0])), height = Math.min(MAX_H, Math.floor(geometry[1]));
    try {
      const sample = doc.createElement('canvas');
      sample.width = width;
      sample.height = height;
      const ctx = sample.getContext('2d');
      ctx.drawImage(picture, 0, 0, width, height);
      const pixels = ctx.getImageData(0, 0, width, height).data;
      let hash = 2166136261;
      for (let i = 0; i < pixels.length; i++) hash = Math.imul(hash ^ pixels[i], 16777619);
      return hash >>> 0;
    } catch {
      // A tainted canvas is still visible in the person's clipped screenshot.
      return null;
    }
  };
  const samePicture = (record, form, picture, container, resource) =>
    record.form === form && record.picture === picture && record.container === container && !record.redrawn
      && record.resource.every((value, i) => value === resource[i]);
  const identity = (box, form, picture, container) => {
    const ledger = doc[ledgerName] ??= { boxes: new WeakMap(), keys: new Map() };
    const resource = resourceOf(picture);
    let record = ledger.boxes.get(box);
    const engage = want?.engage === true;
    const signature = engage && tagOf(picture) === 'canvas' ? canvasSignature(picture, resource) : undefined;
    if (record && (!samePicture(record, form, picture, container, resource) || record.observer?.takeRecords().length
      || (signature !== undefined && record.signature !== undefined && record.signature !== signature))) {
      record.observer?.disconnect();
      ledger.keys.delete(record.key);
      ledger.boxes.delete(box);
      record = null;
    }
    if (!record) {
      if (requestedKey) return null;
      // getRandomValues also works on HTTP pages where randomUUID is unavailable.
      const key = Array.from(globalThis.crypto.getRandomValues(new Uint32Array(4)), n => n.toString(16).padStart(8, '0')).join('');
      record = { form, picture, container, resource, key };
      ledger.boxes.set(box, record);
    }
    if (signature !== undefined) record.signature = signature;
    if (engage && tagOf(picture) === 'svg' && !record.observer && win.MutationObserver) {
      // SVG glyphs can be replaced in place. Invalidate the key on any edit
      // after engagement without serializing the subtree on future describes.
      record.observer = new win.MutationObserver(() => { record.redrawn = true; });
      record.observer.observe(picture, { subtree: true, attributes: true, characterData: true, childList: true });
    }
    if (!ledger.keys.has(record.key)) {
      ledger.keys.set(record.key, new WeakRef(box));
      if (ledger.keys.size > SCAN) {
        for (const [ref, held] of ledger.keys) if (!attached(held.deref())) ledger.keys.delete(ref);
      }
    }
    return record.key;
  };

  const valueOf = box => tagOf(box) === 'input' ? box.value : box.textContent;
  const pictures = want === 'picture' || want?.result === 'pictures' || want?.listOnly;
  const ledger = doc?.[ledgerName];
  if (want?.result === 'release') {
    if (ledger && ledger.active === want.checkKey) delete ledger.active;
    return null;
  }
  // The pictures of retired checks (the runtime's retired keys), each as it was when retired: a picture replaced, re-sourced
  // or redrawn since is another check's, and is not among them. Read only, no key made.
  if (want?.result === 'retiredPictures') {
    const retired = [];
    for (const key of Array.isArray(want.exclude) ? want.exclude : []) {
      const box = ledger?.keys.get(key)?.deref();
      const record = box ? ledger.boxes.get(box) : null;
      if (record?.key === key && attached(record.picture) && !record.redrawn
        && record.resource.every((value, i) => value === resourceOf(record.picture)[i])) retired.push(record.picture);
    }
    return retired;
  }
  if (pictures && ledger?.active && want?.checkKey && want.checkKey !== ledger.active) return miss;
  const requestedKey = want?.checkKey ?? (pictures ? ledger?.active : undefined);
  let candidates, requestedPicture;
  if (requestedKey) {
    const box = ledger?.keys.get(requestedKey)?.deref();
    if (!attached(box)) return miss;
    const record = ledger.boxes.get(box);
    if (record?.key !== requestedKey || !attached(record.picture)) return miss;
    requestedPicture = record.picture;
    candidates = [box];
  } else {
    if (validating) return miss;
    candidates = all();
  }
  let namesPicture;
  const hasNamedPicture = () => {
    if (namesPicture !== undefined) return namesPicture;
    for (const node of candidates) {
      if (!plainBox(node) && pictureNames(node).some(name => namesCaptcha(name) || NAMED_CHECK.test(words(name)))) return namesPicture = true;
    }
    return namesPicture = false;
  };
  const contexts = new Map();
  const formContext = owner => {
    if (contexts.has(owner)) return contexts.get(owner);
    // Read instruction text in DOM order, including words split across inline elements.
    // Limit work on large forms and suppress the offer when the context is incomplete.
    const stack = [{ children: [owner], index: 0 }];
    let instructions = '', attributeText = '', count = 0, card = false;
    while (stack.length && count < SCAN * 2 && instructions.length + attributeText.length <= 65536) {
      const top = stack[stack.length - 1];
      if (top.index >= top.children.length) { stack.pop(); continue; }
      const node = top.children[top.index++];
      count++;
      if (node.nodeType === 3) {
        instructions += ' ' + textOf(node).slice(0, 65537);
      } else if (node.nodeType === 1) {
        // Separate field labels from adjacent instructions, preserving phrases split by inline markup.
        if (['label', 'p', 'section', 'div', 'input', 'button'].includes(tagOf(node))) instructions += '\n;';
        if (/(?:^|\s)cc-/iu.test(attr(node, 'autocomplete') ?? '')) card = true;
        if (['script', 'style', 'template'].includes(tagOf(node))) continue;
        for (const attribute of ['aria-label', 'placeholder', 'title', 'alt']) {
          const instruction = attr(node, attribute);
          if (instruction) attributeText += ' ' + instruction.slice(0, 65537);
        }
        if (textEntry(node)) continue;
        if (node.shadowRoot) stack.push({ children: node.shadowRoot.childNodes, index: 0 });
        stack.push({ children: node.childNodes, index: 0 });
      }
    }
    const said = words(instructions + ' ' + attributeText);
    const result = { delivery: stack.length > 0 || DELIVERY.test(said), card: card || CARD.test(said) };
    contexts.set(owner, result);
    return result;
  };
  const matches = [];
  for (const box of candidates) {
    if (!plainBox(box) || !writable(box)) continue;
    const owner = formOf(box);
    const auto = attr(box, 'autocomplete') ?? '';
    if (/one-time-code|\bcc-/iu.test(auto)) continue;
    const names = boxWords(box);
    const explicitBox = names.some(namesCaptcha);
    const said = words([...names, attr(box, 'title')].filter(Boolean).join(' '));
    const strength = explicitBox ? 'strong' : kindOf(said);
    if (!requestedKey && !strength && !hasNamedPicture()) continue;
    const described = words((attr(box, 'aria-describedby') ?? '').split(/\s+/u).filter(Boolean).slice(0, 8)
      .map(id => byId(id, box)).filter(Boolean).map(textOf).join(' '));
    if (OTHER_CODE.test(said) || OTHER_CODE.test(described) || ELSEWHERE.test(said) || ELSEWHERE.test(described)) continue;
    if (!shown(box)) continue;
    if (!validating) {
      const value = valueOf(box);
      // A held answer truncated or rewritten by the field can still be retried.
      const retry = pictures && ledger?.active && requestedKey === ledger.active && value === ledger.boxes.get(box)?.rejectedEcho;
      if (value && !retry) continue;
    }
    for (let section = box.parentElement, depth = 1; section && depth <= UP; section = section.parentElement, depth += 1) {
      if (['body', 'html'].includes(tagOf(section))) break;
      const inside = elementsUnder(section, SECTION_SCAN + 1);
      if (inside.length > SECTION_SCAN || inside.some(node => node !== box && textEntry(node) && writable(node) && shown(node))) break;
      const sectionText = words(textOf(section).slice(0, 600));
      if (OTHER_CODE.test(sectionText) || DELIVERY.test(sectionText) || (!explicitBox && ELSEWHERE.test(sectionText))) break;
      let best = null;
      for (const node of [section, ...inside]) {
        if (requestedPicture && node !== requestedPicture) continue;
        const picture = pictureOf(node, section, box, strength);
        if (picture && (!best || (picture.explicit && !best.explicit)
          || (picture.explicit === best.explicit && picture.area > best.area))) best = picture;
      }
      if (best) {
        const { delivery, card } = formContext(owner ?? section);
        if (delivery || (strength !== 'strong' && card)) break;
        const previous = ledger?.boxes.get(box);
        if (previous && want?.exclude?.includes(previous.key)) {
          // An explicit engagement can detect a redraw on an otherwise identical canvas.
          if (want.engage ? identity(box, owner, best.node, section) === previous.key
            : samePicture(previous, owner, best.node, section, resourceOf(best.node))) break;
        }
        if (want?.result === 'present') return true;
        matches.push({ box, picture: best.node, container: section, owner, strong: explicitBox,
          label: attr(box, 'aria-label') || labelledBy(box).join(' ') || names.at(-1) || 'Verification box' });
        break;
      }
      if (section === owner) break;
    }
  }
  const strong = matches.filter(match => match.strong);
  const preferred = strong.length ? strong : matches;
  if (!preferred.length) return miss;
  const rank = strong.length ? 2 : 1;
  if (want?.result === 'rank') return rank;
  if (want?.rank && want.rank !== rank) return miss;
  if (want?.choicesOnly && preferred.length === 1 && want.result !== 'refs') return miss;
  const keyOf = match => identity(match.box, match.owner, match.picture, match.container);
  if (want?.result === 'refs' || preferred.length > 1) {
    const choices = preferred.map(match => ({ ref: keyOf(match), label: match.label.slice(0, 120) }))
      .filter(choice => choice.ref);
    return choices.length ? { choices } : miss;
  }
  const match = preferred[0];
  if (want?.offerOnly && !match.strong) return validating ? miss : 'weak';
  const { box, picture, container } = match;
  if (want === 'container') return container;
  if (want === 'picture' && !requestedKey) return picture;
  const found = { box, picture, container };
  if (!want?.result && want !== 'picture') return found;
  if (want?.result === 'pictures' && !requestedKey) return { picture };
  const checkKey = keyOf(match);
  if (!checkKey || (requestedKey && requestedKey !== checkKey)) return miss;
  if (want === 'picture') return picture;
  if (want.result === 'pictures') return { picture, checkKey };
  if (want.result === 'status') {
    const value = valueOf(box);
    const record = doc[ledgerName].boxes.get(box);
    if (want.recordAttempt) record.rejectedEcho = value === want.expected ? undefined : value;
    if (!value) return 'empty';
    if (want.requireEmpty) return null;
    if (value === want.expected) return 'answered';
    if (want.expected !== undefined && value === record.rejectedEcho) return 'retry';
    return 'filled';
  }
  if (want.result === 'current') return true;
  if (want.result === 'retain') {
    doc[ledgerName].active = checkKey;
    return true;
  }
  return want.result === 'key' ? checkKey : { ...found, checkKey };
}

// The owner's describe pre-check: whether any of the model's visible fields says the check's words (its label, its name
// or its placeholder), the same vocabulary as the page read. Words alone, no page read: a page whose fields say none of
// them is never asked anything more.
export function typedCheckWorded(fields, images = []) {
  if (!Array.isArray(fields)) return false;
  const namedPicture = Array.isArray(images) && images.some(image => /captcha|verification (?:image|picture)/iu.test(image?.phrase ?? ''));
  return fields.some(field => {
    if (!field || field.hidden === true || !['text', '', 'textbox', 'richtext'].includes(field.type ?? 'text')) return false;
    const words = [field.label, field.name, field.placeholder].filter(value => typeof value === 'string').join(' ');
    // A code box alone can request a page read. Only the page's actual picture and
    // box evidence can return an offer of help.
    return namedPicture || /\b(?:code|characters|letters)\b/iu.test(words) || typedCheckInPage(null, { words }) !== null;
  });
}
