// The account browser's challenge view: the page primitives the narrowed ports (src/apc-identity-challenge-ports.mjs) police.
//
// Ported from the session runtime's challengeViewDiscover / challengeViewMeasure (src/browser-kernel-playwright-runtime.mjs), with
// three differences:
//  - CHILD FRAMES ONLY (ruling C): no dialog/main-element fallback and no whole-page or viewport region. The account page is
//    authenticated; only a child frame whose document is a challenge is ever offered.
//  - Every region carries scope 'frame', the chosen child `frame`, and `credential` (regionCredential below): true when the chosen frame
//    (or a frame nested in it) holds any credential field, or a host-page field would be pictured in its box; any failed read is true.
//  - The session runtime reads through APC's own layer page (its isolated worlds). The account browser is plain Playwright Firefox
//    (Camoufox) with no such layer, so this view uses the page's own frames, element handles and locators.
// The frame choice rules are the session's: a single candidate; else the deepest captcha-named one; else same-origin siblings, the
// visible one first. Site-neutral: words, geometry and frames decide.
//
// view.measure() takes no id: it measures the frame the last discover chose (the ports hold the region ids and check the frame).

const CHALLENGE_WORDS = /verif|security|challenge|puzzle|captcha/iu;

// Where a credential field may be: the hard line (routing seat, 20 Nov 23:05Z) is that a credential is never PICTURED and never ACTED
// ON. Inside the challenge's own frame (or a frame nested in it) any credential field refuses the region; on the host page (the main
// document or any other frame) a field refuses only where the box-only capture would picture it: its box intersecting the region's
// box grown by OVERLAP_MARGIN_PX (the measured box may leave out a border). A field next to the frame, outside that, stays solvable.
export const OVERLAP_MARGIN_PX = 8;

// In one frame's own document: every visible input, as plain attribute data (no value is ever read). The classification is done in
// node by credentialInput below, so the hard line is unit-tested rather than living only inside a page function.
function frameInputs() {
  const visible = el => {
    const style = globalThis.getComputedStyle(el);
    const box = el.getBoundingClientRect();
    return style.visibility !== 'hidden' && style.display !== 'none' && box.width > 0 && box.height > 0;
  };
  const out = [];
  for (const el of document.querySelectorAll('input, textarea')) {
    if (!visible(el)) continue;
    const box = el.getBoundingClientRect();
    out.push({ tag: el.tagName.toLowerCase(), type: el.getAttribute('type'), autocomplete: el.getAttribute('autocomplete'), name: el.getAttribute('name'),
      id: el.id, label: [...(el.labels ?? [])].map(label => label.innerText).join(' '), placeholder: el.getAttribute('placeholder'),
      ariaLabel: el.getAttribute('aria-label'), inputmode: el.getAttribute('inputmode'), maxlength: el.getAttribute('maxlength'),
      box: { x: box.x, y: box.y, width: box.width, height: box.height } });
  }
  return out;
}

const NOT_TEXT = new Set(['hidden', 'submit', 'button', 'checkbox', 'radio', 'range', 'image', 'reset', 'file', 'color']);
const CODE_TOKENS = new Set(['otp', 'totp', 'code', 'passcode', 'pin', 'verification', '2fa']);
const CREDENTIAL_AUTOCOMPLETE = /\b(?:one-time-code|username|email|current-password|new-password)\b/u;
const str = value => (value === null || value === undefined ? '' : typeof value === 'string' ? value : null);
// "verificationCode", "otp_code", "2FA code" -> verification code otp code 2fa code
const tokens = text => text.replace(/([a-z])([A-Z])/gu, '$1 $2').toLowerCase().split(/[^a-z0-9]+/u).filter(Boolean);

/**
 * Is this input (attribute data from frameInputs) a credential, account identifier or one-time-code field? Fail closed: a descriptor
 * that is not the expected shape counts as one. The routing seat's list (20 Nov 23:05Z): type password or email; autocomplete
 * one-time-code (or username, email, current/new-password); a name, id, label, placeholder or aria-label token otp, code, passcode,
 * pin, verification or 2fa; inputmode numeric with a maxlength of 10 or less.
 */
export function credentialInput(input) {
  if (typeof input !== 'object' || input === null) return true;
  const fields = ['type', 'autocomplete', 'name', 'id', 'label', 'placeholder', 'ariaLabel', 'inputmode', 'maxlength'].map(key => str(input[key]));
  if (fields.some(value => value === null)) return true;
  const [type, autocomplete, name, id, label, placeholder, ariaLabel, inputmode, maxlength] = fields;
  const kind = type.trim().toLowerCase();
  if (NOT_TEXT.has(kind)) return false;
  if (kind === 'password' || kind === 'email') return true;
  if (CREDENTIAL_AUTOCOMPLETE.test(autocomplete.toLowerCase())) return true;
  if ([name, id, label, placeholder, ariaLabel].some(text => tokens(text).some(token => CODE_TOKENS.has(token)))) return true;
  if (inputmode.trim().toLowerCase() === 'numeric') {
    const max = Number.parseInt(maxlength, 10);
    if (Number.isFinite(max) && max > 0 && max <= 10) return true;
  }
  return false;
}

const overlaps = (a, b, m) => a.x < b.x + b.width + m && b.x - m < a.x + a.width && a.y < b.y + b.height + m && b.y - m < a.y + a.height;
const isRect = r => typeof r === 'object' && r !== null && ['x', 'y', 'width', 'height'].every(key => Number.isFinite(r[key]));

/**
 * The region's credential fact from the frames' readings. `region`: the readings of the chosen frame and every frame nested in it.
 * `host`: one { inputs, offset } per other frame of the page, the main document included (offset {x:0,y:0}); `offset` is where that
 * frame's viewport sits in the page's viewport. Fail closed: a failed read (inputs not an array, or a host frame whose offset is
 * unknown) or a malformed input counts as a credential that would be pictured.
 */
export function regionCredential({ region = [], host = [], box = null, margin = OVERLAP_MARGIN_PX } = {}) {
  if (!Array.isArray(region) || !Array.isArray(host) || !isRect(box)) return true;
  if (region.some(reading => !Array.isArray(reading) || reading.some(credentialInput))) return true;
  return host.some(entry => {
    if (typeof entry !== 'object' || entry === null || !Array.isArray(entry.inputs) || !isRect({ ...entry.offset, width: 0, height: 0 })) return true;
    return entry.inputs.some(input => credentialInput(input) && (!isRect(input?.box)
      || overlaps({ ...input.box, x: input.box.x + entry.offset.x, y: input.box.y + entry.offset.y }, box, margin)));
  });
}

export function accountChallengeView(page) {
  let chosen = null; // { frame, element, pageUrl }

  async function discover() {
    chosen = null;
    const main = page.mainFrame();
    const candidates = [];
    for (const frame of page.frames()) {
      if (frame === main) continue;
      const element = await frame.frameElement().catch(() => null);
      if (!element) continue;
      const words = await element.evaluate(el => [el.title, el.getAttribute('aria-label'), el.name, el.getAttribute('src') ?? ''].join(' ')).catch(() => '');
      const text = await frame.locator('body').innerText({ timeout: 1500 }).catch(() => '');
      if (CHALLENGE_WORDS.test(`${words} ${text}`)) {
        const box = await element.boundingBox().catch(() => null);
        if (box?.width > 20 && box?.height > 20) candidates.push({ frame, element, captchaNamed: /captcha/iu.test(words) });
      }
    }
    // CAPTCHAFRAME (19 Nov 2026): a host page can carry more than one
    // verification-worded frame — an application's own "verification" frame
    // around a challenge widget — so the single-candidate rule alone returns
    // null exactly when the widget is real. When the candidates include
    // captcha-named frames (their element's title, name or source says so),
    // the DEEPEST one is the challenge surface itself. Two unrelated captcha
    // frames stay ambiguous (null).
    const captchaNamed = candidates.filter(candidate => candidate.captchaNamed === true);
    let pick = null;
    if (candidates.length === 1) pick = candidates[0];
    else if (captchaNamed.length) {
      const depthOf = candidate => {
        let depth = 0, parent = typeof candidate.frame.parentFrame === 'function' ? candidate.frame.parentFrame() : null;
        while (parent) {
          if (captchaNamed.some(other => other.frame === parent)) depth += 1;
          parent = typeof parent.parentFrame === 'function' ? parent.parentFrame() : null;
        }
        return depth;
      };
      const depths = captchaNamed.map(depthOf), deepest = Math.max(...depths);
      const atDeepest = captchaNamed.filter((_, index) => depths[index] === deepest);
      if (atDeepest.length === 1) pick = atDeepest[0];
      else {
        // CAPTCHAFRAME3 (19 Nov 2026): sibling captcha-named frames whose
        // frames share one origin are one widget family: the visible one is
        // the live challenge, else the first in order carries the attempt.
        // Frames of different origins stay ambiguous, as before.
        const originOf = candidate => { try { return new URL(candidate.frame.url?.() ?? '').origin; } catch { return null; } };
        const origins = new Set(atDeepest.map(originOf).filter(Boolean));
        if (origins.size <= 1) {
          for (const candidate of atDeepest) {
            const visible = await candidate.element.evaluate(el => {
              const style = globalThis.getComputedStyle(el);
              const box = el.getBoundingClientRect();
              return style.visibility !== 'hidden' && style.display !== 'none' && box.y > -1_000 && box.width > 20 && box.height > 20;
            }).catch(() => false);
            if (visible === true) { pick = candidate; break; }
          }
          if (pick === null) pick = atDeepest[0];
        }
      }
    }
    if (!pick) return null;
    chosen = { frame: pick.frame, element: pick.element, pageUrl: page.url() };
    return measure();
  }

  async function measure() {
    const selected = chosen;
    if (!selected || page.isClosed() || selected.pageUrl !== page.url() || selected.frame.isDetached()) return null;
    const raw = await selected.element.boundingBox().catch(() => null);
    const viewport = page.viewportSize() ?? await page.evaluate(() => ({ width: innerWidth, height: innerHeight })).catch(() => null);
    if (!raw || !viewport) return null;
    const x = Math.max(0, Math.ceil(raw.x)), y = Math.max(0, Math.ceil(raw.y));
    const box = { x, y, width: Math.floor(Math.min(raw.x + raw.width, viewport.width)) - x,
      height: Math.floor(Math.min(raw.y + raw.height, viewport.height)) - y };
    if (box.width < 20 || box.height < 20) return null;
    // Read in the chosen frame's own document; a read that fails counts as holding a credential (the ports refuse it).
    // Frames nested inside the chosen one render inside its box, so the capture would picture them too: each is read the same way, and
    // any one holding a credential field (or unreadable) refuses the region. Fail closed throughout.
    const nested = page.frames().filter(frame => {
      for (let at = frame.parentFrame(); at; at = at.parentFrame()) if (at === selected.frame) return true;
      return false;
    });
    const read = frame => frame.evaluate(frameInputs).catch(() => null);
    const region = []; for (const frame of [selected.frame, ...nested]) region.push(await read(frame));
    const others = page.frames().filter(frame => frame !== selected.frame && !nested.includes(frame));
    const host = [];
    for (const frame of others) {
      const offset = frame === page.mainFrame() ? { x: 0, y: 0 }
        : await frame.frameElement().then(element => element.boundingBox()).then(b => (b ? { x: b.x, y: b.y } : null)).catch(() => null);
      host.push({ inputs: await read(frame), offset });
    }
    const credential = regionCredential({ region, host, box });
    const { equalCells, inside } = await import('./pure/challenge-view.mjs');
    const contained = b => b && inside({ x: b.x, y: b.y }, box) && inside({ x: b.x + b.width - .01, y: b.y + b.height - .01 }, box);
    // CAPTCHAFRAME (19 Nov 2026): a challenge's picture tiles are often plain
    // divisions carrying an inline background image rather than img/canvas
    // elements or button roles; both reads take them, generically (any element
    // whose own style paints a background image), never by a site's class
    // names. equalCells keeps any non-grid noise out of the cells.
    const controls = selected.frame.locator('button, [role="button"], [role="gridcell"], input, [role="textbox"], [role="slider"], [style*="background-image" i]');
    const cells = [], submits = [], textboxes = [], sliders = [];
    for (let i = 0, n = Math.min(await controls.count(), 150); i < n; i++) {
      const control = controls.nth(i), b = await control.boundingBox().catch(() => null); if (!contained(b)) continue;
      const info = await control.evaluate(el => { const style = globalThis.getComputedStyle(el); return { tag: el.tagName, role: el.getAttribute('role'), type: el.getAttribute('type'),
        text: (el.getAttribute('aria-label') || el.innerText || el.value || '').trim(), min: Number(el.getAttribute('min') ?? el.getAttribute('aria-valuemin') ?? 0),
        max: Number(el.getAttribute('max') ?? el.getAttribute('aria-valuemax') ?? 100), vertical: el.getAttribute('aria-orientation') === 'vertical',
        background: style.backgroundImage && style.backgroundImage !== 'none' }; }).catch(() => null);
      if (!info) continue;
      if ((info.tag === 'BUTTON' || info.role === 'button' || info.type === 'submit') && /^(?:verify|submit|continue|done)(?:\s+\w+){0,3}$/iu.test(info.text)) submits.push(b);
      else if (info.tag === 'BUTTON' || ['button', 'gridcell'].includes(info.role)) cells.push(b);
      else if (info.background) cells.push(b);
      if (info.role === 'textbox' || info.tag === 'INPUT' && ['text', null, ''].includes(info.type)) textboxes.push(b);
      if (info.role === 'slider' || info.type === 'range') {
        sliders.push({ ...b, min: info.min, max: info.max, vertical: info.vertical, rotation: /rotat|angle|degrees/iu.test(info.text) });
      }
    }
    let pointerSurface = false;
    const imageSurfaces = [];
    const surfaceEls = selected.frame.locator('canvas, img, svg, [role="img"], [style*="background-image" i]');
    for (let i = 0, n = Math.min(await surfaceEls.count(), 50); i < n; i++) {
      const b = await surfaceEls.nth(i).boundingBox().catch(() => null);
      if (!contained(b)) continue;
      if (b.width >= 64 && b.height >= 64) pointerSurface = true;
      // CAPTCHASOLVER: every sizeable image surface, largest first — the
      // puzzle background and the jigsaw piece are both here, discovered by
      // geometry the same way every other control is.
      if (b.width >= 24 && b.height >= 24) imageSurfaces.push(b);
    }
    imageSurfaces.sort((a, b) => b.width * b.height - a.width * a.height);
    return { scope: 'frame', frame: selected.frame, credential, box,
      pointerSurface, surfaces: imageSurfaces.slice(0, 8),
      cells: equalCells(cells), submit: submits.length === 1 ? submits[0] : null,
      textbox: textboxes.length === 1 ? textboxes[0] : null, slider: sliders.length === 1 ? sliders[0] : null,
      instructions: (await selected.frame.locator('body').innerText({ timeout: 1500 }).catch(() => '')).slice(0, 2000) };
  }

  return Object.freeze({
    discover,
    measure,
    // The ports hand over the measured box, viewport-relative (boundingBox, the same frame of reference page.mouse uses), and a viewport
    // screenshot's clip is viewport-relative too: proven on W5 real Camoufox on a SCROLLED page (RR4: adding the scroll offset pushed the
    // clip outside the viewport and the capture failed; without it the pixels are the frame's own). Only the clip is taken from the caller;
    // CSS pixels so the solver's crops line up on a high-density display.
    screenshot: ({ clip }) => page.screenshot({ type: 'png', clip: { x: clip.x, y: clip.y, width: clip.width, height: clip.height },
      scale: 'css', caret: 'initial', animations: 'allow', timeout: 5000 }),
    mouse: page.mouse,
  });
}
