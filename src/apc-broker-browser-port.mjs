/**
 * The private broker's deliberately small browser transfer surface.
 *
 * A target is resolved once (main-frame by default; explicitly admitted
 * child frames for personal autofill), and every later operation retains
 * that ElementHandle directly.  Selectors are therefore
 * an acquisition-time capability, never a way to find a fresh field later.
 */
import { keptWord } from './pure/kept-value.mjs';
import { createHash } from 'node:crypto';
import { ApcBrokerBrowserPortError, isBrokerPortCheck } from './apc-broker-browser-port-error.mjs';
export { ApcBrokerBrowserPortError, isBrokerPortCheck } from './apc-broker-browser-port-error.mjs';
import { recordBrokerFieldDiagnostic } from './apc-broker-field-diagnostic.mjs';
import { brokerSite } from './apc-broker-site.mjs';
import { privatePickerSource } from './apc-broker-private-picker.mjs';
import { selectWriterSource } from './browser-select-writer.mjs';
import { matchSelectOption } from './pure/select-option-match.mjs';
import { gatherSurfaceFacts, secretDisplayMetadata, secretDisplayContractSource } from './browser-kernel-surface-model.mjs';
import { frameIdentityMetadataOf } from './browser-page-surface-actions.mjs';
import { pressSelectFromPageList } from './browser-page-select-list.mjs'; // CARDSELECT0812 follow-up: the page's own list for a put-back dropdown

const MAX_CAPTURE_CHARS = 64 * 1024;
const MAX_DISCOVERED_PRIVATE_SOURCES = 32;
// Discovery is intentionally incomplete once this many source-shaped nodes
// have been inspected. It bounds broker work on hostile or malformed pages;
// callers must not interpret an empty result as proof no source exists.
const MAX_PRIVATE_SOURCE_CANDIDATES = 512;
const PRIVATE_SOURCE_CANDIDATE_SELECTOR = 'input,textarea,code,pre,kbd,samp,output,dd,td';
// Review evidence is deliberately smaller than a private capture.  It is a
// bounded, text-only description of the current document for the independent
// outbound reviewer, never an HTML or browser-state export.
const MAX_REVIEW_CHARS = 16_384;
const MAX_REVIEW_REDACTIONS = 64;
const MAX_PRIVATE_FINGERPRINT_BYTES = 64 * 1024;
const MAX_ORIGIN_CHARS = 2_048;
const MAX_SELECTOR_CHARS = 4_096;

const fail = (suffix, message) => {
  throw new ApcBrokerBrowserPortError(`apc_broker_browser_port_${suffix}`, message);
};

const explicitOriginScheme = /^[a-z][a-z0-9+.-]*:\/\//iu;
const schemeLessOrigin = /^(?:[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?$/iu;
const privateLoopbackHost = host => host === 'localhost' || host.endsWith('.localhost')
  || /^127(?:\.[0-9]{1,3}){3}$/u.test(host) || host === '[::1]';

export function canonicalPrivateOrigin(value) {
  if (typeof value !== 'string' || value.length < 1 || value.length > MAX_ORIGIN_CHARS) {
    fail('origin_invalid', 'private broker origin is invalid');
  }
  const input = explicitOriginScheme.test(value) ? value : schemeLessOrigin.test(value) ? `https://${value}` : null;
  if (input === null) fail('origin_invalid', 'private broker origin is invalid');
  let parsed;
  try { parsed = new URL(input); } catch { fail('origin_invalid', 'private broker origin is invalid'); }
  const loopback = privateLoopbackHost(parsed.hostname);
  if ((parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback))
    || parsed.origin !== input || parsed.username !== '' || parsed.password !== '') {
    fail('origin_invalid', 'private broker origin is invalid');
  }
  return parsed.origin;
}

function selectorOf(value) {
  if (typeof value !== 'string' || value.length < 1 || value.length > MAX_SELECTOR_CHARS) {
    fail('selector_invalid', 'private broker selector is invalid');
  }
  return value;
}

function rejectUnsupportedFrameScope(request) {
  if (Object.hasOwn(request, 'frame') || Object.hasOwn(request, 'frameName')) {
    fail('frame_unsupported', 'private broker frame scope is not supported');
  }
}

function privateTargetRequestOf(request) {
  if (request === null || typeof request !== 'object' || Array.isArray(request)) {
    fail('target_invalid', 'private broker target request is invalid');
  }
  let frameScope;
  if (Object.hasOwn(request, 'frameName')) rejectUnsupportedFrameScope(request);
  if (Object.hasOwn(request, 'frame')) {
    // LINKTRAPS trap 4 (2 Dec 2026): a frame inside a frame is named by nesting `frame` in `frame` (at most four levels),
    // each level its own iframe selector in its parent document and its exact origin.
    frameScope = [];
    for (let frame = request.frame; frame !== undefined; frame = frame.frame) {
      if (!frame || typeof frame !== 'object' || Array.isArray(frame) || frameScope.length >= MAX_FRAME_DEPTH
        || Object.keys(frame).some(key => !['selector', 'origin', 'frame'].includes(key))) rejectUnsupportedFrameScope(request);
      frameScope.push({ selector: selectorOf(frame.selector), origin: canonicalPrivateOrigin(frame.origin) });
    }
  }
  // EDGEFRAMES F6 (EF8): `within` points a label lookup at the page's own-site frames whose name says those words (the
  // frameName describe and fill candidates print); the page's own document is then not searched.
  if (request.within !== undefined && (typeof request.within !== 'string' || !request.within.trim() || request.within.length > 128
    || request.field === undefined || frameScope !== undefined)) fail('target_invalid', 'private broker within is invalid');
  return { origin: request.origin, selector: request.selector, field: request.field, frameScope,
    ...(request.within !== undefined ? { within: request.within.trim() } : {}) };
}

function privateSourceDiscoveryRequestOf(request) {
  if (request === null || typeof request !== 'object' || Array.isArray(request)
    || Object.keys(request).some(key => key !== 'origin' && key !== 'frame' && key !== 'frameName')) {
    fail('discovery_invalid', 'private broker source discovery request is invalid');
  }
  rejectUnsupportedFrameScope(request);
  return canonicalPrivateOrigin(request.origin);
}

function currentOrigin(page) {
  if (typeof page?.isClosed === 'function' && page.isClosed()) pageUnavailable();
  let value;
  try { value = page.url(); } catch { fail('page_unavailable', 'private broker page is unavailable'); }
  let origin;
  try { origin = new URL(value).origin; } catch { fail('page_unavailable', 'private broker page is unavailable'); }
  // An opaque URL origin is not the scheme-less hostname "null".
  if (origin === 'null') fail('origin_invalid', 'private broker origin is invalid');
  return origin;
}

function failureAfterElementOperation(page, check = 'field_operation') {
  if (typeof page?.isClosed === 'function' && page.isClosed()) pageUnavailable();
  // A live page cannot use a detached ElementHandle from the earlier document.
  // Treat this as replacement rather than exposing the driver's wording.
  pageChanged(check);
}

function pageUnavailable() {
  fail('page_unavailable', 'private broker page is unavailable');
}

function pageException(check) {
  throw new ApcBrokerBrowserPortError('apc_broker_browser_port_target_unavailable', 'private broker target is unavailable', check);
}

// STRIPE PAYOUT (2 Dec 2026): one code, many checks; `check` names which one refused (value-free, see
// apc-broker-browser-port-error.mjs), so a refusal on a real page says what to look at.
function pageChanged(check) {
  throw new ApcBrokerBrowserPortError('apc_broker_browser_port_target_changed', 'private broker target changed', check);
}

function pageCaptureTooLarge() {
  fail('capture_too_large', 'private broker capture exceeds 64 KiB');
}

// 0.10.14 item 7: a copy the event stage could not observe is answered at once, with the routes that work. `stopped`: a
// browser-made copy event was seen and stopped by the page before APC's listener could read it.
function copyNotObservable(stopped = false) {
  throw Object.assign(new ApcBrokerBrowserPortError('apc_broker_browser_port_copy_not_observable',
    stopped ? 'a copy event was seen and stopped by the page' : 'the button raised no copy event'), stopped ? { reason: 'copy_event_stopped' } : {});
}

function copyFailed() {
  fail('copy_failed', 'private broker copy could not be captured');
}

// COPYSTAGE01015 (0.10.15 item 4 part 2): the clipboard stage's three refusals. The first two come BEFORE the click.
// Another page open in the browser: what is on its clipboard after the click could be that page's (named by origin
// and title, the routing seat's ruling of 7 Dec 2026). A frame of another origin that is allowed to write the clipboard:
// the same, inside the page (named by its address). The clipboard as it was before the click: nothing was written, or
// the same value was already there.
function otherPagesOpen(pages) {
  throw Object.assign(new ApcBrokerBrowserPortError('apc_broker_browser_port_other_pages_open', 'another page is open in this browser'),
    { pages: Array.isArray(pages) ? pages : [] });
}
function copyFrameMayWrite(address) {
  throw Object.assign(new ApcBrokerBrowserPortError('apc_broker_browser_port_copy_frame_may_write', 'a frame of another site may write the clipboard'),
    { frame: typeof address === 'string' ? address : '' });
}
function copyUnchanged() {
  fail('copy_unchanged', 'the clipboard did not change with the click');
}
// After the click the page must still be alone: a page that opened with it, or a frame that appeared, could have written
// what is on the clipboard. Nothing is captured then, and nothing is emptied (no capture, nothing to clear).
function copyNotAlone({ pages = null, frame = null } = {}) {
  throw Object.assign(new ApcBrokerBrowserPortError('apc_broker_browser_port_copy_not_alone', 'the page was no longer alone after the click'),
    { ...(Array.isArray(pages) ? { pages } : {}), ...(typeof frame === 'string' ? { frame } : {}) });
}
// COPYSTAGE01015: the origin of the first frame of the page, of another origin than the page's own, that may write the
// clipboard ('' where it has no address to say), else null. Every frame the DRIVER knows is asked (so one inside a shadow
// root, an object or an embed too), by the origin of the document it HOLDS now, never the one its element names: its
// own element is asked, in the document that holds it, whether that origin may write. A frame with no address of its
// own (blank, srcdoc) is its parent's. One that cannot be asked is taken as allowed, and so is one that gives no answer
// in half a second (the question runs in a document the page controls: it must not be able to hold the copy), or when
// the whole walk has taken two seconds. At most 64 frames.
async function clipboardWritingFrameOf(page) {
  const main = page.mainFrame();
  const until = Date.now() + 2_000;
  const inTime = promise => new Promise(resolve => {
    const timer = setTimeout(() => resolve(true), Math.max(1, Math.min(500, until - Date.now())));
    Promise.resolve(promise).then(value => { clearTimeout(timer); resolve(value); }, () => { clearTimeout(timer); resolve(true); });
  });
  const originOf = frame => {
    for (let at = frame; at; at = at.parentFrame?.() ?? null) {
      let url = '';
      try { url = at.url(); } catch { url = ''; }
      if (url === '' || /^about:/iu.test(url)) continue;
      try { return new URL(url).origin; } catch { return 'null'; }
    }
    return 'null';
  };
  const own = originOf(main);
  let looked = 0;
  for (const frame of page.frames()) {
    if (frame === main || (typeof frame.isDetached === 'function' && frame.isDetached())) continue;
    if ((looked += 1) > 64) return '';
    const origin = originOf(frame);
    if (origin === own) continue;
    if (Date.now() >= until) return origin === 'null' ? '' : origin;
    let element = null;
    const may = await inTime((async () => {
      element = await frame.frameElement();
      return element.evaluate((holder, asked) => {
        try {
          const policy = holder.featurePolicy ?? holder.permissionsPolicy;
          if (typeof policy?.allowsFeature !== 'function') return true;
          return (asked !== 'null' && policy.allowsFeature('clipboard-write', asked) === true) || policy.allowsFeature('clipboard-write') === true;
        } catch { return true; }
      }, origin);
    })());
    void Promise.resolve().then(() => element?.dispose?.()).catch(() => {});
    if (may !== false) return origin === 'null' ? '' : origin;
  }
  return null;
}

// BROKERLEARN28: a Copy button that wrote two different values (a second copy, a debounced rewrite) leaves no single
// value to store; the capture refuses rather than keep whichever came first.
function copyAmbiguous() {
  fail('copy_ambiguous', 'private broker copy wrote more than one value');
}

function reviewInvalid() {
  fail('review_invalid', 'private broker review request is invalid');
}

function reviewUnavailable() {
  fail('review_unavailable', 'private broker review projection is unavailable');
}

function reviewEmpty() {
  fail('review_empty', 'private broker review projection is empty');
}

function reviewTooLarge() {
  fail('review_too_large', 'private broker review projection exceeds 16 KiB');
}

function reviewChanged() {
  fail('review_changed', 'private broker review context changed');
}

function readModeOf(value) {
  if (value === undefined) return 'field';
  if (value === null || typeof value !== 'object' || Array.isArray(value)) fail('read_invalid', 'private broker read request is invalid');
  // 0.10.14 item 7 (R1, R2): a wrong mode is refused with the three named, in the order to try them.
  if (value.mode !== undefined && value.mode !== 'field' && value.mode !== 'selection' && value.mode !== 'copy-button') {
    fail('mode_invalid', 'mode is field (the default), selection or copy-button');
  }
  return value.mode ?? 'field';
}

function valueOf(value) {
  if (typeof value !== 'string' || value.length > MAX_CAPTURE_CHARS) {
    fail('write_invalid', 'private broker write value is invalid');
  }
  return value;
}

function reviewRedactionsOf(options) {
  if (options === undefined) return [];
  if (options === null || typeof options !== 'object' || Array.isArray(options)
    || Object.keys(options).some(key => !['redactValues', 'beforeRelease', 'includePaymentField'].includes(key))
    || (options.includePaymentField !== undefined && typeof options.includePaymentField !== 'boolean')
    || (options.redactValues !== undefined && !Array.isArray(options.redactValues))
    || (options.beforeRelease !== undefined && typeof options.beforeRelease !== 'function')) {
    reviewInvalid();
  }
  const values = options.redactValues ?? [];
  if (values.length > MAX_REVIEW_REDACTIONS) reviewInvalid();
  const unique = [];
  for (const value of values) {
    if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > MAX_CAPTURE_CHARS) reviewInvalid();
    if (!unique.includes(value)) unique.push(value);
  }
  // Longer values first makes overlapping exact redactions deterministic.
  return unique.sort((left, right) => right.length - left.length);
}

// Serialized with each projection. Shadow-root forms are routing facts too.
export function brokerDeepQuerySource(root, selector) {
  const found = [], roots = [root];
  let visited = 0;
  while (roots.length) {
    const current = roots.shift();
    found.push(...current.querySelectorAll(selector));
    for (const element of current.querySelectorAll('*')) {
      if (++visited > 20_000) throw new Error('private projection traversal limit');
      if (element.shadowRoot) roots.push(element.shadowRoot);
      // Same-origin child documents participate in the top-page send guard.
      // Cross-origin contentDocument is null; access errors export no facts.
      if (element.localName === 'iframe') {
        try { if (element.contentDocument) roots.push(element.contentDocument); } catch { /* cross-origin frame */ }
      }
    }
  }
  return found;
}

// STRIPE PAYOUT (2 Dec 2026): `explain` (APC's own diagnostic call only) answers WHICH test found the element hidden, as a
// fixed word and the ancestor it tripped on (0: the element itself), instead of true. Every other caller gets true/false.
export function brokerVisuallyHiddenSource(element, maxAncestorDepth = 64, explain = false) {
    const hidden = (test, at = null) => explain === true ? (at === null ? test : `${test}:ancestor_${at}`) : true;
    try {
      const rect = element.getBoundingClientRect();
      if (rect.width < 4 || rect.height < 4) return hidden('size');
      const root = document.documentElement;
      if (rect.right + scrollX <= 0 || rect.bottom + scrollY <= 0
        || rect.left + scrollX >= Math.max(root.scrollWidth, root.clientWidth)
        || rect.top + scrollY >= Math.max(root.scrollHeight, root.clientHeight)) return hidden('offdocument');
      // STRIPE PAYOUT (2 Dec 2026, routing-seat ruling): an ancestor's overflow clips the element only when that ancestor is
      // in the element's containing-block chain, followed element by element by each one's own position: a static,
      // relative or sticky element is clipped by its parent; an absolute one by its nearest positioned (or
      // containing-block) ancestor; a fixed one only by an ancestor that makes a containing block for fixed (transform,
      // translate/rotate/scale, perspective, filter, backdrop-filter, contain, container-type, content-visibility:auto,
      // transform-style:preserve-3d, offset-path, view-transition-name, will-change of those; counted generously: an extra
      // one only makes the test stricter), else the viewport. The root element's overflow is the viewport's (never a box here: the
      // off-document clause covers the viewport); the body's is too, but only while the root's computed overflow is
      // visible (CSS overflow propagation); otherwise the body clips like any element.
      // A clip-path or a mask clips the element's whole subtree (fixed and absolute descendants included) to its own box.
      const masked = style => (style.clipPath && style.clipPath !== 'none') || (style.maskImage && style.maskImage !== 'none')
        || (style.webkitMaskImage && style.webkitMaskImage !== 'none');
      const fixedBlock = style => style.transform !== 'none' || (style.translate && style.translate !== 'none')
        || (style.rotate && style.rotate !== 'none') || (style.scale && style.scale !== 'none')
        || style.perspective !== 'none' || style.filter !== 'none'
        || (style.backdropFilter && style.backdropFilter !== 'none') || (style.webkitBackdropFilter && style.webkitBackdropFilter !== 'none')
        || /paint|layout|strict|content/u.test(style.contain ?? '') || (style.containerType && style.containerType !== 'normal')
        || style.contentVisibility === 'auto' || style.transformStyle === 'preserve-3d'
        || (style.offsetPath && style.offsetPath !== 'none') || (style.viewTransitionName && style.viewTransitionName !== 'none')
        || masked(style)
        || /transform|translate|rotate|scale|perspective|filter|contain|offset/u.test(style.willChange ?? '');
      const placement = style => style.position === 'fixed' ? 'fixed' : style.position === 'absolute' ? 'absolute' : 'flow';
      const rootElement = document.documentElement;
      // The body whose overflow CSS hands to the viewport: the html root's first body child, found by structure (never
      // document.body, which a page can redefine), and only while the root's own computed overflow is visible and neither
      // the root nor the body has any containment (contain, container-type, content-visibility), which stops the hand-over
      // and leaves the body clipping its own box.
      const contained = style => (style.contain ?? 'none') !== 'none' || (style.containerType && style.containerType !== 'normal')
        || (style.contentVisibility && style.contentVisibility !== 'visible');
      // (STRIPE PAYOUT attack round 2: HTML-namespace elements only, so a foreign-namespace <body> or root cannot stand in;
      // the body element is the root's first HTML body-or-frameset child, as the browser takes it, and a frameset there
      // hands nothing on.)
      const XHTML = 'http://www.w3.org/1999/xhtml';
      const propagatingBody = (() => {
        try {
          if (rootElement?.namespaceURI !== XHTML || rootElement.localName !== 'html') return null;
          const rootStyle = getComputedStyle(rootElement);
          if (rootStyle.overflow !== 'visible' || contained(rootStyle)) return null;
          for (let child = rootElement.firstElementChild; child; child = child.nextElementSibling) {
            if (child.namespaceURI !== XHTML || !['body', 'frameset'].includes(child.localName)) continue;
            return child.localName === 'body' && !contained(getComputedStyle(child)) ? child : null;
          }
        } catch { /* none */ }
        return null;
      })();
      let chain = null; // how the last element of the containing-block chain is placed
      // STRIPE PAYOUT attack round 2 (routing-seat ruling): the containing-block rule only ever LOOSENS v0.10.14.8's. Wherever
      // it lets through an overflow box under 4 px that .8 counted (an ancestor outside the chain, the root, the body that
      // hands its overflow on), the browser's own hit test must find the element; any clip the rule does not model fails
      // closed (check overflow_escape).
      let loosened = false;
      const tiny = node => { const box = node.getBoundingClientRect(); return box.width < 4 || box.height < 4; };
      const clipping = style => ['hidden', 'clip'].includes(style.overflow);
      let depth = 0;
      for (let current = element; current && current.nodeType === Node.ELEMENT_NODE; current = current.parentElement ?? current.getRootNode?.().host) {
        if (++depth > maxAncestorDepth) return hidden('depth');
        const at = depth - 1;
        const style = getComputedStyle(current);
        if (current.hasAttribute('hidden')) return hidden('hidden_attr', at);
        if (current.hasAttribute('inert')) return hidden('inert', at);
        if (style.display === 'none') return hidden('display', at);
        if (style.contentVisibility === 'hidden') return hidden('content_visibility', at);
        if (['hidden', 'collapse'].includes(style.visibility)) return hidden('visibility', at);
        if (Number.parseFloat(style.opacity) < 0.1) return hidden('opacity', at);
        if (/rect\(\s*0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?\s*\)/u.test(style.clip)) return hidden('clip', at);
        if (/inset\(\s*(?:50|100)%|circle\(\s*0(?:px|%)?\s*[a)]|ellipse\(\s*0(?:px|%)?\s/u.test(style.clipPath)) return hidden('clip_path', at);
        if (current === element) { chain = placement(style); continue; }
        if (masked(style)) {
          const box = current.getBoundingClientRect();
          if (box.width < 4 || box.height < 4) return hidden('clip_path', at);
        }
        const inChain = chain === 'flow' || (chain === 'absolute' && (style.position !== 'static' || fixedBlock(style)))
          || (chain === 'fixed' && fixedBlock(style));
        if (!inChain) { if (clipping(style) && tiny(current)) loosened = true; continue; }
        chain = placement(style);
        const viewportsOwn = current === rootElement || (propagatingBody !== null && current === propagatingBody);
        if (clipping(style) && tiny(current)) {
          if (!viewportsOwn) return hidden('overflow_box', at);
          loosened = true;
        }
      }
      if (loosened) {
        // The hit test at the centre of the element's visible part (within the viewport), in its own document or shadow
        // root, through the DOM's own methods (never a method an element or the page put on the instance): it must find
        // the element itself or something inside it.
        // (Round 3, routing-seat ruling after the re-check of 8b68ec9da: the visible part is at least 4x4 px, as .8's size
        // test asks of the element; five points, the centre and 2 px either side on each axis, so a clip under 4 px cannot
        // hold them all; and a hit inside counts only through in-flow descendants, since a fixed or absolute one can
        // escape the clip that hides the element.)
        const left = Math.max(rect.left, 0), top = Math.max(rect.top, 0);
        const right = Math.min(rect.right, innerWidth), bottom = Math.min(rect.bottom, innerHeight);
        if (right - left < 4 || bottom - top < 4) return hidden('overflow_escape');
        const scope = Reflect.apply(Node.prototype.getRootNode, element, []);
        const pointAt = scope instanceof ShadowRoot ? ShadowRoot.prototype.elementFromPoint : Document.prototype.elementFromPoint;
        const cx = left + (right - left) / 2, cy = top + (bottom - top) / 2;
        for (const [x, y] of [[cx, cy], [cx - 2, cy], [cx + 2, cy], [cx, cy - 2], [cx, cy + 2]]) {
          const hit = Reflect.apply(pointAt, scope, [x, y]);
          if (hit === null || (hit !== element && !Reflect.apply(Node.prototype.contains, element, [hit]))) return hidden('overflow_escape');
          for (let node = hit; node && node !== element; node = node.parentElement ?? node.getRootNode?.().host) {
            if (['fixed', 'absolute'].includes(getComputedStyle(node).position)) return hidden('overflow_escape');
          }
        }
      }
      return false;
    } catch {
      return hidden('exception');
    }
  }

export function brokerRuleTargetSource(element, { includePaymentField = false, redactValues, labelsFor, formFor, isSubmitter, rawFormState, hidden, visuallyHidden }) {
  // Read through the native prototype so named children cannot replace a
  // reflector or a DOM method. Bind methods to the real form, preserving identity.
  const formProperty = (form, key) => {
    const value = globalThis.HTMLFormElement && form
      ? Reflect.get(HTMLFormElement.prototype, key, form) : form?.[key];
    return typeof value === 'function' ? value.bind(form) : value;
  };
    if (!element) return null;
    const labels = [element.name, element.id, element.getAttribute('aria-label'), element.getAttribute('placeholder'), labelsFor(element)]
      .filter(value => typeof value === 'string');
    const text = labels.join(' ').toLowerCase();
    const autocomplete = new Set((element.autocomplete ?? '').toLowerCase().split(/\s+/u).filter(Boolean));
    const compactText = text.replace(/[^a-z0-9]/gu, '');
    const generic = /(?:comment|chat|message|search|feedback|description|free[\s_-]*text|notes?|title|key[\s_-]*name|promo|coupon|zip|postal)/iu.test(text);
    let kind = 'unknown';
    if (element.localName === 'input' && !generic) {
      if (element.type === 'password') kind = /(?:api[\s_-]*key|client[\s_-]*secret|access[\s_-]*token|refresh[\s_-]*token|private[\s_-]*key|secret)/iu.test(text) ? 'secret' : 'password';
      else if (['text', 'email', 'tel', 'number'].includes(element.type)) {
        if (autocomplete.has('one-time-code') || /(?:^|[^a-z])(?:otp|totp|one[\s_-]*time[\s_-]*code|verification[\s_-]*code|security[\s_-]*code)(?:$|[^a-z])/iu.test(text)) kind = 'one-time-code';
        else if (/(?:^|[^a-z])(?:api[\s_-]*key|secret|client[\s_-]*secret|access[\s_-]*token|refresh[\s_-]*token|private[\s_-]*key)(?:$|[^a-z])/iu.test(text)) kind = 'secret';
        else if (/(?:^|[^a-z])(?:pin|passcode)(?:$|[^a-z])/iu.test(text)) kind = 'password';
        else if (element.type === 'email' || ['username', 'email', 'tel'].some(token => autocomplete.has(token))
          || ['username', 'emailaddress', 'login', 'phone', 'phonenumber', 'telephone'].some(token => compactText.includes(token))) kind = 'username';
      }
    }
    // Whether this box asks for a one-time code, by the SAME rule as the sign-in's page read (src/apc-signin-fields.mjs, its
    // `codes`; tests/signin-code-agree.test.mjs holds the two together). A fact beside `kind`, never instead of it: what a
    // password's fill sees of its box is as it was.
    const code = (() => {
      if (element.localName !== 'input' || generic || !['text', 'email', 'tel', 'number', 'password'].includes(element.type)) return false;
      if (autocomplete.has('one-time-code')) return element.getAttribute('maxlength') !== '1';
      if ([...autocomplete].some(token => token.startsWith('cc-') || token.endsWith('-password') || token === 'username')) return false;
      const split = value => `${value ?? ''}`.replace(/([a-z])([A-Z])/gu, '$1 $2');
      const shown = [element.getAttribute('aria-label'), labelsFor(element), element.getAttribute('placeholder'), element.name, element.id].map(value => `${value ?? ''}`.trim()).find(Boolean);
      const CODE_SAID = /one[\s_-]*time[\s_-]*(?:code|pass(?:word|code)|pin)|(?:verification|authenticat(?:ion|or))[\s_-]*(?:app[\s_-]*)?code|(?<![a-z])(?:otp|totp|mfa|2fa)(?![a-z])/giu;
      const CODE_BESIDE = /(?<![a-z])(?:enter|please|your|the|an?|code|token|value|box|field|input|six|digits?)(?![a-z])|[^\p{L}]+/giu;
      if (element.type === 'password') { const said = split(shown), rest = said.replace(CODE_SAID, ' '); return rest !== said && rest.replace(CODE_BESIDE, '') === ''; }
      const CODE_NAMED = /(?:^|[^a-z])(?:otp|totp|mfa|2fa|one[\s_-]*time[\s_-]*(?:code|pass(?:word|code)?|pin)|(?:verification|security|authenticat(?:ion|or)|login|sign[\s_-]?in)[\s_-]*(?:app[\s_-]*)?code|passcode)(?:$|[^a-z])|^\s*(?:enter\s+(?:the\s+|your\s+)?)?(?:\d[\s-]*digit\s+)?code\s*[:*]?\s*$/iu;
      return element.getAttribute('maxlength') !== '1' && [shown, element.name, element.id, element.getAttribute('placeholder')].some(value => CODE_NAMED.test(split(value)));
    })();
    let paymentField, addressPart;
    if (includePaymentField) {
      // Categorical payment evidence for a private fill into an explicitly
      // selected control. Labels and selectors never leave this projection.
      const paymentFields = {
        'cc-name': 'cardholder', 'cc-number': 'card number', 'cc-exp': 'expiry',
        'cc-exp-month': 'expiry month', 'cc-exp-year': 'expiry year', 'cc-csc': 'security code',
        cardholder: 'cardholder', 'name on card': 'cardholder', 'cardholder name': 'cardholder',
        'card number': 'card number', 'credit card number': 'card number', cvv: 'security code', cvv2: 'security code',
        cvc: 'security code', cvc2: 'security code', 'card security code': 'security code', 'card verification value': 'security code',
        'expiry month': 'expiry month', 'expiry year': 'expiry year', 'expiration month': 'expiry month',
        'expiration year': 'expiry year', 'expiration date': 'expiry', 'expiry date': 'expiry',
        'billing address': 'billing address', 'bank name': 'bank name', 'account holder': 'account holder',
        'account number': 'account number', 'bank account number': 'account number', 'routing number': 'routing number',
        iban: 'iban', swift: 'swift', bic: 'swift', 'swift code': 'swift', 'account type': 'account type',
        'wallet address': 'public address', 'public address': 'public address', 'crypto address': 'public address',
        'wallet network': 'network', 'blockchain network': 'network', 'crypto network': 'network',
      };
      const normalized = labels.map(value => value.replace(/([a-z])([A-Z])/gu, '$1 $2').toLowerCase().replace(/[^a-z0-9]+/gu, ' ').trim());
      const meanings = new Set([...autocomplete, ...normalized].filter(key => Object.hasOwn(paymentFields, key)).map(key => paymentFields[key]));
      if (autocomplete.has('billing') && autocomplete.has('street-address')) meanings.add('billing address');
      const unrelated = generic || normalized.some(name => /(?:^| )(?:contact|newsletter|login|user ?name|password|e ?mail|phone)(?: |$)/u.test(name))
        || ['email', 'tel', 'username', 'current-password', 'new-password', 'one-time-code'].some(token => autocomplete.has(token));
      // A masked CVV can be an input[type=password]. Only explicit card
      // evidence distinguishes it from an actual password or OTP box.
      paymentField = unrelated || meanings.size > 1 ? 'unrelated' : [...meanings][0];
      // FRICTION23 (the non-author review's F1, 5 Dec 2026): the ONE part of an address this box asks for, by the page's own
      // autocomplete token, else by the box's own names where they say nothing unrelated but a zip or a postal code
      // ("postalCode", "ZIP / Postal code", "City / Town", "State / Province", "address1"): 'several' where it asks for more
      // than one ("City, State ZIP"), 'other' for a part no split serves (a county). A card's one-line billing address
      // goes into such a box as that part alone, never whole, and a box named zip or postal takes it only so. Categorical:
      // never a value, a label or a selector.
      const declaredParts = { 'postal-code': 'postal code', 'address-level2': 'city', 'address-level1': 'state', country: 'country', 'country-name': 'country',
        'street-address': 'street address', 'address-line1': 'address line 1', 'address-line2': 'address line 2', 'address-line3': 'other', 'address-level3': 'other', 'address-level4': 'other',
        // (The verify of 90ffa3781: a Company or Organization box of an address block took the whole billing line.)
        organization: 'other',
        // (The routing seat's ruling (a) of 5 Dec, 14:22Z: a name box is never an address's box.)
        name: 'other', 'given-name': 'other', 'additional-name': 'other', 'family-name': 'other', 'honorific-prefix': 'other', 'honorific-suffix': 'other', nickname: 'other' };
      const parts = new Set([...autocomplete].filter(key => Object.hasOwn(declaredParts, key)).map(key => declaredParts[key]));
      const otherwise = /(?:comment|chat|message|search|feedback|description|free[\s_-]*text|notes?|title|key[\s_-]*name|promo|coupon)/iu.test(text)
        || normalized.some(name => /(?:^| )(?:contact|newsletter|login|user ?name|password|e ?mail|phone)(?: |$)/u.test(name))
        || ['email', 'tel', 'username', 'current-password', 'new-password', 'one-time-code'].some(token => autocomplete.has(token));
      const scoped = '(?:billing|shipping|bill|ship|address|addr|card|cc|payment)?';
      // The parts a box's names ask for (the words below), into `into`.
      const wordsInto = (names, into) => {
        for (const name of names) {
          const compact = name.replace(/ /gu, '');
          const says = (words, joined) => new RegExp(`(?:^| )(?:${words})(?: |$)`, 'u').test(name) || (joined !== undefined && new RegExp(joined, 'u').test(compact));
          const country = says('country|nation', `^${scoped}country(?:code|name)?$`);
          const second = says('(?:address|addr|street|line) ?(?:line ?)?(?:2|two)|apt|apartment|suite|unit (?:number|no|num)', '(?:address|addr|street)(?:line)?2$|^unit$');
          if (says('zip(?: ?code)?|postal(?: ?code)?|post ?code', '(?:zip|postal|post)code$|zip$')) into.add('postal code');
          if (says('city|town|locality|suburb', `^${scoped}(?:city|town)(?:name)?$`)) into.add('city');
          if (says(country ? 'state|province' : 'state|province|region', `^${scoped}(?:state|province|region)(?:code|name)?$`)) into.add('state');
          if (country) into.add('country');
          // (The second review: a house-number or street-number box, and a "route" box beside one, ask for a piece of the
          // street no split gives: refused, never the street line and never the whole text.)
          const piece = says('(?:house|street|building|bldg|civic) ?(?:number|no|num|nr)|route', '(?:house|street|building|civic)(?:number|no|num|nr)$');
          if (second) into.add('address line 2');
          else if (!piece && says('(?:address|addr|street|line) ?(?:line ?)?(?:1|one)|street', '(?:address|addr|street)(?:line)?1$')) into.add('address line 1');
          // (A company's box; and a person's name box, the routing seat's ruling (a) of 5 Dec, 14:22Z: "Full name", "First
          // name", "Last name". "Street name" and "City name" are parts above; a card's own name box is the card gate's.)
          if (piece || says('county|district|prefecture|company|organi[sz]ation|business name|employer|(?:full|first|last|given|family|middle) ?name|surname|forename',
            '^(?:billing|shipping|bill|ship|address|addr|card|cc|payment)?(?:company|organi[sz]ation)(?:name)?$|^(?:your|full|first|last|given|family|middle|billing|shipping|customer|contact|recipient)?name$|^[flm]name$')) into.add('other');
        }
      };
      if (parts.size === 0 && !otherwise && meanings.size === 0) wordsInto(normalized, parts);
      // ('address': a box that asks for an address whole, by its own words and nothing else: "Address", "Billing address",
      // "Street address" is a part above. The routing seat's ruling 4 on seal request 1: a card whose billing address the
      // agent may not read goes only into an address's box, a part's or a whole one's.)
      const whole = parts.size === 0 && !otherwise && normalized.some(name => /^(?:(?:billing|card|payment|home|mailing|postal|residential|full|your|my|complete|primary|current) )*address$/u.test(name)
        || /^(?:billing|card|payment|home|mailing)?address$/u.test(name.replace(/ /gu, '')));
      // (The routing seat's ruling (b) of 5 Dec, 14:22Z: a bare "Address" box in a form that ALSO has a city box and a
      // postal-code box of its own asks for the street line, not the whole address. Its form's other boxes are read by the
      // same words; with no form, its fieldset, section or group. Where there are no such boxes it takes the whole address.)
      let beside = null;
      if (whole) {
        try {
          const around = formFor(element) ?? element.closest?.('fieldset,section,[role="form"],[role="group"]') ?? null;
          const boxes = around ? Array.from((around.localName === 'form' ? formProperty(around, 'elements') : null) ?? around.querySelectorAll('input,select,textarea')).slice(0, 200) : [];
          beside = new Set();
          for (const other of boxes) {
            if (other === element || !['input', 'select', 'textarea'].includes(other.localName) || other.type === 'hidden') continue;
            const tokens = `${other.autocomplete ?? other.getAttribute?.('autocomplete') ?? ''}`.toLowerCase().split(/\s+/u).filter(Boolean);
            for (const token of tokens) if (Object.hasOwn(declaredParts, token)) beside.add(declaredParts[token]);
            wordsInto([other.name, other.id, other.getAttribute?.('aria-label'), other.getAttribute?.('placeholder'), labelsFor(other)].filter(value => typeof value === 'string')
              .map(value => value.replace(/([a-z])([A-Z])/gu, '$1 $2').toLowerCase().replace(/[^a-z0-9]+/gu, ' ').trim()), beside);
          }
        } catch { beside = null; }
      }
      const streetOnly = whole && beside !== null && beside.has('city') && beside.has('postal code');
      addressPart = streetOnly ? 'address line 1' : whole ? 'address' : parts.size === 0 ? undefined : parts.size === 1 ? [...parts][0] : 'several';
    }
    const form = formFor(element);
    const states = form ? [rawFormState(form)] : [];
    if (form) for (const submitter of [...Array.from(formProperty(form, 'elements') ?? formProperty(form, 'getRootNode')().querySelectorAll('button,input')), ...Array.from(formProperty(form, 'getRootNode')?.().querySelectorAll?.('input[type="image"]') ?? []).filter(control => control.type === 'image')]) {
      if (formFor(submitter) !== form || !isSubmitter(submitter)) continue;

      states.push(rawFormState(form, submitter));
    }
    // Private routing facts retain their original origins, including foreign
    // form routes. Only the separate model payload is value-redacted by the
    // transfer service; feeding that copy back here would erase route evidence.
    const forms = states.map(state => {
      try {
        const url = new URL(state.href);
        return { origin: url.username || url.password ? null : url.origin,
          method: state.method, target: ['', '_self'].includes(state.target) ? state.target : 'other' };
      } catch { return { origin: null }; }
    });
    // Structural writability also serves personal autofill's native controls
    // and private pickers. Credential admission still requires the input-only
    // kind above; a textarea or combobox never becomes a credential field.
    const supportedControl = ['input', 'textarea', 'select'].includes(element.localName)
      || element.getAttribute('role') === 'combobox';
    // LINKTRAPS R1: the rule evidence (site lock, destinations) names the receiving document's own origin.
    return { origin: (() => { try { return typeof self !== 'undefined' && typeof self?.origin === 'string' ? self.origin : location.origin; } catch { return typeof location === 'undefined' ? undefined : location.origin; } })(), kind, ...(code ? { code: true } : {}), ...(paymentField ? { paymentField } : {}), ...(addressPart ? { addressPart } : {}),
      // (EDGEFRAMES F4, R17: a read-only box that says it opens when focused, by the page's own onfocus attribute, is
      // focused at the write and refused there if it stays read-only; any other read-only box is refused before review.)
      writable: element.isConnected === true && supportedControl && !element.disabled
        && (!element.readOnly || (element.getAttribute('onfocus') !== null || element.getAttribute('onfocusin') !== null))
        && element.getAttribute('aria-disabled') !== 'true' && element.getAttribute('aria-readonly') !== 'true'
        && !element.isContentEditable && !element.matches(':disabled') && !element.closest('[hidden],[inert]')
        && !hidden(element) && element.getClientRects().length > 0 && !visuallyHidden(element),
      forms,
      // A detached form-associated input is never treated as a framework form.
      // This describes DOM structure, not a claim about arbitrary page scripts.
      formless: !form && element.isConnected === true && !element.hasAttribute('form') };
  }

// Runs entirely in the already-pinned page document. It exports rendered text
// plus an explicitly untrusted observed-control section; it never exports raw
// HTML, values, editable subtrees, browser state, or URL query/fragment data.
// Reviewer text is redacted before UTF-8 truncation; the structural core
// is independent of that text budget and always captured.
// Semantic exclusions and exact host-supplied redactions reduce exposure but
// cannot prove that arbitrary visible prose contains no unknown secret.
// This function is serialized for page evaluation; keep it free of module
// closures and imports.
const RULE_NEEDED = 'apc_select_rule_needed'; // (SELECTFILL01431: a page function composed without the dropdown rule asks for it; see composePicker)
function reviewProjectionSource(root, { maxBytes, maxPrivateBytes, redactValues, includeTarget, includePaymentField = false, includeText = false, write = null }) {
  // Read through the native prototype so named children cannot replace a
  // reflector or a DOM method. Bind methods to the real form, preserving identity.
  const formProperty = (form, key) => {
    const value = globalThis.HTMLFormElement && form
      ? Reflect.get(HTMLFormElement.prototype, key, form) : form?.[key];
    return typeof value === 'function' ? value.bind(form) : value;
  };
  // (Each named once: the composer puts the rule's source, or null, in its place. A world that composes this function
  // itself without the rule (tests/apc-broker-friction-capture) reads none, as null.)
  const matchOption = (() => { try { return __APC_SELECT_MATCH__; } catch { return null; } })();
  const selectWriter = (() => { try { return __APC_SELECT_WRITER__(matchOption); } catch { return null; } })();
  const picker = __APC_PRIVATE_PICKER__(matchOption);
  // (Composed without the dropdown rule: a write into a dropdown asks for it, before anything is read or touched.)
  if (matchOption === null && write !== null && (root?.localName === 'select' || picker.isPicker(root))) return 'apc_select_rule_needed';
  const deepQuery = __APC_DEEP_QUERY__;
  const textEncoder = new TextEncoder();
  const byteLength = value => textEncoder.encode(value).byteLength;
  const maxRawChars = 1_048_576;
  const maxVisitedTextNodes = 20_000;
  const maxAncestorDepth = 128;
  const secretName = /(?:^|[^a-z0-9])(?:password|passphrase|secret|credential|bearer|private[-_\s]?key|api[-_\s]?key|client[-_\s]?secret|access[-_\s]?token|refresh[-_\s]?token)(?:$|[^a-z0-9])/iu;
  const excludedTag = new Set(['SCRIPT', 'STYLE', 'META', 'NOSCRIPT', 'TEMPLATE', 'INPUT', 'TEXTAREA', 'SELECT', 'OPTION', 'OPTGROUP', 'CODE', 'PRE', 'KBD', 'SAMP']);
  const blockSelector = 'address,article,aside,blockquote,dd,div,dl,dt,fieldset,figcaption,figure,footer,form,h1,h2,h3,h4,h5,h6,header,li,main,nav,p,section,table,td,th';
  const normalUrl = value => {
    try {
      const parsed = new URL(value);
      return `${parsed.origin}${parsed.pathname}`;
    } catch {
      return '[redacted-url]';
    }
  };
  const sanitize = value => {
    let next = value;
    for (const secret of redactValues) next = next.split(secret).join('[redacted]');
    next = next.replace(/https?:\/\/[^\s<>"'`]+/giu, candidate => {
      const trimmed = candidate.replace(/[),.;:!?]+$/u, '');
      const suffix = candidate.slice(trimmed.length);
      return `${normalUrl(trimmed)}${suffix}`;
    });
    // These are deliberately narrow, well-known bearer formats.  Broad
    // entropy matching would erase ordinary identifiers and instructions.
    next = next
      .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/gu, '[redacted-token]')
      .replace(/\bgh[pousr]_[A-Za-z0-9]{20,}\b/giu, '[redacted-token]')
      .replace(/\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/giu, '[redacted-token]')
      .replace(/\bAKIA[0-9A-Z]{16}\b/gu, '[redacted-token]')
      .replace(/\bBearer\s+[A-Za-z0-9._~-]{16,}\b/giu, 'Bearer [redacted-token]');
    return next.replace(/\s+/gu, ' ').trim();
  };
  const hidden = element => {
    if (element.hidden || element.getAttribute('aria-hidden') === 'true') return true;
    try {
      const style = getComputedStyle(element);
      return style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse';
    } catch {
      return true;
    }
  };
  // A control a person cannot see is not a credential destination for the
  // rules, even when it is displayed: fully transparent (on itself or an
  // ancestor), smaller than 4 px, clipped away, or placed outside the document.
  const visuallyHidden = element => __APC_VISUALLY_HIDDEN__(element, maxAncestorDepth);
  const secretDisplay = element => {
    if (element.localName === 'label' || element.localName === 'legend') return false;
    for (const name of ['data-secret', 'data-sensitive', 'data-private', 'aria-label', 'title', 'data-label', 'data-field', 'name', 'id', 'class']) {
      const value = element.getAttribute?.(name);
      if ((name === 'data-secret' || name === 'data-sensitive' || name === 'data-private') && value !== null) return true;
      if (typeof value === 'string' && secretName.test(value)) return true;
    }
    return false;
  };
  const codeCarrier = element => {
    if (element.localName === 'label' || element.localName === 'legend') return false;
    for (const name of ['class', 'id', 'data-kind', 'data-format', 'role']) {
      const value = element.getAttribute?.(name);
      if (typeof value === 'string' && /(?:^|[-_\s])(?:code|snippet|monospace)(?:$|[-_\s])/iu.test(value)) return true;
    }
    return false;
  };
  const exactSecretContainer = element => redactValues.some(secret => element.textContent === secret);
  const excluded = element => {
    let depth = 0;
    for (let current = element; current && current.nodeType === Node.ELEMENT_NODE; current = current.parentElement ?? current.getRootNode?.().host) {
      if (++depth > maxAncestorDepth) return null;
      if (['combobox', 'listbox'].includes(current.getAttribute('role'))) return true;
      if (excludedTag.has(current.tagName) || current.hasAttribute('hidden') || hidden(current)) return true;
      if (current.isContentEditable || (current.hasAttribute('contenteditable') && current.getAttribute('contenteditable') !== 'false')) return true;
      if (secretDisplay(current) || codeCarrier(current) || exactSecretContainer(current)) return true;
    }
    return false;
  };
  const safeText = value => {
    if (typeof value !== 'string' || value.length > 4_096) return null;
    const scrubbed = sanitize(value);
    return byteLength(scrubbed) <= 512 ? scrubbed : null;
  };
  const rawFormState = (form, submitter = null) => {
    // Read through the native prototype so named children cannot replace a
    // reflector or a DOM method. Bind methods to the real form, preserving identity.
    const formProperty = (form, key) => {
      const value = globalThis.HTMLFormElement && form
        ? Reflect.get(HTMLFormElement.prototype, key, form) : form?.[key];
      return typeof value === 'function' ? value.bind(form) : value;
    };
    if (!form) return null;
    try {
      const submitterAttribute = name => submitter?.hasAttribute(name) ? submitter.getAttribute(name) : null;
      const actionAttribute = submitterAttribute('formaction') ?? formProperty(form, 'getAttribute')('action');
      const methodAttribute = submitterAttribute('formmethod') ?? formProperty(form, 'getAttribute')('method');
      const targetAttribute = submitterAttribute('formtarget') ?? formProperty(form, 'getAttribute')('target');
      const enctypeAttribute = submitterAttribute('formenctype') ?? formProperty(form, 'getAttribute')('enctype');
      const submitterOverrides = submitter?.hasAttribute('formaction') === true;
      // Native reflected properties carry HTML form semantics for empty action
      // attributes and submitter overrides. Raw attributes remain below for
      // the private change fingerprint.
      const effectiveAction = (submitterOverrides ? submitter.formAction : formProperty(form, 'action')) || (formProperty(form, 'ownerDocument') ?? document).location.href;
      const parsed = new URL(effectiveAction);
      if (parsed.protocol === 'javascript:') return { actionAttribute, href: (formProperty(form, 'ownerDocument') ?? document).location.href, methodAttribute, method: formProperty(form, 'method') || 'get', targetAttribute, target: '', enctypeAttribute, enctype: formProperty(form, 'enctype') || 'application/x-www-form-urlencoded' };
      return {
        actionAttribute,
        href: parsed.href,
        methodAttribute,
        method: (submitter?.hasAttribute('formmethod') ? submitter.formMethod : formProperty(form, 'method')) || 'get',
        targetAttribute,
        target: (submitter?.hasAttribute('formtarget') ? submitter.formTarget
          : formProperty(form, 'hasAttribute')('target') ? formProperty(form, 'target') : (formProperty(form, 'ownerDocument') ?? document).querySelector('base[target]')?.getAttribute('target')) ?? '',
        enctypeAttribute,
        enctype: (submitter?.hasAttribute('formenctype') ? submitter.formEnctype : formProperty(form, 'enctype'))
          || 'application/x-www-form-urlencoded',
      };
    } catch {
      return null;
    }
  };
  const observedFormState = raw => {
    if (!raw) return null;
    try {
      const parsed = new URL(raw.href);
      const action = safeText(`${parsed.origin}${parsed.pathname}`);
      // Camoufox's URLSearchParams exposes the standard forEach method while
      // its keys() iterator is not iterable. Build the small, unique key list
      // with the callback API so review projection stays browser-agnostic.
      const queryKeys = [];
      let queryOverflow = false;
      parsed.searchParams.forEach((unused, key) => {
        if (queryOverflow || queryKeys.includes(key)) return;
        if (queryKeys.length >= 33) {
          queryOverflow = true;
          return;
        }
        queryKeys.push(key);
      });
      const safeQueryKeys = queryKeys.map(safeText);
      const method = safeText(raw.method)?.toLowerCase();
      const target = safeText(raw.target);
      const enctype = safeText(raw.enctype)?.toLowerCase();
      if (!action || !method || target === null || !enctype || queryOverflow
        || safeQueryKeys.length > 32 || safeQueryKeys.some(key => !key)) return null;
      return { action, queryKeys: safeQueryKeys, hasFragment: parsed.hash.length > 0, method, target, enctype };
    } catch {
      return null;
    }
  };
  // A form-associated control belongs to element.form only: an input whose
  // form attribute names no form (form="missing") is submitted with no form,
  // so it must not inherit an ancestor form's facts. Only elements that are
  // not form-associated (contenteditable, ARIA widgets) use the visual form.
  const formFor = element => ('form' in element ? element.form : element.closest?.('form')) ?? null;
  // Only a submit button submits (a <button> without a type is one); a
  // type="button" menu or theme toggle has no form facts to report.
  const isSubmitter = element => (element.localName === 'button' && element.type === 'submit')
    || (element.localName === 'input' && ['submit', 'image'].includes(element.type.toLowerCase()));
  const submitterFacts = element => {
    const form = formFor(element);
    if (!form || !isSubmitter(element)) return null;
    const facts = { tag: element.localName, type: element.getAttribute('type') ?? 'submit' };
    for (const name of ['id', 'name']) {
      const value = element.getAttribute(name);
      if (value !== null) {
        const scrubbed = safeText(value);
        if (scrubbed === null) return null;
        facts[name] = scrubbed;
      }
    }
    const effective = observedFormState(rawFormState(form, element));
    if (!effective) return null;
    facts.effective = effective;
    return facts;
  };
  const formFacts = form => {
    const facts = observedFormState(rawFormState(form));
    if (!facts) return null;
    for (const name of ['id', 'name']) {
      const value = formProperty(form, 'getAttribute')(name);
      if (value !== null) {
        const scrubbed = safeText(value);
        if (scrubbed === null) return null;
        facts[name] = scrubbed;
      }
    }
    const submitters = [];
    for (const element of deepQuery(document, 'button,input')) {
      if (formFor(element) !== form || !isSubmitter(element)) continue;

      const details = submitterFacts(element);
      if (!details) return null;
      submitters.push(details);
    }
    if (submitters.length) facts.submitters = submitters;
    return facts;
  };
  const labelsFor = element => {
    const labels = element.labels ? Array.from(element.labels) : [];
    const joined = labels.map(label => {
      const clone = label.cloneNode(true);
      for (const value of clone.querySelectorAll('input,textarea,select,[role="combobox"],[role="listbox"]')) value.remove();
      return clone.textContent ?? '';
    }).join(' ');
    return safeText(joined);
  };
  const controlFacts = element => {
    const facts = { tag: element.localName ?? '' };
    for (const name of ['type', 'name', 'id', 'autocomplete', 'aria-label', 'placeholder', 'role']) {
      // Pickers commonly reflect their selected private value in aria-label.
      // Retain it only in the private change fingerprint below.
      if (name === 'aria-label' && picker.isPicker(element)) continue;
      const value = element.getAttribute?.(name);
      if (value !== null && value !== undefined) {
        const scrubbed = safeText(value);
        if (scrubbed === null) return null;
        facts[name] = scrubbed;
      }
    }
    const label = labelsFor(element);
    if (label === null) return null;
    if (label) facts.label = label;
    facts.disabled = element.disabled === true;
    // EDGEFRAMES F4: a box the broker's own focus opened reads as it was approved (read-only).
    facts.readOnly = element.readOnly === true || globalThis[Symbol.for('apc.edgeframes.openedOnFocus')]?.has?.(element) === true;
    facts.required = element.required === true;
    const form = formFor(element);
    facts.form = form === null ? null : observedFormState(rawFormState(form));
    if (form !== null && facts.form === null) return null;
    const submitter = submitterFacts(element);
    // A submit button outside every form submits nothing: no facts, no refusal.
    if (isSubmitter(element) && form !== null && submitter === null) return null;
    if (submitter !== null) facts.submitter = submitter;
    return facts;
  };
  const observedFacts = selectedTarget => {
    const forms = [];
    for (const form of deepQuery(document, 'form')) {
      if (forms.length >= 32) return null;
      const facts = formFacts(form);
      if (!facts) return null;
      for (const name of ['id', 'name']) {
        const value = formProperty(form, 'getAttribute')(name);
        if (value !== null) {
          const scrubbed = safeText(value);
          if (scrubbed === null) return null;
          facts[name] = scrubbed;
        }
      }
      forms.push(facts);
    }
    const controls = [];
    for (const element of deepQuery(document, 'input,textarea,select,button,[contenteditable],[role="combobox"]')) {
      if (controls.length >= 64) return null;
      if (hidden(element) || element.hasAttribute('hidden')) continue;
      const facts = controlFacts(element);
      if (!facts) return null;
      controls.push(facts);
    }
    const selectedTargetFacts = selectedTarget ? controlFacts(selectedTarget) : null;
    if (selectedTarget && !selectedTargetFacts) return null;
    return { forms, controls, ...(selectedTargetFacts ? { selectedTarget: selectedTargetFacts } : {}) };
  };
  // Only bounded categorical facts and origins leave this rule projection.
  // Labels/attributes are used for classification in the document, never values.
  const ruleTarget = element => __APC_RULE_TARGET__(element, { includePaymentField, redactValues, labelsFor, formFor, isSubmitter, rawFormState, hidden, visuallyHidden });
  const privateTargetData = element => {
    if (!element) return null;
    const attrs = {};
    for (const name of ['type', 'name', 'id', 'autocomplete', 'aria-label', 'placeholder', 'role', 'form']) {
      const value = element.getAttribute?.(name);
      if (value !== null && value !== undefined) attrs[name] = value;
    }
    return { tag: element.localName ?? '', attrs, rules: ruleTarget(element),
      ownForm: formFor(element) ? privateFormData(formFor(element)) : null, disabled: element.disabled === true,
      readOnly: element.readOnly === true || globalThis[Symbol.for('apc.edgeframes.openedOnFocus')]?.has?.(element) === true, required: element.required === true,
      ...(picker.isPicker(element) ? { picker: picker.fingerprint(element) } : {}) };
  };
  const privateFormData = form => {
    const submitters = [];
    for (const element of [...Array.from(formProperty(form, 'elements') ?? formProperty(form, 'getRootNode')().querySelectorAll('button,input')), ...Array.from(formProperty(form, 'getRootNode')?.().querySelectorAll?.('input[type="image"]') ?? []).filter(control => control.type === 'image')]) {
      if (formFor(element) !== form || !isSubmitter(element)) continue;

      submitters.push({ tag: element.localName, id: element.getAttribute('id'), name: element.getAttribute('name'),
        type: element.getAttribute('type'), state: rawFormState(form, element) });
    }
    return { id: formProperty(form, 'getAttribute')('id'), name: formProperty(form, 'getAttribute')('name'), state: rawFormState(form), submitters };
  };
  const privateDocumentFingerprint = target => {
    // The structural core contains only this target and its own routes.
    // Text, unrelated controls, and query/fragment churn cannot authorize or
    // invalidate delivery. Element/document identity is held by the host.
    const documentFingerprint = JSON.stringify({ origin: location.origin, path: location.pathname });
    const targetData = privateTargetData(target);
    const fingerprint = targetData === null ? documentFingerprint : JSON.stringify({ documentFingerprint, target: targetData });
    return { documentFingerprint, fingerprint };
  };
  // LINKTRAPS R1: the write happens only in the document whose own origin the release was approved for.
  const originHolds = ({ expectOrigin }) => {
    if (expectOrigin === undefined) return true;
    try {
      if ((typeof self === 'undefined' || typeof self?.origin !== 'string') && typeof location === 'undefined') return true; // no browser (a stand-in)
      const now = typeof self !== 'undefined' && typeof self?.origin === 'string' ? self.origin : location?.origin;
      const bare = item => String(item).replace(/^\[|\]$/gu, '');
      // EDGEFRAMES R5: document.domain against the host of the document's own origin (a srcdoc, blob: or written blank
      // frame has no location host, and its origin is its creator's).
      let host = null;
      host = /^[a-z][a-z0-9+.-]*:\/\/(\[[^\]]*\]|[^:/]*)(?::\d+)?$/iu.exec(String(now))?.[1] ?? null; // (no URL: stand-in worlds have none)
      const domainHeld = typeof document.domain !== 'string' || (host !== null && bare(document.domain) === bare(host));
      return typeof now === 'string' && now !== 'null' && now === expectOrigin && domainHeld;
    } catch { return false; }
  };
  // (A write's answer: one word, or the refusal of a dropdown the value chooses no single option of, with the list's words.)
  const wrote = answer => (typeof answer === 'string' ? { state: answer } : answer);
  // OFFFILL1112 Part 2(b) (ruling 124): a template goes in ONCE, in ONE input event (typed as text, a browser makes an
  // event a line), at the very start of the body and at the body's own level: BEFORE its first block, never inside it (a
  // signature or quoted text that starts the body is not touched), and what the body held stays. A caret put at the
  // body's start is moved by Chrome into the first element, so the text instead replaces the first of two characters of
  // a text node of APC's own, set in front of everything; the other keeps the caret out of that element and is taken
  // out again in this same task. Plain text only: every character is escaped, a line break is a <br>, and a space that
  // markup would fold (at a line's edge, or before another space) is a no-break space, as when typed. EVERY line break
  // of the text is written, so a closing blank line shows as a blank line in front of what the body held, whatever that
  // starts with. A block that starts the body also begins a line of its own: how many line ends it adds to the body's
  // rendered text (a block: one, a paragraph: two) is noted for the read-back, with what the body read before the write.
  // What the read-back compares is kept in APC's world of this document.
  const placeTemplate = (element, value) => {
    const text = String(value), held = element.textContent ?? '';
    const mark = ['​', '⁠', '﻿'].find(ch => !text.includes(ch) && !held.includes(ch));
    if (mark === undefined) return false;
    const after = node => { for (let at = node; at && at !== element; at = at.parentNode) if (at.nextSibling) return at.nextSibling; return null; };
    let blockEnds = 0;
    for (let node = element.firstChild; node;) {
      if (node.nodeType === 3) {
        if (/\S/u.test(node.data) || !/^(normal|nowrap)$/u.test(getComputedStyle(node.parentElement).whiteSpace)) break;
      } else if (node.nodeType === 1) {
        const display = getComputedStyle(node).display;
        if (display !== 'none') {
          // (The rendered-text rule itself: a paragraph element adds two line ends however it is displayed; any other
          // element adds one where it is displayed as a block.)
          if (node.localName === 'p') blockEnds = 2; else if (!/^(inline|contents|ruby)/u.test(display)) blockEnds = Math.max(blockEnds, 1);
          if (/^(br|hr|img|input|select|textarea|button|svg|canvas|video|audio|iframe|object|embed)$/u.test(node.localName)) break;
          if (node.firstChild) { node = node.firstChild; continue; }
        }
      }
      node = after(node);
    }
    const lines = text.split('\n').map(line => line.replace(/^ | $| (?= )/gu, ' '));
    const escaped = line => line.replace(/&/gu, '&amp;').replace(/</gu, '&lt;').replace(/>/gu, '&gt;');
    // At the ONE input the body must already read as it will stay (an editor that copies its text inside its own input
    // listener sees no character of APC's). So the END of the text is put in place by the DOM, behind the mark: the last
    // characters of its last worded line (`tail`: from a character that no space precedes) and its closing line breaks.
    // The mark alone is selected and the input replaces it with everything before the tail. A text too short to split
    // (one line of one word, or line breaks only) goes in whole, with a second mark behind it that is taken out after.
    let closing = 0;
    while (closing < lines.length - 1 && lines[lines.length - 1 - closing] === '') closing += 1;
    const worded = lines.slice(0, lines.length - closing), last = worded[worded.length - 1];
    const parts = typeof Intl === 'object' && typeof Intl.Segmenter === 'function' ? Array.from(new Intl.Segmenter().segment(last), part => part.segment) : [...last];
    let cut = Math.max(0, parts.length - 1);
    while (cut > 0 && /[  ]/u.test(parts[cut - 1])) cut -= 1;
    const split = last !== '' && (cut > 0 || worded.length > 1);
    const tail = split ? parts.slice(cut).join('') : mark;
    const markup = split ? [...worded.slice(0, -1), ...(cut > 0 ? [parts.slice(0, cut).join('')] : [''])].map(escaped).join('<br>') : lines.map(escaped).join('<br>');
    const nodes = [...element.children], runs = [''];
    for (const node of element.childNodes) { if (node.nodeType === 1) runs.push(''); else if (node.nodeType === 3) runs[runs.length - 1] += node.data; }
    (globalThis[Symbol.for('apc.offfill.bodyBefore')] ??= new WeakMap()).set(element, { text, nodes, html: nodes.map(node => node.outerHTML), runs, inner: element.innerHTML, plain: held,
      rendered: element.innerText ?? '', blockEnds: nodes.length === 0 && runs[0] === '' ? 0 : blockEnds });
    const anchor = document.createTextNode(mark + tail), start = element.firstChild, placed = [anchor];
    element.insertBefore(anchor, start);
    if (split) for (let n = 0; n < closing; n += 1) placed.push(element.insertBefore(document.createElement('br'), start));
    const range = document.createRange();
    range.setStart(anchor, 0); range.setEnd(anchor, 1);
    const selection = document.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    const done = document.execCommand('insertHTML', false, markup) === true;
    // (An input the browser refused changed nothing: what the DOM put in place for it is taken back.)
    if (!done) for (const node of placed) node.remove();
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT), marked = [];
    for (let node = walker.nextNode(); node; node = walker.nextNode()) if (node.data.includes(mark)) marked.push(node);
    for (const node of marked) { for (let at = node.data.indexOf(mark); at >= 0; at = node.data.indexOf(mark)) node.deleteData(at, 1); if (node.data === '') node.remove(); }
    return done;
  };
  const writeTarget = (element, value) => {
    if (write.mask === true) (globalThis[Symbol.for('apc.broker.unreadFilled')] ??= new WeakSet()).add(element); // FRICTION23 D9: as targetStateSource
    if (write.place === 'start' && !element.isContentEditable) return 'not_writable'; // (a template is for an editable body only)
    if (picker.isPicker(element)) return picker.operate(element, { value, write: true, choice: write.choice ?? null, beforeSelect: () => {
      const current = reviewProjectionSource(root, { maxBytes, maxPrivateBytes, redactValues, includeTarget, includePaymentField, includeText });
      return current.state === 'ok' && (write.expectedPageText === null || current.pageText === write.expectedPageText) && current.fingerprint === write.expectedFingerprint;
    } });
    const tag = element.localName;
    const style = getComputedStyle(element);
    const hiddenTarget = element.hidden === true || element.closest('[hidden]') !== null || style.display === 'none'
      || style.visibility === 'hidden' || style.visibility === 'collapse';
    if (hiddenTarget) return 'not_writable';
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      const type = tag === 'input' ? element.type.toLowerCase() : 'textarea';
      // (EDGEFRAMES F4: a read-only box is written only when the page's onfocus attribute may open it; focus below.)
      if (element.disabled || element.matches(':disabled') || (element.readOnly && !(element.getAttribute('onfocus') !== null || element.getAttribute('onfocusin') !== null))
        || ['hidden', 'file', 'button', 'submit', 'reset', 'image', 'checkbox', 'radio', 'range', 'color'].includes(type)) return 'not_writable';
      // SELECTFILL01431: a dropdown's option is chosen by the one shared rule (its words, its meaning, its value); a value
      // that chooses no single option is answered as that, with the list's words, before anything is touched.
      const chosen = tag === 'select' ? selectWriter.choose(element, value, write.choice?.meaning ?? null, selectWriter.settingsOf(write.choice)) : null;
      if (chosen !== null && chosen.state !== 'chosen') return chosen;
      const prototype = tag === 'input' ? HTMLInputElement.prototype
        : tag === 'select' ? HTMLSelectElement.prototype : HTMLTextAreaElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(prototype, 'value')?.set;
      if (typeof setter !== 'function') return 'not_writable';
      // EDGEFRAMES F4/F7 (R17, R21): focused as a person's typing would be, HTMLElement.focus() in this same evaluate, never a
      // click or a key. A focus handler that replaced the box or moved the document gets nothing; a box still read-only
      // after its focus gets nothing.
      const href = location.href;
      const wasReadOnly = element.readOnly === true;
      element.focus({ preventScroll: true });
      // (ATTACK-EDGE-FRAMES-BUILD ruling 7: the setter has not run: nothing was written, and the reply says why.)
      if (!element.isConnected || element.ownerDocument !== document || location.href !== href) return 'focus_changed';
      if (element.readOnly || element.disabled || element.matches(':disabled')) { element.blur(); return 'not_writable'; }
      // (A box its focus opened is remembered in APC's world, so this batch's review still reads it as it was approved.)
      if (element.readOnly !== true && wasReadOnly) { const opened = globalThis[Symbol.for('apc.edgeframes.openedOnFocus')] ??= new WeakSet(); opened.add(element); }
      if (chosen !== null) { if (selectWriter.write(element, chosen.option) !== true) return 'not_writable'; } else {
      Reflect.apply(setter, element, [value]);
      element.dispatchEvent(new Event('input', { bubbles: true }));
      element.dispatchEvent(new Event('change', { bubbles: true }));
      }
      // EDGEFRAMES F2 (R11): the box the broker filled, remembered in APC's world of its document; a picture covers it
      // (and the page's copies of what it holds) while it holds a value.
      (globalThis[Symbol.for('apc.edgeframes.brokerFilled')] ??= new WeakSet()).add(element);
      // (R18: focus leaves the box at the read-back, a moment later, as a person moves on: readBack below.)
      // (SELECTFILL01431: a dropdown's write says it chose an option; its read-back then says whether the page kept it.)
      return chosen !== null ? { state: 'written', choice: true, ...(Number.isSafeInteger(chosen.index) ? { index: chosen.index } : {}) } : 'written'; // (CARDSELECT0812 follow-up: the option's place, broker-side only, for the page's own list)
    }
    if (!element.isContentEditable) return 'not_writable';
    element.focus();
    if (write.place === 'start') {
      if (placeTemplate(element, value) !== true) return 'not_writable';
    } else {
      const range = document.createRange();
      range.selectNodeContents(element);
      const selection = document.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      if (document.execCommand('insertText', false, value) !== true) return 'not_writable';
    }
    element.dispatchEvent(new Event('change', { bubbles: true }));
    (globalThis[Symbol.for('apc.edgeframes.brokerFilled')] ??= new WeakSet()).add(element);
    return 'written';
  };
  try {
    if (!root || !root.isConnected || root.ownerDocument !== document
      || (!includeTarget && root !== document.documentElement)) return { state: 'unavailable' };
    // Target captures evaluate on the exact pinned ElementHandle; document
    // captures evaluate on :root and intentionally have no target attributes.
    const target = includeTarget ? root : null;
    const privateFingerprints = privateDocumentFingerprint(target);
    if (!privateFingerprints) return { state: 'unavailable' };
    if (!includeText) {
      if (write !== null) {
        if (write.expectedFingerprint !== privateFingerprints.fingerprint) return { state: 'review_changed' };
        if (!originHolds(write)) return { state: 'origin_changed' };
        return wrote(writeTarget(root, write.value));
      }
      return { state: 'ok', pageText: '', documentText: '', ...privateFingerprints, ruleTarget: ruleTarget(target), byteLength: 0 };
    }
    let rawText = '';
    let previousBlock = null;
    let visitedTextNodes = 0;
    const walker = document.createTreeWalker(document.body ?? root, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      // Bound both traversal and ancestor inspection. An unusually deep or
      // text-node-heavy document fails closed instead of consuming unbounded
      // local work before the reviewer is even invoked.
      if (++visitedTextNodes > maxVisitedTextNodes) return { state: 'too_large' };
      if (!(node.parentElement instanceof Element)) return { state: 'unavailable' };
      const shouldExclude = excluded(node.parentElement);
      if (shouldExclude === null) return { state: 'unavailable' };
      if (shouldExclude) continue;
      const block = node.parentElement.closest(blockSelector);
      if (rawText && block !== previousBlock) rawText += ' ';
      rawText += node.data;
      previousBlock = block;
      if (rawText.length > maxRawChars) return { state: 'too_large' };
    }
    const visibleText = sanitize(rawText);
    const observed = observedFacts(target);
    if (!observed) return { state: 'too_large' };
    const targetFacts = observed.selectedTarget ?? null;
    const documentObserved = { forms: observed.forms, controls: observed.controls };
    let documentText = `${visibleText}${visibleText ? '\n\n' : ''}untrustedObservedControls:${JSON.stringify(documentObserved)}`;
    let pageText = targetFacts === null ? documentText
      : `${visibleText}${visibleText ? '\n\n' : ''}untrustedObservedControls:${JSON.stringify(observed)}`;
    if (!visibleText && observed.controls.length === 0 && observed.forms.length === 0) return { state: 'empty' };
    // Redaction above precedes truncation, including split text-node secrets.
    const truncate = value => { while (byteLength(value) > maxBytes) value = value.slice(0, Math.max(0, value.length - Math.ceil((byteLength(value) - maxBytes) / 4))); return value; };
    documentText = truncate(documentText); pageText = truncate(pageText);
    const { documentFingerprint, fingerprint } = privateFingerprints;
    if (write !== null) {
      if ((write.expectedPageText !== null && write.expectedPageText !== pageText) || write.expectedFingerprint !== fingerprint) return { state: 'review_changed' };
      if (!originHolds(write)) return { state: 'origin_changed' };
      return wrote(writeTarget(root, write.value));
    }
    return { state: 'ok', pageText, documentText, documentFingerprint, fingerprint, ruleTarget: ruleTarget(target), byteLength: byteLength(pageText) };
  } catch {
    return { state: 'unavailable' };
  }
};

const composePicker = (source, { rule = true } = {}) => new Function(`return (${source.toString().replace('__APC_SELECT_MATCH__', () => (rule ? `(${matchSelectOption})` : 'null')).replace('__APC_SELECT_WRITER__', () => (rule ? `(${selectWriterSource})` : '(() => null)')).replace('__APC_PRIVATE_PICKER__', () => `(${privatePickerSource})`).replace('__APC_VISUALLY_HIDDEN__', () => `(${brokerVisuallyHiddenSource})`).replace('__APC_RULE_TARGET__', () => `(${brokerRuleTargetSource})`).replace('__APC_DEEP_QUERY__', () => `(${brokerDeepQuerySource})`).replace('__APC_KEPT__', () => `(${keptWord})`)})`)();
// (No line stands between reviewProjectionSource and composePicker: tests/apc-broker-friction-capture slices the function up to it.)
// (SELECTFILL01431: the one rule that chooses a dropdown's option and the select writer built on it ride in beside the picker.
// `rule: false` composes the same function WITHOUT the rule's own source (18,000 characters of country and state tables)
// and the writer: a fill makes some 270 of these page calls, nearly all on text boxes, and each one carried the rule
// (measured 5 Dec 2026: a card fill of five text boxes took 431 ms against 318 ms before). The light function answers
// RULE_NEEDED, before it touches anything, where the box is a dropdown and the call brings a value to choose with; the
// caller then asks the full one (evaluateComposed). A text box never pays for a rule it does not use.)
// composeBoth answers the FULL function (the name it is given stays a page function, as every reader of this module
// expects) and keeps its light twin beside it.
const lightOf = new Map();
const composeBoth = source => { const full = composePicker(source); lightOf.set(full, composePicker(source, { rule: false })); return full; };
// The handles whose box asked for the rule once: a call that brings a value goes straight to the full function from then on.
const ruleHandles = new WeakSet();
async function evaluateComposed(handle, full, argument, chooses = false) {
  if (!(chooses && ruleHandles.has(handle))) {
    const answer = await handle.evaluate(lightOf.get(full), argument);
    if (answer !== RULE_NEEDED) return answer;
    ruleHandles.add(handle);
  }
  return handle.evaluate(full, argument);
}
const reviewProjection = composeBoth(reviewProjectionSource);

async function captureReviewProjection(page, handle, { redactValues, includeTarget, includePaymentField = false, includeText = false, beforeRelease }) {
  if (redactValues.length) beforeRelease?.();
  let snapshot;
  try {
    snapshot = await evaluateComposed(handle, reviewProjection, {
      maxBytes: MAX_REVIEW_CHARS,
      maxPrivateBytes: MAX_PRIVATE_FINGERPRINT_BYTES,
      redactValues,
      includeTarget, includePaymentField, includeText,
    });
  } catch {
    failureAfterElementOperation(page, 'review_operation');
  }
  if (snapshot?.state === 'empty') reviewEmpty();
  if (snapshot?.state === 'too_large') reviewTooLarge();
  if (snapshot?.state !== 'ok' || typeof snapshot.pageText !== 'string'
    || typeof snapshot.documentText !== 'string'
    || typeof snapshot.documentFingerprint !== 'string'
    || typeof snapshot.fingerprint !== 'string') reviewUnavailable();
  return Object.freeze({ pageText: snapshot.pageText, documentText: snapshot.documentText,
    ruleTarget: snapshot.ruleTarget ?? null,
    documentFingerprint: createHash('sha256').update(snapshot.documentFingerprint).digest('hex'), fingerprint: snapshot.fingerprint });
}

// LINKTRAPS R1/R5 (a reviewer's rulings after the attack on the frames gate, 2 Dec 2026): the origin a value goes to is the
// receiving document's OWN self.origin, read in APC's isolated world of that very document (never the driver's frame URL,
// location, the parent, the top or a caller-named origin). An opaque origin ("null"), or a document whose document.domain
// was changed from its host, has none.
export function privateDocumentOriginSource(element) {
  try {
    if (element && (element.ownerDocument !== document || !element.isConnected)) return null;
    // (A browser's world always has self.origin; a stand-in DOM without one is read by its location, as before; one with
    // neither is no browser at all and answers undefined, which the caller treats as a stand-in.)
    if ((typeof self === 'undefined' || typeof self?.origin !== 'string') && typeof location === 'undefined') return undefined;
    const origin = typeof self !== 'undefined' && typeof self?.origin === 'string' ? self.origin : location?.origin;
    if (typeof origin !== 'string' || origin === 'null') return null;
    const bare = value => String(value).replace(/^\[|\]$/gu, '');
    // EDGEFRAMES R5: document.domain against the host of self.origin (never location.hostname, which is empty in a srcdoc,
    // blob: or written blank document).
    let host = null;
    host = /^[a-z][a-z0-9+.-]*:\/\/(\[[^\]]*\]|[^:/]*)(?::\d+)?$/iu.exec(String(origin))?.[1] ?? null; // (no URL: stand-in worlds have none)
    if (typeof document.domain === 'string' && (host === null || bare(document.domain) !== bare(host))) return null;
    return origin;
  } catch { return null; }
}
const targetStateSource = (element, { operation, value = null, expectOrigin = undefined, choice = null, mask = false, place = null }) => {
  // OFFFILL1112 Part 2(b) (ruling 124): a template goes in ONCE, in ONE input event (typed as text, a browser makes an
  // event a line), at the very start of the body and at the body's own level: BEFORE its first block, never inside it (a
  // signature or quoted text that starts the body is not touched), and what the body held stays. A caret put at the
  // body's start is moved by Chrome into the first element, so the text instead replaces the first of two characters of
  // a text node of APC's own, set in front of everything; the other keeps the caret out of that element and is taken
  // out again in this same task. Plain text only: every character is escaped, a line break is a <br>, and a space that
  // markup would fold (at a line's edge, or before another space) is a no-break space, as when typed. EVERY line break
  // of the text is written, so a closing blank line shows as a blank line in front of what the body held, whatever that
  // starts with. A block that starts the body also begins a line of its own: how many line ends it adds to the body's
  // rendered text (a block: one, a paragraph: two) is noted for the read-back, with what the body read before the write.
  // What the read-back compares is kept in APC's world of this document.
  const placeTemplate = (element, value) => {
    const text = String(value), held = element.textContent ?? '';
    const mark = ['​', '⁠', '﻿'].find(ch => !text.includes(ch) && !held.includes(ch));
    if (mark === undefined) return false;
    const after = node => { for (let at = node; at && at !== element; at = at.parentNode) if (at.nextSibling) return at.nextSibling; return null; };
    let blockEnds = 0;
    for (let node = element.firstChild; node;) {
      if (node.nodeType === 3) {
        if (/\S/u.test(node.data) || !/^(normal|nowrap)$/u.test(getComputedStyle(node.parentElement).whiteSpace)) break;
      } else if (node.nodeType === 1) {
        const display = getComputedStyle(node).display;
        if (display !== 'none') {
          // (The rendered-text rule itself: a paragraph element adds two line ends however it is displayed; any other
          // element adds one where it is displayed as a block.)
          if (node.localName === 'p') blockEnds = 2; else if (!/^(inline|contents|ruby)/u.test(display)) blockEnds = Math.max(blockEnds, 1);
          if (/^(br|hr|img|input|select|textarea|button|svg|canvas|video|audio|iframe|object|embed)$/u.test(node.localName)) break;
          if (node.firstChild) { node = node.firstChild; continue; }
        }
      }
      node = after(node);
    }
    const lines = text.split('\n').map(line => line.replace(/^ | $| (?= )/gu, ' '));
    const escaped = line => line.replace(/&/gu, '&amp;').replace(/</gu, '&lt;').replace(/>/gu, '&gt;');
    // At the ONE input the body must already read as it will stay (an editor that copies its text inside its own input
    // listener sees no character of APC's). So the END of the text is put in place by the DOM, behind the mark: the last
    // characters of its last worded line (`tail`: from a character that no space precedes) and its closing line breaks.
    // The mark alone is selected and the input replaces it with everything before the tail. A text too short to split
    // (one line of one word, or line breaks only) goes in whole, with a second mark behind it that is taken out after.
    let closing = 0;
    while (closing < lines.length - 1 && lines[lines.length - 1 - closing] === '') closing += 1;
    const worded = lines.slice(0, lines.length - closing), last = worded[worded.length - 1];
    const parts = typeof Intl === 'object' && typeof Intl.Segmenter === 'function' ? Array.from(new Intl.Segmenter().segment(last), part => part.segment) : [...last];
    let cut = Math.max(0, parts.length - 1);
    while (cut > 0 && /[  ]/u.test(parts[cut - 1])) cut -= 1;
    const split = last !== '' && (cut > 0 || worded.length > 1);
    const tail = split ? parts.slice(cut).join('') : mark;
    const markup = split ? [...worded.slice(0, -1), ...(cut > 0 ? [parts.slice(0, cut).join('')] : [''])].map(escaped).join('<br>') : lines.map(escaped).join('<br>');
    const nodes = [...element.children], runs = [''];
    for (const node of element.childNodes) { if (node.nodeType === 1) runs.push(''); else if (node.nodeType === 3) runs[runs.length - 1] += node.data; }
    (globalThis[Symbol.for('apc.offfill.bodyBefore')] ??= new WeakMap()).set(element, { text, nodes, html: nodes.map(node => node.outerHTML), runs, inner: element.innerHTML, plain: held,
      rendered: element.innerText ?? '', blockEnds: nodes.length === 0 && runs[0] === '' ? 0 : blockEnds });
    const anchor = document.createTextNode(mark + tail), start = element.firstChild, placed = [anchor];
    element.insertBefore(anchor, start);
    if (split) for (let n = 0; n < closing; n += 1) placed.push(element.insertBefore(document.createElement('br'), start));
    const range = document.createRange();
    range.setStart(anchor, 0); range.setEnd(anchor, 1);
    const selection = document.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    const done = document.execCommand('insertHTML', false, markup) === true;
    // (An input the browser refused changed nothing: what the DOM put in place for it is taken back.)
    if (!done) for (const node of placed) node.remove();
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT), marked = [];
    for (let node = walker.nextNode(); node; node = walker.nextNode()) if (node.data.includes(mark)) marked.push(node);
    for (const node of marked) { for (let at = node.data.indexOf(mark); at >= 0; at = node.data.indexOf(mark)) node.deleteData(at, 1); if (node.data === '') node.remove(); }
    return done;
  };
  if (element.ownerDocument !== document || !element.isConnected) return { state: 'changed' };
  // LINKTRAPS R1: in the SAME evaluate that writes, the document is still the one the release was approved for.
  if (operation === 'write' && expectOrigin !== undefined) {
    let now = null;
    try {
      if ((typeof self === 'undefined' || typeof self?.origin !== 'string') && typeof location === 'undefined') now = expectOrigin; // no browser (a stand-in)
      else now = typeof self !== 'undefined' && typeof self?.origin === 'string' ? self.origin : location?.origin;
      const bare = item => String(item).replace(/^\[|\]$/gu, '');
      let host = null;
      host = /^[a-z][a-z0-9+.-]*:\/\/(\[[^\]]*\]|[^:/]*)(?::\d+)?$/iu.exec(String(now))?.[1] ?? null; // (no URL: stand-in worlds have none)
      if (typeof document.domain === 'string' && (host === null || bare(document.domain) !== bare(host))) now = null; // EDGEFRAMES R5
    } catch { now = null; }
    if (typeof now !== 'string' || now === 'null' || now !== expectOrigin) return { state: 'origin_changed' };
  }
  const matchOption = __APC_SELECT_MATCH__;
  const selectWriter = __APC_SELECT_WRITER__(matchOption);
  const picker = __APC_PRIVATE_PICKER__(matchOption);
  // (Composed without the dropdown rule: a value for a dropdown asks for it, before anything is touched.)
  if (matchOption === null && value !== null && (element.localName === 'select' || picker.isPicker(element))) return 'apc_select_rule_needed';
  // FRICTION23 D9: the box of a value the agent may not read is remembered in APC's world in the SAME evaluate that writes
  // it, before the value goes in (maskBox below; read by the display contract's personalDirect). Never unmarked.
  if (operation === 'write' && mask === true) (globalThis[Symbol.for('apc.broker.unreadFilled')] ??= new WeakSet()).add(element);
  if (place === 'start' && !element.isContentEditable) return { state: 'not_writable' }; // (a template is for an editable body only)
  if (picker.isPicker(element) && ['preflight_write', 'write'].includes(operation)) {
    return picker.operate(element, { value, write: operation === 'write', choice });
  }
  // SELECTFILL01431: a dropdown's option, by the one shared rule; `exact` where the caller already holds the option's value.
  const optionOf = () => selectWriter.choose(element, value, choice?.meaning ?? null, selectWriter.settingsOf(choice));
  const tag = element.localName;
  if (operation === 'field') {
    if (tag === 'input' || tag === 'textarea' || tag === 'select') return { state: 'value', value: element.value };
    if (element.nodeType === Node.ELEMENT_NODE) return { state: 'value', value: element.textContent ?? '' };
    return { state: 'unreadable' };
  }
  if (operation === 'selection') {
    if (tag === 'input' || tag === 'textarea') {
      const start = Number.isInteger(element.selectionStart) ? element.selectionStart : 0;
      const end = Number.isInteger(element.selectionEnd) ? element.selectionEnd : start;
      return { state: 'value', value: element.value.slice(Math.max(0, start), Math.max(0, end)) };
    }
    const selection = document.getSelection();
    if (!selection || selection.rangeCount !== 1) return { state: 'value', value: '' };
    const range = selection.getRangeAt(0);
    if (!element.contains(range.commonAncestorContainer)) return { state: 'value', value: '' };
    return { state: 'value', value: selection.toString() };
  }
  if (operation === 'preflight_write') {
    const style = getComputedStyle(element);
    const hidden = element.hidden === true || element.closest('[hidden]') !== null || style.display === 'none'
      || style.visibility === 'hidden' || style.visibility === 'collapse';
    if (hidden) return { state: 'not_writable' };
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      const type = tag === 'input' ? element.type.toLowerCase() : 'textarea';
      // EDGEFRAMES F4 (R17): a read-only box whose own onfocus attribute may open it (sign-in forms that fight autofill)
      // is not refused before the review: the write focuses it and checks again there. Any other read-only box is.
      if (element.disabled || element.matches(':disabled') || (element.readOnly && !(element.getAttribute('onfocus') !== null || element.getAttribute('onfocusin') !== null))
        || ['hidden', 'file', 'button', 'submit', 'reset', 'image', 'checkbox', 'radio', 'range', 'color'].includes(type)) {
        return { state: 'not_writable' };
      }
      // A target-only preflight keeps the value inside the vault until the
      // reviewer clears the transfer. Once cleared, the select's option is
      // chosen before any target receives a write (SELECTFILL01431: by the
      // shared rule; no single option is said as that, with the list's words).
      if (tag === 'select' && value !== null) {
        const chosen = optionOf();
        if (chosen.state !== 'chosen') return chosen;
      }
      const prototype = tag === 'input' ? HTMLInputElement.prototype
        : tag === 'select' ? HTMLSelectElement.prototype : HTMLTextAreaElement.prototype;
      if (typeof Object.getOwnPropertyDescriptor(prototype, 'value')?.set !== 'function') return { state: 'not_writable' };
      return { state: 'writable' };
    }
    return element.isContentEditable ? { state: 'writable' } : { state: 'not_writable' };
  }
  const style = getComputedStyle(element);
  const hidden = element.hidden === true || element.closest('[hidden]') !== null || style.display === 'none'
    || style.visibility === 'hidden' || style.visibility === 'collapse';
  if (hidden) return { state: 'not_writable' };
  if (tag === 'input' || tag === 'textarea' || tag === 'select') {
    const type = tag === 'input' ? element.type.toLowerCase() : 'textarea';
    if (element.disabled || element.matches(':disabled') || (element.readOnly && !(element.getAttribute('onfocus') !== null || element.getAttribute('onfocusin') !== null))
      || ['hidden', 'file', 'button', 'submit', 'reset', 'image', 'checkbox', 'radio', 'range', 'color'].includes(type)) {
      return { state: 'not_writable' };
    }
    const chosen = tag === 'select' ? optionOf() : null;
    if (chosen !== null && chosen.state !== 'chosen') return chosen;
    const prototype = tag === 'input' ? HTMLInputElement.prototype
      : tag === 'select' ? HTMLSelectElement.prototype : HTMLTextAreaElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(prototype, 'value')?.set;
    if (typeof setter !== 'function') return { state: 'not_writable' };
    // EDGEFRAMES F4/F7 (R17, R21): focus() in this same evaluate (never a click or a key); a focus handler that replaced the
    // box or moved the document gets nothing; a box still read-only after its focus gets nothing.
    const href = location.href;
    const wasReadOnly = element.readOnly === true;
    element.focus({ preventScroll: true });
    if (!element.isConnected || element.ownerDocument !== document || location.href !== href) return { state: 'focus_changed' }; // (ruling 7: nothing written)
    if (element.readOnly || element.disabled || element.matches(':disabled')) { element.blur(); return { state: 'not_writable' }; }
    // (A box its focus opened is remembered in APC's world, so this batch's review still reads it as it was approved.)
    if (element.readOnly !== true && wasReadOnly) { const opened = globalThis[Symbol.for('apc.edgeframes.openedOnFocus')] ??= new WeakSet(); opened.add(element); }
    if (chosen !== null) { if (selectWriter.write(element, chosen.option) !== true) return { state: 'not_writable' }; } else {
    Reflect.apply(setter, element, [value]);
    element.dispatchEvent(new Event('input', { bubbles: true }));
    element.dispatchEvent(new Event('change', { bubbles: true }));
    }
    (globalThis[Symbol.for('apc.edgeframes.brokerFilled')] ??= new WeakSet()).add(element); // EDGEFRAMES F2 (R11)
    // (R18: focus leaves the box at the read-back, a moment later: readBack below.)
    return { state: 'written', ...(chosen !== null ? { choice: true, ...(Number.isSafeInteger(chosen.index) ? { index: chosen.index } : {}) } : {}) }; // (CARDSELECT0812 follow-up: the option's place)
  }
  if (!element.isContentEditable) return { state: 'not_writable' };
  element.focus();
  if (place === 'start') {
    if (placeTemplate(element, value) !== true) return { state: 'not_writable' };
  } else {
    const range = document.createRange();
    range.selectNodeContents(element);
    const selection = document.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    if (document.execCommand('insertText', false, value) !== true) return { state: 'not_writable' };
  }
  element.dispatchEvent(new Event('change', { bubbles: true }));
  (globalThis[Symbol.for('apc.edgeframes.brokerFilled')] ??= new WeakSet()).add(element); // EDGEFRAMES F2 (R11)
  return { state: 'written' };
};

const targetState = composeBoth(targetStateSource);

// BROKERLEARN28 (learned from the KeeVault extension's fill): what the field holds a moment after the write, judged
// in the page and answered value-free — exact; reformatted (the same characters but for spacing and punctuation, as a
// card number grouped in fours); different (the page kept something else: a maxlength cut, a rewrite); lost (empty).
// null where there is nothing to compare (a picker, a node that is not a text field, a page that moved on).
export const WRITE_CHECKS = Object.freeze(new Set(['exact', 'reformatted', 'different', 'lost']));
export const READ_BACK_SETTLE_MS = 100;
// SELECTFILL01431 fix round 2 (the verifier's S3; the owner's Handwrytten form, "revert every value"): a DROPDOWN this
// write chose is read back this long after it was written, not READ_BACK_SETTLE_MS: a page that checks the choice
// asynchronously puts its own back a few hundred milliseconds later, and the 100 ms read answered "exact" over a
// placeholder. The cost, for dropdowns only (a text box waits what it did): 300 ms more on a brokerPrivateFill into a
// dropdown; for brokerPersonalFill and brokerFill once per fill, counted from the LAST dropdown written, so the rest of
// the fill counts toward it. A revert later than this is still missed; the reply's `checked` is a reading at this moment.
export const SELECT_READ_BACK_SETTLE_MS = 400;
// A page busy after its input (a long task) delays the read's answer: past this, the read-back says nothing (null) so the
// fill's reply is never held by it (lander fix, 28 Oct: a 3 s busy page held the reply 3 s; a wedged page, for ever).
export const READ_BACK_LIMIT_MS = 1_000;
const COPY_SETTLE_MS = 150;
const writtenCheckSource = (element, { expected, leave = false, choice = null, kind = null }) => {
  try {
    if (!element) return null;
    const matchOption = __APC_SELECT_MATCH__;
    // (Named ONCE in this function: the composer puts the writer's source in at its first place only.)
    const writerOf = () => __APC_SELECT_WRITER__(matchOption);
    // SELECTFILL01431 fix round 2 (the verifier's S2): a dropdown the page REPLACED after the write (it draws a fresh copy
    // on every change) is read at its live copy: the select of this document with its id; where the written one had no
    // id, the select with its name. A blank copy is 'lost'; one that holds the choice is held.
    // (The non-author review, D6: where no copy stands, there is nothing to say, as before this round: a step that went on
    // and took the dropdown away is no lost choice. The second review: several selects share the id, another form's
    // among them: if NONE of them holds the choice it is lost whichever is the copy; if every one holds it, it is held;
    // if they differ, there is nothing to say. A name is per form, so it is asked only where there was no id.)
    // Any other box that left the page: nothing to say, as before.
    if (!element.isConnected) {
      if (element.localName !== 'select') return null;
      const doc = element.ownerDocument;
      const id = element.id, name = element.getAttribute('name');
      const selects = [...doc.querySelectorAll('select')].slice(0, 512);
      const copies = id ? selects.filter(node => node.id === id) : name ? selects.filter(node => node.getAttribute('name') === name) : [];
      if (!copies.length) return null;
      if (matchOption === null) return 'apc_select_rule_needed';
      const writer = writerOf();
      // (The caller's exact place in the old list is not asked of a fresh one: the choice is read by its meaning and value.)
      const settings = writer.settingsOf(choice);
      delete settings.index;
      const held = copies.map(node => writer.holds(node, expected, choice?.meaning ?? null, settings));
      if (copies.length === 1) return held[0] === 'held' ? 'exact' : held[0];
      return held.every(word => word !== 'held') ? 'lost' : held.every(word => word === 'held') ? 'exact' : null;
    }
    const picker = __APC_PRIVATE_PICKER__(matchOption);
    if (picker.isPicker(element)) return null;
    // (Composed without the dropdown rule: a dropdown's read-back asks for it, before focus is taken from the box.)
    if (matchOption === null && element.localName === 'select') return 'apc_select_rule_needed';
    // EDGEFRAMES F7 (R18, R20): focus leaves the box the write focused, blur() in this same document (never a Tab key or a
    // click elsewhere), and the one word is read after it: a page that clears the box on blur is said ('lost').
    if (leave === true && element.matches(':focus')) element.blur();
    if (!element.isConnected) return null;
    const tag = element.localName;
    // SELECTFILL01431: a dropdown is read by the option the value chooses, as the write chose it: held, or the page put
    // its own state back ('lost': nothing or its empty first choice; 'different': another option).
    if (tag === 'select') {
      const writer = writerOf();
      const held = writer.holds(element, expected, choice?.meaning ?? null, writer.settingsOf(choice));
      return held === 'held' ? 'exact' : held;
    }
    // OFFFILL1112 Part 2(b): a template's read-back, character for character. 'exact' is: every element the body held
    // before the write is still the same node, in its place, with the same markup to the byte; the text between them is
    // the same; and what now stands in front of the first of them is text and line breaks only, reading exactly the
    // written text once and then the body's own leading text. No white space is dropped or folded: the one equivalence is
    // a space with a no-break space, one character for one (the write itself sets no-break spaces where markup would fold
    // a space). And the body's RENDERED text is the written text, the line ends its own first block adds, then what it
    // read before: markup that is all there but not drawn (a line break the page hides) is not 'exact'. The body back as
    // it was, or empty, is 'lost'; anything else (a character or a space removed, a second copy, a changed or replaced
    // element, text that is not drawn as written) is 'different'.
    if (kind === 'prefix') {
      const before = element.isContentEditable ? globalThis[Symbol.for('apc.offfill.bodyBefore')]?.get(element) : undefined;
      if (before === null || typeof before !== 'object') return null;
      const spaced = text => String(text).replace(/\u00a0/gu, ' ');
      const now = [...element.childNodes], first = before.nodes.length === 0 ? now.length : now.indexOf(before.nodes[0]);
      let same = first >= 0, lead = '', index = 0, run = '';
      for (const node of now.slice(0, Math.max(first, 0))) {
        if (node.nodeType === 3) lead += node.data;
        else if (node.nodeType === 1 && node.localName === 'br' && node.firstChild === null) lead += '\n';
        else if (node.nodeType === 1) same = false;
      }
      for (const node of now.slice(Math.max(first, 0))) {
        if (node.nodeType === 3) run += node.data;
        else if (node.nodeType === 1) {
          if (node !== before.nodes[index] || node.outerHTML !== before.html[index] || (index > 0 && run !== before.runs[index])) same = false;
          index += 1; run = '';
        }
      }
      if (index !== before.nodes.length || (index > 0 && run !== before.runs[index])) same = false;
      if (same && spaced(lead) === spaced(before.text) + spaced(before.runs[0])
        && spaced(element.innerText ?? '') === spaced(before.text) + '\n'.repeat(before.blockEnds) + spaced(before.rendered)) return 'exact';
      const held = element.textContent ?? '';
      return held === '' || held === before.plain || element.innerHTML === before.inner ? 'lost' : 'different';
    }
    let now;
    if (tag === 'input' || tag === 'textarea' || tag === 'select') now = element.value;
    else if (element.isContentEditable) now = element.textContent ?? '';
    else return null;
    if (now === expected) return 'exact';
    if (now === '') return 'lost';
    // LOSTWRITE01431 round 4 (the routing seat's ruling): kept or not is ONE table keyed by the meaning of the saved field this
    // write released (src/pure/kept-value.mjs, composed here by its source): never by the box's autocomplete. A kind the caller
    // does not name is exact. A country or a state is also the same place by the code<->name mapping, the dropdown rule's own.
    if (kind === 'region' && matchOption === null) return 'apc_select_rule_needed';
    const keptWordOf = __APC_KEPT__;
    const sameRegion = (box, saved) => ['country', 'state'].some(meaning => { try { return matchOption([{ text: box, value: box }], saved, meaning)?.state === 'chosen'; } catch { return false; } });
    return keptWordOf(kind, expected, now, sameRegion);
  } catch { return null; }
};
const writtenCheck = composeBoth(writtenCheckSource);

// Structural admission is deliberately value-free. It complements the
// shared label/attribute classifier: a candidate must itself be a visible,
// whole value, never a wrapper around controls or several separate values.
// This function is serialized into the page and returns only a boolean.
export const privateSourceCandidate = element => {
  if (!element || !element.isConnected || element.ownerDocument !== document) return false;
  const tag = `${element.localName ?? ''}`.toLowerCase();
  if (!['input', 'textarea', 'code', 'pre', 'kbd', 'samp', 'output', 'dd', 'td'].includes(tag)) return false;
  if (tag === 'input' && ['hidden', 'button', 'submit', 'reset', 'image', 'file', 'checkbox', 'radio', 'range', 'color'].includes(`${element.type ?? ''}`.toLowerCase())) return false;
  if (['input', 'textarea'].includes(tag) && !String(element.value ?? '').trim()) return false;
  if (element.hidden || element.closest('[hidden],[inert]') !== null || element.getAttribute('aria-hidden') === 'true') return false;
  let style;
  try { style = getComputedStyle(element); } catch { return false; }
  if (!style || style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse'
    || element.getClientRects().length === 0) return false;
  // A value carrier that contains another value carrier or a separate control
  // is a container. Pin the inner value only; never turn one source into a
  // concatenation of unrelated controls or table cells.
  if (element.querySelector('input,textarea,select,button,[contenteditable]:not([contenteditable="false"])') !== null) return false;
  if (element.querySelector('code,pre,kbd,samp,output,dd,td') !== null) return false;
  // Several separately rendered text runs are prose or a list, not one opaque
  // source. Text is counted in-page and never returned.
  let runs = 0;
  const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
  for (let text = walker.nextNode(); text !== null; text = walker.nextNode()) {
    if (!`${text.data ?? ''}`.trim()) continue;
    runs += 1;
    if (runs > 1) return false;
  }
  return tag === 'input' || tag === 'textarea' || runs === 1;
};

// Displayed-code admission belongs only to private discovery. Keep this page
// factory self-contained: serialized scans cannot see module imports. The shared
// secret-display contract remains unchanged for every existing read composition.
function privateCodeDisplaySource() {
  const hasRole = (element, ...roles) => `${element?.getAttribute?.('role') ?? ''}`.split(/\s+/u).some(role => roles.includes(role));
  const normalize = value => `${value ?? ''}`.normalize('NFKC').replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .toLowerCase().replace(/[^a-z0-9]+/gu, ' ').trim();
  const isControl = element => ['input', 'textarea', 'select'].includes(element?.localName?.toLowerCase())
    || hasRole(element, 'combobox', 'textbox', 'searchbox', 'spinbutton')
    || element?.isContentEditable === true;
  const cardBeside = element => {
    const scope = element.closest?.('form, fieldset, section, dialog, [role="form"], [role="dialog"]');
    return scope != null && scope.querySelector?.('[autocomplete^="cc-"], [autocomplete*=" cc-"], input[name*="card" i], input[id*="card" i], input[name*="cvv" i], input[name*="cvc" i]') !== null;
  };
  const CODE_WORDS = /(?:^| )(?:(?:verification|verify|confirmation|confirm|authentication|auth|login|log in|sign ?in|one[ -]?time|2fa|mfa|two[ -]?factor|two[ -]?step|second[ -]?factor|sms|text(?:ed)?|email(?:ed)?|\d[ -]?digit|\d) code|code (?:sent|from|we (?:sent|texted|emailed))|(?:enter|type|input)(?: the| your)?(?: \d[ -]?digit)? code|otp|totp)(?: |$)/u;
  const staticText = (node, { exclude = null } = {}) => {
    let text = ''; let nodes = 0; let cut = false; const started = Date.now();
    const walk = (current, depth = 0) => {
      if (!current || current === exclude || ['style', 'script'].includes(current.localName?.toLowerCase())) return;
      if (depth > 12 || text.length >= 512 || nodes >= 512 || cut) { cut = true; return; }
      for (const child of current.childNodes ?? []) {
        if (text.length >= 512 || ++nodes > 512 || cut || (nodes % 32 === 0 && Date.now() - started > 8)) { cut = true; break; }
        if (child.nodeType === 3) {
          const room = 512 - text.length;
          const value = typeof child.substringData === 'function' ? child.substringData(0, room) : `${child.data ?? ''}`.slice(0, room);
          text += value;
          cut ||= (child.length ?? `${child.data ?? ''}`.length) > room;
        }
        else if (child.nodeType === 1) {
          const tag = child.localName?.toLowerCase();
          if (child.getAttribute?.('aria-hidden') === 'true'
            || ['style', 'script'].includes(tag)
            || ['input', 'textarea', 'select'].includes(tag) || tag === 'button'
            || hasRole(child, 'combobox', 'listbox', 'option')) continue;
          walk(child, depth + 1);
        }
      }
    };
    walk(node);
    return cut ? '' : text;
  };
  return element => {
    if (!element?.isConnected || element.ownerDocument !== document || isControl(element)) return null;
    if (['script', 'style', 'noscript', 'template'].includes(element.localName?.toLowerCase())
      || element.hidden || element.closest?.('[hidden],[inert]') || element.getAttribute?.('aria-hidden') === 'true') return null;
    let style;
    try { style = getComputedStyle(element); } catch { return null; }
    if (!style || style.display === 'none' || ['hidden', 'collapse'].includes(style.visibility)
      || !(element.getClientRects?.().length > 0)) return null;
    if (element.querySelector?.('input,textarea,select,button,[contenteditable],style,script,noscript,template')) return null;
    let runs = 0;
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    for (let text = walker.nextNode(); text; text = walker.nextNode()) {
      if (text.parentElement?.closest?.('style,script,noscript,template')) continue;
      const run = `${text.data ?? ''}`.trim();
      if (run && ++runs > 1) return null;
    }
    if (runs !== 1) return null;
    const text = staticText(element).trim();
    if (!/^[A-Za-z0-9]+(?:[ -][A-Za-z0-9]+)*$/u.test(text)) return null;
    const run = text.replace(/[ -]/gu, '');
    if (run.length < 4 || run.length > 10 || (run.match(/[0-9]/gu) ?? []).length < 4) return null;
    const wording = node => staticText(node, { exclude: element });
    const names = [element.getAttribute?.('aria-label'), element.getAttribute?.('title')];
    const root = element.getRootNode?.();
    for (const id of `${element.getAttribute?.('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 8)) {
      names.push(wording(root?.getElementById?.(id) ?? element.ownerDocument?.getElementById?.(id)));
    }
    names.push(wording(element.previousElementSibling));
    const row = element.closest?.('tr');
    if (row) {
      names.push(wording(row));
      const rows = [...(row.closest?.('table')?.rows ?? [])];
      const index = rows.indexOf(row);
      for (let back = 1; back <= 2 && index - back >= 0; back += 1) names.push(wording(rows[index - back]));
    }
    for (let parent = element.parentElement, depth = 0; parent && depth < 3; parent = parent.parentElement, depth += 1) {
      if (['p', 'li', 'td', 'div'].includes(parent.localName?.toLowerCase())) names.push(wording(parent));
    }
    return names.some(name => CODE_WORDS.test(normalize(name))
      || (/(?:^| )security code(?: |$)/u.test(normalize(name)) && !cardBeside(element)))
      ? { sensitiveKind: 'one-time-code', wholeValue: true } : null;
  };
}

// One isolated-world scan filters before the 512-candidate bound. Only
// matching element handles and their closed kinds cross back to the broker.
const privateSourceScan = new Function(`return (codeDisplays) => {
  const contract = (${secretDisplayContractSource})();
  const codeDisplay = (${privateCodeDisplaySource})();
  const ordinary = (${privateSourceCandidate});
  const elements = [];
  const kinds = [];
  for (const element of document.querySelectorAll(codeDisplays ? '*' : '${PRIVATE_SOURCE_CANDIDATE_SELECTOR}')) {
    let metadata = null;
    try {
    if (element.matches('${PRIVATE_SOURCE_CANDIDATE_SELECTOR}') && ordinary(element)) {
      const classified = contract.classify(element);
      if (classified?.wholeValue === true) metadata = classified;
    }
    if (!metadata && codeDisplays
      && [...element.childNodes].some(node => node.nodeType === 3 && node.data.trim())) {
      metadata = codeDisplay(element);
    }
    } catch { continue; }
    if (!metadata?.wholeValue || typeof metadata.sensitiveKind !== 'string') continue;
    elements.push(element);
    kinds.push(metadata.sensitiveKind);
    if (elements.length > ${MAX_PRIVATE_SOURCE_CANDIDATES}) break;
  }
  elements.sensitiveKinds = kinds;
  return elements;
}`)();

function sourceReadModeOf(options) {
  if (options === undefined) return 'field';
  if (options === null || typeof options !== 'object' || Array.isArray(options)
    || Object.keys(options).some(key => key !== 'mode') || options.mode !== 'field') {
    fail('read_invalid', 'private broker source read request is invalid');
  }
  return 'field';
}

// This port owns the ElementHandle but exposes only the two source operations.
// It never retains a selector, locator, frame handle, page, label, or value.
function pinPrivateBrokerSourceElement(page, { origin, frame, handle }) {
  let disposed = false;
  const requireSource = async () => {
    if (disposed) fail('disposed', 'private broker target is disposed');
    if (currentOrigin(page) !== origin) pageChanged('source_page_origin');
    try {
      if (page.mainFrame() !== frame || (typeof frame.isDetached === 'function' && frame.isDetached())) pageChanged('source_frame');
      const current = await handle.evaluate(element => element.ownerDocument === document && element.isConnected);
      if (current !== true) pageChanged('source_root');
    } catch (error) {
      if (error instanceof ApcBrokerBrowserPortError) throw error;
      failureAfterElementOperation(page);
    }
  };
  const read = async options => {
    sourceReadModeOf(options);
    await requireSource();
    let result;
    try { result = await evaluateComposed(handle, targetState, { operation: 'field' }); } catch { failureAfterElementOperation(page); }
    if (result?.state === 'changed') pageChanged('source_document');
    if (result?.state !== 'value' || typeof result.value !== 'string') {
      fail('target_not_readable', 'private broker target is not readable');
    }
    if (Buffer.byteLength(result.value, 'utf8') > MAX_CAPTURE_CHARS) pageCaptureTooLarge();
    return result.value;
  };
  const dispose = async () => {
    if (disposed) return;
    disposed = true;
    try { await handle.dispose(); } catch { /* Disposal never exposes a page exception. */ }
  };
  return Object.freeze({ read, dispose });
}

// Preserve the existing driver path where evaluations run in the main
// world. Display-code scanning is never evaluated on that profile.
async function discoverWithoutCodeDisplays(page, request) {
  const origin = privateSourceDiscoveryRequestOf(request);
  if (!page || typeof page.mainFrame !== 'function' || typeof page.url !== 'function') pageUnavailable();
  if (currentOrigin(page) !== origin) fail('origin_mismatch', 'private broker origin does not match the page');
  const rows = [];
  try {
    const frame = page.mainFrame();
    if (!frame || typeof frame.locator !== 'function' || (typeof frame.isDetached === 'function' && frame.isDetached())) pageException();
    const candidates = frame.locator(PRIVATE_SOURCE_CANDIDATE_SELECTOR);
    const count = await candidates.count();
    for (let index = 0; index < Math.min(count, MAX_PRIVATE_SOURCE_CANDIDATES) && rows.length < MAX_DISCOVERED_PRIVATE_SOURCES; index += 1) {
      let handle, retained = false;
      try {
        handle = await candidates.nth(index).elementHandle();
        if (!handle) continue;
        const metadata = await handle.evaluate(secretDisplayMetadata);
        if (metadata?.wholeValue !== true || typeof metadata.sensitiveKind !== 'string' || !await handle.evaluate(privateSourceCandidate)) continue;
        rows.push(Object.freeze({ sensitiveKind: metadata.sensitiveKind, origin, target: pinPrivateBrokerSourceElement(page, { origin, frame, handle }) }));
        retained = true;
      } catch { /* One unusable source never suppresses unrelated sources. */ }
      finally {
        if (!retained) { try { await handle?.dispose(); } catch { /* Closed cleanup. */ } }
      }
    }
    if (count > MAX_PRIVATE_SOURCE_CANDIDATES) Object.defineProperty(rows, 'complete', { value: false });
    return Object.freeze(rows);
  } catch (error) {
    await Promise.allSettled(rows.map(row => row.target.dispose()));
    if (error instanceof ApcBrokerBrowserPortError) throw error;
    failureAfterElementOperation(page);
  }
}

/**
 * Discover bounded, browser-only private source ports in the current main
 * document. Rows carry semantic kind and origin only. The first 512 candidates
 * in document order are inspected, so an empty result is bounded discovery,
 * not proof that no source exists. Each target owns the exact discovered
 * ElementHandle, so later reads never re-run a selector.
 */
export async function discoverPrivateBrokerSources(page, request = {}, { codeDisplays = true } = {}) {
  if (!codeDisplays) return discoverWithoutCodeDisplays(page, request);
  const origin = privateSourceDiscoveryRequestOf(request);
  if (!page || typeof page.mainFrame !== 'function' || typeof page.url !== 'function') pageUnavailable();
  if (currentOrigin(page) !== origin) fail('origin_mismatch', 'private broker origin does not match the page');
  let frame;
  let candidates;
  const rows = [];
  try {
    frame = page.mainFrame();
    if (!frame || typeof frame.evaluateHandle !== 'function' || (typeof frame.isDetached === 'function' && frame.isDetached())) pageException();
    candidates = await frame.evaluateHandle(privateSourceScan, codeDisplays);
    const metadata = await candidates.evaluate(elements => ({ count: elements.length, kinds: elements.sensitiveKinds }));
    const inspectionLimit = Math.min(metadata.count, MAX_PRIVATE_SOURCE_CANDIDATES);
    for (let index = 0; index < inspectionLimit && rows.length < MAX_DISCOVERED_PRIVATE_SOURCES; index += 1) {
      let handle;
      let retained = false;
      try {
        const selected = await candidates.evaluateHandle((elements, at) => elements[at], index);
        handle = selected.asElement();
        if (!handle) { await selected.dispose(); failureAfterElementOperation(page); }
        const target = pinPrivateBrokerSourceElement(page, { origin, frame, handle });
        rows.push(Object.freeze({ sensitiveKind: metadata.kinds[index], origin, target }));
        retained = true;
      } catch { /* Keep the other pinned rows when this candidate is unusable. */ }
      finally {
        if (!retained && handle) {
          try { await handle.dispose(); } catch { /* A rejected candidate is already unusable. */ }
        }
      }
    }
    if (metadata.count > MAX_PRIVATE_SOURCE_CANDIDATES) Object.defineProperty(rows, 'complete', { value: false });
    return Object.freeze(rows);
  } catch (error) {
    await Promise.allSettled(rows.map(row => row.target.dispose()));
    if (error instanceof ApcBrokerBrowserPortError) throw error;
    failureAfterElementOperation(page);
  } finally {
    try { await candidates?.dispose(); } catch { /* Array disposal retains the pinned sources. */ }
  }
}

// 0.10.14 item 7 (PRIVATE-COPY-DESIGN.md §2a, §10.1): copy-button's event stage. This runs in APC's isolated world, the
// only world the product's page layer runs code in (src/browser-kernel-isolated-dom.mjs), for one explicitly pinned
// element. It replaces nothing of the page's and reads no clipboard: it listens for the browser's own `copy` event during
// the one click. Armed at the click: a last listener on the window, added now, so it runs after the page's own handlers,
// and reads the event ON THE SPOT (Chrome empties its data when the event ends): the text the page's handler put on it,
// else, when the page did not cancel it, the text selected at that moment (what the browser is about to copy). Only
// browser-made (isTrusted) events count. One early capture-phase listener exists only so that a refusal can say a copy
// event was seen and stopped by the page; it is never the source of a value.
const startCopyCapture = (element, { nonce, maxChars }) => {
  const byteLength = text => new TextEncoder().encode(text).byteLength;
  const view = element.ownerDocument?.defaultView ?? window;
  const state = { value: null, status: 'none', seen: false, restore: [] };
  const selectedIn = event => {
    const editable = node => node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement;
    const box = editable(event.target) ? event.target : editable(document.activeElement) ? document.activeElement : null;
    if (box) {
      const start = Number.isInteger(box.selectionStart) ? box.selectionStart : 0;
      const end = Number.isInteger(box.selectionEnd) ? box.selectionEnd : start;
      return box.value.slice(Math.max(0, start), Math.max(0, end));
    }
    return document.getSelection()?.toString() ?? '';
  };
  const early = event => { if (event.isTrusted === true) state.seen = true; };
  const late = event => {
    if (event.isTrusted !== true || ['too_large', 'ambiguous'].includes(state.status)) return;
    let text = '';
    try { text = event.clipboardData?.getData('text/plain') ?? ''; } catch { text = ''; }
    if (!text && !event.defaultPrevented) { try { text = selectedIn(event); } catch { text = ''; } }
    if (typeof text !== 'string' || !text) return;
    if (byteLength(text) > maxChars) { state.status = 'too_large'; state.value = null; return; }
    if (state.value !== null && state.value !== text) { state.status = 'ambiguous'; state.value = null; return; }
    state.value = text;
    state.status = 'value';
  };
  try {
    view.addEventListener('copy', early, true);
    view.addEventListener('copy', late, false);
    state.restore.push(() => { view.removeEventListener('copy', early, true); view.removeEventListener('copy', late, false); });
    Object.defineProperty(element, nonce, { configurable: true, value: state });
    return { state: 'ready' };
  } catch {
    for (const restore of state.restore.reverse()) restore();
    return { state: 'error' };
  }
};

// What the one click raised: a value, too large, ambiguous (two different values), stopped (seen early, never read), or
// none (no browser-made copy event at all: a button that writes with navigator.clipboard.writeText).
const finishCopyCapture = (element, { nonce }) => {
  const state = element[nonce];
  if (!state) return { state: 'error' };
  try {
    if (state.status === 'value' && typeof state.value === 'string') return { state: 'value', value: state.value };
    if (state.status === 'too_large' || state.status === 'ambiguous') return { state: state.status };
    return { state: state.seen ? 'stopped' : 'none' };
  } finally {
    for (const restore of state.restore.reverse()) restore();
    try { delete element[nonce]; } catch { /* The element may have detached. */ }
  }
};

/**
 * Pin one private target in a real Playwright page.  The returned object has
 * no page, frame, locator, selector, or element-handle escape hatch.
 */
// Compare the same bounded label describe returns; never inspect a field value.
export function brokerFieldLabelIndices(labels, field) {
  const normalize = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 128).toLowerCase();
  const wanted = normalize(field);
  return wanted ? labels.flatMap((label, index) => normalize(label) === wanted ? [index] : []) : [];
}

// This is the existing refusal, enriched only with labels from its own scan.
function refuseBrokerField(field, metadata, indices, frameHint = null, withinFrame = null) {
  // (ATTACK-EDGE-FRAMES-BUILD ruling 7: a `within` miss is its own code, so brokerPrivateFill's words name the frame and never
  // a selector; brokerFill's words come from the diagnostic, as before.)
  throw recordBrokerFieldDiagnostic(withinFrame ? new ApcBrokerBrowserPortError('apc_broker_browser_port_within_unmatched',
    'no box of that label in a frame of that name on the page\'s own site') : new ApcBrokerBrowserPortError(
    'apc_broker_browser_port_target_not_unique', 'private broker selector must identify one target'), {
    field, labels: metadata.fillableLabels ?? metadata.labels,
    matches: indices.map(index => metadata.labels[index]), incomplete: metadata.capped, frameHint,
    ...(withinFrame ? { withinFrame } : {}),
  });
}

// Only frames that received a private write are tracked; no cross-origin
// document scanning. Each retained document owns its pre-input routing pin.
export function createEmbeddedRouteGuards({ pinDocument, maxFrames = 32 }) {
  const pages = new WeakMap();
  const release = async row => { try { await row.pin.dispose(); } catch { /* private cleanup */ } };
  const recordFor = page => {
    let record = pages.get(page);
    if (!record) {
      record = { rows: new Map(), tail: Promise.resolve(), closed: false }; pages.set(page, record);
      page.once?.('close', () => { record.closed = true; return clear(page); });
    }
    return record;
  };
  const serialize = (page, create, action, absent = true) => {
    const record = create ? recordFor(page) : pages.get(page);
    if (!record) return Promise.resolve(absent);
    const result = record.tail.then(() => action(record.rows, record));
    record.tail = result.catch(() => {});
    return result;
  };
  async function current(record, frame, row) {
    try { await row.pin.validate(); return true; }
    catch { record.delete(frame); await release(row); return false; }
  }
  const clear = page => serialize(page, false, async record => {
    const rows = [...record.values()]; record.clear();
    await Promise.allSettled(rows.map(release));
  });
  return Object.freeze({
    track: (page, frame) => serialize(page, true, async (record, state) => {
      if (state.closed) pageChanged('embedded_page_closed');
      const previous = record.get(frame);
      if (previous && await current(record, frame, previous)) return;
      for (const [other, row] of record) await current(record, other, row);
      if (record.size >= maxFrames) fail('frame_capacity', 'too many private embedded documents');
      const pin = await pinDocument(page, frame);
      try {
        const facts = await pin.formFacts();
        if (typeof facts !== 'string' || state.closed) throw new Error();
        record.set(frame, { pin, facts });
      } catch (error) { await release({ pin }); throw error; }
    }),
    validate: page => serialize(page, false, async record => {
      for (const [frame, row] of record) {
        if (!await current(record, frame, row)) continue;
        let facts;
        try { facts = await row.pin.formFacts(); } catch { return false; }
        if (facts === row.facts) continue;
        if (await row.pin.validateTransition?.() !== true) return false;
        const pin = await pinDocument(page, frame);
        try {
          const nextFacts = await pin.formFacts();
          if (nextFacts !== facts) { await release({pin}); return false; }
          record.set(frame, { pin, facts }); await release(row);
        } catch { await release({pin}); return false; }
      }
      return true;
    }),
    clear,
  });
}
const embeddedRouteGuards = createEmbeddedRouteGuards({ pinDocument: (page, frame) => pinPrivateBrokerDocument(page, { frame }) });

// Only written targets participate in the post-fill guard. The retained JSHandle
// keeps the field, its own form and pre-write routing private in its document.
const filledTargetGuards = new WeakMap();
const agentEvaluatedDocuments = new WeakMap();
async function rememberAgentEvaluatedDocument(page, frame) {
  let root;
  try {
    root = await frame.evaluateHandle(() => document.documentElement);
    if (!await root.evaluate(element => element === document.documentElement
      && element?.ownerDocument === document && element.isConnected)) pageChanged('eval_document');
    // LINKTRAPS (2 Dec 2026): whether this document shows a box a broker fills (a password, an e-mail or username box, a
    // card number): the eval's reply then says, at once, that a broker fill on this document will not be sent when its
    // form sends by script. Read in the same isolated look; a page that cannot answer says nothing.
    let fillable = false;
    try { fillable = await root.evaluate(element => Boolean(element.querySelector?.('input[type="password" i], input[type="email" i], '
      + 'input[autocomplete~="username" i], input[autocomplete~="current-password" i], input[autocomplete^="cc-" i]'))) === true; }
    catch { fillable = false; }
    const previous = agentEvaluatedDocuments.get(page);
    agentEvaluatedDocuments.set(page, root);
    root = null; // The provenance map now owns this handle.
    await previous?.dispose().catch(() => {});
    return { fillable };
  } finally { await root?.dispose().catch(() => {}); }
}

// Eval provenance is document identity, not private-release admission. Ordinary
// eval on about:blank, data: or public HTTP must not require a broker origin.
// This exports no document capability and never permits delivery to that URL.
export async function markAgentEvaluatedDocument(page) {
  if (!page || typeof page.mainFrame !== 'function' || page.isClosed?.()) pageUnavailable();
  try {
    const frame = page.mainFrame();
    if (!frame || typeof frame.evaluateHandle !== 'function' || frame.isDetached?.()) pageException();
    const marked = await rememberAgentEvaluatedDocument(page, frame);
    if (page.mainFrame() !== frame || frame.isDetached?.()) pageChanged('eval_frame');
    return marked;
  } catch (error) {
    if (error instanceof ApcBrokerBrowserPortError) throw error;
    pageException();
  }
}

export function brokerFilledTargetRouteSource(element, { snapshot = null, evalBeforeFill = false } = {}) {
  // Read through the native prototype so named children cannot replace a
  // reflector or a DOM method. Bind methods to the real form, preserving identity.
  const formProperty = (form, key) => {
    const value = globalThis.HTMLFormElement && form
      ? Reflect.get(HTMLFormElement.prototype, key, form) : form?.[key];
    return typeof value === 'function' ? value.bind(form) : value;
  };
  const doc = element.ownerDocument ?? document;
  const form = ('form' in element ? element.form : element.closest?.('form')) ?? null;
  const route = submitter => {
    const has = name => submitter?.hasAttribute(name) === true;
    const implicit = !has('formaction') && (!formProperty(form, 'hasAttribute')?.('action') || formProperty(form, 'getAttribute')?.('action') === '');
    const raw = has('formaction') ? submitter.formAction : formProperty(form, 'action');
    const url = new URL(raw || doc.location.href, doc.location.href);
    return { origin: url.protocol === 'javascript:' ? doc.location.origin : url.origin,
      method: String((has('formmethod') ? submitter.formMethod : formProperty(form, 'method')) || 'get').toLowerCase(),
      target: (has('formtarget') ? submitter.formTarget : formProperty(form, 'hasAttribute')?.('target') ? formProperty(form, 'target')
        : doc.querySelector('base[target]')?.getAttribute('target')) ?? '',
      implicit };
  };
  const routes = () => [route(null), ...[...Array.from(formProperty(form, 'elements') ?? []), ...Array.from(formProperty(form, 'getRootNode')?.().querySelectorAll?.('input[type="image"]') ?? []).filter(control => control.type === 'image' && control.form === form)].filter(control =>
    (control.localName === 'button' && control.type === 'submit')
    || (control.localName === 'input' && ['submit', 'image'].includes(control.type))).map(route)];
  if (snapshot === null) return { element, form, root: doc.documentElement, origin: doc.location.origin,
    routes: routes(), evalBeforeFill };
  if (!element.isConnected || snapshot.root?.isConnected === false) return { connected: false, valid: true };
  // AFTERFILL16, narrowed by CHASEHIDDEN0104 (17 Nov 2026): a filled field no longer rendered (a sign-in stage a single-page app hid
  // once it was done) is still submitted with its form. It stands as valid only while every destination of its current form is
  // unchanged or on the filled page's own site: the destinations that moved are reported, and the caller refuses the field when one
  // is on another site (brokerSite, decided outside the page). Shown again, it is checked in full.
  if (typeof element.getClientRects === 'function' && element.getClientRects().length === 0) return { connected: true, valid: true, hidden: true,
    movedOrigins: [...new Set(routes().map(route => route.origin).filter(origin => !snapshot.routes.some(previous => previous.origin === origin)))], filledOrigin: snapshot.origin };
  if (form !== snapshot.form || doc.location.origin !== snapshot.origin) return { connected: true, valid: false };
  const expected = snapshot.routes;
  const same = (current, previous) => current.method === previous.method && current.target === previous.target
    && !(snapshot.evalBeforeFill && (previous.implicit || current.implicit));
  const current = routes();
  const valid = current.every(route => expected.some(previous => route.origin === previous.origin && same(route, previous)));
  if (valid) return { connected: true, valid };
  // LINKTRAPS (2 Dec 2026): the same refusal, its true cause said: nothing changed where the form sends, and it is refused
  // only because the agent's own eval ran on this document before the fill and the form sends by script (an implicit route).
  const unchanged = (route, previous) => route.origin === previous.origin && route.method === previous.method && route.target === previous.target;
  if (snapshot.evalBeforeFill && current.every(route => expected.some(previous => unchanged(route, previous)))) return { connected: true, valid: false, agentEval: true };
  // AFTERFILL16: when only the destination ORIGIN moved (method and target as before), the caller may still accept it
  // if the new origin is the same site as the page the secret was filled on (decided outside the page, on the public
  // suffix list): a bank moving its sign-in between its own subdomains. Anything else stays refused.
  const moved = current.filter(route => !expected.some(previous => route.origin === previous.origin && same(route, previous)));
  const onlyOrigin = moved.every(route => expected.some(previous => same(route, previous)));
  return { connected: true, valid: false, ...(onlyOrigin ? { movedOrigins: [...new Set(moved.map(route => route.origin))], filledOrigin: snapshot.origin } : {}) };
}
// LINKTRAPS (2 Dec 2026): BEFORE a value is typed, whether the post-fill guard is certain to refuse sending this target's
// form: the agent's own eval ran on this document (the same provenance trackPrivateBrokerFilledTarget reads) and one of
// the form's routes is implicit (it sends by script, or to its own page). The rule is unchanged; only its timing moves: a
// caller that is about to type a secret there refuses first, so no password goes into a form that cannot be sent.
const agentEvalRouteCheck = new Function('element', `const facts = (${brokerFilledTargetRouteSource.toString()})(element, {});
  return facts.routes.some(route => route.implicit === true);`);
export async function agentEvalTaintsTarget(page, handle) {
  const evaluated = agentEvaluatedDocuments.get(page);
  if (!evaluated || !handle) return false;
  try { if (await evaluated.evaluate(root => root === document.documentElement && root.isConnected) !== true) return false; }
  catch { return false; }
  try { return await handle.evaluate(agentEvalRouteCheck) === true; } catch { return false; }
}
// FRICTION23 D9: the same mark for a box the BROWSER's own autofill is about to fill (the engine's own write marks its box in
// the evaluate that writes it: targetStateSource). Before the browser is asked; a box that cannot be marked takes nothing.
const markUnreadFilledSource = element => { (globalThis[Symbol.for('apc.broker.unreadFilled')] ??= new WeakSet()).add(element); return true; };
export async function markUnreadFilledTarget(handle) {
  let marked = false;
  try { marked = await handle.evaluate(markUnreadFilledSource) === true; } catch { marked = false; }
  if (!marked) fail('target_not_writable', 'private broker target is not writable');
}
export async function trackPrivateBrokerFilledTarget(page, handle) {
  const evaluated = agentEvaluatedDocuments.get(page);
  let evalBeforeFill = false;
  try { evalBeforeFill = evaluated ? await evaluated.evaluate(root => root === document.documentElement && root.isConnected) : false; }
  catch { /* a new document has no prior agent eval */ }
  const snapshot = await handle.evaluateHandle(brokerFilledTargetRouteSource, { evalBeforeFill });
  const rows = filledTargetGuards.get(page) ?? [];
  rows.push(snapshot); filledTargetGuards.set(page, rows);
}
const filledTargetCheck = new Function('snapshot', `return (${brokerFilledTargetRouteSource.toString()})(snapshot.element, { snapshot });`);
async function filledTargetState(page) {
  const rows = filledTargetGuards.get(page);
  if (!rows?.length) return null;
  let connected = false;
  for (const row of rows) {
    let state;
    try { state = await row.evaluate(filledTargetCheck); }
    catch { return { connected: true, valid: false }; }
    connected ||= state.connected;
    // AFTERFILL16: an origin-only move within the filled page's own site (PSL, private suffixes included) is no new
    // destination for the secret.
    const site = brokerSite(state.filledOrigin);
    // CHASEHIDDEN0104: a hidden filled field stands only while no destination of its form moved to another site.
    if (state.hidden && state.movedOrigins?.some(origin => site === null || brokerSite(origin) !== site)) return { connected, valid: false };
    if (!state.valid && Array.isArray(state.movedOrigins) && site !== null
      && state.movedOrigins.every(origin => brokerSite(origin) === site)) continue;
    if (!state.valid) return { connected, valid: false, ...(state.agentEval === true ? { agentEval: true } : {}) };
  }
  return { connected, valid: true };
}
async function clearFilledTargets(page) {
  const rows = filledTargetGuards.get(page) ?? []; filledTargetGuards.delete(page);
  await Promise.allSettled(rows.map(row => row.dispose()));
}

// Explicit child-frame admission binds the frame element, its document root,
// and its exact origin. No name lookup, first-frame fallback or re-admission.
// LINKTRAPS trap 4 (2 Dec 2026): a chain of frames, outermost first (one level: the frame the page itself shows; more: a
// frame inside it). Each level is pinned by its own iframe element in its parent document, its exact origin, and the
// parent it sits in; every check is made again at each validate, so a frame that moved, navigated or hid fails closed.
const MAX_FRAME_DEPTH = 4;
// EDGEFRAMES R1/R10: a frame's origin is what its own document reports, read in APC's world of it (privateDocumentOriginSource):
// a blank or blob: frame the page wrote is the page's, a frame an ancestor rewrote is the ancestor's, never the stale URL's.
// null: opaque, unreadable or gone. A stand-in frame whose handle runs no page function keeps the driver's word.
async function frameOwnOrigin(frame) {
  let roots = [];
  try {
    if (frame?.isDetached?.()) return null;
    roots = await frame.locator(':root').elementHandles();
    if (roots.length !== 1) return null;
    const own = await roots[0].evaluate(privateDocumentOriginSource).catch(() => null);
    if (typeof own === 'string') return own;
    if (own === null) return null;
    try { return currentOrigin(frame); } catch { return null; }
  } catch { return null; } finally { await Promise.allSettled(roots.map(handle => handle.dispose())); }
}
// STRIPE PAYOUT (2 Dec 2026): the same hidden-frame test, asked to say WHICH test refused and on which ancestor (0: the
// iframe itself), as a fixed word; a visible frame answers false. Never anything read from the page.
const visuallyHiddenExplained = new Function('element', `return (${brokerVisuallyHiddenSource.toString()})(element, 64, true);`);
const hiddenCheck = (level, test) => {
  const named = `frame_level_${level}_hidden:${test}`;
  return isBrokerPortCheck(named) ? named : `frame_level_${level}_hidden`;
};
async function pinPrivateFrameLevels(page, levels) {
  const parent = page.mainFrame();
  const roots = [];
  let at = 1; // the level being pinned, for the check an unexpected error names
  const dispose = async () => { await Promise.allSettled([...levels.map(level => level.host?.dispose()), ...roots.map(root => root?.dispose())]); };
  const validate = async () => {
    if (page.mainFrame() !== parent) pageChanged('page_main_frame');
    let above = parent;
    for (const [index, level] of levels.entries()) {
      const { frame, host, origin } = level;
      const n = index + 1;
      at = n;
      // LINKTRAPS R1/R3: each level's origin is its own document's (read in APC's world of it), never the driver's URL.
      if (roots[index]) {
        const own = await roots[index].evaluate(privateDocumentOriginSource).catch(() => null);
        if ((own === null || typeof own === 'string') && own !== origin) pageChanged(`frame_level_${n}_origin`);
        // (A stand-in handle that runs no page function: the driver's word is all there is, as before.)
        if (own !== null && typeof own !== 'string' && currentOrigin(frame) !== origin) pageChanged(`frame_level_${n}_url_origin`);
      } else if (currentOrigin(frame) !== origin) pageChanged(`frame_level_${n}_url_origin`);
      if (!frame || frame.isDetached()) pageChanged(`frame_level_${n}_detached`);
      if (frame.parentFrame() !== above) pageChanged(`frame_level_${n}_parent`);
      if (await host.contentFrame() !== frame) pageChanged(`frame_level_${n}_content_frame`);
      if (!await host.evaluate(element => element.localName === 'iframe' && element.isConnected && element.ownerDocument === document)) {
        pageChanged(`frame_level_${n}_host`);
      }
      // The verdict is the same call as ever; only a frame found hidden is asked which test said so (for the check's name).
      if (await host.evaluate(brokerVisuallyHiddenSource)) {
        let test = null;
        try { test = await host.evaluate(visuallyHiddenExplained); } catch { test = null; }
        pageChanged(typeof test === 'string' ? hiddenCheck(n, test) : `frame_level_${n}_hidden`);
      }
      if (roots[index] && !await roots[index].evaluate(element => element === document.documentElement && element.isConnected && element.ownerDocument === document)) {
        pageChanged(`frame_level_${n}_root`);
      }
      above = frame;
    }
  };
  try {
    for (const [index, level] of levels.entries()) {
      at = index + 1;
      const found = await level.frame.locator(':root').elementHandles();
      if (found.length !== 1) { await Promise.allSettled(found.map(handle => handle.dispose())); pageChanged(`frame_level_${at}_root_count`); }
      roots.push(found[0]);
      // LINKTRAPS R1: a level found by label takes its document's own origin; a level the caller named must have it.
      let own = await found[0].evaluate(privateDocumentOriginSource).catch(() => null);
      if (own !== null && typeof own !== 'string') own = level.origin ?? currentOrigin(level.frame); // a stand-in handle (see above)
      if (typeof own !== 'string') fail('origin_opaque', 'a frame on the way has no origin APC can release to');
      if (level.origin === undefined) level.origin = own;
      level.own = own;
    }
    await validate();
    // LINKTRAPS R3: the documents above the receiving one (the page, then each frame holding the next), by their own origins.
    const ancestors = [];
    let above = null;
    for (const level of levels) {
      let read = await level.host.evaluate(privateDocumentOriginSource).catch(() => null);
      if (read !== null && typeof read !== 'string') read = above ?? currentOrigin(page); // a stand-in handle (see above)
      ancestors.push(read);
      above = level.origin;
    }
    if (ancestors.some(item => typeof item !== 'string')) fail('origin_opaque', 'a frame on the way has no origin APC can release to');
    return { frame: levels.at(-1).frame, origin: levels.at(-1).origin, ancestors: Object.freeze(ancestors), depth: levels.length, validate, dispose };
  } catch (error) { await dispose(); if (error instanceof ApcBrokerBrowserPortError) throw error; pageChanged(`frame_level_${at}_error`); }
}

export async function pinPrivateFrame(page, scopes) {
  const levels = [];
  try {
    let parent = page.mainFrame();
    for (const scope of Array.isArray(scopes) ? scopes : [scopes]) {
      const candidates = await parent.locator(scope.selector).elementHandles();
      if (candidates.length !== 1) {
        await Promise.allSettled(candidates.map(handle => handle.dispose()));
        fail('frame_not_unique', 'private broker frame selector must identify one frame');
      }
      const [host] = candidates;
      const frame = await host.contentFrame();
      levels.push({ host, frame, origin: scope.origin });
      if (!frame) pageChanged(`frame_level_${levels.length}_no_content`);
      parent = frame;
    }
  } catch (error) {
    await Promise.allSettled(levels.map(level => level.host.dispose()));
    if (error instanceof ApcBrokerBrowserPortError) throw error;
    pageChanged(`frame_level_${Math.min(Math.max(levels.length, 1), MAX_FRAME_DEPTH)}_error`);
  }
  return pinPrivateFrameLevels(page, levels);
}

// LINKTRAPS trap 4: a field named by its label (or name or id) that the page's own document does not hold is looked for in
// the frames the page shows, nested ones included (signIn finds a sign-in form's frame the same way). STRICT: a frame is
// searched only when it and every frame above it are on the page's own site (the public-suffix site of the top page), so
// no field in a frame of an unexpected origin is ever filled; a cross-site frame is reached only by naming it
// (target.frame, exact origins). Exactly one field across those frames, else nothing (ambiguity refuses as before).
// LINKTRAPS trap 4: where a box of that label sits when it is in a frame of ANOTHER site (never filled from here): the
// chain of iframe selectors and origins, and the box's own selector, for the refusal's exact next. Value-free; one only.
const hostSelectorSource = element => {
  const quote = value => `"${String(value).replace(/["\\]/gu, character => `\\${character}`)}"`;
  if (element.id) return `${element.localName}[id=${quote(element.id)}]`;
  if (element.getAttribute('name')) return `${element.localName}[name=${quote(element.getAttribute('name'))}]`;
  if (element.getAttribute('title')) return `${element.localName}[title=${quote(element.getAttribute('title'))}]`;
  const src = element.getAttribute('src');
  if (src && src.length <= 300) return `${element.localName}[src=${quote(src)}]`;
  return null;
};
async function privateFieldFrameHint(page, field, pinnedSelector) {
  const main = page.mainFrame();
  const originOf = frameOwnOrigin;
  const seen = [];
  for (const frame of page.frames().slice(0, 64)) {
    if (frame === main || frame.isDetached?.() || seen.length > 1) continue;
    const chain = [];
    let at = frame;
    while (at && at !== main && chain.length <= MAX_FRAME_DEPTH) { chain.unshift(at); at = at.parentFrame(); }
    if (at !== main || chain.length > MAX_FRAME_DEPTH) continue;
    let selector = null;
    try {
      const handles = await frame.locator(pinnedSelector).elementHandles();
      if (handles.length === 1) selector = await handles[0].evaluate(hostSelectorSource);
      else if (handles.length === 0) {
        const surface = await frame.evaluateHandle(gatherSurfaceFacts, { withElements: true });
        try {
          const labels = await surface.evaluate(result => result.facts.fields.map(row => row.label));
          const indices = brokerFieldLabelIndices(labels, field);
          if (indices.length === 1) selector = await surface.evaluate((result, index) => {
            const element = result.fieldElements[index];
            const quote = value => `"${String(value).replace(/["\\]/gu, character => `\\${character}`)}"`;
            return element?.id ? `#${CSS.escape(element.id)}` : element?.getAttribute?.('name') ? `[name=${quote(element.getAttribute('name'))}]` : null;
          }, indices[0]);
        } finally { await surface.dispose(); }
      }
      await Promise.allSettled(handles.map(handle => handle.dispose()));
    } catch { selector = null; }
    if (selector === null) continue;
    const frames = [];
    for (const item of chain) {
      let host = null;
      try { host = await item.frameElement(); frames.push({ selector: await host.evaluate(hostSelectorSource), origin: await originOf(item) }); }
      catch { frames.push({ selector: null, origin: await originOf(item) }); }
      finally { await host?.dispose?.().catch(() => {}); }
    }
    let top = null;
    try { top = currentOrigin(page); } catch { top = null; }
    seen.push({ top, frames, selector });
  }
  return seen.length === 1 ? seen[0] : null;
}

// EDGEFRAMES F6: words said in a frame's name, as clickPhrase and fill take `within` (case, marks and punctuation aside).
const looseWords = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
async function findPrivateFieldInFrames(page, field, pinnedSelector, within = null) {
  const main = page.mainFrame();
  let site = null;
  try { site = brokerSite(currentOrigin(page)); } catch { site = null; }
  if (site === null || typeof page.frames !== 'function') return { found: [], named: 0 };
  let named = 0;
  // EDGEFRAMES R1/R10: each frame on the way by its own document's origin, read once per look.
  const origins = new Map();
  const originOf = async frame => { if (!origins.has(frame)) origins.set(frame, await frameOwnOrigin(frame)); return origins.get(frame); };
  const found = [];
  for (const frame of page.frames().slice(0, 64)) {
    if (frame === main || frame.isDetached?.()) continue;
    const chain = [];
    let at = frame;
    while (at && at !== main && chain.length <= MAX_FRAME_DEPTH) { chain.unshift(at); at = at.parentFrame(); }
    if (at !== main || chain.length > MAX_FRAME_DEPTH) continue;
    let foreign = false;
    for (const item of chain) { const origin = await originOf(item); if (origin === null || brokerSite(origin) !== site) { foreign = true; break; } }
    if (foreign) continue;
    if (within !== null) {
      const meta = await frameIdentityMetadataOf(page, frame, Date.now() + 600).catch(() => null);
      const wanted = looseWords(within);
      if (!(typeof meta?.frameName === 'string' && wanted && looseWords(meta.frameName).includes(wanted))) continue;
      named += 1;
    }
    let handles = [];
    try {
      handles = await frame.locator(pinnedSelector).elementHandles();
      if (handles.length === 0) {
        const surface = await frame.evaluateHandle(gatherSurfaceFacts, { withElements: true });
        try {
          const metadata = await surface.evaluate(result => ({ capped: result.facts.fieldsCapped === true,
            labels: result.facts.fields.map(row => row.label) }));
          if (metadata.capped) return { found: [], capped: true };
          const indices = brokerFieldLabelIndices(metadata.labels, field);
          for (const index of indices) {
            const selected = await surface.evaluateHandle((result, at) => result.fieldElements[at], index);
            const element = selected.asElement();
            if (element) handles.push(element); else await selected.dispose();
          }
        } finally { await surface.dispose(); }
      }
    } catch { await Promise.allSettled(handles.map(handle => handle.dispose())); handles = []; }
    for (const handle of handles) found.push({ frame, chain, handle });
  }
  return { found, named };
}

export async function pinPrivateBrokerTarget(page, request = {}, { clipboard = null } = {}) {
  const { origin, selector, field, frameScope, within = null } = privateTargetRequestOf(request);
  const pinnedOrigin = canonicalPrivateOrigin(origin);
  if (field !== undefined && (typeof field !== 'string' || !field.trim() || field.length > 128 || selector !== undefined)) {
    fail('target_invalid', 'private broker field is invalid');
  }
  // Quote the attribute as a CSS string, encoding controls and delimiters
  // as CSS escapes. Name/id matching remains exact and precedes label lookup.
  const quoted = field === undefined ? null : `"${field.replace(/["\\\x00-\x1f\x7f]/gu,
    character => `\\${character.codePointAt(0).toString(16)} `)}"`;
  const pinnedSelector = field === undefined ? selectorOf(selector)
    : `input[name=${quoted}],textarea[name=${quoted}],select[name=${quoted}],input[id=${quoted}],textarea[id=${quoted}],select[id=${quoted}]`;
  if (!page || typeof page.mainFrame !== 'function' || typeof page.url !== 'function') {
    fail('page_unavailable', 'private broker page is unavailable');
  }
  if (currentOrigin(page) !== pinnedOrigin) fail('origin_mismatch', 'private broker origin does not match the page');

  let frame;
  let handles;
  let admission = null;
  try {
    admission = frameScope ? await pinPrivateFrame(page, frameScope) : null;
    frame = admission?.frame ?? page.mainFrame();
    if (!frame || typeof frame.locator !== 'function' || (typeof frame.isDetached === 'function' && frame.isDetached())) {
      pageException('target_frame_unusable');
    }
    // (EDGEFRAMES F6: `within` names a frame: the page's own document is not where the box is looked for.)
    handles = within !== null ? [] : await frame.locator(pinnedSelector).elementHandles();
    if (field !== undefined && handles.length === 0) {
      const surface = await frame.evaluateHandle(gatherSurfaceFacts, { withElements: true });
      try {
        const metadata = await surface.evaluate(result => ({ capped: result.facts.fieldsCapped === true,
          labels: result.facts.fields.map(row => row.label),
          fillableLabels: result.facts.fields.filter((row, index) => !row.disabled
            && !['checkbox', 'radio', 'switch', 'file', 'hidden', 'button', 'submit', 'reset'].includes(row.type)
            && result.fieldElements?.[index]?.readOnly !== true).map(row => row.label) }));
        if (metadata.capped) fail('target_not_unique', 'private broker field scan is incomplete');
        const indices = within !== null ? [] : brokerFieldLabelIndices(metadata.labels, field);
        let framesNamed = 0;
        // LINKTRAPS trap 4: nothing in the page's own document: the same-site frames it shows (nested ones too).
        if (indices.length === 0 && !admission) {
          const { found, named } = await findPrivateFieldInFrames(page, field, pinnedSelector, within);
          framesNamed = named;
          if (found.length === 1) {
            const [{ chain, handle: inFrame }] = found;
            const levels = [];
            try { for (const item of chain) levels.push({ frame: item, host: await item.frameElement(), origin: undefined }); }
            catch { await Promise.allSettled([inFrame.dispose(), ...levels.map(level => level.host.dispose())]); pageChanged(`frame_level_${Math.min(levels.length + 1, MAX_FRAME_DEPTH)}_element`); }
            admission = await pinPrivateFrameLevels(page, levels);
            // LINKTRAPS R1/R3: by their own documents' origins, every frame on the way is still on the page's own site.
            if ([...admission.ancestors, admission.origin].some(item => brokerSite(item) !== brokerSite(pinnedOrigin))) {
              await inFrame.dispose(); await admission.dispose(); admission = null;
              fail('origin_mismatch', 'a frame on the way is not on the page\'s own site');
            }
            frame = admission.frame;
            handles = [inFrame];
          } else {
            await Promise.allSettled(found.map(row => row.handle.dispose()));
            if (found.length > 1) fail('target_not_unique', 'private broker field label names several fields in the page\'s frames');
          }
        }
        if (handles.length === 1) { /* found in a frame */ }
        else if (within !== null) refuseBrokerField(field, { labels: [], capped: false }, [], null, { within, framesNamed });
        else if (indices.length !== 1) {
          let hint = null;
          if (indices.length === 0 && !admission) { try { hint = await privateFieldFrameHint(page, field, pinnedSelector); } catch { hint = null; } }
          refuseBrokerField(field, metadata, indices, hint);
        }
        if (indices.length === 1) {
          const selected = await surface.evaluateHandle((result, index) => result.fieldElements[index], indices[0]);
          const element = selected.asElement();
          if (element) handles = [element];
          else await selected.dispose();
        }
      } finally { await surface.dispose(); }
    }
    if (field !== undefined && handles.length > 1) {
      // Exact name/id still wins. Read only the labels of those exact nodes;
      // a capped surface keeps the original fail-closed answer.
      const surface = await frame.evaluateHandle(gatherSurfaceFacts, { withElements: true });
      try {
        const metadata = await surface.evaluate((result, nodes) => ({
          capped: result.facts.fieldsCapped === true,
          labels: nodes.map(node => result.facts.fields[result.fieldElements.indexOf(node)]?.label ?? ''),
        }), handles);
        if (!metadata.capped) {
          await Promise.allSettled(handles.map(handle => handle.dispose()));
          handles = [];
          refuseBrokerField(field, metadata, metadata.labels.map((_, index) => index));
        }
      } finally { await surface.dispose(); }
    }
  } catch (error) {
    await Promise.allSettled((handles ?? []).map(handle => handle?.dispose?.()));
    await admission?.dispose();
    if (error instanceof ApcBrokerBrowserPortError) throw error;
    pageException('target_lookup_error');
  }
  if (!Array.isArray(handles) || handles.length !== 1) {
    await Promise.allSettled((handles ?? []).map(handle => handle?.dispose?.()));
    await admission?.dispose();
    fail('target_not_unique', 'private broker selector must identify one target');
  }
  const [handle] = handles;
  try { return await pinPrivateBrokerElement(page, { origin: pinnedOrigin, handle, clipboard,
    ...(admission ? { frame, admission } : {}),
    reacquire: async () => {
      const replacements = await frame.locator(pinnedSelector).elementHandles();
      if (replacements.length === 1) return replacements[0];
      await Promise.allSettled(replacements.map(item => item.dispose()));
      return null;
    } }); }
  catch (error) { await handle.dispose().catch(() => {}); await admission?.dispose(); throw error; }
}

/**
 * Turn an already acquired, exact ElementHandle into the private
 * transfer port.  This intentionally does not accept a selector or locator:
 * callers retain that capability; a single replacement may be reacquired only
 * by matching the complete captured projection and private fingerprint. The internal frame
 * override is used only by personal autofill after explicit frame admission.
 */
export async function pinPrivateBrokerElement(page, { origin, handle, frame: selectedFrame, reacquire, admission, clipboard = null } = {}) {
  const pinnedOrigin = canonicalPrivateOrigin(origin);
  if (!page || typeof page.mainFrame !== 'function' || typeof page.url !== 'function'
    || !handle || typeof handle.evaluate !== 'function') {
    fail('page_unavailable', 'private broker page is unavailable');
  }
  let frame;
  try {
    frame = selectedFrame ?? page.mainFrame();
    if (!frame || (typeof frame.isDetached === 'function' && frame.isDetached())) pageException();
    if (currentOrigin(page) !== pinnedOrigin) fail('origin_mismatch', 'private broker origin does not match the page');
    if (typeof handle.ownerFrame !== 'function' || await handle.ownerFrame() !== frame) {
      fail('frame_unsupported', 'private broker frame scope is not supported');
    }
  } catch (error) {
    if (error instanceof ApcBrokerBrowserPortError) throw error;
    pageException();
  }
  // LINKTRAPS R1: the receiving document's own origin, read in APC's world of it. A target in the page itself must be the
  // page's origin; a target in a frame takes its frame's (the frame levels already checked theirs the same way).
  let receivingOrigin = null;
  try { receivingOrigin = await handle.evaluate(privateDocumentOriginSource); } catch { receivingOrigin = null; }
  // (The reader answers a string or null in a browser. Any other answer is a stand-in handle that does not run page
  // functions: it is taken as the pinned origin, which every other check here already holds it to.)
  const realRead = receivingOrigin === null || typeof receivingOrigin === 'string';
  if (!realRead) receivingOrigin = admission ? admission.origin : pinnedOrigin;
  if (typeof receivingOrigin !== 'string') fail('origin_opaque', 'the receiving document has no origin APC can release to');
  if (!admission && receivingOrigin !== pinnedOrigin) fail('origin_mismatch', 'private broker origin does not match the page');
  if (admission && receivingOrigin !== admission.origin) pageChanged('receiving_origin');
  let disposed = false;
  let activeReview = null;
  let ownFormPin = null;
  let reacquisitions = 0;
  let writtenAt = null;
  // SELECTFILL01431: how this target's dropdown option is chosen (chooseBy): the meaning of the value going in (month,
  // year, country, state, phone-code; null lets the list speak for itself), or `exact` where the caller already holds the
  // option's own value (with `index`, the place in the list it chose it at: two options may carry one value). `wroteChoice`: the last write chose an option of a dropdown (its read-back says whether it stuck).
  // `country`: the country a state belongs to, where the caller's record says it ("WA" is Washington or Western Australia).
  // `secret`: the value is one the agent may not read (a card's number or code, a password): it is never chosen from a
  // page's own custom list (ruling 1, the picker refuses: secret_custom_widget).
  let choice = null, wroteChoice = false;
  // FRICTION23 D9 (the routing seat's ruling of 5 Dec 2026): whether the box this target writes is masked in page reads
  // afterwards, whatever it is named (maskBox: its caller knows the entry; a value the agent may not read). The write
  // marks the box in the evaluate that writes it (targetStateSource, reviewProjectionSource). Once set it stays.
  let maskWritten = false;
  const maskBox = () => { maskWritten = true; };
  const chooseBy = by => {
    choice = by && typeof by === 'object' ? { meaning: typeof by.meaning === 'string' && by.meaning.length <= 24 ? by.meaning : null, exact: by.exact === true,
      ...(by.exact === true && Number.isSafeInteger(by.index) && by.index >= 0 && by.index < 2000 ? { index: by.index } : {}),
      ...(typeof by.country === 'string' && by.country.trim() !== '' && by.country.length <= 64 ? { country: by.country } : {}),
      ...(by.secret === true ? { secret: true } : {}) } : null;
  };
  const refuseChoice = result => {
    if (result.state === 'secret_custom_widget') throw new ApcBrokerBrowserPortError('apc_broker_browser_port_secret_custom_widget', 'a secret is never chosen from a page\'s own list; nothing was pressed');
    const error = new ApcBrokerBrowserPortError(`apc_broker_browser_port_${result.state}`, result.state === 'select_option_ambiguous'
      ? 'the value chooses more than one option of this dropdown; nothing was written' : 'no option of this dropdown is the value; nothing was written');
    error.options = Array.isArray(result.options) ? result.options.filter(text => typeof text === 'string').slice(0, 64).map(text => text.slice(0, 80)) : [];
    if (Number.isSafeInteger(result.optionCount)) error.optionCount = result.optionCount;
    throw error;
  };
  const choiceRefused = result => ['select_option_absent', 'select_option_ambiguous', 'secret_custom_widget'].includes(result?.state);

  const requireTarget = async ({ requireWritable = false, value = null, beforeRelease } = {}) => {
    if (disposed) fail('disposed', 'private broker target is disposed');
    if (currentOrigin(page) !== pinnedOrigin) pageChanged('page_origin');
    await admission?.validate();
    try {
      if ((!selectedFrame && page.mainFrame() !== frame) || (typeof frame.isDetached === 'function' && frame.isDetached())) pageChanged('field_frame');
      const state = await handle.evaluate(element => element.ownerDocument === document && element.isConnected);
      if (state !== true) {
        // One replacement only, and only after a complete private capture.
        // The selector cannot redirect release: both projections and the full
        // target/form fingerprint must remain byte-for-byte identical.
        if (!activeReview || reacquisitions++ >= 1) pageChanged('field_replaced');
        const replacement = typeof reacquire === 'function' ? await reacquire() : await (async () => {
          // Element-only callers (autofill and dispatch) retain no selector.
          // Search a bounded set by the exact captured private fingerprint.
          const candidates = await frame.locator('input').elementHandles();
          const matches = [];
          if (candidates.length <= 64) for (const candidate of candidates) {
            try {
              const next = await captureReviewProjection(page, candidate, { redactValues: activeReview.redactValues, includeTarget: true, includePaymentField: activeReview.includePaymentField, includeText: activeReview.expectedPageText !== null, beforeRelease: activeReview.beforeRedactionsRelease });
              if ((activeReview.expectedPageText === null || next.pageText === activeReview.expectedPageText) && next.fingerprint === activeReview.fingerprint) matches.push(candidate);
            } catch (error) { if (error?.code === 'broker_site_locked') throw error; /* A nonmatching/hidden candidate is not a destination. */ }
          }
          const chosen = matches.length === 1 ? matches[0] : null;
          await Promise.allSettled(candidates.filter(candidate => candidate !== chosen).map(candidate => candidate.dispose()));
          return chosen;
        })();
        if (!replacement) pageChanged('field_reacquire_none');
        try {
          if (await replacement.ownerFrame() !== frame) pageChanged('field_reacquire_frame');
          const next = await captureReviewProjection(page, replacement, { redactValues: activeReview.redactValues, includeTarget: true, includePaymentField: activeReview.includePaymentField, includeText: activeReview.expectedPageText !== null, beforeRelease: activeReview.beforeRedactionsRelease });
          if ((activeReview.expectedPageText !== null && next.pageText !== activeReview.expectedPageText) || next.fingerprint !== activeReview.fingerprint) reviewChanged();
        } catch (error) { await replacement.dispose().catch(() => {}); throw error; }
        const previous = handle; handle = replacement;
        await previous.dispose().catch(() => {});
      }
    } catch (error) {
      if (error instanceof ApcBrokerBrowserPortError || error?.code === 'broker_site_locked') throw error;
      failureAfterElementOperation(page);
    }
    if (!requireWritable) return;
    let result;
    beforeRelease?.();
    try { result = await evaluateComposed(handle, targetState, { operation: 'preflight_write', value, choice }, true); } catch { failureAfterElementOperation(page); }
    if (result?.state === 'changed') pageChanged('field_document');
    if (choiceRefused(result)) refuseChoice(result);
    if (result?.state !== 'writable') fail('target_not_writable', 'private broker target is not writable');
  };

  // COPYSTAGE01015: how the last copy-button read captured ({ captured: 'event' | 'clipboard', cleared? }); never a value.
  let captureFacts = null;
  const read = async options => {
    const mode = readModeOf(options);
    await requireTarget();
    if (mode === 'copy-button') {
      // COPYSTAGE01015 (0.10.15 item 4 part 2; PRIVATE-COPY-DESIGN.md sections 10 and 10a; the routing seat's rulings of
      // 7 Dec 2026). THE CLIPBOARD STAGE, in its one narrow form: a browser with no window, the pinned page the only
      // page open in it, the button in the page's own document, no frame of another origin allowed to write the
      // clipboard. BEFORE the click: another page open, or such a frame, is refused and nothing is clicked; then the
      // engine's own page (the kernel's, `clipboard`) reads what is on the browser's clipboard as a digest. The one
      // click and the event stage are as 0.10.14. Where the event stage has the value, that is the capture. Where it saw
      // no event, or one the page stopped, the engine's page reads once more: a clipboard that CHANGED with the click
      // holds what this page wrote, and that is the value; one that did not is refused. In both cases what the click
      // left on the browser's clipboard is emptied ONLY where it holds, at that moment, exactly the captured value
      // (fact row F5: a value left there could be pasted onto another site; the ruling: never a clipboard that holds
      // anything else). A capture that fails after the click empties nothing. With a window, or where the reader could
      // not be opened, this is 0.10.14's copy-button exactly; a button in a frame is too, save that another page open
      // refuses it before the click. What was on the clipboard before the click never leaves the engine's page.
      captureFacts = null;
      let stage = null, before = null;
      // (Round 2 of the verify, M2: asked for EVERY copy-button op, a button inside a frame too. Another page open is
      // refused before the click for that one as well; the reader is asked for only where the button is in the page's
      // own document.)
      if (typeof clipboard === 'function') {
        let offer = null;
        try { offer = await clipboard({ reader: frame === page.mainFrame() }); } catch { offer = null; }
        if (offer?.offered === false && offer.reason === 'other_pages_open') otherPagesOpen(offer.pages);
        if (offer?.offered === true) stage = offer;
      }
      try {
        if (stage !== null) {
          let writer;
          try { writer = await clipboardWritingFrameOf(page); } catch { failureAfterElementOperation(page); }
          if (writer !== null) copyFrameMayWrite(writer);
          try { before = await stage.digest(); } catch { await stage.close().catch(() => {}); stage = null; }
        }
        return await copyByButton(stage, before);
      } finally { await stage?.close().catch(() => {}); }
    }
    let result;
    try { result = await evaluateComposed(handle, targetState, { operation: mode }); } catch { failureAfterElementOperation(page); }
    if (result?.state === 'changed') pageChanged('field_document');
    return afterRead(result, mode);
  };
  // (COPYSTAGE01015: 0.10.14's copy-button, its one click and its event stage, as they stood; `stage` and `before` are
  // the clipboard stage's, null where it is not offered.)
  const emptied = async (stage, value) => {
    if (stage === null) return undefined;
    try { return await stage.clear(createHash('sha256').update(value, 'utf8').digest('hex')); } catch { return false; }
  };
  // (THE CLEAR, the routing seat's ruling, binding: only where the clipboard still holds exactly what was captured, asked
  // at the moment of clearing. A capture that failed has nothing to clear, and nothing is emptied then.)
  const copyByButton = async (stage, before) => {
    {
      const nonce = `__apcBrokerCopyCapture${Date.now()}${Math.random().toString(16).slice(2)}`;
      let setup;
      // Armed at the click (R6): the listeners go on just before it, never earlier.
      try { setup = await handle.evaluate(startCopyCapture, { nonce, maxChars: MAX_CAPTURE_CHARS }); } catch { failureAfterElementOperation(page); }
      if (setup?.state !== 'ready') copyFailed();
      try {
        // One intentional click only: this path never retries the page action.
        await handle.click({ timeout: 3_000, noWaitAfter: true });
      } catch {
        try { await handle.evaluate(finishCopyCapture, { nonce }); } catch { /* Target drift is normalized below. */ }
        if (typeof page?.isClosed === 'function' && page.isClosed()) pageUnavailable();
        if (currentOrigin(page) !== pinnedOrigin) pageChanged('page_origin');
        copyFailed();
      }
      // A copy the click's own handler raises is done when the click returns; a moment more for one it raises just after.
      await new Promise(resolve => setTimeout(resolve, COPY_SETTLE_MS));
      let capture;
      try { capture = await handle.evaluate(finishCopyCapture, { nonce }); } catch { failureAfterElementOperation(page); }
      if (capture?.state === 'value' && typeof capture.value === 'string') {
        if (Buffer.byteLength(capture.value, 'utf8') > MAX_CAPTURE_CHARS) pageCaptureTooLarge();
        const cleared = await emptied(stage, capture.value);
        captureFacts = { captured: 'event', ...(typeof cleared === 'boolean' ? { cleared } : {}) };
        return capture.value;
      }
      if (capture?.state === 'too_large') pageCaptureTooLarge();
      if (capture?.state === 'ambiguous') copyAmbiguous();
      if (stage === null || before === null || (capture?.state !== 'stopped' && capture?.state !== 'none')) {
        if (capture?.state === 'stopped') copyNotObservable(true);
        if (capture?.state === 'none') copyNotObservable(false);
        copyFailed();
      }
      // The clipboard stage: a write the page makes a moment after the click is waited for (digests only, at most
      // three more looks); then ONE read of the text.
      let changed = false;
      for (let look = 0; look < 4 && !changed; look += 1) {
        if (look > 0) await new Promise(resolve => setTimeout(resolve, COPY_SETTLE_MS));
        try { changed = await stage.digest() !== before; } catch { copyNotObservable(capture.state === 'stopped'); }
      }
      if (!changed) copyUnchanged();
      // The page must still be alone: a page that opened with the click, or a frame that appeared, could be the writer.
      let opened = [], writer = null;
      try { opened = await stage.others(); writer = await clipboardWritingFrameOf(page); } catch { copyNotAlone(); }
      if (opened.length > 0 || stage.openedSince() > 0) copyNotAlone({ pages: opened });
      if (writer !== null) copyNotAlone({ frame: writer });
      let after;
      try { after = await stage.read(); } catch { copyNotObservable(capture.state === 'stopped'); }
      // (and once more after the read: what was read is dropped where a page opened, or such a frame appeared, meanwhile)
      let late = null;
      try { late = stage.openedSince() > 0 ? '' : await clipboardWritingFrameOf(page); } catch { late = ''; }
      if (late !== null) { after = null; copyNotAlone(stage.openedSince() > 0 ? { pages: await stage.others().catch(() => []) } : { frame: late }); }
      if (typeof after?.text !== 'string' || typeof after.digest !== 'string' || after.digest === before || after.text.length === 0) copyUnchanged();
      if (Buffer.byteLength(after.text, 'utf8') > MAX_CAPTURE_CHARS) pageCaptureTooLarge();
      let cleared = false;
      try { cleared = await stage.clear(after.digest); } catch { cleared = false; }
      captureFacts = { captured: 'clipboard', cleared };
      return after.text;
    }
  };
  const afterRead = (result, mode) => {
    if (result?.state === 'unreadable' || result?.state !== 'value' || typeof result.value !== 'string') {
      fail('target_not_readable', 'private broker target is not readable');
    }
    // 0.10.14 item 7 (R2): selection mode with nothing selected inside the element says so, and names the default mode.
    if (mode === 'selection' && result.value === '') fail('selection_empty', 'nothing is selected inside that element; mode field (the default) reads the element itself');
    if (Buffer.byteLength(result.value, 'utf8') > MAX_CAPTURE_CHARS) pageCaptureTooLarge();
    return result.value;
  };

  const captureReview = async options => {
    const redactValues = reviewRedactionsOf(options);
    const beforeRelease = options?.beforeRelease;
    await requireTarget();
    if (ownFormPin === null) ownFormPin = await handle.evaluateHandle(element => ({ element,
      form: ('form' in element ? element.form : element.closest?.('form')) ?? null }));
    const validateOwnForm = async () => {
      if (!await ownFormPin.evaluate(({element, form}) => element.isConnected
        && (('form' in element ? element.form : element.closest?.('form')) ?? null) === form)) reviewChanged();
    };
    const includePaymentField = options?.includePaymentField === true;
    const captured = await captureReviewProjection(page, handle, { redactValues, includeTarget: true, includePaymentField, beforeRelease });
    let reviewerText = null;
    const getPageText = async () => {
      await requireTarget();
      const next = await captureReviewProjection(page, handle, { redactValues, includeTarget: true, includePaymentField, includeText: true, beforeRelease });
      if (next.fingerprint !== captured.fingerprint) reviewChanged();
      reviewerText = next.pageText; return reviewerText;
    };
    const validate = async ({ reviewText = false } = {}) => {
      await requireTarget();
      await validateOwnForm();
      const current = await captureReviewProjection(page, handle, { redactValues, includeTarget: true, includePaymentField, includeText: reviewText, beforeRelease });
      if ((reviewText && (reviewerText === null || current.pageText !== reviewerText)) || current.fingerprint !== captured.fingerprint) reviewChanged();
      if (activeReview) activeReview.expectedPageText = reviewText ? reviewerText : null;
    };
    // Keep this context locally.  write() validates it again immediately
    // before injection, although no browser-side check can make a changing DOM
    // atomic with a later page mutation.
    activeReview = { ...captured, redactValues, includePaymentField, beforeRedactionsRelease: beforeRelease, validate, validateOwnForm, expectedPageText: null };
    return Object.freeze({ pageText: captured.pageText, documentText: captured.documentText,
      documentFingerprint: captured.documentFingerprint,
      ruleEvidence: captured.ruleTarget ? { targets: [{ ...captured.ruleTarget, topOrigin: pinnedOrigin }] } : undefined, getPageText, validate });
  };

  const write = async (value, { beforeWrite, beforeRelease, place = null } = {}) => {
    const supplied = valueOf(value);
    const placed = place === 'start' ? { place: 'start' } : {}; // OFFFILL1112 Part 2(b): a template, at the start of the body
    await requireTarget();
    await activeReview?.validateOwnForm();
    // LINKTRAPS R1: before anything is marked as written, the receiving document is still the approved one.
    let originNow = null;
    try { originNow = await handle.evaluate(privateDocumentOriginSource); } catch { originNow = null; }
    if ((originNow === null || typeof originNow === 'string') && originNow !== receivingOrigin) fail('origin_changed', 'the receiving document changed origin; nothing was written');
    const guardSecret = await beforeWrite?.();
    await requireTarget();
    await activeReview?.validateOwnForm();
    if (guardSecret !== false) await trackPrivateBrokerFilledTarget(page, handle);
    await requireTarget();
    // The asynchronous guard and final target checks may outlive a person
    // changing vault policy. Recheck synchronously at the plaintext handoff.
    beforeRelease?.();
    if (activeReview?.redactValues.length) activeReview.beforeRedactionsRelease?.();
    let result;
    try {
      result = activeReview
        ? await evaluateComposed(handle, reviewProjection, {
          maxBytes: MAX_REVIEW_CHARS,
          maxPrivateBytes: MAX_PRIVATE_FINGERPRINT_BYTES,
          redactValues: activeReview.redactValues,
          includeTarget: true, includePaymentField: activeReview.includePaymentField, includeText: activeReview.expectedPageText !== null,
          write: { value: supplied, expectedPageText: activeReview.expectedPageText, expectedFingerprint: activeReview.fingerprint, expectOrigin: receivingOrigin, choice, ...(maskWritten ? { mask: true } : {}), ...placed },
        }, true)
        : await evaluateComposed(handle, targetState, { operation: 'write', value: supplied, expectOrigin: receivingOrigin, choice, ...(maskWritten ? { mask: true } : {}), ...placed }, true);
    } catch { failureAfterElementOperation(page); }
    if (result?.state === 'origin_changed') fail('origin_changed', 'the receiving document changed origin; nothing was written');
    // ATTACK-EDGE-FRAMES-BUILD ruling 7 (R21): the page's own focus handler replaced or moved the box before the setter ran.
    if (result?.state === 'focus_changed') fail('target_moved_on_focus', 'the box was replaced or moved when it was focused; nothing was written');
    if (result?.state === 'changed') pageChanged('field_document');
    if (result?.state === 'review_changed') reviewChanged();
    if (choiceRefused(result)) refuseChoice(result);
    if (result?.state !== 'written') fail('target_not_writable', 'private broker target is not writable');
    activeReview = null;
    writtenAt = Date.now();
    wroteChoice = result.choice === true;
    chosenIndex = wroteChoice && Number.isSafeInteger(result.index) ? result.index : null;
  };

  // CARDSELECT0812 follow-up (DESIGN F2's third place: brokerPrivateFill and brokerFill on a dropdown the page put back):
  // the page's own list, pressed by the driver (src/browser-page-select-list.mjs, every condition: the widget's own cover,
  // main frame, the driver's hit test, a mirroring list). Only after this target's write chose an option at a known place,
  // and never for a value the agent may not read (a masked box, a secret choice): the list would show it in the page's
  // own words. Answers { pressed, chosen }; a chosen press restarts the read-back's settle, so the caller's readBack reads
  // what the page kept.
  let chosenIndex = null;
  const pageList = async ({ beforeRelease } = {}) => {
    const none = { pressed: false, chosen: false };
    if (disposed || !wroteChoice || chosenIndex === null || maskWritten || choice?.secret === true
      || typeof pressSelectFromPageList !== 'function') return none;
    if ((typeof page?.isClosed === 'function' && page.isClosed()) || currentOrigin(page) !== pinnedOrigin) return none;
    if (typeof frame.isDetached === 'function' && frame.isDetached()) return none;
    beforeRelease?.();
    const listed = await pressSelectFromPageList({ page, select: handle, wanted: chosenIndex, until: Date.now() + 4_000 }).catch(() => none);
    if (listed.chosen) writtenAt = Date.now();
    return listed;
  };

  // BROKERLEARN28: what the field holds once the page has had READ_BACK_SETTLE_MS since this target's write (a
  // framework may regroup or reset it after its input handlers ran), one word, never the value. Apart from write(),
  // whose timing autofill's own exact check relies on: a reporting caller asks only after its whole batch is written.
  // A pure read of the same element in the same document: never reacquired, never failing anything; null where there
  // is nothing to say (no write yet, a picker, a page that moved on).
  // CARDSELECT0812 follow-up (DESIGN F2's third place): a dropdown this write chose that the page put back ('lost' or
  // 'different'; brokerPrivateFill's and brokerFill's one read-back) is chosen in the page's own list (pageList below: every
  // condition, never for a value the agent may not read), then read once more: the word is what the page kept.
  const readBack = async (value, options = {}) => {
    const word = await readBackOnce(value, options);
    if (!['lost', 'different'].includes(word) || !wroteChoice) return word;
    const listed = await pageList({ beforeRelease: options.beforeRelease }).catch(() => null);
    return listed?.chosen ? readBackOnce(value, options) : word;
  };
  const readBackOnce = async (value, { beforeRelease, kind = null } = {}) => {
    try {
      if (disposed || writtenAt === null || typeof value !== 'string') return null;
      // (A dropdown this write chose: the longer settle, SELECT_READ_BACK_SETTLE_MS above.)
      const wait = writtenAt + (wroteChoice ? SELECT_READ_BACK_SETTLE_MS : READ_BACK_SETTLE_MS) - Date.now();
      if (wait > 0) await new Promise(resolve => setTimeout(resolve, wait));
      if (disposed || (typeof page?.isClosed === 'function' && page.isClosed()) || currentOrigin(page) !== pinnedOrigin) return null;
      if (typeof frame.isDetached === 'function' && frame.isDetached()) return null;
      beforeRelease?.();
      const reading = evaluateComposed(handle, writtenCheck, { expected: value, leave: true, choice, kind: typeof kind === 'string' ? kind : null }, true).catch(() => null);
      let timer;
      const late = new Promise(resolve => { timer = setTimeout(() => resolve(null), READ_BACK_LIMIT_MS); timer.unref?.(); });
      const check = await Promise.race([reading, late]);
      clearTimeout(timer);
      return WRITE_CHECKS.has(check) ? check : null;
    } catch { return null; }
  };

  const dispose = async () => {
    if (disposed) return;
    disposed = true;
    await admission?.dispose();
    try { await ownFormPin?.dispose(); } catch { /* private form pin */ }
    try { await handle.dispose(); } catch { /* Disposal never exposes a page exception. */ }
  };

  const validate = async options => {
    if (options !== undefined && (options === null || typeof options !== 'object' || Array.isArray(options)
      || Object.keys(options).some(key => !['value', 'beforeRelease'].includes(key)) || (options.value !== undefined && typeof options.value !== 'string')
      || (options.beforeRelease !== undefined && typeof options.beforeRelease !== 'function'))) {
      fail('write_invalid', 'private broker write value is invalid');
    }
    return requireTarget({ requireWritable: true, value: options?.value === undefined ? null : valueOf(options.value), beforeRelease: options?.beforeRelease });
  };

  // LINKTRAPS: this target's form cannot be sent from this document after a fill (the agent's eval ran here first and the
  // form sends by script). Asked before a secret is typed; nothing is written.
  const agentEvalTaint = async () => { await requireTarget(); return agentEvalTaintsTarget(page, handle); };
  // LINKTRAPS trap 4: whether this target sits in a frame (its review describes the frame's document, not the page's).
  // SELECTFILL01431 (ruling 9): the shape a ONE-BOX expiry asks for (MM/YY, MMYY, MM/YYYY, MMYYYY), by the broker's one box
  // reader (inspectCandidate: the box's own words and length, never a value); null where the box is not a one-box expiry.
  const expiryPattern = async () => {
    if (disposed) return null;
    try {
      const { inspectCandidate } = await import('./apc-broker-autofill-port.mjs');
      const meta = await handle.evaluate(inspectCandidate);
      return meta?.state === 'ok' && meta.field === 'cc-exp' && typeof meta.expiry === 'string' ? meta.expiry : null;
    } catch { return null; }
  };
  // SELECTFILL01431 (the attack's F3): whether the pinned box is a dropdown (a native select, or a combobox with a list of
  // its own): a caller releases a state's country beside it only then. Never a value.
  const isDropdown = async () => {
    if (disposed) return false;
    try { return await handle.evaluate(element => element.localName === 'select' || element.getAttribute('role') === 'combobox') === true; } catch { return false; }
  };
  // FRICTION23 (the routing seat's ruling 1, 5 Dec 2026): the ONE part of an address the pinned box asks for, by the
  // broker's one box reader (its autofill name: postal-code, address-level2 ...), and whether the box takes lines; null
  // for a box the reader gives no meaning. Never a value.
  const addressPart = async () => {
    if (disposed) return null;
    try {
      const { inspectCandidate } = await import('./apc-broker-autofill-port.mjs');
      const meta = await handle.evaluate(inspectCandidate);
      if (meta?.state !== 'ok' || typeof meta.field !== 'string') return null;
      return { token: meta.field, lines: await handle.evaluate(element => element.localName === 'textarea') === true };
    } catch { return null; }
  };
  return Object.freeze({ origin: pinnedOrigin, validate, captureReview, read, captureFacts: () => captureFacts, write, readBack, pageList, chooseBy, maskBox, expiryPattern, isDropdown, addressPart, wroteChoice: () => wroteChoice, agentEvalTaint, inFrame: Boolean(admission),
    // LINKTRAPS EF1 (ruling F1): the origin of the document that receives the keystrokes (null: the page itself).
    frameOrigin: admission ? receivingOrigin : null, frameChain: admission ? Object.freeze([...admission.ancestors, receivingOrigin]) : null, dispose });
}

// The effective destination of every form in the document: action (origin and
// path, never the query), method and target, for the form itself and for each
// of its submit buttons. Serialized for page evaluation: no module closures.
const documentFormFactsSource = () => {
  // Read through the native prototype so named children cannot replace a
  // reflector or a DOM method. Bind methods to the real form, preserving identity.
  const formProperty = (form, key) => {
    const value = globalThis.HTMLFormElement && form
      ? Reflect.get(HTMLFormElement.prototype, key, form) : form?.[key];
    return typeof value === 'function' ? value.bind(form) : value;
  };
  const deepQuery = __APC_DEEP_QUERY__;
  const state = (form, submitter = null) => {
    const has = name => submitter?.hasAttribute(name) === true;
    let action = null;
    try {
      const url = new URL((has('formaction') ? submitter.formAction : formProperty(form, 'action')) || (formProperty(form, 'ownerDocument') ?? document).location.href);
      action = `${url.origin}${url.pathname}`;
    } catch { /* an unparseable action stays null, which is itself a fact */ }
    return { action, method: String((has('formmethod') ? submitter.formMethod : formProperty(form, 'method')) || 'get').toLowerCase(),
      target: (has('formtarget') ? submitter.formTarget : formProperty(form, 'hasAttribute')('target') ? formProperty(form, 'target')
        : (formProperty(form, 'ownerDocument') ?? document).querySelector('base[target]')?.getAttribute('target')) ?? '' };
  };
  const isSubmitter = element => (element.localName === 'button' && element.type === 'submit')
    || (element.localName === 'input' && ['submit', 'image'].includes(String(element.type).toLowerCase()));
  const controls = Array.from(deepQuery(document, 'button,input'));
  const allForms = deepQuery(document, 'form');
  const forms = allForms.slice(0, 33).map(form => ({ ...state(form),
    submitters: controls.filter(element => element.form === form && isSubmitter(element)).slice(0, 33)
      .map(element => state(form, element)) }));
  return JSON.stringify({ count: allForms.length, forms });
};

// A private node snapshot distinguishes an SPA replacement from retargeting a
// form which still contains filled controls. It never exports field values.
export function brokerFormTransitionSource(snapshot = null) {
  // Read through the native prototype so named children cannot replace a
  // reflector or a DOM method. Bind methods to the real form, preserving identity.
  const formProperty = (form, key) => {
    const value = globalThis.HTMLFormElement && form
      ? Reflect.get(HTMLFormElement.prototype, key, form) : form?.[key];
    return typeof value === 'function' ? value.bind(form) : value;
  };
  const deepQuery = __APC_DEEP_QUERY__;
  const rows = deepQuery(document, 'form').slice(0, 33).map(form => {
    const route = submitter => {
      const has = name => submitter?.hasAttribute(name) === true;
      const url = new URL((has('formaction') ? submitter.formAction : formProperty(form, 'action')) || formProperty(form, 'ownerDocument').location.href);
      return { action: url.href, origin: url.origin,
        method: (has('formmethod') ? submitter.formMethod : formProperty(form, 'method')) || 'get',
        target: (has('formtarget') ? submitter.formTarget : formProperty(form, 'hasAttribute')('target') ? formProperty(form, 'target')
          : formProperty(form, 'ownerDocument').querySelector('base[target]')?.getAttribute('target')) ?? '' };
    };
    const controls = Array.from(formProperty(form, 'elements'));
    const routes = [route(null), ...controls.filter(element => (element.localName === 'button' && element.type === 'submit')
      || (element.localName === 'input' && ['submit', 'image'].includes(element.type))).map(route)];
    return { form, controls: controls.filter(element => element.localName === 'textarea'
      || (element.localName === 'input' && ['text', 'email', 'tel', 'number', 'password'].includes(element.type))),
      signature: JSON.stringify(routes), origins: routes.map(row => row.origin) };
  });
  if (snapshot === null) return { origin: location.origin, rows,
    // Keep node identities private. Route strings alone cannot detect moving
    // (or swapping) retained credential controls between existing forms.
    ownership: deepQuery(document, 'input,textarea').filter(control => control.localName === 'textarea'
      || ['text', 'email', 'tel', 'number', 'password'].includes(control.type))
      .map(control => ({ control, form: control.form ?? null })) };
  if (snapshot.origin !== location.origin || rows.length > 32 || !snapshot.rows.length) return false;
  let transitions = 0;
  for (const previous of snapshot.rows) {
    const current = rows.find(row => row.form === previous.form);
    if (current?.signature === previous.signature) continue;
    // Reusing the form node is a valid framework stage too, provided every
    // old value-bearing control is gone. Keeping its submit button is fine.
    if (!previous.controls.length || previous.controls.some(control => control.isConnected)) return false;
    transitions++;
  }
  if (!transitions) return false;
  // Replacement-stage relaxation is confined to this exact page origin.
  return rows.length > 0 && rows.every(row => row.origins.every(origin => origin === snapshot.origin));
}
const documentTransition = composePicker(brokerFormTransitionSource);

const documentFormFacts = composePicker(documentFormFactsSource);

/**
 * Pin the current private broker document without exposing an element or a
 * selector.  Dispatch code uses this to prove that a just-observed document
 * is still the document which will receive a secret transfer.
 */
export async function pinPrivateBrokerDocument(page, { frame: selectedFrame } = {}) {
  if (!page || typeof page.mainFrame !== 'function' || typeof page.url !== 'function') {
    fail('page_unavailable', 'private broker page is unavailable');
  }
  const origin = canonicalPrivateOrigin(currentOrigin(page));
  let frame;
  let handles;
  try {
    frame = selectedFrame ?? page.mainFrame();
    if (!frame || typeof frame.locator !== 'function' || (typeof frame.isDetached === 'function' && frame.isDetached())) {
      pageException();
    }
    handles = await frame.locator(':root').elementHandles();
  } catch (error) {
    if (error instanceof ApcBrokerBrowserPortError) throw error;
    pageException();
  }
  if (!Array.isArray(handles) || handles.length !== 1) {
    await Promise.allSettled((handles ?? []).map(handle => handle?.dispose?.()));
    fail('target_not_unique', 'private broker document is not unique');
  }
  const [handle] = handles;
  let disposed = false;
  let transitionSnapshot = null;
  const validate = async () => {
    if (disposed) fail('disposed', 'private broker document is disposed');
    if (currentOrigin(page) !== origin) pageChanged('document_page_origin');
    try {
      if ((!selectedFrame && page.mainFrame() !== frame) || (typeof frame.isDetached === 'function' && frame.isDetached())) pageChanged('document_frame');
      const current = await handle.evaluate(element => element === document.documentElement
        && element.ownerDocument === document && element.isConnected);
      if (current !== true) pageChanged('document_root');
    } catch (error) {
      if (error instanceof ApcBrokerBrowserPortError) throw error;
      failureAfterElementOperation(page, 'document_operation');
    }
  };
  const dispose = async () => {
    if (disposed) return;
    disposed = true;
    try { await transitionSnapshot?.dispose(); } catch { /* private snapshot disposal */ }
    try { await handle.dispose(); } catch { /* Disposal never exposes a page exception. */ }
  };
  const captureReview = async options => {
    const redactValues = reviewRedactionsOf(options);
    const beforeRelease = options?.beforeRelease;
    await validate();
    const captured = await captureReviewProjection(page, handle, { redactValues, includeTarget: false, beforeRelease });
    let reviewerText = null;
    const getPageText = async () => {
      await validate();
      const next = await captureReviewProjection(page, handle, { redactValues, includeTarget: false, includeText: true, beforeRelease });
      if (next.fingerprint !== captured.fingerprint) reviewChanged();
      reviewerText = next.pageText; return reviewerText;
    };
    const reviewValidate = async ({ reviewText = false } = {}) => {
      await validate();
      const current = await captureReviewProjection(page, handle, { redactValues, includeTarget: false, includeText: reviewText, beforeRelease });
      if ((reviewText && (reviewerText === null || current.pageText !== reviewerText)) || current.fingerprint !== captured.fingerprint) reviewChanged();
    };
    return Object.freeze({ pageText: captured.pageText, documentText: captured.documentText,
      documentFingerprint: captured.documentFingerprint, getPageText, validate: reviewValidate });
  };
  // A canonical string of every form's effective action, method and target.
  // The owner keeps it after a blind fill and compares it before an op that
  // could send a form; it never leaves the owner.
  const formFacts = async () => {
    await validate();
    let facts;
    try {
      if (transitionSnapshot === null) transitionSnapshot = await frame.evaluateHandle(documentTransition);
      const ownershipUnchanged = await transitionSnapshot.evaluate(snapshot => snapshot.ownership.every(
        ({ control, form }) => !control.isConnected || (control.form ?? null) === form));
      if (!ownershipUnchanged) pageChanged('document_ownership');
      facts = await handle.evaluate(documentFormFacts);
    } catch (error) {
      if (error instanceof ApcBrokerBrowserPortError) throw error;
      failureAfterElementOperation(page, 'document_operation');
    }
    if (typeof facts !== 'string' || Buffer.byteLength(facts, 'utf8') > MAX_PRIVATE_FINGERPRINT_BYTES) reviewUnavailable();
    return facts;
  };
  const validateTransition = async () => {
    await validate();
    if (transitionSnapshot === null) return false;
    try { return await transitionSnapshot.evaluate(documentTransition) === true; } catch { return false; }
  };
  const validateFilledRoutes = async () => (await filledTargetState(page))?.valid;
  // LINKTRAPS: why the filled routes are refused: 'agent_eval_before_fill' when only the agent's eval before the fill
  // (on a form that sends by script) refuses them; else 'form_changed'.
  const filledRoutesCause = async () => ((await filledTargetState(page))?.agentEval === true ? 'agent_eval_before_fill' : 'form_changed');
  const hasConnectedFilledFields = async () => (await filledTargetState(page))?.connected;
  const markAgentEval = async () => {
    await validate();
    return rememberAgentEvaluatedDocument(page, frame);
  };
  const validateEmbeddedRoutes = () => embeddedRouteGuards.validate(page);
  const clearEmbeddedRoutes = async () => { await embeddedRouteGuards.clear(page); await clearFilledTargets(page); };
  return Object.freeze({ origin, validate, captureReview, formFacts, validateTransition, validateFilledRoutes, filledRoutesCause, hasConnectedFilledFields, markAgentEval, validateEmbeddedRoutes, clearEmbeddedRoutes, dispose });
}

export const APC_BROKER_BROWSER_PORT_MAX_CAPTURE_CHARS = MAX_CAPTURE_CHARS;
export const APC_BROKER_BROWSER_PORT_MAX_REVIEW_CHARS = MAX_REVIEW_CHARS;
