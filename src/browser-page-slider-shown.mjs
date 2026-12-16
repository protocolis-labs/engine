import { pageFunctionOfText } from './page-function-text.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';

// Shared by both slider readers, serialized with the page's secret contract.
// Value text is subject to the same credential masking as a rendered display.
export function sliderShownText(element, value, secret, valueText = false) {
  const norm = s => `${s ?? ''}`.replace(/\s+/gu, ' ').trim();
  let at = element, depth = 0;
  for (; at && depth < 32; depth += 1) {
    try { if (secret.explicit(at) || secret.classify(at)?.wholeValue) return '[masked]'; } catch { return '[masked]'; }
    at = at.assignedSlot ?? at.parentElement ?? at.parentNode?.host ?? at.host ?? null;
  }
  if (at) return '[masked]';
  const masked = norm(secret.redactLabelled(norm(value)));
  if (masked.length > 400) return '[unread]';
  if (!valueText || !masked) return masked;
  // Attribute values do not occur in the rendered widget text. Check the
  // preceding label of the thumb and its wrapper with the same contract too.
  // A short password is private even when it has no credential-shaped run.
  // The label is the text NEAREST before the widget: it is read nearest-first.
  // Only visible characters count: whitespace is collapsed, and invisible marks,
  // format, control and default-ignorable characters and blank fillers are dropped, so padding
  // cannot push a label out of reach. Once the nearest 400 visible characters
  // are read, they decide (text farther up the page is not the widget's label,
  // so an ordinary page never masks an amount: INTEG29 fix 4b). Only the nearest
  // 4000 nodes can be visited, so nothing farther is queued; a walk that visits
  // them all without reading 400 visible characters has not read the label: it
  // masks.
  for (let context = element, depth = 0; context && depth < 2; context = context.parentElement, depth += 1) {
    const siblings = [...(context.parentNode?.childNodes ?? [])], index = siblings.indexOf(context);
    // Document order on the stack, so pop() takes the nearest node first.
    const stack = index > 0 ? siblings.slice(Math.max(0, index - 4000), index) : [], parts = [];
    // Nodes left unread (outside the window, or trimmed from the queue) make a short read unfinished.
    let visits = 0, chars = 0, unread = index > 4000;
    while (stack.length && chars < 400) {
      if (++visits > 4000) return '[masked]';
      const current = stack.pop();
      if (current.nodeType === 3) {
        const text = norm(`${current.textContent ?? ''}`.replace(/\p{Cc}/gu, ' ')
          .replace(/[\p{Cf}\p{Mn}\p{Me}\p{Default_Ignorable_Code_Point}\u115F\u1160\u3164\uFFA0\u2800]/gu, ''));
        if (!text) continue;
        // Counted and clipped in characters (code points), not UTF-16 units.
        const points = [...text];
        parts.unshift(points.length > 400 - chars ? points.slice(points.length - (400 - chars)).join('') : text);
        chars += points.length;
        continue;
      }
      if (current.hidden || current.getAttribute?.('aria-hidden') === 'true'
        || /^(SCRIPT|STYLE|TEMPLATE|NOSCRIPT|INPUT|TEXTAREA|SELECT)$/u.test(current.tagName ?? '')) continue;
      const style = globalThis.getComputedStyle?.(current);
      if (style && (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse' || Number(style.opacity) === 0)) continue;
      // Children in document order, so the last child (nearest the widget) is read first;
      // queued nodes beyond the remaining visits (the farthest) could never be read.
      for (const child of current.childNodes ?? []) stack.push(child);
      if (stack.length > 4000 - visits) { stack.splice(0, stack.length - (4000 - visits)); unread = true; }
    }
    // Exhausting the visit budget masks even when nothing is left queued (exactly 4000 visits).
    if (visits >= 4000 || (chars < 400 && (unread || stack.length))) return '[masked]';
    if (secret.labelKind(norm(parts.join(' ')), { shown: masked })) return '[masked]';
  }
  // Preserve amounts such as US$1,234,567 while masking credential-shaped runs.
  const amountRun = /^(?:\p{L}{0,3}[$€£¥₹₩₽])?[+-]?(?:\d[\d,]*(?:\.\d+)?|\.\d+)(?:\p{L}{1,3}|%)?\+?$/u;
  return masked.split(' ').some(run => secret.credentialShaped(run) && !amountRun.test(run)) ? '[masked]' : masked;
}

// This function is serialized into the isolated world. Snapshots contain only
// masked text and opaque per-node identities, never page nodes or page ids.
function sliderShownInPageSource(node, before = null) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const shownText = __APC_SLIDER_SHOWN_TEXT__;
  const norm = s => `${s ?? ''}`.replace(/\s+/gu, ' ').trim();
  // Slotted text inherits the slot's privacy; shadow text inherits its host's.
  // An unfinished walk is not evidence that the provenance is public.
  const parent = at => at?.assignedSlot ?? at?.parentElement ?? at?.parentNode?.host ?? at?.host ?? null;
  const safe = (element, value) => shownText(element, value, secret);
  const visible = el => {
    for (let at = el, n = 0; at && n < 32; at = parent(at), n++) {
      if (at.hidden || at.getAttribute?.('aria-hidden') === 'true') return false;
      const style = globalThis.getComputedStyle?.(at);
      if (style && (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse' || Number(style.opacity) === 0)) return false;
    }
    return true;
  };
  const rendered = element => {
    const parts = []; let visits = 0;
    const walk = at => {
      if (++visits > 400 || !visible(at) || /^(SCRIPT|STYLE|TEMPLATE)$/u.test(at.tagName ?? '')) return;
      for (const child of at.childNodes ?? []) {
        if (child.nodeType === 3) parts.push(safe(at, child.textContent));
        else if (child.nodeType === 1) walk(child);
        if (visits > 400) break;
      }
    };
    walk(element); return visits > 400 ? '[unread]' : safe(element, parts.join(' '));
  };
  // A credential-shaped run is masked unless it is one amount ("US$1,234,567").
  const amountRun = /^(?:\p{L}{0,3}[$€£¥₹₩₽])?[+-]?(?:\d[\d,]*(?:\.\d+)?|\.\d+)(?:\p{L}{1,3}|%)?\+?$/u;
  const credential = raw => norm(raw).split(' ').some(run => secret.credentialShaped(run) && !amountRun.test(run));
  // A label one or two levels above an output still names what it shows.
  const inContext = (el, raw) => { const text = norm(raw); for (let at = el.parentElement, depth = 0; at && depth < 2; at = at.parentElement, depth++) if (!rendered(at).includes(text)) return false; return true; };
  const exposed = (from, el, raw) => from === 'valuetext' ? shownText(el, raw, secret, true)
    : credential(raw) || from === 'output' && !inContext(el, raw) ? '[masked]' : safe(el, raw);
  const root = node.getRootNode?.() ?? node.ownerDocument ?? globalThis.document ?? null;
  const byId = id => root?.getElementById?.(id) ?? null;
  const ids = name => norm(node.getAttribute?.(name)).split(/\s+/u).filter(Boolean).slice(0, 3).map(byId).filter(Boolean);
  // Discovery order can change between reads. Proof follows the same DOM node,
  // never the output/label that happens to occupy its old array index.
  const identities = globalThis.__apcSliderShownIdentities ??= { nodes: new WeakMap(), next: 0 };
  const nodeKey = element => {
    if (!identities.nodes.has(element)) identities.nodes.set(element, `node:${++identities.next}`);
    return identities.nodes.get(element);
  };
  const inOriginalRoot = element => (!node.getRootNode || node.getRootNode() === root)
    && (!element.getRootNode || element.getRootNode() === root);
  const sources = [], linked = [];
  const add = (from, element, text, valid = () => true) => {
    const key = element ? nodeKey(element) : '';
    if (!element || !visible(element)) return;
    const value = exposed(from, element, text);
    if (value && (/\d/u.test(norm(text)) || value.includes('[masked]') || value === '[unread]')) {
      sources.push({ from, text: value, key });
      linked.push({ from, element, key, valid });
    }
  };
  add('valuetext', node, node.getAttribute?.('aria-valuetext'));
  // Markup links are root-local; unrelated early page nodes must not hide a
  // later output[for]. The diagnostic container alone has a traversal cap.
  const labels = ids('aria-labelledby');
  if (node.labels) labels.push(...node.labels);
  if (node.id && root) {
    for (const at of root.querySelectorAll?.('output') ?? []) {
      // An output for several controls is a calculation, not this thumb's display.
      const onlyThisThumb = () => Boolean(node.id) && inOriginalRoot(at) && norm(at.getAttribute('for')) === node.id;
      if (onlyThisThumb()) add('output', at, rendered(at), onlyThisThumb);
    }
    if (!node.labels) for (const at of root.querySelectorAll?.('label') ?? []) {
      if (at.getAttribute('for') === node.id) labels.push(at);
    }
  }
  ids('aria-describedby').forEach(el => add('describedby', el, rendered(el),
    () => inOriginalRoot(el) && ids('aria-describedby').includes(el)));
  [...new Set(labels)].forEach(el => add('label', el, rendered(el), () => inOriginalRoot(el)
    && (ids('aria-labelledby').includes(el) || (node.labels ? [...node.labels].includes(el)
      : Boolean(node.id) && el.getAttribute?.('for') === node.id))));
  const selector = 'input[type="range"], [role~="slider"]';
  const inspect = ancestor => {
    const stack = [ancestor], found = []; let visits = 0, chars = 0;
    while (stack.length) {
      if (++visits > 400) return null;
      const at = stack.pop();
      if (at.nodeType === 3) { chars += `${at.textContent ?? ''}`.length; if (chars > 400) return null; }
      else if (at.nodeType === 1) {
        if (at === node || at.matches?.(selector)) { found.push(at); if (found.length > 3) return null; }
      }
      const children = at.childNodes ?? [];
      if (stack.length + children.length > 400 - visits) return null;
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
    }
    return found;
  };
  let widget = null, peers = [];
  for (let at = node.parentElement, depth = 0; at && depth < 4; at = at.parentElement, depth++) {
    const found = inspect(at);
    if (!found) break;
    if (found.includes(node)) { if (!widget) widget = at; if (found.length >= 2) { peers = found; break; } if (!peers.length) peers = found; }
  }
  let side = null;
  if (peers.length === 2) side = peers.indexOf(node) === 0 ? 'lower' : 'upper';
  if (!side) {
    const name = norm([node.getAttribute?.('aria-label'), ...labels.map(el => el.textContent)].join(' '));
    if (/\b(min(?:imum)?|lower)\b/iu.test(name)) side = 'lower';
    else if (/\b(max(?:imum)?|upper)\b/iu.test(name)) side = 'upper';
  }
  const container = [];
  if (widget) {
    // Labelled secrets can split their label and value across sibling nodes.
    // Redact the rendered widget once before exposing any individual node.
    const widgetShown = rendered(widget);
    // A label just outside the widget ("<b>Password:</b>" above it) masks too.
    const contextShown = widget.parentElement ? rendered(widget.parentElement) : widgetShown;
    const ancestry = el => { const a = []; for (let p = el; p; p = p.parentElement) a.push(p); return a; };
    const targetPath = ancestry(node);
    const distance = el => { const path = ancestry(el); const i = path.findIndex(p => targetPath.includes(p)); return i < 0 ? 999 : i + targetPath.indexOf(path[i]); };
    let visited = 0;
    const walk = el => {
      if (++visited > 400 || container.length >= 40) return;
      for (const child of el.childNodes ?? []) {
        if (container.length >= 40 || visited > 400) break;
        if (child.nodeType === 3) {
          const raw = norm(child.textContent); const key = nodeKey(child);
          if (raw.length <= 60 && /\d/u.test(raw) && visible(el)) container.push({ key, text: widgetShown.includes(raw) && contextShown.includes(raw) && !credential(raw) ? safe(el, raw) : '[masked]', distance: distance(el) });
        } else if (child.nodeType === 1) walk(child);
      }
    };
    walk(widget);
  }
  const positionOf = () => {
    const position = safe(node, node.tagName === 'INPUT' ? node.value : node.getAttribute?.('aria-valuenow') ?? node.value ?? '');
    return position === '[masked]' ? null : position;
  };
  // Cache only in the isolated world, per retained node. Intermediate reads use
  // the selected nodes and re-mask their current composed ancestry. They neither
  // scan the document nor read a live container clock on every settlement look.
  (globalThis.__apcSliderShown ??= new WeakMap()).set(node, () => {
    const current = [];
    for (const { from, element, key, valid } of linked) {
      if (element.isConnected === false || !valid() || !visible(element)) continue;
      const text = exposed(from, element, from === 'valuetext' ? node.getAttribute?.('aria-valuetext') : rendered(element));
      if (text) current.push({ from, key, text });
    }
    return { sources: current, side, thumbs: peers.length, hasMarkupCandidate: current.length > 0, position: positionOf() };
  });
  return { sources, container, side, thumbs: peers.length, hasMarkupCandidate: sources.length > 0, position: positionOf() };
}
export const sliderShownInPage = composeSecretPageFunction(pageFunctionOfText(`${sliderShownInPageSource.toString()
  .replace('__APC_SLIDER_SHOWN_TEXT__', () => `(${sliderShownText})`)}`));
export const sliderShownPageFunction = sliderShownInPage;

// The small intermediate reader uses the closure installed by the full reader.
// It is self-contained because it is serialized into the isolated world.
export function sliderShownLightInPage(node) {
  return globalThis.__apcSliderShown?.get(node)?.() ?? null;
}

// A denomination is part of an amount. The parser is self-contained so the
// accessible-value reader can serialize precisely the same grammar.
export function parseSliderAmount(text, { side = null, thumbs = 0 } = {}) {
  if (text && typeof text === 'object' && Number.isFinite(text.value) && typeof text.mark === 'string') {
    return { value: text.value, mark: text.mark, open: text.open === true };
  }
  const input = `${text ?? ''}`.normalize('NFKC').replace(/[−‒﹣]/gu, '-');
  if (/\[(?:masked|unread)\]/u.test(input)) return null;
  const numbers = [...input.matchAll(/(?<![\d.,])(?:\d[\d,]*(?:\.\d+)?|\.\d+)(?![\d.,])/gu)];
  if (numbers.length < 1 || numbers.length > 2) return null;
  const symbol = '[$€£¥₹₩₽]';
  // Keep a symbol's touching letters together: C$ is not $, and CN¥ is not JP¥.
  const currency = `(?:[\\p{L}]+${symbol}|USD|CAD|AUD|NZD|TWD|EUR|GBP|JPY|CNY|CHF|SEK|NOK|DKK|INR|KRW|RUB|BRL|MXN|ZAR|HKD|SGD|${symbol})`;
  const unit = '(?:°\\s*[CF]|%|[\\p{L}]+(?:[/·^.-][\\p{L}\\p{N}]+)*)';
  const prefix = new RegExp(`([+-]?)\\s*(${currency})?\\s*([+-]?)\\s*$`, 'iu');
  const suffix = new RegExp(`^\\s*(${currency}|${unit})(?![\\p{L}\\p{N}_/·^])`, 'iu');
  const marks = { '$': 'usd', USD: 'usd', 'US$': 'usd', 'C$': 'cad', 'CA$': 'cad', CAD: 'cad',
    'A$': 'aud', 'AU$': 'aud', AUD: 'aud', 'NT$': 'twd', TWD: 'twd', 'NZ$': 'nzd', NZD: 'nzd',
    'HK$': 'hkd', HKD: 'hkd', 'S$': 'sgd', SGD: 'sgd', 'R$': 'brl', BRL: 'brl', 'MX$': 'mxn', MXN: 'mxn',
    'CN¥': 'cny', CNY: 'cny', 'JP¥': 'jpy', JPY: 'jpy', EUR: '€', GBP: '£',
    CHF: 'chf', SEK: 'sek', NOK: 'nok', DKK: 'dkk', INR: 'inr', KRW: 'krw', RUB: 'rub', ZAR: 'zar' };
  const units = { kilometres: 'km', kilometre: 'km', kilometers: 'km', kilometer: 'km', miles: 'mi', mile: 'mi',
    metres: 'm', metre: 'm', meters: 'm', meter: 'm' };
  const knownUnit = /^(?:°[cf]|%|km|mi|kg|cm|mm|ms|m|g|s|h|lb|lbs|oz|ft|in|hz|khz|mhz|ghz|w|kw|mw|v|mv|a|ma|l|ml)$/iu;
  const normalizeMark = mark => {
    const compact = mark.replace(/\s/gu, '');
    return marks[compact.toUpperCase()] ?? units[compact.toLowerCase()]
      ?? (new RegExp(symbol, 'u').test(compact) ? compact.toLowerCase() : compact);
  };
  const isCurrency = mark => Boolean(mark) && (new RegExp(symbol, 'u').test(mark) || Object.hasOwn(marks, mark.toUpperCase()));
  const parsed = [];
  for (let index = 0; index < numbers.length; index++) {
    const match = numbers[index], token = match[0];
    if (token.includes(',') && !/^[1-9]\d{0,2}(?:,\d{3})+(?:\.\d+)?$/u.test(token)) return null;
    let value = Number(token.replaceAll(',', ''));
    if (!Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER) return null;
    const left = input.slice(index ? numbers[index - 1].index + numbers[index - 1][0].length : 0, match.index);
    const before = prefix.exec(left);
    if (!index && new RegExp(`[-–—]\\s*(?:${currency})?\\s*$`, 'iu').test(left) && !before?.[1] && !before?.[3]) return null;
    let sign = before?.[1] || before?.[3] || '', mark = before?.[2] ?? '';
    if (before?.[1] && before?.[3]) {
      if (!index || before[1] !== '-') return null;
      sign = before[3];
    }
    const end = match.index + token.length;
    const right = input.slice(end, index + 1 < numbers.length ? numbers[index + 1].index : undefined);
    // A currency magnitude is part of its number, never a unit such as metres.
    const magnitude = /^\s*(bn|[kmb])(?![\p{L}\p{N}_])/iu.exec(right);
    const afterMagnitude = magnitude && suffix.exec(right.slice(magnitude[0].length));
    const scales = { k: 1_000, m: 1_000_000, b: 1_000_000_000, bn: 1_000_000_000 };
    const scaled = magnitude && (isCurrency(mark) || isCurrency(afterMagnitude?.[1]));
    // Without a currency an uppercase K/M/B is a unit or a magnitude (6500K is a
    // colour temperature): neither scaled nor read 1:1, so no amount at all.
    if (magnitude && !scaled && /^(?:K|M|B|bn)$/u.test(magnitude[1])) return null;
    const after = scaled ? afterMagnitude : suffix.exec(right);
    if (scaled) value *= scales[magnitude[1].toLowerCase()];
    if (!Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER) return null;
    if (after) {
      if (mark && normalizeMark(mark) !== normalizeMark(after[1])) return null;
      mark ||= after[1];
    }
    // In a two-number range the separator's minus belongs to the range. A
    // second sign after the separator ("-5 – -2") still belongs to the amount.
    if (index && sign === '-') {
      const separators = left.match(/[-–—]/gu) ?? [];
      if (separators.length === 1) sign = '';
    }
    const consumed = (scaled ? magnitude[0].length : 0) + (after?.[0].length ?? 0);
    const remainder = right.slice(consumed);
    const lead = left.slice(0, left.length - (before?.[0].length ?? 0));
    // A bound word is an open end too ("$950 & up", "Over $950", "≥ $950").
    // "Up to" and "From" state the thumb's own bound and stay exact.
    const open = /^\s*(?:\+|&)/u.test(remainder) || /(?:\b(?:over|above|under|below|more\s+than|less\s+than)|[<>≤≥])\s*$/iu.test(lead);
    parsed.push({ value: sign === '-' ? -value : value, mark: normalizeMark(mark), open,
      start: match.index - (before?.[0].length ?? 0), end: end + consumed, left });
  }
  if (parsed.length === 2) {
    const a = parsed[0], b = parsed[1];
    // The full interval between the numeric tokens may contain only marks and
    // one range separator, plus the second amount's own optional sign.
    const between = input.slice(numbers[0].index + numbers[0][0].length, numbers[1].index);
    const range = new RegExp(`^\\s*(?:bn|[kmb])?\\s*(?:${currency}|${unit})?\\s*[-–—]\\s*[+-]?\\s*(?:${currency})?\\s*[+-]?\\s*$`, 'iu');
    if (!range.test(between)) return null;
    if (!a.mark) a.mark = b.mark;
    if (!b.mark) b.mark = a.mark;
    const selected = side === 'lower' || side === 'min' || side === 'first' || (thumbs === 2 && side === 0) ? a
      : side === 'upper' || side === 'max' || side === 'last' || (thumbs === 2 && side === 1) ? b : null;
    return selected ? { value: selected.value, mark: selected.mark, open: selected.open } : null;
  }
  const { value, mark, open } = parsed[0];
  return { value, mark, open };
}

export function shownVerdict({ asked, position, side = null, thumbs = 0, before = null, after = null } = {}) {
  const proven = new Set(before?.provenSources ?? []);
  const empty = extra => ({ tied: false, matches: null, amount: null, denomination: null, positional: false,
    confirmable: false, provenSources: [...proven], ...extra });
  if (!after) { proven.clear(); return empty(); }
  const options = { side: side ?? after.side, thumbs: thumbs || after.thumbs };
  const wanted = parseSliderAmount(asked);
  const previous = new Map((before?.sources ?? []).map(s => [`${s.from}:${s.key ?? ''}`, s]));
  const same = (a, b) => Number.isFinite(a) && Number.isFinite(b) && Math.abs(a - b) <= 1e-9 * Math.max(1, Math.abs(a), Math.abs(b));
  const oldPosition = before?.position === null || before?.position === undefined ? NaN : Number(before.position);
  const newPosition = (position ?? after.position) === null || (position ?? after.position) === undefined ? NaN : Number(position ?? after.position);
  const moved = newPosition - oldPosition;
  const choices = [];
  const present = new Set((after.sources ?? []).map(source => `${source.from}:${source.key ?? ''}`));
  for (const key of proven) if (!present.has(key)) proven.delete(key);
  for (const source of after.sources ?? []) {
    const key = `${source.from}:${source.key ?? ''}`;
    const amount = parseSliderAmount(source.text, options), old = previous.get(key);
    const oldAmount = old && parseSliderAmount(old.text, options);
    // The thumb's own ARIA value text is tied by its semantics. Other markup
    // needs matching amounts changing with this fill's required movement.
    const tracks = amount && oldAmount && amount.mark === oldAmount.mark && Number.isFinite(moved) && moved !== 0
      && source.text !== old.text && (amount.value - oldAmount.value) * moved > 0;
    if ((source.from === 'valuetext' && amount) || tracks) proven.add(key);
    else if (amount && oldAmount && Number.isFinite(moved) && moved !== 0 && (amount.value - oldAmount.value) * moved < 0) proven.delete(key);
    if (!amount) { proven.delete(key); continue; }
    if (!proven.has(key)) continue;
    // Once a source is proven, returning to the starting value keeps its tie.
    // An explicit denomination change revokes that proof rather than converting.
    if (source.from !== 'valuetext' && oldAmount && oldAmount.mark !== amount.mark) { proven.delete(key); continue; }
    // Descriptions also carry live result counts; only matching marked asks
    // distinguish a requested display from an associated changing statistic.
    if ((source.from === 'label' || source.from === 'describedby') && (!wanted?.mark || amount.mark !== wanted.mark)) continue;
    choices.push({ source, amount, oldAmount });
  }
  const priorNodes = new Map((before?.container ?? []).map(s => [s.key, s.text]));
  const changed = (after.container ?? []).filter(s => priorNodes.has(s.key) && priorNodes.get(s.key) !== s.text)
    .sort((a, b) => a.distance - b.distance);
  const diagnostic = changed.length && (changed.length === 1 || changed[0].distance < changed[1].distance) ? changed[0] : null;
  const selected = choices.find(choice => choice.source.from === 'valuetext') ?? choices[0] ?? (diagnostic ? { source: { ...diagnostic, from: 'container' }, amount: parseSliderAmount(diagnostic.text, options) } : null);
  if (!selected) return empty({ candidates: changed });
  const { source, amount, oldAmount } = selected;
  const compatible = wanted && amount && (!wanted.mark || wanted.mark === amount.mark);
  const matches = amount && wanted ? Boolean(compatible && !wanted.open && !amount.open && same(amount.value, wanted.value)) : null;
  const positional = amount && !same(amount.value, newPosition) || oldAmount && !same(oldAmount.value, oldPosition) || false;
  return { tied: true, shownFrom: source.from, sourceKey: `${source.from}:${source.key ?? ''}`, shows: source.text.slice(0, 80),
    amount: amount?.value ?? null, denomination: amount, mark: amount?.mark ?? '', open: amount?.open ?? false,
    matches, positional: Boolean(positional), confirmable: source.from !== 'container',
    provenSources: [...proven], candidates: changed };
}
