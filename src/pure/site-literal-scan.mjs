// Pure source-literal scanner. The adapter supplies the public-suffix parser.
export const NON_TLD_EXTENSIONS = Object.freeze(['js', 'mjs', 'cjs', 'json', 'txt', 'log', 'jsonl', 'yaml', 'toml', 'lock', 'png', 'svg', 'wasm', 'gz', 'tar']);

function decoded(body, quote) {
  // One source escape becomes one value atom. A decoded backslash must never
  // start a second decoding pass, which would change a literal backslash-u.
  return body.replace(/\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|U([0-9a-fA-F]{8})|([0-7]{1,3})|(\r\n|[\n\r\u2028\u2029])|([\s\S]))/gu,
    (match, braced, unicode, hex, wide, octal, continuation, escaped) => {
      if (continuation) return '';
      if (braced !== undefined || unicode !== undefined || hex !== undefined || wide !== undefined) {
        const point = Number.parseInt(braced ?? unicode ?? hex ?? wide, 16);
        return point <= 0x10ffff ? String.fromCodePoint(point) : match;
      }
      if (octal !== undefined) return quote === '/' ? match : String.fromCharCode(Number.parseInt(octal, 8));
      // Raw source is not lexed. Only decode host-obscuring numeric spellings;
      // preserve other source syntax, whitespace and physical line boundaries.
      if (quote === null) return match;
      if (quote === '/') return /[\\'"`./]/u.test(escaped) ? escaped : match;
      return ({ b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', 0: '\0' })[escaped] ?? escaped;
    });
}

const lineTerminator = c => c === '\n' || c === '\r' || c === '\u2028' || c === '\u2029';

function joinedSourceLines(body, startLine = 1, rawRanges = []) {
  // Consume an escape atom once: only an odd trailing backslash continues a
  // physical line. Decoded numeric escapes never create a second splice.
  const out = []; let value = '', line = startLine, firstLine = startLine, rawIndex = 0;
  for (const match of body.matchAll(/\\(?:\r\n|[\s\S])|\r\n|[\n\r\u2028\u2029]|[^\\\n\r\u2028\u2029]+|\\$/gu)) {
    let atom = match[0];
    if (atom[0] === '\\' && lineTerminator(atom[1])) {
      while (rawIndex < rawRanges.length && rawRanges[rawIndex][1] <= match.index) rawIndex++;
      if (!rawRanges[rawIndex] || match.index < rawRanges[rawIndex][0]) { line++; continue; }
      value += '\\'; atom = atom.slice(1);
    }
    if (lineTerminator(atom[0])) { out.push({ line: firstLine, text: value }); value = ''; firstLine = ++line; }
    else value += atom;
  }
  out.push({ line: firstLine, text: value });
  return out;
}

function goRawRanges(source) {
  const ranges = [];
  // Only continuation eligibility needs Go's raw-string boundary. Comments and
  // interpreted quotes cannot open it; every token's text is still scanned.
  for (const match of source.matchAll(/\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`[^`]*`/gu)) {
    if (match[0][0] === '`') ranges.push([match.index, match.index + match[0].length]);
  }
  return ranges;
}

function regexHostVariants(body) {
  // Normalize dot atoms before recognizing choices, including dots inside an
  // alternative. Consume each escape once: a literal backslash cannot expose
  // a second numeric escape. Other atoms retain the existing decoding rules.
  body = body.replace(/\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|U([0-9a-fA-F]{8})|([\s\S]))|\[(?:\.|\\\.)\]/gu,
    (match, braced, unicode, hex, wide, escaped) => {
      if (match[0] === '[' || escaped === '.') return '.';
      const numeric = braced ?? unicode ?? hex ?? wide;
      return numeric !== undefined && Number.parseInt(numeric, 16) === 46 ? '.' : match;
    });
  // Enumerate finite ASCII classes and simple capturing/noncapturing/named literal
  // alternatives anywhere in a host, over labels as well as dotted TLDs.
  // Unsupported constructs stay source text; bound the entire literal to 64.
  let variants = [''], cursor = 0;
  const expand = (start, end, choices) => {
    const next = [], seen = new Set();
    combinations: for (const prefix of variants) for (const choice of choices) {
      const value = prefix + body.slice(cursor, start) + choice;
      if (!seen.has(value)) { seen.add(value); next.push(value); }
      if (next.length === 64) break combinations;
    }
    variants = next; cursor = end;
  };
  for (let at = 0; at < body.length; at++) {
    if (body[at] === '\\') { at++; continue; }
    if (body[at] === '[') {
      let end = at + 1;
      while (end < body.length && body[end] !== ']') { if (body[end] === '\\') end++; end++; }
      const content = body.slice(at + 1, end);
      if (body[end] === ']' && /^[a-z0-9.]+$/iu.test(content)) expand(at, end + 1, new Set(content));
      at = end; continue;
    }
    if (body[at] !== '(') continue;
    const end = body.indexOf(')', at + 1);
    if (end < 0) continue;
    const opener = body.slice(at, end).match(/^\(\?(?::|<[^>]+>)/u)?.[0].length ?? 1;
    const content = body.slice(at + opener, end);
    if (/^[a-z0-9.-]+(?:\|[a-z0-9.-]+)*$/iu.test(content)) {
      expand(at, end + 1, new Set(content.split('|'))); at = end;
    }
  }
  return variants.map(prefix => prefix + body.slice(cursor));
}

/** JavaScript/JSON literal bodies, or complete raw lines for other source. */
export function literalTexts({ path = '', text = '', kind = 'js' } = {}) {
  if (typeof text !== 'string') return [];
  if (kind === 'md' || /\.(?:go|swift|c|h|inc|py|sh|zsh|md)$/i.test(path)) {
    // Non-JavaScript syntax is deliberately not lexed: comments and nested
    // strings are candidates too, with over-counting bounded by the per-file
    // main ratchet. Go discards CR bytes in raw strings; remove them before
    // matching so a physical CR cannot split a runtime host token.
    const source = /\.go$/i.test(path) ? text.replace(/\r/g, '') : text;
    // Markdown's trailing backslash is a hard break; other source joins
    // continuations before numeric escape decoding and host tokenization.
    const lines = kind === 'md' || /\.md$/i.test(path)
      ? source.split(/\r?\n/).map((value, index) => ({ line: index + 1, text: value }))
      : joinedSourceLines(source, 1, /\.go$/i.test(path) ? goRawRanges(source) : []);
    return lines.map(row => ({ ...row, text: decoded(row.text, null) }));
  }
  const out = [], emitted = new Set(), positions = new Map();
  const templates = kind !== 'json' && !/\.(?:go|c|h|inc|swift|py|sh|zsh|bash)$/i.test(path);
  const identifierStart = /^[$_\p{ID_Start}]$/u, identifierPart = /^[$\u200c\u200d\p{ID_Continue}]$/u;
  const identifierAtom = at => {
    if (text[at] !== '\\') {
      const point = String.fromCodePoint(text.codePointAt(at));
      return { point, length: point.length };
    }
    // An escaped code point is one atom, including its braces. Splitting it
    // would make the following division slash look like a regex opener.
    if (text[at + 1] !== 'u') return null;
    let end = at + 2, value = 0;
    const braced = text[end] === '{';
    if (braced) end++;
    const digits = end;
    while (end < text.length && /[0-9a-fA-F]/.test(text[end]) && (braced || end - digits < 4)) {
      value = value * 16 + Number.parseInt(text[end++], 16);
    }
    if (braced ? end === digits || text[end++] !== '}' : end - digits !== 4) return null;
    return value <= 0x10ffff ? { point: String.fromCodePoint(value), length: end - at } : null;
  };
  let i = 0, line = 1;
  const take = () => {
    const next = text[i++];
    if (!lineTerminator(next)) return next;
    line++;
    if (next === '\r' && text[i] === '\n') { i++; return '\r\n'; }
    return next;
  };
  const emit = (body, quote, startLine, raw = false, span = '') => {
    if (emitted.has(span)) return;
    emitted.add(span);
    const append = row => { positions.set(row, Number.parseInt(span, 10)); out.push(row); };
    if (raw) {
      for (const [offset, part] of body.split('\n').entries()) append({ line: startLine + offset, text: part });
      return;
    }
    for (const variant of quote === '/' ? regexHostVariants(body) : [body]) {
      for (const row of joinedSourceLines(variant, startLine)) append({ ...row, text: decoded(row.text, quote) });
    }
  };
  const quoted = (quote, regex = false) => {
    const start = i, startLine = line, raw = quote === '`' && /\.go$/i.test(path);
    let body = '', closed = false, inClass = false;
    i++;
    while (i < text.length) {
      // Raw physical newlines cannot belong to a quoted JS string or regex.
      // String backslash continuations are consumed below; regexes forbid them.
      if (quote !== '`' && lineTerminator(text[i])) return false;
      const next = take();
      if (regex && next === '\\' && lineTerminator(text[i])) return false;
      if (!raw && next === '\\' && i < text.length) { body += next + take(); continue; }
      if (regex && next === '[') inClass = true;
      if (regex && next === ']') inClass = false;
      if (next === quote && !inClass) { closed = true; break; }
      body += next;
    }
    if (!closed) return false;
    let at = i; while (at < text.length && /\s/.test(text[at])) at++;
    // JSON object keys are metadata, not string values.
    if (kind !== 'json' || text[at] !== ':') emit(body, quote, startLine, raw, `${start}:${i}:${quote}`);
    if (regex) while (i < text.length && /[A-Za-z]/.test(text[i])) i++;
    return true;
  };
  const context = (interpolation = false) => ({ mode: 'code', interpolation, operand: false,
    depth: 0, newline: false, identifier: false, statementEnd: false });
  const copyStack = stack => stack.map(frame => ({ ...frame }));
  const pending = [{ i: 0, line: 1, stack: [context()] }], visited = new Set();
  // Keep both lexical continuations at an ambiguous slash. Probing a regex
  // body alone is insufficient: its quotes can hide later division-view
  // strings, and vice versa. Equivalent states rejoin; literal spans emit once.
  while (pending.length) {
    const branch = pending.pop(); i = branch.i; line = branch.line;
    const stack = branch.stack;
    while (i < text.length && stack.length) {
      const stateKey = `${i}:${JSON.stringify(stack)}`;
      if (visited.has(stateKey)) break;
      visited.add(stateKey);
      const frame = stack.at(-1), c = text[i];
      if (frame.mode === 'template') {
        const start = i, startLine = line; let body = '';
        while (i < text.length) {
          const next = take();
          if (next === '\\' && i < text.length) { body += next + take(); continue; }
          if (next === '`') { stack.pop(); break; }
          if (next === '$' && text[i] === '{') { i++; stack.push(context(true)); break; }
          body += next;
        }
        if (body) emit(body, '`', startLine, false, `${start}:${i}:template`);
        continue;
      }
      if (lineTerminator(c)) { take(); frame.newline = true; continue; }
      if (/\s/.test(c)) { i++; continue; }
      if (kind !== 'json' && ((c === '#' && (/\.(?:py|sh|zsh|bash)$/i.test(path) || i === 0 && text[i + 1] === '!')) || (c === '/' && text[i + 1] === '/'))) {
        while (i < text.length && !lineTerminator(text[i])) i++;
        continue;
      }
      if (kind !== 'json' && c === '/' && text[i + 1] === '*') {
        i += 2;
        while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
          if (lineTerminator(text[i])) frame.newline = true;
          take();
        }
        i += 2; continue;
      }
      const ambiguous = frame.newline || frame.identifier || frame.statementEnd;
      frame.newline = frame.identifier = frame.statementEnd = false;
      if (templates && c === '`') {
        i++; frame.operand = true; stack.push({ mode: 'template' }); continue;
      }
      const regex = kind !== 'json' && c === '/' && (!frame.operand || ambiguous);
      if (regex && ambiguous) {
        const start = i, startLine = line;
        if (quoted('/', true)) {
          const alternative = copyStack(stack), tail = alternative.at(-1);
          tail.operand = true;
          pending.push({ i, line, stack: alternative });
        }
        // Continue the division interpretation at the original source byte.
        i = start; line = startLine;
        frame.operand = false; i++; continue;
      }
      if (c === '"' || (kind !== 'json' && (c === "'" || c === '`')) || regex) {
        quoted(c, regex); frame.operand = true; continue;
      }
      const atom = identifierAtom(i);
      if (atom && identifierStart.test(atom.point)) {
        i += atom.length;
        while (i < text.length) { const tail = identifierAtom(i); if (!tail || !identifierPart.test(tail.point)) break; i += tail.length; }
        // A word may be a keyword, contextual keyword, property or name. No
        // keyword table can select its following slash's lexical goal: keep
        // both continuations uniformly, including Unicode-escaped words.
        frame.identifier = frame.operand = true;
        continue;
      }
      if (/[0-9]/.test(c)) { i++; while (i < text.length && /[A-Za-z0-9_.]/.test(text[i])) i++; frame.operand = true; continue; }
      // A postfix token remains an operand; a prefix token does not create one.
      if ((c === '+' || c === '-') && text[i + 1] === c) { i += 2; continue; }
      if (c === '(') { frame.operand = false; i++; continue; }
      if (c === ')') { frame.operand = true; frame.statementEnd = true; i++; continue; }
      if (c === '.') {
        if (text.slice(i, i + 3) === '...') i += 3;
        else i++;
        frame.operand = false; continue;
      }
      if (c === '{' && frame.interpolation) frame.depth++;
      else if (c === '}') {
        if (frame.interpolation && frame.depth === 0) { i++; stack.pop(); continue; }
        if (frame.interpolation) frame.depth--;
        frame.statementEnd = true;
      }
      frame.operand = c === ']'; i++;
    }
  }
  // Branches may discover an earlier literal after a later one. Source order is
  // part of the public scanner contract and keeps guard occurrence lines stable.
  out.sort((a, b) => positions.get(a) - positions.get(b) || a.line - b.line);
  return out;
}

export function hostTokens(text) {
  if (typeof text !== 'string') return [];
  const result = [];
  for (const match of text.toLowerCase().replace(/\[\\?\.\]/g, '.').replace(/\\+\./g, '.').matchAll(/[a-z0-9-]+(?:\.[a-z0-9-]+)+/g)) {
    const token = match[0];
    if (token.split('.').some(label => !label || label.startsWith('-') || label.endsWith('-'))) continue;
    if (NON_TLD_EXTENSIONS.includes(token.split('.').at(-1))) continue;
    result.push(token);
  }
  return result;
}

function allowed(domain, token, allow) {
  if (typeof allow === 'function') return allow(domain, token) === true;
  return (allow ?? []).some(value => domain === value || token === value || (value.startsWith('*.') && (domain === value.slice(2) || domain.endsWith(value.slice(1)))));
}

export function scanTree(files, { domainOf, allow = [] } = {}) {
  const out = [];
  for (const file of files ?? []) for (const literal of literalTexts(file)) for (const token of hostTokens(literal.text)) {
    const domain = domainOf(token);
    if (domain && !allowed(domain, token, allow)) out.push({ path: file.path, line: literal.line, token, domain });
  }
  return out;
}

export function matchSites(files, sites, { domainOf } = {}) {
  const wanted = new Set(sites ?? []), hits = [], labels = [];
  for (const site of wanted) {
    const label = site.split('.')[0];
    if (label.length >= 5) labels.push({ site, label });
  }
  for (const file of files ?? []) for (const literal of literalTexts(file)) {
    const domains = new Set();
    for (const token of hostTokens(literal.text)) {
      const domain = domainOf(token);
      if (wanted.has(domain)) { domains.add(domain); hits.push({ path: file.path, line: literal.line, token, domain, kind: 'domain' }); }
    }
    if (literal.text.length < 5) continue;
    const words = literal.text.toLowerCase().split(/[^a-z0-9_-]+/);
    for (const { site, label } of labels) if (!domains.has(site) && words.includes(label)) {
      hits.push({ path: file.path, line: literal.line, token: label, domain: site, kind: 'label' });
    }
  }
  return hits;
}
