// FC-0078. Source-only filesystem grammar; no filesystem, clock or site knowledge.
// JSON entry: taskPathSpans({ op: 'scan', text }) -> { spans, masked }.
// Spans exclude quotation marks and sentence punctuation. Masking replaces each
// UTF-16 code unit with a space, so all other readers retain source offsets.
//
// Rooted POSIX, ~/, ./, ../, rooted drive and UNC forms need no context.
// Relative forms need at least two segments and a terminal extension, unless
// explicitly introduced as a file/folder/directory/path. Quotes admit spaces.
// Unquoted introduced paths admit spaces until a delimiter or task continuation;
// a terminal extension also ends the path. Sentence boundaries and tokens outside
// the path grammar end unquoted paths. Bare unintroduced paths stop at space.
// A period-space can belong to a parent segment only when its continuation
// reaches a final filename (word + dot + 1-8 alphanumerics) through the path's
// own separators before another sentence end. A file extension followed by
// period-space always ends the span; letter case is immaterial. Quoted paths
// share this sentence boundary, but retain their literal task words and spaces.
// URL/domain spans win first; numeric slash sequences and and/or never qualify.
const overlaps = (a, b) => a.start < b.end && b.start < a.end;
const QUOTATIONS = /(?:"([^"\r\n]+)"|“([^”\r\n]+)”|‘([^’\r\n]+)’|`([^`\r\n]+)`|(?<![\p{L}\p{N}])'([^'\r\n]+)')/gu;
const ADDRESSES = /(?<![\p{L}\p{N}_./\\~-])(?:[a-z][a-z0-9+.-]*:\/\/[^\s<>"“”'‘’`]+|(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?\.)+[\p{L}]{2,}(?::\d+)?(?:[/?#][^\s<>"“”'‘’`]*)?)/giu;
const INTRODUCTION = /\b(?:(?:local\s+)?(?:file|folder|directory|path)(?:\s+path)?\s*(?:(?:is|at|from)\s+|[:=]\s*)?|(?:upload|attach|drop|open)\s+(?:(?:the|a)\s+)?(?:local\s+)?(?:file\s+)?(?:from\s+)?)/giu;
const CONTINUATION = /\s+(?:(?:and\s+)?then|and|onto|into|to|by|before|after|for|on|at|from|with|using)\s+/iu;
const TOKEN = /(?<![\p{L}\p{N}_./\\~:-])(?:~[\/]|\.{1,2}[\/]|[a-z]:[\\/]|\\\\|\/|\.?[\p{L}\p{N}_-][^\s<>"“”'‘’`,;()[\]{}]*[\\/])[^\s<>"“”'‘’`,;()[\]{}]*/giu;
const trimPunctuation = value => value.replace(/[.!?:]+$/u, '');

function sentenceBoundPath(value) {
  // The first separator fixes the style, including relative and drive-rooted
  // forms. A prose slash cannot extend a backslash path (or vice versa).
  const separator = /[\\/]/u.exec(value)?.[0];
  for (const mark of value.matchAll(/[.!?](?=\s|$)/gu)) {
    const before = value.slice(0, mark.index);
    const segment = before.slice(separator ? before.lastIndexOf(separator) + 1 : 0);
    // A filename beyond an invalid path token cannot justify crossing this
    // sentence boundary; truncating later must not leave prose in the span.
    const continuation = value.slice(mark.index + 1).split(/[.!?](?=\s|$)/u, 1)[0]
      .split(/(?:^|\s+)(?=\S*[|?*])/u, 1)[0];
    const finalSegment = separator ? continuation.slice(continuation.lastIndexOf(separator) + 1) : '';
    const reachesFilename = separator && continuation.includes(separator)
      && !continuation.includes(separator === '/' ? '\\' : '/')
      && /\w+\.[a-z0-9]{1,8}(?=$|\s|[!?:]|\.(?=$|\s))/iu.test(finalSegment);
    if (mark[0] !== '.' || /\.[\p{L}\p{N}]{1,16}$/u.test(segment)
      || !reachesFilename) {
      value = before;
      break;
    }
  }
  return value;
}

function introducedPath(value) {
  value = sentenceBoundPath(value);
  // Preserve the valid prefix before a token outside this grammar. After
  // sentence bounding, only the final same-style segment can end at an
  // extension; a dotted parent such as archive.v1 Room/file.png stays intact.
  value = value.split(/(?:^|\s+)(?=\S*[|?*])/u, 1)[0];
  const separator = /[\\/]/u.exec(value)?.[0];
  const basename = separator ? value.lastIndexOf(separator) + 1 : 0;
  const terminal = /\.[\p{L}\p{N}]{1,16}(?=$|\s|[!?:]|\.(?=$|\s))/u.exec(value.slice(basename));
  return terminal ? value.slice(0, basename + terminal.index + terminal[0].length) : value;
}

function isPath(value, explicit) {
  if (!value || /[\r\n<>|?*]/u.test(value)) return false;
  if (/^(?:~\/|\.{1,2}\/|[a-z]:[\\/])$/iu.test(value)) return true;
  if (value === '/') return explicit;
  if (/^(?:and\/or|or\/and)(?:\s|$)/iu.test(value) || /^[\d\s./\\:+-]+$/u.test(value)
    || /^[\d./\\:+-]+\s/u.test(value)) return false;
  const rooted = /^(?:~\/|\.{1,2}\/|[a-z]:[\\/]|\/)/iu.test(value);
  const unc = /^\\\\[^\\/\s]+[\\/][^\\/\s]+(?:[\\/]|$)/u.test(value);
  if (!rooted && !unc && /^[\\/]|^[a-z]:/iu.test(value)) return false;
  const body = value.replace(/^(?:~\/|\.{1,2}\/|[a-z]:[\\/]|\/|\\\\)/iu, '');
  if (!body || !/[\p{L}\p{S}_~]/u.test(body)) return false;
  if (rooted || unc) return true;
  if (!/[\\/]/u.test(value)) return false;
  const parts = value.replace(/[\\/]$/u, '').split(/[\\/]/u);
  if (parts.length < 2 || parts.some(part => !part.trim())) return false;
  return explicit || /\.[\p{L}\p{N}]{1,16}$/u.test(parts.at(-1));
}

function scan(text) {
  const candidates = [];
  const candidate = (start, value, explicit = false) => {
    value = trimPunctuation(value.trimEnd());
    if (isPath(value, explicit)) candidates.push({ start, end: start + value.length });
  };
  const introduced = start => /\b(?:file|folder|directory|path)(?:\s+path)?\s*(?:(?:is|at|from)\s+|[:=]\s*)?$/iu.test(text.slice(0, start));
  for (const m of text.matchAll(QUOTATIONS)) {
    const value = m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5];
    const start = m.index + 1;
    candidate(start, sentenceBoundPath(value), introduced(m.index));
  }
  for (const m of text.matchAll(INTRODUCTION)) {
    const start = m.index + m[0].length;
    if (/["“‘'`]/u.test(text[start] ?? '')) continue;
    let value = text.slice(start).split(/[\r\n;,<>"“”'‘’`()\[\]{}]/u, 1)[0];
    value = value.split(CONTINUATION, 1)[0];
    value = introducedPath(value);
    const explicit = /\b(?:file|folder|directory|path)\b/iu.test(m[0]);
    // Transfer verbs alone admit rooted spaced paths, not arbitrary phrases.
    if (explicit || /^(?:~\/|\.{1,2}\/|[a-z]:[\\/]|\\\\|\/)/iu.test(value)) candidate(start, value, explicit);
  }
  for (const m of text.matchAll(TOKEN)) candidate(m.index, m[0], introduced(m.index));
  const addresses = [...text.matchAll(ADDRESSES)].map(m => ({ start: m.index, end: m.index + trimPunctuation(m[0]).length,
    url: /^[a-z][a-z0-9+.-]*:\/\//iu.test(m[0]) }))
    // A dotted filename after a space inside an explicitly delimited path is
    // not a domain. A domain at the beginning of a candidate remains protected.
    .filter(address => address.url || !candidates.some(path => path.start < address.start && path.end >= address.end
      && /[\\/]/u.test(text.slice(path.start, address.start))));
  const spans = [];
  for (const span of candidates) {
    if (!addresses.some(address => overlaps(address, span)) && !spans.some(prior => overlaps(prior, span))) spans.push(span);
  }
  spans.sort((a, b) => a.start - b.start);
  let masked = '', at = 0;
  for (const { start, end } of spans) {
    masked += text.slice(at, start) + ' '.repeat(end - start);
    at = end;
  }
  return { spans, masked: masked + text.slice(at) };
}

export function taskPathSpans(input) {
  if (input === null || typeof input !== 'object' || input.op !== 'scan') return { error: 'unknown_op' };
  return scan(typeof input.text === 'string' ? input.text : '');
}
