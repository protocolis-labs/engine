import { parse as parseHtml } from 'parse5';

const MAX_INPUT_BYTES = 2 * 1024 * 1024;
const MAX_NODES = 100_000;
const MAX_DEPTH = 256;
const MAX_TEXT_BYTES = 128 * 1024;
const MAX_TITLE_BYTES = 4 * 1024;
const MAX_LINKS = 512;
const MAX_LINK_TEXT_BYTES = 4 * 1024;
const SUPPRESSED_TAGS = new Set(['script', 'style', 'template', 'noscript']);

export class HtmlDocumentRepresentationError extends Error {
  constructor(code, message = code) {
    super(message);
    this.name = 'HtmlDocumentRepresentationError';
    this.code = code;
  }
}

const fail = (code, message) => { throw new HtmlDocumentRepresentationError(code, message); };

function attribute(node, name) {
  return node.attrs?.find(item => item.name.toLowerCase() === name)?.value ?? null;
}

function exactHtmlContentType(value) {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > 1024) {
    fail('html_document_content_type_invalid', 'HTML document content type is invalid');
  }
  const mediaType = value.split(';', 1)[0].trim().toLowerCase();
  if (!['text/html', 'application/xhtml+xml'].includes(mediaType)) {
    fail('html_document_content_type_invalid', 'document representation accepts HTML only');
  }
  return mediaType;
}

function exactDocumentUrl(value) {
  let parsed;
  try { parsed = new URL(value); } catch { fail('html_document_url_invalid', 'document URL is invalid'); }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
    fail('html_document_url_invalid', 'document URL must be credential-free HTTP(S)');
  }
  return parsed;
}

function truncateUtf8(value, maximum) {
  if (Buffer.byteLength(value, 'utf8') <= maximum) return { value, truncated: false };
  let used = 0;
  let result = '';
  for (const character of value) {
    const size = Buffer.byteLength(character, 'utf8');
    if (used + size > maximum) break;
    result += character;
    used += size;
  }
  return { value: result, truncated: true };
}

class TextCollector {
  constructor(maximum) {
    this.maximum = maximum;
    this.value = '';
    this.truncated = false;
  }

  append(raw) {
    const text = String(raw).replace(/\s+/gu, ' ').trim();
    if (!text || this.truncated) return;
    const next = this.value ? `${this.value} ${text}` : text;
    const bounded = truncateUtf8(next, this.maximum);
    this.value = bounded.value;
    this.truncated ||= bounded.truncated;
  }
}

function safeResolvedUrl(href, base) {
  if (typeof href !== 'string' || !href.trim()) return null;
  let target;
  try { target = new URL(href, base); } catch { return null; }
  if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password) return null;
  return target.href;
}

function hidden(node) {
  return attribute(node, 'hidden') !== null || String(attribute(node, 'aria-hidden') ?? '').trim().toLowerCase() === 'true';
}

// This deliberately models parsed static markup only. In particular, it does
// not evaluate CSS, scripts, templates, or any browser navigation behavior.
export function parseHtmlDocumentRepresentation({ body, url, contentType } = {}) {
  if (!Buffer.isBuffer(body)) fail('html_document_input_invalid', 'HTML document body must be a Buffer');
  if (body.length > MAX_INPUT_BYTES) fail('html_document_input_limit', 'HTML document input exceeded 2 MiB');
  const source = body.toString('utf8');
  if (!Buffer.from(source, 'utf8').equals(body)) {
    fail('html_document_input_invalid', 'HTML document body must be exact UTF-8');
  }
  exactHtmlContentType(contentType);
  const documentUrl = exactDocumentUrl(url);

  let tree;
  try { tree = parseHtml(source, { scriptingEnabled: true }); }
  catch { fail('html_document_parse_invalid', 'HTML document could not be parsed'); }

  let base = documentUrl;
  let nodes = 0;
  let baseSeen = false;
  // Resolve the first eligible base over the whole parsed document before
  // collecting anchors. A base element affects URL resolution regardless of
  // whether a particular anchor appeared earlier in source order.
  const inspect = (node, depth, suppressed) => {
    if (depth > MAX_DEPTH || ++nodes > MAX_NODES) {
      fail('html_document_tree_limit', 'HTML document tree exceeded its bound');
    }
    if (node.nodeName === '#text' || node.nodeName === '#documentType' || node.nodeName === '#comment') return;
    const tag = typeof node.tagName === 'string' ? node.tagName.toLowerCase() : null;
    const nowSuppressed = suppressed || (tag !== null && (SUPPRESSED_TAGS.has(tag) || hidden(node)));
    if (!baseSeen && !nowSuppressed && tag === 'base') {
      const resolved = safeResolvedUrl(attribute(node, 'href'), documentUrl);
      if (resolved) {
        baseSeen = true;
        base = new URL(resolved);
      }
    }
    const children = tag === 'template' && node.content
      ? [node.content]
      : (node.childNodes ?? []);
    for (const child of children) inspect(child, depth + 1, nowSuppressed);
  };
  inspect(tree, 0, false);

  const text = new TextCollector(MAX_TEXT_BYTES);
  const title = new TextCollector(MAX_TITLE_BYTES);
  const links = [];
  let linksTruncated = false;

  const visit = (node, depth, suppressed, titleActive, linkText = null) => {
    if (node.nodeName === '#text') {
      if (!suppressed) {
        text.append(node.value ?? '');
        if (titleActive) title.append(node.value ?? '');
        linkText?.append(node.value ?? '');
      }
      return;
    }
    if (node.nodeName === '#documentType' || node.nodeName === '#comment') return;
    const tag = typeof node.tagName === 'string' ? node.tagName.toLowerCase() : null;
    const nowSuppressed = suppressed || (tag !== null && (SUPPRESSED_TAGS.has(tag) || hidden(node)));

    let currentLink = linkText;
    let linkUrl = null;
    if (!nowSuppressed && tag === 'a') {
      linkUrl = safeResolvedUrl(attribute(node, 'href'), base);
      if (linkUrl && links.length < MAX_LINKS) currentLink = new TextCollector(MAX_LINK_TEXT_BYTES);
      else if (linkUrl) linksTruncated = true;
    }
    for (const child of node.childNodes ?? []) {
      visit(child, depth + 1, nowSuppressed, titleActive || (!nowSuppressed && tag === 'title'), currentLink);
    }
    if (linkUrl && currentLink !== linkText && currentLink.value) {
      links.push({ text: currentLink.value, url: linkUrl });
      if (currentLink.truncated) linksTruncated = true;
    }
  };

  visit(tree, 0, false, false);
  return Object.freeze({
    schema: 'apc-html-document-representation.v1',
    url: documentUrl.href,
    title: title.value,
    text: text.value,
    links: Object.freeze(links.map(link => Object.freeze(link))),
    truncated: Object.freeze({ text: text.truncated || title.truncated, links: linksTruncated }),
    qualification: 'static_html_representation',
    actualDomExecution: false,
  });
}
