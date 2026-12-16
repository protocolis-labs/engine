// MIDDLEGEAR36: caller instruction text only; no site knowledge, I/O or clock.
// Quotes are atoms. Apostrophes between letters stay inside an atom or bare word.
const OPENERS = new Map([["'", "'"], ['"', '"'], ['`', '`'], ['‘', '’'], ['“', '”']]);
const LETTER = /[\p{L}\p{N}]/u;
const NAVIGATION = /^(?:please\s+)?(?:open|go\s+to|follow\s+the\s+link\s+to|navigate\s+to|visit|click)\s+(.+)$/iu;
const NON_NAVIGATION = /^(?:please\s+)?(?:report|read|write|list|count|tell|say|show|find|search|look|check|compare|explain|calculate|extract|compute|measure|return|give|answer|summarize|summarise|wait|submit|fill|type|select|set|keep|close|copy|save|download|print|use|note|record|identify|determine|verify|describe|what|which|how|when|where|why|who|it|they|we|you|he|she)\b/iu;
const PRONOUN = /^(?:it|this|that|these|those|them|there|here|one|ones|something|anything|everything|nothing)$/iu;
// Closed grammar nouns, longest first. They identify wrappers, not destinations.
// ULTRAGAP36-READVALUE R1: document-type wrappers (article on/about/for, documentation for/of, X article/documentation/docs/section).
const PREFIX = /^(?:(?:product|project|manual)\s+page\s+(?:for|of)|page\s+(?:for|of)|documentation\s+(?:for|of)|article\s+(?:on|about|for))\s+/iu;
const SUFFIX = /\s+(?:reference\s+manual|project\s+page|product\s+page|manual\s+page|fact\s+sheet|documentation|sub-category|category|resource|article|section|entry|page|link|command|docs)$/iu;
const ARTICLE = /^(?:the|a|an|its|their)\s+/iu;

function clauses(text) {
  const result = [];
  let value = '', quote = null, depth = 0;
  const push = () => { if (value.trim()) result.push(value.trim()); value = ''; };
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (quote) {
      if (char === quote && !(char === "'" || char === '’') || char === quote && !LETTER.test(text[i + 1] ?? '')) {
        quote = null; value += '\u0002';
      } else value += char;
      continue;
    }
    if (OPENERS.has(char) && !LETTER.test(text[i - 1] ?? '')) {
      quote = OPENERS.get(char);
      // Private delimiters preserve the quote's atomic boundaries through grammar stripping.
      value += '\u0001';
      continue;
    }
    if (depth) { value += char; if (char === ')') depth--; else if (char === '(') depth++; continue; }
    if (char === '(') { depth++; value += char; continue; }
    if (char === ',' || char === ';' || char === '\n' || char === '\r' || /[!?]/u.test(char)
      || char === '.' && /\s|^$/u.test(text[i + 1] ?? '')) {
      push(); continue;
    }
    const connector = /^\s+(and|then)\s+/iu.exec(text.slice(i));
    if (connector) {
      push();
      if (connector[1].toLowerCase() === 'then') value = 'then ';
      i += connector[0].length - 1;
      continue;
    }
    value += char;
  }
  push();
  return result;
}

function destination(value) {
  // Markers are stripped only after wrapper grammar; an atomic name can itself end in "page".
  value = value.trim().replace(ARTICLE, '').replace(PREFIX, '').replace(ARTICLE, '').trim();
  if (value.includes('\u0001') && !value.includes('\u0002')) return null;
  value = value.replace(SUFFIX, '').trim();
  // A quoted entire atom is never sliced by words within the name.
  value = value.replace(/[\u0001\u0002]/gu, '').trim();
  if (!value || PRONOUN.test(value) || !LETTER.test(value)) return null;
  return { words: value, strength: 'firm' };
}

export function taskDestinations(text) {
  if (typeof text !== 'string') return [];
  const out = [];
  let chained = false;
  for (let clause of clauses(text)) {
    const then = /^then\s+/iu.test(clause);
    clause = clause.replace(/^then\s+/iu, '');
    const instruction = NAVIGATION.exec(clause);
    if (instruction || then && chained && !NON_NAVIGATION.test(clause)) {
      const found = destination(instruction ? instruction[1] : clause);
      if (found) out.push(found);
      chained = Boolean(instruction) || found !== null;
    } else chained = false;
  }
  return out;
}
