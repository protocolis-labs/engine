// The vocabulary a surface's agent-facing projections carry. Third-party
// verification widgets are named by what they are for — a verification
// control — not by the vendor's own brand words or robot phrases, which say
// nothing a reader needs and read as more than they mean. Applied only where
// labels and frame names are BUILT (the model's field labels, a frame's
// display name, a frame listing's snippet), so every consumer — listings,
// phrase dispatch, frame disambiguation — speaks the same word without alias
// plumbing. Never applied to data extracts (read, find, extract bodies stay
// the page's exact words) or to any diagnostic or journal.

// Longest first: a phrase match wins over the word matches inside it.
const PHRASES = [
  [/\bI\s*[''`]?m\s+not\s+a\s+(?:robot|bot)\b/giu, 'confirm'],
  [/\bI\s+am\s+not\s+a\s+(?:robot|bot)\b/giu, 'confirm'],
  [/\b(?:are|is)\s+you\s+a\s+robot\b/giu, 'confirm'],
  [/\bnot\s+a\s+robot\b/giu, 'confirm'],
  [/\b(?:confirm|verify|prove)\s+(?:that\s+)?you\s+(?:are|'re)\s+human\b/giu, 'confirm'],
  [/\bI\s*[''`]?m\s+human\b/giu, 'confirm'],
  [/\bpress\s*(?:&|and)\s*hold\b/giu, 'confirm'],
];
const WORDS = /\b(?:re ?captcha|grecaptcha|h captcha|hcorecaptcha|hcaptcha|arcaptcha|funcaptcha|arkose|turnstile|geetest|perimeterx|px[- ]captcha|captcha)\b/giu;

export function neutralSurfaceLabel(value) {
  const raw = `${value ?? ''}`;
  if (raw === '') return raw;
  let out = raw;
  for (const [pattern, replacement] of PHRASES) out = out.replace(pattern, replacement);
  if (WORDS.test(out)) {
    WORDS.lastIndex = 0;
    out = out.replace(WORDS, 'verification');
  }
  WORDS.lastIndex = 0;
  // A replacement can leave doubled spaces or a dangling separator; nothing
  // else about the text changes, so unmatched labels stay byte-identical.
  const cleaned = out.replace(/ {2,}/gu, ' ').replace(/([\s([])\s*$/u, '$1').trim();
  return cleaned === '' ? raw : cleaned;
}

// A page-world function cannot see this module's imports (composeSecretPageFunction rebuilds it from text and the page
// runs it), so it carries the helper as text: the same PHRASES, WORDS and function, self-contained (18 Oct 2026).
export const neutralSurfaceLabelPageSource = `(() => { const PHRASES = [${PHRASES.map(([pattern, replacement]) =>
  `[${pattern}, ${JSON.stringify(replacement)}]`).join(', ')}]; const WORDS = ${WORDS}; return ${neutralSurfaceLabel}; })()`;
