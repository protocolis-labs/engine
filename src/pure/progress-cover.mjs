// D4: only a covering layer's own observed announcement is classified here.
// No page, clock, or IO; a missing flag never stands for observed progress.
export function progressCover(input = {}) {
  if (input.op !== 'busy') return {};
  if (input.ariaBusy === true || input.progressbar === true) return { busy: true };
  if (input.announced !== true || typeof input.text !== 'string') return {};
  const text = input.text.replace(/\s+/gu, ' ').trim();
  if (!text || text.length > 160) return {};
  return /\b(?:loading|sending|saving|processing|submitting|uploading|please wait|one moment|working|in progress)\b/iu.test(text)
    || /(?:\u2026|\.\.\.)$/u.test(text)
    // DEADEND23B N2: passive progress, including only these irregular verbs.
    || input.allowPassive !== false && /\b(?:is|are) being (?:[a-z]+ed|sent|made|done|set up|taken)\b/iu.test(text)
    ? { busy: true } : {};
}
