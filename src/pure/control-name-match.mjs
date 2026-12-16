// Pure control-name fallbacks. Literal matches are selected by callers first.
// Self-contained so the isolated page reader uses these same rules and data (its source holds controlName's own:
// withControlName). ONE NAME FORM (0.10.5): every name and phrase is read in the one name form (format characters
// out, every space a space, a trailing key chord the hint) after NFKC, on both sides.
import { withControlName } from './control-name.mjs';

export const controlNameMatch = withControlName(function controlNameMatch(input = {}) {
  const controlName = __APC_CONTROL_NAME__;
  const words = value => controlName(`${value ?? ''}`.normalize('NFKC')).name.replace(/[_-]+/gu, ' ').toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
  const norm = value => words(value).join(' ');
  // A hint the agent wrote must be the control's own (main, 19 Nov 18:43Z, 1b); words without one name any hint.
  // (H14: in the chord's one spelling, controlChord's.)
  const hintOf = value => controlName(`${value ?? ''}`.normalize('NFKC'), true).chord ?? null;
  const hinted = (phrase, name) => hintOf(phrase) === null || hintOf(phrase) === hintOf(name);
  const families = [
    ['bold', 'strong'], ['italic', 'emphasis'], ['underline', 'underlined'],
    ['strikethrough', 'strike'], ['bulleted list', 'unordered list'],
    ['numbered list', 'ordered list'], ['link', 'hyperlink'],
  ];
  const includes = (name, phrase) => {
    const have = new Set(words(name));
    const asked = words(phrase);
    return asked.length > 0 && asked.every(word => have.has(word));
  };
  if (input.op === 'alternatives') return { phrases: families.find(group => group.includes(norm(input.phrase))) ?? [] };
  if (input.op === 'icon') return { matches: input.nameFrom === 'icon' && includes(input.name, input.phrase) && hinted(input.phrase, input.name) };
  if (input.op === 'formatting') {
    // A synonym names a control only when it is the control's whole meaning: what is left after formatting-command
    // words ("Toggle strong style", "Strong (Ctrl+B)", "Apply emphasis") — never a word inside other words ("Use strong
    // password" is no Bold control; review P1, 21 Oct 2026).
    const group = families.find(group => group.includes(norm(input.phrase)));
    if (!group || !hinted(input.phrase, input.name)) return { matches: false };
    const commandWords = new Set(['toggle', 'apply', 'remove', 'set', 'make', 'format', 'formatting', 'style', 'text',
      'selection', 'selected', 'font', 'mark', 'insert', 'add', 'ctrl', 'cmd', 'command', 'shift', 'alt', 'option', 'meta']);
    const core = words(`${input.name ?? ''}`.replace(/\([^)]*\)|\[[^\]]*\]/gu, ' '))
      .filter(word => !commandWords.has(word) && !/^[a-z]$/u.test(word) && !/^\d+$/u.test(word)).join(' ');  // (a list marker "1." is no meaning)
    return { matches: group.some(phrase => core === norm(phrase)) };
  }
  if (input.op === 'nearest') {
    const asked = norm(input.phrase), wanted = words(input.phrase);
    const distance = text => {
      const value = norm(text);
      let previous = Array.from({ length: asked.length + 1 }, (_, at) => at);
      for (let at = 0; at < value.length; at += 1) {
        const next = [at + 1];
        for (let column = 1; column <= asked.length; column += 1) next[column] = Math.min(next[column - 1] + 1,
          previous[column] + 1, previous[column - 1] + (value[at] === asked[column - 1] ? 0 : 1));
        previous = next;
      }
      const have = new Set(words(text));
      return previous[asked.length] - wanted.filter(word => have.has(word)).length * 4;
    };
    const seen = new Set();
    const names = (Array.isArray(input.names) ? input.names : []).filter(name => {
      const key = norm(name);
      if (!key || seen.has(key)) return false;
      seen.add(key); return true;
    });
    return { names: names.map((name, at) => ({ name, at, score: distance(name) }))
      .sort((a, b) => a.score - b.score || a.at - b.at).slice(0, 8).map(entry => entry.name) };
  }
  return { error: 'unknown_op' };
});
