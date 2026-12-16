// A1 "the false TRUE" (FINISHCARD): which card a finish value stands in, SAID beside the answer and never held against
// it. Pure: plain JSON in, plain JSON out; no DOM, no I/O, no clock. No word list, no casing test, no grammar of the
// task. Its inputs are what the finish look reads off the page around each value (cardAround in
// src/browser-page-overlays.mjs): the card's own headings as the page SHOWS them (words kept out of sight are no part of
// a title), whether the card holds a link off the page, the card's other lines, each sibling card's headings, the
// heading the cards sit under and the page's h1.
//
// The case (Apple--19, 2 to 4 Dec 2026): "what is the slogan for the Mac and ... for the Macbook pro", answered with the
// line printed in the MacBook Air card. The page said those words, the finish look showed them, and the answer came back
// verified. Whose line it was stood in the page's structure the whole time.
//
// SAID, NEVER DOUBTED (the routing seat's ruling of 4 Dec 2026, 16:02Z, after the second attack,
// learning-loop/a1-evidence/ATTACK2-A1-c641034e7.md): a rule that turned such a finish back also turned back "a cheaper
// alternative to X", "the hotels other than X" and "what X costs and what the cheapest one costs": to the engine one
// shape, a task that names one card and a value that stands in another, and only the meaning of the words tells the
// wrong answer from the right ones. So nothing here turns a finish back, and nothing touches its verdict: where the
// conditions below hold, the reply says the plain fact, 'The page shows "<value>" in another card, not in the card
// "<asked>".', and a misfire costs one true line. Apple--19's answer still comes back as the base gives it; the reply
// now says beside it that its line stands in another card, not in the card "Macbook pro".
//
// THE VALUE'S OWN CARD IS NEVER NAMED (round 10, the routing seat's ruling of 4 Dec 2026, 21:52Z, after three verify
// rounds each found a new false name: a rank, badge or price set as a heading above the name; a two-line name cut to its
// first line; an accessory picture's description). Its title is read only to decide SILENCE. What is quoted is the card
// the task asks about, by the words the task itself says of the picked sibling's own name heading (condition 4's run,
// as the page writes them): the task's own words, which cannot be a badge or a cut line.
//
// SAID ONLY WHERE THE LOOK PROVED IT (round 11, the routing seat's ruling of 5 Dec 2026, 13:40Z, on the verify of round
// 10): the asked card showed the value in a form the look's search does not read (words a style sheet draws, a closed
// component, a frame, a field's value) or held it out of sight (a collapsed section, a hidden tab), and the line said
// "not in the card". The reader now marks each sibling it PROVED to be without the words (`peerWithout`), and the line is
// said only beside asked cards so proven; a sibling whose title is cut at its first line is marked too (`peerCut`).
//
// A title is NAMED by a text when a run of the title's whole words stands in the text, and the run is the whole title,
// or two words or more, or begins at the title's first word. Between two titles whose runs share a word of the text,
// the longer run wins; of two runs of one length the whole title wins over a part only where the part is ONE word: "Mac"
// takes the task's "Mac" from "Mac mini"; "MacBook Pro 14 and 16" takes "Macbook pro" from "MacBook Air 13 and 15", whose
// only run left is "macbook"; "Alder" takes "Alder" from "Alder Pro"; but a listing titled exactly "Atomic Habits" does
// not take those two words from "Atomic Habits: An Easy & Proven Way ...", which begins with them (an edition, a full
// listing title: the task names both). A card may show several headings: the task naming ANY of them names the card, and
// so does the task saying one of the card's other lines whole, or two words or more from the line's first word (a name
// the page writes as plain text), and so does the task or a value saying a word of the title that no other title on
// the page holds ("the Kindle" for "Amazon Kindle"). A heading that several siblings show beside their own ("New") is a
// badge and is never the title the task is said to name. Words are compared without their accents ("Zurich", "Zürich").
//
// The fact is said for a value only where all of this holds:
//   1. EVERY place the page shows the value is a titled card that holds a link off the page, the look weighed every
//      place (a place outside any card, or more places than the look weighs: nothing is said), and where the places
//      are several cards each is called the same (two cards of one thing; a price on two products has no one card);
//   2. the task names NONE of that card's headings or other lines, and no value of the answer names one (the whole
//      heading, two words or more, or its one word no other title holds) or is another line of the card;
//   3. the task does not say PART of the heading the cards sit under (the nearest heading before them: "external hard"
//      of "External Hard Drives" over a list of drives);
//   4. the task picks out ANOTHER SIBLING CARD by its own name: a sibling's heading that is no badge, said whole, or said
//      from its first word for two words or more that no differently titled card beside it also holds; and no other
//      title on the page takes those words of the task with a longer run.
//   5. the look noted the card for the value's very words (a card noted for other words is never lent to a value), the
//      value can be quoted whole (200 letters), and the title holds no long number (nine digits or more in a row).
// The line quotes the VALUE, the words the look showed in that card, and never another line of the card (the third
// attack, learning-loop/a1-evidence/ATTACK3-A1-1000945dc.md, F1: "$49" was said as "Rated 4.6 by 49 buyers"); and the
// ASKED card, the picked sibling's heading where the task says it whole, else its first words that the task says. Where
// those first words cannot be cut out of the heading as written, or hold a long number, nothing is said.
// The page's h1 and the heading over the cards are no trigger. Where the conditions do not hold nothing is said and
// the finish is as before. The known silent cases are the LIMIT rows of tests/a1-pages-rows-01428-real.test.mjs.
const wordsOf = text => `${text ?? ''}`.normalize('NFKD').replace(/[\u0300-\u036f]+/gu, '').normalize('NFKC').toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
const key = text => wordsOf(text).join(' ');
/** Every qualifying run of the title's words in the text: [{at, length, whole, from}], the longest at each place
 * (`at`: where it stands in the text; `from`: the title's word it begins at). */
export function titleRuns(title, text) {
  const want = wordsOf(title), have = wordsOf(text), runs = [];
  for (let at = 0; at < have.length; at += 1) {
    let best = null;
    for (let from = 0; from < want.length; from += 1) {
      let length = 0;
      while (from + length < want.length && at + length < have.length && want[from + length] === have[at + length]) length += 1;
      const whole = length === want.length;
      if (length === 0 || !(whole || length >= 2 || from === 0)) continue;
      if (best === null || length > best.length) best = { at, length, whole, from };
    }
    if (best) runs.push(best);
  }
  return runs;
}
const strong = run => run.whole || run.length >= 2;
// (Said from its first word: the whole of it, or two words or more that begin it.)
const fromStart = run => run.whole || (run.from === 0 && run.length >= 2);
const beats = (other, own) => other.at < own.at + own.length && own.at < other.at + other.length
  && (other.length > own.length || (other.length === own.length && other.whole && !own.whole && own.length < 2));
/** Whether the text names the title, with no rival title taking every run of it. */
export const namedBy = (title, text, rivals = []) => {
  const theirs = rivals.flatMap(rival => titleRuns(rival, text));
  return titleRuns(title, text).some(run => !theirs.some(other => beats(other, run)));
};
const holdsWords = (title, words) => { const have = new Set(wordsOf(title)); return words.every(word => have.has(word)); };
// The first `count` words of a title AS THE PAGE WRITES THEM, to the end of the count-th word; the whole title where it
// has no more words. Null where the written words do not count as the compared ones do ("4½" is one written word and
// two compared ones): a part that cannot be cut out truly is not quoted. Round 11 (the verify of round 10's
// observations): a separator a person cannot see between two words (a zero-width space) is said as a space, since the
// words are two; and a cut never ends inside brackets ("MacBook Pro (14" for "MacBook Pro (14-inch)"): null there.
// (A joiner between two letters of a script written with joiners is spelling and stays, as in plainWords below.)
let unseenGap = null;
const spaced = text => {
  unseenGap ??= new RegExp(`(?<=[\\p{L}\\p{N}\\p{M}])(?:[\\u200B\\u2060\\uFEFF\\u180E\\p{Zl}\\p{Zp}]|(?<![${JOINED}])[\\u200C\\u200D]|[\\u200C\\u200D](?![${JOINED}]))+(?=[\\p{L}\\p{N}])`, 'gu');
  return `${text ?? ''}`.normalize('NFC').replace(unseenGap, ' ').trim();
};
const firstWords = (title, count) => {
  const text = spaced(title), total = wordsOf(text).length;
  if (count >= total) return text;
  const written = [...text.matchAll(/(?:[\p{L}\p{N}]\p{M}*)+/gu)];
  if (written.length !== total || count < 1) return null;
  const part = text.slice(0, written[count - 1].index + written[count - 1][0].length).trim();
  const open = (part.match(/[([{]/gu) ?? []).length, shut = (part.match(/[)\]}]/gu) ?? []).length;
  return open > shut ? null : part;
};

// One place of a value: null (silent for this place), or {card, named} when every test above holds for its card.
function placeSpeaks({ task, values, index, card, cards }) {
  const heads = card?.title?.headings ?? [];
  const titles = heads.length ? heads.map(one => one.words) : (card?.title?.picture ? [card.title.picture] : []);
  if (!card || titles.length === 0 || card.linked !== true) return null;
  const own = new Set(titles.map(key));
  const siblings = (card.peerTitles ?? []).map(one => [one].flat().filter(Boolean));
  // Round 11: beside each sibling, whether the look PROVED it is without the value's words (`peerWithout`), and whether a
  // title of it is cut at its first line (`peerCut`). A reading that does not say is not proven.
  // (The marks stand beside the titles one for one; a list of another length says nothing of any sibling.)
  const marked = list => (Array.isArray(list) && list.length === siblings.length ? list.map(one => one === true) : null);
  const without = marked(card.peerWithout) ?? siblings.map(() => false), cutAt = marked(card.peerCut) ?? siblings.map(() => true);
  // A sibling's heading can be the title the task names when it stands on one sibling only, or is the ONLY heading of each
  // sibling that shows it (two cards of one thing); a heading several siblings show beside their own is a badge ("New").
  const count = new Map(), sole = new Map();
  for (const list of siblings) for (const each of new Set(list.map(key))) {
    count.set(each, (count.get(each) ?? 0) + 1);
    if (new Set(list.map(key)).size === 1) sole.set(each, (sole.get(each) ?? 0) + 1);
  }
  const names = title => count.get(key(title)) === 1 || sole.get(key(title)) === count.get(key(title));
  // (A title that stands on this card too is no rival: a second card of the same thing, a badge they share.)
  const apart = list => [...new Map(list.filter(title => !own.has(key(title))).map(title => [key(title), title])).values()];
  const over = [...(card.page?.h1 ?? []), ...(card.above ?? [])];
  if (titles.some(title => namedBy(title, task, apart([...siblings.flat(), ...over])))) return null; // the task names this card
  // (A word of its title that no other title on the page holds: "the Kindle" for "Amazon Kindle".)
  const others = new Set(apart([...siblings.flat(), ...over]).flatMap(wordsOf));
  const alone = new Set(titles.flatMap(wordsOf).filter(word => !others.has(word)));
  if (wordsOf(task).some(word => alone.has(word))) return null;
  // The card's other lines: not its headings (weighed above), not the answer's own words.
  const lines = (card.lines ?? []).filter(line => !own.has(key(line)) && !values.some(said => key(line).includes(key(said))));
  if (lines.some(line => titleRuns(line, task).some(fromStart))) return null; // the task says a line of this card
  if (titles.some(title => values.some(said => titleRuns(title, said).some(strong)))) return null; // the answer says whose line it is
  if (values.some((said, at) => at !== index && wordsOf(said).length === 1 && alone.has(wordsOf(said)[0]))) return null; // by its one word
  if ((card.lines ?? []).some(line => values.some((said, at) => at !== index && key(said) === key(line)))) return null; // so does a value that is a line here
  // The heading the cards sit under: said in part by the task, the card is of the class asked about.
  const section = card.above?.[0] ?? null;
  if (section !== null && !titleRuns(section, task).some(run => run.whole) && titleRuns(section, task).some(strong)) return null;
  // Another sibling card the task picks out by its own name.
  const every = [...new Map([...titles, ...siblings.flat(), ...over].map(title => [key(title), title])).values()];
  const beside = [...new Map([...titles, ...siblings.flat()].map(title => [key(title), title])).values()];
  // (0: not picked; 2: said whole; 1: said from its first word. `said`: how many of its first words the task says.)
  const said = new Map();
  const picked = other => {
    const theirs = every.filter(each => key(each) !== key(other)).flatMap(each => titleRuns(each, task));
    const mine = titleRuns(other, task).filter(run => fromStart(run) && !theirs.some(one => beats(one, run)));
    if (mine.some(run => run.whole)) { said.set(key(other), wordsOf(other).length); return 2; }
    const part = mine.filter(run => !beside.some(each => key(each) !== key(other) && holdsWords(each, wordsOf(other).slice(0, run.length))));
    if (part.length === 0) return 0;
    said.set(key(other), Math.max(...part.map(run => run.length)));
    return 1;
  };
  // The title the task names and this line is not under: one no other value's card carries, a whole title first.
  const taken = new Set(cards.flatMap((each, at) => (at === index ? [] : (each?.title?.headings ?? []).map(one => key(one.words)))));
  const namedAll = apart(siblings.flat().filter(names)).map(other => [other, picked(other)]).filter(([, how]) => how > 0)
    .sort((a, b) => b[1] - a[1]).map(([other]) => other);
  const named = namedAll.filter(other => !taken.has(key(other)))[0] ?? namedAll[0];
  if (!named) return null;
  // Round 11 (the routing seat's ruling of 5 Dec 2026, 13:40Z, on the verify of round 10). "Not in the card <asked>" is a
  // claim about what the look did NOT see, so it is said only where the look proved it: EVERY sibling that shows the
  // asked name is proven without the value's words (every text of it read, shown or not; no frame, no field's value, no
  // closed component, no words drawn by a style sheet). Otherwise nothing is said. And where the asked name is the first
  // line of a longer name on one of those siblings while another shows it too, which card the task means is not known.
  const holders = siblings.flatMap((list, at) => (list.some(title => key(title) === key(named)) ? [at] : []));
  if (holders.length === 0 || !holders.every(at => without[at])) return null;
  if (holders.length > 1 && holders.some(at => cutAt[at])) return null;
  // The card the task asks about, quoted by the words of that sibling's heading the task itself says.
  const asked = firstWords(named, said.get(key(named)) ?? 0);
  if (!asked) return null;
  // This card's own name, by its headings of the highest rank (one, on most pages). NEVER SAID (round 10): it only tells
  // whether the several places of one value are cards called the same.
  const top = heads.length ? Math.min(...heads.map(one => Number(one.level) || 7)) : 0;
  const name = heads.length ? heads.filter(one => (Number(one.level) || 7) === top).map(one => one.words).join(' / ') : titles[0];
  return { card: name, named, asked };
}

/** For each value: null (as today), or {card, named, asked} when the rule speaks (`asked` is what is said; `card`, the
 * value's own card, never is). `cards[i]`: the card around the place the look
 * showed for value i, with `also` (each OTHER card the words stand in), `loose` (a place in no card) and `more` (places
 * the look did not weigh). */
export function answerCards({ task, values, cards }) {
  return values.map((value, index) => {
    const card = cards?.[index] ?? null;
    if (!card || card.loose === true || card.more === true) return null;
    const places = [card, ...(Array.isArray(card.also) ? card.also.map(one => ({ ...one, page: card.page })) : [])];
    const said = places.map(place => placeSpeaks({ task, values, index, card: place, cards }));
    // (The words in several cards: said only where each of them is called the same, two cards of one thing. "The card" of a
    // price that stands on two products is neither of them: the third attack's O1. And each place is beside the same
    // asked card.)
    return said.every(Boolean) && said.every(one => key(one.card) === key(said[0].card) && key(one.asked) === key(said[0].asked)) ? said[0] : null;
  });
}

// ---- the finish's use of the rule (the owner's FINISHCARD wrapper) ---------------------------------------------------
// (Words as written: one form, single spaces, no case. "$49" and "49 buyers" are not the same words.)
const written = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
/** The look's cards paired with an answer's values, in the values' order: for each value the card the look noted for
 * those very words, else null. A card noted for other words is never lent to a value (the third attack's F1: "49.99
 * EUR" stood in a banner outside every card and took the card of "$49.99"). `looked`: what the finish look noted,
 * `[{ value, ...card }]`. */
export function cardsOf(values, looked) {
  const list = (Array.isArray(looked) ? looked : []).filter(card => card !== null && typeof card === 'object' && written(card.value));
  return (Array.isArray(values) ? values : []).map(value => list.find(card => written(card.value) === written(value)) ?? null);
}
// (Three values are named at most; every value the conditions hold for is found.)
export const CARD_LINE_MAX = 3;
// Words for a sentence of the engine's own: one line, no control, format, private or unassigned character (a direction
// mark, a zero-width or a tag character a person cannot see: the third attack's F4), no quote marks (a title cannot
// close the quotes it is said in, nor turn the line around); an apostrophe inside a word stays. The letters stay as
// written ("4½ oz" is not said "41⁄2 oz"). Cut with a mark, once: plain words made plain again are the same words.
// Three kinds of unseen character are spelling and stay (the third attack's G3): a joiner between two letters of a
// script written with joiners (Persian "می‌شود"), the joiner of an emoji sequence, and the three flags written with
// tag characters (England, Scotland, Wales). Every other one goes, a tag character after any other flag too.
const JOINED = '\\p{Script=Arabic}\\p{Script=Syriac}\\p{Script=Nko}\\p{Script=Mongolian}\\p{Script=Devanagari}\\p{Script=Bengali}\\p{Script=Gurmukhi}'
  + '\\p{Script=Gujarati}\\p{Script=Oriya}\\p{Script=Tamil}\\p{Script=Telugu}\\p{Script=Kannada}\\p{Script=Malayalam}\\p{Script=Sinhala}\\p{Script=Khmer}'
  + '\\p{Script=Myanmar}\\p{Script=Tibetan}';
const UNSEEN = new RegExp('(\\u{1F3F4}\\u{E0067}\\u{E0062}(?:\\u{E0065}\\u{E006E}\\u{E0067}|\\u{E0073}\\u{E0063}\\u{E0074}|\\u{E0077}\\u{E006C}\\u{E0073})\\u{E007F})'
  + `|((?<=[${JOINED}])[\\u200C\\u200D](?=[${JOINED}]))`
  + '|((?<=[\\p{Extended_Pictographic}\\p{Emoji_Modifier}\\uFE0F])\\u200D(?=\\p{Extended_Pictographic}))|\\p{C}', 'gu');
export const plainWords = (text, most) => {
  const words = `${text ?? ''}`.normalize('NFC').replace(/[\p{Cc}\u2028\u2029]+/gu, ' ')
    .replace(/([\u200C\u200D])\1+/gu, '$1').replace(UNSEEN, (all, flag, joiner, pair) => flag ?? joiner ?? pair ?? '')
    .replace(/["`\u00AB\u00BB\u2018\u201A-\u201F\u2032-\u2037\u2039\u203A\u275B-\u275E\u276E\u276F\u300C-\u300F\u301D-\u301F\uFF02]+/gu, '')
    .replace(/(?<![\p{L}\p{N}])['\u2019]+|['\u2019]+(?![\p{L}\p{N}])/gu, '').replace(/\s+/gu, ' ').trim();
  const letters = [...words];
  return letters.length > most ? `${letters.slice(0, most - 1).join('').trimEnd()}\u2026` : words;
};
// (A long number, nine digits or more of any script with at most six marks or spaces between one and the next: a card, an
// account, a phone, however it is punctuated or written: the third attack's G5 and H5.)
const LONG_NUMBER = /\p{Nd}(?:[^\p{L}\p{N}]{0,6}\p{Nd}){8,}/u;

/** What is found for an answer: `[{ value, notIn }]` (every value the conditions hold for), or null. `value` is the answer's
 * value as the caller gave it, and it is the words the look showed in its card: a value the look noted no card for under
 * its very words has none (the third attack's F1: the line quoted another line of the card). `notIn` is the card the task
 * asks about and the value does NOT stand in, in plain words: the picked sibling's heading as far as the task says it.
 * The value's own card is not named (round 10). Not said: a value too long to quote whole, and a long number in the
 * value's card title (as before round 10, its F5) or in the asked words. */
export function cardFindings({ task, values, looked }) {
  if (typeof task !== 'string' || !Array.isArray(values) || values.length === 0 || values.length > 20) return null;
  const cards = cardsOf(values, looked);
  const said = answerCards({ task, values, cards });
  const found = said.map((one, at) => {
    const card = one ? plainWords(one.card, 120) : '', notIn = one ? plainWords(one.asked, 120) : '', words = one ? plainWords(values[at], 201) : '';
    if (!card || !notIn || !words || [...words].length > 200 || LONG_NUMBER.test(card) || LONG_NUMBER.test(notIn)) return null;
    return { value: values[at], notIn };
  }).filter(Boolean);
  return found.length ? found : null;
}
/** The lines said beside an answer (the loop's details; every caller's words): one a value, each line once, three at
 * most, then how many more. Only the fact: nothing about what the task or the answer names. */
export function cardDetails(found) {
  const lines = [...new Set((Array.isArray(found) ? found : []).map(one => [plainWords(one?.value, 200), plainWords(one?.notIn, 120)])
    .filter(([words, asked]) => words && asked).map(([words, asked]) => `The page shows "${words}" in another card, not in the card "${asked}".`))];
  return lines.length > CARD_LINE_MAX ? [...lines.slice(0, CARD_LINE_MAX), `and ${lines.length - CARD_LINE_MAX} more`] : lines;
}
