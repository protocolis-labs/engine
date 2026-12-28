// `help {topic}`: the agent reference (AGENT-REFERENCE.md), a part at a time.
//
// An op asked for by its name is answered with its own entry — its row of a table (under the
// table's head, with the section's paragraphs that open by naming it), its item of a list (with
// the items under it), or the paragraphs from its signature ("`describe {links?, query?}` → …") up
// to the next op's — not the whole section it shares with other ops: what an agent looks up is one
// op, and the answer stays in its context for the rest of the task. Any other word is answered with
// the sections whose titles say it, else the first whose text does; no topic, with the titles.

import { readFileSync, existsSync } from 'node:fs';
import { loadSiteRouterSettings } from './apc-site-router-settings.mjs';

// Gear 3 consumes the existing agent card verbatim. Read only when requested;
// ordinary help and the disabled drive gain no file read or asynchronous hop.
export function readAgentCard() {
  const text = readFileSync(new URL('../research/experiments/exp239-warm-session-owner/AGENT-GUIDE.md', import.meta.url), 'utf8');
  return projectReferenceFeatures(text, { siteOperations: existsSync(new URL('./apc-site-router.mjs', import.meta.url)) && loadSiteRouterSettings().enabled === 'on' });
}

const BOUND = 6_000;

// Discovery stays small; individual option lookups retain the full reference.
const OPTIONS_HELP = `## options

Options more, positions, frames, near and autoreturn set true stay on for this session's later commands of that kind; set false to turn them off.
- more:true — describe: foreground controls (alias full:"controls").
- positions:true — scroll, extract: visible grid row positions and declared totals.
- frames:true — describe, find, read: visible frame identity and disambiguation.
- near:true|"words" — find: nearby candidates and coverage on a miss; text stays exact.
- autoreturn:true — eval: safely return a statement body's final expression (on the account lane too).
- delta:true — describe: changes since previous describe in this session; APC_CONSUMER_ID keeps baseline across separate CLI calls; full:true restores full view.
- pages:N (positive integer) — extract: clicks through up to N pages including current (max 10, 45s); leaves browser on last page read.
more, positions, frames and autoreturn apply only when asked, for every caller; help <option> gives details.`;

// FRAMEPROBE (17 Oct 2026, devf-virtual-grid-01): `help frames` answered the
// options above, and nothing said how to act inside a frame. Its own entry.
const FRAMES_HELP = `## acting in frames

A frame a person sees (an embedded app, a docs page's live demo, a form from another site) is a document of its own. The looks reach it by themselves, the page's own document first, and a hit in one names it (\`frame\`).
- describe lists the shown frames (\`frames\`), each by its title or name and its first words.
- read adds each shown frame's text under \`[frame name]\`; \`read {frame}\` reads that one alone (its name, title or zero-based index). \`framesCut\` says frame text was cut.
- find {text, frame?}: words in frames too; each hit names its frame.
- clickPhrase, fill, press and hover reach controls in frames.
- scroll {frame, to?} turns that frame's own scroller: toward words, the one that holds them; to "bottom" or "top", the one under the frame's middle. Without frame, words only one shown frame holds turn that frame (the reply names it); words several frames hold turn nothing (the reply lists them: name one). A scroll that did not do its work names a shown frame's scrollers.
- frames:true — describe, find, read: each frame's identity, to tell two alike apart.
A frame that does not answer in time or is still loading is let go and said (\`cut: "frames"\`, \`framesUnread\`); frames the page writes itself (about:blank, srcdoc, blob:, a rich-text editor's) are read and acted on like any other, each as the origin its own document reports.`;
const FRAMES_TOPICS = new Set(['frames', 'frame', 'iframe', 'iframes']);

const PASSKEY_SECTION = 'Private API keys and broker transfers (2)';
const PASSKEY_TOPICS = new Set(['passkey', 'passkeys', 'webauthn']);

// Feature-marked additions live beside the original reference text so disabled
// features preserve the original help bytes without a duplicate reference file.
// Supports both whole sections and inline signature/sentence additions.
export function projectReferenceFeatures(text, features = {}) {
  const active = { 'site-operations': false, ...features,
    ...(Object.hasOwn(features, 'siteOperations') ? { 'site-operations': features.siteOperations } : {}) };
  return String(text ?? '').replace(/<!-- apc-feature:([a-z][a-z0-9-]*) -->(?:\r?\n)?([\s\S]*?)<!-- \/apc-feature:\1 -->(?:\r?\n)?/gu,
    (_, feature, content) => active[feature] === false ? '' : content);
}

export function referenceSections(text) {
  return projectReferenceFeatures(text).split(/\n(?=## )/u).slice(1)
    .map(section => ({ title: section.split('\n')[0].replace(/^##\s+/u, '').trim(), body: section.trim() }));
}

// A section's parts: its paragraphs (a blank line ends one), each item of a list (with its
// continuation lines and the items under it), and each table whole.
function partsOf(body) {
  const parts = [];
  let current = null;
  let fenced = false;
  for (const line of body.split('\n').slice(1)) {
    if (/^```/u.test(line)) fenced = !fenced;
    const kind = fenced || /^```/u.test(line) ? 'text'
      : /^\|/u.test(line) ? 'table' : /^- /u.test(line) ? 'item' : /^\s*$/u.test(line) ? 'blank' : 'text';
    if (kind === 'blank' && !fenced) {
      current = null;
      continue;
    }
    const continues = current !== null && (kind === current.kind
      ? kind !== 'item' : current.kind === 'item' ? /^\s/u.test(line) : kind === 'text' && current.kind === 'text');
    if (!continues) {
      current = { kind, lines: [] };
      parts.push(current);
    }
    current.lines.push(line);
  }
  return parts.map(part => ({ kind: part.kind, lines: part.lines, text: part.lines.join('\n') }));
}

const signatureOf = text => text.match(/^(?:- )?`([A-Za-z][A-Za-z0-9]*)(?:`| |\{)/u)?.[1] ?? null;

// The op's own parts in one section: its table rows (under the table's head,
// with the paragraphs that open by naming it), its list item, or the
// paragraphs from its signature to the next op's; null when it has none.
function entryIn(section, word, bound = BOUND) {
  const parts = partsOf(section.body);
  const kept = [];
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index];
    if (part.kind === 'table') {
      const [head, rule, ...rows] = part.lines;
      const own = rows.filter(row => row.match(/^\|\s*`([^`]+)`\s*\|/u)?.[1]?.toLowerCase() === word);
      if (own.length > 0) {
        kept.push([head, rule, ...own].join('\n'));
        // The section's paragraphs that open by naming the op ("**Pickers.** `fill` on …").
        for (const other of parts) {
          if (other.kind === 'text' && other.text.slice(0, 100).toLowerCase().includes(`\`${word}\``)) kept.push(other.text);
        }
      }
    } else if (signatureOf(part.text)?.toLowerCase() === word) {
      kept.push(part.text);
      if (part.kind === 'text') {
        // Its paragraphs go on until another op's signature opens one.
        for (let next = index + 1; next < parts.length; next += 1) {
          const following = parts[next];
          if (following.kind !== 'text' || (signatureOf(following.text) ?? word).toLowerCase() !== word) break;
          kept.push(following.text);
          index = next;
        }
      }
    }
  }
  if (kept.length === 0) return null;
  const more = `\n\n(all of "${section.title}": {"op":"help","topic":"${section.title}"})`;
  return `## ${section.title}\n\n${kept.join('\n\n')}`.slice(0, bound - more.length) + more;
}

// The op's entry: first in a section whose title names it, then anywhere (a
// paragraph elsewhere that opens with its name is only a mention, so the
// section titled with it is pointed to); a titled section with no entry of
// its own answers whole.
function opEntry(sections, word, bound = BOUND, rendered = sections) {
  const current = section => rendered.find(candidate => candidate.title === section.title) ?? section;
  if (!/^[a-z][a-z0-9]*$/u.test(word)) return null;
  const titled = sections.filter(section => section.title.toLowerCase().split(/[^a-z0-9]+/u).includes(word));
  for (const section of titled) {
    const entry = entryIn(section, word, bound);
    if (entry !== null) return entryIn(current(section), word, bound) ?? entry;
  }
  for (const section of sections.filter(section => !titled.includes(section))) {
    const entry = entryIn(section, word, bound);
    if (entry === null) continue;
    if (titled.length === 0) return entryIn(current(section), word, bound) ?? entry;
    const own = `\n(its own section: {"op":"help","topic":"${titled[0].title}"})`;
    return (entryIn(current(section), word, bound) ?? entry).slice(0, bound - own.length) + own;
  }
  return titled.length > 0 ? current(titled[0]).body.slice(0, bound) : null;
}

// { topics } with no topic; { text } for what the topic names; { missing: true, topics } for none.
// `bound`: the characters the answer may take (6,000), less when a caller adds words of its own.
export function referenceHelp(text, topic, { bound = BOUND, legacyText = text } = {}) {
  const sections = referenceSections(text), legacy = referenceSections(projectReferenceFeatures(legacyText, { replay: false }));
  const topics = sections.map(section => section.title);
  const word = typeof topic === 'string' ? topic.trim().toLowerCase() : '';
  if (word.length === 0) return { topics };
  // Option names must not fall through to incidental prose (or a feature's
  // legacy location). Keep their complete reference section reachable.
  const options = sections.find(section => section.title === 'options');
  if (options && word === 'options') return { text: OPTIONS_HELP.slice(0, bound) };
  // Passkeys (D-526) live in a late section whose title repeats an earlier,
  // longer one, so no legacy lookup moves; their own words route to it.
  const passkeys = sections.find(section => section.title === PASSKEY_SECTION);
  if (passkeys && PASSKEY_TOPICS.has(word)) return { text: passkeys.body.slice(0, bound) };
  if (FRAMES_TOPICS.has(word)) return { text: FRAMES_HELP.slice(0, bound) };
  // WARM RECORDING (release A, brief v1.5 V2): `compact` is the engine's command; its own paragraph answers it (first
  // line: not the agent's own conversation compaction). Where that paragraph is not in the reference, as before.
  if (word === 'compact') {
    const own = text.split(/\n\s*\n/u).find(paragraph => paragraph.startsWith('`apc compact` ('));
    if (own) return { text: own.slice(0, bound) };
  }
  if (options && ['levers', 'more', 'positions', 'near', 'autoreturn', 'delta', 'pages', 'op'].includes(word))
    return { text: options.body.slice(0, bound) };
  const lookup = (pool, rendered = pool) => {
    const entry = opEntry(pool, word, bound, rendered);
    if (entry !== null) return entry;
    const titled = pool.filter(section => section.title.toLowerCase().includes(word));
    const found = titled.length > 0 ? titled : pool.filter(section => section.body.toLowerCase().includes(word)).slice(0, 1);
    return found.length ? found.map(section => (rendered.find(current => current.title === section.title) ?? section).body).join('\n\n').slice(0, bound) : null;
  };
  // Choose with the legacy text, then render that same entry/section with its
  // enabled inline additions. Feature sections answer only new lookups.
  const features = sections.filter(section => !legacy.some(old => old.title === section.title));
  const replayTopics = new Set(['replay', 'recipe', 'record', 'recorded', 'resume']);
  const replaySection = features.find(section => section.title === 'replay a recorded procedure');
  if (replaySection && replayTopics.has(word)) return { text: lookup([replaySection]) ?? replaySection.body.slice(0, bound) };
  const explicit = features.filter(section => lookup(legacy) === null && (section.title.toLowerCase() === word
    || section.body.split('\n').some(line => line.startsWith('`' + word + ' {'))));
  if (explicit.length) return { text: lookup(explicit) };
  const original = lookup(legacy, sections);
  if (original !== null) return { text: original };
  const answer = lookup(sections);
  return answer === null ? { missing: true, topics } : { text: answer };
}
