# name-match: an agent's words against the names a page shows

Pure module (`src/pure/name-match.mjs`): no DOM, no I/O, no globals, no clock. One interface, `nameMatch(input)`,
takes plain JSON and answers plain JSON. The golden vectors in `tests/vectors/name-match.vectors.json` are the
contract: any implementation (JS today, Rust compiled to WebAssembly later) must give each case's `output` for its
`input`.

## Where it is used

- **partial** — `describePage` (`src/browser-page-surface-actions.mjs`), describe `{query}`: when the query has two
  words or more and no field, control, link, tab, picture or heading says them all (`matches: 0`), the items the page
  offered before the words narrowed it (labels, phrases, headings: the same unfiltered gather describe already made)
  are asked. The answer's `query` then carries `some` (at most 12: `{ kind, phrase, said }`, one per kind and name,
  the most words first), `someCount` and `unsaid`; the matched lists stay empty (FACTPLACE and the owner's hidden-words
  look still see 0 matches). The agent's line (`client-render.mjs`) reads
  `query "Freejazz Big Band Modern": 0 matches — no one item says all its words; 3 say some: control "Big Band" ·
  control "Freejazz" · control "Modern"`, and `· none says "webinars"` for words no item says.
- **twins** — `hoverByLabel` (the same file): when the hover's words (after `within`) name two to four candidates and
  they are one thing said twice, the first is hovered instead of asking which (`pick` still chooses), and the answer
  says how many were one (`twins: 2`).

**Why (17 Oct 2026, TURNS-FORENSICS-2026-10-17 fixes 7–8; jqueryui-menu-jazz, travelweekly, chakra: about 3 turns,
and 1 of hover).** describe `{query:"Freejazz Big Band Modern"}` after a hover opened a menu answered `0 matches`:
the agent described the whole page to find the three items. `{query:"Resources Events Webinars"}` and
`{query:"Photos by Luca Bravo"}` answered the same. hover `"Resources"` on a travel site's menu asked which of a
button and a link — the menu item's opener and its link to the same place, side by side in one item — and the agent
spent a turn on `pick: 0`.

## Operations

| op | input | output |
|---|---|---|
| `partial` | `{ query, items: [{ text }], limit? }` | `{ some, shown: [{ at, said }], unsaid, covered }` |
| `twins` | `{ candidates: [{ label, region?, context? }], holder?: { apart, words, page } \| null }` | `{ twins, of }` |

Anything else answers `{ error: 'unknown_op' }`. A malformed input answers `{ error: 'bad_input' }`: `query` not a
string, `items` not a list (at most 4,000) of objects with a string `text`, `limit` not a whole number from 1 to 24
(default 12); `candidates` not a list (at most 64) of objects with a string `label` and `region`/`context` absent,
null or strings; `holder` neither absent, null nor an object with whole numbers `apart` and `words` and a boolean
`page`.

## Rules

Words are read as a person reads them: NFKC, one case, whitespace runs as one space, trimmed.

**`partial`:**
- The query's words: split at spaces, each once. Fewer than two: `{ some: 0, shown: [], unsaid: [], covered: false }`
  (a one-word query matches or does not).
- The words asked: those of two letters or more that are not stop words (`a`, `an`, `the`, `of`, `by`, `in`, `on`,
  `at`, `to`, `for`, `and`, `or`, `with`, `from`, `is`, `are`, `as`, `its`, `it`, `this`, `that`, `these`, `those`,
  `into`, `over`, `under`, `via`, `per`); when none is left, all the query's words.
- An item says a word when one of its words starts with it: the word stands at the start of the item's words or
  after a character that is no letter or digit ("band" in "Bandstand", never "events" in "prevents" — a stricter
  reading than describe's own all-words query, which a partial list never replaces). An empty item says nothing.
- `some`: how many items say one asked word or more. `shown`: of those, the most words said first, then the page's
  order, at most `limit`, each `{ at, said }` (its index in `items`, how many words it says). `unsaid`: the asked
  words no item says, in the query's order. `covered`: the shown items together say every asked word.

**`twins`:**
- `of`: how many candidates. Fewer than two or more than four: `{ twins: false, of }` (five alike are a list).
- `twins` is true when every candidate has the first one's label (not empty), region and context, and that context
  is not empty (two `Share` buttons with no item words known may stand far apart) — and one small item holds them
  all: `holder` (their nearest common holder, as the page read it) is given, is not the page itself (`page`: its body
  or root), stands at most three levels above each of them (`apart`) and says at most 1,000 characters (`words`).
  Absent or null: no twins.

**Why the holder (17 Oct 2026, after the review).** A header's and a footer's "Resources", each alone in its list
item, have one label, one region (navigation) and one context (each item's words are its own label): the rule took
them for one thing and hovered the first without a word. An item's opener button and its link side by side share
their list item one level up; a header's and a footer's links share only the page.

## What the caller does with them

- describe asks `partial` only when there are no matches, the query has two words or more, and its foreground-controls
  variant is off; it dedupes the shown items by kind and name and keeps 12.
- hover asks `twins` only when no `pick` is given; `context` is each candidate's own region's words (`peerRegions`,
  read for every candidate when several match). Their holder (`commonHolder`, beside `ONE_ITEM` in
  `src/browser-page-surface-actions.mjs`: bounded at 64 levels; its words read only for a holder near them that is
  not the page) is read only when their words alone would allow twins (the rule asked first with the most lenient
  holder), within a second of the hover's time.
