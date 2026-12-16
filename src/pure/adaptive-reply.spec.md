# adaptive-reply: heavy pages compact, with a pointer to the rest (ADAPTIVE30)

Pure module (`src/pure/adaptive-reply.mjs`): no DOM, no I/O, no globals, no clock. Plain JSON in, plain JSON out. The
golden vectors in `tests/vectors/adaptive-reply.vectors.json` are the contract: each case names its function (`fn`),
and any implementation (JS today, Rust compiled to WebAssembly later) must give the case's `output` for its `input`.

## Why

In the 30 Oct race traces, page text from `read` was about half of APC's reply characters, `extract` rows about a
ninth, and the `describe` listing about a tenth. Each reply's characters are prompt tokens on every later turn, and
`read` text was almost never quoted later (4 of 349 lines). The listing is why APC needs fewer turns on heavy sites:
this rule never touches it. One `eval` that returned every image's data URL cost 30,036 characters in one turn.

## Where it is used

Only under the person's setting `engine.replies: "adaptive"` (absent or `"full"`: off; `APC_REPLIES` in the owner's
environment wins, for tests and measurements). The owner passes `"off"` or `"adaptive"` as `setting`.

- `read` (alone, in a batch, or as a `then` view): a heavy page's text is cut by `readCut`, from the top of the
  page's main content, and the reply carries `more`; the client prints `readPointer(more)` after the text.
- `extract` (alone or as a `then` view), after its pages, bounds and coverage: a heavy list is cut by `rowsCut`; the
  client prints `rowsPointer(more)` after the rows.
- `eval`: the value's long data runs are elided by `dataElision`; the reply carries `elided`; the client prints
  `elisionPointer(elided)` after the value.

## `read {from}`

`from` is a nonnegative safe-integer character offset into the selected source text. Full mode ignores adaptive
arguments with the base warnings. A pointer retains `scope` (main/body), `end` (the full reply's end), and caller
`frame`, `frames`, `show`, and `lease`. Scope is chosen once using complete source sizes, never remaining windows.

An ordinary explicit `from` without `end` selects the source window before the runtime's character cap, then
applies the caller's `limit` (or the usual default). Its truncation and next pointer describe that source window;
the default full reply's 16,000-character end does not restrict it. Reaching the source end is not truncation.
Its pointer preserves an explicit `limit` and counts only the next command's bounded delivery; `remainingCharacters`
separately counts the remaining source. A line limit uses a view-preserving read of the next window to count its
characters; if that read fails, `characters` is null and the pointer omits the numeric claim.

A heavy cut plus ONE continuation returns exactly the text the default full reply would carry (at most 16,000
characters). The pointer counts only that remainder, without an at-least suffix. The continuation rereads the same
selected source, returns the whole bounded remainder without another delivery cut, and retains full mode's own
truncation facts. Explicit smaller limits remain respected and produce another exact pointer inside the same end.
For these end-bearing continuations, full mode's truncation/find behavior remains beyond the full reply's end;
their pointers do not promise later page content.
These are reads of a stable page, not snapshot handles.

The ordered reader still places main/article first and retains selected content and sidebar deferral. If doing so
changes the full reply's text, the default reply is left whole: a reordered prefix cannot concatenate back to the
legacy full reply. Explicit limited/offset reads can still request ordered text. Light pages keep legacy bytes.

## Operations

| fn | input | output |
|---|---|---|
| `adaptiveReply` | `{op, asked, weight: {textChars, rows, elements}, class, setting}` | `null` or `{readLimit, rowsShown}` |
| `readCut` | `{text, readLimit, sourceCut?, ask?: {frame?, frames?, show?, lease?, scope?, end?}}` | `null` or `{text, unit, truncated, shown?, of?, more: {characters, from, atLeast?, read?: {frame?, frames?, show?, lease?, scope?, end?}}}` |
| `readPointer` | `more` | the pointer line, or `null` |
| `rowsCut` | `{answer, rowsShown, ask}` | `null` or the answer cut, with `shown` and `more: {rows, extract}` |
| `rowsPointer` | `more` | the pointer line, or `null` |
| `dataElision` | `{value, source, setting}` | `null` or `{value, runs, characters}` |
| `elisionPointer` | `{runs, characters}` | the pointer line, or `null` |

## Rules

**`adaptiveReply`** — `null` (the reply exactly as it is) unless every one of these holds:
1. `setting` is `"adaptive"`.
2. `op` is `"read"` or `"extract"`.
3. The agent asked no amount or place of its own. `read`: no `limit`, no `from`. `extract`: no `limit`, `offset`,
   `from` (the page's own data), `rows`, no `pages` over 1, no `positions: true`, no `keys: true`.
4. The page is heavy for the caller's class (`class` is the caller's effective class; anything else is `unknown`):

| class | read heavy over (characters) | read cut to | list heavy over (rows) | list cut to |
|---|---|---|---|---|
| strong | 6,000 | 4,000 | 15 | 10 |
| standard | 9,000 | 6,000 | 20 | 15 |
| light | 12,000 | 8,000 | 30 | 20 |
| unknown | 12,000 | 8,000 | 30 | 20 |

   `weight.textChars` is the read's text as APC read it (main content, else body, with visible frames' text after it),
   `weight.rows` the records the full answer carries. `weight.elements` is accepted and not used by any bar.
5. Then `read` answers `{readLimit, rowsShown: null}` and `extract` `{readLimit: null, rowsShown}`.

**`readCut`** — `null` when the text is no longer than `readLimit`, or when only whitespace would be left out (and the
reader did not cut the page itself). Else the first `readLimit` characters, ended at the last line break in the window's
last quarter (else its last whitespace there, else at `readLimit`): `text` includes that break, and `more.from` is the offset immediately after it, so the two parts together are the whole and nothing is shown twice. `ask` carries the original read scope (`frame`, `frames`, `show`) into `more["read"]` when present, so the continuation reads the same scope. `shown` and
`of` are the text's characters as read-limit says them; with `sourceCut` they are left out and `more.atLeast` is true.
`more.characters` is the characters from `more.from` to the end of what was read.

**`readPointer`** — `<N> more characters: read {"from": <offset>} · find {"text": "<words>"}`, N grouped by thousands
(`N+` when `atLeast`; `more characters` when N is 0). When `more["read"]` is present, its scope arguments precede `from` in the read command. `<words>` is literal: the agent's own words go there.

**`rowsCut`** — `null` when the answer holds no more than `rowsShown` records, or when its records are not one plain
run from the list's first (`nextOffset`, `offset`, `from: "data"`, several `perPage`, grid `firstRow`, `recordKeys`), or when the ask supplies a min/max `where` range or a date-named `sort`, or the answer reports bounds or date sorting. These collections can have a different count and continuation semantics.
Already incomplete answers (`truncated`, `complete: false`, or a count larger than returned records) are left
unchanged. Otherwise the answer keeps its metadata and its first `rowsShown` items/rows, with `shown: rowsShown`
and `more: {rows, extract}`. The remainder is exactly the hidden records of this answer, not the collection count;
`extract` retains the original ask plus `offset: rowsShown` and `limit: hidden`.

**`rowsPointer`** — `<M> more rows: extract {<ask>, "offset": <n>, "limit": <M>}`.

**`dataElision`** — `null` unless `setting` is `"adaptive"`, a conservative token scan finds no `slice`, `substring`, or `substr` identifier or string token. Numeric and literal-string bracket access can be scanned; dynamic computed properties, escapes, templates, slash expressions, unbalanced delimiters, and otherwise uncertain tokens preserve the value. Missing source is preserved. Something must be elided. Every string in the
value (64 levels deep at most, 100,000 values at most) has each `data:` URL longer than 512 characters (to its first
space, quote, bracket or angle) replaced by `[data:<type>;<params>;base64 … N characters elided]`, then each run of
the base64 alphabet (`A–Z a–z 0–9 + / _ -`, with `=` padding) longer than 512 by `[base64 … N characters elided]`.
`runs` counts them, `characters` the characters taken out. Not page- or class-keyed.

**`elisionPointer`** — `elided: <k> long data run(s) (<N> characters) — eval returning the value's .length, or a
.slice(start, end) of it, reads it (an eval with .slice is answered whole)`.

## Thresholds: why these

- A full read is 16,000 characters (about 4,000 tokens). The bars start where the brief set them (text over 6,000
  for a strong model; over 12,000 for a light or undeclared one), with `standard` between.
- The cut targets up to 8,000 characters for light and undeclared models, who lean on the full view and follow
  pointers less; a strong model targets up to 4,000 (about 1,000 tokens). A nearby line or word boundary may make
  either cut shorter, down to three quarters of its limit.
- Lists: a results page shows 10 to 25 records; over 15 (strong) or 30 (light) a list is long, and the first 10 or
  20 are the ones a person reads first (and, sorted, the ones asked for).
- Data runs: over 512 characters no model reads base64; the length or a slice is one call away.
