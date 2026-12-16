# wordless-name: what a control or a link that shows no words is called

Pure module (`src/pure/wordless-name.mjs`): no DOM, no I/O, no globals, no clock. One interface, `wordlessName(input)`,
takes plain JSON and answers plain JSON. The golden vectors in `tests/vectors/wordless-name.vectors.json` are the
contract: any implementation (JS today, Rust compiled to WebAssembly later) must give each case's `output` for its
`input`. The function is self-contained (every rule and word list is declared inside it): the page's reading inlines
its source (`__APC_WORDLESS_NAME__`, `composeSecretPageFunction` in `src/browser-kernel-surface-model.mjs`). The
surface model keeps a single local dependency (`canonical-json`; the levers' harness loads it alone), so it holds a
verbatim copy of the function (`pageWordlessName`) rather than importing this file;
`tests/pure-wordless-name-vectors.test.mjs` checks the copy is this module's own source, byte for byte, so the page
and this module never disagree. Its rules and word lists are built once for each copy of the function and kept on the
function itself (`wordlessName.rules`): constants, so no answer depends on an earlier call — and the page's reading,
which asks for every control and link it names, builds them once per read instead of once per call (17 Oct 2026,
after the review: the widget reader's name for a control its whole cascade cannot name cost about 50 µs a call in
Node, against 5 µs before the rules moved here; now 7–9 µs).

## Where it is used

`gatherSurfaceFacts` (`src/browser-kernel-surface-model.mjs`), describe's reading of the page, lists every link a
person can see. A link whose accessible name is empty — no words shown, no label, no title, no picture's alt — was
left out until now. For such a link (the first 120 of a page) the reading gathers what it holds and asks this module
(`op: 'link'`):

- **hidden**: its words a person cannot see now (`readControlText` with no looks: a caption the page hides until a
  viewer opens), as an activation's hidden words name it;
- **icon**: when it holds no such words, the widget reader's name for a wordless control (`widget.iconName`: its
  tooltip, its sprite, its icon's class, its developer's token, its picture's file, a hidden label beside it), with
  where it came from;
- **twinNamed**: whether a link to the same address (its fragment left out) that says words stands in the same small
  item: up to four holders up, while a holder holds at most eight links.

The link's line then says how it was named: `link "ada lovelace unsplash" (no words: named by its file) → …`
(`client-render.mjs`), as a control's line already did. clickPhrase presses such a link by that name: by its words
(hidden ones too) on the text path, by its file or icon through the wordless-control path (`#iconNamedPress`, the
same `iconName`). clickPhrase's answer for words no control says (`asText`, `phraseAsTextSource`) names the controls
of their item the same way.

**Why (17 Oct 2026, TURNS-FORENSICS-2026-10-17 fix 1, d4-lightbox-counter, about 13 agent turns).** On a lightbox
demo's home gallery (five picture links: `alt=""`, a caption the page hides) describe listed none of the pictures;
clickPhrase on the credit line ("Photos by …") found no control in its item; the agent read the markup by eval,
tried the file's name, pressed Tab from a link (3 s waiting for a field), and opened the photo at last by focusing it
with a script.

The widget reader (`widgetReadSource`, the same file) takes this module's rules for its own naming of a wordless
control (`iconName`, used by describe's controls and by clickPhrase's wordless-control press, `iconTargetsSource`):
a developer's token read as words (`words`), an icon's name in its classes (`tokens`, `classes`), and what names a
control nothing else names (`fallback`).

**Why (17 Oct 2026, TURNS-FORENSICS-2026-10-17 fix 4, d4-primereact-albums-carousel, about 6–8 turns).** A component
library's carousel arrows were listed as `control "only" (no words: named by its icon)` — the button's own layout
class `p-button-icon-only` was read before the icon it holds (`p-icon p-icon-chevron-right`) — and twenty controls
of the same page as `control "surface"`: utility classes (`text-sm text-surface-500`, `border border-surface`) read
as an icon family and its name. clickPhrase "only" within "Last Played" then matched the four arrows of the page,
the disabled one among them, and pick had to decide; the agent read the buttons by eval.

**After the review (17 Oct 2026, verdict fix_then_ship).** Picture links had crowded the page's own links out of
describe: a link to an image file ranked as a download (1, or 1.5 named by its file), ahead of every worded link of the
main content (2), the page (3) and its chrome (4) — on the lightbox demo's home the compact describe's eight link
slots held five hidden captions and two `link "thumb"`, and "Documentation and examples" fell into "21 more links".
`linkRank` now ranks such a link as a link of its region, half a step after the worded ones. A control only its part
or place names (`previous`/`next` of a carousel's wordless arrows, a `data-part="close-trigger"`'s `close`) had won
clickPhrase over a worded control whose name only holds the words (a results pager's "Next ›"); `tier` marks those
names, and clickPhrase reaches them last. And a control whose own class names its action (`icon-delete` around
feather's `feather-trash-2`) is named by it again, before the icon it holds — which brought back a name the day's
order had removed: a component's own slot class read first (MUI's `MuiIconButton-root`, Mantine's
`mantine-ActionIcon-root`) named the control `root`. A token whose icon word sits inside a component's name written
as one word (`MuiSvgIcon`, `MuiIconButton`, `ActionIcon`) names no icon now, and an icon component's test id on the
icon a control holds (MUI's `data-testid="DeleteIcon"`) names it (`testid`).

## Operations

| op | input | output |
|---|---|---|
| `link` | `{ words?, hidden?, icon?: { name, from } \| null, twinNamed? }` | `{ keep: true, name, from? }` or `{ keep: false }` |
| `controlText` | `{ value }` | `{ words }` (symbol-only text: `''`) |
| `words` | `{ value, strict? }` | `{ words }` |
| `testid` | `{ value, held? }` | `{ words }` (`''`: none) |
| `tokens` | `{ tokens, legacy? }` | `{ name }` (`''`: none) |
| `classes` | `{ lists, legacy? }` | `{ name, at }` (`at`: the list that named it; `{ name: '', at: null }`: none) |
| `fallback` | `{ part?, slot?, place?: { at, of } \| null, legacy? }` | `{ name, from }` or `{ name: null }` |
| `carousel` | `{ words }` | `{ carousel }` |
| `tier` | `{ from }` | `{ tier: 'named' }` or `{ tier: 'fallback' }` |
| `linkRank` | `{ foreground?, download?, fileLike?, region?, unworded? }` | `{ rank }` |

Anything else answers `{ error: 'unknown_op' }`. A malformed input answers `{ error: 'bad_input' }`: `words` or
`hidden` not a string (absent or null: none), `twinNamed` not a boolean, `icon` neither null nor an object with a
string `name` and a string `from`; for `testid`, `value` not a string or `held` not a boolean (absent: the control's
own); for `carousel`, `words` not a list (at most 512) of strings; for `tier`, `from` not one of the sources below; for `linkRank`, a flag that is not a boolean, or `region` not
one of `main`, `page`, `dialog`, `nav` (absent or null: `page`).

## Rules

Words are read as a person reads them: NFKC, whitespace runs as one space, trimmed.

**`controlText`** keeps a control's own text when it contains a Unicode letter or number. Symbol-only text
(`↗`, `•`, `×`, `☰`, punctuation or emoji) answers `words: ''`, so the existing title, ARIA and icon naming
tiers can name it. Mixed text (`Save •`) and numeric labels (`1`) keep their exact normalized words. This operation
is for control naming; it does not change rendered text, field values or phrase matching.

**`link`**, in order:
1. `words` (the link's own words) say something: `{ keep: true, name: words }` — a named link, as ever.
2. `twinNamed`: `{ keep: false }` — a card's thumbnail beside its title is that title link's destination, said once
   by its words.
3. `hidden` says something: `{ keep: true, name: hidden }` (no `from`: they are words, as a control's hidden words
   are its name).
4. `icon.name` says something, at most 80 characters, and `icon.from` is one of `describedby`, `tooltip`, `sprite`,
   `icon`, `data-icon`, `testid`, `name`, `id`, `file`, `hidden-label`, `part`, `place`: `{ keep: true, name, from }`.
5. Else `{ keep: false }`: nothing names it; it stays unlisted.

**`words`** (a developer's token: a class's, a test id's, a sprite's, a file's): its parts split at `-`, `_`,
`:`, whitespace and a lower-case letter before a capital, lower-cased; a generated word (holding a digit, or four
letters or more with no vowel) is left out — with `strict`, any generated word makes the whole value no name (a
framework's id); a structural word (`btn`, `button`, `icon`, `svg`, `wrapper`, `trigger`, `primary`, `outline`, `sm`,
`active`… the list in the module) is left out; at least one word of three letters (or `x`) must remain; the first four
words, joined by spaces.

**`testid`**: the control's own test id (`held` absent or false): its `words`, as above. A node the control holds
(`held: true`): only an id whose words hold an icon word (`icon`, `icons`, `glyph`, `glyphs`, `symbols`) names it —
an icon component's (`DeleteIcon` → `delete`, `MoreVertIcon` → `more vert`, `icon-close` → `close`) — and then by its
`words`; any other held id (a badge's, a wrapper's) answers `''`.

**`tokens`** (one class list, at most 256 tokens, the first 24 read), in the list's order, the first token that names:
- skipped now (not with `legacy`): a token holding `:`, `[`, `]`, `(`, `)`, `!`, `/`, `.` or `#` (a variant or an
  arbitrary value: `hover:…`, `[&_i]:…`, `size-8!`, `px-2.5`); a token whose second part is `btn` or `button` unless
  its first part says icon (a button's style token: `ant-btn-circle`, `p-button-secondary`);
- a token `prefix-rest` (the prefix before the first `-`) names `rest` cleaned when it is an `i-` token
  (`i-set-name`: the part after the set), or of a family — another token is the prefix itself, or the prefix with at
  most two more letters and no dash, or `prefix-<modifier>` — or its prefix holds `icon` (or is an icon word: `icon`,
  `icons`, `glyph`, `glyphs`, `symbols`); else an icon word inside the token names what follows it
  (`p-icon-chevron-right` → `chevron right`). Now a utility framework's family (`bg`, `text`, `border`, `ring`, `p`,
  `m`, `w`, `h`, `size`, `rounded`, `flex`… the list in the module) is never a family, and an icon word inside a
  component's name written as one word — the part of the token (between `-`, `_`, `:` or spaces) that holds the icon
  word has `Icon` after a letter or digit, or before a capital (`MuiSvgIcon-root`, `MuiIconButton-sizeMedium`,
  `css-i4bv87-MuiSvgIcon-root`, `mantine-ActionIcon-root`) — says which component the token styles, and what follows
  is its slot or modifier: no name (not with `legacy`, which read `root` there);
- cleaning `rest`: leading modifiers dropped (sizes, styles, layouts: `lg`, `2x`, `fw`, `solid`, `outline`, `button`,
  `btn`, `icon`, `o`… and now `only`), trailing `line`, `fill`, `outline`, `filled`, `solid`, `o`, `alt` dropped; a
  modifier left alone names nothing; else its `words`.

**`classes`**: `tokens` over each list in order (the widget reader sends a control's own list first, then its icons',
in the page's order); the first that names answers, with its index.

**`fallback`**, in order:
1. `part` (`data-part`), else `slot` (`data-slot`): its `words`, unless every word is structural (`root`,
   `trigger`, `item`, `content`, `control`… the list in the module) → `{ name, from: 'part' }`;
2. `place` with `of` exactly 2 (the control is one of a carousel's two wordless controls, in the page's order):
   `previous` for `at` 0, `next` for `at` 1 → `from: 'place'`;
3. `legacy` (the name the class rule gave it before 17 Oct 2026) → `from: 'icon'`, so a control once listed never
   drops out of describe;
4. else `{ name: null }`.

**`carousel`**: whether a holder's words — its role description's, its `data-scope`'s and its classes', each read
as `words` splits them — hold, whole, one of `carousel`, `slider`, `slideshow`, `swiper`, `slick`, `splide`, `glide`,
`flickity`, `embla`, `siema`: the holder whose two wordless controls `fallback`'s `place` names.

**`tier`**: a name whose `from` is `part` or `place` (fallback's first two steps) says what the control is in its
component, not what a person reads on it: `{ tier: 'fallback' }`; any other source (`describedby`, `tooltip`,
`sprite`, `icon` — the legacy name too —, `data-icon`, `testid`, `name`, `id`, `file`, `hidden-label`):
`{ tier: 'named' }`.

**`linkRank`** (where a link stands in describe's list; lower first, the page's order within a rank):
1. `foreground` (what an action just opened): 0;
2. `download` (marked so), or `fileLike` (its address names a file) when the link says words: 1;
3. else its region: `main` 2, `page` or `dialog` 3, `nav` (navigation, header, footer, aside) 4;
4. `unworded` (no words a person sees: named by words out of sight, its file or its icon): half a step more — and its
   address alone never makes it a download (a gallery's picture leading to its full-size file is a link of its
   region: main 2.5).

## What the caller does with them

- describe ranks every link by `linkRank` (`gatherSurfaceFacts`; a link named here carries `unworded: true` in the
  page's facts, never in the model), and ranks them again after the frames merge (`rankDescribeLinks` in
  `src/browser-page-surface-actions.mjs`, the same rule: `tests/wordless-names.test.mjs` holds the two equal). A
  link that says no words is counted apart (`wordlessTotal`): describe's list-line look (a page whose own content is
  a list of records) is asked for by its links that say words.
- Only the first 120 wordless links of a page are looked at (each costs a holder walk and the widget reader). Their
  words out of sight are `readControlText`'s with no looks, which leaves out a `<noscript>` that holds only text (its
  markup, while scripts run: a lazy-loaded thumbnail's fallback `<img src=…>`), as `imageControlName` does when it
  asks whether a control says words (so a picture's alt names the link again).
- The widget reader reads a control's own classes, then its icons' (its first 24 descendants: the order before 17 Oct
  2026 — for a day its icons' came first, and `icon-delete` around `feather-trash-2` became "trash"), then the rest of
  its cascade (data-icon, its own test ids, a held icon's test id by `testid` with `held`, name/id, its picture's
  file, a hidden label beside it), then `fallback` with its
  `data-part`, `data-slot`, its place among the wordless controls (no words, label or title; the first 40) of a holder
  up to eight levels up that `carousel` says is one (its role description, `data-scope` and classes, as words), and
  the legacy class name of its own and its icons' classes.
- clickPhrase's wordless-control scan (`iconTargetsSource`, `src/browser-page-widgets.mjs`) counts a control whose
  name is a fallback's (`tier`) apart; the press (`#iconNamedPress`) looks at them only when asked
  (`ICON_FALLBACK_NAMES`). clickPhrase asks: when `within` names one by its own region's words or the heading it sits
  under, before the text path (a carousel's arrow under "Featured" over the results' "Next ›"); and last, when no
  control, field, named icon, pointer text or worded match answers (before a grid's cells), or when `within` keeps none
  of the worded matches. Such a name makes no pager of the control (no list-advance proof is asked of a carousel's
  arrow): its pager is what its own words, rel, role or a pagination around it say.
- With `within`, the press keeps the candidates whose region's words or heading say them (else a panel holding them,
  else a named box: the text path's tiers); none kept is the text path's turn (a worded control there), never an
  answer of its own. A disabled one is set aside while a live one matches (`disabled: true` when only disabled ones
  do), as the text path does. Matches past the 24 the scan holds still count: a lone kept one among them is asked
  about, not pressed.
