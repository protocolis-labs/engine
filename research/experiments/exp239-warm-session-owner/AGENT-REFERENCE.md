# APC — reference

The warm-session owner (`owner.mjs`, run under `supervise.mjs`) keeps one long-lived browser page
per **session label** and answers one JSON command per line on a Unix socket. It compiles any page
it has never seen into a structured surface (fields, controls, links, dialogs, state) and acts on
it by the words that surface uses. Nothing here is site-specific: every behaviour below is a rule
for a class of page. The short form is `AGENT-GUIDE.md`; `{"op":"help","topic":"<word>"}` prints the
section of this reference whose title says that word — for an op, its entry's start (its syntax,
example and main rules, about 2,400 characters) and `{"op":"help","topic":"<op>","full":true}` for the rest.

## Current front door

Use `apc --session LABEL '<json command>' ['<json>' …]` for the current engine
route, or `apc --session LABEL --json -` to read a command, array, or one command
per line from stdin. `-` must be the only command source. It starts or reuses
only the selected warm owner through the existing
supervisor and client. A label is 1–48 ASCII letters, digits, `.`, `_`, or `-`,
except `.` and `..`; `APC_SESSION_LABEL` supplies it when `--session` is absent,
and `default` is the default. Choose distinct labels to preserve intended
accounts and sessions. `--json`, `--verbose`, `--keep-going`, and
`--timeout-ms` pass to the client.

`apc status [--session LABEL] [--json]` is passive: it reports actual sessions,
vault binding, saved identities, and reviewer configuration without starting a
browser or unlocking a vault. Saved authentication state is distinct from
authentication verified now. `apc help [topic]` and one JSON help command are
passive too. Neither route chooses an account or task, and broker values never
appear in their results.

Concurrent starts are serialized. A dead launcher's valid lock is recovered
automatically. If a process was killed during that recovery, APC preserves its
recovery guard and returns `browser_session_recovery_required` with the exact
path. Inspect session status and the PID in the launch lock and guard first;
remove only the orphaned `.launch.lock.reclaim` file after confirming no
launcher is alive, then retry. Malformed locks are also preserved and named in
the startup error. Never remove session state or a live owner's socket to
recover a launcher.

## Start, find, call

The direct `supervise.mjs` and `client.mjs` commands below describe the owner
internals and remain useful for isolated fixtures. Use the `apc` front door
above for ordinary work.

```bash
# A session (label "work"); state under EXP239_STATE_ROOT, sessions under EXP239_SESSIONS_ROOT
# (default work/warm-sessions). APC_IDENTITY_STATE_ROOT points the account lane at the machine's
# identity kernel.
APC_SESSION_LABEL=work EXP239_STATE_ROOT="$PWD/work/work-state" \
  node --disable-warning=ExperimentalWarning research/experiments/exp239-warm-session-owner/supervise.mjs &

node research/experiments/exp239-warm-session-owner/client.mjs work '{"op":"navigate","url":"https://example.org/","then":"describe"}'
```

`client.mjs <label|socketPath> '<json>' ['<json>' …]` runs commands in order and prints each answer
compactly — one line per field, control, link (links to one address once, by their fullest words),
item or match; no envelope; an action that happened says what it did, not how it looked for it
(`scanned`, a `matched` of one, a `forced` or `truncated` that is false are left out; a miss keeps
them). A batch (several
arguments, a JSON array, or `-` to read them from stdin, one per line) stops its acts at the first
`ok:false` — the reads written after it (describe, read, find, extract, scan, help, screenshot, status)
still run, on the page as it is, and the failed command's own `then` runs as such a read — and where
an act left the page (another address or document, or a navigation still under way) before
a following act planned on the page the agent saw — a look (describe, read, extract, find, waitFor),
finish, verify, help, a screenshot or a navigate of its own address still runs, and so does an act a
command's own `then` names (one step written as one) and an act written by its words for the new
page (**then and batches**); it says `(stopped: the page changed — N commands not run: look at it
first)` (`--keep-going` stops at neither). `--json` prints each answer as the owner gave it (with `timing
{queueMs, durationMs}`, `session {label, id, generation, pid}` — a new `id` or `generation` means the
owner restarted — and `_client.ms`, the request's wall time: APC time, not yours); `--verbose` keeps
that envelope in the compact form. Set `APC_CONSUMER_ID` to a stable, per-agent token when compact
descriptions should retain their own baseline across separate CLI calls; an absent or invalid token
always receives the full description. `{"op":"close"}` stops the owner (the supervisor does not restart
a deliberate close). The client waits for each answer as long as the owner takes to give one (see
**time**: 55 s for a page op, 3 min for any op the owner puts no limit on); `--timeout-ms N` sets
another bound.

Harmless extra parameters are ignored before an operation runs, with `warnings: ["ignored parameter X"]`
in its answer; their values are never echoed, and unusual key names are redacted. This applies to
session, account and nested view commands too. Unsupported account selectors, action targets,
approval or execution controls still refuse (`invalid_parameters`): dropping them could change
which account or control is acted on. Missing required words, malformed needed values, ambiguous
views and conflicting aliases also refuse before the action. `clickPhrase` accepts `text` as an
unambiguous alias for `phrase`; `text` beside `then: "find"` remains the view's words. Every op that
acts on or reads the page takes `dialog` (see clickPhrase). An answer retains its place after earlier
commands on the same connection. `navigate` without `task` ignores `budget` and `today` with warnings.
An argument normalization that drops a parameter or cuts a fields list says so in `warnings`,
using parameter names and positions only. Ambiguous argument forms refuse before any page action
with `invalid_parameters` and a precise correction followed by the operation's help.

<!-- apc-feature:site-operations -->
## site operations without a browser

`site {site, operation, input?, login?, autoSignIn?, again?}` → the typed result from the installed mapped-site operation. APC chooses an operation only from a person-installed map for that exact site and an unambiguous installed login; it never chooses a login for you. A `navigate` to such a site offers each operation's name, description, kind and input fields before a session starts. Use one offered operation by name. Reads return their mapped result; a write whose answer may have been lost returns `unknown` and is never resent. The same agent `site` write stays fenced after an unresolved attempt: inspect the site, then use `again:true` only for a deliberate retry; without it APC refuses with `earlier_attempt_unknown` and `sent:"no"`. `again:true` is agent-guard-only; the ordinary mapped-site runtime and write host reject it as a wrong argument and retain their request-id ledger behavior. If no operation fits, use the returned `next` command with `page:true` to open the ordinary browser path. The person-controlled setting is `engine.siteRouter.enabled` in the separate `site-router.json` file and is off by default; an agent cannot change it.

When an offer is returned, it is not an arrival (`opened:false`). Its `next` command is `navigate` with `page:true`; that explicit member opens the page instead of offering again.
<!-- /apc-feature:site-operations -->

## navigate and describe

`navigate {url, task?, budget?, today?, then?<!-- apc-feature:replay -->, record?<!-- /apc-feature:replay -->, login?}` → `{ok, page:{url}, task?, loading?, stalled?, walled?, blocked?, lifts?}`. <!-- apc-feature:replay -->`record:true` requests a fresh recorded episode in `on-request` or `always` mode, arms the `recorded`/`notRecorded` receipt, and holds finish for the seal (up to one second); it cannot enable recording in `off` mode. <!-- /apc-feature:replay -->Returns once the document
is in and its load event has come — waited for up to 8 s: a page whose slow parts (an advertisement,
a stalled picture) hold its load back is answered usable, with `loading: true`; an application may
still be painting. A document still unparsed 15 s after it arrived (its own script or style that the
server never answers) is answered as it stands, `loading: true, stalled: true`: navigate to it again
to load it again, as a person reloads a stuck page — APC never does it for you (a page may already
have acted).

With `task`, navigate registers the user's task words with the task compiler. `today` is an optional local
calendar date (`YYYY-MM-DD`); by default it is the owner host's local date. `budget` is the
call budget (the benchmark registers 30). The answer adds compact task conditions: each
condition's `id`, `kind`, words, and whether it is firm or proposed. When no ledger exists,
an agent task is registered before navigation, regardless of where it lands. A later navigate
with a different `task` is ignored with a note and `taskIgnored:true`; an
identical registration changes nothing. The first agent registration’s conditions remain pinned for this owner session.
A different task replaces a drive registration regardless of landing; identical task text retains it.
An explicit navigate without a task ends a drive registration only when the landing is HTTP(S)
and both the requested and landed sites are outside the ledger's sites. `taskBy:"drive"` or
`taskBy:"drive-run"` identifies a drive registration and requires `task`; ultrafast drive ends its
registration after an accepted shown finish.

The presentation ends with one `▸` line when the ledger changes: conditions are `held`,
`set` (unproven) or `open`. `held` requires evidence recorded in this session: a proved
refine criterion on its `{url, documentGeneration}` stamp. The first mismatch clears the stamp;
returning to that page cannot revive it. A later search, clickPhrase, submit, press, check, fill,
drag or eval invalidates a non-URL hold even on the same stamp and is named in verify's caveat.
URL-backed holds survive same-origin, same-path URL changes only while every recorded proof value remains.
A confirmed fill/check is stamped before the act and stays `set` until a new document or a confirmed
sending operation has a URL carrying the named value. A draft replaceState alone cannot promote it;
parameter namespaces such as `group_adults` can match `adults`. S1 memory compares its URL and results
count/says plus first three titles with the refine call's first look, so the call's own later changes
do not invalidate `earlier`. A sort still needs results evidence, never the URL alone. Compact commands share one client-invocation nonce: a batch counts
once, while raw/verbose recorder calls do not consume the task budget. The line stays under 200 UTF-8 bytes and lives
only in presentation text, never in the journal. Its `next` is silent above six calls left;
at six or fewer calls left it proposes only `{"op":"finish","text":"<the answer's words>"}` (the answer
brought into view; `verify` stays optional). It never proposes
an act or says done. The measured card's `n/a` vocabulary is reserved for a later complete
inventory proof; this increment does not infer that a site lacks a condition.

Every browser APC drives reaches the web through its own tunnel, which refuses ad, ad-exchange,
ad-verification, tracking and pop-up networks' hosts (the browser sees those requests fail; the page is
never modified): pages settle sooner and say less that is not theirs. Never refused: the site APC is
sent to, bot-protection, challenge and CAPTCHA providers, sign-in, payment and consent services, shared
CDNs. `APC_TUNNEL_BLOCK=off` turns it off. A page that answers the refusal with an "ad blocker
detected" wall is loaded again once with its origin's ad hosts let through (`adBlockWall`; **finish and
dismiss**, below). The account lane's Firefox also runs uBlock Origin. A
cleartext address (`http://`, the default port) is answered with a redirect to its `https://`
equivalent, as a browser's HTTPS upgrade answers it — a site that sends its visitors through an http
hop works; nothing is sent to a host in the clear.

`back {then?}` → `{ok, moved, page:{url}}`: the browser's Back, one step through the tab's history —
a script's route kept in the address (a hash, pushState) too, and from one site back to another —
then the page as navigate answers it; `moved: false` (ok false) when there is no step back, or with
`unfinished: true` when the step had not landed within the bound (it may still: look first).

`forward {then?}` → the same, a step forward. Asked for as a navigation (`{"op":"navigate","url":"back"}`,
`"back":true`, and the same for forward), it is that step, and the answer says `took: "back"`.

While a main document is being replaced (a click's navigation still on the wire), `describe`,
`read`, `find`, `extract` and `waitFor` wait within their own deadlines for the new document and
read that, never the departing one: a reading a new document superseded is taken again. A change
that keeps the document — a script's `history.pushState`/`replaceState`, a hash — is no new
document and never discards a reading. A navigation that turns into a download or answers with no
content (204) replaces nothing and is not waited on. If the new document still cannot be read, the
op answers `ok:false`, code `browser_kernel_page_navigating`, saying the page is still navigating
or its new document is not ready and to retry it. Do not repeat the preceding click.

`option {more?, positions?, frames?, near?, autoreturn?, delta?, pages?}` requests foreground controls, frame identity and a keyed difference; `full:true` returns the full view. See `help options` for option scope.

`describe {links?, query?, full?, more?, frames?, delta?}` → also `facets` on a results page: each facet's title, kind and first
options (with their counts, `[x]` chosen) or bounds, the sort's options (`*` the current one), the
applied chips and the count of results — what `refine` sets; said only where the page filters a list
(it sorts, counts its results or its options' results, or shows chips), never a form's own choices. For describe, `more:true`, `frames:true` and `delta:true` each select their modifier; `full:"controls"` aliases `more:true`.

`describe {links?, query?, full?}` → also `facts`: what the page states as a name and a value — a
definition list's term and description, a two-cell row (an infobox's, however long; never a row of a
table of more cells), a bold label ending in a colon and the words after it ("License: MIT"), a small
section of a heading and one short value — ≤ 16 in the page's order, rendered text only, masked as
read masks; with `query`, only those that say its words (`{"query":"melting"}` → "Melting point:
3695 K"). Often the answer itself, in the same call as the click that led there.

`describe {links?, query?, full?}` → the surface model: `fields` (label, name, type, value, options,
checked, group, required, alias; an optional `caption` shows nearby text for display only and never supplies a field name or action target;
`placeholder`, the page's hint (the compact line prints it only when no value is); a picker's `shows`
— what it displays beside its empty input, its chosen value or its prompt; a slider's or number's
`min`/`max`/`step`), `activations` (controls: phrase, type — `clickable` for pointer text or an icon
named by its tooltip —, region, disabled; a widget's `selected`, `pressed` or `checked` with `stateFrom`,
and `nameFrom` for one named by its icon or tokens: **Widgets**, below), `links` (phrase, href; eight by default, favouring main/page content over navigation and footer chrome,
shown in page order; `links:true` restores the usual 24-link overview, numeric `links` asks for up
to 200, and any `query` keeps its existing matching behavior. `linksTotal` says how many the page
has — at least that many when `linksCapped`), `steps` (tabs), `dialogs` (named by
their title; a dialog in front — not a cookie banner — `says` the start of its words, a
confirmation's summary), `images` (alt text), `draggables`, `headings`, `alerts`, `frames` (the frames a person
sees, in the order shown, each by the title its page gave it (an embedded player says what it
plays), else its label, its name, its document's title or its address, and the start of its words:
`frame "frame-middle": MIDDLE`), `readiness {waitedMs, settled, still?}`, `wall?`. A page whose own content is a list of
records (a catalogue, results, a feed: six items or more with words beside their links, outside
navigation, on a page with more than 24 links or 12 headings — never a list that is only links,
which stays listed) says it in one line — `list {count, under, sample, next, says}` — and
leaves its items' links and headings to `extract`, found by the elements themselves (a link
elsewhere to the same page stays listed): the links listed are the page's others (its navigation,
its categories); `clickPhrase` reaches an item's link either way. Frames hidden by their style are
not listed. The compact form prints one line per thing: `field "Email" email empty required`
(`empty` only where the field's value is known to be empty, never for a hidden or masked one; the page's
hint prints as `placeholder "name@example.com"`, only when no value is), `control "Search" submit`,
`link "Poetry" → /category/poetry`.
Menus the page laid out but has not shown (a header item whose panel of links fades in, or appears,
when it is pointed at) are named in one line after the links, each once with how many items it holds
(`+`: more than twelve): `menus: "Products" (12) · "Solutions" (12+)` — at most 8; a private menu's
words are `[masked]`. Hover a menu's words to open it (hover says the items it shows), then
`clickPhrase` an item by its words. `hints` is present only when earned: a name on this page — an activation's phrase, or a field's
label with its `group` and `type` — whose acts here, in the history this installation keeps, left their
effect unread every time, at least three, and no confirmation held after one (a words-only `confirm` whose
words already showed before the act does not count; a `change` that held counts); each says `unread` of `of` and `next`: name what confirms
the act with it (`confirm {shows}`, `gone`, `change`). A statement about the name, never about which of
two same-named controls was acted on. Private to this installation; never on the account lane.
`bundled`: a name the listing shows once for which this installation remembers a confirmed read here, by `form` (never its words), `source: "history"`, the act's `op`, a `key` digest and `binds` when this view could bind it; about the name, not the only one of it; absent without memory.

**Repeated descriptions.** Compact CLI output remembers delivered descriptions in the live session
owner, separately for each document, query and link mode. It compares rendered text, never just
URLs. A repeat reports added (`+`) and removed (`-`) lines, or
`unchanged since your last describe (N calls ago)`. N counts replies to client commands, including
intervening raw/verbose calls. Page/status, dialogs, errors and readiness remain in full. Identical
reported text does not prove an unchanged DOM. `describe {full:true}` forces a full description and
refreshes its baseline; it also works in `then:{describe:{full:true}}`. Full restores the current
view's scope: use `links:true` or `query` as well to expand links. A new page, navigation (even to
the same URL), lost session, unknown document identity or evicted baseline gives a full description.
History is bounded in memory and resets on owner restart; it is not a persistent snapshot archive.
Identity backends without document-revision evidence conservatively return full descriptions.
`--json` and `--verbose` keep full answers and do not seed compact history. Numeric `waitedMs`
remains in structured data; compact text keeps settled/unsettled and timeout outcomes. Compact
successful action receipts use `ok key=value`; values retain JSON quoting.

It waits (≤ 4 s) for an application shell that has not rendered — one still loading, busy, showing
progress, saying it is loading, showing no words, or with an empty mount point or a request in
flight; a page that has loaded, holds exactly still and shows words with none of those is described
at once (~0.3 s; `readiness.still` says that is why), however little it holds. A wall is reported,
never waited on.

**On a big page, ask for what you need.** `describe {query: "words"}` answers only the fields,
controls, links, tabs, pictures and headings whose words match — every one, however far down —
with `query {matches, returned, truncated?}`. Act **with the words describe used**: every label and
phrase round-trips into the action ops. `clickPhrase` finds any link or control by its words whether
or not describe listed it.

`observe` classifies the page for flows (`form_composition`, `credential_form`, `otp_challenge`,
`bot_challenge`, …) and lists controls by purpose. Use it before `runFlow`/`dispatch`, not to find
things to click — describe is faster and complete.

When navigation reports a wall, `lifts` is bounded evidence: `waiting` for a passive browser
check, `unlikely` for a hard block (including a 403 with a block title), and `unknown` otherwise.
It predicts no successful clearance and adds no wall interaction. `APC_GATE_MODE=passive` keeps
its existing wait-only behavior.

## scan

`scan {query?, frame?, interactive?, limit?, offset?, text?, identityId?}` → `{lines, refs, count, truncated?, of?, offset, frames, framesUnread?}`.
Reads the accessibility tree across the page and visible frames. Lines include refs such as `e12`
or `f1e3`, including controls without names and controls in open shadow roots. `query` filters
words; `interactive` defaults true; `text:true` includes text; `limit` defaults 100 (maximum 400).
`offset` continues a truncated result. Output lines are capped at 6,000 characters. Silent frames
are counted in `framesUnread`; hidden frames are excluded.
This version supports the session page; `identityId` scan, account follow-up scan and account target refs refuse explicitly.

Use `target:"e12"` in clickPhrase, fill, check, press, hover, scroll or drag; the phrase/label is
then optional. Drag accepts `toTarget` instead of `to` for its destination. Fill still takes
`value`; press still takes `key`. The same action guards apply. Receipts carry `target`, `role`
and `name`. A removed, renamed or navigated target refuses with `stale_target`: scan again.
`then:"scan"`, `then:{op:"scan",query:"words"}` or `then:{scan:{limit:10}}` reads after an act.

## read, find and extract

- `read {limit?, frame?, show?, frames?}` → the page's visible text (its main part, else its body; open shadow roots' text
  follows, then each frame a person sees — never one hidden by its style or held by a hidden
  frame — in the order shown,
  under its name: `[frame frame-middle]`). For HTTP(S), `page.origin` identifies the top page (scheme, host and port,
  never the path, query or fragment). `page.title` is optional: a short title already in the returned text.
  This is not a full address or a signal that a new tab opened. `truncated:true` says the read hit its bound;
  `frames:true` requests visible frame identity for this read.
  `framesCut:true` says frame text was cut. `frame` selects a visible frame by its exact name/title
  or zero-based index (among at most 16 visible frame candidates), bypassing the top page's text
  budget. `find` reaches frame words independently of the default read cap.
  `show:true` on `read` brings its first text into view; on `find` it brings the first matching
  text into view and makes being seen the op's condition. Without `show`, `find` still brings its
  first match into view when the op has time to spare (`onScreen: true|false`; the reviewer of a task
  sees the screen, never your reply), and `extract` brings its list into view from the first record
  it returns: that record a fifth of the way down the view, with what stands above it (the list's
  heading, count, filters) and as many records below it as fit (`onScreen`). A read without `show`
  on a task's page brings into view, once a page, the first line of what it gives that names an open
  condition below the page's top (`inView: "…"`), unless you placed the view there yourself (scroll, find,
  extract, finish). Never for the site's own name where the task asks for something else (the first label of the page's registrable site; a sub-domain is not it: the address proves it). `show:false` leaves the page where it was. Neither changes the page beyond the scroll. A shown hit never becomes a click. Both use trusted wheel input with measured distance and a deadline, and return
  `shown:true` only after visibility is checked. If showing cannot finish, `ok:false, shown:false`
  preserves the reading without claiming it was shown. Words in view but cut out of sight (a line an
  ellipsis cuts, a box kept for screen readers: `clipped`) or under a layer (a dialog, a bar at the
  view's edge) are not shown: `covered: {name, kind, close}` says what stands over them and the words
  of its own close; a look that could not be made says `shownUnknown`. These parameters also work in `then` views. To end a task on its evidence,
  `finish` does all of it (below).
  An icon that carries meaning with no words — a flag, a check in a table cell — is written as
  `[flag]` where it stands (a name in a query's form, a citation's `ctx_ver=…&…` metadata, is none).
  Boxes set side by side with nothing between them are read apart, as a person sees them: inline
  cells by a tab ("Alan Francis", "male", "blue" apart), badges and buttons by a space where a word meets a word
  ("Pliers MightyCraft Hardware") — never letters or a number's parts drawn in boxes of their own
  ("Split heading", "$19.99"). A grid drawn on a canvas is read from the table the canvas holds for
  assistive technology, a row to a line, masked as every read is (find reads it too).
- `find {text, around?, frame?, show?, near?, frames?}` — `near:true` adds adjacent candidates and coverage on a miss; `frames:true` requests visible frame identity. Candidates never establish an exact match. Returns each line of the rendered text that holds the words (found across line
  breaks; hidden text is none), with `around` lines on each side (default 1, ≤ 5): a price under its
  title, a value beside its label; a hit in a frame names it (`frame`). Words a shown element cuts
  short ("Poems That Make Grown ...") while its title holds them whole are read whole — only where
  each such line is that element's words alone, the elements and lines agreeing one for one, and
  never for a title over (or under) another title. Bounded (20 hits, 4,000 characters; `omitted` counts the
  rest). A page read is an answer: `ok` with `found: false, matches: 0` when nothing says the words
  (a batch goes on); `complete: false` when some of the page could not be read, so a miss there
  proves nothing. Words the page holds but does not show — in a tab not chosen (an ARIA tab, a
  kit's `data-tab` pair, a tab toggle), a section folded shut (a control's `aria-controls`, a
  toggle's `#target`), a closed `<details>` — are said as `hidden: [{path, how}]`: the controls that
  show them, outermost first (`["Settings", "Advanced"]`); clickPhrase them, then look again. Only
  the controls' rendered names are said, never the hidden words around them. The hidden words are matched as a person would read them, a block to a line, with every secret masked first (a secret never matches). A scan cut short by a bound (a panel's nodes or characters, the look's time, more controls than it looks at) says `hiddenTruncated: true`. A clickPhrase, a fill or a
  describe {query} that finds nothing shown says the same. What a page draws from its own data call (a result list, a count, "Displaying page
  1 of 3") is not there until the call answers, however loaded the page says it is: a miss while one
  of the page's own calls (XHR or fetch to its own site) is unanswered waits for it (≤ 15 s) and for
  the page to draw what it brought, then looks once more — `waitedMs` says how long, `pending` what
  was still unanswered at the bound.

- `extract {what?, near?, fields?, sort?, pages?, limit?, links?, positions?}` (`positions:true`: visible grid row positions; `pages:N`: read up to N pages, at most 10; `near`: a field's words — the list that
  field filters: the field's own table or list when it holds data (a filter that leaves none reads `count: 0`), else the
  nearest list around it, never through another table or list, the first after the field at one distance; a toolbar or a
  form's layout table is looked past; no list near it says `nearMissed: true`. A `then` view after `fill` reads the filled
  field's own list in its own document only; `what` naming a list keeps it however few its items) → the page's repeated items as records: the
  largest group of things that share a shape (cards, list items, table rows), scored by how much each
  holds — the page's own list before its navigation: a list in a landmark (nav, header, footer, aside,
  a menu or tab list), held by something whose class says so (breadcrumb, pager, nav, sidebar —
  never "menu" or "tabs", which name content too), or in a narrow column (under a third of a wide
  view) beside a shown wide part, its items mostly links, says `region: "nav"` and comes after the
  others (a sidebar with no column of its own is not found that way). A table with a header is data however few
  its rows, and all its rows are read whatever class some carry; siblings sharing a class are the list
  unless more of the others carry no class at all — a class a few carry among plain items (a
  sponsored result) never picks the list. A list drawn in batches into holders side by side (a first
  batch, then an infinite scroll's: holders of nothing but items, nothing said between them, no heading
  of their own) is one list. A code block's highlighted tokens are never a list. Items drawn
  transparent until they scroll into view (a feed's placeholders) are no items: `undrawn` says how
  many more the list lays out — scroll to them, then extract again. A frame's content list outranks the top document's navigation list (or a list `what`
  did not match) only when the frame takes a substantial part of the view (at least 40% of its
  width and a quarter of its area: an application or report the page holds, never an advertisement
  or an embed beside the article), or when `what` names the frame's list by its heading, label or
  class; frames are looked at largest first, for at most 2.5 s when the page has an answer of its
  own. `frame` names the selected frame (its name, else its address's path — never its query), and
  `frameOrigin` says where it comes from when that is not the page's site. Frames are read in an
  isolated world of their own, as the page is: the frame's page never sees the read. A semantic
  grid (`grid`, `treegrid` or `table` roles) reads `row`, `columnheader`, `gridcell`, `cell` and
  `rowheader` elements as a table even when its native header and div body are separate. Every
  header row names the columns (a group heading each column it spans; a filter's box and label no
  part of a name); a row in the header's own container — a filter row under the names — is never
  data. Column and row indices align virtual or pinned parts; nested grids and hidden cells are
  excluded. Only rendered rows are read: `renderedRows`, and `totalRows` when the grid declares a
  count, distinguish the mounted portion. Missing rows set `complete:false`; scroll and read again
  to inspect further rendered rows. Bounds: 64 grids, 64 columns, 2,000 rows per grid, 60,000 grid
  elements, within the existing 30,000-element scan. Masking reads a grid exactly as extraction does:
  a cell under a credential column (an API key, a password; a Token column's cell that reads as a
  credential) is `[masked]` wherever it shows (extract, read, find, describe), a settings row's
  value too when its label column (a column headed Setting, Field, Name, Label, Item or Type, or
  just Key, Variable, Property, Option or Parameter, wherever it stands) says a credential — never
  a column that describes the row (Description, Default, Type, a key's Name) — and every cell of a
  row that cannot be placed one cell to a column in a grid with a credential column. Native tables
  follow the same rules, read on one grid: a cell spanning rows is read in each row it covers and
  one spanning columns in each column (a span never shifts a cell — or a secret — out of its
  column; a cell over a secret's column is masked); a header's words in its sort button name its
  column, its own tooltip ("Sort ascending") never does. A table whose own header names half its
  columns or fewer takes the names of a header drawn apart over it — another table's header row laid
  over it or just above it (a frozen or cloned head, a body scrolling under a fixed one), one cell over
  each column, their edges aligned — and masks by them. A canvas grid is read from the table the canvas
  holds for assistive technology. Each item: `title`
  (its highest-ranked heading — the headline, never a kicker's h3 before it — or its link's words; a
  link's full title when its words are cut; never a link that only says where it leads, "(about)",
  "read more"), `price` (a currency
  and an amount), `text` (the rest, less its buttons' words), `markers` (icons: `[star]`), `image`;
  `links: true` adds each item's `href` — its title heading's own link (never a cover's "Preview"
  before it), else its first worded link (a path on the same site, the whole address elsewhere).
  On a native table, `links: true` appends an `href` column (`href 2`, etc. on a name collision). Each row carries
  its one visible public HTTP(S) destination, resolved on that page, or `null` if absent, ambiguous, private or
  unsupported. Addresses are never followed or shortened. The limit is 160 characters, no credentials or fragment,
  and only short `id`, `view` or `page` query values. This extra column does not apply to semantic grids. A
  table answers `columns` (named from all its header rows: a title row over every column names none,
  a group heading names each column under it, a footnote's mark `[d]` is no part of a name; `null`
  when it has none, and then every row is a record)
  and `rows`; a cell with a control holds its value (`[x]`/`[ ]` for a box), a password is
  `[masked]`, hidden rows are never read. Also `count`, `shown`, `under` (the nearest heading before
  the list in its own part of the page — never a sidebar's heading), `says` (the page's own count
  near it, "32 results - showing 1 to 20" — never an item's words, a header's cart or another
  section's count), `pages`
  ("Page 2 of 5"), `also` (up to two other lists it could have been) and `complete: false` when not
  all of the page was looked at (more than 2,000 items under one parent, a page past its bound). How
  the list goes on: `next` (an enabled link or control after the list that says next — in its words or
  its name: "Next page", "Go to next page", "Load more stories", "Show more results", "More
  articles" — or a pager's
  link above it; never a carousel's or slider's control, before or after — or the number after the
  current page's), else `previous` with `lastPage: true` (a way back and no page number past the
  current one shown, link or not, however it is drawn: its last page), `morePages: true` (the pager shows pages further on with no way to
  the next, or "Page 2 of 5"), or none of these: no control that goes on was found — the page's own
  count (`says`) or a scroll may settle it. A list read while one of the page's own data calls is
  unanswered is read again once it has answered (≤ 15 s; `waitedMs`): before, it may be another list
  (a page's filters before its results arrive) or a part of it. A page read is an answer: `ok` with
  `count: 0` when it lists nothing; a list that says it has more pages and shows no way on yet (a
  pager drawn after its items) is looked at again, a little (≤ 2 s), for it.
  `complete` describes this bounded rendered-DOM read only; when present, `completeScope` is
  `"rendered_dom"`. It does not claim that requested pagination coverage was reached, and a fallback
  list keeps `whatMatched: false`.
  - Table and grid cells default to 160 characters. `cellsCut` counts shortened cells actually
    returned and `cellLimit` says the cap (over multiple pages, cuts encountered while reading). When `fields` selects one or two actual columns, the cap
    rises to 3,200 characters per cell within the same 8,000-character records budget (a column
    `pages` carries only to sort by does not count). This reads ordinary long descriptions whole;
    fewer rows may fit. Use `offset` for later rows. Cells longer than 3,200 still declare their
    cut; the bounded `read`/`find` views can inspect their surrounding text. Selecting missing
    fields does not raise the cap. The first row is always answered: one longer than the bound is
    cut to fit it (`cellsFitted: true`, with the `cellLimit` it was cut at).
  - `fields` keeps those parts (a table: its columns by name). A card missing any requested part
    also keeps its `text`; `fieldsMissing` names the missing parts across the inspected cards,
    with `parts` listing available keys. When none of those asked is there, the items are read
    whole and `fieldsMatched: false` says so, never a list of empty records. Table projection is unchanged.
  - Cards type their own date, clock time (unless attached to the date), author, rating and review
    count. Dates prefer a shown `<time>` element's text, then its `datetime`; ratings can use a
    shown star widget's accessible name or title. A line containing only an extracted value is
    omitted from `text`; other lines stay. Requested card fields match case-insensitively and
    return canonical keys: `published`, `publication date`, `posted`, `updated`, `release date` →
    `date`; `stars`, `score`, `average rating` → `rating`; `byline`, `by`, `writer` → `author`;
    `start time` → `time`; `review count`, `ratings count` → `reviews`. Tables and `from:"data"`
    retain their own field names. These aliases do not change sort keys or date/number interpretation.
  - `what` names the list: its heading, its label, or the class its items carry (`"quotes"` names a
    list of `.quote`), plural or not; else the lists most of whose items (two or more) say the words
    (the more the better); else, outside navigation, one whose item says them (a settings row) — the
    one whose item says them most closely (the shortest) first. A breadcrumb or menu one of whose
    links says the word is never taken for the list; an item that is little but another matching list
    (a list of lists; a demo block whose only words are its heading, links and buttons around the grid
    it shows) gives way to that list, while one with words of its own (a comment and its replies)
    stays. When nothing answers, the page's own list comes back with
    `whatMatched: false`.
  - `fields: ["title", "price"]` keeps only those parts of each record (`title`, `price`, `text`,
    `date`, `time`, `author`, `rating`, `reviews`, `markers`, `image`, `href`; a table's columns by their names): more records in fewer characters.
  - `sort: "price"` orders the records by one part or column (a table's cell as shown: a box's
    value, an icon's meaning) before the bounds — numbers as numbers, the missing last; `"-price"`
    the most first. It covers what was looked at (up to 2,000 items under one parent; past that
    `complete: false`); `sorted` says it was done (`false`: no such part or column). Prices in several currencies, ranges or "From $5"
    are ordered by their first number: read the answer before calling one the cheapest.
  - For a standalone table extract use `sort: "Price", tieBreak: "ID"` for numeric ordering and ascending
    case-sensitive ID text on ties (ASCII order for ASCII IDs, so `A10` before `A2`), even with `sort: "-Price"`.
    Both must be exact, distinct column names, included if projecting fields. Missing, ambiguous or clipped keys
    are refused. Not for a `then` view, account, `from: "data"`, grouped list or date ordering.
  - `pages: N` reads the list over its pages in one call: the next page clicked by its phrase (as
    `clickPhrase` would, what that loads waited out), read again, up to N pages (≤ 10, 45 s). The
    answer holds every page's records and `perPage` (each page's count). Pages are told apart by
    their items' fingerprints — the places each item links to and its heading when every item has
    places of its own (an item whose other words change between reads, a time that ages, is still
    that item), else an identifier the page gives each (long digits or hex) and its heading, else its
    words, places and what its boxes hold — and the list's
    signature (its kind, its heading less its numbers, a table's header) — never by the parts asked
    for, their order or their bounds: a next that shows the same items is `same_page`, one that
    shows another list `different_list`, one that keeps every item and adds more ("Load more") is
    read as that list grown (`grown`, never its items twice, earlier pages kept).
    With `sort`, every page is read with the sort key (asked for or not; a table's by the name of
    the column it was sorted by) under its own bound and put in one order, which is kept only as far as every page's read reached (`truncated` past
    it); then the parts asked for, `limit` and the bound. The last page's `next`/`previous`/
    `lastPage` are the answer's; `stopped` says why it ended early: `several_next`,
    `next_not_clicked`, `still_loading` (with `pending`; the Chrome lane — the account lane's click
    waits for its requests instead), `same_page`, `different_list`, `next_unconfirmed` (input
    happened but list advancement was not proven), `unstable_page` (only a smaller mounted subset
    appeared without page advancement), `time`. The page is left on
    wherever its last click took it, and `at` says where; after a click whose page was not taken
    (another list, the same page, still loading) no way on is claimed for it.
    Every markup extraction also returns `coverage {requestedPages, visitedPages, perPage, deduped,
    stoppedBecause, finalListState}`. `finalListState` records the observed list kind, selected page
    and available next/previous/end markers when known; it distinguishes same-URL JavaScript pages
    from a URL-only claim.
  - Bounded (≤ 200 items a page, 8,000 characters in all; `truncated` when the characters ran out).
    When the page shows none, its largest visible frame that does answers (`frame`: its name).
  - **The page's own data.** A list, grid or table drawn from the page's own JSON data call (an API's
    answer, a data file) says so: `data: {count, source, fields}` — every record the page was sent,
    shown or not (a table's other pages, a grid's rows out of view); tied to the list by values that
    tell its records apart (a name, a title — never only values many records share). `extract
    {"from":"data", where?, sort?, fields?, limit?}` reads them in one call: the records behind the
    list shown (else the largest set) — when "Load more" brought them in several answers (one
    address, another page's query or number, the same fields), every answer's, each record once
    (`source` says how many answers) — `where` a field's words (`{"city":"Denver"}`, a part of the
    words) or number, `sort` a field (`"-age"` most first; numbers as numbers — "$1,200" too — then
    words, a record without the field last, none dropped), `fields` by name, `limit` ≤ 200 (default
    20; with no limit, offset, sort, `where`, `has` or `count` asked, under a task that names a
    counted set — "the top 20" — it runs on through the records tied with the set's last place, ≤
    200); the answer's `total` is every record, `count` those that met `where`. Rows sent as lists of
    cells take the shown table's column names, each column the cell place whose values agree with it
    (a table that shows them in another order too). Read from the browser's record of this
    document's answers — nothing is asked of the site again — the largest first (≤ 12, ≤ 8 MiB each,
    ≤ 32 MiB in all, ≤ 4 s; a page whose call is still unanswered is waited on), ≤ 20,000 records an
    array: one that holds more says `cut: true` with how many were `read`, and every count, filter and
    sort is over those. A field a credential or a payment sits under (a token, a session, a password,
    a pin, a key, an authorization, a card's or an account's number) is never carried, nor anything
    under one; a payment card's number anywhere (13–19 digits passing the card checksum that a card
    network could have issued — every network's first digit is 2–9; a 15-digit UATP or a GPN 1946…
    from 1 — or written in a card's groups, beside a card's words or in a card's field; a long
    identifier no network issues, a post's 18-digit id, is read) and an email address are masked.
    What a blind fill
    typed this session (a password or other protected field, a card's or an account's details) is
    replaced by `[typed secret]` wherever it appears in any answer — data, a failed call's words, an
    `eval` result; everything else is read. Only where APC cannot name the value again (a pasted
    slot; the vault locked or the entry changed since) are that site's pages' own data not read.
    A list from the page's markup has no `data`, and `from:"data"` there answers `ok:false`.

Use `extract` for lists, `find` for one value, `read` for prose, `describe` for what to act on.

**The page's own data calls.** `read` and `describe` say the page's own calls still unanswered
(`pending`: address, `ageMs`) — what it will draw from them is not on it yet. Every answer that reads
or acts on the page (navigate, describe, read, find, extract, waitFor, a click, a key, fill, submit,
scroll) says the page's own calls that failed since an answer last said them (`failedCalls`: the
address it asked, with its query; the `status`; the start of what the server `said`) — why a page
shows its error. A search whose API answered `400 "page=null must be an integer."` is asked again
with its page number (`&page=1`).

## then and batches

`then` on `navigate`, `back`, `forward`, `search`, `clickPhrase`, `press`, `submit`, `scroll`, `drag`, `hover`, `fill`, `check`, `refine`, `dismiss`, `dismissConsent`, `waitFor`, `settle`, `advance`, `upload` and `eval`
adds a view of the page the op left to the same answer (`view`): `"describe"`, `"read"`, `"extract"`,
`"find"` with its `"text"` beside it (on `search`, the words searched for), `{"find":"words",
"around":N}` (or `{"find":{"text","around"}}`), `{"waitFor":"words","timeoutMs"?}` (until the page
shows them — default 10 s — then their lines, as find; `"waitFor"` with its `"text"` and `"timeoutMs"`
beside it is the same), `{"query":"words"}`, `{"extract":{"what", "fields", "sort", "pages",
"limit"}}` (a list over its pages, read on arrival; `{"extract":true}` its defaults),
`{"read":{"limit":N}}` (also `{"read":N}`). `then:true` means `describe`; a scroll with
`then:"find"` and no `text` finds its `to` words.
The CLI expands an act written as `then` (`{"op":"clickPhrase",…}`, `{fill:{label,value}}`,
`{eval:"source"}`, or `"clickPhrase"` with `phrase`/`within` beside it) into the next command.
Direct socket commands take views only. The next command
runs only when the op succeeded, once the page has settled: a page still changing is waited on
once more, and a view of one that still moves says `unsettled: true` (look again before trusting
it). What the op began to load is waited out too — a loading line ("Loading…", "Searching...",
"Please wait"), a spinner, a progress bar with no value or a busy region the page did not show
before the op, counted (a second "Loading..." beside one the page always shows is new; ≤ 10 s after
a click, a key or a fill, ≤ 5 s after navigate); one still showing at the bound is said (`pending:
"Loading..."`, with `unsettled`). A bar that says how far along a form is, or a loading line the
page always shows, is never waited on; an indicator that appears only after the op has settled may
be missed; the account lane's click waits for its own requests instead. `then` also takes the form of
an op (`{"op":"extract","pages":10}`), and a view's own arguments written beside `then`
(`"then":"extract","pages":10,"sort":"price"`) are the view's — no op that takes a view takes them;
a malformed or ambiguous view refuses before the op runs (`invalid_parameters`). On an op that
takes no follow-up view, `then` is ignored with a warning. A click, key or drag whose page had not
settled by its bound says `settled: false`. One call per page:

```
{"op":"navigate","url":"https://shop.example/","then":"extract"}
{"op":"clickPhrase","phrase":"next","then":"extract"}
```

A batch runs the steps of several pages in one client call, stopping at the first `ok:false`:
`client.mjs work '{"op":"fill","label":"Email","value":"a@b.c"}' '{"op":"clickPhrase","phrase":"Subscribe"}' '{"op":"check","phrase":"Weekly"}' '{"op":"clickPhrase","phrase":"Confirm","then":"read"}'`.
After an act that took the page elsewhere on the same site, a step placed on the page it reaches still
runs: by its words (clickPhrase, check or hover by their `phrase`, fill by its `label`) or by the
page's own controls (search, refine, scroll, dismiss, back, forward). It finds its target there as in
a call of its own — a page that does not show its words makes it `ok:false` with what the page does
show (`available`, `candidates`), and the batch's acts stop at it (its reads still run). Any other step (a `pick` by number, an
`eval`, a submit or a press, a drag, an upload, an act with a `dialog` or a `download`), and every
step after a landing on another site, waits for a look: the batch stops before it with `(stopped: the
page changed — N commands not run: look at it first)`. A page change still under way is settled
first.

## fill, check and pickers

**Long questions.** `label` takes at most 128 characters. On the warm page, when `describe` gives a field a `ref`, copy it instead of guessing from the first words:
`{"op":"fill","ref":"f-14d41db02aa38b925bbc030f","value":"Yes"}`. `labelEnd` is a display hint, not a selector.
Use the ref by itself, without `label`, `target`, `group`, `pick` or `within`. It names one field in the current main document, not a scan target or an account-lane selector.
A changed, replaced, disabled or ambiguous field detected before input returns `stale_field_ref` without typing. If the field changes during input, `unconfirmed` means the page may already have received the value. Run `describe` again and check before retrying. No ref? Use an unambiguous part of the label or narrow by group or region.

APC masks one-time codes and passwords in every reply on purpose; the action still happened; check `filled` / `confirmedBy`.

| Op | Arguments | Answer (besides `ok`) |
|---|---|---|
| `fill` | `label` or `ref`, `value`, `group?`, `pick?`, `within?` | `filled`, `value` (read back from the field; a text box hears its value's last character typed again over itself, so a page that listens for keys (a filter on keyup) hears a key and the box never holds anything else; a number box or an editor hears End, an emptied box a Backspace, an open suggestion list nothing; a box that pops up a list (role combobox, aria-haspopup listbox or true, aria-autocomplete list or both; never a search box or a datalist box) and is not typed key by key hears its last character as a key that changes it (the rest filled first), and a list it then opens is named: `suggestions` and `next`, nothing chosen without `pick`; a change the page makes to the value beyond its own form (capitals, spacing), or a box replaced, answers `unconfirmed` and `filled: false` with the page's `value`); a picker's `chosen` (or `pressed` + `unconfirmed` when the page never showed it chosen: look before retrying); a slider is moved by its keys and watched until it holds the value (a value between its steps: the nearest, `filled: false`; past its limit or a neighbouring thumb: `filled: false`, `atLimit {limit, min, max, value, blockedBy?}` — a number box holding a number past its min/max says so too, `outside: true`); `refused: password_field \| no_such_option \| several_options \| value_mismatch \| date_format \| not_a_number` (`value_mismatch`: the option a numeric `pick` names, `offered`, is not the value; a `pick` that chose among several fields is not also the option's); a calendar's day or range in one call (**Dates**, below); never a vault ref; a name, an address or a phone is typed as asked (a made-up passenger, a test address), while a password, a card's or an account's details and a secret answer `refused: private_broker_required` (the broker fills those) |
| `check` | `phrase`, `checked?` (default true), `group?`, `pick?`, `within?` | `toggled` (the state now), `checked`; a toggle button (`aria-pressed`: Bold, Mute, a chip) is a choice too, its `checked` its pressed state (**Widgets**, below) |
| `search` | `text`, `label?`, `then?` | `searched {field, opened?, by}`, `via?`, `landed?` (search entry), `page` (results), `appeared` |

**Search.** `search` uses the site's own search as a person does, in one op: the page's search box
(a search field, one named or hinted for searching — "Search", "What would you like to find?" — or
named `q` with no label that says otherwise; a multi-line box only when its role is searchbox, or
when it says "search" and also carries a query name, a combobox role or the page's search landmark —
never a box for feedback or questions), waited for when the page is still drawing it; a box in
the page's search landmark, or the one box of a form that sends to a search, is found before any
control is pressed when it carries search evidence beyond its name (the word "search" in its label
or placeholder, type search, role searchbox), and after the controls below otherwise (as is a box
whose only sign is its name, such as `q`); when
none shows, the control whose words say only "search" ("Search", "Open the search box", "Search or
jump to…", the site's own name beside it; a control before a link) is pressed first (`opened`) —
never one that searches something else ("Search jobs"), and never the send of a form that shows a
typed field of its own (it would send what that field holds, words the search did not type). If no
field appears, it tries a same-origin link whose text, accessible name or title contains the word
"search", or that goes to the site's search page itself (a path ending in `/search` or `/search/`
with no query of its own: a results page for other words, such as a results page's tabs, is no
opener), then an icon button named for search. Ads, sponsored blocks, disclosures,
downloads and links targeting another window are excluded. All opener attempts together allow
at most one navigation and one reveal. `via: "search link" | "search button"` identifies the
opener, `landed.url` its destination, and `page.url` the final search page. A failed or uncertain
opener never counts as a search; every refusal after an opener was pressed (a later opener refused
or unconfirmed, `page_busy`, the op's limit) still says `via` and `opened` of the press. The words are typed and sent with Enter;
when Enter changes nothing, the box's own send control (its form's submit, the button beside it
that says it sends — never another form's) (`by`). Two boxes with one name take the first; search
fields that say different things ("Search employees", "Search orders") are not guessed between:
`ok:false` with their `fields`, and `label` names one. A field that asks who someone is (an email,
a username, a phone) is never taken for the search unless the page marks it a search box (an
account, a code or a card only where the field does not say "search"); a box that filters one of
the page's tables or lists is taken only when nothing else searches. The words are typed only — a
search's suggestions are never chosen — and sent with Enter in that box. Engine Settings → Browser →
**Type search key by key** is off by default. When enabled, the next search on a public editable text
or search field replaces the current text with individual native keyboard inputs and stops if
focus leaves or the control is replaced during typing. Characters the browser driver cannot map to a
keyboard key may be inserted without corresponding key events; this is not a guarantee of key events
for every Unicode character. Other fields retain their existing fill behavior. A form sent back to its
own address, or a navigation still on its way, is never sent twice. Sent with nothing new to show for it
(the address and the page as they were before the words were typed), the answer says `unchanged:
true`. Chain it unseen: `{"op":"navigate","url":"…"}` then `{"op":"search","text":"…","then":"extract"}`,
one call. A page with no search box and no control that opens one answers `ok:false` (`no search
field`); a search inside a menu is not opened. A search the site answers with nothing found says so
in the site's own words (`noResults: "Sorry, your query … produced no results."`), only when nothing in the page's content answers against it: a result's link or a count of results before it, or after it anywhere but under a heading that offers suggestions (popular, related, …), means results; a count in a tab the page names ("0 results in Images") is that tab's; the words of a link or of a result's title are never the answer. A bounded scan cut short says `noResultsTruncated: true`.

**Pickers.** `fill` on an autocomplete picker (a combobox that picks a value: an address or contact
suggester, a searchable select) types the value, waits for its list and chooses the option whose
words are the value, as a person picks one; the answer says `chosen`. `pick:"first"` or `pick:0`
explicitly chooses the first current option. Suggestions wait up to 3 seconds within the fill's
deadline: their words must include the typed query (case/accent insensitive, including a named
code), or differ from the pre-typing list and remain stable for 300 ms. A list still empty or stale
returns `suggestions:"none"|"stale"` with no old options. Selection readback accepts a changed field
value containing the option's words, or contained by them, after code/punctuation normalization;
an unchanged partial query is not confirmation, and words typed that are already the option's words prove a choice
only with the page's own evidence: the option's aria-selected or aria-checked turned on, or its list closed with a hidden
value or the words beside the box changed to it; else `pressed` + `unconfirmed`. In a list that takes several
(aria-multiselectable) an option already selected is not pressed again (`chosen`, `alreadySelected`), and an unconfirmed
pick there says in `next` that a second pick may undo it. An option that is only near
the value is never taken: `no_such_option` (or `several_options`) lists the `options` the list
offered — fill again with one of them. A free-text box that opens no list keeps what was typed; a
search box's suggestions are never chosen. A native `<select>` takes an option's words, or what they
mean (`help dropdowns`). A native date
or time box takes a person's date when it says one day plainly ("24 Sep 2026", "2:30 PM"), else
refuses with the form it takes (`date_format`, `expected: "YYYY-MM-DD"`). A picker that draws what it
holds beside its box (a prompt or a chip beside the input) is chosen only when that is where the
option's words appear: typed words left in the box after its list closed prove nothing
(`unconfirmed`, `pressed`). A picker that is no box to type in — a button that opens a list or a
menu ("Sort: Relevance", "Assignee Tom Cook"), a select-only combobox — is opened, its option pressed
by its words and read until the button (or the value it draws) shows its words, or its list has
closed with the option saying it is selected: `chosen`, `confirmedBy: shows | aria-selected`; an
option only highlighted in a list left open is no choice. Pressed but not shown is `unconfirmed`
with what the button `shows`.

**Dates.** `fill` on a date picker's field — a box or a button that opens a calendar (a popup, a
portal, a combobox whose popup is a grid, the icon beside a read-only box; in a frame too) — sets the day in one call:
`value` is a day in any plain form (`2026-10-12`, `12 Oct 2026`, `October 12, 2026`, `13/10/2026`), or a range for a
range picker (`2026-10-12 to 2026-10-15`; `–`, `—`, `/` too); two fields that share one picker (check-in, check-out)
take one fill each. Numbers that could each be the month (`10/12/2026`) are read in the order the box declares (its
`DD/MM/YYYY`, or a date it shows), else refused (`date_format` with both `readings`); a year of two figures is refused.
The picker is opened, read unseen, taken to the month by its month/year selects or its arrows (at most 24 moves), its
day clicked, its Done/Apply/OK/Close pressed only when the field shows nothing until then, and the field checked: the
press changed it, and it says the day in its own order with its year of four figures — a field that shows no such year
(a weekday, two figures) counts only when the picker, as it stands after any commit (else as it was committed), marks
the day as an end of its selection, a range as exactly its span. Answer: `filled`, `value` (the field in the page's own
form; `endValue`: the range's own end field — one its trigger or picker names (aria-controls, aria-owns) or holds, or
the other field of a group of just the two), `chosen` (the day in the page's words), `read` (the day understood, ISO). Not filled: `marked: true, pending: "commit"` when
only the calendar holds the day (its Done waits, or the other day); `unconfirmed` with `pressed`. Refused:
`day_unavailable` (+ `nearest` open days), `month_unreachable` (+ `shown` months), `no_calendar` (it opened nothing
that holds days), `date_format`. A read-only box is never typed in; a plain text box that nothing marks as a date's,
a list of dates (a select-like combobox), a button that sends a form or goes somewhere are fill's usual path. A box
that says its form in its placeholder or hint (`MM/DD/YYYY`, `DD.MM.YYYY`) gets the date typed in that form, sent on
(Tab) and checked once it holds still (`typed`) — unless pressing it opens a calendar, whose day it takes. A native
date box keeps its own form (an ambiguous `03/04/2026` is refused there too).

## refine: a results page's filters and sort

`refine {filters?, sort?, address?, then?}` → `criteria` (one per filter, then the sort), `results {before, after}`
(the page's own count), `applied` (the chips shown now), `page {url}`, `acts`; `committed` (a panel's
"Show N results" the page answered), `sent` (a form's own send, pressed for choices it applies only
when sent), `address`. The page's own facets and sort in one call, used as a person uses them.

```
{"op":"refine","filters":{"price":{"max":25000},"make":"Honda","features":["Apple CarPlay"]},"sort":"price","then":"extract"}
```

**Filters** `{"<facet>": value}` (≤ 12): a facet by its title's words ("Brand", "Exterior color") or a
common name (price/cost, mileage/miles, make/brand, rating/stars, colour/color…). A value is words, `[words]`, a number (`4` takes "4 & up"),
`true`/`false` (a toggle: `"free shipping": true` names it), or `{"min","max"}` (`"max price": 25000`
too). **Sort**: `"price"` (low to high), `"-price"`, `"newest"`, `"rating"`, `"lowest mileage"` or an
option's own words; a field alone goes the way a person means it (price, mileage, distance up; dates,
ratings, popularity down). It orders the page: the list `then` reads keeps the page's order, and only
`{"extract":{"sort":"…"}}` orders that answer again.

**Found**: checkbox, radio, switch, link and pill lists under a title (a legend, summary, heading,
accordion button, bold words, a popup's button); min/max boxes; sliders (one or two
handles, with a role or none); selects and bound pairs; "Show more", a facet's own search box, closed
accordions; a filter bar's buttons ("Price ▾": `popup` in describe); a "Filters" panel; the sort (a
select, a "Sort by: …" menu, a Sort group) and its direction switch; chips; the count ("Showing 1–24 of
312", "4 of 32 products"). A list's own controls and the page's header, footer and navigation are
no facets (a panel that says it filters is one, as is a titled navigation inside the content; a link
list's chosen item shown as plain words is its current option). Facets a new page draws late are waited
for before one is said not offered.
A group whose every control sits in an item of the page's result list (a tile's own swatches or
sizes) is still read and says `item: true` ("— in a result item" in describe). Each such group in
describe's twelve-group window adds, after the window, one of the page's own filters it cut (six at
most; one read past the 48-group cap says `beyond: true`); `groupsHeld` counts the groups still not
shown. Refine is unchanged and reads neither. To apply a page filter when names clash with an
item's group, read the marks in describe and press the page's group yourself.

**Applied** with the driver's pointer and keys, one act per look: a closed group opened, a bar's popup
opened, "Show more" pressed, the facet's search box typed into; options clicked by their words (one
already so is left alone); boxes typed and sent (Go, Apply, else Enter); a slider moved by its keys to
the nearest allowed value at or inside the bound — never past it; a bound's select at or inside it;
buckets ("$0.00 - $99.99", "Under $25") inside the range (the outer of nested ones); a group's own
Apply; a sort by its words (a menu opened first; a direction switch set when the option says no way);
a dialog's "Show 24 results" before anything outside it is touched; a staged panel's commit ("Apply",
"Show results", "Done": its live count and a draft address are no evidence) once its choices are set;
a form's own send once. The page is then held a moment: what it drops once settled is seen. Escape
closes a layer that takes the click, never inside a dialog; nothing hidden is pressed, nothing is
clicked by script (`blocked`); a choice the page ignored twice is not pressed again. Looks are read
in the isolated world only.

**Status**: `applied` — its control shows it (`state`; a stateless option, or one gone once applied,
by a chip naming it) **and** the results took it: `url` (the address carries its words, value or
number), `count`, `list` (the first items changed), `chip` (its own facet's, appeared since, whole
words: "Exterior: Black" is no chip of "Interior color"), `order` (a sort: the results' own values go
its way), `commit` (a staged panel's commit or a form's send, answered); set before refine was asked
(`already`): a chip, the address, or an earlier refine this session saw take (`earlier`). The
performed-change path requires results evidence even when a control is selected.

**Already shown (PEROP30)**: a visible, closed custom picker button whose own rendered words
match the requested sort may answer `ok: true`, `acts: 0`, with `status: "held"`,
`held: "control"`, `already: true`, `listChecked: false`, and `by: ["state"]`. This observes
the control only; the result list and its order were not checked, and no result proof is returned.
Native selects, filters, and any request that does not satisfy the shortcut use the normal path.

`inside` — an evidenced approximation contained within
every requested bound (`used` or `chosen`), held. `other` — an approximation outside the request,
not held. `unmapped` — no facet names it (`available`). `ambiguous` — several fit equally, or only
longer words hold them ("Apple" in "Apple CarPlay") (`candidates`). Not held
says `reason`: `not_offered` only after a complete inventory; otherwise `not_found` (discovery
was incomplete), `selected_not_applied`, `dropped_after_apply` (held, then gone once the page settled; taken
once more first), `outside_request`, `no_change`, `ambiguous`; and `why`: `no_such_option` (`options`), `disabled`,
`hidden`, `blocked`, `closed`, `no_minimum_box`/`no_maximum_box`/`no_minimum_handle`/`no_maximum_handle`
(a side nothing bounds: nothing applied), `no_value_inside` (`left`: where the slider stands),
`no_option_inside`, `not_typed`, `not_focusable`, `not_applied`/`no_change` (`held`: the values that
did), `selected_not_applied`, `not_committed` (a dialog that applies on its own button),
`dropped_after_apply`, `undone` (a later act undid it; taken again: `reapplied`), `past_bound`,
`wrong_direction` (`restored`), `no_direction_control` (an option that says no way, no switch, asked
against the field's own way), `error`, `time`. Also `facet`, `kind`, `chosen` or
`used`, `steps`, `expanded`, `opened`, `more`, `searched`, `inDialog`, `mappedBy` (`"option"`: placed by
the one facet offering its words), `path` (nested facet titles), `direction: "assumed"`.

**Inventory**: missing criteria guide discovery of closed filter containers, including nested
accordions, details, All filters beside quick filters, and Show more. Hidden option words guide
the order; sort can be recognized by its options. At most 8 opening attempts or 12 seconds,
within the operation deadline. `inventory {opened, unopened, complete}` records the look;
`unopened` lists containers neither opened nor exhaustively read. A capped or partial reader
never establishes absence. Refine closes the containers it opened; `retained` records those
still open because a draft needs its commit, no safe closer was read, or the deadline ended.

**By address**: a filter set through the page teaches its address; the rest go in one navigation,
verified as always; later refines too (`by` starts `url`; `lost`: set before, gone; `"address": false`:
controls only; help "address").

`ok: true` only when every criterion is applied or inside (more than 12 filters is refused).
Unambiguous criteria are applied even when another is not; refine again with the rest — what holds is
left alone. Main document only; bounded (60 s; ≤ 8 acts a criterion; one criterion's error is its own). `then` views the page it leaves. `describe` lists the facets (`facets`).

## refine by address

A results page that keeps its filters in its address — `?brand=Sony&brand=LG`,
`?refinementList[brand][0]=Sony`, `/c/tvs/brand-sony/price-0-500`, `#month=october-2026` — is learned
from a filter refine applied through its controls and saw hold: which word or path step changed, and how
the value is spelled there (the option's own `value`, a slug of its words, the number, a `min-max` pair),
for that facet and as the page's pattern (its controls' own names; a key that names facets by their
titles, `filter_<facet>=`); a list's page is set back only as the page was seen setting it back. The
criteria a rule covers are written into one address and navigated to once a call — same origin, a GET,
the page as its referrer, never a POST form — then each is verified on the page as every criterion is (a
range by each bound asked); one the page does not show goes through its controls in the same call. A
lone option that is a link is pressed; several are one address. Nothing is sent that the page does not
offer. After an act the address is tried only where the page showed it reads it — a new document, its
own links, or a GET form to itself carried the change — or on a page nothing is set on yet; never where
something set before refine is not in the address, a number in it is one nothing learned explains (a
list's page), a box holds words typed and not sent, or a form that signs in, pays or posts holds
something typed. A navigation that lands elsewhere (another site, a 404, an error, no facets) or loses
what was set before refine (a box, a chip) goes back where refine was, once, as a person goes back (the
page keeps its place); what that does not bring back is said `lost`, and `ok` is false. What was learned is kept
per results page (its whole address, as a digest) in APC's store by reference only — a facet by its
title's digest, its title's and option's words in a key held as places, a value as the option's own —
and what could be a person's (a mail address, a phone number, an id, an option's own value in a key) for
the session only. A rule the page does not bear out is dropped and not tried again. `address {criteria,
navigations, actsSaved, learned?, dropped?}`: acts saved are those the controls would have taken, less
the navigations. `capability` lists what is kept (`refine`, `here` for the page asked).

## clickPhrase, windows and dialogs

`clickPhrase {phrase, pick?, within?, download?: {path, timeoutMs?}, dialog?, settle?, follow?, then?}`
→ `activated`, `forced`, `navigating?`, `appeared?`, `field?`, `download {saved, path, bytes, …}`,
`opened`, `held?`, `followed?`, `picked?`, `blocked?`, `requiredEmpty?`, `cover?`.

A phrase names a control, a link, a menu's item or a tab by its words — exactly, else the start of
a name cut short ("…"), else words a person reads as clickable that are the phrase exactly (a
calendar's "15"), else a control whose name holds all its words ("Save" of "Save draft"; a number
names only what says that number). When nothing of those says it, a field whose name is the phrase
exactly is clicked into (`field: true`): a date or colour picker's box, a dropdown the page draws.
Every control on the page is looked at, however many. What the click made appear on the page it
left — a validation message, a confirmation, a section it opened, a calendar, in the page or a frame
it shows — is said in `appeared` (≤ 300 characters; a new document is the view's to say; an address the page's script
moved in the same document, as a form closes and its dialog opens, is no new document). A submit that brings a form
filled with `brokerFill` back on a new document at the same address says `formReturned {says, emptied}`: the page's words
there and the boxes it emptied; a password the site refused is made again within the page's rules, its boxes filled
again, by `brokerSignup {entryId}` (one call; never `brokerUpdateField`). A submit
the browser's own validation stopped (its bubble is drawn outside the page; nothing was sent) says
`blocked: "browser validation: <field>: <its message>"`. A form that checks itself in its own script gets no
such bubble: the press acts as before, and its reply adds `requiredEmpty`, naming the fields the page marks
required that were empty.

`at: [x, y]` points at one spot inside a surface describe lists (`surfaces`: a canvas, a drawing, a map, by
name and size), in whole px from its top-left, on the grid of `image`'s picture of that name. `of: [w, h]`, the
size you saw, refuses the act if the size changed. A point on a control that has a name is refused (press it by its
name), and so is one on anything laid over the surface. The answer says `delivered`, `changed` (its picture before
and after) and `where` (the changed box, on that grid); unchanged is `ok: false`, `code: "no_change"`.

A click or a key waits for what it started — the requests, the page settling (`settle: false`
skips it). When settling ran, clickPhrase and Enter/Space wait up to five seconds for a pending
navigation to commit; the answer names its `page {url}`. If still pending, or settling was skipped,
`navigating: true` and `page {url}` (when known) say it has not arrived; describe before clicking
again. A new document at the same address says `page.reloaded: true`. A quiet text press with
`asText` suggests clicking a nearby control; its words are not marked as a control. Dialogs the page
opens (`alert`, `confirm`,
`prompt`) are answered and said in `dialogs`: an alert accepted, a confirm or prompt dismissed,
unless the op asks `dialog: "accept" | "dismiss" | {accept, text}` — any op that acts on or reads
the page takes it (`check`, `submit`, `fill`, `navigate`, `back`…), not only clickPhrase.
`dialog` answers only the browser's alert/confirm/prompt; to act inside an HTML dialog,
use `within: "dialog"` or the dialog's own name. A window a click opens is said in `opened` — its
url, its title and the start of what it shows (`text`, ≤ 600 characters). A pop-up your own act
opened (a sign-in or payment window: PayPal, Google, Apple, Shop Pay; a setup link a page fetches and then
opens) stays open and is named in it: `"window":"w1","kept":true`. APC never closes a window your own act
opened, so a single-use link it loaded is never spent: one with no link back to the page (`noopener`) is kept
too (`linked:false`: it hands nothing back; `closePopup` when done), and so is a third or later one. Add
`"popup":"w1"` to any op (`describe`, `fill`, `brokerFill`, `clickPhrase`, …) to act in it; it is
then the working page until it hands back, and every reply says so in `inPopup` (which pop-up, its
address, the way back). When it posts its result or closes, that reply says `handedBack: true` and
the page that opened it is the working page again, as it was (never reloaded). `"popup":"main"` goes
back without closing it; `{"op":"closePopup","popup":"w1"}` closes it; all close when the task ends;
`finish` waits while a pop-up is the working page. Any other window — one the page opened with no
act of yours behind it (marked `earlier` when a click finds it; a window the browser saw no gesture
for) — is read and closed, so what it says needs no second step. A page that opens the same
window name again while that pop-up is kept navigates the kept window to the new address and opens
no second one: at most one kept window per name, and it stays `w1`; that act's reply names no new
window. The browser lets one click open one window, as a person's pop-up blocker does: the windows a
click's handler opens beyond that are held back and said in `held` — each one's address and name,
never opened by APC; navigate to one to read it. A window a page's script asks for later, with no click of yours just
before it (after a timer or a slow answer), the browser blocks as a pop-up blocker does; APC cannot tell, and no reply
says it (describe shows what the page itself says). `follow: true` makes the one pop-up a click opened
the working page at once (as `"popup":"w1"` would; a kept tab with no link back is made the working
page the same way, never visited again); for a held window (the browser never opened it) it takes the
working page to that address — its first visit: `followed {url, landed}` says where it landed; a click that did not happen
moves nothing, and one with several windows asks which (`refused: "several_windows"` with their
`urls`). On the account lane the window a click opens becomes the account's page itself (the
answer's `page` names it).

`externalAppRequested:true` means this headless tab requested an external app. It does **not**
prove an app opened or an action failed. Clicks and keys may stop reaching that tab, even after
navigation. Inspect the result before any further action; never retry an uncertain press. If the
site offers a separate, authorized web address within the task on the same origin (scheme, host
and port), use a plain `navigate` with that exact URL (no learned landing substitution) and
`"popup":"web"` to open it once in a fresh tab of the same session. It starts no app and does not
copy, reload or close the original document. The new tab is a kept window (`inPopup`); use
`"popup":"main"` to return. No other kept window may be open. Not for account or hosted lanes,
replay, a new task or an action URL. If the web address is unknown, do not guess it.

Control names preserve adjoining inline spans and read assigned slot content. Role attributes
are matched by tokens; sortable headers and named or scripted anchors without an `href` are
controls. A pointer suggestion row can be named by its exact first rendered line; duplicate
first lines remain ambiguous.

Activation uses trusted browser pointer or keyboard input. Tiny or covered choice controls use
an associated visible label, else Space on the focused control. No synthetic click is dispatched.
A phrase selection retains the chosen DOM node through its scroll, hit check and input; APC does not
act through that selection's old ordinal. If it detached, APC searches once more with the same phrase
and context and acts only on one replacement with the original accessible name and role. Otherwise it
returns `activated:false, reason:"target_replaced"` without input. An uncertain input is never replayed.
A covered control without a usable activation route returns `ok:false`, `reason` and
`coveredBy {tag, id?, role?, control?}` when the covering element is known. A foreign-control refusal includes `control {role, name?, complete, roleOnly, same:false, graphic}` and `next`; an incomplete name is unreadable, and editor content never names a control. `closeTried` discloses a recovery close press. A successful press through the target’s own covering control reports `cover {role, name}`.
When the covering element is no dialog and no consent tool, and the same look named another control that is
the same act (a submit of the same form that sends the same thing, or a plain link to the same address,
saying the same words) standing uncovered in view, that one is pressed instead, once, and `picked` gives its
number; a control of another form, or one that sends something else, is never pressed in its place.
This is done only in the top document, never for a control in a frame; only when neither control, nor what
holds it, has a click, pointer or touch handler written on it (a script the page added cannot be seen); and only when the phrase
named several controls and the covered one was taken of them, by `pick` or as one destination followed
without asking. A covered control that is the phrase's only match is refused as before.

A target laid out inside a faded, collapsed or clipped holder can return `unshown: "transparent"` or
`"collapsed"`, with `opener?` and `next` suggesting how to reveal it. APC does not press a covering
control or a holder for an unshown target. When the preceding hover belongs to that menu, APC may
hover its trigger again and press the same target after it is shown and reaches its own point. Success
reports `recovered: "reopened"` and `reopened {by: "hover", trigger}`; a failed attempt may report
`reopen {trigger, opened}`. A menu that closes as the pointer leaves may need another hover. When
shownness cannot be read, APC does not press another control to recover the target.

`check` reads the current state after the input, re-finding a replaced control by stable
identity or its label/group/context; it succeeds only when that state matches `checked`.

When that target is a pager (Next/Previous/page-number wording, `rel=next|prev`, or a pager group),
APC also checks that it stayed on the same list and that its selected page advanced or its records
changed. A failed check adds `unconfirmed:true, landed {title, kind}`; ordinary non-pager clicks keep
their existing answer shape.

## Widgets: their state, their names, their confirmation

**State.** `describe` says which of a row of like controls is chosen — tabs, pills, range buttons
("1D 5D 1M"), a pager's pages — as `selected: true` on that control or link (`tabs:` marks it `*`),
a toggle's `pressed`, a switch's `checked`, with `stateFrom`: `aria` (its ARIA state), `class` (a
token the chosen one carries and the rest lack: active, selected, current, checked, pressed as the
whole token or its end — is-active, tab--selected — never inside a name like active-users; is-on,
--on…), `style` (three or more alike in every class a person could name, the one whose colour,
background, weight or border alone differs, among the enabled ones), `panel` (its panel shown).
Class and look are read only in a row that says it is one to choose in (a role, or a class: tabs,
pills, chips, a segmented control, a size, colour or star picker, swatches, variants, a pager…), and
never on the member the pointer rests on or the focus is in; a disabled member (a sold-out size) has
no vote by its look, but its own state token counts (a current page drawn disabled).
A row of stars in `read`, `extract` and `find` reads as filled/total ("3/5 stars"): by ★/☆, by a
token that says filled or empty, else by two looks, filled from the start of the row; an icon
font's ligature there reads as its marker ("Fullscreen [open in new]").

**Names.** A control's name is the words a person reads: nothing hidden, transparent or clipped
to nothing that only repeats its words ("24h", never "24h 24h"); an icon font's ligature
("open_in_new") is a picture, not a word. A control with no words is named — and listed, and
pressed by that name — from, in turn, its tooltip (`aria-describedby`, masked as any secret, or a
`data-*` attribute ending in tooltip, title or label), its sprite's id (`<use href="#icon-cart">`),
its icon's class (a family token and its name token, a token that says icon, i-*) or an icon
element's ligature (a tag or class that says icon, one word inside), its `data-icon`, test id,
`name` or `id` (none generated: none holding a digit — a1b2c3 — or four vowel-less letters; a word is
a word, hex letters or not — decade), its picture's file name, a
label clipped beside it: `nameFrom` says which. Only a control with no words at all is named so.

**Confirmation.** `clickPhrase` on a widget that holds a state (a tab, one of a row of pills — a row
that says it is one to choose in: tab, pill, segment, range, chip, pager… roles or classes — a
switch, a toggle, an option) reads it before and after the press (unwatched, where the driver's own
box puts it): `widget {kind, selected | pressed | checked, stateFrom}` when it changed as asked (a
pager's Next: `selected: false` with the `chosen` page it moved to; an option whose list closed on
the press: confirmed only when its picker now shows it). The widget is known as the very element
read before (whatever its words say now: Follow, Following), else by its role, its name and its place
in its row counted from either end, in a row still there by a word — drawn again under a new wrapper,
or with a sibling's words edited, it is still the one; a row put in its place is not.
Pressed but unchanged is `ok:false`, `activated: true`, `unconfirmed: true`, `reason:
widget_state_unchanged`, `widget` with what it shows (`chosen`: the one still chosen); a press that
removed it or left another in its place is `unconfirmed`, `reason: widget_gone`; one that chose
another member of its row is `unconfirmed`, `reason: other_member_chosen`, with `chosen` (only a
pager's Next, Previous or arrow may make another page current) — look before pressing again: a
toggle pressed twice turns back. A plain button, a link to another page, a control in a frame, a
grid's cell are pressed as before, with no reads.

**Naming the confirmation.** `clickPhrase`, `check`, `fill`, `submit`, `press` and `drag` take `confirm`: the
read that confirms the act, named with it — `confirm: "words"` (the page shows them once the act is done) or
`confirm: {shows?, gone?, change?: true | words, around?, timeoutMs?}` (`gone`: it no longer shows them;
`change`: lines changed, as `waitFor change` reads them; at least one; words at most 200 characters; timeoutMs
default 10 s, at most 30 s). APC reads it before the act (`confirm.heldBefore`: it showed already), acts once,
and reads after until it holds or the time runs out, within the op's own time; it never presses again. Held:
`confirmed: true` with `confirm {met: true, shows: <the line> | gone: true | change: {added}, heldBefore,
waitedMs}`, and an act whose effect APC could not read on its own is confirmed by it; a widget still in its
old state stands as read, with `confirm` beside it; a pager the engine could not prove advanced takes the read. Not held: `ok: false,
unconfirmed: true, reason: confirmation_not_observed` with `confirm {met: false, missed}` — the act was
delivered once; look before repeating it. Unreadable: `confirm.unknown: true`, the act's own answer stands.
Not on the account lane. An act whose effect could not be read says so in `next` and names this form.
A change read is met when the act lands on another document, if the runtime identifies both documents
(http(s)) and observes the act's own input; otherwise the ordinary change wait runs. The navigation receipt says
`change: {added: [], removed: 0, navigated: true}`; any `shows` or `gone` words named
beside it are read on that document.
In Fast and Ultrafast mode, where the chooser picks and cannot write, APC enumerates the reads that could
confirm the page's write acts (the control's own state, the region holding it, the address, a count or a
heading near it, a learned read: the page's reads, at most 24, eight of them the act's own, each tagged with
its source) inside the act's own choice question: the pick rides as `confirm` with
`pick {index, p, confidence, source}`, the receipt says `confirm.source: "enumerated"` beside the pick, and
a pick below the mode's confidence bar names no read (the act proceeds on APC's own reads).
Remembered: a `confirm` you named that held after the act and not before it is read again, unasked, when the same
act is done again with no `confirm` named: the same page (origin, path, query and fragment: the page the act began
on), op, words and scope, and the same key, state, destination, dialog answer, download, follow or typeOnly (never a
typed value: a fill's or a submit's is remembered per field; never an act aimed by a scan ref, never a `press` with
no label) — and only when the page before the act proves it does not hold yet. It only adds: on an act that answered
ok, or unconfirmed only for want of a reading, a read that holds gives `confirmed: true` with
`confirm.source: "learned"` and the page line it found in `confirm.shows`, as a read you named reports it (cut at whole words); any other
read leaves the reply exactly as without it — the remembered words themselves are never echoed — and one that does
not hold, or three running that cannot be read, rest it for that act until one is named and holds again. Never a
`change`, never words carrying a value you typed in this session (what you only looked for is no typed value), not on
the account lane, never on a replayed step; a named `confirm` always takes its place. If any learned evidence or
field added or changed by its reply assembly carries tracked typed input, the original reply stands and the memory is not settled.
The check includes typed needles of four or more characters embedded in longer words, separated by punctuation or spaces, or shown in another letter case or decimal-digit script;
unchanged fields of the act's own reply do not block a clean learned confirmation. Private to this installation.
When it has nothing for the control, a form this installation saw confirmed on same-shaped controls across sites — the
act's kind, the control as listed, its region, the text near it; no page word — is read instead, with the act's own target
words: lines added or removed around those words, the target line's own state words changed, or those words gone (never
any change or another line's same-count text replacement). It is read only for a plainly named control (no `pick`, `within`
or `group`) whose words show on one line before the act, only where the act's own reading lacked evidence, and only on the
act's settled view in the baseline document and frames; it never waits for later page activity or crosses a navigation.
The around read retains the baseline anchor's document and location; duplicate or displaced replacement anchors are unread.
An ordinary complete unmasked click view is reused, costing no second pre-act view (loopback median extra-view cost:
6.6–7.3 ms before reuse, 0 ms after). A separate view costs at most 1.5 s,
only on a site with no own rows for this op or whose own readings lacked evidence at least half the time; otherwise unread.
It binds only once promoted — at least one own confirmation, enough own confirmed sites, a high enough OWN rate, and enough
combined confirmations (the shared corpus lowers only the count minimum). Imported act logs are never evidence. It stands
down when required own evidence disappears, two own reads have spoken and their rate falls, or three reads running cannot
be read. A bound success resets that streak without adding confirmation or site counts. It holds to every rule above:
it only adds, the page before the act must leave room for it, never on a typed value. It reports
`confirm.source: "learned"` with `by: "shape"`.
Its evidence and every field its reply assembly adds or changes pass the same typed-input check as a remembered read's (the engine's own `source` and `by` tokens aside); contaminated evidence leaves the derived reply unchanged and the form unread.
Learned routes: a click or a check goes by the route its ladder takes for the control, as `via` says (`pointer`, `keyboard`,
`label`, `visible`, `covering_control`, `text`). The learner ranks routes separately for observed button, link, checkbox and
radio classes; evidence from one class never supplies another's preference. The same own-evidence gate and standing down
apply. The preferred keyboard is offered only to an enabled, non-inert native control of its evidenced class in the top
document, when the browser's centre hit reaches the control or its composed descendant and the ladder's modal, consent
or named-dialog checks admit it. Paint that does not intercept that hit remains a residual, as for the pointer ladder.
Focus, preparation and the final read are bounded by the act's budget and cancellation. The final read and a fresh private
account/document eligibility check immediately precede key submission. Driver input hooks finish before that read;
only a verified in-process Chromium pipe sender may submit a preferred key, otherwise it refuses. Route admission never refreshes the shared account cache or folds pending log records. Failed or unfinished focus ends without input; a completed focus miss may use
the default ladder on fresh facts. Nothing is pressed twice. Only an actually delivered preferred route says
`routeBy: "shape"` beside `via`; the ladder's own keyboard choice does not. The act is judged exactly as before; a scan ref,
a replayed step and the account lane are never offered a preference. Private to this installation;
Learning stays on by default; `APC_LEARNED_ROUTES=off` turns all route learning and dispatch off.
Learned dispatch defaults OFF (prove, then default on). Only `APC_LEARNED_ROUTE_DISPATCH=on`, after trimming
and lower-casing, offers a preference; unset or any other value keeps the default ladder. The learning-off switch wins.

**Limits.** A widget swapped for an identical one (same role, words, place and row) that already
shows the choice is taken for the one pressed: its confirmation is `selected: true`.

## rows: within, context and pick

**`ok` means the action happened.** A miss answers `ok:false` with what it found:

- `matched: 0` and `available: [...]` — the labels of that kind the page has now (a chat box that
  said "Ask anything" says "Reply…" after the first message). Retry with one of them. A `fill` that
  finds no field of that name names the `controls` that say it (a "Search the site" button that
  opens the search box): clickPhrase one, then fill. A clickPhrase whose words no control says but
  the page shows as text (a search result's title, when its link is its number) answers `asText:
  [{words, controls: [{phrase, href?}]}]` — the item holding the words and the controls in it:
  clickPhrase one of those.
  A clickPhrase that matches nothing may answer `alike`, controls sharing its words with no pick numbers:
  clickPhrase one of alike by its phrase. Each distinct printed phrase appears once. A phrase shared by listed controls has no control-specific descriptors; a unique phrase keeps its descriptors. Following the phrase uses ordinary clickPhrase selection, which may press its usual choice or return its numbered list. Alike makes no claim about a shared phrase's particular control. Entries carry no pick numbers or `within`. On an account page the miss's `candidates` is then [] and alike's entries carry `label`; that lane adds no next.
- `matched: N` and `candidates: [{pick, label, type, region, href?, context, under?}]` — several match (links that
  go to one address in one window — exactly two, one only a picture and one with words, in one small
  item with no inline script on them or on what holds them there: a card's picture and its title —
  are one destination and followed without asking; so are plain links, all to one other page in
  one window, with no script written on them, no role but a link's and none downloading (an article
  linked from its lead, its table and its caption): the first in the page's own content is followed
  and `sameDestination: N` says how many led there. Any other set, or links to the page itself
  (`#`, a section), ask: a script added by the page cannot be seen. Several that match, some showing
  the phrase and some only titled so, are the ones that show it). Repeat the
  call with `pick`, or with `within: "<words of that row>"`: a control every row repeats (a table's
  Delete, a comment's Reply, a row's checkbox or quantity box) is offered with each one's `context` —
  the words of its own row, card or item (a long paragraph's by its start and the words around the
  link) — and `under`, the heading of the section it sits under;
  `within` names either (`"Default Value"` for the picker in that section), else words of a panel
  holding it (`"2010 October"` for a day in that calendar, `"two gas giants (Jupiter and Saturn)"`
  for that link in its paragraph) — however the page spaces or punctuates them (`clickPhrase`, `check`, `fill`, `hover`,
  `drag`, `press`). APC never
  guesses, except that **the dialog in front wins**: a phrase that names controls inside a modal
  dialog (or the dialog holding the focus) and outside it names the ones inside — and the popup a
  person is working in (a date picker's calendar the focused field opened) wins likewise, unless
  `within` or `pick` says which. A phrase that names more than 400 controls is refused
  (`too_many_to_tell_apart`); text a person reads as clickable, found once in a look a bound cut
  short, is refused too (`look_bounded`: name its region). `pick` counts from 0, as the candidates
  are numbered; a press, fill or check that chose one of several by `pick` says which:
  `picked: {pick, of, under?}` (its number, of how many, the heading it sits under).
- `disabled: true` — the match exists but cannot be used now (APC looks again, briefly, first).

## submit (composers)

`submit {label?, value?, awaitReply?, replyTimeoutMs?}` → `sent`, `route`, `echoed`, `cleared?`,
`refusal?`, `newText`, `landed?`, `settled?`, `generating?`. It sends a composer (chat box, comment
box, search box): the message into the box, then the box's own send control, once — found by
structure (the form's one submit; a control that says it sends; the icon typing enabled; never a
menu arrow, attach, voice or close). With no `label` it takes the page's one message box. `sent` is
true only when the message shows outside its box, the page moved (`landed {url, title}`), or the box
let the message go (`cleared`) while the page answered in words that are no refusal. `awaitReply`
waits (bounded) until the page stops writing (a Stop control, `aria-busy`, a progress bar mean
"still writing") and returns the reply in `newText`; `generating: true` means the bound ran out.

## press, hover, drag, scroll and waitFor

| Op | Arguments | Answer (besides `ok`) |
|---|---|---|
| `press` | `key` (Enter, Escape, Tab, Shift+Tab, Space, arrows, Home/End, PageUp/Down, Backspace, Delete), `label?`, `within?`, `pick?`, `settle?` | `pressed`, `appeared` (what the key made appear), `focus` (what holds the focus now, as a person hears it: `role`, `name`, states; a grid's `cell {cell, row, column, at}` by its row's and column's header words; the option a combobox points at, `via: "activedescendant"`; `selection`, also an open combobox list's aria-selected option when none is pointed at); Enter (Space on a select-only combobox) that leaves a combobox's open list, the focus and the box's value as they were, the page settled with nothing shown or gone: `changed: false` with `next` naming the option pointed at; on a slider, spin button or number box its `value`, and `atLimit {limit, min, max, blockedBy?}` when the key moved nothing at its limit or against a neighbouring thumb |
| `hover` | `phrase`, `pick?`, `within?` | `hovered`, `revealed` (what the page shows now: a menu's items, a caption; a menu describe names under `menus` is said by the items it shows once the hover opened it — one that fades in shows no new words; a flyout inside it still shut says none — and by none while it stays shut), `reasserted?` (the target moved out from under the pointer and was hovered again, n times, at most 2) |
| `drag` | `phrase` (what to pick up), `to` (where to put it), `within?`, `pick?`, `toPick?` | `dropped` (it moved, or the page changed), `moved`, `revealed`; a slider's thumb: `bounded {value, from, min, max}`, `atLimit` at its end or against its neighbour; or `path: [[x, y], …]` with no `to` (2–64 points in the px of the surface `phrase` names, as clickPhrase `at`): one stroke, the press held, a move a frame; `of?: [w, h]` refuses a changed size; `delivered`, `changed`, `where` |
| `scroll` | `to?` (none: one view down; `"bottom"` or `"end"`, `"top"` or `"start"`, or words to bring into view), `times?` (≤ 10), `positions?` (`positions:true`: visible grid row positions) | the part it turns is chosen once (toward words, the scroller that holds them) and the pointer rests over it where no other scroller or embedded frame covers it; `scrolled`, `revealed` (what appeared), `grew` (it loaded more), `atEnd` (ok false: no further), `found` (words: ok only when a person could see them); `to: "bottom"`/`"top"` goes the whole way at once (a long file, a grid that draws only the rows in view, a feed: again while more loads, 3 turns unless `times`) and answers `inView`: the screen's words there, top to bottom, a row's cells on one line |
| `waitFor` | `text?` (with `gone: true`, until it is gone), `timeoutMs?` (default 10 s, ≤ 60 s), `ms?`, `then?` | With text: `met`, `line`, `waitedMs`, `unknown` (never taken for gone); `settled` and `note` when the page went quiet without the words (look before waiting again), `framesUnread` when frames did not answer. Without text: bounded `settle`, using `ms`, else `timeoutMs`, else 1 s (≤ 30 s), plus the requested view; `gone:true` still requires text. |
| `explore` | `budgetMs?` (default 8 s, ≤ 20 s), `limit?` (default 12, ≤ 32) | exploration of the page as listed, reversible as the page declares it, in listing order, through the same acts as yours, each proved reversible before it is pressed from the listing's own structure: a disclosure (an activation with `expands` — aria-expanded on the control itself — with affirmative `pressButton` identity and no checked, selected or pressed state; never a menu or tree item, a reset, a form's submit, an anchor, a dialog's control) pressed and pressed again (expand, collapse: undone when its state read back), each ARIA tab (a step with `tab` and its `tablist`) switched to and its own list's current tab switched back (undone when that tab reads selected), a `menus` entry hovered and the pointer moved away, a text field's constraint state read from the listing (`required`, `invalid`, `bounded`: a min or max). Nothing else is pressed — no link, no menu command; no fill, submit, drag, select or navigation is dispatched; framesets are left alone with `partial`; no listing row carrying `frame` is planned or used to park; nothing inside a dialog, nothing on a walled page, not on the account lane; a new document, or a dialog that appears, ends it. A tab changing a same-document route is returned home by selected state and notes `route: true`. Counts only — `tried` and `read` per class (`disclosure`, `tab`, `hover`, `field`), `unreadable`, `missed`, `undone`, `notUndone`, `timeMs` — and `explored` (each by its listed name: `kind`, `read`, `undone`: true, false, or null when its restoration could not be read; a disclosure with no first flip read stays null, never restored by matching words); `route: true` on a tab that changed a route; `partial` when the budget, the count or an end cut it short; `ended` (`navigated`, `dialog`, `wall`, `deadline`); `dialogs` and `opened` as counts when the page opened any. Each act is recorded as yours are, marked as exploration. |

Prefer `waitFor {change:'words', around?, timeoutMs?}` (or `then:{waitFor:{change:'words',around?},timeoutMs?}`) for a delayed answer near words already shown: it waits for changed lines around their first showing (default 6 each side), against the last act's view on this document, without ending on quiet; `change:true` watches the whole shown view, and timeout (default 10 s, ≤60 s) answers `met:false, still:true`.

`explore` is for a page you have not acted on yet: it tries the reversible controls the listing shows — a disclosure expanded and collapsed, a tab switched and switched back within its own list, a menu hovered and the pointer moved away, a field's constraints read — and attempts each restoration before the next; what it could not undo, or could not read back as undone, it says (`notUndone`, and `undone: false` or `null` on that entry). It presses only what the listing proves reversible beforehand: never a link, a menu command, a submit or a reset, an anchor, anything in a dialog or a listing row carrying `frame`; expanded controls must carry affirmative button identity without additional selection or choice identity and without native or declared activation ancestors (including across shadow hosts and slots). Every press and return needs an exact folded name unique across the complete listing and one possible match in an additional bounded page-side inventory, including alternate names, aria-hidden controls, options and onclick elements; a control whose listed name the engine inferred (`nameFrom`) is never pressed, made a home or parked on, since that inventory cannot count the control itself; reaching any listing or read bound leaves fields-only exploration and reports `partial`. Hover openers require a unique listed name; park targets also require the page-side count. These completeness facts are private to explore and never change describe. The first receipt must name the planned button or tab with matching role/type before another press, and a disclosure must also have a read expanded state; missing evidence stops with `undone: null`, counted `notUndone`, and `partial`. Framesets and pages containing frames report `partial` and read fields only because the frame merge cannot prove a complete phrase inventory; it reads a field without focusing or typing; it stops when a dialog appears or a new document loads. A tab that changes only the route is returned to its home and reports `route: true`; restoration is judged by the home selection. A disclosure whose first flip was not read reports `read: false`, `undone: null`, counted `notUndone`; unchanged shown lines cannot prove that state was restored. Read `explored` for what each control is (`kind`), then act as you would. The structural proof cannot see a handler that sends: a `type=button` whose script submits its form, or a POST inside an `aria-expanded` handler, may send even when the declared widget is reversible. Nothing in the page's own ARIA can prove the absence of such a handler; a handler may also navigate.

## verify

`verify {answer?}` → `{ok, status, show, caveats?, next?, warnings?}` is the stop op. `answer` is one
nonempty string or a list of strings. It keeps up to 12 entries and 2,000 characters per entry;
excess entries/characters are truncated with explicit warnings, never an oversized-input refusal.
It derives quoted parts, numbers with units/currency, dates and proper names from descriptive answers,
falling back to distinctive whole words. Concise literal values stay intact. At most 12 values are
searched; only the first five derived values are grounded into occurrence refs. Additional values
receive `answer_values_limited` with a `remaining` count, keeping the verdict uncertain. Derivation
and omitted values are caveated: locating part of an answer never proves all its claims.
`show` contains one `{"op":"finish","refs":["opaque reference", "…"]}` command with the located
refs in answer order (at most five; more are caveated). It stays empty when the look is unstable or
no value is located. Ambiguous, lost or changed-page values produce no unbound fallback finish.
Run the show batch as given before answering. `finish` remains available directly with its
whole-value and innerText-boundary checks.

Verify is read-only: it never scrolls, clicks, executes the batch, or reports success on its own. It never reports `done`. With answer
values it takes a bounded isolated reader page look, searches the values, and takes a final look.
Both looks must be settled and complete, with the same revision and digest. Each look has its own
1,500 ms deadline. Empty verify performs no DOM look.

The internal page verdict gives each condition `held`, `set`, `open`, `contradicted`, or `n/a`,
with a rule and witnesses. The raw reply keeps the existing shape: caveats contain `id`, `reason`,
`words`, and optional `page`; rules, witnesses and digest are not extra public reply fields.
Every held firm rule stays uncalibrated and contributes `uncalibrated_rule`.

A hold requires current state plus a distinct record. A trusted S1 receipt counts only after its
URL, document and result fingerprint match the fresh look. A contrary page state revokes the ledger
hold and its pending promotion. Lineage is limited to a non-sponsored member of a proven list:
an eligible click takes a bounded 50 ms isolated pre-input surface witness, checks its digest and
member identity, and stamps the destination. Other navigation clears the lineage. Detail options,
range values and toggles are rechecked on the destination. Internal click identity metadata is not
included in the public effect.

The value-blind `verify.shadow` journal retains condition statuses, rule/veto IDs, evidence counts,
part timings and digest, not raw page words, URLs or answer values. Navigation, changed digest,
incomplete reads, busy or challenge pages cap the verdict at uncertain. Caller/page precision is
ignored; the owner-controlled table ships empty and V2 has no successful terminal branch.

Status `uncertain`, with `caveats`, covers unsettled, ambiguous, `set`, contradicted, unavailable,
or ungrounded conditions and values not found on the current page. Report those caveats with the answer.

Status `done` is disabled until live calibration enables trusted rules (V4). located text alone never certifies task completeness.

Status `open` has `next` equal to verify's own retry only when a complete read finds no value
and no near variant (including its numbers/core words as whole words, not substrings). A repeated verify on the same revision
with the same values is `uncertain`, with no `next`. There are no act proposals; run its `next`.

For `done` or `uncertain`, run `show`, then answer with the caveats. Finding text is not
proof that it is visible in a screenshot: finish performs the scrolling and visibility check.

## finish and dismiss

- `finish {refs?, text?, ref?, what?, close?}` → the task's last look. **A write is not verified by showing words.**
  After a direct `submit` or a named commit control, `writeEvidence.delivery` records input (`withheld`,
  `delivered` or `uncertain`), not server acceptance. A held repeat says plainly that nothing was pressed this time;
  do not call it an attempt with an unclear result. After delivered input, a success banner, loading text or `activated:true`
  is not proof: reopen the intended account, balance, order or receipt and report what it shows. If the page says its
  purchase request is still pending, wait and read that record after it settles. `finish` can return `ok:true, shown:true`
  even for stale text or a rejection. `taskVerified:false` means this look does not establish the write. Check a fresh
  authorized record for the intended account, record and attempt. Report the receipt and any duplicate writes, or the
  rejection and its reason; otherwise say unknown. Do not infer approval or payment from submission.
  `write_outcome_unknown` holds a repeat of an uncertain direct send in the same task. This is not a durable
  server guarantee: a browser can repeat a POST after losing the response. Never retry on that basis. Require
  renewed evidence of non-acceptance or service-guaranteed idempotency for the identical request, and current
  authorization. A new task, different control or owner restart is not evidence. `taskReport.writeInputs` counts
  observed inputs by delivery; legacy `sent` also covers uncertainty.
  `activated:false, reason:"form_changed", notPressed:true` is not an unknown: APC compared the form with what was filled
  before the press, found a box changed (`changedBox {field, now: rewritten | emptied | replaced | marked_invalid | unticked | ticked}`) and
  left the press out. Look at the form, fill that box with what it should hold (a box the page rewrites, such as a ZIP
  with its town: exactly what it shows), then press; nothing is held back.
  The same mark and hold follow a control of any name that was seen to post a form the page then showed nothing for,
  and a control named for a purchase (Complete purchase, Donate, Subscribe, Order now) whose page was seen to send a
  request of its own that the service did not refuse, with nothing shown by the control. A request the page sends
  only after the click's reply counts too, until your next act of your own; a repeat of the click sent before then
  waits up to six seconds for it. That part is left out on a page that sends such requests by itself at other times.
  This needs the session's request counters: they run with replay at its default
  (`on-request`) or `always`; with replay `off` only `submit` and the commit names are held, as before.

  On the page that shows the result: the
  answer's words (`text`, as the page says them; else the list `what` names, from its first item as
  `extract` shows it, its first three records whole when the view holds them — `from: N` shows it from
  record N instead, so a long list takes one screen per invocation: `apc '{"op":"finish","what":"…"}'
  && apc '{"op":"finish","what":"…","from":4}'`; text the page does not say as given shows its longest
  part the page does say, `from: "part"`, together with what the page says of the rest of the text
  beside that part in the part's own record (a card's other row: the two are brought into view as one,
  seen only when both are, and, with the elastic window on, the window grows for both; several texts
  given as lines the same, each named in `parts`; a rest another record of the list says, one a
  scrolling box or frame keeps out of view, or one the page does not say, leaves the part shown alone,
  and so does a part in no list of three or more like records one under another; where the texts with
  their rests cannot be shown — not in one view at the window's tallest, or under a layer the part
  alone clears — they are shown by their parts alone; a later `finish` of a part's own words shows
  those words alone, save the `finish` a reply's own `next` gives) — words that run in order across a card's or a row's own
  boxes are its words as given; words the page says in its own order show the block of its text that
  holds nearly all of them (at least two, three in four), also `from: "part"`, and a block holding
  fewer is only said (`closest`: the page's own words, to give as the page says them); else
  the words of your last `find` on this page) brought into view by the wheel — in a panel that scrolls
  on its own too, a panel inside a panel — clear of a header or a bar at the view's edge, and checked
  seen: every line of them in view, inside every box that clips them (a line an ellipsis cuts, words
  kept for screen readers are not seen), what the pointer meets there is the words, and no layer paints
  over them (a veil the pointer passes through covers them all the same, and so does any fixed, sticky
  or absolute opaque box stacked above a line of them, however small). Words split across a line's
  parts are the words' own range, never their whole paragraph. `ok` and `shown: true` only when a
  person would see them. A layer over them that blocks the page (a dialog, an offer, a consent tool),
  or a bar a scroll cannot move them from, is closed as `dismiss` closes it and said (`closed: [{name,
  kind, by}]`); `close: false` only names it (`covered: {name, kind, close}`: the words of its own
  close). The answer gives the line that holds the words (`line`, secrets masked) and what the screen
  shows now (`screen`, ≤ 800 characters, top to bottom as a person reads it; words under a layer are not
  in it, secrets the page marks — on the words or on any holder — are masked). Not on the page: `found:
  false` (with `hidden`, the controls that show words a part holds shut); found but not brought into
  view or cut out of sight: `unconfirmed` (with why); a look that could not be made: `unknown`. A press
  that took the page to another document is said (`navigated`, `page`). A navigating close,
  revision change during finish, or revision differing from the last verify returns `ok:false`,
  `status:"changed"`, `changed:true` and a verify retry, even if the new page shows the words.
  History updates within the same document that only change page/scroll URL parameters do not
  trigger `changed`; path, filter, document and session changes still do.
  A `ref` binds the specific occurrence chosen by verify. The choice order is the only visible
  occurrence outside navigation/panels, the extracted member, the member holding most answer values,
  the first organic member for a pick, then the detail page's main heading region. Otherwise verify
  reports `answer_ambiguous`. Extract specs/titles and find contexts are hints; keys are recomputed
  during verify. Refs stay in the isolated world's `__apcTaskRefs`, never the page's world.
  Finish resolves the WeakRef, path plus fingerprint, member key within the list signature, then
  a unique whole-value occurrence, rechecking identity and value on every route. Failure returns
  `ok:false`, `status:"ref_lost"`, frames nothing and adds one to the finish journal's `refLost`
  count. A page change still takes precedence as `changed`. Pass the batch's ref unchanged.
  `refs` takes one to five answer refs and chooses one viewport-height window that fully shows
  the most values, preferring earlier answer values on ties. A value taller than the viewport
  has its top brought into view; that alone does not count as fully shown. It uses isolated box
  reads and the same trusted wheel path, then handles at most two blocking layers and checks
  every ref together in one final synchronous isolated read. This form returns `shown:[refs actually shown]`, `rest:[remaining refs]`,
  and `next:{op:"finish",refs:[…]}` only for resolvable, showable refs that did not fit.
  Lost, foreign-frame, clipped and hidden refs stay in `rest` with their own reports and no retry.
  An unchanged ref set and page revision with nothing newly shown also returns no `next`. `ok` is true only when every
  selected value is shown; it does not assert task completeness or that `rest` was displayed.
  `changed`, `ref_lost`, `covered`, `closed`, `frame` and `line` retain their evidence meaning.
  Refs owned by another browsing frame are reported as `frame:[{ref,frame}]` and left in `rest`,
  never guessed or silently replaced by page text; this multi-ref form does not scroll a child
  browsing frame. An all-child-frame request therefore has `ok:false`. The single `ref`/`text`
  form below still supports showing a child frame's value. Lost references remain reported.
  Text matching joins only computed-inline text, keeps layout edges separate, uses verify's
  whole-value boundaries and rechecks the chosen node. Words only in a frame are read
  in that frame's own isolated world (`frame`), turned to by the wheel over the frame, carried into the
  page's view through its holders' scale and cuts, and seen only when the page puts nothing over them; a
  frame that cannot be read that way is said, never read in the page's own world. Every bound is the
  op's own (40 s from arrival, including queue time, within the op's limit: **time**). Call it last, once you have the answer: the final screen is what a person
  checking the work sees.
- `dismiss {then?}` → closes what blocks the page as a person closes it: its own close, dismiss, "No
  thanks" or (an offer's, a notice's) "Continue"; else Escape; else a press on its backdrop where the
  backdrop itself says it closes the dialog (no words, no control of its own, a dismiss mark; a native
  dialog that closes on any press outside it). Never a control that sends its form — save a consent
  tool's own form's reject, necessary-only or close — nor one that agrees, subscribes, signs in, buys,
  sends or deletes, a link that leaves the page, a close whose layer says closing it agrees (a sentence
  where closing is the condition or the means and agreeing is not negated: "by closing this banner you
  accept", "en fermant … vous acceptez"; never "accept, or close without accepting"; in English, French,
  Spanish or German) — nor Escape or its backdrop then — a Continue whose layer says going on accepts
  terms or attests an age, a "Cancel" that cancels an
  order or a subscription, nor a table's header. A close inside a component's shadow root is found; one
  in a frame of this site is pressed through the frame's own reader; a layer drawn in another site's
  frame is said with its close (`inFrame`) and never acted on. A consent tool is known by its own words
  (`recognized: "words"`); a common consent platform's name only corroborates weaker words of its own
  (`recognized: "words+platform"`), never alone, and never decides a press. A consent tool is answered
  with its privacy-preserving choice (Reject all, Necessary only, Continue without accepting) or its
  close — never Accept; one whose controls only agree is left, and said. One that does not block the
  page (a bar, a card in a corner) is closed too when it has a close of its own; a bar of the page's own
  only by its close or a decline, never a chat window. A layer is one only where the page lies beneath
  it: a fixed shell that holds the page (inside a wrapper or a component too), or a background under
  it, is the page; a part of the page that sticks (a header, a table's head) is never closed. A press is
  made where two looks agree the control is, and checked under the pointer before the click (a control
  that moved there is never pressed); a close counts only when the page shows again where the layer
  stood, and still does 600 ms later. `ok` when nothing blocks the page after (a look that could not see
  the whole page says `unconfirmed`) — but a dismiss that closed nothing while a dialog stands open that
  does not block the page (a listing's filter panel) is not `ok`: `closed: []`, the dialog it found as
  `found: {name, kind, close | controls}`; `closed: [{name, kind, by}]` (kinds: `consent`, `newsletter`,
  `adblock`, `dialog`); what still blocks it is `blocking: {name, kind, close | controls}` with
  `unconfirmed`. Every name said (a layer's, from its label, its heading or its words; a control's; what
  covers some words) is masked as every read is: `Password: [masked]`. `describe` says a layer that blocks the page as `blocking` (with its close), and so does
  the answer of an act it stood in the way of. Every bound is the op's own (30 s in all, within the op's limit: **time**).
- An "ad blocker detected" wall APC raised itself: its tunnel refuses ad and tracking hosts (pages
  settle sooner). A layer that blocks the page, or a bar over a good part of the view, whose words say an
  ad blocker was seen or ask for it to go — never words in the page's flow, never a class or an id — on a
  page whose ad hosts APC refused, is loaded again once, that origin's ad hosts let through for its pages
  only (only while it is the browser's one page; connections let through end when the page leaves the
  origin, before an act that may open a window, or when they idle) — refusal stays on for every other
  page — and the answer (navigate, finish, dismiss) says so: `adBlockWall: {origin, refused, wall,
  relaxed, reloaded, cleared}`. Never on a page whose state APC changed (typed into a field, checked a
  box, chose an option, clicked, dragged or stepped: `reloaded: false`, `why`) — a key that only moves
  (arrows, Page Up/Down, Home/End, Tab, Escape), a key pressed with no field named, or a layer closed
  changes nothing — never from a look (describe). The wall is looked at again a fixed moment after the reload (as
  long after as it first showed, within the op's time). A reload that fails, or a wall that stays, gives
  the allowance back (`revoked`: refusal on again there too); one on a page where nothing was refused is
  only said.

## upload and download

| Op | Arguments | Answer (besides `ok`) |
|---|---|---|
| `upload` | `paths` or `path` (absolute), `phrase?` (the file control), `viaPhrase?` (a dropzone or a button that opens a chooser), `pick?` (zero-based control choice), `then?` | `attached`, `via`, `files` (never submits) |
| `download` | `url?` (any HTTP(S) origin), `path` (absolute) | up to 16 MiB fetched by the session's own browser, or the last download |
| `clickPhrase` + `download: {path}` | a control that makes the page download | the saved file's receipt |
| `readDocument` | `url?` or `link?` (a link's words as describe lists it), `pages?` (`3`, `"1-5"`, `"5-"`) | a PDF's pages in reading order, tables as markdown; `more` holds the `next` call |

`readDocument` reads a PDF where it is, without downloading it. With no `url` or `link`: the PDF the session holds (one a
click or a navigation downloaded), else the page itself when it shows a PDF no form sent it to (a form's answer is
never sent again). A PDF download's receipt names the call that reads that very file. Else an ordinary link's address, read in
memory with the session's cookies: reading never saves a download and keeps no copy of its own, and a second read of the
same address asks the site only whether it changed. Up to 50 MiB, cut at the bound as it arrives.
Every reply names its document by content (`doc`); a continuation reads those same bytes. Each page comes back as
`{page, label?, text}` in reading order (`returned` lists them), its tables as markdown: a table drawn with rules is read
cell by cell (a heading over two columns joined to the heading under it, "2025 H1"; a value that spans rows given on each
of them), one that runs on to the next page says `(table continued from page N)`, and one whose rows or columns cannot be
told apart is given as positioned words. A page with no text layer, mostly an image, or with such a table offers its
`picture`: a call that answers as `image` does (a PNG file, or inline), any page on request (`pageImage`); APC cannot
check an answer read from a picture. A locked PDF says `locked`; a web page served in the document's place says so. A
reply holds at most 16,000 characters; the `next` in `more` reads on. Rarely needed: `limit` (characters), `boxes: true`
(each page's `size` and `boxes`, `[x, y, width, height, text]` in points from the top left), `path` (where a picture
goes). To keep the file itself: `download`, as before.

## eval, network, readData and screenshot

- `eval {source, then?, autoreturn?, identityId?}` → `result`: JavaScript in the page, answered as JSON (paused on a page after a
  blind fill until it navigates; see Private API keys and broker transfers). An eval BEFORE a blind fill counts too: once your
  eval has run on a page, a password or card that `brokerFill` or `signIn` fills there later is refused (never sent) when its
  form sends by script, because APC cannot tell your script from the page's. The fill then stops before typing, the refusal
  says `cause: "agent_eval_before_fill"`, and an eval on a page with a sign-in or card box says so at once in `fillNote`. On
  such a page wait with `describe`, `read` or `waitFor {text}`, never eval; if you did eval, load the address again (a fresh
  page) before the fill, unless the address works only once. `source` is one expression
  (`"document.title"`, `"[...document.querySelectorAll('td')].map(td => td.innerText)"`) or a body
  that ends with `return` (`"const rows = …; return rows.length"`); `expression` names it too.
  `autoreturn:true` safely returns a statement body's final expression for this request. Either
  may `await` (`"(await fetch('/api/items')).status"`). 4 KiB,
  10 s. An answer that is not plain data (a page element, a function) is refused with the fix. It
  runs in a world of its own beside the page's scripts: the page's elements, their words and
  values, and `fetch` with its session are there; its scripts' variables (`window.app`) are not.
- `network {since?, contains?, body?, limit?}` → `calls`: the data requests (XHR, fetch) the page
  made since it loaded (or since a time): method, url, status, type (JSON, CSV, text, …); `body:
  true` adds each answer's start (≤ 2,000 characters; `null` for a stream — events, parts, raw bytes
  — for one over 256 KiB (in bytes), said by its length or found on reading, and for one gone or
  unfinished; an answer of unknown length is read whole before it is measured). Where a table's rows or a search's answers come from.
- `readData {url}` → fetches one such same-origin JSON address with the page's session: `json`
  (the body as given; `truncated: true` past 256 KiB). An answer that is not JSON — a page, text,
  an error status — is `ok: false` with what it was (`type`), never read as data.
- `screenshot {path?}` → a PNG of the view (to the absolute `path` — a new file in a directory that
  exists, never over another file — else one under the session's state): for charts, canvases and
  icons text cannot carry. The page is never changed to take it. Once the broker filled a value this session, the
  picture is covered wherever the page holds or shows it: a box the broker filled (the browser's own card autofill
  too) while it holds it, and every element of any frame whose text, value or attributes show the value (grouped or
  dashed too; inside closed shadow roots, and an element's ::before/::after) whether or not the filled box is still
  there; while a filled box holds it, also the canvases, SVG text and data:/blob: pictures of its document. Each cover
  is grey, the same whatever the value (`covered`: how many; `coveredKinds`). A covered box that moves, or a page that
  cannot be checked, refuses the picture (`code`, `next`). Not found: a page that sends the value to another document
  by postMessage and draws it there (that document holds the value anyway), or writes it into its own stylesheet.
- `ariaRegion {phrase? | selector? | point? | token? | scope:"body"?, live?, maxNodes?}` (research,
  branch exp/aria-engine) → `snapshot`: the accessible roles, names and declared states (checked,
  selected, expanded, pressed, disabled, current, value, level) of the control a phrase names and of
  the region it governs (aria-controls / aria-owns, its controllers, its owning group or small form,
  and the page's live regions), read by Playwright's own aria engine in APC's isolated world. Called
  again with the `token` it returned, it reads the same region and adds `diff` and `effect`
  (`target_state`, `region_state`, `new_node`, `nothing`). A state the page does not declare is
  `null` (unknown), never false.

## observe and runFlow (flows)

`runFlow {bindings:[{match:"regex", value} | {match, values:[…]}], message?, startUrl?, maxSteps?}`
fills a form (or a wizard, step by step) by label patterns, activates it, and judges what the page
did. `status`: `completed`, `ambiguous` (+`ambiguity.unmatched`), `no_progress`, `blocked`,
`bindings_required` (+ what the learned flow needs), gated states for walls/sign-in. The answer
also carries `activations` (how many presses), `answer` (what a form that answers in place said,
and whether it refused), `composition` (for `message`), `fieldMismatches`, `trace`, `surfaceHead`.
A completed flow teaches its protocol (never the values) to the origin's warm record: `capability`
shows it; the next run on that site reuses it — its answer says so (`capabilityReuse {origin,
recordDigest, healed}`) — and heals renamed labels against it.

## Private API keys and broker transfers

| job | how (values never come back, except a saved address, email or phone number, and a person's home and work address, that the person left readable) |
|---|---|
| sign in with a saved login | `signIn {login?, submit?, fields?}`: finds the login, the boxes (in a frame too) and the form's own button in one call; the reply says what the page shows (`help signIn`) |
| find an entry | `brokerFind {words, limit?, after?}` (shell: `apc broker find WORDS`): ids, titles, sites, folders, field names, protected or not; `words` that are one pasted page address or host (`brokerFind {words:"https://portal.example.com/login"}`) answer every login saved for that site in one call, each with its `match` (`exact` host first, then `site`: the same site); none saved for it: the logins whose words hold the site's name (`match: words`), else "No login for this site."; a saved address, email or phone number and a person's home and work address also come with `values` (their saved words), unless the person hid the entry (`hiddenFromAgent: true`); no words: every entry, 25 at a time, `next` is the `after` of the next page |
| import a key from a page open here | `brokerTransferOpen`, `brokerPrivateDiscover`, `brokerPrivateCopy`, `brokerPrivateStore` (below) |
| import from the person's own browser, signed in there | KeeVault: `keevault_private_copy {target: {tabId, origin, selector}, mode}`, then `keevault_private_store {slot, ref, fieldLabel}` into the entry, when APC's vault is the KeeVault file (`apc status`: broker.vaultBound); APC reads the file again at its next broker op: no second sign-in |
| import with no extension | the person: `apc broker`, the entry, `a` (add field), the label, paste (hidden), ⏎ |
| create an entry | `brokerCreateEntry {type, title, origin?}`, then import into it; for a password export use `brokerImportPlan {path, select?}` then `brokerImportWrite {path, planId, select?}` — never open or quote the file; the person approves that one plan once in Relay before anything is saved, unless they have turned the transfer gate off; afterwards tell them to delete the plain-text export |
| release to a site | `brokerFill {values}` or `brokerPrivateFill`: the transfer gate decides |
| name an entry in a ref | `broker://host/Field` is the entry saved for that host (`www.`-insensitive); `broker://@Title/Field` is the entry with that title (a whole title first, then a substring; exactly one must match); `broker://id=<encoded-id>/<encoded-field>` selects an exact id (encode each component with `encodeURIComponent`); `brokerFind {words}` returns a ready `reference` on every field; ids retain the same site binding and transfer gate |
| a page asks for a passkey | the reply's `challenge`; the broker's own passkey for the site: `brokerPasskey {action}` (`help passkey`) |

Importing from the person's own browser keeps the value out of every reply, as a page capture here does; KeeVault's store
does not tie the value to the entry's site, so store it only into the entry of the site it came from. The transfer gate then
releases it like any other field.

To fetch an API key without seeing it, open a transfer session and use
`brokerPrivateDiscover {transferSession,source:{origin}}`. Recognized isolated
values return a secret kind and opaque `captureHandle`, never their contents
or a page-provided label. Capture with
`brokerPrivateCopy {transferSession,source:{origin,captureHandle}}` and use
`brokerPrivateStore` to create a protected field in the chosen broker entry.
The agent can create the entry and edit its non-secret metadata first; no
plaintext API key is needed in those commands. Explicitly labelled API-key,
access-token, refresh-token and client-secret fields are masked in `describe`.
Ordinary key names, descriptions, IDs and token counts remain readable. This
also covers labelled static displays in text/find/extract/describe; it is not
universal masking of arbitrary page content: a compound secret's name labels a secret
whatever qualifies it ("Password for production", "API key 2", "Password reset code"), unless the
word after it names another thing about it (its policy, hashing, warnings, file, type, endpoint,
price…: a manual's `password_encryption`, `md5_password_warnings`, a "Password policy"); a bare
"secret" or "credentials" only as the label ("Your secret"; "Secret menu" is a menu), and a bare
"token" only over a value that reads as a credential ("Token: USDC", a coin table's Token column
and "Price per token" are read). A term a manual sets as code and defines in prose (a `password`
authentication method) is documentation; a column that describes a row (Description, Default,
Type) is never its value. Words said with a secret's label on one line are masked from the label
on, each label on its own ("Token type: Bearer, Access token: …" masks only the token), and key
material, an Authorization header's credential, `NAME=value` keys (`DB_PASSWORD=`, `GITHUB_TOKEN=`)
and a password in an address are masked whatever labels them;
do not inspect a secret through `eval`, `document` or unrestricted readback.

`brokerPrivateCopy {transferSession, source, destinationOrigin?, mode?, identityId?}` captures one value into a slot, never into a reply.
Its mode is one of three, tried in this order: `field` (the default: the box or display `source` names), `selection` (the text
selected inside it), then `copy-button` (the page's own copy button, clicked once; its `copy` event is read as it happens,
`captured: "event"`). A button that copies with `navigator.clipboard.writeText` raises no copy event, and a page can stop
its event before APC reads it. In a browser with NO window (on Linux, where this is measured), with this page the only
page open and no frame of another site in it that may write the clipboard, such a button is captured all the same: APC
reads what the one click leaves on that browser's own clipboard, from a page of its own, takes it only where the
clipboard changed with the click (`captured: "clipboard"`), and then empties that clipboard only while it still holds
exactly what was captured (`cleared: true`; `false` where something else stood there by then, which is left alone). The
checks come BEFORE the click: another page open answers `other_pages_open` (its `pages` name them by origin and title:
finish with them and close them, then copy again); such a frame answers `copy_frame_may_write` (its `frame` names it);
nothing is clicked. `copy_unchanged`: the click wrote nothing, or the same value was already there. `copy_not_alone`: a
page opened or a frame appeared with the click; nothing is kept, and what the click wrote stays on that browser's own
clipboard. With a WINDOW nothing is taken automatically and no clipboard is read or emptied: a button that copies through
its copy event is still captured from the event; one that writes directly answers at once (`copy_not_observable`), and
then reveal the value on the page and capture it as a field or a selection (look with `describe`), or the person presses
the button and `apc credentials create-from-clipboard` takes it. Either way the click itself puts the value where a
person's press would: with a window that is the person's own clipboard, and APC leaves it there. A button inside a frame
is named as a fill names one: `source: {origin, selector, frame: {selector, origin}}`, and the value belongs to the
frame's site; there the copy event is the only source, and in that same browser with no window another page open refuses
it before the click too (`other_pages_open`). On an account's page (`identityId`) `copy-button` is the copy event alone:
no clipboard is read or emptied there, and other pages are not looked at.
One limit of that emptying: a value the page writes within about a millisecond before it can be emptied with it, because
no browser offers a single step that compares and clears.

For a signed-in account page, add its exact `identityId` to
`brokerPrivateDiscover`, `brokerPrivateCopy`, `brokerPrivateFill` or
`brokerPrivatePaste` (or inside `source`/`target`). APC captures from that account's
active Firefox page and sends authenticated ciphertext to the warm owner;
the reply still contains only an opaque slot. No browser cookies or profile
state are copied. Fill and paste use that account page with the same four
transfer modes, pinned document/element checks and encrypted private payloads.
They never fall back to the warm Chrome page. This protects the agent-facing
API and transport from accidental value disclosure, not against hostile
processes running as the same operating-system user.

Open a private transfer session with `brokerTransferOpen` and use the returned
`transferSession` for copy, paste, fill, store and cleanup. Each agent uses its
own session. Discovered handles last one minute, belong to that session and
allow one capture; navigation or element replacement refuses capture. Discovery
covers the main document only (an explicit `frame` or `frameName` there is
refused); a copy button in a frame is named with `source.frame`, and a private fill
into a frame names it with `target.frame` (below),
and `signIn` finds a sign-in form's frame itself.
If several candidates have the same kind, do not guess: an explicitly known
unique selector is still supported as `source: {origin,selector}`.
Store takes the returned
`slot`, an existing `entryId`, and an exact field name such as `API Key`.
Storage creates a missing protected field. Replacing one requires `replace:
true` plus its current `expectedModifiedAt`. Copy and storage have no outbound
approval, sobriety or PIN requirement.

`signIn {login?, submit?, fields?, within?, transferSession?, reload?}` → `state`, `login {id, title, onSavedSite}`, `steps`, `frame?`, `says?`, `choices?`, `next?`: signs in with a saved login in one call. Use it on any sign-in page; `brokerFill` and `brokerPrivateFill` are for other fields. Do not run `eval` on a sign-in page before it, and open no window to sign in unless the person asks for one.

Which login: `{"op":"signIn"}` uses the login saved for this page's site. `{"op":"signIn","login":"TITLE OR ID"}` uses that login: an id, else a whole title, else words as `brokerFind` matches them; exactly one must match. A login with no saved site is used only when it is named.

What it does: it finds the password box and the username box from the page's structure (input types, `autocomplete`, the form they share), in the page and in each frame a person sees. It fills them through the transfer gate and presses the form's own submit control. A username-only first step is filled and continued in the same call. `submit:false` fills and stops (`state:"filled"`).

What `state` says, read from the page afterwards: `signed_in` (the form stayed gone, or the address moved on, no new box asks for anything and nothing else is named; it is what the page shows, never a proof), `rejected` (`says` holds the page's own words; do not retry), `code_needed`, `choose_method` (`choices` holds the page's own labels; ask the person, since choosing one may message their phone), `passkey` (`brokerPasskey`), `person_needed` (a captcha or a wall: `next` names the page's other way in first only where signIn's own look of the page shows one (a provider button; `describe` lists the controls, `clickPhrase` takes one), and one more `challengeResolve`, then says to ask the person whether they want the window opened to solve it, `handoff show`, and never to open it yourself; a hard block: the site blocked it, stop and tell the person; a prompt on their device: stop and tell the person), `waiting` (a release waits for a person; `next` says how to go on), `unknown` (`next` says what to do; with `asks`, the form is gone and the page now shows those boxes, which it did not show before: a code or a question is the person's to answer).

**The code of an authenticator app.** When the page after the password asks for one and the login holds its setup key (field `otp`, as an import leaves it) or the vault holds one `totp-seed` entry for exactly this site, the same `signIn` types the code itself: `steps` then ends with `code`, and neither code nor key is in any reply. Without a key, or when the page says it sent a code by text or mail, it stays `code_needed`: ask the person. At most two codes in a call; then `state: rejected` with `code: code_refused`, and for ten minutes no code of this login is typed there again. Do not call `signIn` again for it; tell the person.

Calling it again is safe: a box that already holds something is not typed again. In one call the form's control is pressed once, never again: when the page did not act on the press at all (the same filled form, no words, nothing marked invalid), the answer says the form is still there and what was seen (a second press can count as a second failed attempt). When a form that sends by script is on a page your `eval` ran on, the password is not typed (nothing could be sent from that copy of the page): the reply says `cause: "agent_eval_before_fill"`. signIn then reloads the same page once and signs in on the fresh page only when the address is safe to load again (`steps` shows `reloaded`, and `reloaded.note` says it in words, where it landed, and when the fresh page shows no sign-in form that the page it was on is gone); a second refusal is said as it is. It never reloads by itself an address that may work only once (reached through a redirect, or a setup, invite, verify or reset path, a token, code or state parameter, a long opaque token): its `next` names the reload for you to choose. `reload:true` loads the address again anyway (an ordinary sign-in page); `reload:false` never reloads. The engine never spends a page you did not ask it to spend.

`within: "<frame name>"` signs into that frame's form only (its name as describe and fill candidates print it, `frameName`); a name no frame has is refused, nothing typed. When it cannot choose, its refusal lists the boxes it saw, by frame; `frames` names, by `frameName`, the frames on the login's own site (`within` takes one), and `otherSiteFrames` the frames of another site, where APC does not type this login. Name them by the label `describe` shows, or by the box's name or id: `{"op":"signIn","login":"…","fields":{"username":"Username","password":"Password"}}`. A lone e-mail or text box with its button is taken for a username step when it declares `autocomplete="username"`, when its form already holds a hidden password box, or when `observe` reads the page as a sign-in step; otherwise name it: `fields:{username:'…'}`. Site binding and site locks apply as for `brokerPrivateFill`, and the op only narrows them: with no `login`, only a login whose saved site covers the form's own origin is chosen. No value is ever in a reply.

`brokerPrivatePaste {slot, target:{origin,selector}}` and `brokerPrivateFill
{entryId,field,target:{origin,selector}}` keep values out of replies. A source
slot defaults to its source origin; specify an authorized `destinationOrigin`
at capture for a cross-origin move. Of copy's three modes, `field` and `selection` read the page itself;
`copy-button` reads the button's own copy event, or, in a browser with no window, that browser's own clipboard after the
one click (emptied again while it still holds what was captured). No mode READS or EMPTIES the person's own clipboard
(`systemClipboardUsed: false` says that); the click of `copy-button` in a browser WITH a window does put the value on it,
as the person's own press of that button would.

To write a message that holds saved values (a letter with a username and a password in it), give `brokerPrivateFill`
`parts` in place of `field`: `brokerPrivateFill {transferSession, entryId, parts:["Hello,\nUsername: ", {field:"UserName"},
"\nPassword: ", {field:"Password"}, "\n\n"], target:{origin,selector}}`. `parts` is your own plain text and `{field}`
items, all from the one `entryId`; an item with anything but `field`, or a field the entry lacks, is refused before
anything is written. The target is an editable message body. The whole text goes in once, at the START of the body, and
what the body held (a draft, a signature, quoted text) stays after it. One gate decision covers the write; where a
person must approve, the request names every field. The reply is `filled`, `placed:"start"`, `fields` in your order and
`template`: your text with each value as its field's name in braces. `kept:true` with `checked:"exact"` says the body
holds the text once at its start with its own text after it; `not_kept` says the page removed or changed it (look before
writing again, a second write would add a second copy); `confirmed:false` says the page could not be read back. No value
is returned. Afterwards a page read shows your text, a password as `[typed secret]` and a username as it is; `eval` is
paused as after any such fill. A single `field` still replaces what the box held, as before.

Saved-entry **Site binding** is off by default; the transfer gate still applies.
When on, entries may fill only their saved host or a subdomain: scheme must
match, a stated saved port must match, paths are ignored, and a leading `www.`
is ignored on both sides. It never admits a sibling tenant or distinct parent;
the `www.` equivalence is the only parent-shaped exception. Host refs select by their own host
(`www.`-insensitive). Title refs prefer a whole title (NFC, trimmed), then a
case-insensitive whole title, then a substring; exactly one entry in the first
nonempty tier must match.
`brokerFill {values: {"field name, id or described label": "broker://…"}, within?}` accepts an exact
field name/id first (`within: "<frame name>"`: only in that frame of the page's own site), or the label shown by `describe` (case and whitespace normalized).
Label matching must identify one field in a complete bounded main-document scan; ambiguous
or incomplete scans refuse before any release. The selected element stays pinned through the
existing destination checks and independent review. On a page your `eval` ran on, a secret whose form sends by script is
not typed: `agent_eval_before_blind_fill` (load the address again and fill with no eval first; see `help eval`).
A box the page keeps read-only until it is focused (its own `onfocus` opens it) is focused, as a person's typing would focus
it, and written; any other read-only box, one still read-only after its focus, and one its focus replaces get nothing,
and the reply says so (still read-only: `broker_field_not_writable`; replaced or moved by its focus:
`apc_broker_browser_port_target_moved_on_focus`, nothing written). A text box masked with CSS (`-webkit-text-security`)
is a password box everywhere: describe, read and find mask it, and signIn takes it. Every fill is checked after focus
has left the box.
A box the page's own document does not hold is looked for, by the same label, in the frames the page shows, nested ones
too, but only in frames that are, with every frame above them, on the page's own site (a payment provider's frames on its
own pages); a frame of another site is never filled by label. Reach that one by naming each frame with its exact origin,
outermost first, nesting `frame` in `frame` (at most four): `brokerPrivateFill {transferSession, entryId, field,
target:{origin:"<the page's origin>", selector:"#accountNumber", frame:{selector:"iframe#outer", origin:"<its origin>",
frame:{selector:"iframe#inner", origin:"<its origin>"}}}}`, only for an entry saved for that frame; APC never suggests it. A "Confirm account number" or "Re-enter card number" box is its twin's kind: only the broker types it. `describe` includes a field's `name` when
present. Empty secret boxes show no value; filled secret boxes show `[masked]` only.

`broker_reference_ambiguous` reports `matched: none|several` and `refKind: title|host`
for references. Use `brokerFind {words}` to list entries and ids, then name one
by its whole title or by `entryId` with `brokerPrivateFill` / `brokerPasskey`.
`brokerFill` distinguishes
`broker_destination_mismatch`, `broker_field_absent`, `broker_reference_invalid`
and `broker_locked` without returning values. Personal refs keep their exact
minted destination. Private storage always requires its captured source to be
the entry's saved host or a subdomain, regardless of Site binding. Reviewer
metadata is a separately redacted copy of saved-site facts.

For saved cards and addresses, `help personal` explains one blind autofill batch
with explicit selection of separate billing and shipping records.

Outbound transfers default to `sobrietyPolicy: tiered` and `sobrietyEscalation: human`; every subsequent settings write saves those fields explicitly. Under tiered sobriety, visible credential-shaped fields on the saved-origin default, or one relationship a person approved, release without a model or human approval. The origin comparator treats `www.` and the bare host as equivalent and permits only an approved or saved `http://` origin's upgrade to `https://`. It applies to every member of the saved default or that one relationship, which must cover the complete page, frame and form-origin tuple; approvals never combine. This includes email/phone usernames, OTP/security/verification codes, PINs, formless sign-ins, JS-handled default-GET forms and allowed-origin popup pages. Comments, searches and free-text fields never pass automatically under this policy.

`transferMode: off` skips the general approval, sobriety-model and PIN gates. A
user-created entry on a different site, a cross-site frame or form action, and
cross-site copy/paste go through without a person; it preserves the destination
checks that require a person for an unapproved card merchant, which still requires
approval through `apc relay`. The relay's
**Always allow** choice can remember an eligible complete relationship or
merchant. Turning the mode off does not grant an agent authority to rewrite a
user-created entry's authorization metadata.

With Site binding on, an entry the agent created is the exception in off mode: it needs no adoption or
human approval when the page, top page, frame and every form origin match its
saved origin exactly. A different origin returns `broker_origin_mismatch` and
never escalates; unavailable destination evidence refuses too. Site binding and
the existing pinned page, frame and form checks still apply. This exact-origin
check does not use the `www.` or subdomain equivalences above. The recorded
origin is the entry's **current saved URL**, not immutable creation history; a
human can edit that URL, but agent mutation APIs cannot. Off-mode `brokerSignup`
may copy the owner's email identity into the agent-created entry and release
that email to the chosen signup origin without a person.

With Site binding off, agent-created entries follow the same release policy as
person-created entries, including transfer mode off without a person step. The
configured reviewer and approval still see the saved site, whether the destination
is on it, and that the origin was agent-chosen. Adoption remains a person action.

The gate defends against the automation agent and other origins. It trusts scripts on an allowed origin, as a password manager does: those scripts can read typed values. **A compromised page on the entry's own origin is out of scope.** Structural checks constrain agent operations, not the allowed site's own scripts.

An embedded credential target explicitly names its iframe: `target: {origin: "https://app.example", selector: "#password", frame: {selector: "iframe#login", origin: "https://idp.example"}}`. The broker pins that visible iframe, its child document and exact origin; it never falls back to the top page or admits a replacement iframe. Account private fills carry the same explicit frame selection over sealed IPC.

Remember applies to one complete page, frame and form-origin set under the origin comparator, not a bag of interchangeable sites. A saved A / allowed B entry cannot post from B to A without approving that relationship. An approval for `{B,C,[C]}` cannot cover `{B,B,[B]}`, and separate `[D]` and `[E]` approvals cannot cover `[D,E]`. IDNs and look-alikes always ask. General mutation APIs cannot write `APC Allowed Origins`; imported values are ignored until confirmed in the Broker app. Decisions record who, when and the complete origin relationship.

Optional model review is advisory within the configured gate; a model cannot authorize an unapproved origin relationship. It receives a separate redacted projection: every saved value becomes `[redacted]` in every reviewer field, including origins, saved sites, route facts and page text. Private routing retains unredacted owner facts and never reads that reviewer copy. The terminal relay separately shows the trusted saved title, field and saved site. No default reviewer startup is required. `classifier: local` is ignored with one migration warning; no classifier dependency is installed. Explicit model modes require a reviewer for model-reviewable work; a human-only structural risk instead takes the human path or refuses. Do not change settings or invent an approval to bypass a refusal.

Human approval uses only the terminal relay, never an OS dialog. A relay wait
returns `broker_relay_required` with an action to start `apc relay` in the user's
terminal. An asynchronous approval callback still in progress can return
`broker_approval_pending`; neither code means a value was sent. Parked waits
release the owner queue. Continue other operations and poll
`brokerTransferComplete` with the same IDs for the result. Approval resumes only
after projection and fingerprint revalidation, so page changes may refuse
delivery. CI with no live relay refuses immediately. Relay prompts expire,
departure is detected within a short heartbeat lease, every approval verifies
the PIN, and approval is single-use. Protected modes without a configured
Terminal PIN return `broker_pin_setup_required`; this is intended, with setup
guidance rather than an OS prompt. Never put a PIN in agent arguments. Identity
sign-in uses the same gate; retry the same identity requestId to continue a
parked flow without repeating completed fills.

Broker denials carry machine-readable `code` and `reason`, a human sentence in
`message`, and an `action`. A specific rule also remains in `ruleCode`.
Replies never include a credential value or PIN. For example,
`broker_origin_mismatch` explains that the entry was created for a different
site; `broker_relay_required` directs the user to `apc relay`.
`broker_vault_locked` means the vault could not be unlocked without interaction:
unlock the login keychain from your terminal and retry. If the enrolled item
still requires interaction, review its access settings for the noninteractive
reader. Background keychain retrieval never opens an
OS prompt. Deliberate one-time `apc broker enroll` setup is the only keychain
enrollment dialog exception.

Legacy TUI field-to-clipboard copy also honours `transferMode`: off allows it;
protected modes refuse it with guidance to use `brokerPrivateCopy` for private
page capture, then private paste/fill through the transfer gate. An unreadable
settings file refuses with `broker_settings_unavailable`.

`brokerUpdateField`, `brokerUpdateEntry`, `brokerAddField` and `brokerRemoveEntry` act only on an entry an agent
created and the person has not adopted, except that `brokerUpdateField` can replace an existing `Password` or `UserName`
on a login the person saved or adopted. Other direct edits to their entries return `broker_person_entry`.

`brokerUpdateField {entryId, label, value, expectedUsername?}` updates the vault, not the website. First verify the site
and account with `brokerFind`. Use the exact id, not a title. For example:
`{"op":"brokerUpdateField","entryId":"<id>","label":"UserName","value":"new@example.test"}`.
For a password use `label:"Password"` only with an authorized replacement known to work. Never guess or ask for a
password in chat. Omit `secret`: both login fields stay protected. On a person-saved login `expectedUsername` checks
the exact current username if known. With transfer mode off the change saves immediately if allowed. If Relay is
required, ask the person to review it there; their approval saves it. A refusal or pending review is not success.
The old value stays in vault history. Do not create a duplicate entry when a change is refused.

`brokerRemoveEntry` is refused with
`broker_recycle_bin_absent` where the vault has no Recycle Bin: an agent never removes anything for good.

`brokerDeleteEntry`, `deleteEntry` and `brokerDelete` suggest the command
`{"op":"brokerRemoveEntry","entryId":"<entryId from brokerFind>"}`. Use `help delete` for its help.

| op | what it does to an entry an agent created |
|---|---|
| `brokerUpdateField` | `{entryId, label, value, secret?}`: replaces a field's value; the old value stays in the entry's history |
| `brokerUpdateEntry` | `{entryId, title?, notes?, folder?}`: changes its notes or folder, or its title |
| `brokerAddField` | `{entryId, label, value, secret?}`: adds a field |
| `brokerRemoveEntry` | `{entryId}`: moves it to the vault's Recycle Bin |

You cannot change an entry's website (`URL`), `Title` or any `APC …` field:
`brokerUpdateField`, `brokerAddField`, `brokerCompleteSignup` and
`brokerCreateEntry` fields refuse them with `broker_field_reserved`, and
`brokerUpdateEntry` may retitle only entries you created. `brokerPrivateStore`
stores a captured value only into an entry saved for the page it came from.
Never use a blind import to add or replace fields on a card. The Broker refuses this
regardless of the label or site. Use the existing saved card by reference.
After a blind fill, `eval`, `frameworkState` and `embeddedState` are refused on
that page until it navigates (`eval_paused_after_blind_fill`); use `clickPhrase`
or `submit`. A click, key, submit or fill refuses with
`form_changed_after_blind_fill` if a form on the page changed where it sends
after the fill; nothing was sent, so inspect the page instead of retrying. A validated same-origin SPA stage replacement may proceed while eval remains paused. A replaced input is reacquired at most once, and only with matching purpose, origin, projection and private routing fingerprint.
See the private-transfer contract below for settings and routing.
In approval mode, `broker_approval_required` includes a `transferId`. Tell the
user the Broker needs approval, then call
`brokerTransferComplete {transferSession,transferId}` to normally run the review
and request approval through `apc relay`; a human-only structural risk goes
directly to relay approval. An agent's `approved` flag cannot substitute for it. If the
user selected Terminal PIN mode, APC returns `broker_relay_required` instead
of a sobriety check. Ask the user to run `apc relay` in their own terminal;
never ask them for the PIN in chat or tool arguments. Once approved, complete
with just the same session and transfer IDs. A `pin` property is refused by
the agent API, and approval never unlocks other transfers. `cancel: true` on
completion or
`brokerTransferRelease` discards a pending action.
`brokerTransferClose` clears the private session at task end.

`brokerFill` and raw-reference `dispatch` use the same boundary and return a
temporary session if none was supplied. Completing a pending flow dispatch
performs that one action only; inspect the page before continuing the flow.
Never automatically repeat an uncertain Copy button or delivery. OAuth
references belong to the identity sign-in lane. See
[the complete private-transfer contract](../../APC_PRIVATE_BROKER_TRANSFER.md)
for limits, settings and verification boundaries.

## Personal cards and addresses

For saved cards and addresses, use one `brokerPersonalFill` instead of exposing
values or issuing a separate fill per field. Select the user's named records
from `brokerList` metadata; never guess between multiple saved cards/addresses:

```json
{"op":"brokerPersonalFill","origin":"https://shop.example","records":{"card":"CARD_ID","billing":"HOME_ADDRESS_ID","shipping":"WORK_ADDRESS_ID"},"within":"#checkout"}
```

A saved address, email, phone number or card can also be read, as `values` beside its
field names: `help values`.

Each role is optional; at least one is required. `address` can replace the
billing/shipping roles for a single address form. `within` is an optional **exact,
unique CSS container selector** for this operation, not the phrase scope used
by ordinary page actions. Add top-level `identityId` for the account's Firefox
page. These reusable personal records need no saved website origin; this request
pins their exact current destination. The TUI's **Personal** tab creates as many
separately named payment cards/addresses as needed; **Use with APC** copies a
value-free request naming the selected record.

APC matches native inputs/selects/textareas by autocomplete tokens or unambiguous
exact field labels with address context, skips missing optional values, and
refuses incomplete required mappings, ambiguous roles and duplicate targets. A
dropdown is chosen by what the saved value means: `help dropdowns` (name boxes and
the reply too).
`street-address` combines saved address lines. Generic contact boxes without
address context are left alone. One selected security gate covers the batch,
with value-free receipts and no submission, Pay click or purchase. A changing
page can refuse after earlier fields were filled: inspect before repeating.
For embedded payment fields, explicitly add up to eight direct-child frame
scopes; APC never guesses a payment provider from nearby frames:

```json
{"op":"brokerPersonalFill","origin":"https://shop.example","records":{"card":"CARD_ID","billing":"HOME_ADDRESS_ID"},"frames":[{"selector":"#payment-frame","origin":"https://payments.example","within":"#card-form"}]}
```

Each frame selector must uniquely identify a visible iframe in the main page;
its `origin` must match the actual embedded document. Frame `within` optionally
scopes controls **inside that frame**; top-level `within` scopes the main page.
Both main and embedded origins appear in the security review and approval/PIN
prompt. APC pins the frame, document and fields; replacements/navigation refuse.
A card fill that leaves its number, expiry or security code unwritten (their boxes in frames not named, or a
write that stopped) is never a plain `ok`: `code: "broker_personal_autofill_partial"`, `notWritten` names each part
and why, and `next` the route that writes it (`frames`, or `brokerPrivateFill` with `target.frame`).

Custom pickers need an explicit ARIA combobox linked by `aria-controls` to one
existing listbox. APC privately selects a unique exact `data-value` or option
text. Button controls must be `type="button"`; options must be ordinary
non-submitting elements. The popup may start hidden but must open synchronously;
lazy-created, virtualized, nested-frame and canvas controls remain unsupported.
Picker actions run after native fields; APC checks the full batch afterward.
Dynamic changes can refuse a partial batch; do not blindly retry. No country/state
translation or split first/last-name guessing. Bank fields remain available
through explicit `brokerPersonalRef`/`brokerFill` mappings, and so are a saved
crypto wallet's (`type: "crypto-wallet"`: `network`, `public address`,
`recovery phrase`, `private key`), under the same transfer gate.

A saved **person** (`type: "profile"`) holds one person's names, date of birth,
emails, phones, home and work addresses, government numbers (Social Security,
driver's license, passport), security answers, and documents (signature, both sides
of a driver's license, the passport's identity page, Social Security card, headshot).
`brokerList` shows each with its field names and `documents: [{id, name, type, bytes}]`,
never values, except the home and work address (`values`, above). Choose the person the user named; never guess between people. Name the
documents the form asks for:

```json
{"op":"brokerPersonalFill","origin":"https://bank.example","records":{"profile":"PERSON_ID"},"documents":["drivers-license-front","drivers-license-back"]}
```

A person may stand beside `card`, `billing`, `shipping` or `address`; address boxes
then take the address record. APC fills what the record holds and the page asks: a
full name or its parts, a date of birth into a date box, one text box in the page's
own order (MM/DD/YYYY when it gives none) or day/month/year boxes, contact and address
boxes, and an email's confirm box. A government number or a security answer goes only
into a box the page masks; any other box for it is left empty and named in `refused`
(`broker_profile_secret_unmasked`), while the rest still fills. A box too short for its
value refuses the whole fill before anything is written. Each named document goes into
the upload box its words name (front and back decide a license's side; one document
and one box need no words); a named document with no box refuses the whole fill before
anything is written. Bytes go from the vault to the box; replies give file names and
sizes only. Documents are not offered on an account's page (`identityId`). Submit
separately.

A saved **email** (`type: "email"`) or **phone number** (`type: "phone"`) is one
detail with a name the person gave it ("Work email", "Personal phone"); `brokerList`
shows its name and folder, and its value in `values` unless the person hid it
(`hiddenFromAgent: true`). Choose the one the user named:
`"records":{"email":"EMAIL_ID","phone":"PHONE_ID"}`, beside `address` (or
`billing`/`shipping`), `card` or `profile`. The email takes the page's email box and
the phone its phone box, before any address record's own; they follow an address's
transfer rules.

### Addresses you type into a form

When you type an address, an email or a phone number into a form's address boxes with `fill` (the boxes APC counts as an
address block's: autocomplete address tokens, or the address words with an address beside them) and that form then
submits, the broker saves what you typed into the vault, under Profiles, never into the browser. "Submits" means the
browser sent that form: its own submit (your `clickPhrase` on its button, Enter in it, or the page's script), or a page
change the browser made as that form's submission. A link, a typed address or a form that only closes saves nothing. As
`broker.addressSave` says: `auto` (the default) saves it; `ask` saves it as a pending row the person keeps or deletes in the
Broker; `off` saves nothing. The JSON reply (`--json`) of the op during which the form submitted carries
`addressSaved: [{type, entryId, saved: true}]` (a text reply does not print it) (`pending: true` under `ask`; `{type, entryId, duplicate: true}` when one
saved entry already holds every value; `{saved: false, code}` when the vault could not be written, e.g. `broker_locked`).
It never carries a value. Only an address's, an email's and a phone's boxes are saved: a card's or a bank account's never
(`fill` refuses those boxes anyway), whatever the setting, and a card's number is never saved whatever box it was typed in.
When another form of the page sends to the same place, an address is saved only from a submit that keeps the page. One address per section (billing, shipping) that has its street;
without one, an email and a phone are each their own item and the other parts are not kept. Change the setting only when your user asks
(`{"op":"settings","set":{"broker.addressSave":"ask"}}`).

To save one on request (the user gave you their address to keep), name its fields:

```json
{"op":"brokerSaveAddress","values":{"address line 1":"12 Example Lane","city":"Testville","postal code":"00000","country":"Testland"},"title":"Home"}
```

The labels are an address's own: `full name`, `company`, `address line 1`, `address line 2`, `city`, `state`,
`postal code`, `country`, `phone`, `email` (any case or spacing). A place makes one address; an email alone or a phone
alone makes that item. It is saved at once whatever `broker.addressSave` says (that setting is APC's own saving), and a
duplicate is not saved twice. Any other field, a card's or a bank's above all, is refused by its name
(`broker_address_field_invalid`), and a card's number under any label is refused (`broker_address_value_refused`); nothing is saved.

Approval/PIN completion and transfer-session cleanup follow `help broker`.

## Saved values (addresses and cards)

A saved address, email or phone number can also be read. `brokerFind`, `brokerList`
and `brokerByTitle` give its words beside its field names, as
`"values":{"address line 1":"…","city":"…","postal code":"…"}`, and a saved person's
home and work address the same way (`"home city"`, `"work postal code"`). `values`
names each part by what it is, whatever name the entry keeps it under: an address a
browser saved as `address-line1`, `address-level2` and `tel` reads, and fills, as one
saved as `address line 1`, `city` and `phone`, and a given name and a family name read
as one `full name`. Read them to
answer a question about the address, to choose an option in a dropdown, to write a
one-box address, or to use the address away from a web form. An entry that says
`"hiddenFromAgent":true` was hidden by the person: it gives no `values` and still
fills by `brokerPersonalFill`, and after that fill the page's own reads say
`[typed secret]` for each box it filled and wherever the page shows one of its values
of six characters or more; a number of eight digits or more, such as a phone number,
is masked however the page spells it (other spacing, with or without a country code
or a leading 0). A shorter part, such as a five-digit postal code, is
masked only in its box. Its state or region and its country are masked in the boxes they were filled into and never in other text (those words are on every site). For the rest of that session, other text on a page that
shares a long enough piece with one of those values (another phone number with the
same first digits, another address at the same email domain, a street with the same
number and name) can read `[typed secret]` too: a mask there says only that the text
looks like a hidden value, not that it is one. The `values` of an entry you may read
are never masked. Once a value was filled this session, a part of an answer nested
more than 64 levels deep reads `[too deep to check]`: ask for less at a time. A field the person added under a name of their own, a value
stored without your seeing it (copied in from a page, from the person's browser or
from the clipboard), and an entry locked to one site are not in `values`. After a fill from an entry locked to one site, the values it wrote read as a hidden entry's do for the rest of the session, on every site: `[typed secret]` in the box and wherever any page repeats one of six characters or more, a shorter one only where it is a whole text, with the same chance of a mask over other text that shares a long piece with it. Of a locked card's billing address only the part a box took is masked this way (a ZIP box alone: the ZIP alone), and never a state or a country. A card's holder, expiry and billing address are in
`values`; its number and security code, a bank account's and a wallet's values, and the
rest of a person's record, are never in a reply. In a shell, `apc credentials find WORDS`, `metadata` and
`entry-info` give the same `values` and `hiddenFromAgent`.

## Dropdowns and a partial fill

One rule chooses a dropdown's option, for `brokerPersonalFill`, `brokerPrivateFill`,
`brokerFill` and your own `fill` and `dispatch` into a native `<select>`. An option is
chosen by its words, by its value, or by what the value means, not only by its letters:
a month by its number or its name ("7", "07", "Jul", "July"), a year by two digits or
four, a country or a state by its code or its name (a state's code is read with the same
address's country). Options that mean the same are one choice. An expiry dropdown no word
names is recognised by its options.

A value that names two different options (`WA` in a list with Washington and Western
Australia) chooses none. Your own `fill` replies `ambiguous` and `candidates` lists
them: fill again with one's own words, or with `pick`. A broker fill writes nothing of
that fill where no option, or more than one, answers the saved value:
`select_option_absent` or `select_option_ambiguous` names the box and lists its
`options`. `not_stuck` with `notStuck` names a dropdown the page put back after the
choice; do not send the form on that reply.

A saved card gives its holder's name, its expiry and its billing address in `values`
(`cardholder`, `expiry month` and `expiry year` or one `expiry`, `billing address`): read
them to choose an expiry dropdown or to type the holder's name yourself with `fill`. A
card's number and its security code are never in a reply and only the broker writes them.
They are never chosen from a list the page draws itself (`secret_custom_widget`): name an
ordinary text box for it, or the person enters that one value. A one-box expiry is
written the way its box asks (MM/YY, MMYY, MM/YYYY or MMYYYY).

First-name, middle-name and last-name boxes of an address form take the saved name's
parts, or the saved full name split before its family name; a name box the fill cannot
place never refuses the fill.

The reply of `brokerPersonalFill` is `ok:true`, `filled:true` only when every part the
fill planned is in its box. Otherwise it is `ok:false` with `partial:true`: `writtenFields`
says what is in place, `notWritten` names each part that is not and why (its box is in a
frame the fill was not given, no name says which box is its box, its box is a list the
page draws itself, the saved name has no such part or does not split plainly into a first
and a last name), and `next` names the op that writes each.

## Billing address of a card, and creating an address

A card keeps its billing address as one text. `brokerPersonalFill` with
`"records":{"card":"CARD_ID"}` writes it in parts: into the boxes a page marks as billing
(street, second line, city, state, postal code, country), and into a lone ZIP or country
box beside the card's own boxes (a card form with no street box). Unmarked address boxes in the card's own form take it where that form holds one address set (one street, one postal-code box), all empty, with no shipping or delivery words and no address named beside the card ("City (Optional)" is a city box); any other such boxes are left, the reply is `partial` with `billing address` in `notWritten`. To put it into address
boxes the page does not mark, name the card twice:
`"records":{"card":"CARD_ID","billing":"CARD_ID"}`. A box marked shipping, delivery or
ship-to is never written from a card, and a box that a chosen address takes keeps that
address. Where a processor keeps each card box in a frame of its own, name the frames in
`frames`: the ZIP alone in its frame takes the postal code. The reply names a written
part as `card:billing address/postal code`.

Only United States and Canada addresses are split: a street with its number, a city, a
state or province and a ZIP or postal code, with a second line and a country where the
text has them. A text that does not split leaves those boxes as they are: the reply is
`partial:true`, `notWritten` names `billing address`, and you read the text in the card's
`values` and type each part with `fill`. A second line the text does not have is left;
the reply names it (`billing address line 2`) only where the form requires that box. A
country the text does not name is the postal code's own (US or Canada).

Use `brokerPersonalFill` for an existing card or `brokerPrivateFill` for one saved part,
including parts captured earlier. Do not use a generic `brokerFill` reference for these:
it cannot check the payment box. Do not ask the person to confirm field names or
re-enter a card. Payment approval is separate.
`broker_payment_destination_refused` with `ruleCode: "saved_field_unconfirmed"` means
the field is not usable for that part. Follow the refusal: use a recognized saved part
or report a conflict. Never guess from a page label, digit count or checksum.
A box that is not the field's is refused with
`non_credential_field`: name the box that asks for it (`describe` lists the form's boxes),
then `brokerTransferOpen` and `brokerPrivateFill {transferSession, entryId, field,
target:{origin, selector}}`. When `brokerPersonalFill` answers
`broker_personal_autofill_partial`, its `recovery` lists, for each part the fill verified
unwritten, the saved field and, where the page reading saw them, the empty boxes it could
not name (by selector, with what each says of itself; never a value): propose the right
box with `brokerTransferOpen`, then `brokerPrivateFill {transferSession, entryId, field,
target:{origin, selector}}`; APC checks that box and the person's payment approval again
before it writes, and refuses a box that asks for another thing. A stop that was not clean
offers no recovery: look at the page first.

`brokerPrivateFill` and `brokerFill` of a card's `billing address` into a box that asks
for one part (a ZIP, a city, a state, a street) write only that part; a bare "Address"
box beside a city box and a ZIP box takes the street line. Where the text does not split,
has no such part, or the box asks for several parts at once or for no part of an address
(a name, a company, a county), they write nothing and answer
`broker_billing_address_unsplit`. A search, comment, promo, password,
username or card-number box refuses it (`broker_payment_destination_refused`), and so
does every box that is not an address's for a card whose billing address you cannot
read. A card fill on a form that asks whose card it is and shows no box for the card's
number names the number in `notWritten`.

A box that `brokerPrivateFill` or `brokerFill` wrote from an entry you may not read (one
the person hid, one locked to its site, a card part stored without your seeing it) reads
`[masked]` in `describe`, whatever the box is named; a dropdown still lists its options,
never the chosen one. The reply's `ok:true` says it was written. The box stays masked
while the page keeps it, for what you type there afterwards too; an empty one reads as
empty. A page that is loaded again holds new boxes: there the value is masked by its
words (`[typed secret]`), while a state, a country and a dropdown's chosen option read
as the page shows them unless the box has an address's autofill name.

`brokerCreateEntry` with `type` `address`, `email` or `phone` saves it as
`brokerSaveAddress` does. The words go in `values` (`{"city":"Testville"}`) or in `fields`
(rows `[{"label":"city","value":"Testville"}]`, or the same map); send one of the two. It
takes an address's own names, the browser's autofill names, and `street`, `apt`, `suite`,
`town`, `locality`, `province`, `region`, `zip` and `zip code`. A name it does not take is
refused (`broker_address_field_invalid`), and nothing is made.

## sessions, claim and release

Start with `{"op":"sessions"}`. Match the **origin** and the intended account, not a title. An answering session reports `claimState` (`available`, `claimed`, `busy`, or `unknown`), its holder and remaining idle time when claimed. This is a snapshot, not permission. On the chosen label use `{"op":"claim","agent":"research","expect":{"id":"…","generation":1}}` with the actual session identity. Only `ok:true` and the returned `lease` give you the turn. Include `lease` on your work and on `{"op":"release","lease":"…"}`. Never reuse an expired token. If busy, held or unverified, do not take over.

The person chooses **Release idle agent claims after** under Session defaults (1–60 minutes, default 5), and **Use an open session that is free** (on by default). When a navigate has no running session at its requested label, APC passively finds one free session on the same HTTPS registered domain (or exact origin), claims it atomically, retires its old task, and sends the navigate there. A session is not free while held, busy, queued, recently used, or waiting on a person, transfer, verification, unresolved write or recording. If more than one matching session exists, APC prefers the one known signed in; known different accounts refuse, and otherwise the most recently used one wins. `"fresh":true` on a navigate disables reuse. A session whose own setting is off is not lent either. The first reply says which session was used. `ttlMs` can request a shorter session claim. Work in progress is protected; the next idle interval starts on completion. Passive status and discovery are not work. Expiration releases control, not the browser or its cookies. Browser close timers are separate.

## identityTab

For concurrent work on the same **already signed-in** account, use separate APC session labels. `identityStatus` shows accounts and their `accountTabs` when present. With the exact intended `identityId`:

```
{"op":"identityTab","identityId":"…","action":"list"}
{"op":"identityTab","identityId":"…","action":"claim","url":"https://example.org/inbox"}
{"op":"identityTab","identityId":"…","action":"describe","tabId":"…"}
{"op":"identityTab","identityId":"…","action":"release","tabId":"…"}
```

Claim always opens a fresh page for that account and origin: an available site is reused, never a former holder's document, form, sessionStorage or history. Use only the returned `tabId`, from the same session. Check the page before acting: a claim does not prove sign-in. `status` and `list` do not renew it. `navigate` takes a same-origin URL. Other tab actions: `text`, `find`, `click` (phrase), `fill`, `check`, `press`, `submit`, `hover`, `scroll`, `search`, `waitFor`, `settle`, `back`, `forward`. `release` leaves the site available; `close` closes only your tab. After idle expiry, claim anew.

A grant dies with its document and its account, and nothing answers for it afterwards (`identity_tab_unavailable`: claim anew):

- The page leaves the claimed origin, by a link, a redirect or its own script: the navigation is refused where possible, the pending action's result is withheld (`identity_tab_origin_changed`), and the grant is retired with its page.
- A content read (`text`, `find`, `describe`, `waitFor`, `status`) whose document changes under it — even within the origin — is withheld (`identity_tab_document_changed`). An action's receipt (`click`, `back`, `submit`, …) may land a new same-origin document.
- The account changes — a sign-in or sign-out, another account active in the profile, the person taking the page — retires every grant and available site of that account.
- An explicit `close` or `release` answers only once the page is confirmed closed (under a bound). One the browser refuses is reported as `identity_tab_close_failed`: the tab stays listed as `closing`, its site is not handed to another claim until every closing tab on that site has closed, and the same `close` with that `tabId` retries it. Once the page is closed, by the retry or by another hand, the tab leaves the list and its holder's `close` by that `tabId` answers `closed:true`. Expiry and account changes retire the grant at once; a page that then will not close is logged, and its former holder can still close it by `tabId`.
- `identityClose` and `identityShutdown` refuse with `identity_tabs_busy` while a grant is held or is still being created; release or close first. A tab still closing is no grant and does not hold them.

Stop on either withheld code, a sign-in prompt or a challenge, and verify the outcome before repeating an action. No login, vault fills or popup driving in this mode. These tabs share cookies and site state: logging out or changing account settings affects everyone. Ordinary account operations without a tab binding still address the account page, not your tab.

## the account lane

`{"op":"identityStatus"}` (or `apc status --json`, `accounts.identities`) lists the saved accounts and their `identityId`.

Sign-in replies offer `accounts` for the page's providers: registered browser profiles only, with masked labels as saved, actual counts, `ready`, `needs_code` (use `resume`) or `needs_sign_in` (`identityConnect`); unavailable status says why and is not zero accounts. With several accounts and no remembered choice, ask the person: “There are two Google accounts saved for this: A, B. Would you like to use one of them, or set up a new one?” Wait for their answer. With one or a remembered account, lead with “Saved Google account A (last verified …) — continue as it, or set up a new one.” With none, offer Protocolis → Accounts or the page's own sign-in. “Set up” means connect an existing provider account, never create one (a site's own new account is `help signup`). Continue with the offered `next`: `navigate {url: <the relying site's sign-in page>, identityId, siteOrigin: <the relying origin>}`, then press its provider control with the same `identityId` and `siteOrigin`. A provider redirect retains the page that started that flow; for a one-time hosted-login or authorize URL, restart at the original relying site's known sign-in page or its origin root if no sign-in page is known, never at the one-time URL. A direct provider visit uses the chosen account's provider home. Never carry a provider OAuth URL into another account lane. A default-lane federation hand-off offers metadata for the current page's provider and says to keep the current lane; do not switch accounts mid-flow. Only a choice recorded through an explicit `identityId` for the currently bound vault leads the offer or selects a dispatch default; legacy defaults do not. A stale choice is ignored for offer ordering, but sign-in still requires a choice when the remembered account is absent. Offers never appear on commands carrying `identityId`. Offers read the running kernel or its registry and, only after a sign-in page is detected, the bound vault's listing (cached with the registry, 30 s); never a credential, an unlock or the Keychain. Untyped rows are excluded and counted: N saved accounts are not indexed yet; `{"op":"identityStatus"}` indexes them and refreshes labels from the open vault. Only a live code step supplies `needs_code`. A brandless button whose only provider target is its form action has no relying-page offer; the provider sign-in page it reaches can offer accounts.

Each provider in `accounts` also carries, when the vault is open, `vault: {count, logins, more}`: the vault's saved logins for that provider that are not set up as accounts yet, masked (`a***@…`), up to 8, each with `entryId`, its own `identityId` and `next: {"op":"identitySetup","provider":…,"credentialEntryId":<entryId>,"create":true}`; that setup answers the account's `identityId`, and `then` says where to sign in with it. A locked vault gives `vault: {unavailable:true, reason:"vault_locked"}` and one line ({"op":"brokerUnlock"} lists them); it is not zero logins. With no account set up but vault logins present, ask the user which one to use (“The vault has five Google logins: a***@…, … Which one should I use?”), then run its `next`.

Google, Microsoft and GitHub blocks carry `mode` (`ask` or `use`). The person arranges each provider's accounts in an order (Broker › Accounts); the default is the top of that order, or there is none. Offers list the site's remembered account first, then the order, then accounts never placed. When the top account itself is offered, the block carries `default: {identityId, label, source: "saved"|"vault", next?}`. The engine never signs in by itself. `mode: "use"`: if your user asked you to log in, sign in with the default without asking (its `next`); otherwise suggest it and ask. **"Use without asking" applies ONLY when the top account itself is offered.** When the default is not available (deleted, not listed in time, or a vault login while the vault is locked), there is no `default`: the next available account in the order is marked `suggested: true` and named in `suggested: {identityId, label, source, instead, next?}`, and the message says the default is not available and this one is next in your user's order. Suggest it and ask; never sign in with it unasked. If nothing is available, `defaultUnavailable` names the default, and you ask which account to use. `mode: "ask"`: suggest the default and ask (“Should I use a***@…, or another account?”). With a default or an order, each offered account and vault login carries `position` (its 1-based place in your user's order), and the account that leads carries `leads`: `default`, `remembered` (this site remembers it) or `suggested` (the default is not available). `{"op":"identityStatus"}` adds `accountOrder`, per provider with a default or an order: `{default, mode, order: [identityId…], top, note}`. No op writes the order; it is your user's. A default set on a vault login follows the account it becomes, keeping its place. The settings are `broker.oauth.<provider>.default` (an `identityId`, or null) and `broker.oauth.<provider>.mode`; you may set them with `settings` when the user asks (see Settings and session life).

An act whose `opened` holds a kept window on a provider's own login page (Google, Microsoft, GitHub, Apple; read from the URL in the reply, no page read) carries that provider's offer with `accounts.popup: {window, provider}`. Sign in with a saved account through its `next` (the account lane), or work in the window with `"popup":"w1"`.

Add `identityId` to `navigate`, `describe`, `fill`, `check`, `clickPhrase`, `read`, `upload`,
`submit`, `press`, `hover`, `drag`, `scroll`, `find`, `extract`, `network`, `screenshot`, `image`, `eval` or `download` and the op
runs on that account's own signed-in page (a separate Firefox identity kernel, one profile per
account). Answers name the page they acted on (`page {role: 'account', url, title}`); `identityRead`
reads on an isolated page (`page.role: 'isolated_read'`) and says so. Sign-in uses the credential
lane (`identityLogin`, `identityConnect`); the page ops refuse passwords and vault references. A
navigate that meets a passive bot wall waits on it (`wallPatienceMs`, default 15 s) and reports
`wall`. Authentication is `verified`, `failed` or `not_checked` — never assumed.

`eval` with `identityId` runs its JavaScript in the account's signed-in page as it runs in the Chrome
page (`source` or `expression`, `autoreturn?`, 4 KiB, 10 s, the same answers and refusals): what the
page's own scripts can read — its cookies that are not httpOnly, its storage — it can read too. The
person turns it off with `engine.accountLane.eval` set to `off` (`settings` shows it; absent means
on): an eval then answers `identity_page_eval_off`. An op that does not take `identityId`, sent with
one, is refused with `unsupported_on_lane` and the ops that do. After a blind fill, eval is paused on
that page until it navigates.

When the person asks for an account's own window, hand off with its `identityId`: `{"op":"handoff","action":"show","identityId":…}` shows the account's own signed-in browser at its current page (never a plain session window), under the window consent: add `"personSaidYes":true` only after the person said yes. A challenge the engine's own handling left: the reply's `next` names only the routes that hold there: the page's other way in where the wall's own words show one (`describe` with the `identityId` lists its controls; `clickPhrase` takes one), and `navigate` again with a longer `wallPatienceMs` below its 45 s cap; only then is it a reason to ASK the person, as the reply's `next` says, never to open it yourself. `hide` hands it back and the account lane continues (see `handoff` in what APC handles).
Connect a saved login with `identitySetup {provider, credentialEntryId}`; when profiles exist, name an `entryId` or use `create:true`.
Run `identityConnect {identityId}` to start the provider's sign-in and wait for its page; routine session persistence continues automatically.
A code stop gives `identityRespondChallenge` with its exact `challengeId`; for device trust or enrolment, ask the person and follow `next`.
The reply says whether authentication is `verified`, its `accountKind` and `landedOn`; a stop names `stoppedAt` and the next command.

## time

Every page op — navigate, read, describe, find, extract, clickPhrase, fill, check, press, search,
refine, hover, drag, scroll, submit, waitFor, finish, dismiss, screenshot, eval, upload and the rest
that act on or read the page — answers within its limit: 45 s from the moment it reaches the owner (its queue
wait counts), more when you ask for a longer wait by name (`waitFor`'s `timeoutMs`, a reply awaited,
a download's, a list read over its pages: that wait and 15 s). An op cut short by its limit answers
`{"ok":false,"code":"op_deadline","phase":…,"page":{"url":…},"acted":…}`: `phase` is where its time
went (`gesture`, `search`, `click`, `settle`, `view`, `navigate`, `load`, `act`), and `acted` says
whether an op that acts on the page did — `true`, `false` (it had not found its control yet) or
`"unconfirmed"`; an op cut short delivers no input after its answer. The page is kept as it is.
Look (describe, read or find) before acting again. An op whose act answered but that had no time
left for its view keeps its act's answer (`view: {ok:false, code:"op_deadline"}`). A flow, a form's
dispatch, the challenge gate's patience, an origin's priming, an account's page and sign-in
(`identityId`) and the broker's ops keep their own long bounds, within the owner's 360 s watchdog
(also from arrival). A download's wait (`download.timeoutMs`) is cut to the op's limit (110 s at
most), and its receipt says so (`capped: true`, `askedMs`, `cappedMs`); one that has not finished or
saved by then is cancelled (`unfinished: true`).

| op | the owner answers within | the client waits |
|---|---|---|
| a page op | its limit | its limit + 10 s |
| any other queued op | 360 s | 370 s |
| `hello` | at once (never queued) | 15 s |

An op that cannot begin in time because an op before it still holds the page is answered as soon
as it can no longer begin: `op_deadline` with `phase: "queue"` (`acted: false`: it was not begun).
Try again once the page is free (`ping` gives the queue's depth and how long it has been busy).

A client that goes away (its bound ran out, its shell stopped it) takes its op with it: a page op
stops before its next input; any other stops at its next step (a flow between its steps, observe
before its gate — the gate's own waits run on —, a dispatch before it begins, a Firefox read at
once); one still queued never begins (the journal says `client_gone`). A longer `--timeout-ms` only
waits longer on an owner that cannot answer. Look before running a flow again.

clickPhrase looks for its control for at most 7 s of the op's time and keeps 4.5 s to press it: a
control found is pressed. The page's own document is looked at first, then its frames — those that
hold a web document (the first six, as describe reads them) and those the page writes itself — together,
1.5 s each. A frame of another origin that does not answer — an advertisement holding its own
thread — is let go, and the answer says so (`cut: "frames"`, `framesUnread: N`); it is set aside for
30 s (every op that skips it counts it in `framesUnread`: fill, press, hover, submit and find with
`cut: "frames"`, read with `framesCut: true`), and looked at again at once once it goes to another
address. `cut: "closed-shadow"` (`closedShadow: N`) when a page keeps controls inside closed shadow roots,
which no look reads: describe says it at once on a page that shows nothing else, and a fill that finds no box says it.
A frame that leaves the page during a fill answers `code: "frame_gone"`; a box in a sandboxed frame that no look may
enter, `code: "frame_sandboxed"`; a box the page empties when focus leaves it, `code: "field_cleared"`. `cut: "page"` when the page's own document
did not answer in time, `cut: "time"` when the rows or panels that tell several matches apart could
not be read in time. A control in a frame not read is no absent control: look again, or name its
frame.

A page that never goes quiet (a board of prices that changes, requests that never stop) is waited
on once per op: once one of an op's settle waits ends unsettled at its bound, the op's later waits
(the view's, a second click's, refine's next act's) take 1.5 s, and the answer still says
`settled: false` / `unsettled: true`. `navigate` with a view waits for the page's load event 3 s (the
view waits for the page as it needs it), 8 s without one (`loading: true` when it had not come).

The journal (`{"op":"journal"}`) keeps where each op's time went (`phases`, milliseconds).

## safety and reconciliation

- Never repeat an action whose answer was uncertain (`outcome_uncertain`, `effectDispatched`,
  `unconfirmed`, `op_deadline` with `acted` true or unconfirmed, a timeout): `read` or `describe`
  first — the page is the record of what happened.
  APC itself never presses a control twice: a click the browser delivered and then waited on (a slow
  POST) is answered as activated (`navigating: true`), never pressed again.
- `page_busy` (`refused: "page_busy"`, `busyForMs`, `acted`) can mean the attached main
  renderer is still unanswered within its bounded patience. With `patienceMs` and `remainingMs`,
  `busyForMs` measures unanswered time since the latest of its last main-renderer answer,
  the current document's arrival, and the episode's first unresponsive mark. Healthy idle time
  does not spend patience; repeated failed probes do not restart it. These clocks use monotonic time. BUSY suppresses page replacement, while each operation
  keeps its own responsiveness wait. `waitFor` and `settle` wait through the busy window within
  their own timeouts; if the page still does not answer within patience, they return `page_busy`.
  After healing, `waitFor` keeps its normal look deadline. A crash, close, disconnect, legacy
  watchdog loss or expired patience keeps the normal recovery and restoration budgets, even
  when these exceed the requested wait; a completed restoration reports the lost document state.
  When `acted: false` proves no input was delivered, `retryable: true` advises wait or retry.
  With `acted: true` or `acted: "unconfirmed"`, `retryable: false` and `next: "describe, then decide"`
  require checking the page after it answers before deciding what to do. An uncertain press can
  also return `page_busy` after a bounded responsiveness probe; it is never blindly repeated.
  APC retries once within the original operation's remaining time only when no input phase was
  entered. Explicit `navigate` or `runFlow` with `startUrl` can leave a busy page immediately;
  patience does not require staying on an abandoned document.
- `page_lost` (`retryable: true`, `lastUrl`) means the browser was replaced under the op; navigate
  back to `lastUrl` and look before acting again. An automatic restoration reports its landing in
  `recovered.restored`: `status: "restored"`, `url`, `from` (the lost address), and `redirected`
  (whether the document landed elsewhere). A redirect, including a sign-in page, is reported where
  it landed. Blank or browser-error landings report `status: "not_restored"`; they do not declare
  the browser dead. Recovery follows runtime health; two failed rotations in one kernel epoch
  permit a relaunch with `cause: "rotation_stalled"`; a watchdog-abandoned page relaunches after
  one failed rotation. Three stalled relaunches with nothing succeeding between them end in
  `kernel_failed`, cause `rotation_stalled`, for the owner's life: start a new session.
- A wall: `observe` runs the challenge gate; a reply says when APC completed a verification step itself. Otherwise take the page's other way in where the reply's `next` names one (it does only where the page's last look shows one; `clickPhrase`); then report it, or, with the person's verification help on, offer it to the person through APC (`help verification`).

## what APC handles (so you do not have to)

Labels come from what a person reads: `<label>`, ARIA, a tooltip that names an icon, the table
cell or text beside a label-less field, a label in the column before a field in a grid, or a rich
editor's placeholder (and its stable `rich text editor` alias). An example placeholder
(`name@example.com`) yields to the label beside it. The optional `caption` is display-only text.
It never supplies a field name or action target. A field with no name at all
is still addressable by its kind and place (`text box 2`, `slider`). A picker's name never changes
as it is used (what it shows is `shows`) — except one named by nothing a person reads and only a
generated id (`_r_jb_`, which changes as the page renders): it is named by the prompt it shows while
it holds nothing ("Please select"). Explicit password, one-time-code, card and bank metadata,
a declared kind (`data-kind`) and a secret's name in `name`, `id` or a class always take precedence
over personal fields; a picker's `autocomplete="new-password"` (a library stopping autofill) holds
no password, and card or account details go by their whole names ("Card number", "IBAN" — never
"Card title" or "Swift version"). A box's tooltip is not its name. A submit or reset box with no value is named by
the browser's own words on it ("Submit", "Reset"). A menu's items and a tree's are controls; a
control's name is its own words, never its hidden words or a submenu inside it. On a page whose
content is a list, the controls every item holds (a Compare box, a colour, Add to cart) are said once
for the list; a dialog inside another (a consent tool's wrapper, banner and panel) is said once. Names are read word by word; a long one is shown cut at a word and ends in "…", and an act given it takes the one control whose name starts so. Open shadow roots (design
systems, web components) and same-origin frames are part of the page. A box the page replaces
while you type is found again. The dialog in front — modal, focused, or a layer over the middle of
the view whatever its role — is where a phrase acts. A click on the account lane waits for the
requests it started, so its answer names the page it led to. Readiness, walls and unrendered shells
are said beside the answer, not hidden in it.

## speed

APC's time for a request (`--verbose` prints it): describe 10–60 ms, extract and find a few ms,
fill and check 20–60 ms, a picker's fill 150–300 ms (its list), a calendar's day 0.2–0.7 s (~0.15 s
more per month it moves; a box that opens nothing ~3 s: pressed a second time in case the page is
still waking), a click 0.3–1 s (it waits for what
the click started), a scroll that loads more 1–2 s. A person can turn arrival motion on (pointer and
scroll motion on a site's first page; off by default): the first action there then waits up to ~1.5 s for it.

Optional setup: `apc setup hooks --host HOST --dry-run` previews the hostfacts adapter;
remove `--dry-run` to install explicitly, use `--uninstall` to remove its entries,
or `apc setup hooks --status` to inspect registration and recent writes.
See `CAPABILITY-V2.md` (optional host adapters) for evidence and binding limits.


## options

Command options (alias: `help levers`). Add an option to your command, retaining required inputs such as find's `text` or eval's `source`.
Options more, positions, frames, near and autoreturn set true stay on for this session's later commands of that kind; set false to turn them off.

- `more:true` — describe: foreground controls (alias `full:"controls"`).
- `positions:true` — scroll, extract: visible grid row positions and declared totals.
- `frames:true` — describe, find, read: visible frame identity and disambiguation.
- `near:true` — find: nearby candidate lines and coverage on a miss; `near:"words"` also opts in; `text` stays the exact search.
- `autoreturn:true` — eval: safely return a statement body's final expression.
- `delta:true` — describe: difference from this caller's prior view; `full:true` recovers a full view; a stable key is needed across CLI calls.
- `pages:N` — extract: read up to N pages including the current one (at most 10, up to 45 seconds), leaving the page at the last read.


### Kept observation options

Each option remains explicitly reachable; more, positions, frames, near and autoreturn set true also stay on for later applicable commands, until set false, 10 minutes idle, or a caller collision. TU-EVAL1, TU-OBS1, TU-OBS3 and TU-OBS4 are request-only for every caller: a reply includes them only when its command, or a kept option, asks with `autoreturn`, `more`, `positions` or `frames`. TU-OBS2 is automatically expanded for a strong model declared by the harness, a keyed product environment, or a bridge call. Describe-deltas follow the caller's key: any caller with a per-agent key (for example `APC_CONSUMER_ID`) gets them whatever its model, unless its identity is ambiguous or it has stopped coping with deltas. All treatments keep their operation scope and never change integrity operations. Account-lane (`identityId`) commands are excluded from every treatment.

A describe that says `more controls not listed` can ask `more:true`; an extract that names a next page (`next:` or `more pages`) can ask `pages:N`. `extract {pages:N}` clicks through up to 10 pages (up to 45 seconds) and leaves the browser on the last page read; paging may stop early.

- TU-EVAL1 — `eval {autoreturn:true}` safely returns a statement body's final expression.
- TU-OBS1 — `describe {more:true}` (alias `full:"controls"`) includes bounded foreground-control rescue and omission accounting.
- TU-OBS2 — `find {near:true}` includes candidate nearby lines and coverage on a miss (`near:"words"` also opts in; `text` remains the exact search).
- TU-OBS3 — `scroll` and `extract` with `positions:true` show visible grid row positions, declared totals and supported completeness.
- TU-OBS4 — `read`, `describe` and `find` with `frames:true` include visible frame identity, projected address/title and disambiguation.
- Describe deltas — `describe {delta:true}` requests the same bounded difference from this caller's prior view as pre-expansion; `full:true` recovers a full view.

`APC_CONSUMER_ID` selects an explicit per-agent describe baseline.
A per-agent key (`APC_CONSUMER_ID`, a lease, or a verified call binding) retains cross-call delta
history, whatever the caller's model. Parent process lineage is not an identity source. Shared
fallback callers receive full views; ambiguity or the coping breaker withholds automatic deltas.
Explicit `describe {delta:true}` can reuse a prior view on the same live socket without a stable
key; separate anonymous CLI invocations share no such base.

Every benchmark harness owner must set a fresh `APC_SETTINGS_ROOT` per attempt and pass it to
both clients and owners. Labels and consumer IDs do not isolate settings. Run
`node tools/settings-check.mjs` to check main's `apc-settings.v1` readability without writing.
See [settings isolation](../../../docs/capability-settings-isolation.md) and
[client identity, OS fields, and restart limits](../../../docs/capability-client-key.md).

Free-text fields keep the requested text when a suggestion list opens. To choose a suggestion explicitly, pass `pick` (its text or listed index). A constrained picker can refuse an unavailable option; `fill` with `typeOnly:true` keeps just the typed words when that is intended. A picker whose press changes the field to the exact chosen value succeeds even if its list stays open.

## refine: a results page's filters and sort (2)

String `on|true|yes|1` / `off|false|no|0` sets/unsets a matched checkbox, switch, stateful pressed button or single-option toggle; real select/radio choices remain literal, and the usual application proof is still required.
Requested and offered labels may omit a separated trailing count (`(4415)`, `922`, `· 12`, `[7]`, including Unicode decimal digits) when the other label has no count there; counts present on both sides must agree. Meaningful numbers remain part of the match (`Top 100` does not match `Top 200`). Distinct candidate controls are retained even when their labels normalize to the same words; matching multiple candidates produces an ambiguity refusal.
Representations of the same checkbox merge only within one group when a label/button explicitly contains or label-links exactly that checkbox and their names, non-mixed state, disabled state and supplied counts agree.
Consent recovery prefers a direct rejection or safe close; if settings is the only safe route, one journaled transition may open it and choose reject/necessary-only/explicit save-without-accept, otherwise close it and preserve `control_covered`, without accepting all inside that panel.

A toggle already in the requested state returns `status: "already_applied"`, `already: true`, `by: ["state", ...]` and `readback: {on, controls: [{label, kind, checked}]}` from its final visible control readback; this does not create result-application proof in session memory.
Apart from the explicit toggle readback above, shown chosen with the results unchanged is never held.

Filter ownership comes from a local structural region, never a page-wide class inherited across global navigation; absent a local region the page scan remains, and `inventory.discovery` reports scan bounds, attempts and unresolved containers.
Responsive controls sharing a target use its visible opener once per call (journaled and re-read), while an already visible target is read without opening its hidden duplicate; unread descendants and scan limits still prevent complete absence.

Disclosures bind through local `#id`/data targets as well as ARIA and details, are expanded at most once each with journaled readback under a shared eight-expansion/twelve-second command budget, and remain incomplete until every discovered container is read.
A single Filters drawer is opened and read under the same budget, with the same cleanup, while application still requires control readback plus result evidence even when the drawer covers the list.
Inline sort links and pills are discovered without `links:true` using sort words or ordering grammar with a current-state marker, then proved by result order or an exact offered same-collection URL parameter when prices are unavailable.
Sort readback keeps the result collection bound at the start, checks the selected option and first results again after settling, and rejects wrong-direction or dropped late evidence.
Coverage recovery is action-local: one bounded consent attempt and a fresh hit test may continue the interrupted action, while named criteria and inventory survive any remaining cover in additive `coverage` evidence.
A named native on/off control matched uniquely by name, value, kind and label before/after a toggle may answer `applied` with explicit `readback` outside staged/submit/dialog flows; this proves the requested state, never result filtering or address-learning evidence, and final readback must still hold.

## refine: a results page's filters and sort (3)

A guarded fallback records attempts in `submissions`; a criterion's `by` includes `submit` only when the page confirms the submit.

A group's own Apply is pressed where the existing option path reaches it (a stateful choice already read in the asked state ends that path).
Every structural form send, including legacy sends and panel commits,
requires an Apply/Filter/Search/Go/Refine/Update/Show-results label, same-origin action resolved
against the document base and the submit's own `formaction`, and no sensitive or personal fields (including
external form-associated controls). Purchase/cart, account, subscription, delete/reset/clear,
send/post/save labels are not admitted. Every actual naming channel must agree on filter intent, including bounded descriptions such as “Search products”. Visible text includes SVG text and nested controls; aria-hidden text is excluded from labels and screened only for conflicting action words; inline text preserves its whitespace and private-use icon glyphs are decoration. aria-label, aria-labelledby, title and image alt are checked independently; aria-hidden images are decoration. Only submit/image input values are labels; button values are form payload, never labels, but data-like names (sort, order, post_type, category, query, etc.) make their values data. Other names, including action/submit/op/intent/do/cmd/task and unnamed buttons, screen values for non-filter actions after splitting underscores, hyphens, dots and camelCase. Generic words and arrows require a shared facet section or a form containing only filter fields; cart destinations contradict that context. Personal-profile autocomplete tokens refuse even when empty. A lone postal/ZIP field is a location filter; combining it with a name, street, email or telephone field refuses. These checks repeat immediately before input.
After those legacy paths finish, an otherwise unconfirmed option may use its own
form's sole enabled structural submit, after all requested groups in that form are set. The fallback
requires same-form ownership, safe fields, same-origin action and `formaction`, a visible submit, an allowed
method, no prior interruption, and any enclosing dialog to have been opened by this call. It attempts at
most once per form. Before reporting a sole disabled submit as `pending_submit`, refine uses
the remainder of the last act's five-second settle window for fresh reads. A page-applied
count, facet URL, chip or selected-control replacement yields `applied` without a submit.

The additional form-submit path requires a changed result count, a changed URL carrying the facet, or a newly rendered
selected control or facet chip; list movement alone is insufficient. A submit without that evidence is `submit_no_change`. Legacy no-submit, commit and form-send evidence rules are unchanged.

## finish and dismiss (2)

On finish, `conditions` (1–8 entries, or the string `"all"`) on `finish` checks conditions on its answers in the same
call and leads the reply with one plain line in one of three forms: `done: <ids> held` when every checkable condition is
shown; the condition named with the operation that applies it when one is contradicted or not shown —
`c3 date — Record Birch shows 2025-07-02 (2024-03-10); apply it with refine` for a date (a filter condition), or
`a1 words "workshop" — not seen with Record Cedar; find it` for words; or `finished; <ids> not checkable on this page`,
said once, for what this page cannot check. `"all"` checks the task's firm conditions, `"c2"` one registered
condition, an object `{kind:"date",want:"2024-05-01"|{min,max}}` or `{kind:"words",want:"word"|[…]}`. A finish
without `conditions` is checked as `"all"` when the task has a condition finish can check and the reply has no
`missing` words; `conditions:false` is not checked. Each is
checked on the `line` that says each answer, after finish has shown them: `shown` (every answer shown and each
line has the words, or one ISO date that meets the condition), `not_shown` (an answer not shown, or its line
lacks them), `contradicted` (a shown answer's line says one ISO date outside the condition; words never
contradict) or `unchecked` (malformed, unsupported, page changed, no look). Finish checks agent `words` and `date` conditions
(an ISO day or ISO `{min,max}` range, unnamed or named `date`) and compiled firm `words` and ISO `date`
conditions named `date`; fields, field ranges, facets, toggles, counts, answer counts, role-specific named
dates such as check-in or depart, and relative dates are said `finished; not checkable on this page` because finish
reads no labelled field, record identity or browser date. The check is an observation; `ok` and the rest of the reply
are unchanged. The `▸` line holds a condition this finish showed as `held` (by this finish's own evidence) and
closes what a standing finish could not check as `set` (unproven) — never a word an agent reads as "not done". A malformed entry is reported, never refused.

## navigate and describe (2)

Near items in `effect` are changes APC saw near the control during the act, not proof that the act caused them; `attributable` says when it did.

A checkbox or radio in `fields` with no name of its own is named by the text beside it: after it, else before it, else beside its wrapper in its row or container (one side only, never across another field); in a table, by its column's header; a value with no letter (a price) is never a name.

## finish and dismiss (3)

When the host has bound a task, `finish` and `verify` replies carry `taskDone`.
When none is bound, replies are exactly as before. There is no switch, mode or
setting to enable this. The status is exactly `VERIFIED-DONE (against the task)`,
`VERIFIED-DONE (against your contract)` or `NOT VERIFIED`. Only finish can certify;
verify never certifies, never runs the proof projection, and retains its `show`
batch. Showing answers or checking conditions alone does not certify the task.

For a certificate, answer with exactly `taskDone.answer`. Its `proof` is a snapshot
of the checked evidence, not a promise that the page or its result will stay the
same. Admission echoes what will be verified in `verifies` (at most 150 UTF-8 bytes)
and supplies the contract's 16-hex name in `contract`. Proof includes the full
contract echo when it fits, otherwise `contract <16 hex>`. If the answer rows do
not fit, `answer` can be `[["answer <16 hex>"]]`. Both names are lookups into the
host's audit record, not proof of content. APC compares each full digest; the audit
retains the full contract and answer rows. If the certificate still cannot fit,
the result is `NOT VERIFIED`.

For `NOT VERIFIED`, read every `needs` entry: `need` names the missing item,
`page` or `why` gives its fact or limitation, `check` is the agent's to confirm
independently, and optional `do` is rendered as `next`. At most three actions are
offered per reply; `+K more` reports omitted items or actions. Neither these lines
nor an independent check is an engine certificate. A verify reply names the need
for a finish along with the other missing requirements. When a finish could not
attempt the page proof at all, `needs` has one entry, `page proof not attempted`:
its `why` says what stopped it and what to do; requirements are listed only when
a proof ran and failed on them.

If APC asks for a task contract because it cannot read the host-bound task, use
`taskContract {contract, claims?}` to propose your own contract; `help taskContract`
gives the exact format. This requires a current host binding and cannot bind or
replace a task. Admission is not page proof. The certificate status states the admitted verification boundary:
`VERIFIED-DONE (against the task)` means proof verified against the host-bound wording
admitted by the engine's own reading, while `VERIFIED-DONE (against your contract)`
means proof verified against the admitted contract proposed with `taskContract`;
which admission holds determines the status, even when the agent supplied a proposal.

A finish refused twice for the same words on the same page is accepted the third time (`ok:true`, `bounded:true`,
`note: finished; not shown on this page: …`): the run can end, but nothing of that answer was shown, so no recipe
episode is sealed on it, no certificate is attempted, and tier 3 does not check it. A finish accepted on its own
evidence never carries `bounded`.

## finish and dismiss (4)

`answers` on `finish` is your own account of what the task asks you to report: one entry for each separate thing, with
the value you found, or null when you did not find it: `"answers":[{"ask":"the price","value":"$12.99"},{"ask":"the
rating","value":null}]` (one object whose keys are the asks is read the same way; a value may be a string, a number,
true or false, a list or an object). Things the task asks you to do, not report, are not entries. When a task is bound
and one entry has a value while another has none, that finish is turned back once, naming what has no value (the
task's one push: `finishPush.of` holds `answers`); the next finish stands, and says once what its account still leaves
without a value. Nothing is read from the page for it and no value is weighed: the cited `text` is what the finish
shows and checks. An account that is not a list of 1–8 such entries is ignored, never refused. A finish without
`answers` is as before. The ask for it is one line on your first page reply of a bound task.

## Private API keys and broker transfers (2)

Passkeys (`help passkey`).

A page that asks for a passkey (a fingerprint, a face, a security key, a screen lock) says so in
the reply of the op that met it — navigate, back, clickPhrase, submit, press, describe, read, find,
waitFor, dismiss, challengeResolve:

- The step: `challenge {kind:"passkey", purpose:"sign-in"|"register", status, needs, since, says}`.
  `status` is `failed` when nothing in this session holds a passkey for the site: APC answers every
  passkey request on that page at once with a refusal, so the page never waits on a prompt no one
  can see; `not known yet` while nothing has answered it (the broker's passkey armed, or a person at a
  visible browser); `succeeded` when the page's request was answered and it moved on. When the
  broker's arming window ended, `needs` says when, and to arm it again (a registration stays armed
  five minutes or until its first key; a sign-in, 60 s). `needs` says what would make it succeed; `since`, how
  long the step has been on screen (ms); `says`, the page's own prompt line.
- The way out, by what the vault holds for the site: the broker's own passkey (`brokerPasskey` sign-in) first; else a saved
  password login: the page's `password` way in (`clickPhrase`), then `signIn`; the vault locked with its passphrase saved:
  `brokerUnlock` first; otherwise the device. The page's other ways in are `alternatives [{phrase, kind}]`, as controls —
  `another-way` ("Try another way"), `code` (a code by text, email or app), `password`, `dismiss`
  (an offer to save a passkey: "Not now"). Press one with `clickPhrase {phrase}`. A code or a
  password the person gives you is typed by `fill`.
- Who can act: `handoff {password, broker, person}`: `password` (only when a password login is saved for the site) first, then
  `broker`, a passkey of the broker's own; `person`, the device or a visible window, last.

A biometric is given only on the device that holds the key, in that device's own prompt: no agent
presses a fingerprint, and APC never sends a page's passkey request to the person's own device behind
a window no one can see. Take the page's other way in, ask the person for a code, or tell them where
to act. `challengeResolve` on such a page answers the same fields.

- `brokerPasskey {action:"status"|"sign-in"|"register"|"save"|"cancel", entryId?, identityId?, transferSession?}`: the
  broker's own passkey for the site of the page in view, kept in that site's vault entry (`APC Passkey`,
  protected; no op reads or releases it, `brokerFind` says `passkey: true`). The broker signs every
  record it writes and uses no other: `broker_passkey_record_untrusted`, and `status` lists such
  entries under `untrusted`. `status`: whether the vault holds one here and whether the person let
  this origin sign in without asking. `sign-in`: arms the page's authenticator with it for one
  ceremony (60 s); then press the page's own passkey button (or load the sign-in page again) and the
  page signs in — the next reply's `challenge.status` is `succeeded` (`failed`, `reason:
  "unexpected_registration"`, when the page made a passkey instead: the broker disarmed at once).
  `register`: on the page that adds a passkey to the signed-in account, arms the authenticator to
  make one; press the page's own button and the broker stores the new key in the entry (a read-only
  vault refuses first: `broker_read_only`). Release follows the broker: a sign-in on an origin the
  person told `apc relay` to remember ("Always let the broker's passkey sign in at ... without
  asking?") is armed at once under the default tiered policy; where transfers are off (`transferMode`
  off) a sign-in or a registration is armed at once, with no relay step; otherwise a first sign-in,
  every registration, and every release under `pin` answer `broker_relay_required` — the person
  approves with `apc relay`, which says whether it adds a new passkey to their account or signs in
  once — then call
  `brokerTransferComplete` with the same `transferSession` and `transferId`; under `approval` the
  first answer is `broker_approval_required`: complete it the same way. A ceremony whose result the
  vault did not keep answers `unsaved: true` (`broker_passkey_unsaved`); `save` tries once more.
  WebAuthn binds the passkey to its site: it never answers another site's page. An account's page (`identityId`, the account lane's headless Firefox)
  works the same way: its replies carry the step, and `brokerPasskey` with its `identityId` arms that
  account's browser; a `brokerHeadlessLogin` step `{passkey:{action}}` arms the sign-in page there.
  Firefox's authenticator signs ES256 keys only (`broker_passkey_algorithm_unsupported`).
- `handoff {action:"show"|"hide"|"status",identityId,personSaidYes?:boolean,personAskedAfterClose?:boolean}`: on an account-lane page
  (ops carrying `identityId`), `show` opens the account's window at its current page whenever the window consent allows;
  open it when the person asks for it. What the engine sees there is said, never a refusal: a challenge its own handling
  left (a navigate's `wall` with `cleared:false`, or one seen on the page now, a widget in a frame included, still there
  after the same wait the lane gives a wall) answers `for:"challenge_left"` with `seenBy`; a person step done in this
  browser (`pendingAction` `verify`: a passkey or method choice; `consent`) `for:"person_step"`; anything else
  `for:"asked"` with `detected:"no challenge recognised on this page"`. A step on another device (`approve_on_device`,
  `number_match`) or a code (`enter_code`) never opens it, since the window would end the pending sign-in: the reply says
  what the person does ("approve on your device first, then ask again") and the agent waits on the account lane
  (`identityObserve`). `status` without a window says `challenge: true|false` for the current page. The person sees
  the account's OWN browser (its profile, signed in) at the account's current page, never this session's
  window. The same window consent applies (ask: the person's yes, `personSaidYes`), remembered for that account alone
  for the session: a yes for one account's window is never one for another's or for the session's own. When the person
  closes the account's window, its yes is dropped and the next `show` answers `window_closed_by_person` (`closedAt`) and
  opens nothing; see the session window's rules below. `show` answers
  `{handoff:"identity", shown:true, for:"challenge_left"|"person_step"|"asked", url}` (the window opens at the page's
  full address; replies give its public form); `status` gives `shown` and the window's current `url`; `hide` (or the person closing the window) hands the profile back: `released:true`, where it was left,
  and `next`: continue with ops carrying `identityId` (the page reopens headless on the same profile, with what
  the person did kept; `navigate` with the `url` and `identityId` returns there). Failures say why and show
  nothing else: `identity_window_unavailable` (`no_display`; `identity_profile_in_use`: another client, such as a
  broker sign-in window, holds the profile; `not_https`), `identity_page_unavailable` (no open account page:
  navigate with `identityId` first), `identity_window_failed` (the launch failed or timed out). A plain-session
  `show` on a sign-in page that offered a saved account adds `identityHandoff`, the line to use instead; while
  the session's work is on an account's page (the last op carried `identityId`), a plain `show` is refused
  (`identity_handoff_required`, with the `identityId` to use). A profile left held by an owner that stopped is
  released by the next `show`, `status` or `hide` with its `identityId`.
- `handoff {mode:"local",action:"show"|"hide"|"status",personSaidYes?:boolean,personAskedAfterClose?:boolean,restart?:boolean,confirm?:boolean}`:
  a local session browser window for the person, with APC's authenticator off the page while shown.
  The one rule for every agent-opened APC browser window is `engine.challenge.window`: under
  `"ask"`, ask “This needs your help on your screen. Would you like me to open a browser window for it?”
  and wait for a yes, then repeat the show with `personSaidYes` set to `true`. An agent sends the yes with its first
  call only when the person asked for the window in that conversation. Without a yes, show answers
  `window_consent_required` and opens nothing; its `next` is the question for the person, in words, and that the same
  show with their yes opens the window. No reply ever carries the yes ready-made. APC cannot hear
  the person; it journals the agent's statement that the person said yes, not independent proof. The yes is
  remembered for the session's window: after one show the person agreed to, a later plain show in the same session
  does not ask again; a new session asks again.
  **The person's close.** In a browser started with a window, the person closing the session's own page (not a
  pop-up a page opened), or the browser exiting when the engine did not end it, is the person's answer: the engine
  ends that browser at once and carries on with one that has no window, the page reloaded; the yes is dropped; the
  next reply says so (`recovered.window.closedByPerson`). Every later `show` answers `window_closed_by_person` with
  `closedAt` and opens nothing. It opens again only when the agent also states that the person asked again after
  that moment: `personAskedAfterClose` set to `true` beside `personSaidYes`; that show clears the mark. The engine
  cannot check an agent's word. Under the always-open setting (`window:"auto"`) a show after a close opens, as the
  setting says, and its reply carries `closedAt`, when the earlier window was closed.
  **Hide** minimises every page window (leaving full screen first), reads the state again, and on Linux and Windows
  moves a window still on screen off the screen; the reply says how it was hidden (`hiddenBy`: `minimised` or
  `off_screen`; a later show puts it back on screen). One still on screen answers `ok:true, shown:true,
  code:"window_still_on_screen", tried:[...]` and the session carries on. Hide never restarts the browser by itself.
  `{"op":"handoff","action":"hide","restart":true}` ends the windowed browser and starts it again with no window, the
  page reloaded: it first answers `restart_would_lose` with `loses` (a passkey step, a pending sign-in form, a
  credential form, typed fields, the page's state), and runs only when sent again with `confirm:true`. It is refused
  while a step waits on the person's device.
  A headed request (`APC_HEADED_LOGIN=1` or `engine.handoff:"local"` on a machine with a display)
  starts headless until admitted by `"auto"` or this session's consent record. The record only
  admits a request; it never creates one. The first reply explains an unadmitted request.
  A plain show brings the existing window forward. On Hyprland it also moves a window on a special
  workspace to the active workspace and verifies focus there; a window it cannot confirm on screen
  answers `handoff_window_not_visible` with a next. When the session has no window,
  `handoff_window_unavailable` supplies `{"op":"handoff","mode":"local","action":"show","restart":true}`
  (shell: `apc challenge show --restart`). With window consent, this reloads the current page in the
  same profile. Unsaved document state is lost.
  A pending device step or a page that cannot be safely reloaded keeps its current browser.
  `ceremony:"restart"` means repeat the pending sign-in or passkey step in the
  visible window. Local show writes a `"session"` record; a verification window's `"verification"`
  record never admits a session browser launch. Consent is bound to the supervisor and survives
  its owner replacements and browser recovery, but ends at a fresh start, session close (including
  idle, deadline and ending signals), or a settings revision. `status` says `waiting`, `failed`, or
  `succeeded`; `hide` minimizes all page windows and restores APC's authenticator. A machine
  without a display answers `handoff:"unavailable"`; the broker's own passkey needs no person.
  No reply offers a window by itself: the first reply explains only an `APC_HEADED_LOGIN=1` request
  (`engine.handoff:"local"` alone makes `show` available), and a browser recovery or an owner
  replacement relaunches as the browser it replaces was launched: a headless one never comes back headed.

## read, find and extract (2)

`extract` also takes `where?` (a field's words or number), `has?` (words an item says) and `count?` (the number
and three kept items).

**Conditions and counts.** `where: {"author": "Jane Doe"}` keeps the items whose field says those words (whole
words, any case: "Doe" never in "Doerr"), read from the field's whole value. A number (`{"price": 12.5}`) keeps a
field whose one number it is: the sign kept when a minus touches it ("-$5", "-USD 5"; a spaced dash before a price,
"Kettle – $12.99", is punctuation; another dash touching it, "–5", is undecided), ".99" read as 0.99, thousands grouped by commas or several dots, or by spaces beside a currency ("€1 200"); a
currency is a sign or a code, before or after ("USD 5.00", "1 200 €", "zł"); two amounts joined by a dash or "to" ("$5–$10",
"$5-10", "5–10 €") are a range, undecided (a space alone joins nothing); a percentage is never the amount ("$15.00 20%
off" is 15); struck-through or hidden words (del, s, a line-through, words kept only for screen readers such as
"Original price was: $20.00") are never a value on any path — a property, a class, a line, a cell, a title, the words
`has` matches — and a field or words only they would give are undecided (a hidden label, "Author:", still names its
field); an amount saved or taken off ("Save $5", "$5 off") is no price; an amount priced by a unit ("$2.50/lb",
"each", "per night") is the price only alone, and beside any other amount (a price, a fee, a total, "$0 down") the
price is undecided; a number said as a score beside a row of stars is the score ("4.6 ★★★★½" is 4.6, "4 out of 5" too;
a bare count beside it is not; stars more than half a star off it leave it undecided), a row alone its score ("★★★★½" is 4.5; a glyph it cannot account for is undecided); a magnitude ("$1.2M") is never dropped, undecided; lakh grouping ("₹1,23,456") is read; an aside in parentheses does not count ("$12 (rated 4/5)" is 12); a score on a scale is its first
number ("4.5 out of 5", "3/5"). A field that is there but cannot be read so ("Was $20 Now $15", "1.200", two numbers side by side) is
undecided: kept by none, counted in `whereUndecided` with an example, and the answer is `complete: false` — never a
silent miss. `has: "words"` keeps the items whose shown words say them. `{"min", "max"}` bounds a number (the same
reader) or an ISO date, inclusively. For strictly below or above, use `where: {Price: {lt: 10}}` or `{gt: 10}`.
A strict interval takes JSON numbers only: one lower (`min` or `gt`) and/or one upper (`max` or `lt`), never
both spellings on the same side. Inverted intervals are refused; equal ends with a strict side keep zero rows.
One reader and one matcher serve every path: a card's own parts and the kinds it types (its
author up to the next label, a "by" name up to its comma; its price from every amount its own scope says, sign and
grouping kept, so "Was $20 Now $15" is undecided; every score and every date it says, two of either undecided), its
markup (a value is its element's words, joined as the page shows them — "$12" ".99" is one price), its labelled lines,
a flat list of labelled rows and a table's cells. A nested itemscope that is a property of the item (it carries itemprop:
"offers", "author", "aggregateRating") is part of it, its value property (ratingValue, price, name) its value — an Offer's
price is the item's price; a nested itemscope with no
itemprop (a sponsored block) or another of the list's items is left out. The item's lines, title and words leave it out
already and stay decided; an element, a cell or a row whose own words would hold it is undecided. And
`from: "data"` (a value the page's data was read only in part — 200 characters, then masked — is undecided when the
condition does not meet what was read, and under a bound either way; a count over the page's data is never said
whole: its reader may leave records out, and `incomplete` says `data_reader_may_omit_records`). A
table's field is the column the same resolver names (an alias too: `writer` is the Author column); two columns that
both hold it ("Sale price", "List price") are ambiguous, each row undecided. Values are matched whole, clipped only
for display.

Every keep or reject is recorded with where its value came from — whether it was the one reader's, whole, the item's
own (nothing nested in it), unambiguous, and decided. `complete` is decided once, at the end of the whole extract over
every page and every bound: true only when every record is clean, nothing was past a bound or unexamined, and the
walk is proved whole: its pager ended on its own (next followed until it was gone or disabled, or the list's last page
shown), or one page shows no pager and no sign of more. A walk follows the pager's way on as an extract with no
condition does; a way on it found that cannot be tied to the list (a post's next-post link) proves nothing. Signs of
more count only in the list's landmark — the main, section or article holding it, before or after the list — never in
a header, footer, aside or nav outside it, a section of its own with a heading, or one of its items. A walk not proved whole is `complete: false`, and `incomplete`
says why: `more_pages` (a next still there at the end — the pages asked reached, or `pages` over 10 capped — or pages
past the last one read with no way on), `next_unverified` (a way on not tied to the list), `stopped` (the time bound, a next not taken, another list), `more_signs` (a
load-more control after the list, bare or naming the list's items — never a "Show more" that opens a blurb — a next-like control the pager did not follow — an icon, a word in
another language — page numbers past the current one, or a list still loading more) or `total_said` (the page's own total, "1–24 of 340", above what was
examined). Any other
`complete: false` comes with `incomplete` counting why ("not complete: 3 undecided, 1 ambiguous"). A label in lower case
splits a line ("Author: Ada editor: Ben") but is not sure — it may be prose — and says so. A bound alone (no `where`
words, no `has`, no `count`) on a list is read as before and claims no completeness; on `from: "data"` it is read by
the shared reader and says its completeness.

Every condition applies to every item the list assembled — up to 5,000, in one holder or in batches; past that
`complete: false` and `unexamined` say how many were not looked at — on every page `pages` walks, before sort,
`offset`, `limit` and the characters' bound. One kept set answers: `matched` ("12 match author \"Jane Doe\" (3 + 1 +
…)" with `matchedPerPage`; an item a pager shows twice counted once, by one identity scheme for the whole walk), the
records shown — the kept set's own, in its order (a date sort orders dates as dates), from the `offset` asked, as many
as the `limit`, a cut saying where the rest begins — and with a bound, `bounded`. `count` says every item read;
`whereLacking` counts items without a named field. `count: true` answers the number and the first three kept, no
listing (`counted: true`): `{"op":"extract","what":"quotes","pages":10,"where":{"author":"Jane Doe"},"count":true}`.
A field that no item on any page read has is refused once the pages are read — "no \"publisher\" field in these items
on any of the 10 pages read, so the condition cannot apply: they have text, author, tags" — with `fields`.

Conditions are checked where every command is, before anything runs: a `where` value of another kind, a bound whose
ends are not numbers or days of the calendar ("2026-02-30" is none) of one kind, `has` that is not words or `count` that is not true or false is refused; so are where, has and count in a `then` view and on the
account lane (`identityPage`, `identityId`), which do not apply them — send the extract as its own command.
`from: "data"` takes `has` and `count: true` too. An extract with no `where`, `has` or `count` reads as before, its
fields and sort included. A recorded call with a well-formed condition can give another answer than it gave before this
reader: words are whole ("Ada" no longer matches "Adalyn"), and a number matches the value's one number (`{"price": 5}`
matches "$5").

**Parts from the item's own markup.** Under a condition or a count, a part the call names (`where`, `fields`, `sort`)
is read from what the item's own markup states, never guessed from how its words look: an `itemprop`'s shown value,
a definition term's value (`<dt>Color</dt><dd>Red</dd>` → `color`), a labelled line (`Price: $5` → `price`, `In
stock: 4` → `in stock`; a value ends where the next label begins: `Brand: Acme Seller: Contoso` is brand Acme, seller
Contoso; a label alone with its value on the next line; `by NAME` → `author`), a child of a few words one of whose
class tokens is the very name asked for (`author`; `in-stock` for in stock — never a class of looks such as
`text-red`), or whose `aria-label` names it. Such a stated part is the value conditions read, over what typing took.
Only the item's own scope speaks: a thing nested in it with its own `itemscope`, or another of the list's items inside
it, gives it nothing on any path (an item whose one `itemscope` holds all of its words has that scope as its own).
Shown, readable and masked as the item's text is; several of one kind are joined ("love, life").

## Human help with website verification

The Engine settings panel's **Verification consent** controls human help with a
remaining interactive puzzle, after the normal challenge gate has tried its
existing routes. Simple checkbox, hold and patience handling stays automatic.
This is about the remaining interaction, not the CAPTCHA provider: grids,
sliders, text-entry and pointer puzzles can qualify.

New sessions read `engine.challenge: {enabled, methods, window}`. `methods` is an
ordered selection of `"chat"`, `"window"`, or both. Prefer the first method when
suitable; you may choose another selected method when better suited, explaining
why. Never use an unselected method or change the person's help settings. The
old `{person:"off"|"chat"|"request-open"|"auto-open"}` settings remain readable.

**Before APC opens a browser window on my screen** governs every APC window,
including a headed launch and local handoff, independently of the help methods.
APC re-reads this permission before showing. With `window:"ask"`, ask
“This needs your help on your screen. Would you like me to open a browser window for it?”
and wait for a yes. For the session window, the same show is then sent with `personSaidYes` set to `true`
(only when the person asked for the window in that conversation); for the verification view,
use `handoff {mode:"challenge",action:"show",window:true,personSaidYes:true}`
(shell: `apc challenge show --window --person-said-yes`). Without the assertion,
show answers `window_consent_required` and opens nothing. APC cannot hear the
person: it opens only after the agent states the person said yes and journals
that statement as the agent's. It does not independently verify human consent.
The broker's sign-in window, the viewer the person starts, and desktop external links
opened by the person are outside this agent-window rule. With `window:"auto"`, a preferred window opens
after the gate reports the remaining puzzle; chat preferred does not auto-open.
`handoff {mode:"challenge",action:"status"}` reports methods and current permission.

For chat, offer the puzzle, then `handoff {mode:"challenge",action:"show",picture:true}`
and give the returned file to the person without inspecting or solving it. Relay
their words with `handoff {mode:"challenge",action:"answer",text:"..."}`. A missing
display or failed window opener can fall back to a picture only when chat is
selected. If no selected method is available, explain that limitation and wait.

Use one presentation at a time. Silence is not permission to open a window or
switch methods. If the person declines, use `handoff {mode:"challenge",action:"skip"}`;
that puzzle stays dismissed instead of reopening on the next gate check. A
running session retains its starting policy for methods; window consent changes
apply immediately.

With nothing pending, a window show shows the page itself (its whole view) in the same window under the same
permission and says `detected:"no challenge pending; showing the page"`; it closes on hide or when the page moves on.

A verification the engine meets on a page is worked by the engine itself, on detection: a press
(clickPhrase, check, submit, press, search, refine, dispatch) is looked at at once after it, and
when nothing is on view yet the engine keeps watching beside it for the page's answer, working a
puzzle that opens a moment later without holding the reply; `describe` and `read` look before they
read, and every other page op looks after it. An op that arrives while a puzzle is being worked
waits for that and answers with the page after. One the engine clears is never mentioned: the
reply is the ordinary one, and the journal holds the figures (`act.challenge {resolved, ticked,
solved, attempts, act}`). While the puzzle
stands, `next` says only “Stand by: the engine is handling this page. Wait, then look again.”
Wait (`waitFor`), then look again (`describe`); the engine works that puzzle no further on the
same page. The line holds for about fifteen seconds; if the puzzle still stands after that,
`next` asks for a person as it always did, and the routes above apply. Only where the person's
settings open a window without asking and window comes first does it hold for as long as the
puzzle stands: there the engine is showing the puzzle to the person by itself.

The person can also watch this session's page on their own screen and take it over. They start that themselves: no
agent operation opens it and no agent word is a yes for it. Their watching changes nothing for you. While they have
asked for the page or have it, an operation that has not started answers `{ok:false, code:"person_in_control",
retrySafe:true, retryAfterMs:15000}`: nothing was done, so wait that long and send it again. What never touches a
page still answers (`ping`, `hello`, `taskReport`, `sessions`, `session`, `settings`, `identityStatus`, `claim`,
`release`), and so do the hand-off's own `status`, `hide` and `skip`. A verification window the person agreed to
gives them the page in the same way until it closes. Your first reply after they give the page back carries
`personActed:true`: they may have typed, pressed or moved the page, so read it again with describe; references from
an earlier scan answer `stale_target`. A program that embeds this view states the person's yes itself; APC cannot
check that word either.

An account's page (a provider sign-in in the account browser) can be watched and taken over in the same way (the
person runs `apc view --account NAME`, or uses Watch on the account's row). While they have asked for it or have it,
every operation on that account's page, and on any account linked on the same browser, answers `person_in_control`
as above; the account lane's `status`, `register`, `checkpoint`, `close`, `forget` and `shutdown` still answer. When
their control ends, the account is read again and its session is saved before your next operation is admitted, so a
sign-in or second step they finished by hand is what you find. The account's row then carries
`viewRelease:{sessionSaved}`; `sessionSaved:false` (with `code:"session_not_saved"`) means that save failed after one
retry: the sign-in is live in the browser, but a restart before the next save may not have it.

A typed-code picture check on a form (a picture of characters beside the box they are typed into) is found when
describe reads that form: its reply carries `personVerification`. Relay the picture to the person through the selected
method, as for a puzzle (chat: `handoff {mode:"challenge",action:"show",picture:true}`, its file given unopened). Give
their words with `handoff {mode:"challenge",action:"answer",text:"text: <their words>"}`: APC types them into the
check's box and reports `answered` when the box retains their exact text. The offer never blocks a send.
When the box itself names a captcha, the offer waits for the person and their window preference applies.
Direct entry on the page closes the offer as `filled`. Use `challenge skip` to dismiss a pending check.
Other picture checks appear as a suggestion in describe. The picture is listed as `verification picture`, and
`challenge show` opens help on request.

## image

- `image {words?, pick?, path?, original?}` → one picture of the page by its words: the image describe lists
  (`images:`, by its alt text) whose words these are, clipped to its own box, as a PNG (to the absolute
  `path` — a new file in a directory that exists, never over another file, never into the engine's own tree,
  checked as `download` checks a path: its parents as they are at that moment — else one under the session's
  state). Read the file where the answer says `path`: a product photo, a chart, a
  picture in a message, for a model that sees. No words: the largest image in view. The answer says `image` (its
  words), `width` and `height` (CSS pixels, the picture's own box on whole pixels), `of` (how many images the
  page lists), `pick` (its position among the images the words name, in the page's order, the first being 0)
  and `others` (the rest of those by name; `pick` chooses one of them by that position). No image says the
  words: `ok:false` with `available`. An image not wholly in view is brought into it first as `scroll` moves
  the page (the pointer rests on it, the wheel turns; `scrolled: true`); one that does not fit the view is said,
  not taken. A picture still loading as it comes into view may need one more call. Taken over the browser's own
  protocol as `screenshot` is, never by fetching the image's file, so a picture served from another host than the
  page is as reachable as the page's own. `download {url, path}` also uses the session's own browser on any
  HTTP(S) origin, up to 16 MiB. `image` reads the page's own document only (not a frame's images). A picture is not taken
  when its box meets a protected field — what the engine masks in text: a
  password, a one-time code, a card or bank field by its autocomplete, name, id or label, a select among them,
  anything marked secret — at either of the two moments that bracket the capture, nor when a frame or a custom
  element without an open shadow root lies over it, nor when the page moved between those moments; a field that
  enters and leaves between them may be caught in it. Once the broker filled a value this session, a picture that
  meets a place showing it is not taken, nor a data: or blob: picture of a document holding it in a filled box
  (`code`), and on a page that holds or shows it an image not wholly in view is not scrolled to (`image_scroll_first`:
  scroll to it first). On an account's page a field or a frame inside a closed shadow
  root is not seen by the engine's reads and can be in the picture; on the Chrome page the browser's own protocol
  lists them. On an account's page, text that marked content shows through `::before` or `::after` refuses every
  picture on the page: the engine cannot place it there (on the Chrome page the protocol places it). A given
  `path` for the clip ends in .png; a picture a scroll reaches that still does not fit is said
  with `scrolled`.
  `original: true` writes the image's own file as the page loaded it (a JPEG, PNG, WebP or GIF; the answer's
  `contentType`, `width` and `height` are the file's; a default path takes the file's extension, a given path must
  have it — when the original is refused, its clip takes the path with .png in place of that kind) from the
  browser's own copy of what this document loaded, never fetched again, and only when the page shows the file
  whole: its pixels at the shown size agree with the page's — exactly when the file is shown at its own pixel size;
  when shown scaled, within a resampling bound: a change is not told from resampling when every changed pixel
  stays within 40 levels of a neighbouring pixel and every 3-by-3 block's mean change stays within 26 levels per
  channel — a change under about 234 levels confined to a single shown pixel, or a veil fainter than 26 levels —
  and such a change can hide in the file; the file's translucent pixels are compared within what their
  transparency leaves to the page (a half-transparent pixel can hide a change within that half), and at least half of
  what shows there must be the file's own opaque pixels (a spacer under a CSS picture shows the page, not the
  file). Otherwise the answer is the
  rendered picture with `original: false` and `why`: the browser no longer holds the file (another document, a
  restore, a popup opened before the page was watched), the page loaded that file more than once, it shares a
  form, dialog or section with a protected field, the page shows only part of it, something lies over it, the page
  shows it differently from its file, it is over 2 MiB, it is positioned by a `calc()` the engine cannot read, or it
  is a kind the chat cannot show (an AVIF, HEIC, JPEG XL or animated PNG file is named).

## learned tasks (drafts)

With **Learn from visits** on (the person's switch, Settings, APC engine), a task a person does in the browser is kept as a
draft. `apc site drafts` → `{ok, drafts:[{site, login, loginKey, operation, state, notReadyBecause, inputs:[name…],
confirmation, createdAt}]}`; `state` is `ready` or `observed`, and an observed draft names why (`notReadyBecause`; each reason
and what to do: `docs/mapped-sites.md`, "Not ready, because"). `apc site draft SITE [--login REF] [--draft OP]` → `{ok, site,
operation, draft:{state, notReadyBecause, inputs:[{name, type, label}], confirmation:{step, text, inputs, missing?},
signIn:{learned:true} | {learned:false, reason}, map}, proof:{by}}`: see a task's inputs before anybody runs it. Offer a ready
draft once; only the person installs it, with `apc site add-draft SITE --login REF --draft OP` (`task_draft_not_ready` refuses an
observed one). Never run an observed draft, and never retry a refusal. An installed task is run like any operation (`{"op":"site",…}` or `apc site run SITE OP --input JSON`) with its
inputs named as `inputs` says: the page's box names, each with the label a person sees beside it. A wrong name is refused
`unknown input "…": this operation takes …` (names only). A write's ok carries `confirmedBy`: `read_back`, or `site_answer`
when APC takes the site's own answer as proof and does not look a second time.
<!-- apc-feature:replay -->
## replay a recorded procedure

In short: record a task once, then run it again in one call.
1. Record: `navigate {url, record:true}`, do the task, then `finish`. The finish reply says
   `recorded:[id]`, or `notRecorded:<reason>` when nothing was kept.
   `notRecorded:"pending"` means the recording was still being saved when the finish stopped waiting, and it may be offered later.
2. Replay: on that start page, the reply offers the recording with its exact command. Replace each
   `{sN}` with your value: an `identity` slot (a link or field you named) replays only with the value
   you recorded; a `text` or `query` slot takes a new value. APC checks every step on the live page
   and stops at the first difference; you still read and answer. A step whose landing page wrote on
   its own at load (telemetry, a startup script) is offered as `landingWrites`; replay refuses it
   (`landing_writes`) until you add `allow:"landing-writes"` to the command (the refusal's resume
   carries it): replay then repeats the writes those pages make by themselves during those steps;
   any other write still stops it.

`apc settings` → Engine chooses `off`, `on-request` (the default), or `always`.
The choice lives in sibling `replay.json` (`apc-replay.v1`); `settings.json` stays
compatible with older builds. A missing replay file means `on-request`.
`APC_REPLAY` overrides the saved mode once, when a session starts. `hello` and
`apc status --json` report `replay:{mode,source}`, where source is `env`, `settings`
or `default`. Changes apply to sessions started afterwards; the Engine panel lists
running labels and their current modes. An explicit `APC_REPLAY` that disagrees with
a reused owner fails `replay_mode_mismatch`; stop that session before restarting it.
An invalid override disables replay and journals a value-free warning.

`off` disables recording, offers and recipe discovery, and refuses every replay
envelope with `replay_disabled`, `acted:false`. In `on-request`,
`navigate {url, record:true}` opens a fresh episode, discarding any unsealed rows.
`record` accepts exactly `true` and cannot accompany a replay envelope, `identityId`,
back or forward navigation. An ingress refusal does not change the episode.
The episode ends at `finish` or a navigate without `record:true`; the latter warns
`record_abandoned`. An explicitly recorded successful finish reports `recorded:[ids]`
or `notRecorded:<code>`. With mode `off` or `APC_RECIPE_RECORDING_DISABLED=1`,
`record:true` performs the navigation and warns `record_disabled`.
`always` records eligible episodes automatically; `record:true` starts a fresh episode, arms the `recorded`/`notRecorded` receipt, and holds finish for the seal (up to one second).

`always` is shown as "Automatic (experimental)". With it, every finished task on this machine is recorded, an agent's
own included, and a record that tasks ran on these sites is kept on this machine. On a repeat of the exact same task
from the same start page, the engine's own drive may repeat the recorded opening by itself. Nothing else is replayed
automatically. A visit is recorded when it ends with an answered `finish` (a finish that still names parts to show
keeps the visit open); a visit that ends with no `finish` is never recorded, and the navigate that starts a visit says
so once in its `next`. No operation waits for a recording: it is built after the task, kept in memory, and saved only
at the next start (the navigate that starts the next task), at the engine's compact command (below), or when the
session closes. An act on the
page after the finish (anything but a look or a navigate by address; a command that touches no page is a look, except
closing a pop-up) throws it away; a later answered finish replaces it. One automatic recording is kept for each start
page: a newer one replaces the older when it is saved (never a recording that was asked for), and is reported as
replaced. Used through `replay`, an automatic recording is only its opening: it ends at its first send or other step
that is yours, and a `from` past that step is refused. Two limits of how a visit is told apart: a caller that states no task and corrects itself by navigating away keeps
the first recording (with no task stated, every navigate by address is the next start); a caller that states one task
and then does several jobs under that same task keeps only the last of them.

One caller per session label: with leases the engine tells callers apart and a recording two of them interleave in is
discarded (`holder`); without leases it cannot, so two agents on one session label are mixed into one recording.

`apc compact` (`{"op":"compact"}`) is the engine's own command, not your conversation or context compaction. It touches
no page. It saves what automatic recording has waiting and answers, to you only: tasks finished since the engine
started (`finished`), recordings saved by this command (`savedNow`) and since the engine started (`saved`), tasks not
saved by reason (`notSaved`, with the reasons in plain words in `text`), visits that ended with no finish
(`endedWithoutFinish`), what is still waiting (`waiting`; it waits for a running build no longer than its own
deadline), and what the store holds (`store: {bySite, count, cap}`). Sent while a task runs, it saves only what was
already waiting and does not cut the running visit. Counts and site names only; it is never journaled with its counts
and never reports a time saved. `apc compact --status` (`{"op":"compact","status":true}`) gives the same report and
saves nothing. Both forms are answered at any time, without the session's lease. Under `on-request` or `off`, or on the hosted service, it says recording is not automatic and reports the
recordings that were asked for. With "Automatic (experimental)", `apc status` carries one `recording` line
(finished, saved, waiting) from counters in memory.
Unarmed ordinary operations do not run replay write probes. On-request still offers
matching saved procedures, and its session-wide protected-input guard remains active.

`replay {id, slots}` runs a procedure APC previously recorded from an agent's own successful
`finish`. An eligible ordinary page reply can offer up to two recorded procedures for that page.
The offer includes the exact command; use it only when it is your task. It appears once per recipe id after APC
has confirmed delivery, before any `▸` task line, and `--json` carries the same candidates in `recipes`.
`capability` and `help replay` list the wider saved set, under "recorded procedures on this site"; each runs only on its own start page.
The start page must match the stored origin and privacy-safe route shape. Path and `/` or `!/` fragment-route segments are keyed digests; ID-class segments use `:id`. Query names and values also count, including queries within fragment routes. A query value equal to a normalized slot value of at least three characters uses `:s<N>` for that slot. At setup and every replay check it must equal that run's bound value, compared as keyed digests. Slot equality uses NFKC, case folding and bounded repeated percent decoding, shared with typed-input masking; fixed non-slot query digests retain URLSearchParams' single decode. Query components of bound URLs and scalar leaves of structured bindings (strings, finite numbers and booleans) are derived owner-locally; their internal slots are not additional inputs. Typed values in a manual gap can require displayed shape-only slots so APC can check the resulting page. There is no `:v` wildcard. Task or answer words and URL substrings never weaken identity. ID-class query values, including session tokens, use `:id`; all other values use keyed digests. Plain anchors are ignored. Slug and diacritic variants remain distinct digests. Shapes contain no literal URL text. A query name added or removed only during replay remains a difference, even if its value is token-like.
Loading or unsettled replies suppress the offer for that reply without spending its cadence or discarding the recording. An unsettled step with evidence remains replayable with a thin witness; live replay still applies its bounded readiness check. A read with no witness pauses for the agent and can resume after a page read; an act gap needs an agent act. Walls and blocks still discard the recording. Seal refusals journal only a bounded reason code (wall, gap, write, unobservable, discard, bounds, store or key).
New recordings carry shapeVersion 5, or shapeVersion 6 when a send sits before their last step (up to 8 barriers). Saved shapeVersion 5 recipes (one barrier, as their last step) stay valid as they are and replay as before; none has to be recorded again. Saved recipes with a valid digest and an explicit shapeVersion below 5 are refused and retained in place with their counter and safety-lock sidecars; re-record them. Recipes lacking a shapeVersion still follow the quarantine path. A store missing its private key refuses its saved recipes. Initial key publication uses exclusive creation and atomic rename. Publication claims record the holder's PID and creation time. Abandoned claims recover after a dead holder is confirmed, or after 30 seconds for an ownerless claim; live or uncertain holders remain busy. Offers wait for a clear page
and observable write coverage, and exclude stale, safety-locked or held-continuation recipes.
Procedures with no executable step before their first barrier are stored but never offered.
A leading gap still pauses immediately for an agent step, even if later steps are executable.
Replay is lenient by design: a final `extract {pages}` passes on at least half the recorded items,
even if fewer pages were read; any input fills an act gap, including hover or scroll. Completion
with `agentSteps` certifies that procedure ledger, not task success.

```bash
apc --session work '{"op":"replay","id":"recipe-0123456789abcdef01234567","slots":{}}'
```

Replace each `{s1}`-style placeholder with your value before starting; literal placeholders are refused.
Bind every displayed slot before starting. The client asks the owner to check the current page and
then sends each stored step through the ordinary command path. APC checks every step and stops at
the first difference; it never replays a send, secret, payment, upload, download, or other barrier.
A send (submit, Enter, a send/cart/checkout/book/pay/register word, a non-GET form, an observed write, an accepted
dialog) comes back as `replay_barrier` with its bound command as `next`. If steps follow a send on an act (not a read,
navigate, scroll or hover), the reply carries `continueAfter` (the same replay from k+1, `lookFirst`): issue `next`
yourself, exactly as given, as your next act (reads are fine), then run `continueAfter`. APC checks your act was
exactly that command, acted and confirmed, opened no window, met no wall, and that nothing else acted, wrote or
replaced the page; then it looks afresh, takes a new write
baseline and replays from k+1. Anything else ends the procedure there (`barrier_step`, `saw`, a `fix` naming it), as
do a last-step send, a secret and other barriers. Your sends count among `agentSteps`, never as verified steps.
A gap names what APC cannot check: agent JS, a step APC cannot check, a find with your task words,
or a step on personal page text. Perform it yourself and continue by hand; the printed resume works only if the page did not change. Act-class gaps
require an agent act before resuming; APC requires a fresh look and preserves only the checked prefix
on the same document. Your navigation releases the continuation; restart at step 1 after a document change.
Only fully checked completions count as "verified"; completions with your steps are counted separately.
Inline offers total at most 900 bytes. Oversized procedures get a capability pointer, confirmed once
per session per recipe just like an inline offer. Gap-first listings say they start with your step.
Completion lists any `agentSteps` separately from `stepsVerified`; the client says "step k was yours".
On success it reports `procedure_completed` with `taskVerified:false`: read the live final page and
answer the task yourself. A raw owner `replay` request is deliberately refused; use this client
command (or its exact offered form), not an owner-side loop.

<!-- /apc-feature:replay -->


## Settings and session life

`settings {set?, site?, idle?, closeAfter?, remove?, forgetAccount?}` lists the catalogue when no change is supplied. `apc settings` and a standalone settings JSON op are passive: neither launches a browser nor unlocks a vault. For example, `{"op":"settings","set":{"engine.idleTimeoutMs":"3h","engine.closeAfterMs":"6h"}}` applies the whole change or refuses it; `changed` gives each before and after in words. Agent changes are journaled and shown in the TUI's Engine tab.

`settings` allows session life, sign-in reply preference, local handoff, declared receipt model, report detail, replay.mode (off/on-request/always, in its own file), the WebRTC address policy `engine.browser.webrtcPolicy` (`proxied`, the default, `all` or `off`; see Browser settings) and each provider's default sign-in account: `broker.oauth.google.default` (an `identityId` from `identityStatus` or a sign-in offer, a vault login's included, or null) and `broker.oauth.google.mode` (`ask`, the default, or `use`), likewise `microsoft` and `github`. `use` lets you sign in with the default without asking only when your user asked you to log in, and only when the top account itself is offered; set it only when the user asks. Setting a default puts that account on top of your user's order and moves nothing else; null leaves no default and keeps the order. `broker.addressSave` (`auto`, the default; `ask`; `off`) is whether the broker saves an address, email or phone you typed into a form once that form submits (Personal cards and addresses); set it only when the user asks; the person sets the same row (Address saving) in the TUI's Engine tab and the app. The person sets the same rows in the TUI's Engine tab and the app's Agents and consent page (Sign-in accounts). APC_REPLAY overrides replay; replay and handoff launch choices apply to new owners. Anything deciding whether a secret leaves the vault, who approves it, which vault or state APC uses, or what the person consents to is person-only; so is `engine.accountLane.eval` (`on` or `off`; absent means on), which turns `eval` on an account's signed-in page off (see the account lane). Unknown fields are never writable. A `settings_person_only` refusal names the key, reason and remedy: the person changes this in the APC TUI, Engine tab. A page cannot change a setting; only an op the agent sends can, and person keys refuse it.

`settings {site:"https://example.com",idle:"5h",closeAfter:"6h"}` sets either or both site rules; `idle:"keep"` keeps it from idle closing; `remove:true` clears the row. `settings {forgetAccount:{site:"https://example.com",provider:"google"}}` forgets matching choices across vault scopes; remembering stays in sign-in flows. The catalogue shows no PIN, hash, salt or account identifier.

`session {closeIn?, closeAt?, idle?}` reports when this session opened, its effective idle limit and source, idle time left, deadline and source, time left and whether an agent holds its lease. A session is one tab; popups are held and closed. `{"op":"session","closeIn":"5h"}` sets this tab's deadline; `{"op":"session","closeAt":"11:30 pm"}` uses the next such time in the machine's time zone. `closeIn:null` clears the override, `closeIn:"never"` explicitly removes the deadline, and `idle:"3h"`, `idle:"keep"` or `idle:"default"` controls this session's idle rule. A session op for a stopped label says it is not running without launching a browser.

`session` overrides win. Otherwise each visited origin contributes its site rule or the default, and the longest idle limit / latest deadline wins; keep / never wins. No visited origins uses the defaults. A site's closeAfter counts from its first visit; the default lifetime counts from session start. The deadline closes after the running command finishes, even under a lease; idle never closes a leased session. The session's own plan persists across owner restarts; visited origins and first-visit times do not.

Durations accept milliseconds as a number, "5h", "5 hours", "90m", "1h30m", "2d" and "never"; idle also accepts "keep". Agent limits start at 60 seconds and stop at the setting validator's maximum (2147483647 ms for default/session limits; safe integers for per-site idle). closeAt accepts an ISO timestamp or local time of day and must be 60 seconds to 2147483647 ms ahead. Omitted default lifetime means never.

## upload and download (2)

Every act watches through its ordinary settle for a file handed to the browser, including files from a popup.
Without a save spec its reply adds `download: {received:true, suggestedFilename, bytes, saved:false, held:true}`.
The session holds only the latest file, up to 256 MiB, and removes it on close. A failed or oversized next download
replaces the previous hold with an empty slot and says `held:false` with its error. `download {path}` saves the held
file through the same destination guards (a directory uses the suggested name; existing files are not overwritten).
After a later act, saving waits for a new download or for that act's superseded window to close (8 seconds after
the act ends; `APC_DOWNLOAD_SUPERSEDED_MS` configures 0–30,000 ms). Only the save waits. Once a file arrives,
its transfer gets at most 1 further second in the save; an unfinished transfer says `download_pending`.
The save returns `suggestedFilename` and `fromAct: {op, at}` (the producing watch's operation and ISO start time),
including when an unrelated act's window closes and the older file is saved. Files received between acts use
the most recent act watch; browser events do not prove script-level causality across overlapping timers.
For an account-lane hold, pass the same `identityId` to `download {path}`; without it, download uses the Chrome
session. Check `suggestedFilename` to identify the held file. An inline PDF displayed in the page is not a held
download. An act that causes no download adds no receipt or extra wait. An explicit save spec keeps its existing receipt.

**Declared model and task complexity (MODEROUTE34)**

Declare task facts alongside the model in the capability envelope. A JSON op may
carry `agentModel:"grok-4.6", complexity:"short"` (for example on `hello`), with a
stable `consumerId`; complexity stays with that caller in this warm session.
`complexity` accepts `short`, `medium`, `long`, or `multi-step` (normalized to
`long`). It is declared by the caller, never inferred from task wording.
Declare complexity "short" only when the task asks for a single fact you expect to read on one page; otherwise do not declare it.

The CLI/kit declaration surface is `APC_AGENT_MODEL` plus
`APC_TASK_COMPLEXITY=short|medium|long|multi-step`; use the same consumer identity
(`APC_CONSUMER_ID`) for subsequent commands. `apc drive --agent-model MODEL
--complexity short --url URL -- TASK` declares the same facts. The benchmark kit's
existing preparation flags `--agent-model MODEL --env APC_TASK_COMPLEXITY=short` and
`fast_agent --engine-drive ENGINE_DIR` use this engine route; the kit needs no
second rule table. Declare once in the prepared owner's session: engine drive
recovers that caller's declaration through the wrapper, without repeating it in
the drive process environment. It uses `APC_CONSUMER_ID` or the client identity
already carried by the wrapper, using its existing handshake when a chooser is configured.
A declaration in the drive process environment or arguments updates that caller and wins
over wrapper-retained declarations or owner defaults, starting with the first hello.
A fresh explicit caller mode also wins over a wrapper-retained explicit mode.
The owner still retains an explicit mode when this invocation supplies no new declaration.
The drive sends declarations to the owner before configuring a routed provider. Only the owner
handshake supplies automatic `modeChoice`, its reason and evidence. When the owner supplies no
choice (rules off, quarantine, no matching rule or an older owner), the drive uses the existing
configured mode and off/error receipts unchanged. Explicit caller mode still wins.
Every replacement owner is negotiated again. If a later handshake drops or changes
the running choice, automatic routing stays revoked for the rest of that drive.
The drive continues with the configured or explicit mode using the existing resolver;
revocation alone never causes an exit. Receipts and owner status record `routing: revoked`
and handshake evidence. A fresh owner acknowledges prior revocation with its own hello;
the drive receipt preserves the original revoking handshake.
With nothing declared on the drive and no chooser, drive returns immediately without
opening the wrapper or owner.
Owner environment task facts are captured once at startup as defaults for callers
that have declared nothing; a caller's own retained facts always win.
The legacy Python fast loop and a direct `glm_agent` run do not invoke engine
drive: use the engine-drive entry for automatic orchestration.

Short/medium select existing Fast; long selects Standard (frontier agent drives
steps). Fast still needs a configured chooser. If routing selects Fast without a
chooser/key, the receipt and owner record effective Standard with reason "routed Fast unavailable (no chooser)"
and hands back to the agent with the existing `fast_mode_off` code and exit status.
Explicit caller Fast keeps its existing no-chooser behavior. Standard returns a page handoff without
calling a chooser; continue using normal APC commands. An explicit caller
`driveMode:"standard"|"fast"|"ultrafast"`, `APC_DRIVE_MODE`, or drive `--mode`
always wins. With no complexity or explicit mode, existing settings/caller
behavior and output bytes are unchanged.

The single rule base is `src/apc-capability-model-rules.mjs`. Base rows apply to
all declared models; evidence so far is **Grok 4.6 only** (`cr1103-fast`, Set C
3 Nov and 25 Oct 2026; Window U 26 Oct). A measured model-specific `driveMode`
row matching the complexity overrides the base even if placed after it. Rows
carry evidence and use the existing `APC_MODEL_RULES` measurement switch.
`hello`, session status, capability receipts, and drive JSON report `modeChoice`
(mode, declared complexity, reason, rule source, evidence). General settings are
never written. Routing selects an existing mode and never changes settle waits,
checks, gates, wall/challenge handling, stealth, identity presentation or gesture
timing. This unprotected reference is the additive model/task declaration reference;
the protected short guide is unchanged.
# Browser settings

Engine Settings → Browser has these controls, shared by the viewer and the
terminal settings interface:

- **Host graphics** is **on by default**. A new full-build Chrome browser uses
  Chromium's `--enable-gpu`; turning it off restores the previous launch flags.
  The choice applies when the next browser is constructed, including browser
  recovery. Changing it does not restart a running browser. The attested and
  guardian lanes retain their frozen launch contract.
- **Type search key by key** is **off by default**. Turning it on applies to the
  next `search` operation. Ordinary fills, secrets and token widgets keep their
  existing behavior. The search operation does not accept a per-call override.
- **WebRTC address policy** (`engine.browser.webrtcPolicy`) is **proxied by
  default**. Where it applies, the session browser's profile holds Chrome's
  `webrtc.ip_handling_policy` `disable_non_proxied_udp`, written before launch: a
  page's WebRTC sends no UDP outside the browser's proxy and sees no host or
  reflexive address, so it cannot learn this computer's own address beside the
  proxy's. Calls and peer connections then connect only through a relay over TCP
  reached through the proxy, with more latency; a service with UDP-only relays
  does not connect. `proxied` applies it while an egress proxy is set
  (`engine.proxy`); `all` on every session; `off` leaves Chrome's own handling,
  and a value the engine wrote earlier is taken back at the next launch. A value
  the profile already holds that the engine did not write is never written over
  or taken back. It adds
  no launch argument and applies when the next browser is constructed. A browser
  that runs off the record (the app command's challenge recovery) is not covered:
  its profile folder is made inside the driver's launch. Agents may change it
  with `settings`.

Host graphics lets Chromium try the host graphics stack; it does not guarantee
hardware acceleration or WebGL2. Chromium notes that Linux may need X11 and
`DISPLAY`. The sandbox remains enabled and unsafe SwiftShader remains forbidden.
See [Chromium's headless GPU guidance](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/gpu/using-gpu-hardware-in-headless-chrome.md).

The session browser's own files keep nothing that is typed into a page (Chrome's session records are shut and its form
history is off in the profile APC made, so a closed tab cannot be reopened there); when that cannot be put in place, or
APC cannot tell whether the folder is its own, no browser starts (`browser_profile_not_guarded`: start again; if it
repeats, the profile folder cannot be written or APC's settings file cannot be read), and a profile folder APC did not
make is never changed, so it keeps what is typed as that browser always has.

## Creating an account (signup)

A sign-up form is a new account's: two password boxes, or one marked `new-password`. `signIn` refuses it
(`fields_not_a_sign_in`) and its `next` points here. APC can create the account itself, with a password its vault
generates and keeps. The vault is the person's password manager, and the password never passes through you: it is in
no reply, no log and none of your arguments.

Creating an account needs the person's yes; signing in, or being asked to go to a site, does not cover it. Ask first:
“Should I create an account on <site> for you, with a password APC generates and keeps in your vault?” and wait for the
answer. A form that changes or resets a password is not a sign-up: stop and tell the person.

- `brokerSignup {url, identity, length?, title?, folder?}` → `entry` (with its `id`), `refs {username, password}`,
  `generated {entropyBits}`: after the person's yes, files a pending entry for the site of `url` (the sign-up page) with
  the e-mail of the saved e-mail identity whose title is `identity`, and a new password (`length` 12 to 128 characters, 20
  by default). With no e-mail identity saved, file one first with the e-mail the person gave:
  `{"op":"brokerCreateEntry","type":"email-identity","title":"Email","username":"name@example.com"}`.
- Fill with the refs, by the labels `describe` shows:
  `brokerFill {values: {"Email": "<refs.username>", "Password": "<refs.password>", "Confirm password": "<refs.password>"}}`;
  both password boxes take the same ref, and the transfer gate applies as to any fill. Type the other boxes (names, a
  username of the site's own) with `fill`.
- A page that states rules for the password (letters and digits only, a longest or shortest length): before filling,
  file the pending entry with those rules instead: brokerCreateEntry with `type:"signup-pending"`, `title`, `origin`,
  `username` (the e-mail), `length` and `classes` (any of `lower`, `upper`, `digits`, `symbols`; all four by default),
  and no `password`, so APC generates it. Its reply has no refs: fill `broker://<host>/Password`, or
  `broker://id=<encoded entry id>/Password` when another entry is saved for that host. A password the site refuses for
  its rules: file a new pending entry with them, as above, and fill that one by its id.
- Never type, choose or replace a password yourself: no `password` argument, no `brokerUpdateField` for it.
- `brokerCompleteSignup {entryId, fields?}`: once the site has accepted the account, turns the pending entry into a
  login (`fields`: what the site issued that should be kept, such as recovery codes).

A code sent by e-mail: APC reads no mail. The site's e-mail can take a minute or more; check the mail, and if it has
not come, check again a few times over about two minutes before telling the person. Type the code with `fill`. A typed
or picture check on the form is the person's to solve: `help verification`.

## A site's entry pages (entries, siteMap)

APC keeps a map of each site it works on: the pages a task starts from (order, book, sign in, track, support, search and
the like), under every subdomain it has seen. The map is filled from what the site itself shows and publishes and from
tasks that finished here; it holds addresses and the pages' own names, never a task's words, a query's values or
anything personal.

- **`entries` on `navigate`.** A `navigate` that registers a task, or that lands on a site the task has not been on,
  may answer with `entries`: up to 12 of the site's pages for the task, best first, as
  `{"url","words","kind","from","proven"}`. `from` says how the map knows the page (`learned`: a task here did its work
  from it, `proven` times; `page`: a link the site shows; `site`, `app`, `probe`, `index`, `shared`: other sources). An
  entry with `"search"` in place of `"url"` is the site's own search address, `{words}` where the query goes. To use an
  entry, `navigate` to its `url`; nothing obliges you to. An entry on another site (an ordering service's page for this
  restaurant) is part of the task: going there does not end it. `"authRequired":true` marks a page seen only signed in.
- **A deep address that did not open.** A `navigate` to an address that answers 404 or 410, lands on the site's front
  page instead, or shows a not-found page answers with `"missedEntry":true` and `missReason` (`http_404`, `http_410`,
  `bounced_home`, `soft_404`), and with the `entries` that remain. The page is still the page: `ok` is as before.
- **`siteMap`.** `{"op":"siteMap","site":"example.com","for":"order a pizza"}` answers
  `{"ok":true,"site","entries":[…up to 50],"subdomains":[…up to 100]}` with no page open; `for` is optional (without it,
  the site's pages in the map's own order). `"reading":true` says the site is still being read: ask again for more.
  `waitMs` (at most 10000, 3000 when absent) is how long the call waits for that reading.
- **`search` by the site's address.** Where the site publishes its search address, `search` loads the results directly
  and says so: `"via":"search_pattern"` (no field was typed in). If that address fails, the same call searches by the
  page's own box as before.

A person can turn all of this off (`engine.entryHints.enabled`), and choose whether outside services are asked about a
site (`engine.entryHints.outside`), whether a navigate lands directly on a proven entry (`engine.entryHints.landing`),
whether unlinked addresses are checked (`engine.entryHints.probe`) and whether a shared map is used
(`engine.entryHints.shared`). Off, every reply is as it was before these fields existed: no `entries`, no
`missedEntry`, and `siteMap` answers `{"ok":false,"code":"entry_hints_off"}`. On a hosted run `siteMap` is not served.

## History: the record of actions

The engine keeps a history of what was done in each session, for the person whose machine this is. You do not write
it and cannot change, clear or edit it; there is no command for that.

- **What gets a row:** a session opening and closing, each navigation, each act on a page (a click, a fill, a key, a
  submit, an upload, a download), a sign-in, what came of a question put to a person about a saved card or a saved
  login (their yes, no answer, or nobody there to ask), a hold or refusal by the engine, a setting you changed in a
  running session (or tried to, where only a person may), and the verdict of `finish`. Looking gets none: reading a
  page or an account's own window (`describe`, `find`, `scan`, `read`, status calls), scrolling, hovering, taking a
  picture, looking something up in the vault, the bookkeeping of the vault's gate, and asking about a setting, a
  passkey or the window a person is handed (`brokerConfirm` with no `on` or `off`, `brokerPasskey` and `handoff` with
  no action or `status`).
- **What the engine cannot record of a person's answer:** a no. In Relay a person can only leave a transfer
  unapproved, and where a program that runs the engine asks its own person, the engine hears their yes and nothing
  else. A question still open when the session closes gets no row of its own: the act that was told an approval is
  needed is followed by the close.
- **What a row holds:** the time, the session, the site and the path of the page, the name of the control, the names
  of the fields a fill went to, whether the act was a write, and what came of it in one word, which is the engine's
  own answer and never a guess: `confirmed` (the engine saw it take), `done` (the engine carried it out and its reply
  says nothing against it; nothing was there to confirm it), `unclear` (the engine's reply leaves open what came of
  it), `failed` (not carried out, or the engine answered with an error and does not say the act was made), `refused`
  or `held`. A write has a row before it is pressed and one after, so a session that dies in between leaves an
  action with no known result.
  (That first row is in its file before the press. It is not forced onto the disk there, so a machine that loses
  power in the seconds after can lose it; the session program dying cannot.)
- **A reply with no error is not yet `done`.** The record reads what your reply itself says of the command. A sign-in
  is `confirmed` only where the engine saw it succeed: a rejected password is `failed`, and one that stopped at a
  code, a choice, a person or a page the engine does not know is `unclear`; the steps of a sign-in run in another
  browser (`brokerHeadlessLogin`) are never more than `unclear`. A download is `confirmed` where the engine saved the
  file, an upload where it saw the file attached, and `unclear` where it only received or handed it over. A step
  with no control to press (`advance`), a window that was not shown to the person (`handoff`), a wall that still
  stands, a banner that was not there or not pressed, a flow that pressed nothing, and an exploration stopped before
  it pressed anything are `failed`; a search the page showed nothing new for, a banner answered and not seen to go,
  a flow that stopped part way, filters the page does not offer or set wider than asked, a passkey made ready and
  not yet used, a wall only another browser read past, and an account's window not seen to close are `unclear`.
- **An error is not yet `failed`.** Where your reply is an error and its own word says the act was made or may have
  been (`acted`, a press that then met a rate limit, a command that ended at its limit after it pressed, a script
  that ran, boxes partly written, a result the engine withheld, a session that could not be saved after the act),
  the row is `unclear`. It is `failed` where the engine says the command was not begun, and where the error says
  nothing either way: a `failed` row says the command failed, not that nothing was done.
- **An act in an account's own window** (`identityPage`, `identityTab`, the other account commands, and a page
  command you send with `identityId`) is recorded at the page it happened on, as the engine's reply names it, and
  never at the page your session has open; where the reply names no page the row has no site. Its row is named by
  the command and the act, as `identityPage.click` or `identityTab.claim`, whichever way you sent it. A change to
  the vault is no act on a page: its row carries the page your session had open at the time. A transfer completed
  after a person's yes (`brokerTransferComplete`) has no site: the engine's reply does not name where it went in.
- **What a row never holds:** anything typed. No password, card number, code or token; no value of a fill; no key
  pressed; no query or fragment of an address; no text read from a page beyond a control's name. A name or a path
  part that repeats something typed in the session, or is shaped like a number or a token someone could use, is
  written `#` or `*`.
- **How long:** 365 days unless the person chose otherwise (`engine.history.keepDays`); older files are deleted, and
  the record says that they were. A person can turn history off (`engine.history.enabled`); a session that is running
  when that happens writes one last row that says so. On a hosted run none is kept.
- **Where:** one file for each run of a session, in the `history` folder of the engine's saved data, readable only by
  the person's own account. `apc history` lists, shows, exports and checks it.
- **It shows if a record was edited.** Each row carries the hash of the row before it, and each file names the last
  file written before it. A changed, removed or reordered row is reported, and so is a removed file or a row put
  after a session's close. **This has limits:** someone with full access to the machine can rewrite the whole record,
  cut its newest rows, or add rows at the end of a file whose session never closed, and that will not show. The file
  that says what was removed by age is such a file: what it says was removed, and when, is listed with the record so
  that a removal nobody expected can be seen. It is a record of actions, not proof against the person who holds the
  machine.
- If a row could not be saved (a full disk), the action still happens, your reply carries
  `history: { gap: true, missed, since }` until rows can be saved again, and the next row that can be saved says how
  many were lost. Tell your person when you see it.
