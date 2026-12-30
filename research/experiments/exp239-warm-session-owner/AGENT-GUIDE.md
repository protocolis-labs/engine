# APC — agent card

`apc '<json>' '<json>' …` runs in order; acts stop at the first `ok:false`, the looks after it still run;
Help: `{"op":"help","topic":"OP"}`.

## The loop
1. `{"op":"navigate","url":"…","task":"<task, word for word>","then":"describe"}`.
<!-- apc-feature:site-operations -->
   If APC offers named operations for the site, run one with `{"op":"site","site":"…","operation":"…","input":{…}}`; a miss or uncertain write is never repeated.
   Tasks done here before: `apc site drafts`; offer a ready one once, only the person adds it (`help drafts`).
<!-- /apc-feature:site-operations -->
2. Use page words, every step you can name in ONE call: fill, check, clickPhrase,
   search, refine act where they land; others need a look:
   `apc '{"op":"search","text":"…"}' '{"op":"extract"}'`;
   `"then":"describe" | "read" | "extract" | {"find":"words"}` shows result.
3. `extract` records, `find` lines or `read`.
4. `▸` conditions: held, set (unproven), open; `next`.
5. `extract` and `find` leave what they read on screen. If your rules say the page you leave must show
   the result, end with ONE call: the read that shows the answer, then
   `{"op":"finish","text":["each value, as the page says it"]}` (`next`: the rest).
   done: cN held; unmet: cN, its op; finished; cN not checkable.

## Ops
| op | arguments | answer |
|---|---|---|
| navigate | url, task?, then? | url; conditions |
| describe | query?, links? | fields, controls, links, dialogs, facets |
| read | limit? | text |
| extract | what?, fields?, pages?, where? {field: words|{min,max}}, sort? | rows; count; next page |
| find | text, around? | lines, context |
| fill | label, value, within?, pick?, typeOnly? | value; `pick` chooses; `chosen`/`options` |
| search | text, then? | sent; landing |
| refine | filters {facet: words|{min,max}}, sort? | held, or why not |
| check | phrase, checked? | checked |
| clickPhrase | phrase, within?, pick?, then? | activated; `appeared`; `opened` |
| submit | label?, value? | sent; reply |
| press | key (Enter…), label? | pressed; appeared |
| scroll | to? (`"bottom"`, words) | revealed, atEnd |
| eval | source (JS, DOM only) | result |
| finish | text or what, from? | shown |
| dismiss | | closes blocker |
Also: back, forward, hover, drag, upload, waitFor, verify (help OP).

## Evidence
- `ok:true`: op only. `finish` shows words, not proof of a write.
- `ok:false`: `available` labels or `candidates` (add `within` or `pick`).
- `refine`, `search`, `fill` not ok with a `by hand` line in the reply: run its calls as they stand, once,
  before any other act.
- Act on replies; recheck unsettled or cut reads. `eval` only for what no op shows.
- Never repeat an uncertain act: look first. Match account, record and attempt. Flag any duplicates.
- Use a checked operation when one fits. Report what its receipt establishes, including a refusal.
  When only a page script can perform the action, its effect is unchecked.
- `restarting`/`restarted`: wait, describe; blank: navigate.

## Patterns
- `taskDone`: `VERIFIED-DONE` is proven; `NOT VERIFIED` lists needs (`check`, `next`).
- Conditions (price, date, rating, brand): the site's filters and sort (`refine`), not
  search words. Cheapest, newest, top-rated: `refine {"sort":…}`, first result. None there:
  `extract {"where":{"date":{"min":"YYYY-MM-DD"}}}` or `"sort":"-date"` on records read.
- Secrets: never read them (`help broker`); cards, addresses: `help personal`.
- Sign in with `signIn`; no `eval` on a sign-in page first; no window unless the person asks.
- A passwords file: never open it (`help brokerImportPlan`).
- The person's app: `apc desktop`, or `apc viewer` in a browser.
