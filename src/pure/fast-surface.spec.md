# Fast surface (UF24)

APC's compiled page as a fast chooser's numbered elements, and a chosen element back as APC commands. Pure; the golden
vectors in `tests/vectors/fast-surface.vectors.json` (`{cases: [{note, fn, input, output}]}`) are the contract.

`elementsOf({model, startUrl, identity?})` reads a describe model (schema `apc-surface-model.v2`) and returns elements
`{i, kind, label, ops, region, context, …, duplicate}`:
- a text field (`text search textarea number url date combobox searchbox textbox` or empty type, or `searchLandmark`):
  `FILL`, `SEARCH` (`search: true` when it is the search landmark); a checkbox, radio or switch: `CHECK` with `checked`;
  a field with `options`: one `SELECT` element per option, labelled `field → option`, `selected` when it is the value;
- an activation or a link: `CLICK` (links carry `href` and their path as `context`).
Never offered: disabled fields and activations; a field of type password, or whose label, placeholder, name or
autocomplete names a secret or payment datum (password, pin, cvv, card number, expiry, iban, ssn, …) or personal data
(email, phone, first/last/full name, birth…, username); an activation or link whose phrase matches the commit phrases
(buy, pay, purchase, check out, delete, remove, unsubscribe, send, submit, confirm, place … order, order now, book,
reserve, sign/log in·on·out, register, subscribe, donate, publish, post a …, agree, accept, apply now/for/online/today —
whole phrases, so "Sort order" or a bare "Apply" stay); a link whose site (`siteOf`) is not the starting URL's.
Labels are whitespace-collapsed and cut to 90 code points with "…"; contexts to 60. Order: region rank (dialog, main,
page/none, nav·header·aside, footer), document order within a rank; at most 150; then numbered from 0. `duplicate` marks
a label shared by another element of the same link-ness.

`siteOf(url)`: the host's last two labels, or three when the last is two letters and the one before at most three
(`co.uk`); `''` for a non-URL.

`operationsOf({elements, dialogs})`: CLICK, FILL, SELECT, CHECK when some element takes them; SEARCH always (no target
= APC's search op finds the box); DISMISS when a dialog is open; then FIND, DONE, BLOCKED.

`commandOf({element, op, text, pick})` → a list of APC commands run in one invocation, or `null`:
DISMISS `dismiss`; FIND `find {text}`; SEARCH with no element or the landmark `search {text}`, on another field
`fill {label, value}` + `press {key: Enter, label}`; CLICK with no element `clickPhrase {phrase: text}` unless the words
commit; CLICK `clickPhrase {phrase: label}`; FILL `fill {label, value}`; SELECT `fill {label: field, value: option}`; CHECK
`check {phrase, checked: !checked}`; `pick` (an integer) is added to the one command. Text missing where needed, or an op
the element does not take: `null`.

`stateOf({replies, previous})` folds one invocation's replies onto the previous page: a describe model sets `model url
title headings(≤ 8, ≤ 80) dialogs facts` (`key: value`, ≤ 16, key ≤ 40, value ≤ 160); a read (`text` with a numeric
`lines`) sets `text` (≤ 2500); a find (`action: find`, `hits: [{line, before, after}]`) sets `found` (each hit
`before / line / after`, ≤ 1500), and `found` never outlives its own step; an act's `page.url` sets `url`.

`actSummary({command, reply})`: `op {rest as JSON, ≤ 120}` then `→ ok (effect.why|reading), now on URL` or
`→ NOT DONE (error|code|reason|several match|refused)`. ENUM29: a receipt whose `confirm.source` is `enumerated` adds
` — confirmed by the enumerated read | not confirmed by the enumerated read | confirmation unknown by the enumerated
read | the enumerated read held; APC's own reading stands against it (<pick source>, p <p>, confidence <c>)`; the head
leaves `confirm.pick` out (the note says it), so the history the chooser reads back carries no pick.

`rankElements({elements, task, phrases, max})` (UF24 actions, 24 Oct): one element per (kind, label) with `count` (how
many shared it) and `duplicate` (count > 1); order: controls in the dialog region first, then the number of task words
(the task's and its phrases' words of 3+ letters, minus a small stop list) in the label and context, +2 when the label
contains one of the phrases, +1 for a field; then the elements' own order; at most `max` (60), renumbered from 0.
Measured on 28 first steps: Grok right 19 → 22 with it; TypeSafe 12–13 → 13.

BUNDLE31 fix round 3: with `identity: true` every element also carries `source: {label, group, type}` — the listed control's own
structured identity as the model lists it (a field's label, its group as a receipt would carry it — the listing's `default` is null —
and its type; an activation's or a link's phrase with group and type null), the same on an option row as on its field, so a caller can
compute the identity of the act it would emit from the fields the listing gave. Without the flag the rows are exactly as before.

UFREAD34 fix 4: `primaryRecordOf` retains the existing empty-owner admission
for a nonnested table. A table with more than one observed rowgroup cannot be
primary. A columnheader named Name, Title or Subject supplies additional owner
constraints from its adjacent data cells; it never supplies a predicate key.
Predicate keys require rowheaders or definition terms. Data-leading rows do
not supply predicate pairs, including values exposed by a rowspan.

These restrictions are monotone relative to dee05b3bb. The previous owner
constraints remain vetoes even when an untyped data row no longer supplies a
pair; those legacy constraints never supply positive ownership themselves.
New column owners only constrain the previous primary result, so a
matching owner cannot promote an unnamed nested table. Surviving primary keys
are a subset of the previous primary keys. The unchanged task/word guard
therefore cannot gain a stop for any task or resolved word.
