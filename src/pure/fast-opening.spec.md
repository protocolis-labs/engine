# Fast opening (UF24, rung 1)

A task that states its first move in words needs no model for it. Pure; golden vectors in
`tests/vectors/fast-opening.vectors.json`.

`openingStep({task, state, elements})` reads the task's FIRST action verb (search / searches / searched / searching, look
up, look for, type, enter, open, click, go to, select, choose, sort, filter, scroll, hover, browse, visit, navigate, locate,
identify, drag, fill, find, read, report, press, check — the first one in the text decides):
- search or look up/for, and a quoted phrase (`"…"`, `“…”`, `‘…’`, `'…'` not inside a word) in the same sentence (to the
  next `.`/`!`/`?` followed by a capital) → `{op: 'SEARCH', target: null, text}`;
- type or enter, and a quoted phrase in that sentence → `{op: 'FILL', target, text}` into the search-landmark field, else
  the first fillable field (none: null);
- otherwise null. Also null when the page already holds the phrase: a field's value equals it, or a query parameter of the
  page's address does (case and spaces folded).

`apc drive` uses it at step 0 only, after navigating with the task; its step is verified by APC like any other.
Measured 24 Oct on 28 dev start pages: applies to 8, right on 8 (TypeSafe was right on 7 of them; the rule makes them
certain and costs no call).
