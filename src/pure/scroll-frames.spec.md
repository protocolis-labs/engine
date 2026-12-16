# scroll-frames: a scroll toward words the page's own document does not hold

Pure module (`src/pure/scroll-frames.mjs`): no I/O, no globals, no clock. One interface, `scrollFrames(input)`, takes
plain JSON and answers plain JSON. The golden vectors in `tests/vectors/scroll-frames.vectors.json` are the contract:
any implementation (JS today, Rust compiled to WebAssembly later) must give each case's `output` for its `input`.

## Why (17 Oct 2026, devf-virtual-grid-01, FRAMEPROBE)

A docs page's live demo runs in a sandboxed frame ("Fixed output": three lists, Rows, Columns and Grid). The agent
asked `scroll {to:"Row 12"}` and then `scroll {to:"Row 10"}`: the page's own document holds neither, so the scroll
turned the scroller under the view's middle — the page's code editor — twice, said `found:false`, and nothing said the
words were in a frame. `help frames` answered the options list. Seven of the run's nineteen turns went to finding a
way to turn the list inside the frame (Browser Use clicked into it). `scroll {frame}` already turned a named frame
(FRAMEREACH); the reply never led there.

## Ops

- `choose {frames}` → `{use: 'frame', index, frame, unread?}`, `{use: 'refuse', frames}` or `{use: 'main'}`.
  The caller looked at the page's own document first and found no text saying the words (the whole document: a look
  cut by its time is not asked here). `frames` are the shown frames (at most 16, in the order scroll {frame} counts
  them: at least 40 × 20, top to bottom), each `{index, name, holds}`: its place among them, its name (its title,
  else its name, else its label) and whether a shown text in it says the words. Exactly one holds them: `frame` — it
  is turned, and the reply names it by `frame`. Two or more: `refuse` — nothing is turned (an advertisement, a second
  demo is never chosen silently) and `frames` lists them (the first eight). None (or no frames): `main` — the page's
  own scrolling search goes on as before (a list that draws its rows only as they come into view must keep working).
  A frame may say `read: false` (review round, 17 Oct 2026): it is shown and keeps its place and its name among the
  frames — scroll {frame} counts and names it so — but it was not looked into (set aside as silent, or its look ran
  out of its time before it saw the words), so it may hold the words too. A `frame` answer then says how many such
  frames there were (`unread`: the frames not read that do not hold the words; absent when none). Before, a frame
  set aside was left out of the frames, so a frame said by its index (two of one name) named another frame than
  scroll {frame} resolves, and a look cut by its time counted as one that does not hold the words.
- `hint {frames}` → `{line}` or `{}`. A scroll of the page's own document that did not do its work (the words not
  brought into view; nothing moved) while a shown frame holds scrollers of its own says so in one line. `frames` as
  above, each with `scrollers`: at most 8, each `{name?, first?, page?}` — its aria label or the heading above it,
  its first words, or `page: true` for the frame's own document. The first two frames that hold scrollers are said,
  each as `frame <label> scrolls <scroller> · … — scroll {frame:<label>}`; the first four scrollers of each, `+N`
  for the rest. A scroller is `"<name>" (<first>…)`, `"<name or first>"` when one is missing (or both say the same),
  `a list` when neither, `its page` for the frame's document. Names are cut at 32 characters, first words at 24; the
  line at 400. Nothing when no shown frame holds a scroller.

A frame's label — the word scroll {frame}, read {frame} and find {frame} take — is its name, squashed to one line,
when no other shown frame has that name (case aside) and it is at most 60 characters; else its index (a number).

Errors: `{error: 'bad_op'}` for an unknown op or an input that is not an object; `{error: 'bad_input'}` for frames
that are not a list of at most 16 objects with a distinct whole `index`, a text `name` (≤ 200), a boolean `holds` if
any, a boolean `read` if any, and `scrollers` (if any) a list of at most 8 objects whose `name`/`first` are text or
null and `page` a boolean.
