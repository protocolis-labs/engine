# frame-admission: the child frames a look may read

Pure module (`src/pure/frame-admission.mjs`): no DOM, driver, I/O, globals or clock. One interface, `admitFrames(input)`,
takes plain JSON and answers plain JSON. The golden vectors in `tests/vectors/frame-admission.vectors.json` are the
contract: any implementation (JS today, Rust compiled to WebAssembly later) must give each case's `output` for its
`input`.

## Where it is used

The runtime maps frame-owner elements once per parent document per look in its isolated world. It supplies those
facts, together with driver identity, address, detachment and the existing silent-frame state. The rule admits child
frames for describe, find, read, finish evidence, activation and explicit frame resolution. The main document is read
separately. A cap of six scopes means six child frames plus the main document; a list cap of sixteen means sixteen
child frames.

## Shapes

Input:

```json
{
 "main": { "origin": "https://example.test" },
 "purpose": "describe",
 "caps": { "scopes": 6, "list": 16 },
 "frames": [{
  "key": "frame-1",
  "url": "about:srcdoc",
  "parentKey": null,
  "detached": false,
  "silent": false,
  "owner": {
   "box": { "x": 0, "y": 0, "width": 520, "height": 320 },
   "shown": true,
   "srcdoc": true,
   "src": false,
   "sandbox": true,
   "hidden": false,
   "errorPage": false,
   "name": "",
   "title": "Fixed output"
  }
 }]
}
```

- `frames` is in document order. Keys are unique strings, supplied by the caller, never derived from a URL or name.
- `owner` is null when it has not been matched. `box` and `shown` may independently be null when not known.
- `shown` includes ancestor visibility. The runtime combines parent-document maps for nested frames; this rule does
  not query a parent, traverse `parentKey`, or infer visibility from an absent parent entry.
- `main.origin`, `parentKey`, `sandbox`, `name` and `title` are context, not admission restrictions. Same-origin and
  other-origin HTTP(S) frames follow the same rule. A sandbox does not exclude a shown srcdoc document.
- Caps are nonnegative safe integers. The listed purposes, string main origin, array of frames, unique string keys,
  string URLs, boolean flags when supplied, boolean-or-null visibility and box objects or null are required.
  A known box has all four numeric coordinates (`x`, `y`, `width`, `height`), each finite and within
  `[-9007199254740991, 9007199254740991]`; fractional pixels remain valid. Missing, null or string coordinates are
  invalid; only the whole box may be null. An owner must be null or an object with both `shown` and `box` present.
  Optional boolean flags may be absent, but supplied null, number or string flags are invalid. Invalid input
  answers `{ "error": "bad_input" }` deterministically before applying any admission rules.

Output:

```json
{ "read": ["frame-1"], "skipped": [], "unread": 0 }
```

`read` contains keys in reading order. `skipped` contains `{ key, why }` entries in input document order. Every input
frame appears exactly once in one of those arrays. `why` is one of `hidden`, `tiny`, `inFlight`, `errorPage`, `silent`,
`detached` or `capped`.

## Rules

Apply these checks in order; the first exclusion wins:

1. A detached frame is `detached`.
2. A frame already set aside by the caller is `silent`.
3. `owner.errorPage` or a `chrome-error://` / `chrome://error` address is `errorPage`.
4. An explicitly hidden owner or `shown: false` is `hidden`. So is an owner with `offPage: true` (optional flag: its box
   lies wholly outside the page's scrollable area, left of or above it; EDGEFRAMES F7).
5. A known box with width below 40 or height below 20 is `tiny`, except a one-line INPUT frame: a box at least 100 wide
   and at least 12 high whose own document holds a form control (STRIPECARD01431: a processor's card frame is one line
   of text, 520 by 17). The caller says so per frame, from the frame's document: `controls: true` (an input that is not
   hidden, a select, a textarea, an editable element, a textbox or a combobox). For a box of that one-line size:
   `controls: true` is not tiny and goes on to the checks below; `controls: false`, or no `controls` at all (a caller
   that cannot ask), is `tiny`, so a one-line strip of words (an ad line, a cookie bar) takes no slot of a look (D1);
   `controls: null` (asked, not known yet: the document is loading or did not answer in time) is `inFlight`, counted
   unread. `controls` is read for no other box. So `tiny` is: width below 40, or height below 12, or height below 20
   with width below 100, or height below 20 without a form control. The boundaries 40 by 20 (any contents) and 100 by
   12 (with a control) are admitted. This check also applies to addressed and unaddressed srcdoc frames.
6. An unmatched owner, unknown visibility or unknown box is `inFlight`: it cannot establish that the frame is shown.
7. A shown HTTP(S) or `about:srcdoc` frame is eligible. A shown frame whose URL is the empty string is also eligible
   when its owner has `srcdoc`. This preserves FRAMEREACH's sandboxed srcdoc demo, even when `src` is also present.
   EDGEFRAMES F3 (EF4): a shown `blob:` frame is eligible, and so is a shown `about:blank` frame whose owner has neither
   `src` nor `srcdoc` (a document the page wrote itself: a rich-text editor's, a dialog's). An `about:blank` frame whose
   owner has `src` is still bringing its address (rule 8), unless the caller says its document is already written
   (frame-level optional flag `written: true`, read from the frame's own document: an ancestor rewrote it).
8. Other addresses, including an empty URL whose owner has only `src`, are `inFlight`. An empty URL without an owner
   is also `inFlight`. An uncommitted navigation is not evidence that there is nothing to read.
9. Eligible addressed frames come first, in their input document order, then eligible unaddressed srcdoc frames in
   their input document order. This is FRAMEREACH's reading order. Repeated URLs and names keep their distinct keys.
10. `describe` and `activate` use `caps.scopes`; `find`, `read`, `finish` and `resolve` use `caps.list`. Admit the first
    cap entries in reading order; subsequent eligible entries are `capped`. Excluded frames do not spend the cap.
11. `unread` counts `inFlight`, `silent` and `capped`. The caller reports `cut: "frames"` / `framesUnread` when this is
    positive, so an incomplete look does not answer only that it found no match. Hidden, tiny, error and detached
    frames are excluded from visible document coverage and do not increase `unread`.
