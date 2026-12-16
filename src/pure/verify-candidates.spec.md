# Verification candidates (ENUM29)

The candidate reads the engine enumerates for a write act, for a chooser that answers typed choice questions over
enumerated candidates and cannot compose text (Fast and Ultrafast mode). Pure; golden vectors in
`tests/vectors/verify-candidates.vectors.json`. Fix rounds 1 and 2 (30 Oct 2026) are folded in below.

A candidate is `{form, args, source, label}`: `form` ∈ shows | gone | change; `args` a predicate the confirm contract
accepts (`{shows}`, `{gone}`, `{change: true | words, around?}`; words 1–200 characters once flattened, longer ones cut
at a word; `around` 0–50 beside `change`); `source` ∈ learned | shape | state | region | address | count | heading; `label`
closed vocabulary (`<source words>: <form words>`) plus only words the listing shows (the target's label, a region's
name, a count, a heading).

An anchor (the words of a `change`) is one the change wait can find on the right line: it never ends in the listing's
clip mark (`…`: a label, context, heading or fact cut to the chooser's bound, which no shown line holds) and carries at
least one token of three or more letters or digits (a lone `x`, an `Ad` or an arrow would select the first line that
happens to hold it, or none). A candidate whose words fail this is not emitted.

`verificationCandidates({model, target, op, learned, suppressAddress})` → at most 8, in this order, deduped by `candidateKey` (form and
args, words case-folded; the first occurrence keeps its source):
1. the learned candidates passed in, each through `learnedCandidate` (a reader's `{form, args}` or a bare predicate with
   `source` learned | shape; one the contract would refuse, or whose change words are no anchor, is dropped) — and
   offered only when every word of its predicate is in the current listing (`listedWords`). In a chooser listing this is
   the exact sent page plus the criteria rendered for this target and operation, never the target's raw context/value;
   a learned read whose words the listing does not show is not offered at all (its words stay with the reader that holds
   them; a change of the whole page names no words and always may). The leading candidates;
2. the control's own state: a disclosure (`target.disclosure`) → `{change: <its label>}` (lines change around its words);
   a checkbox, radio, switch, toggle, tab, option or field names nothing (the derived read covers it);
3. the region holding it: the target's listed `context` (not a link's path), the first dialog's label when the target is
   in a dialog, the first live region the model lists (`alerts`) — at most two, each `{change: <name>}`;
4. the address: `{change: true}` when the act turns a page — a link-like control (a link, a control with an address, an
   activation of type link), a control the surface marks as a pager by its own flag (`pager`; the describe model carries
   none on its rows today), a submit, or SEARCH on a field whose listing explicitly says `type: text | search`. No address
   for date, number, other or absent field types. `suppressAddress: true` omits this source. Never for a fill, check or select, and never by a
   label's words alone: a numeric label (a rating, a quantity, a filter's bound) or a "Next" on a box is no page turn;
5. a count near it: a fact whose value carries a digit, anchored on its value when that is one token the wait can anchor
   (`1,204`, `$12.99`), else on the fact's KEY line (`Certification`, `User Score`: a value joined from several controls
   is no shown line). True one-token values and headings with a digit (one line by nature) take places before facts
   anchored on their keys — at most two, `{change: <the line>}`; only anchorable lines count towards the two;
6. a heading near it: the listed headings without a digit that are anchors — at most two, `{change: <heading>}`.
Every source passes the word check, not only learned reads. Label vocabulary is fixed; every interpolated label word
and every predicate word must be in the sent listing. CHECK/SELECT/FILL criteria omit context, so their context-based
region reads require the context's words in the sent page block. This does not change any action-label bytes.

An op outside the write operations (CLICK, FILL, SEARCH, SELECT, CHECK; clickPhrase, check, fill, submit, press, drag)
yields the learned candidates only. The describe model carries no geometry: "near" is the page's listing, in its order.

`pageVerificationCandidates({model, elements, learned, max, addressSuppressed})` → the union over every listed element that takes a write
operation (each op it takes), in the elements' order, deduped, at most `max` (24, never above 256): the set one
`confirm_choice` offers beside the action choice, before the action is known. Learned reads are checked against the
listing of all the sent action criteria. `addressSuppressed` is an array of control keys; their address candidates are omitted.
`verificationControlKey(target)` returns stable JSON of kind, label, context, field, option, href and type (flattened);
it excludes rank/index and mutable values; href uses the ambiguity receipt's 200-character bound. The drive owns the document identity and suppression lifetime.

`chooserListing({state, elements, ops, phrases})` → the page as the chooser's own question shows it. It uses the same
`typeSafePage` and `actionCandidates` renderers as fast-choice: page URL/title/headings/facts/found/text and the exact
rendered action criteria, including their option cap and omission rules. `chooserWords` stores the page tokens and
per-act criteria tokens. A candidate for a target/op may use the page tokens plus only its matching act criteria;
raw model labels, contexts and values do not expand the set. A live region or dialog label remains a candidate source
only when the page block carries it. A clipped tail, ninth heading, or label excluded by the action cap stays private.

`listedWords({model, elements, op})` → the set of current listing tokens (case-folded). For `chooserListing` output,
these come exclusively from `chooserWords`; `op: null` reads all sent criteria for the page union, while a named op
reads matching target criteria. Raw listing callers retain the model/element listing semantics.

`confirmPickError(pick)` → null for `{index: 0–255, p: 0–1, confidence: 0–1, source: <closed list>}`, else the reason.

`confirmFromPick({pick, candidates, bar})` → `{confirm, why}`: the act's `confirm` parameter — the picked predicate's
args plus `pick: {index, p, confidence, source}` — when the pick's confidence clears `bar` and its form and args are one
of the act's own candidates; the pick's `source` is the act's own candidate's (the union may have labelled the same read
from another control; that wording stays with the chooser's label); else `confirm: null` with `why` none | below_bar |
not_for_target.

The history source (BUNDLE31, 1 Nov 2026; fix round 2; fix round 3 below): `historyCandidate({source: "history", form, control, op, type?, group?, key?})`
→ a candidate by the read's FORM (`shows`, `gone`, `change-about-target`, `change`) and the control's listed name, never its words
(`args` = the control's exact identity: the name, `op` ∈ clickPhrase | check | fill, the listed type and group, the control key
digest); `candidateKey` = `["history", form, op, key, name]`. `historyAdmitted({markers, actions, elements})` → the items a chooser's
question admits: for each marker the ONE element whose own action line for that op the question emits (`actions` as
`actionCandidates` rendered them: a CLICK line for a click, a CHECK line on a box of the marker's type, a FILL line on a text field of
the marker's type — rendered for six fields and only with the task's phrases — or a SELECT line of a select field; a row folded from
several controls admits nothing); the item is named as that line names the control and carries the element's index. The
enumerations take history items only when admitted for the act's own element (by index) and op; a target with no index (a click by
words, a control resolved after an ambiguity) takes none. `confirmFromPick` on a history pick → `{confirm: null, why: null,
history: true}` (the act goes with nothing named; the engine binds the remembered read itself) only when the pick names the
candidate's own op, control and key; another → `not_for_target`. `history` is never a pick source.

Fix round 7 — history capacity is its own: a history item never takes an ordinary read's place. The act's set keeps its 8 and the union
its 24; history rides past them, at most 1 per act and 8 in the union, so an ordinary read keeps its place and its index, and a chooser
that never picks history dispatches what it would have. A marker offers a candidate only with `binds: true` (reader 1's own
before-the-act test said the read could bind on this view); without it the marker stands and nothing is offered.

Fix round 3 — the rule: a history item is admitted by DIGEST EQUALITY of the prospective key (`actProspectiveKey` in act-record: op,
the listed label, group, type, a check's polarity — one function, both sides), never by a name. `historyAdmitted` recomputes each
emitted line's digest from its element's own structured identity (`source`, carried by `elementsOf({identity: true})`; a CHECK line's
polarity is the opposite of the box's listed state; an option's identity is its field's, so a select field's option lines share one
digest) and admits a marker for the lines of ONE listed control whose digest equals the marker's `key` (the rows share one `source`);
a marker without a key, a line on a row without `source`, a folded row, or lines of one digest on two listed controls admit nothing.
The enumerations take a history item only for a target that recomputes its digest for the act's op (an option of the admitted field
is that field's act); a target without `source` takes none.
