# Fast choice (UF24)

The questions a fast chooser is asked and how its answers are read. Pure; golden vectors in
`tests/vectors/fast-choice.vectors.json`.

`validDecision({decision, elements, ops})` → `{op, target, text}` or `{op: 'INVALID', why}`:
- `op` (any case) must be offered; otherwise `why` lists the offered ops;
- CLICK with no target (null, '' or 'words'): click by the page text's words — `text` trimmed; words that match the
  commit phrases (fast-surface) are INVALID;
- SEARCH with no target (null, '' or 'site') runs APC's search op;
- any other CLICK, FILL, SEARCH, SELECT, CHECK needs an integer target (a digit string counts) in range whose element
  takes the op; otherwise `why` lists up to 20 elements that do;
- FILL, SEARCH, FIND: `text` trimmed (a list is joined by spaces); missing text is allowed (a writer supplies it);
- DONE: `text` = `answerWords(text)`.

`answerWords(value)`: a string or list → its non-empty trimmed strings other than "null", at most 6, or null.
`firstJson(text)`: the first `{…}` without nested objects that parses as a JSON object, or null.

Chat chooser: `chatQuestion({task, state, elements, ops, history, retryNote})` is one user message — a retry line when
`retryNote`, the task, `pageBlock` (the last 10 steps, page title and URL, headings, dialogs, facts, found lines, page
text), one `describeLine` per element, the offered ops with their help, the rules, and the JSON reply form.
`readChatAnswer({text, elements, ops})` → `validDecision(firstJson(text))` with confidence 1, or INVALID with 0.

TypeSafe (System One): `typeSafeQuestions({task, state, elements, ops, history})` → `{state: {task, page, elements,
recent_actions}, questions}`: `operation` = a Choice over the offered ops; per targeted op `<op>_target` = a Choice over
the elements that take it, plus `site` for SEARCH and `words` for CLICK. `readTypeSafeAnswer({answers, questions,
elements, ops})`: the operation's choice and confidence must be valid; a targeted op takes its target's choice
(`site`/`words` kept, a missing one -1) and confidence = min(operation, target); then `validDecision`.

Picking (fast-phrases): `typeSafeQuestions` also takes `phrases` and `lines`; with FILL, SEARCH, FIND or CLICK offered and
phrases given it adds `text_choice` (a Choice over the phrases), with DONE offered and lines given `answer_choice` (a Choice over
the lines); `readTypeSafeAnswer` returns `textPick` and `answerPick` (`{text, confidence}` or null) beside the decision.
`chatQuestion` lists the task's phrases (when given) after the task.

`candidateLine(c)`: `kind "label" (context) <region> → /path` (the parts it has). `typeSafePick`/`readTypeSafePick`: a
Choice over APC's candidates keyed by their own `i`; the pick is the choice as a number, with its confidence.
`pickQuestion`/`readPick`: several candidates matched a step; the answer must be a listed `i` (confidence 1) else null.
`writerQuestion({purpose: type|find|click|answer, …})`/`readWriter`: the words a step needs; `click` words that commit
are dropped; `answer` words go through `answerWords`.

Whole actions (UF24 actions, 24 Oct; the drive's TypeSafe question): `actionCandidates({elements, ops, phrases, dialog})`
lists at most 250 concrete steps, in this order: DISMISS (a dialog); SEARCH the site for each of the first 8 phrases;
for each of the first 6 fields and the first 6 phrases, TYPE without submitting, and (not the search landmark) TYPE and
press Enter; CLICK each clickable element; per phrase, FIND it and CLICK by its words; SELECT each option and
CHECK/UNCHECK each box; DONE; BLOCKED. `typeSafeActionQuestions` asks one Choice `action` over them (with the task and
the rules) and `answer_choice` over the page's lines. `actionKey({action, elements})` names the step an action runs
(`click:<label or words>`, `search:<words>`, `fill:<field>:<words>`, `find:<words>`, `select|check:<label>`, else the op;
lower case, one space; a FIND whose words are exactly the label of an element that offers CLICK keys as that click,
`click:<words>`). `readTypeSafeAction` sums the probabilities of the options that share a key, takes the key with
the most, runs its most probable option (a CLICK before a FIND of the same key), and reports that sum as the confidence (the drive acts at ≥ 0.8:
APC_FAST_ACTION_CONFIDENCE; measured on 28 first steps 11 right / 1 wrong / 16 handed over, factored questions at 0.5:
12 / 2–3 / 13–14). A DONE whose answer line is one of the task's phrases is no answer (the drive hands over without
finishing).

The confirm choice (ENUM29, 29 Oct): `typeSafeActionQuestions` also takes `confirmCandidates` (verify-candidates: the reads
the engine enumerated for the page's write acts, each `{form, args, source, label}`); when given, it adds one more Choice
of the same type, `confirm_choice`, over their labels keyed by index plus `none` (`CONFIRM_NONE`), asked in the same
call. `readConfirmPick({answers, questions, candidates})` → `{index, p, confidence, source, form, args, label}` (p: the
option's probability as answered, else the confidence; confidence clipped to [0, 1]) or null (no confirm choice asked,
`none`, nothing offered under that id). `readTypeSafeAction` takes `confirmCandidates` too and returns `confirmPick`
beside the decision only when a confirm choice was asked; without candidates its answer is exactly as before. The drive
binds the pick as the act's `confirm` through `confirmFromPick` (verify-candidates) against the chosen act's own
candidates and the mode's pick bar. The candidates it offers are enumerated from the page as this very question shows it
(verify-candidates `chooserListing`: the page block's headings and fact lines, the elements; a live region or a dialog's
label only when the block carries it), so a label quotes no word the chooser's own state does not show. `typeSafeActionQuestions` also takes `actions` (BUNDLE31 fix round 2): the action
candidates as `actionCandidates` rendered them, when the caller judged something against the very lines the question emits (the
drive admits a history candidate only for a control whose own line is among them); absent, they are rendered inside as before.

Fix round 2: the listing uses the exact `typeSafePage` fields and `actionCandidates` strings; context omitted by a
CHECK/SELECT/FILL criterion cannot enter a candidate unless the page block carries its words. No action-label bytes
change. The owner caps each enumerated read at 4,000 ms (named reads keep their timeout); the drive caps their total
waiting at 12,000 ms, giving a final pick only the unused remainder. Timed-out address reads suppress the same
document/control until positive new document identity. These fallbacks log `address_suppressed` or
`enumerated_budget_exhausted` in the journal; an unattached pick changes no command, act record or returned drive
trace. Ordinary LOOK currently carries no `since`, so suppression remains conservative until another enumerated
receipt (or a transport-provided model identity) positively identifies a new document.
