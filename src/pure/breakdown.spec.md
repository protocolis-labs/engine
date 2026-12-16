# BREAKDOWN36 pure kit

`src/pure/breakdown.mjs`. JSON in, JSON out. No I/O, clock, state, page reading or model. The stage runner
(`src/apc-breakdown.mjs`) is the only caller; it is imported only when the switch applies to the stage.

## What it is for
At an agent stage the agent may send the steps a task still needs as one command, `{"op":"plan","pieces":[…]}`. The
runner sends the pieces' commands as ONE batch through the client's own batch loop, each exactly as the agent wrote
it, once. This kit validates the plan's shape and what it may hold, grades each piece from the reply its own command
got, and renders the text the agent reads.

Three things it never does:
- decide what may run after a page change: that stays the client's rule (`client-core.mjs` `placedByWords`, the
  landing check and the stop after `ok:false`);
- change a command's words or choose a control: a piece that misses stops the plan and is the agent's to repair
  (review 1, 10 Nov 2026: a typed-pick repair was built and removed; it substituted labels the agent had not asked
  for, and its re-send lost the client's landing state);
- accept, refuse or check a finish, or read a declared check.

## Switch (read by the drive CLI; the one copy of this table is there)
`APC_AGENT_BREAKDOWN`: `stepper`, `on`, `stepper-click`, `standard`; anything else is off.

| value | acts at | paragraph |
|---|---|---|
| off | nowhere | — |
| `stepper`, `on` (two names of one arm) | an Adaptive hand-back | `PLAN_NOTE` |
| `stepper-click` | an Adaptive hand-back | `PLAN_NOTE_CLICK`: the same words with an example made of click pieces |
| `standard` | a Standard start | `PLAN_NOTE` |

`stepper-click` differs from `stepper` in that one example line and nothing else (`planNote(mode)`). It exists so a
judged cell can say whether the second wording's higher count of passed finishes in the pre-flight is more right answers.

Never a lean stage, never the fresh-page stage at Auto's document stop.

SHORTGATE (branch `lane/breakdown36-shortgate-2026-11-11`, a landing option): no value applies to a stage whose task
is short, declared by the caller (`--complexity short`) or, undeclared, judged single by the chooser's task shape (the
stage's `shape`, `src/apc-drive-cli.mjs`). A short task then runs the no-breakdown path byte for byte. The cost: a
short task that needs several steps does not get a plan.

## The plan
`validatePlan(command)` returns `{ok:true, pieces, over, droppedChecks}` or `{ok:false, why}`.

- `pieces`: 1 to `BREAKDOWN_LIMITS.pieces` (6) entries `{goal, do, check?}`; `over` counts the pieces past the limit,
  which are never run and are said so.
- `goal`: the agent's words, cut to 80 characters; may be empty.
- `do`: one command object with a non-empty `op`. Lenient where it cannot change what runs: a piece that carries its
  command's keys instead of `do` is read as that command; a `do` list becomes one piece a command, in order, under the
  same goal; unknown keys of the plan and of a piece are ignored.
- What may be in a plan is a closed list (`PLAN_OPS`; review 2, N2): the acts on the page `clickPhrase`, `check`,
  `hover`, `fill`, `search`, `refine`, `scroll`, `dismiss`, `submit`, `press`, and the reads `describe`, `read`, `find`,
  `extract`, `scan`, `waitFor`. Any other op refuses the plan (`excludedCommand`, refusal `do_op`), and so does a
  listed op carrying a replay stamp (`replay`, `run`, `record`, `complete`, `slots`, `lookFirst`, `replayCapable`).
  So nothing in a plan can finish, verify, navigate by address or history, run a stored procedure or flow, work
  another identity's page, move files or data, or end the session. A finish is attributed by the agent loop, which
  sees the plan as one command; a verify changes how a later finish is answered; a sub-goal must never travel as a
  navigate task.
- A `then` beside a piece's command may only be a view (`viewThen`: `describe`, `read`, `extract`, `scan`, `find`, as a
  word, as `{op: …}`, or as the view-keyed forms `{find|query|extract|describe|read|scan: …}`). Anything else names a
  further act and refuses the plan (`then_not_view`). The runner checks again after the client's own expansion: a
  piece must still be exactly one command, and that command must not be excluded.
- `check`: optional, one entry of the proposed condition list. Only its closed keys are kept (`kind` one of
  `CHECK_KINDS`, `name`, `want`, `unit`); a status, a seen value or offered options the agent wrote beside them are
  dropped. It is bounded at the source (review 2, N4): `want` is a string of 1 to 80 characters, a finite number, a
  boolean, a list of 1 to 4 such strings, or `{min, max}` of finite numbers or strings up to 40 characters; `name` is
  at most 40 characters; a `unit` past 8 is left off. Anything else is not an entry: it is left out and counted in
  `droppedChecks`.
- Refusals are whole and happen before any act: `pieces_missing`, `piece_shape`, `do_op`, `then_not_view`; the runner
  adds `plan_alone` (a plan shares its call with another command), `do_invalid` (a `do` the command table refuses) and
  `plan_budget` (more than `BREAKDOWN_LIMITS.plans` = 4 plans in a stage). `REFUSAL_WORDS` holds the closed sentence
  for each. A plan refused whole sent nothing, has not acted, and does not use the budget.

`planConditions(pieces)` is the plan's checks as one list, in order, an entry of the same kind, name and want stated
once, closed keys only. `conditionIndex(pieces, piece)` is a piece's place in it, or -1.

## The grade
`gradePiece({commands, replies})` → `{status, why?}` over a piece's command and its aligned reply (`null`: not run).

| status | when | why |
|---|---|---|
| `not_run` | the command did not run | `not_run` |
| `failed` | the reply is not `ok:true` | the reply's `code` when it is a closed token; else `several_match` (it lists `candidates`), `not_found` (it lists `available` or `nearest`), `not_held` (a refine with an unheld criterion), `not_ok` |
| `failed` | a `refine` answered ok but left a criterion with a `reason`, or with status `failed` or `ambiguous` | `not_held` |
| `failed` | a `find` answered ok with `found: false` or `matches: 0` | `found_nothing` |
| `done` | the command ran and its own receipt held (a `find`: with at least one hit, or no count stated) | — |

The runner adds `late` for a piece after the first one that did not hold whose command the client still ran (a read
after a failure; an act after a refine that answered ok but did not hold). A late piece is never done.

## The text and the record
`planText({pieces, results, over, conditions, pageNow})` is what the agent reads:
- a head line: all pieces ran and answered ok (done, unchecked: nothing here checks the task); or how many are done,
  unchecked, which piece did not hold and why, and, when the client still ran something after it, that those pieces
  are marked below (it makes no claim about which of them were acts; review 2, N3);
- each piece: `done, unchecked`, `NOT done (why)`, `ran after the stop, on the page as it was (…)` or `not run`, with
  the unchanged text of its command when it ran (the batch's own `[n] ` prefix removed);
- the declared checks, each as `dN kind name = want: open (unread)` (`conditionLine`);
- the page now (the look taken after the pieces);
- after a stop, one sentence: a piece marked NOT done may still have taken effect, read the page before repeating it.
The word `held` never appears, and no line says more than that a command answered ok.

`commandRecord(command)` and `checkRecord(check)` bound what the run record keeps of the agent's own command and check:
at most 8 keys, strings cut to 120 characters, other values as cut JSON.

`commandWitness(command)` is what the runner's `acts()` hands a finish check for a piece that held: the command with
its object arguments kept as objects (a refine's filters stay readable), bounded to 8 keys an object, 8 entries a
list, 3 levels, strings cut to 120 characters. `acts()` returns `{do, landed, effect?}` per piece and no page address,
whose parameters can carry secrets (review 2, N1).

`effectOf(reply)` is the kind of effect the engine's own receipt reported for a command, as one token of
`EFFECT_KINDS` (`new_document`, `target_state`, `region_state`, `new_node`, `differs`, `unchanged`, `no_effect`,
`nothing`, `unreadable`, `none`), or undefined when the reply carried none or said anything else. It reads
`effect.why` for `new_document`, then `effect.reading`, `effectDetails.reading`, and a string `effect`. A done click
whose effect is `nothing` changed nothing the receipt could read: the finish check decides what that may witness
(join review F4). The same token is kept on the piece in the run record.

`PLAN_NOTE` and `PLAN_NOTE_CLICK` are the paragraphs added to the stage's opening text. Each is pinned by hash in
`tests/breakdown36-kit.test.mjs`: the bytes are what the pre-flight measured (arms W1 and S1).

## Tests
`tests/breakdown36-kit.test.mjs` (this kit), `tests/breakdown36-stage.test.mjs` (the runner against a client that keeps
the two batch rules), `tests/breakdown36-cli.test.mjs` (off is the base CLI byte for byte, with the scheduling probe;
each value reaches only its stage; a plan carried, a plan stopped by a failing piece, and a refused plan, each through
the real agent loop). The same sequences against the real client and owner on a live page: the lane folder's
`probe/e2e.mjs`.

## Small writer plan

`WRITER_PLAN_PROMPT` is the measured V2 1,062-character prompt (SHA256
`3e2d32d8078a2dd4903163bda2a08ccf0ae89af8e767b7349fddd121fe050481`).
`writerPlanRequest(messages, note)` appends the first user message after removing the trailing plan note.

`readWriterPlan` parses the first-to-last brace span once. It requires at least two exact `{goal, do}` pieces;
every original command, including those beyond the runner's cap, must use one of the seven writer operations
and its closed keys. Click phrases matching the engine's `COMMIT` filter are refused. The same operation and key
checks apply to expanded and prepared commands. The returned command is unchanged; refusals use closed tokens.
Review 2: the plan object is exactly `{op, pieces}` (else `plan_shape`). Every value the writer gives is a non-empty
string of at most 200 characters, except refine's `filters`, a flat object of at most 8 entries (empty allowed beside a sort) whose names are such
strings and whose values are such strings, finite numbers or booleans (else `value_shape`); so a phrase is always a
string and always meets the commit words. A click phrase ending in an ellipsis (`…` or `...`) is refused
(`cut_phrase`): the engine reads it as the start of a longer name, whose commit words may lie in the part cut off.
The commit check reads the writer's words, not the control that is pressed: it is an interim limit for watched
benchmark cells on public read-only tasks, not the landing limit (planner's ruling on review 2, P2-A).
BREAKDOWN RECORD 0104 (16 Nov 2026): a reply the reader refused is recorded by its kind in fixed tokens only:
`writer.replyShape` (`WRITER_REPLY_SHAPES`: prose, json_cut, fenced_cut, empty, refusal, two_values, other),
`writer.replyChars`, and `writer.cut: "tokens"` when the reply used the whole 500-token allowance. A reply past the
writer's time limit is never read (`why: "timeout"`), so it has no shape. No reply words are in the record; the first
200 characters go only to a `breakdown-reply` row of the drive's local journal file (`APC_GEARBOX_FILE`), when it is set.
BREAKDOWN PARSE 0104 (16 Nov 2026): the brace span is read first and everything it accepts is accepted as before.
A reply it refuses as `not_json` or `not_plan` is read once more for exactly one JSON value, with these recoveries
only (`WRITER_RECOVERIES`, fixed order): `bom`, one closed leading `<think>` block (`think`), one Markdown fence
(`fence`), prose before or after that holds no bracket or brace (`prose`), an array of one where the plan object is
expected (`array_of_one`), a two-key wrapper of a reasoning key holding text and an answer key holding the plan or
its exact JSON text (`reasoning_wrapper`), curly double quotes as the JSON's string quotes (`smart_quotes`), a comma
after a value before a closer (`trailing_comma`). The second reading is used only if the whole plan is then
accepted; otherwise the reply gets the first reading's refusal, unchanged. No retry call. An accepted plan returns
`recovered` (names from the list; for a reply the brace span already accepted, what surrounded the span), and the
writer's receipt keeps it as `writer.recovered` on a valid plan only. A `do` that is an array of one stays
`piece_shape`.

`writerPlanSkip` checks a prior drive ask, the three answer-likely facts, the compact handback's model receipt,
and the remaining wall. CLICKCAP36 (12 Nov 2026): right after the prior-ask check, a record whose `reason` is
`repeat_click_same_address` skips with that word. The drive handed back because the same click landed a third time on
one full address; that hand-back goes to the agent, and no lower gear plans the stage's first turn. `writerPlanFields` retains closed tokens, booleans, nonnegative safe-integer measurements
and the bounded kept-piece count. It includes input and output tokens and big-model calls.
The compact receipt must have a nonempty model other than `none`; the aggregate writer counter is not evidence.
Under `stepper-gears` at an Adaptive hand-back ONE case is lifted from that receipt test (ENGAGE, 11 Nov 2026): a
receipt whose `reason` is `compact_steps_exhausted` (gear 2 used both compact steps; the writer had just answered),
which left 4 of 18 long-task stages unplanned in DIR1. A configured writer is then asked; the 3 s bound and the
fail-closed reader are the protection. Every other `none` still skips (a writer that threw or answered an error, a
stage-start receipt), and so does a hand-off with no receipt at all (`blocked`): DIR3 planned those and lost
accepted finishes on them, and the task's shape is not on a receipt-less record. The effort recommendation is not
read here (it stays output-only, `tests/agenteffort36.test.mjs`).
A Standard start still requires the writer's warm exchange to have answered.
The attempt mark belongs to the drive: a second stage records `asked:false, why:already_asked`.

The bounded I/O caller waits for at most 3 seconds or the remaining wall, whichever is shorter, and never reads
a late answer, including when the timer is starved. This bounds the wait only: request cancellation is not
implemented because the fix round's provider-source-pin stop condition applies. A valid plan becomes one tool
reply with zero agent usage and no served model. The runner's plan budget and acted mark are unchanged. Its first
plan row gains `by:writer`; the decorated receipt has mode `stepper-writer`. Input/output tokens stay in the writer
object, without changing `stats`, and `bigModelCalls` is the stage's loop turns minus its valid writer turn (if any).

### The role guard, and what it does not hold (known residue)
A writer's plan is sent only as the exact batch the writer wrote: the first batch after the writer's turn must equal
its plan, or it is refused with nothing sent and the record says `plan_unguarded` (fail closed). Each `clickPhrase` of
that batch carries the engine-only `pressRoles: "navigation"`; at the press the commit guard reads the control's role
from the browser and lets only `link`, `tab` and `menuitem` through. Known and accepted for now, on record:
- a real link that commits by GET (a one-click unsubscribe or confirm URL), or a link whose `onclick` submits;
- a submit button the page's author gave a `link`, `tab` or `menuitem` role;
- a committing menu entry whose words are not among the commit words (the role passes, and the words pass).
The guard limits what a small model's plan can press to the classes a person navigates with; it does not read intent.

## Shadow decisions

`shadowDecision({mode, op, why, goal, remainingMs, hasChooser, stageRows, planAsked})` permits only a
`stepper-shadow` stopped `clickPhrase` with `not_found` or `several_match`, a nonempty goal, positive time,
a configured typed chooser, fewer than two stage rows and no prior question for the plan. It returns a closed
skip reason when ineligible. `stageRows` is the row count or the rows themselves; missing or invalid counts fail closed.

`shadowTaskWords(task, goal)` builds the run's task, a newline, `The step to do now: ` and the already bounded goal;
these same words feed `elementsOf`, `rankElements` and `typeSafeActionQuestions`, with no `state.step` key.
Each asked row has `form: "task_step"`; the question carries no history, phrases or page lines, so this table is not what the drive's full question would answer.

`shadowAgentNext(commands, label, readOnly, normalize, {notFound, duplicate})` ignores reads until the first acting command, then returns only
`same_control`, `same_label`, `other_click`, `other_act`, `plan`, or `finish`. If there is no act it returns `look` for reads
and `none` otherwise. Equal nonempty labels under the fast chooser's `routeWords` mean `same_control` only for a `not_found`
stop, a chosen element not flagged duplicate, and a `clickPhrase` with no `pick`; all other equal labels mean `same_label`.
Missing ambiguity evidence cannot establish `same_control`. Without a normalizer a click cannot match.
`shadowChoiceFields` retains only known chooser ops and step classes, a finite confidence in
[0, 1], and a boolean comparison against a valid confidence bar. Unknown values become `INVALID` or `none`;
invalid confidence becomes zero and invalid bars never pass. Neither helper returns the goal, label, or page words.


## Goal pieces carried by gear 1 (`stepper-gears` only)

This value retains the guarded writer and adds exact `{goal}` pieces with no `do`. The goal is a nonempty string
of at most 80 characters. A goal-only piece has no other key, including no declared `check`. Agent plans are read
with `validatePlan(command, {mode: "stepper-gears"})`; writer plans pass the same mode to `readWriterPlan`. All
other values retain their former validation and writer rules. Every original writer piece, even beyond the six
kept pieces, is checked before a plan is accepted. Ordinary `do` pieces keep their existing rules and declared
checks. No reader evaluates a declared check mid-plan: checks remain open/unread.

`splitPlanRuns(pieces)` keeps consecutive `do` pieces in one stepper run and each goal-only piece in its own gear-1
run: `{carriedBy: "stepper" | "gear1", from, pieces}`. `from` is the zero-based original piece index. This function
splits validated pieces only and never creates, expands or sends an owner command. The I/O carry loop takes a
full current look, asks the configured chooser with `shadowTaskWords(task, goal)` in all ranking/question task
arguments, and may send one document-bound command only for an accepted read/navigation action. A click also
carries the private navigation-role key. The command's own reply is graded, then a fresh look precedes any further
piece. Consecutive goal pieces need no big-model turn between them. A failed piece stops the plan.

`PLAN_NOTE_GEARS` is the unchanged `PLAN_NOTE` plus one goal-only sentence. `WRITER_PLAN_PROMPT_GEARS` is the
measured G4 text (1,534 characters; SHA256 `5c19da7216ec2924c8bff3d7b707a13d808b8dfe61291b329a1e495b86a13ddd`).
Every writer click is a goal-only piece; its allowed `do` operations are search, refine, scroll, find, extract and
read. Under this value a writer's clickPhrase is never sent. A piece written `{goal, do:{op:"clickPhrase",phrase}}`
whose click passes every writer check (closed keys, value shape, commit words, cut phrase) is read as that goal
ALONE (ENGAGE, 11 Nov 2026: 3 of 8 real plans in direction cell DIR1 were refused whole for one worded click); the
phrase is dropped and `writer.clickGoals` counts such pieces among the six the cap keeps. Only the reader's copy may
be sent: a writer plan that reaches the send holding a clickPhrase is refused whole (`plan_unguarded`). The
commit-word list is exact English forms; a variant it misses is converted too, safe because the phrase is dropped. A click failing a check refuses the plan with that
check's reason, and a `do` that only BECOMES a clickPhrase after expansion/preparation is still `op_not_listed`;
agent-authored plans may still word their own clicks. The G4 prompt also excludes goals for search fields, results
already shown, sorts/filters and reads. All other reader checks stand. Only `planNote("stepper-gears")` and
`writerPlanRequest(messages, note, {mode: "stepper-gears"})` select the gear text. Old prompts remain unchanged.
The earlier round-1 gear prompt and writer-click expectations are superseded; their frozen tests remain untouched.

`GEAR_BACK_TOKENS` closes the carry-loop reasons: `chooser_below_bar`, `chooser_invalid`, `chooser_disagree`, `target_ambiguous`, `step_class`,
`no_command`, `not_ok`, `document_changed`, `commit_guard_refused`, `dialog`, `wall`, `routing_revoked`,
`no_chooser`, `pieces_done`, `binding_unavailable`, `choice_budget` and `repeat_click_same_address`. `choice_budget` names the six-per-plan/twelve-per-stage choice bound (confirmed by main, 11 Nov 2026,10:15Z).
`repeat_click_same_address` (CLICKCAP36, 12 Nov 2026): an Auto record that ended so carries `cappedClick: {click, at}`,
the drive's own key of that click's commands and the full address it landed on. The stage passes it to gear 1, which
refuses a pick whose `commandOf` command has that key while the current look's address is that address, before any
scan or send. F3 (Sol, 12 Nov 2026): when the capped click was an ambiguity retry (ENUM29; its key carries `pick`, which
gear 1's pick never does), the record also names the control APC listed for that pick, `target: {label, type, href?}`:
the candidate's own label (not the request's words, which may be a subset of it; they stay in the key) and its address
when APC listed one. On the capped address gear 1 compares its actual target with it before any send. With both
addresses known (gear 1's scan-bound ref, or its listed link for a phrase press, and the target's), the same address is
the same target whatever the words, and a phrase press of the target's own name is handed back as well, because APC
chooses among same-named controls. Otherwise the same name (`routeWords`), a name that cannot be told apart (one
holds every word of the other, or begins with it, as a partial or clipped name does) or a target with no name is handed
back; an address APC cut at 200 characters counts as unknown. The pick's index is never taken as the control's
identity. (80e7e4440: the target first held the request's words.) A cap without a pick names no target: APC pressed
the one control the request's words matched, and the drive knows only those words. Gear 1 then takes them as the
capped control's name, with no address, under the same rule: a pick whose name holds them ("Continue shopping" after
"Continue") is handed back; an unrelated name is carried. Other picks, and that click on another address, are carried as before. The refusal holds for the whole
stage (unlike the drive's count it does not start again after other acts); the piece goes back to gear 3, which may
still send the click itself.
`gearBackToken(value)` rejects unknown reasons as `not_ok`; `{reply:true}` additionally retains a reply's own
code only when already a lowercase closed token of at most 40 characters. Unknown free text never becomes a reason.

`gearsPlanText` is the gear value's ledger. It keeps ordinary stepper lines and adds a successful chooser piece as
`done by APC's chooser: <command>, unchecked`; a failed piece says `NOT done (reason)`. Its shown chooser command
has `documentIdentity` and `pressRoles` removed. These private constraints remain in the sent command and never
become agent-authored words. The goal appears in the ledger the big model reads, but never goes to the owner.
`page now` is supplied by the I/O loop's latest actual look. Declared checks are shown as declarations, never as
held page facts. Record fields are distinct from this text: gear-1 record rows use closed tokens/numbers rather
than goal text, command arguments, page words, or document identity.

## Standard starts under `stepper-gears`

The same gear value applies at a Standard start, never a lean run or the fresh-page stage. No existing switch
value changes. A private stage configuration is built with `selectedMode: "fast"`; it never replaces the drive's
configuration or its chooser label. Off/error/thrown configuration leaves both optional routes absent.

Before the opening/navigation batch, the Standard helper opens the chooser's route once and starts the
compact writer's single fixed `WARM_PROMPT` ask with `{maxTokens:8,purpose:"compact_handback"}`. On an UNDECLARED
task the chooser's one exchange is the task-shape question (`state: {task, url}`, nothing else). The breakdown then
runs only on a settled NO at confidence 0.9 or more (`standardTaskShape`: `multi`; the same certainty as `single`). A settled yes at 0.9 or more
closes it (`gears.agent.shortGate: "chooser_single"`), and so does any other real answer, a yes or a no below 0.9
(`"chooser_unsure"`). No usable answer (an error, a slow or malformed reply) leaves it open: that is a
failed route, not a judgement. Measured, 11 Nov 2026, production chooser, three asks a task
(`probe/out-shape-probe2.json`): the 20 short tasks open on 0 of 60 asks, the 10 long tasks on 10 of 30 (at a bar
of 0.5 it was 6 of 60 and 27 of 30). The first
form (closed on `single` only) let 32 of 40 short tasks through on the worker. That question carries the task and the start address to the chooser's route, so it
is asked only where its answer is used: a declared medium or long task keeps the chooser's existing `warm()`, which
carries nothing of the task, and a declared short task sends no warm-up at all. It does not await
either there. The stage settles those promises only after the opening batch, bounded by min(3000ms, remaining wall) from stage arrival.
Only settled, answered routes are used; late results after settlement cannot promote a failed record.
The writer's eligibility fact is its warm-up answering with nonempty text, rather than a fabricated hand-back
model fact. All other writer limits and command/role guards remain in force.

The stage adds `start:"standard"` and `warm:{chooser,writer}` with `answered|failed|none` values. A missing effective
chooser adds `gear1.unavailable:"no_chooser"`; this is availability metadata, not a fictional ask/back count.
The writer's normal `no_writer` reason records its absent or failed route. An actual goal attempt on that missing
chooser still records its own `no_chooser` back in the usual per-piece/stage counters.

Standard sends the same owner document identity on every carried command. Production enforcement outside Auto
requires the separately owned capability-session merge; this adapter does not claim that owner proof or modify
that file. The scripted Standard tests prove transport and carry behavior, while the merge and actual owner
qualification remain the main seat's release boundary.


## Cross-check and kept spine (`stepper-gears`, round 1c)

A goal is carried only when two simultaneous questions over the same ranked elements/actions agree on the op and
target (or FIND text) and both meet the action bar. Q1 uses `shadowTaskWords(task, goal)`, Q2 the goal alone. Their
confidences are separate, agreement is explicit, and each pair counts once against choice bounds while chooser-call
accounting counts two calls. `chooser_disagree` is the closed return reason for different choices. A CLICK that is
not a uniquely named link with an href must resolve one exact scan ref of role link/tab/menuitem, else
`target_ambiguous`; the existing press-time guard remains final. Scans, retries and binding belong to the I/O layer.

When a stopped run retains the pieces after its stop, `gearsPlanText({..., spinePiece:k})` replaces the usual final
caution with `spineNote(k)`, before its Back-to-gear-3 line. `SPINE_NOTE` pins the template; only a positive safe
integer may substitute for `{piece}`, and invalid input gives no sentence. The instruction asks the big model to
fix only the numbered piece: one successful acting command lets APC carry the retained tail in the same call.
Without a kept tail the old caution is retained. The note does not create an owner command or change a grade.
The stage owns dropping on replan/finish/several acts/expiry, three-resume limits, wall/routing checks, and the
measured repair reply. These decisions do not broaden the pure writer's operation list or its closed keys.

Exact-target scan reads `refs` as `{ref,role,name,states,href?}`; the optional address is the runtime's AX URL,
not a string parsed from display prose. Name comparison uses routeWords and only link/tab/menuitem qualify.
Duplicate names across any listed kinds, non-link entries, or a role-refused unique words click resolve by one
scan. Known hrefs prefer the matching address. A cut/truncated or nonunique result returns target_ambiguous.
Target ACT retains the original full-LOOK identity; an absent scan identity is not fabricated, and a present
conflict refuses. The target ref's own document scope and the owner's dispatch binding remain in force.
The role-refusal recovery is bounded to one scan and one target retry.

A retained spine stores private validated pieces and their original numbers. Resumption is not a new model plan:
plans/pieces/declared-check counts are not charged twice. Successful gear3 repair is recorded separately as a fixed
piece with its original number and held:true; the original failed attempt remains visible. At most three resumes
are allowed per stage. A third read-only/failed-repair model turn expires the spine; a third-turn successful repair
may resume. Model turns are counted only on actual big-model requests, not the initial writer turn.
Before a goal-bearing tail resumes, the remaining stage/plan choice budget and wall/routing status are checked.
A declared-only tail needs no additional gear1 choice budget. Missing aligned tool texts refuse before any resume
command is sent (`spine_text_unavailable`), since continuation must be visible in that same tool reply.

Outside a negotiated owned Auto session, both describe/read commands of every carrier LOOK request
`documentIdentity:"current"`. The owner integration supplies its current document in `driveDocument`; the carrier
then applies the existing complete/consistent-identity checks. Missing or navigation-pending documents remain
binding_unavailable, with no chooser ACT. Auto LOOK request bytes are unchanged. DOCREAD36/DOCBIND36 are owned
by the main integration branch and remain absent from this adapter branch's protected capability-session source.

Standard warm settlement is capped at three seconds from stage arrival, even if the route's first exchange has a
longer bound. The helper and its CLI call both apply min(3000ms, remaining wall); a still-pending route freezes as
failed for the stage, and late replies cannot promote it or delay the big-model fallback beyond that wait.

## `stepper-gears-answer` (src/pure/breakdown-answer.mjs)

`APC_AGENT_BREAKDOWN=stepper-gears-answer` runs exactly as `stepper-gears` and adds one thing: when a carried plan
ends, gear 2 (the compact writer) is asked for the answer before gear 3 is called. `stepper-gears` itself, and every
other value, never load the answer module and are unchanged.

When: `answerWhen` returns `all_done` (every piece done, none late or not run) or `declined_last` (only the last
piece did not hold; it is a goal-only piece gear 1 declined with `chooser_below_bar`, `step_class` or
`chooser_disagree`, sending nothing, and both of round 1c's typed choices, the goal in the task words and the goal
alone, were `FIND` or `DONE`). Anything else is `piece_failed` or `not_all_run`. A plan the stage resumes after gear
3's one repair is considered at its stop (`not_all_run`, nothing asked) and again only at the end of its resumed tail,
where the repair counts as the plan's last act if the tail has none; one row per plan, and a plan is asked at most once.
After the closed guards the caller's `mayAnswer()` hook is consulted (always true on this base); false records
`not_allowed` and asks nothing.
`answerGuard` then refuses (closed tokens) a revoked route, a spent wall, no saved drive state or one without
`want` and `phrases` (`want_unknown`), a task that wants several values (`want_many`, the drive's own `want` test),
a plan whose last acting piece did not report `new_document` or `region_state` (`not_landed`), and a page with a
dialog or a password field (`dialog`, `sign_in`).

The page is the drive's hand-back page: the fast LOOK's describe facts plus a same-page read of 16,000, cut by
`compactHandbackPage` at the compact cap (`ANSWER_LOOK`). A plan whose last run ends in an act sends `ANSWER_LOOK`
in place of its trailing describe; after a gear-1 piece the held LOOK is completed by one document-bound read;
otherwise one `ANSWER_LOOK` is sent. The question is `writerQuestion` purpose `compact_handback` with no candidate
and no menu; the reply is read by `readWriter` (the verbatim test). An answered line is vetoed when it is the
task's own words or longer than the owner's finish reads. One ask per plan, bounded at 3 s and the stage wall.

The line becomes one synthetic `finish` turn (`text: [line]`) the agent loop runs through its unchanged finish
path. A finish that does not end the run puts `ANSWER_NOTE` (closed words) before gear 3's next turn. Record:
`breakdown.answer = {asks, plans: [{asked, why, when, writer, finish, bigModelAfter, ms}]}`, `mode:
'stepper-gears-answer'`, and `writer.bigModelCalls` excludes the synthetic turn.

## The one gate, and who plans (CONVERGE36 with PLANUP36, 12 Nov 2026)

**The gate.** "Is this task complex?" is asked in one place, `taskComplex` / `complexSource` in this kit. Three answers:

- never complex (known short, declared medium): the base, at any length;
- KNOWN complex (declared long or multi-step, the chooser's confident multi): reasoning at the long level from the first
  call; the big model writes the plan; the plan's open pieces stay visible to it;
- PROVEN complex (unknown shape under auto, nine of the big model's own turns with no accepted finish): the reasoning
  floor only.

Known before the first call is `knownTaskShape({complexity, handbackShape, handbackMulti, standardShape})`. First match
wins: the caller's declared complexity (`short` and `medium`: never; `long`: known complex); the chooser's confident
`single` (never); the chooser's confident `multi` (a Standard start's answer at `STANDARD_MULTI_BAR`, or
`taskShapeMulti: true` on an Adaptive hand-back's receipt, which is written only under reasoning mode auto). Nothing
else is a source: the task's own words never open the gate. The drive computes it ONCE, under reasoning mode auto, and
hands the same fact to the agent's reasoning router and to the plan stage. The stage asks the gate once, when it is
made, with that fact alone.

Proof is the reasoning router's own fact (`provenAt` in its receipt), only for a task with nothing known: more than
`agentRampTable.floorAfterCalls[0]` of the big model's own turns COMPLETED (its 9th) with no finish accepted. The loop
counts the big model's own turns that happened and qualified: not gear 2's plan turn, not an engine turn, not a batch
held by a busy page (`page_busy`), not a call refused whole, and never the call being made. Proof and each floor rise
are committed at the first call after the qualifying turn, so the raised level is first sent on the 10th call (and,
after a qualifying 17th, on the 18th), and a run with only eight qualifying turns records no proof. A proven run gets
the reasoning floor and nothing else: the same reader, the same plan path and the same messages as the base. The plan
stage is never told.

The call limit is the base's, always: no rule here extends it. Under a fixed reasoning level or `legacy` nothing is known
and nothing is proved. A never-complex task keeps the reasoning router's v1 self exactly (its own difficulty raise
included) and its v1 receipt. While the gate is closed the run sends and records what the base does, byte for byte: gear
2 plans first, its refused or early-stopped plan changes nothing, and a plan the model sends by itself is read as before
(`validatePlan`). The effort receipt is `agent-effort-v1` whenever no level was set or moved by these rules, on every
route.

**Behind the gate's KNOWN half** the big model is the stage's planner from its first call, which it makes anyway: the
stage's paragraph in the opening message is `PLAN_NOTE_UP`, and gear 2 is not asked. Where gear 2 would have written a
valid plan this is one big-model call more and one gear-2 call fewer.

Every plan it sends is read by `readWriterPlan` before anything runs: the closed ops and keys, the value
shapes, the commit words, 2 to 6 pieces, exactly `{op, pieces}`; a worded click becomes a goal alone and its phrase is
dropped, never sent. The stage validates and runs the reader's copy exactly as it runs gear 2's, under the writer's own
send guard. A refused plan sends nothing, does not use the plan budget, and is told why in closed words
(`PLAN_UP_REFUSAL_WORDS`, `planUpRefusal`).

**The click cap wins.** At a hand-back made by the click cap (`clickCapped`, the same test of the drive's record as
`writerPlanSkip`'s) the gate's behaviours stay off altogether: neither gear 2 nor the big model is asked for a plan, and
gear 1 refuses the capped click in any plan.

**The ask.** `PLAN_NOTE_UP` is one first line (`PLAN_UP_HEAD`) and then the writer's own format,
`WRITER_PLAN_PROMPT_GEARS` without its first line, byte for byte (`PLAN_UP_FORM`).

**The record.** `up: {why, plans, refused}` on the stage's record, only on a stage where the gate is open: `why` is what
opened it (`declared` or `chooser`), `plans` the big model's plans the reader accepted, `refused` the reader's reasons. A detail row of such a
plan has `up: true`.

## The plan stays to the finish, as information (PLANUP36 part 1, 12 Nov 2026)

The plan in force, whoever wrote it, is kept by the stage to its end (`keptPlan`), apart from the kept tail (the spine),
which is only what the stage may still carry by itself. It is information for the big model, nothing more: no finish is
refused or sent back for it, no call and no message is added, and nothing of it exists on a short task (no stage) or
while no plan is in force (a refused plan is none; a new accepted plan replaces the old one).

**Open.** A piece leaves the open list only by the run's own record:
- the stage graded it done: a lower gear carried it, or the model's one tested repair settled it (`keptMark(…, 'done')`);
- the model's own command, the SAME command as the piece's (key order and a view beside it aside), held under the
  stage's own grade (`keptWitness`);
- the model answered the stopped piece, while the tail waited for it, with acts of its own (one or several) that all
  held under the stage's grade, whether or not the stage could then carry the tail. A goal the chooser saw unreached is
  settled only by the reach test.
No page, address or condition is read to decide it, and no finish-check module is used. A goal piece has no command, so
only the first and the third close it. A piece that only looks or moves the view (`describe`, `read`, `find`,
`extract`, `scan`, `waitFor`, `scroll`, `hover`) is never listed.

**The line.** Behind the gate's known half only (above). While act pieces are open and no tail waits, the reply to each batch the model sends itself ends with
`keptLine`: fixed words, and each open piece by its number and the name the ledger already printed for it (the plan
writer's own words; never page text). While the tail waits the ledger's own words stand and no line is added. No line on
the reply to a finish the owner answered ok and found.

**The record.** `kept: {by, pieces, open: [numbers], shown}` on the stage's record, only on a stage where the line was
shown at least once. `stage.kept()` gives the plan in force as plain data (`{by, pieces, open: [{n, name}]}`, or null)
for whoever acts on it later.
