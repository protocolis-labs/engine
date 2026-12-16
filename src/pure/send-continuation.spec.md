# send-continuation: replay past a send the agent did itself

APC never performs a send in a replay (submit, Enter, a send/cart/checkout/book/pay/register word, a non-GET form, an
observed or unobservable write, an accepted dialog, a consent dismissal); it hands the step back with its bound
command. Until 17 Oct 2026 the procedure also ended there (§15); the owner's word of that day overrides §15 for sends
only. A **send** is a `consequential` barrier whose step is `bound` (carries its command) on one of the `acts` the agent
repeats and `confirmed` confirms. A secret, an `agent` barrier (pick, window, layer), a barrier with no command and
one on another op (a read, navigate, scroll or hover the page wrote during) stay terminal.

`sendContinuation(input)`: JSON in and out; unknown op `{ error: 'unknown_op' }`, malformed `{ error: 'bad_input' }`.
`bounds` → `{ barriers: 8, versions: [5, 6], acts }`. `act`: the barrier step's command op, or `null`.

## records `{ kind, bound, act, ordinal }` → `{ continues }`
The recording goes past this barrier (`ordinal` counts the recipe's barriers, this one included) exactly for a send
below the 8th. The caller keeps the steps after a send only when they fit: a tail past a bound, or one that cannot be
stored, ends the recording at the last send that fits (at worst its first barrier, as before).

## offers `{ kind, bound, act, k, steps }` → `{ continues }`
Exactly for a send with a step after it (`k < steps`).

## shape `{ version, steps, barriers: [{ k, kind, bound, act }] }` → `{ ok: true }` or `{ ok: false, why }`
A version other than 5 or 6: `version`; a barrier past the last step, out of order or repeated: `indices`. Version 5:
one barrier at most, as the last step (`barrier_position`). Version 6: 8 at most (`barrier_bound`); each before the
last step a send (`barrier_position`). The caller derives each barrier from the stored safety fields first.

## version `{ steps, barriers: [k] }` → `{ version }`
6 only when a barrier sits before the last step, else 5 (the same procedure keeps its id).

## resume `{ k, steps, handed, agent, page }` → `{ ok: true, from: k + 1, lookFirst: true }` or `{ ok: false, saw, final, fix }`
`handed`: the handed-back op. `agent`: `null` until the agent acts after the hand-back, then its first act
`{ stage: 'acting' | 'done', op, same, later, acted, ok, confirmed, opened, blocked, recovered }` (outcome fields when
done): `same` its digest equals the handed-back command's; `acted` true, false or `unknown`; `confirmed` its receipt;
`opened` a window; `blocked` a wall; `recovered` its reply names a recovered page; `later` the op of any act after it.
`page`: `{ kernelEpoch, documentGeneration, navigationPending?, writes? }` at the hand-back, `before` the act and
`after` its reply (each may be `null`), and `now`; an absent part is not compared. Only `no_step` is not `final`.
1. `k = steps`: `no_continuation`. 2. `agent` null: `no_step`. 3. Not `same`: `different_act`.
4. `before` null, or `writes` at the hand-back and none before (`null`: unobservable): `page_unknown`; another
document or browser before: `page_replaced`; another `writes` count: `page_wrote`.
5. `acting`, `after` null or `acted` unknown: `outcome_unknown`; `acted` false: `not_acted`; not ok or not confirmed:
`unconfirmed`; `opened`: `window`; `blocked`: `wall`; `recovered`, or another epoch after than before: `page_replaced`;
`later`: `later_act`. 6. Another epoch now, or another document unless `after.navigationPending`: `page_replaced`.
7. Accepted: k+1 after a fresh look; the owner takes a new write baseline, after the send.

## confirmed `{ act, receipt }` → `{ confirmed }`
`receipt`: booleans `ok, sent, activated, pressed, layerGone, filled, searched, held`; `checked`, `wanted` true, false or
null. Never without `ok`. submit: sent; press: pressed; clickPhrase: activated; dismiss, dismissConsent: layerGone;
fill: filled; check: a state, the wanted one if any; search: searched; refine: held; navigate, back, forward: ok.

## Not this rule's job
Performing anything; navigation (it releases the continuation); broker, download, upload, identity and challenge
episodes (discarded); the task verdict (`taskVerified` stays false; the send is among `agentSteps`).
