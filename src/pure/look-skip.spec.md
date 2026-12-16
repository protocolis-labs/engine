# READCOST34 pure look policy

All exports take and return JSON without I/O, clock access, mutation or page-word classification. Invalid input returns exactly `{error:"invalid_input"}`. Unknown top-level keys and unsupported op/command pairs are invalid. Receipts and models retain their existing open fields.

## Exact look table

The deeply frozen JSON `tables.look` is executable. A cell is the operation crossed with the first applicable fact below. Coverage independently classifies every input, checks each output, requires every cell, removes every cell's witnesses, and mutates each cell's output to prove table use.

Fact precedence: `refused` means error or ok not true, except WAIT met:false without error; `page_changed` means the receipt page/model URL differs from a known previous URL; `layer_changed` means nonempty appeared/opened/dialog/dialogs/newPage/navigated/navigation/pageChanged/loaded or a nonempty unknown effect, positive navigation in confirm/change/observed, or a differing known document since/generation/kernelEpoch. Effect strings or type/kind values none/unchanged/filled/checked/selected alone are harmless. Empty effect objects and empty arrays are absent; a dialog object, including an empty one, is conservatively a layer signal. WAIT's boolean met selects wait_false/wait_true. A field's `same_document` requires ok:true and reply.page.url exactly equal to previous.url (or previous.model.url), plus a shared matching document since/generation and no contradictory identity. Equal URLs alone never prove document continuity. Everything else is ordinary. No string prose inside an effect is parsed.

| Cell | Op | Reply fact | look | reason |
|---|---|---|---|---|
| `FIND/refused` | FIND | refused | full | refused |
| `FIND/page_changed` | FIND | page_changed | full | page_changed |
| `FIND/layer_changed` | FIND | layer_changed | full | layer_changed |
| `FIND/ordinary` | FIND | ordinary | none | find_read_only |
| `WAIT/refused` | WAIT | refused | full | refused |
| `WAIT/page_changed` | WAIT | page_changed | full | page_changed |
| `WAIT/layer_changed` | WAIT | layer_changed | full | layer_changed |
| `WAIT/wait_false` | WAIT | wait_false | none | wait_unchanged |
| `WAIT/wait_true` | WAIT | wait_true | full | wait_met |
| `WAIT/ordinary` | WAIT | ordinary | full | wait_unknown |
| `FILL/refused` | FILL | refused | full | refused |
| `FILL/page_changed` | FILL | page_changed | full | page_changed |
| `FILL/layer_changed` | FILL | layer_changed | full | layer_changed |
| `FILL/same_document` | FILL | same_document | read | same_document_field |
| `FILL/ordinary` | FILL | ordinary | full | field_unproven |
| `CHECK/refused` | CHECK | refused | full | refused |
| `CHECK/page_changed` | CHECK | page_changed | full | page_changed |
| `CHECK/layer_changed` | CHECK | layer_changed | full | layer_changed |
| `CHECK/same_document` | CHECK | same_document | read | same_document_field |
| `CHECK/ordinary` | CHECK | ordinary | full | field_unproven |
| `SELECT/refused` | SELECT | refused | full | refused |
| `SELECT/page_changed` | SELECT | page_changed | full | page_changed |
| `SELECT/layer_changed` | SELECT | layer_changed | full | layer_changed |
| `SELECT/same_document` | SELECT | same_document | read | same_document_field |
| `SELECT/ordinary` | SELECT | ordinary | full | field_unproven |
| `CLICK/refused` | CLICK | refused | full | refused |
| `CLICK/page_changed` | CLICK | page_changed | full | page_changed |
| `CLICK/layer_changed` | CLICK | layer_changed | full | layer_changed |
| `CLICK/ordinary` | CLICK | ordinary | full | unsafe_operation |
| `SEARCH/refused` | SEARCH | refused | full | refused |
| `SEARCH/page_changed` | SEARCH | page_changed | full | page_changed |
| `SEARCH/layer_changed` | SEARCH | layer_changed | full | layer_changed |
| `SEARCH/ordinary` | SEARCH | ordinary | full | unsafe_operation |
| `DISMISS/refused` | DISMISS | refused | full | refused |
| `DISMISS/page_changed` | DISMISS | page_changed | full | page_changed |
| `DISMISS/layer_changed` | DISMISS | layer_changed | full | layer_changed |
| `DISMISS/ordinary` | DISMISS | ordinary | full | unsafe_operation |
| `PRESS/refused` | PRESS | refused | full | refused |
| `PRESS/page_changed` | PRESS | page_changed | full | page_changed |
| `PRESS/layer_changed` | PRESS | layer_changed | full | layer_changed |
| `PRESS/ordinary` | PRESS | ordinary | full | unsafe_operation |

## Planning and patching

`planLook({op,commands,previous})` chooses the eligible minimum before the existing batched send. Multiple commands always require full. Single FIND/WAIT use the successful unchanged receipt hypothesis; fields additionally require a unique patchable field and a known URL. This is a prediction, never evidence: the drive must validate actual receipts through lookAfter and lookChanged, and run a counted full fallback. If that full batch crosses document identities, one additional counted full LOOK is allowed; another disagreement hands back to the agent with document_changed. This preserves one owner invocation unless fallback is required.

`patchModel({model,command,reply})` clones the model. Successful fill/select set value; successful check sets checked. Receipt value/checked wins when present, otherwise the command supplies it. Field identity is exact label (or placeholder/name fallback) plus command.group when supplied; default/empty/null group are equivalent. More than one match or no match, unsupported command, refusal or missing/wrongly typed value returns patched:false. It never normalizes, truncates or guesses labels. Such a miss forces full.

`lookChanged({before,after})` takes stateOf-shaped states; after optionally includes command and reply. New reply layer/navigation evidence, changed known document identity, or changed nonempty dialogs yields layer_changed; known differing URLs yield page_changed. Missing new text or equal text yields unchanged. Otherwise only one changed entire field line may be ignored: exact old/new field value, or exact `label: value`, with a unique matching field in both models, identical line count and no second changed line. That yields field_words_only. All other text differences yield text_changed. Missing prior text with new text is changed. No substring replacement, regular expression or prose semantics is permitted.

## Accounting

`lookSummary(rows)` accepts look rows with chosen full/read/none, string reason, boolean fallback and nonnegative finite ms. It returns counts full/read/none, fallback count and msSaved. msSaved is explicitly a **nominal estimate**, not measured live latency: none saves 500ms, read saves 430ms, a fallback subtracts 500ms, and the total is clamped to zero. The design's approximate Mac full look is 500ms and read is 70ms; no live sidecars exist yet. Row ms is supplied by the caller; this pure module reads no clock.

`assessLook({plan,op,command,reply,previous,after,replies})` composes the pure checks. It returns `{model,fallback,fresh,reason}`. A reduced plan must agree with actual lookAfter, a read plan must patch successfully and contain a trailing successful read receipt with string text and scope or numeric lines, and every receipt must pass lookChanged. Failed or absent reads yield `read_unavailable`. `fresh` is true when the batch already contains a successful model plus trailing successful read; that full look may satisfy a required fallback without another invocation. A fallback with fresh evidence retains the fresh model. This accommodates complete supplied receipts without manufacturing owner calls. Invalid nested field arrays return invalid_input rather than throwing.

`fullLookAvailable({replies})` returns `{fresh:boolean}` plus reason document_changed for inconsistent identity evidence. Fresh requires a successful recognized `apc-surface-model*` describe before the trailing successful read, no intervening failed receipt, no layer reported by that read, and matching model/read page URLs when both are supplied. Every LOOK receipt and its model must agree on supplied since, generation and kernel epoch evidence; if any carries an owner driveDocument, all LOOK receipts must carry it. Legacy batches with no identity evidence retain their prior behavior. A mismatched full batch receives one corrective full LOOK, counted as another fallback; repeated disagreement stops before the chooser with agent/document_changed and resume:false. Other unavailable full fallbacks stop without another attempt. Malformed input returns invalid_input.

Known field identity/value/checked properties and command label/phrase/group/value/text/checked properties are type-checked. Null optional field properties remain absent facts; arrays or numbers where strings are expected are invalid_input. Unknown model/receipt properties retain their open contract.

## Auto freshness proof (compose M34b fix 3)

`fullLookAvailable({replies, requireIdentity:true})` requires exactly two command-aligned
LOOK receipts: a successful describe model and a successful read, with comparable matching
`since`, `generation`, or `documentGeneration` evidence. All available identity evidence
must agree; an owner `driveDocument` must contain both integer epoch and generation.
No identity, missing/refused receipts, or disagreement is not fresh. The default helper
contract remains available to legacy callers.

Auto passes `requireIdentity:true` and `lookOffset` (the number of act commands) to
`assessLook`, so an incidental act model cannot stand in for a missing describe. Full
LOOKs without proof require a fallback; reduced LOOKs must prove continuity with the
retained model. The drive counts one full retry of an unavailable full LOOK and returns
`agent`, `reason:look_unavailable`, `resume:false` if that retry fails. Continuation is
cleared before return. A reduced LOOK can first require a full LOOK; if that full batch
crosses documents, its single corrective full retry remains counted separately.

## Document continuity (GEARBOX34 compose-m34c fix 1)

`documentIdentityOf(value)` reads owner `driveDocument`, canonical
`documentIdentity`, model and confirmation evidence. It returns
`{kernelEpoch, documentGeneration, since}` with null for an unreported component,
or null for absent/conflicting evidence. Explicit null or malformed provenance
cannot fall back to another alias or a model's since. `documentSince` in a saved continuation
must agree with `documentIdentity.since`. Kernel epoch/generation are a pair;
since alone remains valid for older direct callers. A missing since can be carried
only within a positively matching owner epoch/generation, never to a new owner
document. The owner boundary compares since when the owner reports it.
Continuations require a valid `documentIdentity` with owner epoch/generation at
schema admission; every session gate checks the saved frame itself. Missing
identity never inherits the current document. The retained revocation handshake
excludes `driveState`; only caller-local memory and that caller's reply carry it,
never status, a journal row, or a status file.

`documentGate({current, items})` is the single pure consumer gate. An item is
`{documentIdentity, value}`; object payloads may also carry `documentIdentity`.
All nested explicit identities must match. The result contains retained `items`,
indices `dropped`, and `complete`. Unknown or malformed identity fails closed.
There is no absent-identity exemption, including an `independent:true` marker.
Bootstrap/navigation/LOOK produces evidence without consuming a prior document
frame and runs outside this evidence gate. Page-derived commands, choices,
candidates, answers, history and continuations always enter the gate.

The drive invokes the gate immediately before each chooser, ambiguity picker,
writer and transport dispatch. Derived scalar/array payloads use an enclosing
identity frame, so legacy operation/verification schemas remain unchanged.
Auto transport's receipt envelope binds the entire command batch; CLI copies it
onto each owner command. Fixed/legacy transport bytes remain unchanged.

LOOK receipts are individually tagged on arrival. Full LOOK availability and
reduced LOOK continuity use this same gate. Surface projection consumes only
current receipts and a current prior state; old found text, bundled markers,
read text and model cannot be re-labelled by a later corrective LOOK. Gate
failure at a required consumer clears continuation and returns
`agent/document_changed`. Shape/unavailable LOOK still uses the existing counted
bounded fallback and returns `look_unavailable` when proof remains unavailable.
A stale saved continuation is dropped before a fresh logical step; an entirely
fresh continuation may subsequently be saved. DONE requires a current model.

Vectors live in `tests/gearbox34-document-gate.test.mjs`; generated production
sequences and the three verbatim review reproductions live in
`tests/gearbox34-document-continuity-property.test.mjs`. No new pure module or
package registration is needed: this extends the already registered look-skip
module/spec, retaining the import-free JSON-only boundary.
