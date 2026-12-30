# APC CLI — Application Protocol Compiler

`apc` is the only public engine name and primary command. Historical `uwc-*`
schemas, storage paths, signed-capability domains, and `KVUWC001` packets remain
byte-compatible internal ABI so persisted state, broker packets, and frozen
research evidence continue to work. They are not a second engine.

## Find and open the app

The installed front door makes both graphical interfaces discoverable:

```text
apc desktop [--help]  Open the native desktop app when this install includes it
apc viewer            Open the local web interface at the URL it prints
apc help desktop      Explain the desktop command without opening anything
apc help viewer       Explain the viewer command without starting a server
```

`apc desktop` uses the same local vault and settings as the CLI. Its first successful launch creates a per-user Windows Start-menu shortcut, Linux Applications entry, or macOS `~/Applications/Protocolis.app`; `apc desktop --menu off` removes the entry. It uses the stable `apc desktop` command and never replaces a launcher it did not create. The entry is not created silently by `npm install`. If the app is absent or the machine has no graphical session, use `apc viewer`.

## Current warm-owner front door

For ordinary browser, account, and broker work in this Engine checkout, use the
warm owner directly:

```bash
apc --session work '{"op":"navigate","url":"https://example.org/","then":"describe"}'
apc --session work --json '{"op":"find","text":"Sign in"}'
apc status --session work --json
apc help broker
```

`apc '<JSON command>' ['<JSON>' …]` starts or reuses the selected warm owner
through its existing supervisor and client. `--session LABEL` accepts 1–48 ASCII
letters, digits, `.`, `_`, and `-`, except `.` and `..`; `APC_SESSION_LABEL`
supplies it when absent and the default label is `default`. Agents should use
distinct labels to preserve the intended account/session. `--json`, `--verbose`,
`--keep-going`, and `--timeout-ms` are client flags.

`apc status [--session LABEL] [--json]` is passive. It reports actual sessions,
vault binding, saved identities, and reviewer configuration without launching a
browser or unlocking a vault, and separates saved authentication state from
authentication verified now. `apc help [topic]` and a single JSON help command
also return reference without starting a browser. APC never selects an account
or task automatically and never returns broker values.

`apc doctor` remains a research-freeze verifier. `apc broker status` and
`apc login` remain legacy compatibility/reference surfaces; they do not replace
the warm-owner front door. The Linux/root and committed-login material below is
preserved as historical evidence and does not describe the current Mac browser
route.

### Action history

`apc history` reads the local record of actions without launching a browser:

```text
apc history [list] [--site SITE] [--agent NAME] [--session ID] [--since DATE] [--until DATE]
            [--result RESULT] [--writes] [--limit N] [--json]
apc history show SESSION [the same filters]
apc history export --to FILE.html|FILE.csv|FILE.jsonl [the same filters] [--force]
apc history check [--json]
```

It lists what was done: pages opened, clicks, fills, uploads, downloads, sign-ins, approvals and changed settings.
Looking, such as reading, searching or scrolling a page, is not listed. A row keeps the action, the name of the
control, the site and the path, and the name the calling program gives itself, if it gives one. That name says what the
program called itself; it is not proof. Passwords, card numbers, codes, tokens and typed
values are not stored. `list` is newest first; `show` tells one session's story. Exports are HTML, CSV or JSONL and
refuse an existing file unless `--force` is given. JSONL keeps the engine's own words, for other programs.

`check` says `no edits found`, `edited after it was written`, `the end is missing or cut off`, or `a file is missing`,
with exit codes 0, 3, 4 and 5. It finds a changed or removed row. Someone who controls the whole computer could still
rewrite the entire record or cut its newest rows, so keep an export elsewhere if you need one that cannot change.

### Mapped sites and learned tasks

`apc site` runs a person-installed map of a site without a browser, and keeps what APC learns from visits when
**Learn from visits** is on (Settings, APC engine). The task verbs:

```text
apc site drafts                                       the tasks APC saw done in the browser, kept for the person
apc site draft SITE [--login REF] [--draft OP]        one draft: its steps, its reasons, its map, what its ok rests on
apc site add-draft SITE [--login REF] [--draft OP] [--name OP]   make a ready draft part of the site's map, by the person's word only
apc site run SITE OP [--input JSON | --input-file FILE] [--login REF]   run it without a browser; a write's ok says confirmedBy
apc site list | show SITE | remove SITE | signout SITE [--login REF]     see and delete what is kept
```

A draft is only kept: it sends nothing by itself and runs only after the person has added it. The whole story, each
not-ready reason and what is kept: `docs/mapped-sites.md`, "Letting APC learn from visits".

## Importing passwords

Import is in the app (`apc viewer`, then **Import passwords**) and, when **Agent password import** is on (the default), an
agent can ask for the same operation with `brokerImportPlan {path, select?}` followed by `brokerImportWrite {path, planId, select?}`.
The shell form is `apc broker import plan PATH` and `apc broker import write PATH --plan-id PLAN`. APC reads the ordinary
file itself; the agent must not open it. The plan shows no password, code seed, note or file line. A person approves the exact
file, selection, mapping and vault revision once in Relay with the Relay PIN; without that approval nothing is written. With
the transfer gate turned off nobody is asked. Turn **Agent password import** off for app-only imports. The operation takes the unencrypted exports of Chrome, Edge, Brave, Firefox, Safari,
Bitwarden (`.csv` or `.json`), 1Password (`.csv`) and LastPass. For any other `.csv` it asks what each column is. You see a
summary first, and everything is saved in one step or not at all. Nothing in your vault is overwritten: a login you already
have is skipped, and one with a different password is added beside yours and marked. Passkeys are not brought over. A KeePass
or KeePassXC vault needs no import: `apc broker bind --vault FILE.kdbx`. Afterward delete the export: it holds your passwords
in plain text. Hosted APC does not offer agent password import.

## Optional host adapters and status

Optional host facts: `apc setup hooks --host HOST --dry-run` previews opt-in
adapters; HOST is `claude-code`, `codex`, `opencode`, or `hermes`. A host can set `APC_AGENT_NAME` to the name
History shows for it. Nothing
installs by default. Installing writes a mode-0600 setup receipt at
`<facts dir>/.installed/<host>.json` with the `apc-hostfacts-v1` marker and
installed `configPath`; uninstall removes that receipt and the last empty
`.installed` directory. Writers require their host's valid receipt. The client
checks the receipt directory with one stat, cached per process and facts path,
and validates a host receipt when that directory exists before probing facts;
with no valid receipt it reads no facts files. A client
already running must restart to observe a changed installation gate.

The facts directory follows the settings-adjacent §9 rule: an absolute
`APC_HOSTFACTS_DIR`, else `hostfacts` beside `apcSettingsPath()` (including
`APC_SETTINGS_ROOT`). `apc setup hooks --status` reports configuration, setup
receipts, and available facts without mutation; absent receipts skip facts reads.
Status validates RFC 3339 timezone-bearing timestamps through the schema, then
checks `updatedAt` for a future skew of less than five minutes and a 30-minute
TTL for call-bound records only. Session records have no wall-time expiry. Status reports the
newest valid record's age per host; `factsRecent` is true only when that age is
at most 30 minutes, even for session records. Claude and Codex track per-child
activity counts, and per-key directory locks serialize writes. See
[adapter setup, command grammar, and platform limits](tools/hostfacts/README.md).

## Structured engine boundary — 2026-09-09

The default public contract is structured: `apc app --url URL` discovers a
capability catalog, and `--operation ID` chooses exactly one discovered
operation with values supplied through `--set`. The calling agent interprets
the human task and plans any multi-operation workflow; APC discovers/compiles
capabilities and executes only the selected operation under its existing fresh
authority, custody, approval, journal, verification, settlement, and recovery
rules.

For `document.read`, the returned catalog token is stable for the exact URL,
bodyless GET and versioned HTML representation, not for the current page bytes.
Every selected invocation still compiles fresh evidence and fresh authority.
`documentReadCompilation` reports when this optional lane is unavailable; in
particular, authenticated artifact-acquisition commitments do not yet bind the
separate permitted document-read dispatch. Independent API discovery continues.

`--intent` is frozen legacy compatibility only and is valid only with the
explicit `--experimental-task-planning` opt-in. It is disabled by default, has
no implicit fallback, self-activating artifact behavior, active roadmap, or
core-completion role. See
[`research/APC_STRUCTURED_ENGINE_BOUNDARY_2026-09-09.md`](research/APC_STRUCTURED_ENGINE_BOUNDARY_2026-09-09.md).

This restriction applies to task-selection `--intent`, not to existing exact
authority labels, artifact descriptions, or bounded compiler annotations that
use the same word. The legacy `cold`, `cold-job`, and service auth-run
task-planning compatibility entries are currently unavailable even with the
explicit opt-in; do not document an expected executable workflow for them.

## Site-neutral routing — 2026-09-06

There is no compiled approved-site catalog. The caller selects a target through
the structured request; general engine entry points do not require a
test-account identity or loopback-only mode for public HTTPS destinations.
`compile --session public-session://OPAQUE`, `job start`, `cold-job`, graph
effect/lifecycle commands, and non-authenticated `idempotency certify` route
to the applicable generic transport. `APC_CONFORMANCE_LOOPBACK=1` remains only
an explicit plaintext numeric-loopback test option. An opaque account/session
binding, signed effect evidence, exact approval, and independent settlement
still bind each actual operation.

Credential-free effects use a fresh DNS-pinned, cookie-omitting HTTPS session,
not an imported browser session. Certification uses two actual connections.
Browser Kernel frame/popup policy can admit multiple request-scoped origins;
it does not require a same-origin-only product policy. These are implemented
source paths with local and mocked-transport integration tests, not evidence
that arbitrary sites or the native Browser Kernel work end to end. Historical
R-numbered conformance results below retain their original evidence scope.

## Invisible Browser Kernel login and authenticated read

**Current availability (verified 2026-09-16):** the ordinary `apc login` syntax
still reaches an unavailable shim and returns
`browser_kernel_login_runtime_unavailable`. A separate structured committed mode
now reaches an **already broker-prepared** private coordinator:

```bash
apc login start --committed-request /absolute/path/start.json \
  --socket /absolute/path/coordinator.sock --json
# Reuse that original committed request on each explicit action:
apc login status --committed-request /absolute/path/start.json --socket /absolute/path/coordinator.sock --json
apc login continue --committed-request /absolute/path/start.json --socket /absolute/path/coordinator.sock \
  --challenge SHA256 --factor keevault://OPAQUE_STAGED_FACTOR_REF --json
apc login select --committed-request /absolute/path/start.json --socket /absolute/path/coordinator.sock \
  --challenge SHA256 --method push --json
apc login read --committed-request /absolute/path/start.json --socket /absolute/path/coordinator.sock \
  --url HTTPS_AUTHENTICATED_PAGE --json
apc login discover --committed-request /absolute/path/start.json --socket /absolute/path/coordinator.sock --json
apc login execute-read --committed-request /absolute/path/start.json --socket /absolute/path/coordinator.sock \
  --operation apc-operation:CURRENT_DISCOVERED_SHA256 --arguments-json '{"query":"chosen"}' --json
apc login close --committed-request /absolute/path/start.json --socket /absolute/path/coordinator.sock --json
```

The file must contain the exact canonical ProductStart v1/v2 JSON originally
committed by that broker, with no trailing newline or mixed legacy/planning
flags. It contains public commitments, not credentials or new authority. The
coordinator independently matches and consumes its original start once. This
client neither prepares an owner nor authenticates the selected Unix-socket
peer. Its bounded result validation is not native/installed attestation. An
ambiguous transport or result outcome is `browser_kernel_committed_login_ACTION_unconfirmed`;
do not automatically resubmit. The 180-second request deadline is absolute,
not renewed by incoming bytes.

Continuation accepts only action-specific typed fields. Its original flow is
derived from the committed request, not an independently supplied `--flow`.
The opaque factor must already be held in the existing private broker channel;
the command never reads plaintext factor bytes. `select` supports only typed
push/WebAuthn selection and remains subject to the owner's current challenge
and real authenticator availability. `follow`, `continue-direct`, arbitrary
intent changes and hidden planning are not supported in committed mode.
The owner verifies the original intent on read; the client also checks the
returned account, flow, URL and origin commitments. Status/MFA/close projections
do not echo every original commitment, and a reported `closed` result is not
independent product-teardown proof.

`discover` selects the original committed application URL; it accepts no new URL,
intent, operation arguments or planning flag. After current authentication is
proved, the private owner acquires HTML/JavaScript/JSON through the existing
kernel and signed outer-response custody, then runs the real compiler without
executing an application operation. Only a bounded catalog (operation IDs,
method/effect metadata and name tokens) is returned. Raw bodies, locators,
request templates, cookies and proof objects stay private. A catalog grants no
dispatch or reusable warm authority; an empty catalog exits nonzero. Generic
older injected managers without discovery return explicit unavailable.

The `app` front door now composes that same prepared owner without a separate
public-protocol attempt or a second authentication flow:

```bash
apc app --committed-request /absolute/path/start.json --socket /absolute/path/coordinator.sock --json
apc app --committed-request /absolute/path/start.json --socket /absolute/path/coordinator.sock \
  --operation apc-operation:CURRENT_DISCOVERED_SHA256 --execute-read --set query=chosen --json
```

It compares the **entire** original ProductStart before any owner call. The
first request starts the owner at most once, using its existing pre-credential
challenge recovery and MFA custody. A factor pause is returned as a pause, not
application success. Complete the explicit `login continue`/`select` step, then
make a fresh `app` call; no selected read is queued across the pause. An already
started owner is queried live and never silently restarted. Discovery needs no
operation ID; execution requires both `--operation` and `--execute-read` with
bounded named-string `--set` arguments. Target, credential, intent, planner,
warm-store, output-artifact and other compiler-mode overrides are rejected.

The result remains the existing bounded MFA/status, catalog or selected-read
projection, not a fabricated ordinary compiler report. Authentication alone
is not success. An empty catalog or pause exits 9. Ambiguous transport or
result outcomes remain `browser_kernel_committed_login_application_unconfirmed`
without automatic retry. This mode requires the already prepared owner; it does
not allocate one from a file, authenticate the socket peer, or change bare
`compileApplication`/legacy ColdFlow into a browser fallback. ColdFlow may have
already dispatched credentials before its compiler sees challenge content;
that failure is not permission to submit them again.

`execute-read` is a distinct structured operation, not the passive `read`
observation. Supply one current discovered operation ID and a JSON object of
named string arguments (including `{}` for an operation with no arguments).
It always uses the original committed target and intent; URL, intent, flow and
planner overrides are refused. The authenticated owner admits one fresh read
through the verified-read engine and its existing journal attempt. Result data
is intentionally returned to the caller, with checked flow, intent, target,
operation and argument commitments. Raw source artifacts, cookies and transport
handles remain private. `source_bound_response_representation` does not claim
independent goal verification, native readiness or reusable warm authority.
An older owner without this method returns unavailable, never passive-read or
discovery fallback. Ambiguous results remain unconfirmed without automatic retry.

Actual CLI-to-private-coordinator tests pass with synthetic credentials and a
mocked native launcher. The fixed real launcher still requires its pinned
Linux/root deployment; the Mac-to-Linux custody transport and automatic compiler
recovery allocation are not implemented. The private authenticated artifact-to-
compiler connection and discovery command have controlled-local tests, not an
installed browser or live-site qualification. Committed mode now reaches start, status, opaque
factor continuation, passive read, selected `execute-read` and close through actual CLI subprocesses in the
controlled-local broker join. Selection is tested as a refusal for that join's
OTP-only fixture; it is not a successful real push/WebAuthn result. The
ordinary legacy syntax remains unavailable. The examples below describe that
intended contract, not a currently executable installed login workflow.
The rendererless `session` surface below is distinct, not Browser Kernel
fallback proof.
The committed `app` facade is also covered by those actual CLI/broker descriptor
tests, with synthetic owner responses. That proves source reachability and
custody plumbing, not installed authentication or live challenge clearance.

The intended private Browser Kernel contract keeps one fresh non-visual browser
context behind APC's coordinator and exposes no Page, Context, DOM, selector,
trace, cookie, or storage object:

```bash
apc login start --url HTTPS_ENTRY --credential keevault://REFERENCE \
  --credential-origin HTTPS_IDENTITY_ORIGIN --auth-origin HTTPS_ALLOWED_ORIGIN \
  --intent "Log in and verify the authenticated main page"

apc login status --flow FLOW_ID
apc login continue --flow FLOW_ID --challenge SHA256 --factor keevault://FACTOR_REFERENCE
apc login select --flow FLOW_ID --challenge SHA256 --method push

apc login read --flow FLOW_ID --url HTTPS_AUTHENTICATED_PAGE \
  --intent "Read the current work page"

apc login close --flow FLOW_ID
```

`login status` returns the exact closed factor inventory observed in the live
context. Use `continue` only for an OTP-shaped challenge with one opaque broker
factor reference. Use `select --method push` for a push-only selection; APC
keeps the click and any resulting request inside one proxy-witnessed factor
attempt and bounded same-context wait. `--method webauthn` is accepted as a
typed request but stops before actuation until APC has an authorized real
authenticator capability; it never substitutes a virtual test authenticator.

`login read` is available only after APC has consumed a source-owned
credential-causal carrier-effect proof and a fresh same-context read. The
target must remain in the original allowed-origin graph. APC issues a fresh
request-bound one-use navigation permit, records the GET in the existing
`AttemptJournal`, repeats the same carrier-effect and fresh-read proof, and
returns only commitments and closed verification fields. The returned
`accountBindingSha256` binds APC's opaque credential reference to the target
origin; it is not provider-displayed or provider-signed account identity. The
operation has no application-mutation authority and does not import or replay
an arbitrary browser session.

The installed-launcher proof is numeric-loopback and synthetic. Real provider,
credential, MFA, Brightspace, production containment, and promoted device
custody remain separately authorized gates.

## Generic authenticated application sessions

The `session` surface is a site-neutral authenticated-session substrate. It is
not a branch for any named deployment and contains no provider-specific or
hostname-specific route logic. Any registered form-authentication profile
whose current redirect/form/JavaScript continuation can be closed by APC may
open the same kind of opaque session:

```bash
local-agent credentials apc --ref 'keevault://REFERENCE' --scheme form -- \
  session open --url HTTPS_APPLICATION_ENTRY --profile REGISTERED_PROFILE \
  --intent "compile authenticated application operations"

# The same session owner also accepts an exact-origin registered Bearer profile.
local-agent credentials apc --ref 'keevault://REFERENCE' --scheme bearer -- \
  session open --url HTTPS_API_ENTRY --profile REGISTERED_PROVIDER_PROFILE \
  --intent "compile authenticated application operations"

apc session status --session SESSION_HANDLE
apc auth continue --flow SESSION_HANDLE --challenge SHA256
apc session compile --session SESSION_HANDLE
apc session compile --session SESSION_HANDLE --operation OPERATION_TOKEN --set name=value --execute-read

# Invoke one discovered source operation (current executable subset: bodyless GET).
# Use a fresh attempt UUID and list accepted HTTP statuses in increasing order.
apc session invoke --session SESSION_HANDLE --operation OPERATION_TOKEN \
  --attempt ATTEMPT_UUID --set name=value --accept-status 200 --json

# Async discovery: choose a fresh UUID before starting an attempt.
apc session compile-start --session SESSION_HANDLE --attempt ATTEMPT_UUID
apc session operation-status --session SESSION_HANDLE --attempt ATTEMPT_UUID

# After durably saving the JSON result and resultConsumption.receipt:
apc session acknowledge --session SESSION_HANDLE --attempt ATTEMPT_UUID \
  --state-sha256 OPERATION_STATE_SHA256 --result-sha256 RESULT_SHA256 --json

local-agent credentials apc --ref 'keevault://REFERENCE' --scheme form -- \
  session reauth --session SESSION_HANDLE --url HTTPS_APPLICATION_ENTRY \
  --profile REGISTERED_PROFILE

apc session close --session SESSION_HANDLE
```

`session open` or `session reauth` may return `bootstrap_pending`; poll
`session status` until it reaches a visible state. Call `auth continue` only
when `mfa_required` supplies the live flow handle and challenge. The MFA value
is then read without echo from the attached terminal, never from an argument.

Failed compiled sign-in continuations include an
`apc-authentication-failure-observation.v2` assessment with fixed diagnostic
codes for unsupported response formats, conflicting continuations, unresolved
producer binding, and incomplete bounded source analysis. JavaScript parser,
node-budget, and binding-refusal counts exclude fetched HTML views. This is
coverage evidence, not proof that the provider rejected credentials or offered
no continuation. `providerAcceptance` remains `unverified`; no diagnostic
authorizes retry. Response keys, values, tokens, and source labels are not
returned. Existing v1 observations remain readable without inventing an
assessment; older v1-only consumers must reject v2 rather than ignore fields.
No new site adapter, response-value classifier, recovery lane, or sign-in
coverage is implied by this diagnostic change.

Rendererless credential submission admits only the supported, source-observed
POST login-form subset: one enabled password control, a distinct username field,
and corroborating login semantics, with known account/password-modification
shapes excluded. An authorized origin alone does not authorize an arbitrary
password form. Unsupported forms return `auth_credential_form_unproved` before
credential access; this bounded classifier is not proof of arbitrary page intent.

KeeVault derives the credential and allowed authentication origins from the
registered profile, writes the credential packet once on inherited descriptor
3, and never returns it to the caller. A detached APC coordinator behind a
mode-0600 Unix socket in a mode-0700 directory keeps the selected authenticated
transport and continuation state in memory. No cookie, token, or other session
transport material is returned. Agents
receive a stable UUID handle and generation plus bounded public status,
challenge, expiry, origin, and unverified-witness metadata. Independent CLI
processes may use that handle for serialized compilation attempts. `--operation`
is a discovered `apc-operation:` capability token; `--attempt` is a separate UUID
for one invocation (generated when omitted for compilation, required for invoke). Compile without a token for
discovery, then supply the selected token and exact named string arguments.
Session compilation accepts neither task text nor a task-planning flag.

For asynchronous use, start with `compile-start` and reconcile using
`operation-status --attempt UUID`. The legacy status-only `--operation UUID`
alias remains read-only. While its result remains unacknowledged and available,
retrieve it with `operation-status --attempt UUID`; no execution input is needed.
Repeating `compile` with the same UUID, token, arguments, URL and read flag also
returns that attempt; changing the input is refused. Durable status, digest-checked
receipts and short-lived private spooling avoid repeating authentication or
compilation for that exact attempt. Start/status replies must identify the
locally requested session and attempt before result access or acknowledgement;
a crossed reply is refused without replay.

Completed, verified results from `compile`, `compile-start`, `invoke`, and
`operation-status` include `resultConsumption.receipt` and are **not automatically
acknowledged**. Use `--json` to receive the full result. The public receipt contains
the session handle, attempt UUID, state and result hashes, byte count, and expiry;
it does not reveal the private spool path. Save the full result and receipt
durably before invoking `session acknowledge` with its exact commitments.
Acknowledgement attests caller-side recording, not merely stdout delivery or a
successful workflow. It removes the spool and makes the result unavailable for
further retrieval. Retrying the identical ACK is idempotent and returns
`already_acknowledged`; mismatched state or result hashes are refused. The
ACK reply must echo both exact hashes as well as the session and attempt. The
literal `--result-sha256 none` is reserved for a terminal outcome without a
result, never a substitute for a result's hash. A lost or untrusted ACK reply
leaves consumption uncertain (`acknowledged: null`); retry that exact ACK, not
the operation. An acknowledged attempt cannot execute again under the same UUID.

This is bounded at-least-once result delivery, not exactly-once caller handling:
callers must durably deduplicate by receipt if needed. Unacknowledged results
normally expire after five minutes; the receipt states the actual deadline.
Explicit session close removes them immediately. Owner loss/restart may prevent
retrieval and does not authorize replay. No indefinite retention is promised.
An existing private result file is not completion evidence by itself. Only a
durably completed operation with its exact receipt can be served. An orphan
file left before settlement or after a failed ownership fence stays unservable;
cleanup failure may leave private bytes on disk and does not authorize replay.
Unknown transport outcomes report `dispatched: null` and `automaticReplay: false`;
reconcile status instead of starting a new attempt. A warm session currently
recompiles with fresh evidence; this is not deterministic warm-cache reuse.
The socket is not isolation from a hostile same-UID process.

`session invoke` selects one operation without requiring provision, readback or
cleanup roles. Its current executable subset is a source-constructed bodyless
GET using the live ambient-cookie session; other methods or transport classes
remain coverage gaps. It accepts only a session handle, selected token, attempt
UUID, exact named string arguments, and an explicit, unique, increasing set of
`--accept-status` values. It accepts no URL override, task intent or caller source.
APC reacquires and revalidates source for each new invocation. Repeating the same
attempt reconciles its existing result; changed arguments, token or accepted
statuses are refused without another request. Use `operation-status` and the
same explicit ACK flow for private result consumption.

With `--json`, `result.response` contains the observed HTTP status, limited
headers (`headersAreComplete: false`), `bodyEncoding: "base64"`, `bodyBase64`,
`bodySha256` and `decodedBytes`. Decode the base64 body only after checking the
result receipt, and save it privately before ACK. No raw response body or
arguments belong in the public operation journal. An accepted status means an
observed response, not that the caller's application task succeeded; the caller
interprets the returned data. Fresh source admission reuses session custody but
is not an installed deterministic warm generated capability. Evidence currently
covers controlled local authentication and CLI integration, not external sites.
Response authority checks detect known cookie variants in common text/byte
encodings; they are not proof against arbitrary encoding or encryption by an
application.

Structured write integration is still pending. The source-owned authenticated
capture API now emits a separate signed `operationCatalog`: it binds final
public operation tokens to exact closed compiler/forge evidence. The internal
`compileStructuredClientFlowLifecycleSelection` API requires three explicit
tokens (`provision`, `readback`, `cleanup`) and exact named arguments. Its
value-free commitment grants no execution, cleanup, retry, promotion or warm
installation authority. It is not a new CLI write command and does not thaw
the legacy task-ranked lifecycle routes. See
`research/APC_STRUCTURED_LIFECYCLE_SELECTION_PLAN_2026-09-09.md`.

Default discovery now derives supported native Fetch symbolic inputs from source,
not the caller's supplied values. Exact used names (including rooted paths such
as `payload.id`) keep the discovered operation token stable across argument
changes. Unresolved aliases, shadowing or mutation retain proof gaps. This closes
a request-template dependency, not write execution or arbitrary-value request-byte
equivalence; see `research/APC_SOURCE_FORMAL_DISCOVERY_PLAN_2026-09-09.md`.

The handle is immutably bound to the exact application entry, credential
origin, allowed authentication-origin set, opaque broker account binding, and
the complete value-free `apc-authenticated-session-transport-capability.v1`
profile. The profile binds carrier kind, supported operations, origin, account,
and session scope; downstream code asks for structural capabilities rather than
matching a provider name.
Expiration, an observed login redirect/challenge, or owner loss closes the old
transport. `session reauth` obtains fresh broker material and, when needed, a
fresh human factor behind the same logical handle while incrementing its
generation; it cannot retarget that handle to another site, account, or
transport profile. Explicit close purges all private transport state, including
cookies or bearer material.

Current scope is deliberately precise: rendererless form/cookie and brokered
Bearer transports run behind the same session handle, generation fence,
operation journal, expiry, reauthentication, and close protocol. Authenticated
application authority is currently bound to one origin. Shipped artifacts on
other origins may be acquired only through credential-free HTTPS. Each warm
owner compiles an evidence-derived protected `GET` presence plan from the
successful authentication transition. Its bounded challenge-free response can
extend the local idle lease; `401`/`403`, an authentication redirect, or a
recognized HTTP-200 login form moves the handle to `reauth_required`. This is
stronger than transport-only `HEAD`, but it is not an independent proof of the
human principal. Current defaults are a five-minute presence interval,
30-minute rolling idle lease, and 12-hour APC absolute lease; the remote site
may expire its own session sooner. Multiple authenticated application origins and explicit
identity or federation authority graphs, OAuth/device-code continuations,
WebStorage transports, and browser-only challenge classes remain engine gates.
Unsupported sites produce typed refusals; they do not acquire target-specific
adapters inside the session owner. Named sites are qualification targets, never
runtime branches.

EXP183 (`e072f2f`) narrows the static-compiler claim without changing this
installed session grammar. Five behavior-relevant synthetic source mutations
produced byte-identical authentication-continuation recipes on the bytes frozen
by EXP183, so recipe equality is not a lossless representation of source or
complete continuation semantics. The existing bounded runtime observations
remain historical conformance evidence; the stronger typed IR in EXP183 is
synthetic research only and is neither emitted nor executed by APC.

Guard commit `d5cbf2e` and EXP184 (`4d07432`) preserve that historical NO-GO
while closing only the finite checked seam: the current pure compilers emit no
recipe for the 103-case semantic matrix, including the five historical
collisions and 98 other semantic mutations, or for one separately counted
supplemental duplicate-`cid` append. Ten compatibility cases are separate, for
114 total generated variants; all ten are benign sibling-scope conservative
false refusals. The five accepted `JSON.stringify` recipe byte strings remain
unchanged. No lossless/universal IR, runtime, durable cursor, authority, P2/P3
completion, real-origin evidence, or production coverage is established.

## Provider-off broker diagnostics

Merged commit `ef832df` adds a checked-in/package `broker` namespace. Current
evidence invokes the checked-in entrypoint directly; it does not claim an
installed/deployed production broker or replace or qualify the existing
`~/.local/bin/apc` wrapper:

```bash
node src/apc.mjs broker status --state-dir /absolute/private/test-state --json
node src/apc.mjs broker init --state-dir /absolute/private/test-state --json
node src/apc.mjs broker labels --state-dir /absolute/private/test-state \
  --entry SYNTHETIC_ENTRY_ID --json
node src/apc.mjs broker custody-status \
  --state-dir /absolute/private/custody-test-state --json
node src/apc.mjs broker custody-scopes \
  --state-dir /absolute/private/custody-test-state \
  --limit 64 --snapshot SNAPSHOT_SERIAL --json
```

These commands expose only the provider-off metadata preview, redacted custody
status, and redacted scope inventory. They accept no private values and perform
no provider traffic. The custody child is mutable same-UID Node; its artifact
measurement is an untrusted post-load self-hash and its record tag key is
publicly reproducible. Within this APC provider-off runtime there is no
privileged broker, native shim, authenticated peer, private root, sandbox,
installed service, provider/network authority, real-origin authority, or
production readiness.

The current freeze separately pins selected bytes from the clean external
broker HEAD `592a8bffda34a725b207000126f300d9ea286651` and its strictly verified
installed app identity `local.keeweb.agent-broker`, Team `Y64UUZ764W`, CDHash
`f65db415eda042b17a174d6afadb55daa8a75a60`. The earlier bounded XPO custody
result remains 4/5 with
protected web ID/password, preserved sources/history, current decomposition and
consolidation markers, `mutationRequired=false`, `providerCalls=0`, and an exact
`bundle_incomplete` refusal for the missing protected pricing-account role.
This does not install or qualify the APC `broker` namespace, integrate session-
capsule custody, authenticate XPO, or close P1.

The additive asynchronous `AuthenticatedSessionAuthorityStore` adapter covers
only J2 record/CAS/inventory. It is not consumed by the still-synchronous
externalization driver, `ColdFlowManager`, or job coordinator, and it does not
replace `EphemeralCheckpointKeyring.seal()`, `open()`, or checkpoint high-water.
P1 therefore remains false. The checked-in role-labelled multi-origin graph is
also a dormant, value-free P2 candidate: all authority/runtime/lease/provenance/
P1-session gates are structurally false and no CLI activates it. P1 must close
before P2 admission, and P2 before P3 continuation.

Client-process exit does not end this warm session. A detached-owner or
coordinator OS-process exit always destroys the in-memory transport and the
ephemeral P1 custody root, so the installed surface requires a binding-
equivalent generation-two login. P1 J0/J1 adds an additive programmatic
numeric-loopback conformance path inside one still-live OS process: two owner
instances explicitly given the same in-memory `EphemeralCheckpointKeyring` can
transfer an ambient-cookie owner by protected-GET proof, and normal protected
presence/compiler reads settle cookie rotation before body/result visibility.
J0, including terminal-activation fix `1cd1982`, binds the complete redacted
flow/checkpoint/operation authority to adjacent revisions. J1 `bf6470d`
projects and appends that authority as an immutable same-SQLite shadow in every
headed journal transaction or rolls the raw mutation back. Its historical
focused gate passes 78/78, and the historical post-freeze full suite passes
898/898.

J2-A `e79df6c` adds a full process-local authority-anchor CAS to that ephemeral
keyring. J2-B `a1d3b73` adds an opt-in SQLite outbox that publishes the exact
next anchor as `pending` in the raw mutation transaction and acknowledges exact
external readback as `externalized`. J2-C `a202674` adds the exact
journal/keyring reconciliation driver and makes ColdFlow/coordinator startup,
restore, authentication/MFA, checkpoint and owner changes, operation
claim/settle/ack, public status/result visibility, and shutdown cross that
driver. Lost CAS and lost acknowledgement responses reconcile by exact
readback; committed operation claims are not redispatched. The J2-focused
keyring, journal, and driver/ColdFlow/coordinator gates pass 9/9, 13/13, and
30/30 respectively; the combined authority gate passes 85/85, the affected
gate passes 242/242, and the pre-freeze full run passes 948/950 with only two
expected stale `doctor` freeze assertions. After the test-only restore-lease
stabilization at `56ba390` and freeze regeneration, the full suite passes
950/950 and `apc doctor` passes all 138 current checks.

The earlier J2 source still adds no CLI resume command and does not close P1.
The internal
`startJobCoordinator` option
`authenticatedSessionAuthorityExternalizationRequired` defaults to `false`,
and no CLI grammar enables it, so the installed `session` surface continues to
use the legacy `unqualified` journal mode. Setting it to `true` is explicit
programmatic numeric-loopback conformance only and requires the same injected
in-memory v2 `EphemeralCheckpointKeyring`; it is not device custody. There is
no OS-process restart, Keychain root, multiprocess CAS, bearer checkpoint,
mutation-response checkpoint, or real-origin resume. The current keyring also
cannot enumerate authority scopes, so the all-scope driver scan cannot detect
a journal scope deleted in its entirety; reconciliation of a known deleted
flow does refuse its external orphan. The accepted privileged-broker design now
supersedes the former DPK-first promotion route. P1 independently requires
provider-off propagation of the async authority store through the existing
J2-B/J2-C reconciliation/visibility ordering and a broker-owned opaque capsule
seal/store/consume/rotate/revoke contract with real owner/coordinator process-
restart proof. Neither dependency alone closes P1. External exact-CAS/inventory and any
retained-witness deployment remain separate later qualifications.
EXP177 (`568822c`) and the corrected-TeamIdentifier EXP178
(`b2302d2`) each received `errSecMissingEntitlement` (`-34018`) on the first
run-unique Data Protection Keychain add and on exact cleanup, with zero
successful Keychain calls and no absence claim. The second run used exactly one
self-asserted application-identifier entitlement matching the parsed signing
team, so correcting that prefix was not sufficient. At the 2026-08-10 host
check, `profiles list -type provisioning` reported no installed provisioning
profiles. EXP179 (`1ab9fb4`) preserves a source-bound, fail-closed preflight:
its committed run had no explicit profile, performed no ambient profile
discovery, read no profile file, invoked no external command, and ran no profile
decoder or profile-specific validator. Profile-specific policy validation and
profile-backed DPK admission therefore remained false. At that revision, the
proposed explicit-profile arm would have kept the profile-authorized bundle
identifier fixed and moved run uniqueness to the Keychain service,
account, and record selector rather than minting a run-unique bundle.
EXP180 (`afe8870`) adds only the synthetic
`no_go_outer_only_profile_verification_unsound` result. TN3125 identifies the
modern inner `DER-Encoded-Profile` CMS as the source of truth and warns that the
format is not a stable product API; EXP180 reads no real profile, imports no
Apple anchor, and qualifies no Apple signer, schema, trust, authorization,
runtime, or DPK policy. No custom offline parser is available absent a public
stable Apple-specific policy.

EXP181 (`f01ff84`) separately passes a source-bound, unsigned, process-local
in-memory authority-record ABI that retains burned pre-J2 owner allocations and
refuses their resurrection. It performs zero Security, Keychain/`SecItem`,
profile, signing, network, or authority-store filesystem calls and proves no
DPK admission, persistence, multiprocess CAS, coordinator integration, restart,
real origin, or production authority. Its former proposed next step—an exact
profile-backed opaque OS/DPK admission probe—is now historical only. The accepted
production target instead uses the privileged-broker/native-shim/private-IPC
admission boundary above; Apple provisioning, Xcode, and DPK are not
prerequisites. EXP181 adds no CLI grammar or custody authority, makes no
universal macOS profile claim, and leaves browser use permanently forbidden.
Durable capture summaries continue to use the
transport-bound v2 schema and refuse older pre-contract records rather than
reinterpreting them.

EXP182 (`116fd3e`) adds no CLI grammar either. It is a bounded protocol model in
which separate numeric-loopback primary and retained-witness child processes
exercise create-once exact CAS, complete remote inventory, one-winner siblings,
lost-ack readback, and surviving-witness regression/fork refusal. Joint rollback
of client, primary, and sole witness to the same older prefix accepts a new
sibling. DPK is not a monotonic rollback counter, but EXP182 also does not supply
the missing real remote service, TLS, durable storage, writer authentication,
independent administration, transparency, linearizability, operator rollback
prevention, P1 advancement, real-origin evidence, or production integration.

D3B5A–D3B5C/EXP166–168 add the first installed source-to-executed-lifecycle
compiler chain:

```text
apc adapter discover-authenticated-client-flow-lifecycle \
  --forge-store DIR --forge-input SHA256 \
  --intent TEXT --set name=value --key FILE --output FILE --json
```

It derives and ranks bounded reversible `POST|PUT -> GET -> DELETE` motifs from
the exact current authenticated cold candidate/result. The output stores only
argument names and a digest of values, performs zero target requests, and has
no topology, apply, dispatch, capability, promotion, warm, or real-origin
authority. A selected motif is evidence for the next baseline-observation and
lowering pass; it is not accepted by `cold-lifecycle`.

The selected motif can now continue through one authenticated, mutation-free
baseline read and deterministic topology lowering:

```text
apc cold-lifecycle-baseline \
  --url HTTPS_LOGIN --credential REF --credential-origin ORIGIN \
  --forge-store DIR --forge-input SHA256 --motif MOTIF.json \
  --intent TEXT --set name=value --journal FILE --key FILE \
  --output BASELINE.json --topology-output TOPOLOGY.json --json

apc adapter plan-authenticated-client-flow-lifecycle \
  --forge-store DIR --forge-input SHA256 --topology TOPOLOGY.json \
  --set name=value --key FILE --output PLAN.json --json

apc cold-lifecycle \
  --url HTTPS_LOGIN --credential REF --credential-origin ORIGIN \
  --intent TEXT --set name=value --topology TOPOLOGY.json \
  --value-flow PLAN.json --journal FILE --key FILE \
  --output RESULT.json --yes --json
```

`cold-lifecycle-baseline` accepts only an explicitly declared live `404` or
`410` and emits a signed value-free status/media/structural-shape receipt. The
topology binds that exact baseline and carries no dispatch authority.
`cold-lifecycle --topology` synthesizes the two exact D3 manifests
after login, then uses the existing broker, approval, durable dispatch,
independent readback, and cleanup engine. The installed EXP168 run performed
one POST and one DELETE and restored the pre-effect structural baseline. It is
numeric-loopback conformance; D4 public-HTTPS qualification remains pending.

D3B7/EXP171 makes a source-derived topology argument-parametric. The topology's
exact named-string input contract may be reused for a different concrete value,
but the discovery argument digest remains baseline provenance and every value
requires a freshly compiled admission plan. Runtime rejects a plan/value
mismatch before mutation. The installed control used one topology for two
values in separate broker sessions and journals while preserving identical
graph, lifecycle, and formal value-flow semantics. This adds no authority.

D3B5D/EXP169 makes both credential-bearing stages callable through KeeVault's
fixed agent grammar. Agents call credential-free discovery and planning
directly, then use:

```text
local-agent credentials apc --ref keevault://REFERENCE --scheme form --
  cold-lifecycle-baseline --url HTTPS_LOGIN --profile REGISTERED_PROFILE
  --forge-store DIR --forge-input SHA256 --motif FILE --intent TEXT
  --set name=value --journal FILE --key FILE --output FILE
  --topology-output FILE

local-agent credentials apc --ref keevault://REFERENCE --scheme form --
  cold-lifecycle --url HTTPS_LOGIN --profile REGISTERED_PROFILE --intent TEXT
  --set name=value --topology FILE --value-flow FILE --journal FILE
  --key FILE --output FILE --yes
```

The broker derives `--credential`, credential/continuation origins, and JSON
mode and passes the form secret only on descriptor 3. Its grammar admits no
caller graph/lifecycle/manifest, credential, origin-policy, retry, or generic
APC flags. EXP169 passed all 12 KeeVault tests, rebuilt and signed the installed
broker app, and adds no compiler or execution authority.

R43D-0 adds the broker-only `apc provider preflight` lane. KeeVault pins its
exact bearer-provider origin, profile hash, API inventory, and cold plan; APC
performs two qualification GETs, recompiles under the opaque broker account,
and stops at an unconsumed first-effect challenge. The caller cannot supply an
origin or compiler artifact through the broker grammar, and the preflight has
zero mutation dispatch authority. The first live DigitalOcean credential
proved `account:read` but lacked `tag:read`, so it safely stopped before an
approval.

R43F-36F1/EXP109 now closes the unchanged real-provider path with a separate
30-day token carrying exactly the four declared account/tag scopes. Preflight
observes account 200 and absent-tag 404 with zero mutations;
`provider execute-first` dispatches one POST and independently settles
presence; `provider cleanup` dispatches one DELETE and independently settles
404 absence. Terminal cleanup replay performs zero target requests and the
forged candidate remains non-authoritative.

R43F-36F2/EXP110 extends the installed promoted-action route to one exact
server-generated identity grammar: an independent 404/410 guard, one
idempotent create with zero mutation-response outputs, and an independent
complete bounded collection GET whose argument predicates yield exactly one
item. The broker/MFA/CLI test deliberately loses the committed create response;
APC settles from the collection, emits the value-free candidate, and replays
without another request. This is installed conformance, not yet a second
independently operated provider family.

The post-R43F-10 real requalification also exercised the installed broker
boundary. It found and corrected an argument-routing inversion: preflight had
been given cleanup's `--candidate-output`, while cleanup was not given that
required path. An argument-level broker regression now covers both directions,
the signed broker app passes 10/10 tests, and the unchanged real preflight
reaches DigitalOcean again. The account qualification passes, the declared tag
absence GET still returns 403, and APC again emits no approval, POST, or DELETE.

R43D-1 adds `apc provider execute-first`. A fresh broker process accepts the
exact short-lived preflight challenge plus explicit `--yes`, abandons the old
owner-local permit, revalidates the same account and absence state, proves the
fresh method/path/body/effect matches the approved proposal, consumes one new
permit, dispatches and independently settles one provision, then stops before
separately approved cleanup. It cannot take a caller URL or silently advance.

R43D-2 adds `apc provider cleanup`. A third, separately approved broker process
binds the exact preflight and first-effect artifacts to the same journal,
requalifies the account, proves fresh owned state, dispatches the declared
cleanup once, and completes only after an independent 404 absence readback.
Terminal replay emits no second DELETE; ambiguous-response and crash recovery
are readback-only. The broker still injects origin, pinned compiler inputs, and
credential authority, and requires explicit `--yes` for this distinct effect.

R43E makes the completed live task manufacture its first reusable compiler
byproduct. `provider cleanup` now requires a distinct absolute
`--candidate-output`; after the lifecycle result is durably written, APC
revalidates the sealed parent and child evidence offline and emits an
unpromoted `apc-adapter-candidate.v1`. The declared forge preserves the natural
`provision -> cleanup` phases and mixed body/status settlements, substitutes a
symbolic account slot, copies no private values, performs zero target requests,
and has no dispatch authority. A typed synthesis gap is reported separately
without changing an already verified site operation into failure.

`apc` is the agent-facing black-box surface for testing the compiler mechanisms
earned by this repository. It exposes the EXP11 controller seam, the R8/R8B
offline local-bundle analysis proof, the R9 credential-free URL compilation
seam, the R10 broker-launched APC-owned authentication conformance seam, and the
R14 self-hosted verified-action gate, the R15 coordinator-owned cold-action
gate, the R16 real public native-GET gate, and the R17 shipped-JavaScript
protocol-derivation gate. EXP39 unifies public and broker-launched authenticated
cold compilation behind the R18 application compiler. R19 adds a fixed read
ProofState, signed capability, exact one-use permit, durable dispatch-intent
journal, mediated GET, response verification, and replay bridge. It has scoped
credential-use authority only inside its isolated auth owner. At that checkpoint,
its mutation evidence was an explicitly enabled numeric-loopback conformance path.
R20 adds a single destination-proof contract in front of that bridge. R21
closes Angular functional-interceptor and webpack/Axios destination flows, R22
requires independent agreement on six authority fields, and R23 installs the
signed D0/D1 development-action manifest and durable evidence loop. R24 adds a
proof-gated D2 idempotency kernel for numeric-loopback conformance; it does not
yet claim independently operated real-provider mutation authority. R25 adds a
durable raw-evidence certifier that derives the R24 witness in conformance. R26
runs that unchanged state machine through the installed fixed KeeVault grammar,
rendererless login/MFA/SAML, a broker-account-bound cookie session, DNS-pinned
certification transport, and a one-shot downstream-response reset. An
independently operated provider has not yet earned D2 authority. R27 adds the
bounded `apc-operation-graph.v1`, current JSON/YAML OpenAPI ingestion, an R18
proposal bridge, and a public GET lowering through the existing signed
verified-read engine. A fresh process can replay a completed graph from explicit
response history without another request. General effect-graph execution was
still gated at R27.
R28 adds a canonical independent identity/state settlement contract and lowers
one proof-gated D2 idempotent provision→GET-readback graph through the same
verified-action engine. Post-intent process recovery can issue only readback;
the original agent-callable effect evidence was numeric-loopback conformance.
R29A adds a non-authoritative generation-guarded lifecycle compiler. It proves
the exact reversible provision/mutate/compensate/cleanup contract and pure
recovery decisions, but grants no D3 dispatch authority. R29B1 lowers exactly
the lifecycle's reversible `mutate` edge through the existing action engine.
It independently settles a fresh predecessor readback, derives the current
provider address and strong generation, requires an exact D3 approval, sends
one `If-Match`-guarded PATCH, and settles from a new independent readback.
Post-intent restart is readback-only. R30 adds one durable parent that carries
only verified declared response projections across four separately approved
provision, mutate, compensate, and cleanup edges. It never auto-advances or
redispatches; terminal completion requires independent cleanup absence.
R31 adds the first off-critical-path adapter forge. It validates that completed
parent plus all four child evidence loops, rebinds the graph to a symbolic
account slot, and recompiles a value-free portable graph/lifecycle candidate.
The candidate is deterministic across concrete run values, performs no target
requests, carries no dispatch authority, and is not yet eligible for warm use.
R32 adds multi-run reconciliation and verified-projection replay. It requires
at least two completed runs with distinct sealed input bindings and one exact
adapter identity, reproduces every effect/readback request digest and every
independent settlement offline, and emits a deterministic replay-verified
candidate without retaining inputs or issuing target requests.
R33 adds deterministic replay-backed protocol minimization. It recompiles each
monotone IR deletion, keeps it only when all R32 request digests and settlements
still pass, and protects identity/state assertions and authority-bearing proof
fields from the search space. The resulting artifact is one-minimal within the
declared transform set, not globally behaviorally minimal.
R34 adds targeted offline adversarial falsification. Across every supplied
evidence run it changes each retained identity/state observation and requires
the corresponding settlement to become `unknown` while all other assertions
stay true; it also changes each response-derived effect-request value and
requires the downstream request digest to change. The artifact includes no raw
or mutated scalar, performs zero target requests, and remains non-authoritative.
R35 adds exact current-evidence compatibility. It compares a freshly compiled
current graph/lifecycle with the R34 retained contract across artifact,
destination/source, request, selector, and verification-policy roots. It
ignores only response outputs R33 already proved dead; every authority-bearing
mismatch emits deterministic invalidation and forces recompile. A match permits
live shadow to begin but grants no capability, warm reuse, or dispatch.
R36 makes that first live gate callable. On an explicitly approved
`lifecycle-step`, APC plans the candidate readback before the primary edge,
settles the primary normally, validates its signed source capability, and then
issues one separately signed, durably journaled GET. It compares only retained
projection digests and independent settlement. The receipt is value-free; a
match or invalidation never changes the primary result and grants no reuse or
effect authority.
R37 makes edge receipts durable and run-bound. The journal accepts
exactly one receipt for each settled lifecycle phase, binds a positive receipt
to its verified one-shot read attempt, and refuses duplicate, copied, missing,
stale, invalidated, or tampered evidence. `adapter shadow-lifecycle` then
replays only the sealed journal and emits one value-free complete-lifecycle
verdict with zero new target requests. It permits an independent trial, not
promotion, capability issue, warm reuse, or effect dispatch.
R43F-4 extends that same accumulator to a declared natural phase list and mixed
body/status settlement. Each declared parent keeps a value-free status envelope
beside its projection; the envelope's digest is part of the settled edge.
R43F-30 adds the native one-edge application-action counterpart. A successful
R43F-29 action shadow is appended automatically to its verified job.
`adapter shadow-action` recompiles that action and current check, validates the
settlement projection plus consumed one-shot read, and emits exactly one matched
action phase with zero traffic. It does not invent lifecycle cleanup or
compensation evidence.
R38 makes that distinct trial gate callable without confusing caller labels
with evidence. `adapter propose-promotion` accepts two to eight trial
descriptors, reconstructs each R37 lifecycle from its own durable journal, and
requires distinct private input, session, lifecycle, deployment, and witness
commitments. Deployment independence comes from an external Ed25519 witness
verified against an explicit trust document and bound to the current artifact,
origin, and positive deployment generation. The order-invariant output is a
value-free `apc-adapter-promotion-proposal.v1` with zero proposal traffic. It
deliberately cannot promote or sign the adapter, issue a capability, enable
warm reuse, or dispatch an effect.
R39 closes the promotion adjudication seam without opening execution. It
reconstructs a full three-input by three-deployment Cartesian grid from nine
journals, composes three canonical R38 batches, reruns one exact artifact-drift
negative control, applies an explicit generation freshness policy, requires
`--yes`, and signs the value-free portable adapter under a dedicated Ed25519
role. The journal atomically enforces promotion succession plus deployment
rollback/equivocation watermarks. The signed artifact may enter warm
validation; it is not a capability and cannot dispatch.
R40 closes the next authenticated continuation seam without opening execution.
`cold-job` accepts the R39 promotion, explicit promotion trust, current graph,
and current lifecycle as one atomic set. After broker-owned login and OTP, the
coordinator binds the portable program to exact current evidence, typed inputs,
stable account, fresh session scope, auth flow, and owner generation. It emits
and journals `apc-authenticated-adapter-validation.v1` with zero binder traffic.
The receipt permits only entry to a later capability gate; it cannot issue a
capability, start a lifecycle, survive owner loss, or dispatch.
R41 crosses that validation into the existing capability kernel without opening
dispatch. `apc auth admit --flow ID --manifest FILE` claims the live R40
validation once, privately converts a symbolic D3 provision manifest to the
one-way account-bound graph/lifecycle closure, and performs one authenticated
GET to prove absence. The existing signer, policy, lifecycle parent, and exact
approval machinery then emit `adapter_capability_ready`. Raw values and source
account/session handles are not durable.
R42 crosses that exact approval through the existing executor without opening
a general dispatch switch. `apc auth dispatch --flow ID --challenge SHA256
--yes` creates one durable child-specific execution claim, records intent,
dispatches at most once, independently reads back and settles, emits the
complete evidence loop, and stops before phase two. Replays are inert,
pre-intent owner replacement requires reauthentication, and post-intent
recovery can only read back after private digest-matching input reattachment.
Independently operated providers, general D3, warm adapter reuse, and
production authority remain gated.
R43F-7 through R43F-10 extend the same three commands to a promoted declared
natural lifecycle without changing their authority split. The validation binds
the signed topology, invocation contract, guard, and full first-effect request;
admission performs the exact guard GET; dispatch consumes that exact proof and
settles one POST by correlated readback. An injected post-dispatch owner loss
recovers by readback only with no second POST. A second `auth admit` call then
claims only `cleanup`, opens the context-bound private projection capsule,
performs a fresh owned-state GET, and emits a new cleanup capability/approval.
A second `auth dispatch` issues one DELETE and independently settles declared
404/410 absence. Injected post-DELETE owner loss performs readback only and
issues no second DELETE.

## Commands

```sh
apc doctor --json
apc self-test --json
apc analyze --bundle /absolute/path/to/app.bundle.js --json
apc analyze --bundle /absolute/path/to/app.bundle.js \
  --experimental-task-planning \
  --intent "find the named record and finalize its archive" --json
apc analyze --bundle /absolute/path/to/app.bundle.js \
  --entry module-17.js --output /absolute/new/path/to/facts.json --json
apc demand --bundle /absolute/path/to/app.bundle.js --json
# Credential-free compile on an operator-designated unfamiliar HTTPS site.
# This example is not a test authorization for a real site.
apc compile --url https://operator-designated.example/ \
  --session public-session://opaque-run-scope --json # catalog discovery
apc compile --url http://127.0.0.1:PORT/ \
  --session loopback-session://test-scope \
  --operation "$ARCHIVE_OPERATION_ID" \
  --set title=Example --json
apc app --url https://demo.realworld.show/ \
  --operation "$LIST_OPERATION_ID" \
  --set type=global --set limit=20 --set offset=0 \
  --execute-read --json
apc app --url https://preview.owasp-juice.shop/ \
  --intent 'search products for apple then read product reviews' \
  --set query=apple --execute-read --json
apc app --url https://catfact.ninja/ \
  --intent 'retrieve public cat breeds' --execute-read --json
apc app --url https://api.weather.gov/ \
  --intent 'list weather alert types' --execute-read --json
apc app --url https://jsonplaceholder.typicode.com/ \
  --intent 'read todo' --execute-read \
  --reliability-mode pure-cold \
  --reliability-trace /absolute/new/path/to/reliability-trace.json --json
apc app --url https://jsonplaceholder.typicode.com/ \
  --intent 'read todo' --execute-read \
  --reliability-mode assisted-evidence \
  --reliability-evidence /absolute/path/to/audit-only-evidence.json \
  --reliability-trace /absolute/new/path/to/reliability-trace.json --json
apc cold --url HTTPS_URL --credential REF --credential-origin ORIGIN \
  --intent 'read account state' --execute-read \
  --reliability-mode assisted-evidence \
  --reliability-evidence /absolute/path/to/audit-only-evidence.json \
  --reliability-trace /absolute/new/path/to/authenticated-trace.json --json
apc graph compile-api \
  --description https://raw.githubusercontent.com/PokeAPI/pokeapi/0d8fe2bf23d53f44456dc8dd2c861c5dab827146/openapi.yml \
  --workflow research/experiments/exp48-operation-graph/fixtures/pokeapi-list-detail-workflow.json \
  --output /absolute/new/path/to/pokeapi-graph.json --json
apc graph execute-read \
  --graph /absolute/path/to/pokeapi-graph.json \
  --intent 'list one pokemon then read that pokemon' --set limit=1 \
  --history-output /absolute/new/path/to/read-history.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json --json
apc graph execute-read \
  --graph /absolute/path/to/pokeapi-graph.json \
  --intent 'list one pokemon then read that pokemon' --set limit=1 \
  --history /absolute/path/to/read-history.json \
  --history-output /absolute/new/path/to/replayed-history.json \
  --journal /absolute/path/to/replay-attempts.sqlite \
  --key /absolute/path/to/replay-capability-ed25519.json --json
apc graph compile-settlement \
  --graph /absolute/path/to/compiled-graph.json \
  --candidate /absolute/path/to/settlement-candidate.json \
  --output /absolute/new/path/to/settlement.json --json
apc graph compile-lifecycle \
  --graph /absolute/path/to/compiled-graph.json \
  --candidate /absolute/path/to/lifecycle-candidate.json \
  --output /absolute/new/path/to/lifecycle.json --json
apc graph compile-cold-plan \
  --inventory /absolute/path/to/pinned-provider-inventory.json \
  --plan /absolute/path/to/declarative-owned-resource-plan.json \
  --output /absolute/new/path/to/cold-lifecycle-plan.json --json
APC_CONFORMANCE_LOOPBACK=1 apc graph execute-lifecycle-edge \
  --graph /absolute/path/to/compiled-graph.json \
  --lifecycle /absolute/path/to/lifecycle.json \
  --effect-node mutate \
  --manifest /absolute/path/to/d3-manifest.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json --yes --json
APC_CONFORMANCE_LOOPBACK=1 apc graph lifecycle-start \
  --graph /absolute/path/to/compiled-graph.json \
  --lifecycle /absolute/path/to/lifecycle.json \
  --intent 'exercise one disposable record lifecycle and prove every edge' \
  --set desiredState=desired --set externalId=client-42 --set initialState=initial \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json --json
APC_CONFORMANCE_LOOPBACK=1 apc graph lifecycle-step \
  --run RUN_ID --manifest /absolute/path/to/provision-manifest.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json --yes --json
# Optional R36 shadow on that same approved step (both flags are required):
APC_CONFORMANCE_LOOPBACK=1 apc graph lifecycle-step \
  --run RUN_ID --manifest /absolute/path/to/provision-manifest.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --adapter-current-check /absolute/path/to/current-evidence-check.json \
  --shadow-output /absolute/new/path/to/live-shadow-receipt.json \
  --output /absolute/new/path/to/primary-step-result.json --yes --json
APC_CONFORMANCE_LOOPBACK=1 apc graph lifecycle-status \
  --run RUN_ID --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json --json
# R30 repeats lifecycle-step with mutate, compensate, and cleanup manifests.
# R43C-2 natural lifecycles repeat it only for their compiled remaining phases.
# lifecycle-resume never accepts approval; after durable intent it can only read back/import.
apc adapter forge \
  --run RUN_ID --journal /absolute/path/to/attempts.sqlite \
  --output /absolute/new/path/to/adapter-candidate.json --json
# B5G joins one signed private cold forge input to one settled action job.
apc adapter bridge-client-flow \
  --forge-store /absolute/path/to/forge-store \
  --forge-input FORGE_INPUT_SHA256 \
  --package /absolute/path/to/application-action-package.json \
  --job ACTION_JOB_ID --journal /absolute/path/to/action-attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/client-flow-bridge.json --json
# B5H privately proves independent inputs/sessions and enters the unchanged
# native action R32-R35 spine. The bridge files are B5G result files.
apc adapter admit-client-flow-spine \
  --bridge /absolute/path/to/first-client-flow-bridge.json \
  --bridge /absolute/path/to/second-client-flow-bridge.json \
  --journal /absolute/path/to/action-attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --graph /absolute/path/to/fresh-current-action-graph.json \
  --lifecycle /absolute/path/to/fresh-current-action-lifecycle.json \
  --output /absolute/new/path/to/client-flow-spine-entry.json --json
# B5I0 maps every guard/effect/readback role in one mature D3 lifecycle to
# current cold-operation aliases, then admits two or more independently bound
# lifecycle runs to the same unchanged generic R32-R35 spine.
apc adapter bridge-client-flow-lifecycle \
  --forge-store /absolute/path/to/forge-store \
  --forge-input FORGE_INPUT_SHA256 \
  --topology /absolute/path/to/declared-lifecycle-binding.json \
  --run LIFECYCLE_RUN_ID --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/client-flow-lifecycle-bridge.json --json
# B5I1B1-A/B/C performs a fresh brokered authenticated compile, signs the
# deployment witness, anonymously refetches the exact public JavaScript bytes,
# and stores one signed publisher-storage-compliant forge capsule. A query-free
# same-origin script locator learned after login is reusable only after this
# zero-cookie, no-redirect, exact-byte corroboration; cross-origin or
# query-bearing private locators refuse before anonymous traffic.
local-agent credentials apc --ref keevault://ENTRY --scheme form -- cold \
  --url https://application.example/dashboard --profile registered-profile \
  --intent 'compile the current reversible lifecycle' \
  --deployment-witness-output /absolute/new/path/to/deployment-witness.json \
  --deployment-revalidation-output /absolute/new/path/to/public-revalidation.json \
  --deployment-forge-store /absolute/path/to/authenticated-forge-store
# A fresh process revalidates the capsule, then calls the same B5I0 bridge.
apc adapter bridge-authenticated-client-flow-lifecycle \
  --forge-store /absolute/path/to/authenticated-forge-store \
  --forge-input AUTHENTICATED_FORGE_INPUT_SHA256 \
  --topology /absolute/path/to/declared-lifecycle-binding.json \
  --run LIFECYCLE_RUN_ID --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/authenticated-client-flow-lifecycle-bridge.json --json
apc adapter admit-client-flow-lifecycle-spine \
  --bridge /absolute/path/to/first-client-flow-lifecycle-bridge.json \
  --bridge /absolute/path/to/second-client-flow-lifecycle-bridge.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --graph /absolute/path/to/fresh-current-declared-graph.json \
  --lifecycle /absolute/path/to/fresh-current-declared-lifecycle.json \
  --output /absolute/new/path/to/client-flow-lifecycle-spine-entry.json --json
# C2 retains authenticated provenance across multi-run admission. Each
# --forge-input is paired by position with one --run. The topology contains
# only graph + lifecycle. APC derives an exact-one HTTP protocol-shape mapping;
# the settled graph remains the sole owner of runtime argument/response value flow.
apc adapter admit-authenticated-client-flow-lifecycle-spine \
  --forge-store /absolute/path/to/authenticated-forge-store \
  --forge-input FIRST_AUTHENTICATED_FORGE_INPUT_SHA256 \
  --forge-input SECOND_AUTHENTICATED_FORGE_INPUT_SHA256 \
  --run FIRST_LIFECYCLE_RUN_ID --run SECOND_LIFECYCLE_RUN_ID \
  --topology /absolute/path/to/declared-lifecycle-topology.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --graph /absolute/path/to/fresh-current-declared-graph.json \
  --lifecycle /absolute/path/to/fresh-current-declared-lifecycle.json \
  --output /absolute/new/path/to/authenticated-lifecycle-spine-entry.json --json
# C3 wraps that unchanged C2 product with independently recomputable request
# value-flow proofs. Its scoped mapping authority covers only
# typed_request_value_flow. Historical live-shadow preconditions always require
# a separate fresh admission; C3 grants no execution authority.
# D0 additionally accepts one separately signed direct account-equivalence
# proof per positional source/run tuple. Prototype issuer trust is pinned only
# by the fixed passwd-home, owner/mode-checked trust path at
# ~/.local/state/apc/broker-account-equivalence-trust.json; $HOME cannot redirect
# it and there is no caller trust-path flag. Symlinks, hard links, unstable
# reads, and ordinary path replacement refuse. This pathname mechanism is not
# a hostile-same-UID security boundary; D4 requires broker-controlled inherited
# descriptor or authenticated IPC identity. A separate environment override is
# accepted only for explicit all-numeric-loopback conformance. Omit these flags
# to retain the exact C2/C3 v1 behavior.
apc adapter admit-authenticated-client-flow-lifecycle-value-flow \
  --forge-store /absolute/path/to/authenticated-forge-store \
  --forge-input FIRST_AUTHENTICATED_FORGE_INPUT_SHA256 \
  --forge-input SECOND_AUTHENTICATED_FORGE_INPUT_SHA256 \
  --run FIRST_LIFECYCLE_RUN_ID --run SECOND_LIFECYCLE_RUN_ID \
  --account-equivalence /absolute/path/to/first-direct-account-proof.json \
  --account-equivalence /absolute/path/to/second-direct-account-proof.json \
  --topology /absolute/path/to/declared-lifecycle-topology.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --graph /absolute/path/to/fresh-current-declared-graph.json \
  --lifecycle /absolute/path/to/fresh-current-declared-lifecycle.json \
  --output /absolute/new/path/to/authenticated-lifecycle-value-flow.json --json
# The spine command accepts the same paired --account-equivalence flags. D0
# verifies only a trusted issuer's equality claim over supplied private bytes;
# it records zero provider-observation requests and no acquisition-receipt proof.
# Broker-owned acquisition/issuance and the operational broker trust channel,
# shipped security-intent erasure/materialization, real-origin qualification,
# live-shadow, capability, warm-installation, and dispatch remain separate gates.
# EXP144 performs the same exact source/topology/evidence join directly from a
# validated publisher-SDK lifecycle candidate and completed durable run. The
# journal supplies the opaque account binding; no account or credential value
# is accepted on this command line.
apc adapter bridge-protocol-lifecycle \
  --candidate /absolute/path/to/publisher-sdk-lifecycle-candidate.json \
  --run LIFECYCLE_RUN_ID --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/protocol-lifecycle-bridge.json --json
apc adapter admit-protocol-lifecycle-spine \
  --candidate /absolute/path/to/publisher-sdk-lifecycle-candidate.json \
  --bridge /absolute/path/to/first-protocol-lifecycle-bridge.json \
  --bridge /absolute/path/to/second-protocol-lifecycle-bridge.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --graph /absolute/path/to/fresh-current-declared-graph.json \
  --lifecycle /absolute/path/to/fresh-current-declared-lifecycle.json \
  --output /absolute/new/path/to/protocol-lifecycle-spine-entry.json --json
apc adapter reconcile \
  --run FIRST_RUN_ID --run SECOND_RUN_ID \
  --journal /absolute/path/to/attempts.sqlite \
  --output /absolute/new/path/to/replay-verified-adapter.json --json
apc adapter minimize \
  --run FIRST_RUN_ID --run SECOND_RUN_ID \
  --journal /absolute/path/to/attempts.sqlite \
  --output /absolute/new/path/to/replay-minimized-adapter.json --json
apc adapter falsify \
  --run FIRST_RUN_ID --run SECOND_RUN_ID \
  --journal /absolute/path/to/attempts.sqlite \
  --output /absolute/new/path/to/adversarially-falsified-adapter.json --json
# R43F-1: the same two commands accept completed declared/correlated runs.
# minimize may report zeroDeletionFixedPoint=true for an already-tight program;
# falsify reports exhaustive correlation and cleanup-provenance coverage without
# issuing target requests or serializing response values.
apc adapter check-current \
  --falsification /absolute/path/to/adversarially-falsified-adapter.json \
  --graph /absolute/path/to/fresh-current-graph.json \
  --lifecycle /absolute/path/to/fresh-current-lifecycle.json \
  --output /absolute/new/path/to/current-evidence-check.json --json
# R43F-2: check-current also accepts the R43F-1 declared/correlated artifact.
# It compares the complete correlation and declared lifecycle, then requires
# exact portable-program reprojection. A match permits only the R36 shadow;
# it issues no target request, capability, promotion, or warm-reuse authority.
# After all four lifecycle-step calls used the paired R36 shadow flags:
apc adapter shadow-lifecycle \
  --run RUN_ID \
  --current-check /absolute/path/to/current-evidence-check.json \
  --journal /absolute/path/to/attempts.sqlite \
  --output /absolute/new/path/to/complete-lifecycle-shadow.json --json
# For a shadowed application action, the successful execute-action already
# stored its receipt in the journal:
apc adapter shadow-action \
  --job ACTION_JOB_ID \
  --current-check /absolute/path/to/action-current-evidence-check.json \
  --journal /absolute/path/to/action-attempts.sqlite \
  --output /absolute/new/path/to/action-live-shadow-trial.json --json
# Lifecycle trial files contain schema, journal, runId, currentCheck, and
# deploymentWitness. Action trial files use
# apc-application-action-independent-trial-input.v1 and jobId instead of runId.
# Relative paths resolve from that trial file's directory.
apc adapter propose-promotion \
  --trial /absolute/path/to/independent-trial-a.json \
  --trial /absolute/path/to/independent-trial-b.json \
  --trust /absolute/path/to/deployment-witness-trust.json \
  --output /absolute/new/path/to/adapter-promotion-proposal.json --json
apc adapter init-promotion-key \
  --promotion-key /absolute/path/to/adapter-promotion-ed25519.json \
  --trust-output /absolute/new/path/to/adapter-promotion-trust.json --json
# Supply all nine input×deployment trial descriptors. The negative descriptor
# points to falsification, currentGraph, and currentLifecycle JSON artifacts.
apc adapter promote \
  --trial /absolute/path/to/trial-i0-d0.json \
  --trial /absolute/path/to/trial-i0-d1.json \
  --trial /absolute/path/to/trial-i0-d2.json \
  --trial /absolute/path/to/trial-i1-d0.json \
  --trial /absolute/path/to/trial-i1-d1.json \
  --trial /absolute/path/to/trial-i1-d2.json \
  --trial /absolute/path/to/trial-i2-d0.json \
  --trial /absolute/path/to/trial-i2-d1.json \
  --trial /absolute/path/to/trial-i2-d2.json \
  --trust /absolute/path/to/deployment-witness-trust.json \
  --negative /absolute/path/to/artifact-drift-control.json \
  --policy /absolute/path/to/promotion-policy.json \
  --promotion-key /absolute/path/to/adapter-promotion-ed25519.json \
  --capability-key /absolute/path/to/capability-ed25519.json \
  --promotion-journal /absolute/path/to/promotions.sqlite \
  --output /absolute/new/path/to/promoted-adapter.json --yes --json
apc adapter verify-promotion \
  --promotion /absolute/path/to/promoted-adapter.json \
  --promotion-key /absolute/path/to/adapter-promotion-ed25519.json --json
# A broker/conformance launcher supplies the private credential descriptor.
# All four adapter inputs are required together; --execute-read is incompatible.
APC_CONFORMANCE_LOOPBACK=1 apc cold-job \
  --url http://127.0.0.1:PORT/launch \
  --credential keevault://OPAQUE_REFERENCE \
  --credential-origin http://127.0.0.1:IDENTITY_PORT \
  --auth-origin http://127.0.0.1:PORT \
  --auth-origin http://127.0.0.1:IDENTITY_PORT \
  --intent 'validate the promoted lifecycle in this session' \
  --set desiredState=desired --set externalId=client-42 --set initialState=initial \
  --adapter-promotion /absolute/path/to/promoted-adapter.json \
  --promotion-trust /absolute/path/to/adapter-promotion-trust.json \
  --current-graph /absolute/path/to/current-graph.json \
  --current-lifecycle /absolute/path/to/current-lifecycle.json --json
# D3/D4 source-derived application-family lane. Capture/discovery/baseline has
# already emitted one current forge input and TOPOLOGY.json. Compile one fresh
# zero-request plan per concrete value; never reuse plan A for B and never
# rebuild the topology merely to change a value.
apc adapter plan-authenticated-client-flow-lifecycle \
  --forge-store /absolute/path/to/authenticated-forge-store \
  --forge-input AUTHENTICATED_FORGE_INPUT_SHA256 \
  --topology /absolute/path/to/TOPOLOGY.json \
  --set temporaryName=apc-d4-trial-a \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/plan-a.json --json
local-agent credentials apc \
  --ref keevault://OPAQUE_REFERENCE --scheme form -- cold-lifecycle \
  --url https://application.example/home --profile REGISTERED_PROFILE \
  --intent 'create one temporary owned object, prove it, then remove it' \
  --set temporaryName=apc-d4-trial-a \
  --topology /absolute/path/to/TOPOLOGY.json \
  --value-flow /absolute/path/to/plan-a.json \
  --journal /absolute/path/to/first-trial.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/first-trial-result.json --yes
apc adapter plan-authenticated-client-flow-lifecycle \
  --forge-store /absolute/path/to/authenticated-forge-store \
  --forge-input AUTHENTICATED_FORGE_INPUT_SHA256 \
  --topology /absolute/path/to/TOPOLOGY.json \
  --set temporaryName=apc-d4-trial-b \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/plan-b.json --json
local-agent credentials apc \
  --ref keevault://OPAQUE_REFERENCE --scheme form -- cold-lifecycle \
  --url https://application.example/home --profile REGISTERED_PROFILE \
  --intent 'create one temporary owned object, prove it, then remove it' \
  --set temporaryName=apc-d4-trial-b \
  --topology /absolute/path/to/TOPOLOGY.json \
  --value-flow /absolute/path/to/plan-b.json \
  --journal /absolute/path/to/second-trial.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/second-trial-result.json --yes
# Only after two fresh broker sessions and distinct run/evidence identities can
# the evidence-only D4 join emit.
apc qualify-family \
  --journal /absolute/path/to/first-trial.sqlite --run FIRST_RUN_ID \
  --journal /absolute/path/to/second-trial.sqlite --run SECOND_RUN_ID \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/application-family-qualification.json --json
# After MFA continuation reports adapter_validation_ready:
apc auth admit --flow FLOW_ID \
  --manifest /absolute/path/to/symbolic-first-provision-d3.json --json
# After adapter_capability_ready, approve that exact first edge once:
apc auth dispatch --flow FLOW_ID --challenge APPROVAL_SHA256 --yes --json
# After adapter_first_edge_settled, prepare the separately guarded cleanup:
apc auth admit --flow FLOW_ID \
  --manifest /absolute/path/to/symbolic-cleanup-d3.json --json
# After adapter_continuation_ready, approve that exact cleanup once:
apc auth dispatch --flow FLOW_ID --challenge CLEANUP_APPROVAL_SHA256 --yes --json
APC_CONFORMANCE_LOOPBACK=1 apc graph execute-effect \
  --graph /absolute/path/to/compiled-graph.json \
  --settlement /absolute/path/to/settlement.json \
  --manifest /absolute/path/to/d2-manifest.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json --yes --json
apc graph package-application-action \
  --spec /absolute/path/to/application-packaging-request.json \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/application-action-package.json --json
APC_CONFORMANCE_LOOPBACK=1 apc graph execute-effect \
  --package /absolute/path/to/application-action-package.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json --yes --json
# These commands consume a private Bearer packet from a broker launcher.
# The first performs only current security binding + an independent GET and
# stops at the exact challenge. The second repeats those checks before one POST.
# Once an action adapter has passed current evidence, the optional final pair
# freezes one shadow GET before approval and writes its post-settlement receipt.
# Recovery discovers the exact durable post-intent job and performs GET only.
apc application preflight-action \
  --package /absolute/path/to/application-action-package.json \
  --origin https://provider.example \
  --credential keevault://OPAQUE_REFERENCE \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/application-action-preflight.json --json
apc application execute-action \
  --package /absolute/path/to/application-action-package.json \
  --origin https://provider.example \
  --credential keevault://OPAQUE_REFERENCE \
  --preflight /absolute/path/to/application-action-preflight.json \
  --challenge APPROVAL_SHA256 \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/application-action-result.json \
  --candidate-output /absolute/new/path/to/application-action-candidate.json \
  --adapter-current-check /absolute/path/to/action-current-check.json \
  --shadow-output /absolute/new/path/to/action-live-shadow.json --yes --json
apc application recover-action \
  --package /absolute/path/to/application-action-package.json \
  --origin https://provider.example \
  --credential keevault://OPAQUE_REFERENCE \
  --preflight /absolute/path/to/application-action-preflight.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json \
  --output /absolute/new/path/to/application-action-recovery.json \
  --candidate-output /absolute/new/path/to/recovered-action-candidate.json --json
apc public --url https://en.wikipedia.org/wiki/Main_Page \
  --intent "search Wikipedia for compiler construction" \
  --set 'arg0=compiler construction' --json
apc derive \
  --url https://www.shipstation.com/fulfillment/shipping/shipping-rates-calculator/ \
  --intent "get shipping rates from one postal code to another for a one pound package" \
  --set arg0=10001 --set arg1=90210 --set arg2=1 --json
local-agent credentials apc --ref keevault://REF --scheme form -- \
  cold --url https://app.example.invalid/start \
  --credential-origin https://identity.example.invalid \
  --auth-origin https://app.example.invalid \
  --auth-origin https://identity.example.invalid \
  --intent "list overdue tasks" --execute-read
APC_CONFORMANCE_LOOPBACK=1 apc service start --json
APC_CONFORMANCE_LOOPBACK=1 apc job start \
  --url http://127.0.0.1:PORT/ \
  --intent "find the named record and finalize its archive" \
  --set arg0=RecordName --set arg1=sealed --json
apc job approve --job JOB_ID --challenge CHALLENGE --yes --json
apc job resume --job JOB_ID --json
apc job status --job JOB_ID --json
apc service stop --json
APC_CONFORMANCE_LOOPBACK=1 apc idempotency issue \
  --spec /absolute/path/to/issuance.json \
  --output /absolute/new/path/to/proof.json --json
APC_CONFORMANCE_LOOPBACK=1 apc idempotency certify \
  --manifest /absolute/path/to/certification.json \
  --output /absolute/new/path/to/proof.json \
  --evidence-output /absolute/new/path/to/evidence.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json --yes --json
local-agent credentials apc --ref keevault://REFERENCE --scheme form -- \
  idempotency certify-authenticated \
  --login-url https://app.example/start --profile REGISTERED_PROFILE \
  --manifest /absolute/path/to/certification.json \
  --output /absolute/new/path/to/proof.json \
  --evidence-output /absolute/new/path/to/evidence.json \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json --yes --json
# Fixed signed KeeVault D1c grammar. The broker derives --credential and all
# credential/auth origins from REGISTERED_PROFILE and writes KVUWC001 only to fd3.
local-agent credentials apc --ref keevault://REFERENCE --scheme form -- \
  cold-job --url https://application.example/start \
  --profile REGISTERED_PROFILE \
  --intent 'provision the exact compiled resource' \
  --set externalId=client-42 --set state=active \
  --application-package /absolute/path/to/application-package.json \
  --application-security-forge-store /absolute/path/to/forge-store \
  --application-security-forge-input 64_LOWERCASE_HEX_DIGITS \
  --socket /absolute/path/to/coordinator.sock \
  --journal /absolute/path/to/attempts.sqlite \
  --key /absolute/path/to/capability-ed25519.json
# Continue MFA only at the live no-echo prompt, then approve/resume the exact job.
apc job approve --job JOB_ID --challenge CHALLENGE --yes \
  --socket /absolute/path/to/coordinator.sock --json
apc job resume --job JOB_ID \
  --socket /absolute/path/to/coordinator.sock --json
apc idempotency verify \
  --proof /absolute/path/to/proof.json --json
# The EXP27 evaluator still supplies a synthetic private descriptor for its
# generic loopback fixture. The fixed broker accepts only the exact registered
# HTTPS D1c shape above; it does not expose a generic loopback passthrough.
node research/experiments/exp27-cold-action-continuation/src-or-script/run.mjs \
  --output /absolute/new/exp27-result.json
apc decide --state /absolute/path/to/controller-state.json --json
apc decide --state /absolute/path/to/controller-state.json \
  --output /absolute/new/path/to/decision.json --json
```

The first `apc app` command is the R44D/EXP120 independent-family gate. APC
derives the article-list GET from esbuild/Angular functional-interceptor
artifacts, not from a hostname or route adapter. It proves immutable Angular
query-map construction, the exact default query codec, the strict
global-versus-feed path branch, the GET XSRF bypass, and an empty anonymous
branch for optional `Authorization: Token ...`. The measured run proved 17/18
destinations, retained six closed reads, and settled the selected request with
one dispatch, zero replay, and 84/84 independent checks. No credential or
authority header is inferred. The following Juice Shop command remains the
R44C/EXP119 Rolldown/Angular DI family gate.

- `doctor` checks both frozen post-hoc manifests, the 100-point exploratory
  scoreboard, the 37-check independent audit, the non-selectable claim
  boundary, and the exact EXP14/15/16 semantic, byte-provenance, and disposable
  effect/verifier freezes plus saved results. It also verifies the R10
  authentication, R11 runtime-demand, R14 verified-action, R15 cold-action, and
  R16 real-public-interaction and R17 shipped-JavaScript protocol manifests.
- `self-test` runs the CLI, runtime-demand, authentication, frozen-controller, equivalence-controller,
  semantic/verifier, and independent-auditor regression suites.
- `analyze` invokes exact Wakaru 1.8.0 and Jelly 0.13.0 components on a local
  JavaScript bundle. On macOS both run under an OS-enforced network deny. With
  `--intent`, a bounded Babel-parser pass interprets supported imports,
  arguments, concatenation/templates, standard URI encoders, JSON objects,
  returns/await, response selection, and fetch wrappers. It ranks all recovered
  exports, reports ambiguity, and emits serializable request/value/response
  facts with exact original-byte anchors. When the return predicate supports it,
  analysis also emits an identity-bound independent-verifier candidate and an
  explicitly non-authoritative effect model. It never executes target code and
  never emits an executable capability.
- `demand` runs the same normalization path and statically classifies unbound
  names against pinned Webref 3.82.1 and an ECMAScript vocabulary. It reports
  capture-only host needs, forbidden Node-style ambient authority, and unknown
  runtime names. It does not implement those APIs, prove reachability, or run
  target code.
- `compile` accepts arbitrary public HTTPS sites through a credential-free
  `public-session://` opaque acquisition scope, or numeric-loopback HTTP(S)
  through the separate `loopback-session://` test provider. Neither route
  imports an authenticated user session. Public acquisition may retain newly
  issued anonymous site cookies inside its own acquisition scope; it is not
  the cookie-omitting action transport. It performs GET-only one-hop-policy
  acquisition, parses HTML with direct tokenizer callbacks rather than a DOM,
  follows only explicit same-origin script/preload edges, enforces 16-artifact,
  8 MiB compressed, 32 MiB decoded, redirect, timeout, and header limits, then
  runs the static analyzer. It stores only hashes and phase metadata in a
  mode-0600 full-sync SQLite journal. It never attaches credentials or dispatches
  a recovered application request. The reused public transport's 4 MiB
  compressed / 16 MiB decoded caps are stricter than the compile provider's
  8 MiB / 32 MiB ceiling.
- `app` is the installed cold public-application compiler. It DNS-pins public
  destinations, acquires bounded HTML/script/module/source-map graphs, lifts
  relevant `sourcesContent` one map at a time, requires exact source/generated
  map round trips, and visibly falls back to direct bundles. It indexes generic
  HTTP operations and selects only above a minimum evidence score and unique
  margin. `--execute-read` lowers a destination-exact plan through the R19 fixed
  ProofState and signed capability, commits a one-use read permit and exact
  request intent before dispatch, can bind a later request from an Arazzo-checked
  observed JSON scalar, and independently verifies response bytes. It never
  executes page code and has no credential, POST, or mutation authority. When
  static extraction ends in a typed operation/destination gap, R20 may inspect
  at most two literal same-origin OpenAPI-description URLs already present in
  acquired artifacts. `@apidevtools/swagger-parser` validates the bounded JSON
  with external references disabled. Only uniquely ranked, non-risky GETs with
  closed path/query inputs, JSON success, one exact destination origin, and
  anonymous or fixed-public-User-Agent security may reach ProofState. A single
  schema-guided repair converts an invalid empty security-requirement array to
  the OpenAPI empty-object form and records the repair digest. Description and
  native-fetch candidates use the same signed destination-proof seam.
  R44G-E-B5I1A also closes finite publisher-declared Webpack/Module Federation
  packaging without running the container. One unambiguous top-level active-app
  name may select its registered `remoteEntryUrl`; literal public paths,
  chunk-hash maps, module-factory aliases, and `runtime.e(<literal>)` demands
  may then add exposed chunks. External scripts, the active remote, and exposed
  chunks outrank inline/preload noise under the unchanged 24-artifact,
  72-frontier, and 32 MiB limits. Calls, getters, spreads, computed demands,
  missing map entries, ambiguous active registrations, and budget overflow
  refuse. EXP142 reached the current public DigitalOcean registration
  application chunk and seven operations without credentials, browser, DOM,
  target execution, or mutation authority; authenticated lifecycle
  qualification remains gated.
- `public` accepts a public HTTPS entry page, a read/search/forecast/estimate/
  quote intent, and typed arguments. It validates and DNS-pins every public
  destination, sends no ambient credentials or cookies, tokenizes forms without
  a DOM, selects one native GET form, binds arguments, dispatches exactly that
  GET, and verifies the changed response. It refuses private DNS, capability
  URLs, effect intents, password/file controls, POST, JavaScript-only behavior,
  ambiguous bindings, negative pages, and responses that are not independently
  input-dependent. It does not execute page code or claim mutation safety for
  arbitrary GET endpoints.
- `derive` accepts the same public URL/intent/typed-argument shape but does not
  dispatch. It selects bounded same-origin script artifacts from lexical/form
  evidence, parses without execution, and derives supported `fetch` URL,
  method, headers, JSON body/value dependencies, conditional body assignments,
  decoder, and response projections. Exact byte anchors and equivalent source/
  build derivations are retained. Opaque or ambiguous expressions fail closed.
  Every POST is classified `unknown_post_requires_policy`; the command grants
  no effect or production dispatch authority.
- `cold` is launched by the fixed KeeVault broker, not directly with plaintext
  credentials. The broker pins the target/profile/origins and passes one
  `KVUWC001` form packet over inherited descriptor 3. APC performs bounded raw
  HTTPS form, MFA, hidden SAML/WS-Federation continuation, cookie handling, and
  feeds the resulting opaque session into the same R18 artifact graph used by
  `app`. Same-origin artifacts retain session ownership; directly evidenced
  cross-origin HTTPS artifacts are fetched without credentials. The result has
  the same operation/transition/provenance semantics and a canonical artifact-set
  digest. With explicit `--execute-read`, a destination-exact GET plan crosses
  the R19 signed read-capability and durable one-use permit path in the same
  opaque session. Framework-client relative URLs are refused until their
  configured base/interceptor path is proved. This occurs without PFC, a
  browser, DOM, or target-code execution. It returns no credential or cookie
  value and exports no session.
- `cold-job` retains the R15 coordinator handoff surface, but its engine origin
  policy now accepts arbitrary operator-supplied HTTPS targets and credential
  origins. `APC_CONFORMANCE_LOOPBACK=1` is needed only for plaintext numeric
  loopback tests, not external HTTPS. A broker-style `KVUWC001` descriptor is
  still required. It duplicates the already-open
  descriptor directly into fd 3 of a detached APC coordinator; it does not
  encode credential bytes into argv, environment, disk, or IPC. The coordinator
  closes fd 3 after the one read and retains the resulting cookie jar only in
  memory. The cold-flow engine independently rechecks the request-derived
  origin and transport policy, including in hidden child mode. `--execute-read` selects the
  R19 read lane after MFA instead of the legacy loopback mutation lane. R40's
  four atomic adapter flags instead select non-authoritative authenticated
  validation: signature/current evidence/account/session/owner/typed inputs
  must all match, the first frontier is privately materialized, and the result
  is `adapter_validation_ready` with `dispatched=false`. The generic
  caller-shaped loopback form remains absent from KeeVault. The installed
  broker now exposes one narrower D1c union only: a registered profile-bound
  HTTPS target, intent/typed sets, distinct absolute package/forge/socket/
  journal/key paths, and one lowercase SHA-256 forge ID. It derives the opaque
  credential and origins and rejects caller-supplied policy flags, duplicates,
  aliases, relative paths, and path collisions.
- `auth status` reads a sanitized durable phase for an opaque flow ID. `auth
  continue` accepts no `--code` flag: it reads one bounded value from the local
  terminal or EXP27 conformance pipe and sends it once through the private
  socket under the exact expiring challenge. Wrong, stale, and repeated
  challenges fail before an authentication request. The value is never emitted
  or persisted. Immutable JavaScript string erasure is not claimed.
- `auth admit --flow ID --manifest FILE` is the iterative one-phase capability
  gate. At `adapter_validation_ready`, R41 accepts only the symbolic first-
  provision D3 manifest matching the live R40 invocation; one fresh GET must
  prove absence. At `adapter_first_edge_settled`, R43F-10 accepts only the
  exact declared next phase, verifies the prior receipt/cursor/evidence chain,
  restores response-derived identity from sealed state, and performs one fresh
  owned-state GET. Each call emits one signed capability and approval and never
  dispatches the mutation.
- `auth dispatch --flow ID --challenge SHA256 --yes` is the iterative one-use effect
  gate. It accepts no URL, manifest, intent, account, session, or typed values;
  those are already privately bound. It consumes only the exact phase-held
  approval through one journaled execution/continuation ID, reuses the same child for
  durable intent, one mutation maximum, independent readback and settlement,
  and returns a value-free execution receipt. Repeating a settled command is
  inert. R43F-9 settles provision and stops before phase two. R43F-10 requires
  a distinct continuation row and second approval for cleanup, settles only on
  independent 404/410 absence, and completes the parent/auth flow. The first-
  edge permit cannot substitute for the cleanup permit.
- `service` starts, inspects, or stops a same-user coordinator behind a
  mode-0600 Unix socket in a mode-0700 state directory. The coordinator owns
  the private session, signed-capability key, in-memory response state, and
  durable SQLite job journal. A client disconnect does not lose the job. A
  coordinator OS-process restart always loses private transport material and
  the ephemeral P1 root. Separately, the local numeric-loopback P1 construction
  can replace an owner instance inside one still-live process when both
  instances receive the same explicitly injected ephemeral checkpoint keyring.
  Under that conformance-only construction an ambient-cookie owner can be
  reconstructed before listen and normal protected read responses are
  checkpoint-fenced; the dedicated live-response suite passes 27/27 and its
  affected nine-file gate passes 153/153. J0/J1 additionally make every headed
  checkpoint, authentication-event, and operation-frontier change extend one
  immutable same-file shadow revision; the four-file authority gate passes
  78/78. J2-A/J2-B/J2-C add the process-local authority CAS, opt-in
  pending/externalized journal outbox, and exact startup/restore/visibility/
  close reconciliation driver. Their keyring, journal, and integrated focused
  gates pass 9/9, 13/13, and 30/30; the combined authority gate passes 85/85
  and the affected gate passes 242/242. The installed `session` surface still
  has no externalization or device-custody resume grammar: the programmatic
  coordinator option defaults to `false`, no CLI flag enables it, and an OS-
  process restart requires a fresh brokered `session reauth` generation. The
  current opt-in proof is same-process numeric-loopback conformance with one
  injected in-memory ephemeral keyring, not device or multiprocess authority.
  Native custody, keyring scope enumeration, durable generation nonreuse, and
  fixed restart grammar/tests are next. Bearer material is never checkpointed.
- `job start` is accepted only when `APC_CONFORMANCE_LOOPBACK=1` reached both
  the launching client and coordinator. It runs ordinary URL compilation,
  lowers only a complete exact-provenance graph with safe prerequisite reads,
  exactly one mutation, and one independent readback, then returns an
  operation-bound approval challenge. Arguments are positional `arg0`,
  `arg1`, and so on because v1 cannot yet prove source parameter names.
- `job approve` requires the exact unexpired challenge and explicit `--yes`.
  Approval mints a random in-memory one-use permit; it is not a reusable bearer
  token. `job resume` first records and FULL-syncs the exact capability,
  operation, request, session, approval, argument, and effect bindings, then
  performs one mutation transport call and an independent identity/state
  readback. Its terminal outcomes are `verified`, `verified_no_effect`, or
  `unknown_outcome`. A duplicate resume returns the recorded settlement and
  never repeats a possible mutation. If the attempt intent commits but the job
  transition is interrupted, APC burns the permit, accepts exactly one matching
  post-intent binding, repairs only the missing job-intent record, and performs
  readback without redispatch. D1b additionally requires its frozen recovery
  marker and one equal join digest across the current job and every reached
  job/attempt approval, intent, dispatch, outcome, and settlement record; D1a
  requires the marker and every join field to be absent.
  `job status` reads the durable public
  receipt without accepting changed arguments or operation details.
- `idempotency issue` reacquires every publisher evidence artifact, refuses
  redirects or digest drift, streams each response under a 2 MiB hard bound,
  validates the duplicate/mismatch/concurrency/timeout/cardinality observation,
  and seals a fresh account- and operation-scoped proof for at most 24 hours.
  `idempotency verify` checks that proof against the coordinator key. A v2 dev
  manifest may use it for exactly one POST/PATCH operation through the D2
  effect gate, including a canonical public credential-free HTTPS binding.
  APC owns and injects one proof-derived deterministic UUID header,
  binds only its digest into public evidence, performs one durable dispatch,
  and settles ambiguity through independent readback without automatic retry.
  The CLI currently validates entered observation evidence; a real-site
  certification run should use `certify` instead.
- `idempotency certify` is the R25 raw-witness path. A strict ten-minute
  manifest names three initially unused resources, one common operation
  family, exact JSON mutation/readback shapes, identity/state/cardinality JSON
  Pointers, six dispatches, at most three effects, and explicit `--yes`. APC
  uses a two-connection mediated session and FULL-sync journal to derive the
  duplicate, changed-body, concurrency, and timeout claims from transport and
  independent readbacks, then writes the evidence and signed R24 proof. The
  exact manifest root can never run twice. The command accepts an operator-chosen
  public HTTPS origin through the generic pinned transport; plaintext numeric
  loopback remains an explicit conformance option. Unsupported provider semantics
  still cannot earn a proof merely because the transport accepts the origin.
- `idempotency certify-authenticated` is the R26 broker-owned version of the
  same certifier. The installed fixed KeeVault grammar selects a registered
  profile, derives the credential and allowed origins, passes one `KVUWC001`
  packet over inherited descriptor 3, and requires distinct absolute artifact
  paths plus explicit `--yes`. APC binds the manifest to an opaque account ID,
  performs rendererless login/MFA/SAML, and exports neither cookie nor session.
  Publisher evidence and every certification request are destination-checked;
  HTTPS traffic is DNS-pinned. The timeout trial uses a destination-locked,
  one-shot in-process relay that passes request bytes and resets only after the
  first response bytes, producing a public redacted fault witness and no
  redispatch. Independently operated provider semantics, compiled disposable
  resource provisioning/cleanup, process-loss resume, and production mutation
  authority remain gated.
- `graph compile` validates a strict `apc-operation-graph-candidate.v1` and
  emits a canonical, content-addressed graph with no dispatch authority. It
  enforces a 12-node/6-effect ceiling, exact typed inputs, explicit response
  dependencies and outputs, one origin, deterministic acyclic order, resource
  ownership, independent effect-readback topology, and never-automatic retry.
  `graph compile-api` acquires one exact public HTTPS JSON/YAML OpenAPI document,
  rejects redirects and external references, validates it with SwaggerParser,
  and compiles the named read steps in an `apc-api-read-workflow.v1` manifest.
  `app --graph-output` emits the same graph shape when the current application
  compiler already has a graph-ready proposal.
- `graph execute-read` accepts only the exact public credential-free account
  binding and at most four bodyless GET nodes. It lowers each node through the
  existing ProofState, signed capability, policy, one-use permit, FULL-sync
  journal, pinned public client, and response verifier. `--history-output`
  makes response history explicit; a fresh process given `--history` replays
  matching verified bytes and performs no network request. It does not execute
  provision, mutate, compensate, or cleanup nodes.
- `graph compile-settlement` binds one exact effect/readback/resource edge to
  named scalar identity and intended-state assertions. Observed truth must come
  from the independent readback; expected truth may be a typed argument,
  literal, or earlier response, never the mutation response. The compiled
  artifact remains non-authoritative, and every failed assertion means
  `unknown`, not inferred `no_effect`.
- `graph compile-lifecycle` binds one exact eight-node alternating lifecycle:
  provision/readback/mutate/readback/compensate/readback/cleanup/readback. It
  requires provider-address and before-state capture, response-derived strong
  generation guards on every later effect, four independent settlement
  contracts, proof-armed compensation, and cleanup absence before completion.
  Its recovery table never dispatches; every next effect still needs a fresh
  exact approval. The artifact has `dispatchAuthority=false`.
- `graph execute-effect` is the R28B agent-facing effect surface. With
  explicit `--yes`, it signs exactly one D2
  idempotent provision→GET-readback graph, verifies the current provider-key
  proof and unused identity, obtains an exact approval, journals durable intent,
  dispatches once, and settles from independent identity/state readback. Its
  recovery record contains no dispatchable mutation body or raw idempotency
  key, so post-intent restart is readback-only. Public HTTPS uses the generic
  credential-free transport; `APC_CONFORMANCE_LOOPBACK=1` is needed only for
  the plaintext loopback fixture. This command is not a general authenticated
  effect or D3 lifecycle command, and no independent live provider is qualified
  by these source changes.
- `graph package-application-action` is the R43F-21 compiler bridge. It accepts
  the exact R43F-20 hypothesis set, publisher relationship set, and lowering;
  checks the signed provider-idempotency proof against the installed key;
  requires the related same-account GET to declare `404`; and emits one
  self-contained `apc-application-dev-action-package.v1` with the existing D2
  manifest. R43F-22 additionally requires the package to retain the exact
  value-free security-preflight artifacts that reproduce authenticated
  lowering. `graph execute-effect --package` consumes that artifact through
  the R28B effect kernel. Packaging performs no request and grants no
  dispatch authority without the execution-time account, proof, and approval.
- `application preflight-action` consumes the private Bearer packet only inside
  `BrokerBearerMediatedSession`, rebinds the compiled Bearer/cookie recipes to
  that exact session, reruns lowering, performs the independent 404 GET, and
  stops at an Ed25519-signed short-lived exact challenge with zero mutations.
  `application
  execute-action` requires that challenge and explicit `--yes`, recreates the
  same opaque session scope, repeats security binding and the GET, and permits
  the existing action engine to dispatch once only if the complete action
  projection is unchanged.
  R43F-29 optionally accepts the paired `--adapter-current-check` and
  `--shadow-output` flags. The current check and exact shadow request are
  validated before approval. Only after the primary POST and independent
  settlement GET verify does one signed read-only capability consume one
  durable permit for one extra bodyless GET in the same broker session. Its
  projection/settlement comparison cannot change the primary result and grants
  no mutation, promotion, or warm authority. The commands are implemented and
  conformance-tested;
  the fixed KeeVault D1c grammar is installed, while a broker-to-APC public-HTTPS
  run and an independent real-origin result are not yet claimed. `application
  recover-action` validates the signed preflight and historical package and
  deterministically locates one exact durable post-intent attempt. A pending
  verdict registers a broker wrapper containing only the compiled GET route and
  may perform exactly one readback; it cannot dispatch the POST. A durable
  outcome or settlement instead uses an exact origin/account/scope-bound
  identity-only finalizer whose preflight, acquire, and dispatch paths are
  unavailable, importing the existing verdict with zero target I/O. New
  executions atomically commit the outcome, evidence loop, attempt settlement,
  and terminal job; a fault before that transaction can repeat one GET, while a
  fault after it replays without target I/O or duplicate records. If an authenticated
  private response projection is unavailable after terminal child settlement,
  the lifecycle parent halts unknown rather than advancing. Expiry prevents a
  new write but does not erase the narrowly bounded recovery authority created
  by an earlier durable intent.
- `cold-job` with the four action-adapter files plus `--idempotency-trust`
  installs the R43F-35 broker/CLI path. After rendererless login and the
  `auth continue` MFA pause, `auth admit --idempotency-proof` performs current
  provider-proof requalification and the absence guard. `auth dispatch --yes
  --candidate-output` consumes the exact approval once, uses the sole action
  executor, settles by independent GET, and writes a value-free candidate.
  Repeated admission refuses and repeated dispatch returns durable state
  without another mutation. This `cold-job` surface is proven under the
  broker conformance envelope. R43F-36F2/EXP110 also proves the exact distinct
  guard → create → correlated collection-readback form under that installed
  route, including a lost create response and zero redispatch. The separate
  fixed provider lifecycle crosses one independently operated origin in
  R43F-36F1/EXP109; broader family validation remains the R43F-36F3+ ladder.
- `cold-job --application-package FILE` is the R43F-36F4/EXP112 installed
  cold application-action surface. The package must match the coordinator
  signer, broker-derived account, origin, intent, and typed arguments, and is
  mutually exclusive with `--execute-read` and promoted-adapter inputs. After
  rendererless form login, SSO, and OTP, the same authenticated session owns
  the HttpOnly cookie and value-free HTML-meta token recipe. APC stops at exact
  approval, rereads the material source before durable intent, dispatches at
  most one mutation through `VerifiedActionEngine`, settles independently, and
  permits `adapter forge-action` to emit a zero-request candidate. For a
  shipped-source-proved ambient-cookie action, D1c additionally requires the
  paired `--application-security-forge-store DIR` and
  `--application-security-forge-input SHA256`. The coordinator opens the store
  existing-read-only and, before reading fd3, reconciles the nested signed
  witness, package, graph, target origin, exact broker account, lifetime, and
  source-derived Fetch contracts. It rechecks expiry after MFA, binds effect
  `include` and readback `omit` routes, automatically obtains the engine
  attestation, binds the signed aggregate join, and exposes approval only then.
  Durable intent consumes that join before one cookie-lease POST; independent
  `omit` readback sends no Cookie and ignores `Set-Cookie`. EXP156 proves this
  installed numeric-loopback path plus precredential account/lineage and
  injected-clock freshness refusals. A literal fixed-broker→APC public-HTTPS
  run and independently operated MFA SPA write remain the next family gates.
- `cold` and `cold-job` now include the R43F-36F5/F5B/F5C/F5D/F5E response-driven
  authentication compiler. From only the current no-form SPA document and its
  shipped artifacts, APC recovers routed AMD view models/views and can lower
  three bounded current-recipe motifs: JSON response to a UTF-8/base64 hidden
  form, query-bound factor metadata to one required terminal field, and a
  query-bound return JSON object to one response-described hidden form. Each
  producer/consumer/sink relationship must be unique; every runtime value is
  bounded and private. The current POST commitment provides invocation-local
  duplicate suppression only: its private HMAC omits the HTTP method, its key
  and commitment set are lost on restart, and the metadata and return producer
  GETs have no request commitment. F5D also recognizes the generic helper-
  returned hidden-input shape used by current shipped code: the helper must be
  unique and parameter-free, create and return the exact hidden input, and bind
  its name/value before the recognized form appends it.
  F5E's current projection admits two observed production-equivalent minifier
  shapes under strict structural predicates: an immutable lexical
  `window.location.origin` prefix on the literal return path, and a locally
  declared form assigned on its create fallback. A retained but unused
  `Object.keys` index parameter is allowed; using it refuses. These predicates
  do not make the projection lossless.
  For these response-driven read profiles, the installed KeeVault grammar
  passes through only the cold `--execute-read` switch and rejects duplicates;
  the separate exact D1c package/forge union does not widen them. EXP113-116B
  pass. The operated flow accepted a fresh factor submission and reached the
  return shell; its exact current main bundle and routed consumer produce one
  producer recipe and one form recipe under the guarded projection. EXP183
  proves the frozen pre-guard projection lossy: removing the derived `unescape`,
  metadata action sink, first-path-segment transform, return JSON decode, or
  return hidden-input type left its historical recipe unchanged. Guard commit
  `d5cbf2e` and EXP184 (`4d07432`) now refuse the 103-case semantic matrix,
  including those five historical collisions and 98 other semantic mutations,
  plus one separately counted supplemental duplicate-`cid` append. Ten
  compatibility cases are separate, for 114 total generated variants; all ten
  are benign sibling-scope conservative false refusals. The five accepted
  `JSON.stringify` recipe bytes remain unchanged. The historical runtime
  observations remain, but neither recipe equality nor finite guard closure is
  complete static proof. EXP183's stronger IR is synthetic and EXP184 supplies
  no executable capability, durable replay/cursor, P2 origin role, authority, or
  production coverage. A fresh rotating factor value is still required to
  qualify the final target transition. This path grants authenticated read
  compilation only and no application mutation authority.
- R44B/EXP118 adds opt-in signed warm planning to `app` and `cold` through
  `--warm-store DIR`. Optional `--journal FILE` and `--key FILE` pin the durable
  read journal and Ed25519 signer. Conditional validators are representation-
  exact; a `304` admits local bytes only after size/SHA verification. The cold
  broker exports no session material—only an HMAC-keyed opaque account/origin
  scope and exact current request variant—so verified bytes may rebind across
  same-account session rotation but never across accounts. The signed plan binds
  current evidence, artifact, compiler/tactic/verifier/policy, origin, URL,
  intent, arguments, and account scope. It contains no capability, permit,
  credential, cookie, or dispatch authority. Every `--execute-read` invocation
  re-lowers the plan, creates a fresh permit and durable attempt, performs a live
  GET, and verifies the response. EXP118's two-process public run was 44.452%
  faster with three CAS hits; it retained the result/capability identity while
  using distinct attempt and permit IDs, and passed 46/46 independent checks.
  Warm adapter reuse, execution-capability reuse, and authenticated real-origin
  warm settlement remain unpromoted.

  R44E/EXP121 replaces the warm build's curated file list with exact transitive
  ESM closures for build, tactics, verifier, and policy identity. Publisher
  `no-store` and `Vary: *` remain non-persistable; the current task can complete
  cold with a typed `warm_planning_unavailable` result and zero signed plan.
  EXP121 reused Juice Shop planning with eight CAS hits and fresh authority,
  completed the R44D RealWorld read twice with 22 secondary CAS hits but no
  plan, and invalidated the real signed plan after one copied compiler-leaf
  change. All 57 independent checks passed. Proof-causal omission of unrelated
  third-party artifacts remains gated.

  R44F/EXP122 makes changed-input fallback one bounded acquisition pass instead
  of re-fetching the graph for a second cold compile. APC revalidates the full
  signed transcript, seals every current response in a value-free in-memory
  client, and runs the complete existing compiler offline. A newly discovered
  import or description may use the normal pinned client once, then becomes a
  sealed replay. The old proposal is never used: APC signs the current product
  and lowers a fresh artifact-bound capability and permit even when the selected
  protocol contract is unchanged. On a live JSONPlaceholder analytics drift,
  five current inputs produced five offline snapshot replays and the same exact
  todo request/result; Juice Shop remained the eight-CAS-hit unchanged control.
  The independent verifier passed 42/42 checks and the focused suite passed
  11/11. Selected drift changes the request, competitive ambiguity removes the
  proposal, and no-store, scope, integrity, and budget failures remain typed.
  R44G-A now reuses one bounded semantic family: signed exact-byte direct-
  artifact facts. The installed CLI populates those capsules during cold
  compilation and, on a current-snapshot drift, reuses unchanged facts while
  recompiling changed artifacts before the current global link. EXP123 reused
  five of six facts on live JSONPlaceholder drift, recomputed only the changing
  Google Tag Manager artifact, reproduced the R44F plan contract, and passed
  21/21 independent plus 15/15 focused checks. `warmReuse` exposes
  `proofCausalArtifactFacts` with hit/recompute nodes and explicit false flags
  for source-map, client-flow, description, reconciliation, ranking,
  transition, response, and materialization reuse. All authority remains fresh.

  R44G-B/EXP124 adds `compilerStageAttribution` and
  `proofCausalClientFlow`. Stage observations live only under `warmReuse`; they
  never enter the returned compilation product or signed plan and carry
  `semanticAuthority: false`. The client-flow cache signs the complete link
  result under the exact full artifact root and static-operation digest. It
  reuses no AST, credential, plan authority, capability, or permit, and any
  artifact/operation/context/tactic drift fully recompiles. Publisher
  `no-store` prevents both load and persistence. Across 18 real-family
  installed-CLI compiles, Juice Shop's client-flow stage fell from 1,567.655 to
  45.544 ms median and wall time fell 53.327%; JSONPlaceholder exercised both
  hit and live-drift miss paths; RealWorld exercised the storage refusal. The
  verifier passed 13/13. This is exact-root link reuse, not selective module
  slicing; the agent surface reports those capabilities separately.

  R44G-C/EXP125 makes the installed CLI's public compiler acquisition session
  reuse one existing DNS-pinned Undici agent per origin, up to 32 origins. It
  does not parallelize or pipeline: request, redirect, and cookie mutation order
  remain sequential, and every agent closes when compilation succeeds or
  refuses. A 33rd origin uses the prior ephemeral pinned path. Nine alternating
  real A/B pairs kept every logical request count exact and every one of seven
  comparable semantic products exact. Median acquisition fell 34.078% on Juice
  Shop and 66.342% on RealWorld; aggregate acquisition fell 48.036%. The
  five-origin JSONPlaceholder control produced zero reuse hits. The verifier
  passed 15/15, including an installed `apc app` compile. `apc doctor --json`
  exposes the evidence and distinguishes this
  transport optimization from still-gated parallel acquisition. R44G-D/EXP126
  then adds signed one-pass module influence summaries and safely reuses only
  current-byte-recomputed dependency-free negative leaves. R44G-E-A/EXP127
  extends that boundary to acyclic positive leaves whose complete positional
  syntax, source facts, and dependency edges remain green; it resolves stable
  AST-path selectors against current bytes and rematerializes all evidence
  offsets and hashes before signing the replacement exact root. EXP127 matched
  the clean oracle after 430 rematerializations and refused semantic, position,
  dependency, cycle, tamper, and `no-store` counterexamples. R44G-E-B0/EXP128
  adds an internal durable tactic-query witness plus the first ESM
  module-interface product: 17 closed products and 17,050 witnessed observations
  across three current public shapes passed 14/14 checks. `apc doctor --json`
  exposes that bounded result. It is not a new CLI command or global warm-use
  authority. R44G-E-B1/EXP129 then puts the ordinary compiler's exact-one
  Angular registration and operation-to-injected-sink decisions on those pure
  query seams. Opt-in product tracing matched 71/71 real framework operations
  across the two independent Angular families, kept the non-Angular control
  empty, preserved clean-oracle equality, and passed 17/17. Doctor exposes the
  bounded result; there is still no trace CLI or warm global authority.
  R44G-E-B2/EXP130 adds the first upstream layer: one exact-content-keyed local
  candidate frontier per artifact, including explicit empty frontiers. It
  covered every one of 106 cold Angular registration/sink candidates, detected
  new private sinks and registrations, measured 7.073×–7.953× exact replay,
  and passed 18/18. R44G-E-B2-RESOLUTION/EXP131 then adds a lean module-interface
  product and immutable cross-module binding map. The ordinary B1 compiler now
  consumes resolved provider, injection-helper, and `HttpClient` token facts
  with cold-oracle equality. The corrected retained run resolved 174 binding
  paths, improved Angular reconciliation 1.236×–1.295×, invalidated new private
  sinks and changed selected definitions, and passed 23/23. The first retained
  design remains as a 22/23 performance failure: replaying every dense child was
  slower than cold. `apc doctor --json` exposes both bounded products. Automatic
  global cache installation remains gated. R44G-E-B3-COMPOSITION/EXP132 adds
  an explicit local product for ordered interceptor effects, linked
  destinations, and closed request options. Across the same two Angular
  families it emitted 71 flow facts, rematerialized current selectors, matched
  the B2-only cold oracle, invalidated every applicable semantic carrier, and
  passed 23/23. Full-reconciliation ratios of 0.985× and 0.973× falsified a
  general latency claim, so this unsigned product is not installed from a
  cache. B4/EXP134 retained a fast explicit exact-byte arena but rejected
  unconditional capture and default product construction. B5/EXP135 then
  measured exhaustive production at 3.877×–3.979× cold cost, and EXP136
  rejected a correct but 2.269×–4.514× slower semantic-Merkle adaptation.
  EXP137 promotes the proof-reached alternative: each ordinary `apc app`
  compilation may return
  `compilerByproducts.clientFlowProofReachedSeed`, a detached candidate holding
  exact roots and proved request semantics at no more than 0.9% added cold
  latency across three families. It has no authority and requires strict
  off-path source verification. Lifted evidence outside the acquired set is
  reported as a typed nonfatal unavailable envelope.

  EXP138 installs the explicit off-critical forge surface:

  ```text
  apc app --url HTTPS_URL --intent TEXT \
    --candidate-output CANDIDATE.json --output REPORT.json
  ```

  This cold-only option strictly rechecks the B5E seed (or closes an exact
  inline source-map round trip after a typed B5E gap), synthesizes a
  content-addressed `apc-client-flow-adapter-candidate.v1`, reaches the bounded
  exact-program deduplication fixpoint, and recomputes the full cold oracle
  before writing candidate, replay, and promotion-proposal records. Forge and
  replay make zero target requests. The proposal ends at
  `settled_evidence_loop_then_r31_forge`; it cannot install an adapter, enter
  R31, issue a capability, or dispatch. Ordinary `apc app` calls do not run the
  forge.

  With paired `--api-description` and `--api-selection` inputs, the same cold
  `apc app` path may also return
  `compilerByproducts.publisherProtocolDialect`. EXP145 proves this on current
  `stripe@22.4.0` plus its pinned publisher OpenAPI description: four Product
  operations close through static resource calls, form/query materialization,
  fixed JSON decoding, opaque Bearer intent, and publisher idempotency evidence.
  The dialect is automatic and non-authoritative. It does not fetch a
  credential, issue a target-origin request, or make the operation executable;
  its explicit remaining obligations identify the next generic lowering gate.

  ```text
  apc app --url HTTPS_URL --intent TEXT --execute-read \
    --warm-store DIR --journal FILE --key FILE --json
```

Direct authenticated `cold --warm-store` remains accepted as a diagnostic
surface but currently returns typed warm unavailability for session-private
planning; it is not a successful authenticated warm mode.

The `app` and direct `cold` reliability flags are an explicit default-off outer
shell around the same compiler. On `app`, `pure-cold` forbids warm and optional
semantic inputs; `assisted-evidence` accepts only an
`apc-optional-evidence-audits.v1` file; `fast-warm` requires `--warm-store`;
and `max-reliability` requires both the warm path and `--execute-read`. Direct
authenticated `cold` currently admits only fresh `pure-cold` and
`assisted-evidence`: its session-private warm planning and max-reliability
claims remain unqualified and fail before credential access. Cold reliability
also does not combine with deployment-witness capture.

The audit envelope contains source identity, epoch, typed status, counts and
digests only. Every authority axis must be `false`; scope/correlation,
canonical observation/freshness time, provenance, privacy=`public_metadata`,
retention=`trace_only`, and claim state `observed_only` are mandatory.
Extra/value-bearing fields and numeric confidence refuse. Evidence is recorded
in the causal trace and cannot enter compiler inputs, close proof, attach
authentication, or authorize dispatch. A missing provider is valid in every
admitted mode.

`--reliability-trace FILE` writes a compact value-free
`apc-reliability-trace.v1`. It retains mode, typed source outcomes, warm/CAS
diagnostics, compiler-stage timings, dispatch/verification counts, failure
class and recovery policy, but no URL, intent, arguments, headers, bodies,
cookies or credentials. A typed acquisition/compiler failure still writes the
trace and embeds the same trace in the JSON error diagnostic. No recovery row
authorizes automatic redispatch.
- `graph execute-lifecycle-edge` is the R29B1 agent-facing lifecycle-edge surface,
  with the same generic public HTTPS session selection as `execute-effect`.
  It accepts only `--effect-node mutate` from an exact R29A lifecycle and an
  exact lifecycle-bound `apc-dev-action-manifest.v3`. It first independently
  settles the provision readback, derives its address and current generation,
  obtains request-exact D3 approval, and dispatches one generation-guarded
  reversible mutation through the same `VerifiedActionEngine`. Settlement
  compares the new independent readback with the verified predecessor and the
  intended state; the mutation response is not truth. Recovery after durable
  intent can issue only readback. The command does not automatically advance
  the lifecycle, and refuses compensation or cleanup before dispatch.
- `graph lifecycle-start`, `lifecycle-step`, `lifecycle-resume`, and
  `lifecycle-status` are the R30/R43C-2 durable-parent surface, now routed through
  the generic credential-free transport for public HTTPS as well. One stable
  parent binds the exact graph, lifecycle, account, session, typed arguments,
  and intent. Each `lifecycle-step` can prepare, approve, dispatch, read back,
  and settle only the current edge named by a fresh exact D3 manifest. The R30
  lifecycle has four effects; an R43C-2 declared lifecycle uses its natural
  compiled phase count, including the tested provision/cleanup shape. Its
  pinned path/body constraints are digest-bound inside the lifecycle and reject
  invalid arguments before any request. The parent retains declared scalar
  projections plus child/evidence digests, not raw bodies, headers, cookies,
  credentials, permits, or future mutation requests. A pre-intent restart
  abandons the old approval; a post-intent restart performs only readback or
  imports the already durable child receipt. Any unknown result halts the run,
  and only an independently settled 404/410 cleanup readback completes it.
  R43C-2 passed two pre-intent and eight post-intent restart falsifiers with
  zero duplicate writes, plus deceptive-204 and external-state-drift refusal.
- Paired `--adapter-current-check` and `--shadow-output` flags opt one
  `lifecycle-step` into the R36/R43F-4 shadow gate. APC revalidates the R35 artifact and
  materializes the candidate readback before primary effect approval/dispatch.
  If addressing needs a fresh owned-state guard, APC prepares the primary child,
  imports only that verified read projection, and then freezes the request. Only after the
  ordinary edge settles does it validate the source capability and consume one
  capability-level authorization plus random read permit through the existing
  FULL-sync journal and mediated session. Exactly one extra GET is possible;
  transport ambiguity is terminal and never redispatched. The separate
  `apc-adapter-live-shadow-edge.v1` receipt contains digests and classifications,
  not arguments, values, URLs, headers, bodies, account IDs, or session data.
  `primaryResultAuthority=true` in both match and invalidation. A match may be
  accumulated but itself grants no warm or effect authority. R37 additionally
  records every receipt in an append-only journal row keyed by exact parent run
  and phase before writing the optional receipt file; a lost output file cannot
  erase already durable evidence, and APC never repeats the GET to recreate
  missing evidence.
  R43F-3 also admits a declared body-settlement readback whose response uses
  bounded exact-one correlation. Its receipt binds the full correlation
  contract and records whether live structural correlation succeeded. A
  duplicate or incomplete match invalidates after the single GET. Declared
  terminal-status phases use the R43F-4 status-envelope verifier: the exact
  graph-declared status decides settlement, while response-byte SHA-256 binds
  evidence identity and undeclared body equality is ignored.
- `adapter forge` is the R31 offline candidate surface. It requires a completed
  R30 or R43E declared-lifecycle parent but no session or signing key, performs
  zero network requests, and audits the parent/child/projection/evidence-loop
  bindings before emitting
  `apc-adapter-candidate.v1`. It recompiles the graph and all four settlements
  against `apc:adapter-account-slot`, so concrete account identity, arguments,
  projected values, approvals, permits, headers, and response bodies are not
  copied. R43E declared lifecycles retain their natural phase roles and mixed
  body/status settlement semantics rather than inventing four dummy phases.
  `adapterDigest` identifies reusable structure; `candidateDigest`
  additionally identifies the proof run. The artifact remains unpromoted and
  cannot issue a capability.
- `adapter reconcile` is the R32 offline historical-replay surface. It accepts
  two to sixteen repeated `--run` values from one durable journal, requires one
  structural `adapterDigest` and at least two distinct private argument
  bindings, and replays every request materialization plus portable settlement
  from verified declared projections. It emits
  `apc-adapter-reconciled-candidate.v1`, is invariant to run argument ordering,
  performs zero target requests, includes neither input values nor input
  commitments, and cannot issue a capability. It proves historical
  repeatability only; behavioral minimization, current drift, live shadow, and
  explicit promotion remain separate gates.
  R43E-1 extends this same command to declared lifecycles. It rematerializes
  each fresh phase guard, privately replays a digest-checked owned-state guard
  projection when required, evaluates body or status settlement by schema, and
  preserves terminal 404 absence. Declared output uses
  `r43e1-declared-projection-replay-v1`; legacy R32 output remains unchanged.
- `adapter minimize` is the R33 deterministic reducer. It regenerates the R32
  reconciliation from the same repeated `--run` arguments, tries canonical
  deletion transforms over inputs, response outputs, dependency edges, request
  headers, and top-level body fields, and recompiles every variant through the
  graph/settlement/lifecycle compilers. A reduction survives only when every
  durable effect/readback request digest and settlement still matches. The
  output includes accepted and refused transform certificates and a complete
  final fixpoint pass. Semantic assertions, destination/source evidence,
  lifecycle ownership, generation guards, and cleanup truth are policy-
  protected. It performs no target requests and grants no promotion, warm-use,
  capability, or dispatch authority.
- `adapter falsify` is the R34 targeted mutation gate. It regenerates the R33
  candidate from the same repeated `--run` values, mutates each retained
  identity/state observation once per run, and requires the exact targeted
  assertion to fail closed to `unknown` without disturbing its neighbors. It
  separately mutates every response value used by an effect URL, header, or
  body and requires rematerialization to change the request digest. It emits
  topology, types, strategies, aggregate coverage, and sealed digests—not
  arguments, projection values, mutant values, materialized requests, or
  session data. It performs no dispatch and grants no current-site, promotion,
  warm-use, or capability authority.
- `adapter check-current` is the R35 freshness/invalidation gate. It accepts an
  R34 artifact and the cold compiler's freshly produced canonical graph and
  lifecycle, projects current evidence onto the minimized retained contract,
  and compares six content-addressed fact families. It emits only current
  descriptors, per-family roots, and path/digest mismatches. Additive response
  outputs previously removed by R33 may be ignored; changed artifacts,
  destinations, requests, retained selectors, or verification policy invalidate
  deterministically. A match is permission to attempt separately authorized
  live shadow—not promotion, capability issue, warm reuse, or dispatch.
- `adapter shadow-lifecycle` is the R37 offline accumulator. It fully validates
  the sealed completed parent, re-runs the R35 check, reads the exact legacy
  four-phase or declared natural receipt set from the same journal, binds each positive receipt to its settled
  edge and verified one-shot read attempt, and emits
  `apc-adapter-live-shadow-lifecycle.v1`. Duplicate receipt appends abort rather
  than overwrite; missing, copied, invalidated, stale, or tampered evidence
  refuses. Accumulation performs zero requests and grants only
  `mayProceedToIndependentTrial=true`; independent-deployment proof, explicit
  promotion, signing, capability issue, warm reuse, and effect authority remain
  separate gates.
- `adapter shadow-action` is the R43F-30 one-edge accumulator. It reads the
  automatically stored action-shadow receipt, revalidates the verified D2 job,
  concrete action program, exact current-evidence match, authoritative
  settlement projection, signed receipt, read attempt, binding, and consumed
  one-shot authorization. Its `apc-application-action-live-shadow-trial.v1`
  output contains one real action phase and only digests; accumulation performs
  zero requests. Missing, duplicate, detached, stale, or tampered evidence
  refuses.
- `adapter propose-promotion` is the R38 offline independent-trial verifier.
  Every `--trial` file has the exact shape
  `{"schema":"apc-adapter-independent-trial-input.v1","journal":"…","runId":"…","currentCheck":"…","deploymentWitness":"…"}`;
  R43F-30 also accepts
  `{"schema":"apc-application-action-independent-trial-input.v1","journal":"…","jobId":"…","currentCheck":"…","deploymentWitness":"…"}`
  and emits the action verifier variant without fabricating lifecycle fields;
  paths may be absolute or relative to that descriptor. The separate `--trust`
  document names one to sixteen accepted Ed25519 issuer keys. APC does not trust
  a key embedded in a witness, a deployment name, or a precomputed R37 output:
  it opens every journal, reruns current-evidence and lifecycle verification,
  verifies the signed artifact/origin/deployment-generation binding, then
  requires all partitions to be distinct. The proposal includes only digests,
  counts, classifications, and explicit false authority fields. Two rows prove
  the seam but do not grant promotion. The current 3×3 signer deliberately
  refuses action rows until the action promotion/warm-validation gate is
  implemented.
- `adapter init-promotion-key`, `adapter promote`, and `adapter
  verify-promotion` are the R39 adjudication surface. Key initialization writes
  a mode-0600 dedicated private key and a separate public trust document.
  Promotion accepts exactly nine descriptors and derives—not trusts—three input
  partitions, three deployment snapshots, nine distinct sessions, and every
  Cartesian pair. It reruns R35/R36/R37 and deployment signatures, recomputes a
  one-mismatch artifact-drift control, verifies the fixed policy and distinct
  key roles, and commits the signed artifact plus three rollback watermarks in
  one SQLite transaction. Reordering descriptors is an exact journal replay.
  Verification requires the configured key outside the artifact. Passing R39
  means only `mayEnterWarmValidation=true`; capability, warm-reuse, and effect
  authority remain false.
- The four adapter flags on `cold-job` are the R40 live-session validation
  surface. APC preflights every file before detaching, then the coordinator
  independently reads and validates them after authentication. A fixed-shape,
  domain-separated receipt is committed under the live auth-flow owner before
  becoming visible. Exact replay is inert; graph/artifact drift, wrong trust,
  account/session mismatch, missing typed inputs, or an authority-bearing
  receipt refuses. Coordinator shutdown closes the session and moves the flow
  to `reauth_required`. R40 does not lower or dispatch an edge. R41's separate
  `auth admit` command consumes that validation once and lowers only its first
  edge to a held capability/approval after one absence read. R42's separate
  `auth dispatch` command substitutes that approval once into the same R30
  child, intent journal, mediated transport, independent verifier, and parent
  cursor. For a promoted declared lifecycle, R43F-10 repeats the admit/dispatch
  pair for exact cleanup using a sealed private continuation capsule and a
  distinct permit. Independent-provider and warm authority remain gated.
- `cold-lifecycle` and `qualify-family` form the D4 application-family
  qualification surface. `cold-lifecycle` accepts an explicitly enabled
  numeric-loopback conformance origin or one destination-pinned public HTTPS
  origin, but every successful invocation closes only D3 and reports
  `realOriginQualified=false`. `qualify-family` fresh-opens exactly two
  journal/run pairs, revalidates the complete D3a-v2/D3b-v2/D3c-v2 chain,
  one mutation and independent readback per phase, terminal cleanup absence,
  public-HTTPS transport, exact source/operation-family equality, and distinct
  execution identities. It then signs an evidence-only DSSE/in-toto aggregate.
  The aggregate grants no approval, dispatch, retry, capability, promotion,
  warm-installation, or production authority. EXP163 verifies the callable
  gate and loopback refusal; no public-HTTPS trial has passed yet, so no
  qualification has been emitted and repository-wide
  `realOriginQualified=false` remains the current truth.
- `decide` accepts a saved public `ReactiveProbeState`, runs the bounded
  proof-VOI equivalence controller, and returns a proposal, capability,
  execution plan, or structured refusal. It never dispatches the proposal.

Every machine-facing command supports a single JSON object on stdout. Errors
are a single `uwc-error.v1` object on stderr. Output artifacts use exclusive
creation so the CLI cannot silently overwrite a prior decision.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Valid successful result; analysis-only commands may include structured unsupported evidence |
| 2 | CLI usage error |
| 3 | Invalid or unreadable state input |
| 4 | Output artifact could not be created |
| 5 | Failed doctor/self-test or internal/controller error |
| 6 | Bundle/component analysis error |
| 7 | URL/session-provider/acquisition compilation error |
| 8 | Broker credential, rendererless authentication, or cold compilation error |
| 9 | Local coordinator, signed capability, approval, dispatch, or settlement error |
| 10 | Public HTTPS interaction unsupported, refused, or not independently verified |
| 11 | Public shipped-JavaScript protocol was unsupported, incomplete, or ambiguous |
| 12 | Public application artifact compilation or GET execution was unsupported or refused |

## Promotion boundary

This is the right point to make the controller, imported upstream skeleton, and
bounded semantic delta independently callable because the CLI forces stable
schemas, exit codes, black-box tests, and honest maturity reporting. A
caller-supplied `--entry` remains a research hint and cannot be combined with
`--intent`. Intent mode analyzes every normalized export and selects only with
a minimum evidence score and unique margin; otherwise it returns ambiguity.

R14 is the first point where executable lowering and settlement are callable by
agents, but only inside the EXP26 self-hosted gate. EXP26 used five separate CLI
clients around one coordinator-owned session and observed exactly one mutation;
lost-response-after-commit was settled by readback, an honest no-op became
`verified_no_effect`, wrong identity became `unknown_outcome`, redirects were
not followed, and tamper/stale/reuse/oversized-frame controls failed closed.
This validates the operational bridge, not a universal `apc do` command.

R16 is the first independently operated public-network pass. EXP28 verified a
Wikipedia search and National Weather Service postal-code forecast through the
same generic native-GET compiler. It also issued ShipStation's HTML fallback
GET, detected that no quote was produced, and returned unsupported. That proves
a real but narrow input-to-response engine; it does not solve JavaScript POST
quotes or arbitrary web applications.

R17 closes that specific derivation gap, not the execution gap. EXP29 gave the
compiler only ShipStation's public calculator URL, a quote intent, and three
positional values. `apc derive` recovered one hidden JSON POST from both the
readable source and minified build, including an inactive conditional
`dimensions` assignment and JSON response projections. An evaluator that knew
the oracle only after compilation reacquired the artifacts and passed all 28
checks, including 72 exact byte anchors. The operation was never dispatched;
effect classification, policy, one-shot transport, and independent quote
readback are the next gate.

EXP36 closes the first cold-artifact-to-live-read gap. `apc app` acquired 12
artifacts from the unmodified Juice Shop preview, parsed the 1.7 MB minified
Angular bundle, indexed 88 HTTP operations, selected the product search and
review reads with unique margins, observed product ID `1`, and issued the second
GET through a response-history binding. Open Library separately exercised three
publisher source maps: four operations passed exact round-trip proof, but none
met the book-search evidence gate, so no capability was proposed. Vulp exposed
a `MessageChannel`/`postMessage` protocol and was also refused. This is real
public GET execution, not authenticated or mutation authority.

EXP39 closes the public/authenticated compiler split. The broker-launched `cold`
command now adapts its coordinator-owned session to `compileApplication`, rather
than returning the older static URL-compiler facts. A parity control produced
the same artifact-set digest, operations, and transitions through public and
authenticated acquisition. Same-origin redirects retained session ownership,
evidenced cross-origin HTTPS artifacts dropped credentials, authority-bearing
URLs failed closed, and the broker descriptor plus OTP CLI path leaked no
secret. All 18 focused gates passed. This promotes authenticated R18 compilation.

R19 closes the authenticated read bridge for destination-exact GET plans. The
proposal must pass a fixed Ajv ProofState schema and semantic closure checks;
Arazzo runtime-expression grammar validates response selectors; JCS/Ed25519
binds artifact, origin, session, candidate, and policy roots; and a random
one-use permit plus exact request digest reaches FULL-sync SQLite before the
opaque session dispatches. The returned body is rehashed, redirects/non-2xx/
oversize/non-JSON responses are refused, and matching response history skips
redispatch. A durable coordinator MFA pause now resumes directly into this path.
Focused R19 tests also reject a locally signed malformed binding and a reused
permit.

R10 corrects the product-level session owner: APC now owns rendererless login and
cookies, while KeeVault remains the non-exporting credential store. Internally,
the compiler still receives only an opaque session capability. EXP19 passed this
mechanism on a generic two-origin conformance app. EXP27 now closes the bounded
ownership handoff: a broker-style fd enters the detached coordinator, classic
OTP pauses across launcher exit, and the same cookie jar feeds authenticated
compilation, exact approval, one-shot mutation, and independent readback. Eight
of eight groups passed, including wrong/expired/reused challenge, secret scan,
cross-origin isolation, owner loss, ambiguous commit, and factor-no-guess
controls.

That does not register a general production action. `cold` remains the
installed broker's GET-only task command; R26 adds the fixed, explicitly
approved `idempotency certify-authenticated` trial grammar, and D1c adds only
the exact registered package/forge `cold-job` grammar described above.
The former APC `cold-job` loopback-only entry predicate was removed on
2026-09-06. Execution still requires the actual effect's evidence and durable
authority; the broker grammar itself
requires a registered HTTPS profile, whose end-to-end D1c run is not yet
qualified. HTML/compiled SPA
factor screens are sanitized but `resumable=false` until their selection request
is independently evidenced. Coordinator restart still destroys cookies and
requires reauthentication; the generic `session` lifecycle preserves only the
opaque logical handle and acquires a fresh, binding-equivalent generation.

R21 and R22 close the first destination and independent-evidence gaps. R23 then
routes D0 public reads and D1 declared no-effect operations through one signed
manifest, exact policy decision, existing executor, FULL-sync journal, and
seven-event evidence loop. R24 adds an exact server-idempotency contract,
domain-separated proof, account/request/provider-key identity, and D2
settlement semantics. It deliberately keeps the broad
`devD2IdempotentWrite` doctor claim false: the installed D2 path is a complete
numeric-loopback conformance seam, while no independently operated provider has
yet supplied a runner-derived witness. R25 now derives that witness from a
fixed six-dispatch conformance trial and durably blocks exact reruns. R26 runs
the identical trial through a broker-owned session, DNS-pinned transport, and
a destination-pinned downstream fault seam. The next gate is no longer a
transport-design task: run the installed command on one allowlisted disposable
independently operated provider workflow, then execute one separately approved
D2 action through the unchanged R24 evidence loop.
Production mutation still requires later promotion; unknown outcomes remain
terminal and are never converted into a blind retry.

R27 closes the first general response-dependent graph seam for public reads.
EXP48 compiled PokeAPI's current pinned official OpenAPI into a list→detail
graph, issued two verified GETs, then replayed both in a fresh process with zero
dispatch. The same compiler validates a full lifecycle topology but leaves it
non-authoritative. R28 closes the first provision→independent-readback effect
seam in conformance: the independent settlement
contract and signed D2 provision/readback capability run through the existing
action engine. Loss before intent, after intent, after dispatch, after durable
response, and after readback caused zero duplicate mutations. R29A now compiles
the reversible lifecycle contract with captured before-state, generation-
guarded inverse, compensation readback, owner-lineage cleanup, absence proof,
and a pure recovery table. R29B1 lowers the first reversible mutate edge through
the existing capability/approval/journal/executor/settlement kernel. Its four
post-intent interruption points produced no duplicate mutation, and a forced
generation race returned 412 without overwriting external state. R30 now wraps
that same kernel in one durable four-edge parent. The focused fault matrix
covers all four roles at durable intent, dispatch, durable response, and
readback boundaries with zero duplicate effects; it also refuses stale
generation, substituted identity, deceptive cleanup, wrong-edge authority, and
tampered projections. Each edge remains independently approved, and completion
requires cleanup absence. Independently operated D2/D3 and authenticated graph
effects remain parallel credential-dependent holdouts. R31 now proves the
first adapter-manufacturing seam: two completed lifecycles with different
concrete state produced one structural `adapterDigest`, distinct proof-bound
candidate digests, no copied run values, and no additional target request.
R32 now merges those candidates and privately replays the exact request and
settlement chain from verified projections. It refuses duplicate runs,
repeated input bindings, structural drift, unverified projections, request
divergence, and settlement divergence. R33 now applies a deterministic guarded
reducer to that oracle; the first promoted fixture removes two dead declared
outputs while every request digest and identity/state assertion remains exact,
then records a complete refused fixpoint pass. R34 now kills all 16 retained
assertion mutants and all 14 response-to-request dependency mutants across two
independent runs with zero target requests and no serialized observed values.
R35 now closes the current-evidence gate: the unchanged current program
reproduces the R34 portable digest while five authority-bearing drift classes
invalidate. R36 now closes the first separately permitted live-shadow edge with
one signed GET and a value-free receipt. R37 now seals exactly four such
receipts into a complete-lifecycle verdict without target traffic. R38 now
reconstructs that verdict across trusted distinct input, session, and
deployment witnesses and emits a deterministic proposal with zero target
traffic. R39 now reconstructs all nine cells of the frozen three-by-three
holdout, actively invalidates a drifted artifact, enforces durable witness
freshness/rollback, and emits the separately signed promoted adapter. It still
cannot issue a capability or enter warm execution. R40 binds it to one live
  authenticated owner, R41 consumes that validation into a single signed
first-edge capability plus exact approval after a fresh absence read, and R42
settles that exact first edge once through the shared executor. R43F-10 then
separately admits and settles the declared cleanup, including post-DELETE
readback-only recovery with no duplicate write. The next seam is promotion of
this unchanged complete chain on an independently operated disposable test
account.

## Writes on an authenticated session: `request`

`apc --session LABEL '{"op":"request", ...}'` runs in the coordinator on a session from `apc session open`. It needs no browser and wakes no owner.

- List a page's signed operations: `{"op":"request","session":HANDLE,"page":URL}`. Each row states its `closure`: `wrapper`, `native_fetch`, or `verb_call` when the client was not read to its end.
- The same reply carries `pairings`: for a write, the read the identity-slot probe established, with `relation`, `basis` and `provenance`. Nothing is sent to establish one. The reply's `leader` is the read used when `read` is left out; a write with none is refused with `request_read_unpaired`. A delete, or a read below the write's address, has none; an agent may name it.
- Start a pair: add `write` and `read` (tokens), `arguments` (address values and `body`, a JSON text) and `expect` (readback fields and the values they must hold). Optional: `waitMs` (default 10000, at most 30000), `acceptStatus`, `attempt`, `form:"read_write_read"`.
- Read the outcome: `{"op":"request","session":HANDLE,"attempt":UUID}`. `settlement` is `confirmed`, `not_observed` or `unknown`. `heldBefore` is apart.

Nothing is sent until a person approves the write in the Relay tab (`apc relay`) with the relay PIN. No reply carries anything that approves it. On a real origin `session action-approve`, `job.approve` and `auth.dispatch` refuse.

The write is dispatched once. Waiting re-reads; it never re-sends. A derived lifecycle selected with margin outranks the pair; the pair then needs `form:"read_write_read"`, declared by the agent or by `request-policy.json` beside the settings (`{"lighterForm":["https://origin"]}`), and is recorded as declared.
# Native Agent reasoning effort

When native Agent Mode is enabled, `apc drive` uses the same reasoning router in
Standard and Adaptive's third gear. The configured model, key, original task,
turn/no-progress limits, wall deadline and owner completion checks remain the same.
This does not enable Agent Mode or change Adaptive's first two gears.

`--agent-effort auto|legacy|default|low|medium|high|xhigh` overrides
`APC_AGENT_REASONING_EFFORT`. The native default is `auto`:

- Start with low effort on routes that support an explicit effort request.
- Two planning difficulties before recovery request medium, then high after a third
  (low/high-only routes use high). Evidence is malformed arguments or repeated
  identical, complete standalone read/describe/find observations. Successful
  actions, attached views, ambiguous negative finishes, browser failures and
  elapsed browser time do not count as planning difficulties.
- Two changed complete observations return to low; blocked/unknown observations
  clear escalation immediately. At most four logical model turns per loop use
  elevated effort. Existing provider retries remain within the same wall budget;
  this cap is not a count of HTTP attempts.

`legacy` preserves the former once-per-loop task-shape low/default choice. A
fixed level stays fixed on every turn; unsupported explicit route/model levels
are rejected before opening the owner. `default` omits the effort field. Auto
also uses provider default when the existing route has no explicit effort syntax.
The external-caller declaration `APC_AGENT_EFFORT` is a separate setting.

The closed `gears.agent.effortRouting` receipt records logical calls by requested
effort, decision counts, the last request and the field on the last successful
provider response's request (`lastWireEffort`; `unknown` for an uninstrumented
custom route). Neither field certifies the provider's actual reasoning effort.
No extra model call, provider switch or browser action is introduced. These
thresholds are bounded policy choices; a task-speed or completion-rate improvement
has not yet been measured. Use a fixed level or `legacy` for reproducible controls.

# Native Agent model-family policy

The configured native driving model selects the opening and bounded finish
correction before turn 1. GLM, Grok and canonical `claude-opus-*` models use a sparse
`read` opening (limit 60) and bounded correction after an unverified finish.
Sonnet, Haiku and other model families use the regular path. This applies to Standard Agent Mode
and Adaptive's third gear; it does not enable Agent Mode or alter gears 1 and 2.

Correction shares the original turn, no-progress and wall budgets, permits at most
two internal finish checks and one corrective message, and preserves a returned
answer as `final_unverified` if it cannot verify it. An unverified answer never
becomes a verified completion merely because it was delivered.

`APC_AGENT_POLICY_TABLE` accepts bounded JSON and replaces the whole default
table. Set it to `{}` to disable table selections. Explicit
`APC_AGENT_FINISH_CORRECTION=off` and `APC_AGENT_OPENING=off` disable those features
individually; existing effort flags still take precedence. Invalid explicit table
values abstain. Request-only `apc_observe`, reasoning-state compatibility and the
expanded direct-xAI effort allowlist remain opt-in, not selected product defaults.
External callers retain their current settle/reply routing. No MCP route or extra
automatic observation is introduced by these defaults.

# Adaptive Lean (`apc drive --mode lean`)

Adaptive Lean is Adaptive (Auto) with the finish check skipped. Choose it with
`--mode lean`, `APC_DRIVE_MODE=lean` or Engine settings → Drive → "Adaptive Lean
(fast, unverified)". It is never the default, and without a chooser key it falls to
Standard with a reason, exactly as Adaptive does.

The chooser's answer is read exactly as in Adaptive; only the `finish` op that checks it
on the page is not sent. DONE is not handed to the agent for confirmation, finish
correction is off, and the agent stage still answers through `finish` (delivery).
Every lean record carries `lean: true` and `verified: false` (and `answerVerified:
false` when the agent stage ran); text output ends with `Adaptive Lean: answer not
verified on the page.` Choosing lean in settings also sets
`engine.presentation.arrivalMotion` and `engine.verification.settleWaits` to `off`,
unless they are set in the same change. A speed figure measured in this mode is quoted
only as "Adaptive Lean, finish not verified".
