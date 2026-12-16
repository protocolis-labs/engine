# Compiler Source

## Structured runtime contract

`compileApplication({ url, operationId: null | explicitId, arguments: {},
experimentalTaskPlanning: false })` is the public compiler boundary. With
`operationId: null`, APC returns a structured capability catalog. With an exact
ID, it compiles or executes only that operation and its typed arguments;
`report.catalog.operations[].operationId` is the content-bound
`apc-operation:<sha>` invocation token, while `.id` remains a source locator.
An unknown exact ID returns `unsupported app_operation_not_found`. The
calling agent owns human-task interpretation and workflow planning. Intent
parsing is frozen compatibility code reached only by the explicit first options
object field; it is off by default and cannot silently fallback, become a
completion prerequisite, or activate itself from an artifact. See
[`../research/APC_STRUCTURED_ENGINE_BOUNDARY_2026-09-09.md`](../research/APC_STRUCTURED_ENGINE_BOUNDARY_2026-09-09.md).

## Current invisible Browser Kernel product composition

The source-installed `apc` product-owner path now defaults to
`browser-kernel-installed-product-runtime.mjs`. That root composes the fixed
runtime-bundle, transition authority, public-DNS boundary, Firecracker launch
plan/native port, pinned KVM helper, cgroup-v2 preflight, trusted artifacts,
jailer spawn, installed containment observer, lifecycle observer, and outer
teardown behind the existing APC product allocator. The browser substrate
receives no independent credential, origin, approval, journal, settlement,
recovery, or persistence authority, and no raw `Page`, `BrowserContext`, DOM,
trace, cookie, or session value crosses the private ABI.

The current promoted guest rootfs digest used by the installed runtime is
`6c5e49e6921502e0fa6a8a874ca465dd917f4013237e5043b5feb78892a0603e`.
The containment observer validates the exact one-use launch admission and
stable process/chroot/cgroup/namespace/capability/`NoNewPrivs`/seccomp/socket
facts before it can issue evidence. Outer cleanup failure retains its recovery
record; an exact later retry must close the same lifecycle. The independent
focused installed-composition/observer/outer-recovery review gate passes
84/84. The reproducible full command
`node --test --test-concurrency=1 tests/browser-kernel-*.test.mjs` passes
621/621 (597 top-level TAP subtests).

The installed runtime now accepts authentication only from the source-owned
session-effectiveness join. Its terminal evidence class is exactly
`credential_causal_effective_fresh_session`; the older base
`credential_causal_fresh_session` carrier-continuity receipt is nonterminal.
For each authentication or post-login-read proof,
`browser-kernel-session-verification-transaction.mjs` creates exactly three
durable one-shot read rows: `candidate_stripped`, `candidate_present`, and
`fresh_browser_read`. The carrier-effect verifier requires the same protected
resource to challenge with 401/403 when the candidate carrier is stripped and
to return renderable 200 when present; the private Browser Kernel must then
produce a fresh same-resource document. Only the composite source-owned proof
can be consumed by the installed attester and authority registry. Hostile
stripped-200/public-look-alike, present-denied, foreign-credential, replay,
lineage, and teardown cases fail closed.

`accountBindingSha256` on this product path is a host-side APC provenance
binding derived from the opaque `credentialRef` and target origin. It does not
represent a provider-displayed or provider-asserted account identity. The
retained EXP195 OTP and push HTTP/HTTPS runs each prove login plus one
post-login read with the terminal class. Their sealed fresh-worker restore
fields remain candidate continuity evidence only and intentionally report
`restoredAuthenticationVerified:false`; a terminal proof is neither serialized
into nor inherited by a restored browser context.

This is source and offline falsifier evidence, not executed native containment.
No Linux/KVM, native Firecracker, browser, provider, credential, factor,
Brightspace, or PFC action occurred in the latest gate. Earlier EXP195 real-
Chrome results, including the current OTP reruns, are numeric-loopback fixture
evidence only. No live Brightspace/provider, real credential/MFA, Linux/KVM,
native Firecracker, or infrastructure action was performed by those reruns.
The repository-wide
`npm test` snapshot is not claimed green: one timing-sensitive SQLite WAL-
sidecar check encountered `ENOENT` in the full run and passed in isolation.
The next separately authorized stage is a disposable Linux/x86_64 KVM zero-
external-egress proof; live Brightspace requires another separate authorization.

`uwc.mjs` is the legacy-named implementation module behind the agent-facing
`apc` research-preview seam. It wraps the frozen EXP11
proof-VOI behavioral-equivalence controller with typed JSON results, exclusive
output creation, a doctor command, and a black-box self-test. `analyze.mjs`
adds the R8 Wakaru-to-Jelly local-bundle composition and translates component
output into neutral partial analysis facts. `semantic-delta.mjs` adds the
bounded R8B parser/value pass used by `apc analyze --intent`: serializable
request/value/response facts, exact primitive byte anchors, non-authoritative
effect candidates, and identity-bound verifier candidates.

`runtime-demand.mjs` adds the first R11 generalization mechanism. After generic
normalization, it performs scope-aware static classification of ambient names
against pinned Webref IDL and an ECMAScript vocabulary. `apc demand` exposes the
result without executing target code or granting any host capability.

`session-provider.mjs` implements the credential-free numeric-loopback
conformance provider with explicit origin, redirect, timeout, compressed-byte,
decoded-byte, and header policy. `compile.mjs` tokenizes entry HTML without a
DOM, acquires only explicit same-origin script edges, invokes the existing
static analyzer, and emits `uwc-url-compilation.v1` without dispatch.
`attempt-journal.mjs` supplies the full-sync SQLite compile, verified-action,
and settlement journal and rejects transitions outside the frozen state graph.
Its durable action records contain hashes, public phases, and bounded receipts,
not typed arguments, cookies, credentials, or raw responses.

`public-interaction.mjs` adds the R16 public-network slice. It validates HTTPS
hostnames and public DNS answers, pins each connection to those answers, follows
bounded revalidated redirects, and sends no ambient credentials. It tokenizes
native HTML forms with `htmlparser2`, binds typed arguments without target
adapters, lowers only read-like GET semantics, and verifies the bounded response
without executing page JavaScript. Effect intents, capability URLs, private
destinations, POST/JavaScript operations, and non-input-dependent responses fail
closed.

`public-protocol.mjs` adds the R17 derivation-only slice. It uses the same
public HTTPS and form-tokenization boundary, selects bounded same-origin shipped
scripts, parses them without execution, and statically recovers supported
`fetch` request/value/response facts. It normalizes object construction and
conditional property assignment across readable `if` and minified logical
forms, retains exact byte anchors, and fails closed on opaque or ambiguous
operations. It never dispatches the derived POST or grants effect authority.

`effect-history.mjs` supplies the R13 append-only deterministic replay
primitive. It binds response and opaque user-challenge evidence to exact
capsule/slice/callsite/transition/request digests, returns typed pauses when
evidence providers are absent, restarts the capsule from entry, and refuses
duplicate effects or altered history. Replay v1 is GET/HEAD-only; it carries no
network or credential authority.

`credential-packet.mjs` reads and wipes the descriptor-bound `KVUWC001` form
packet supplied only by the fixed KeeVault broker and derives a stable opaque
account binding from the reference plus exact target origin. `web-auth.mjs`
implements the APC-owned rendererless HTTPS/form/MFA/SAML state machine, strict
in-memory cookie jar, origin policy, and authenticated SessionProvider. The
compiler still receives only an opaque `uwc-session://` handle; R26 permits
mutation transport only inside the fixed idempotency-certification grammar.

`apc.mjs` is the package entrypoint and delegates every non-help legacy command
to `uwc.mjs` byte-for-byte while intentionally augmenting no-argument,
`--help`, and `-h` output with the checked-in/package provider-off `broker`
namespace. `credential-broker-*` implements a strict metadata-only
admin preview with no private values or provider traffic.
`device-authority-custody-*` implements a separate provider-off SQLite
authority-record/CAS/receipt/inventory falsifier, and
`authenticated-session-authority-store.mjs` exposes its additive asynchronous
Broker-RPC adapter. The provider-off runtime is mutable same-UID Node; the
source measurement is an untrusted post-load self-hash, record tags use a
publicly reproducible key, and every production/private-root/peer/sandbox/
provider/network/real-origin gate remains false. The checked-in package bin now
targets `src/apc.mjs`; the separately installed wrapper is not changed or
qualified by these source bytes.

The current freeze independently pins selected bytes from clean external broker
HEAD `592a8bffda34a725b207000126f300d9ea286651` and its strictly verified
installed app (`local.keeweb.agent-broker`, Team `Y64UUZ764W`, CDHash
`f65db415eda042b17a174d6afadb55daa8a75a60`). The earlier XPO
credential-custody postflight remains a provider-off 4/5
result with a missing pricing-account `bundle_incomplete` refusal; it neither
connects this adapter to the engine nor implements APC session-capsule custody.

`application-origin-authority-graph.mjs` is a dormant P2 preimplementation. It
strictly compiles and validates bounded, value-free role-labelled topology
hypotheses while fixing authority, dispatch, transport-lease, runtime,
provenance, and P1-session authority false. It does not import an execution
owner, join a live session, issue a lease, or dispatch.

R14 adds the bounded operational bridge. `canonical-json.mjs` implements strict
plain-I-JSON canonicalization; `capability-artifact.mjs` creates a protected
Ed25519 key and signed `uwc-capability.v1` envelope; and
`verified-capability.mjs` lowers only complete exact-provenance graphs with safe
prerequisite reads, exactly one mutation, and an independent identity/state
readback. `mediated-session.mjs` supplies the one-connection numeric-loopback
transport. `verified-action-engine.mjs` binds capability validation, exact
approval, a FULL-sync dispatch intent, one-shot execution, readback, and durable
settlement. `job-coordinator.mjs` keeps the private session and response values
behind a mode-0600 Unix socket while separate CLI clients reconnect. EXP26
passed all eight frozen action/recovery/control groups.

R15 adds the bounded cold-session ownership handoff. `cold-flow.mjs` keeps a
rendererless login alive behind the coordinator, journals only sanitized auth
phases, binds an expiring one-use classic-OTP challenge, and hands the successful
session to `AuthenticatedMediatedSession`. That adapter uses the existing
Undici/tough-cookie jar for both GET-only compiler acquisition and exact R14
dispatch without exposing cookie headers. `cold-job` passes the already-open
broker-style descriptor directly to a detached child fd 3; `auth status` and
terminal/stdin-only `auth continue` are reconnectable CLI clients. EXP27 passed
all eight dual-origin groups.

R26 adds the authenticated raw-certification handoff without a second action
engine. `destination-fault-adapter.mjs` validates and pins one exact target
origin, caps direct certification traffic at two physical connections, and
provides a one-use destination-locked relay for the timeout-after-effect trial.
The relay forwards the request, observes the first downstream response bytes,
then resets the client connection; it has no control API and cannot select
another destination. `AuthenticatedMediatedSession` retains cookie ownership
while exposing only the R25 dispatch/readback interface and redacted transport
witnesses. The fixed KeeVault broker now admits this exact
`idempotency certify-authenticated` grammar in addition to `cold`.

R27 adds `operation-graph.mjs` as the shared bounded multi-request IR and
validator. `application-graph-bridge.mjs` converts graph-ready R18 proposals;
`api-description-graph.mjs` converts an explicit named read workflow from a
current bounded JSON/YAML OpenAPI description; and
`operation-graph-read-lowering.mjs` maps at most four bodyless public GET nodes
into the existing read ProofState/capability/policy/permit/journal/executor.
Later URLs may consume exactly one declared scalar from an earlier verified
JSON response. Exported response history makes a fresh-process replay issue
zero requests. Compiled lifecycle/effect nodes remain non-authoritative and are
not accepted by this read lowering.

R28 adds `operation-graph-settlement.mjs` as the independent identity/state
contract for one exact effect/readback edge and
`operation-graph-action-lowering.mjs` as the first signed `effect_graph`
capability. `VerifiedActionEngine.startGraphJob` routes one D2 idempotent
provision→GET-readback graph through the existing manifest, policy, exact
approval, FULL-sync journal, one-shot dispatch, readback, settlement, and
evidence loop. `AttemptJournal.graph_job_recovery` persists a bounded public
recovery capsule before approval; it contains no dispatchable mutation body or
raw idempotency key. A fresh engine after durable intent may reattach the exact
session scope and issue only readback. `apc graph compile-settlement` exposes
the non-authoritative contract compiler; `apc graph execute-effect` exposes the
full path only under explicit numeric-loopback conformance.

R29A adds `operation-graph-lifecycle.mjs` as the non-authoritative compiler for
one exact reversible resource lifecycle. `apc graph compile-lifecycle` accepts
only alternating provision/readback/mutate/readback/compensate/readback/cleanup/
readback graphs. It binds the provider-assigned address, captured before-state,
and strong generation values to the exact response nodes that produced them;
requires response-derived `If-Match` guards on every later effect; compiles four
independent R28 settlement contracts; and makes cleanup absence a terminal
owner-lineage finalizer. Its pure recovery decision can require approval,
require readback, halt unknown, or report complete, but it always returns
`mayDispatchEffect=false`. The compiled lifecycle carries
`dispatchAuthority=false`; mutation, compensation, cleanup, and D3 execution
remain the R29B boundary.

R29B1 opens one deliberately narrow part of that boundary. Lifecycle effect
lowering signs only the canonical reversible `mutate` phase, and
`apc-dev-action-manifest.v3` binds its graph, lifecycle, settlement, account,
and session roots. `VerifiedActionEngine.startGraphJob` performs a fresh
independent predecessor readback, proves it, derives the current provider
address and strong generation, materializes one exact `If-Match` PATCH, obtains
request-exact approval, journals intent, dispatches once, and independently
settles the result. A replacement engine after intent can issue only readback;
the recovery capsule contains no mutation body, raw headers, credential,
cookie, or idempotency key. `apc graph execute-lifecycle-edge --effect-node
mutate` exposes this path only under explicit numeric-loopback conformance.
It never auto-advances to compensation or cleanup.

R30 adds `operation-graph-lifecycle-run.mjs`, a lean durable parent over that
same child engine. It binds one exact graph/lifecycle/account/session/URL/
argument/intent tuple to a stable run ID and exposes only the next eligible
role. Provision, mutate, compensate, and cleanup each require a new exact v3
manifest and approval, then use the existing capability, FULL-sync intent,
one-shot dispatcher, independent readback, settlement, and evidence loop. The
parent checkpoints declared scalar projections plus child/evidence roots—not
raw bodies, headers, credentials, permits, or materialized future requests.
Before-intent restart abandons approval; after-intent restart delegates only to
child readback or imports a terminal receipt. Any unknown result halts, and
cleanup completes only after an independently settled 404 absence. `apc graph
lifecycle-start|lifecycle-step|lifecycle-resume|lifecycle-status` exposes the
multi-process path only under explicit numeric-loopback conformance.

R31 adds `adapter-candidate.mjs` and `apc adapter forge`. The forge is a pure
post-settlement compiler over a completed lifecycle journal: it revalidates the
sealed parent, each verified child, the declared projections, and all four
digest-chained evidence loops; replaces the concrete account ID with the fixed
`apc:adapter-account-slot`; then recompiles the graph, settlements, and
lifecycle through their existing canonical compilers. Its output contains a
portable non-authoritative program, symbolic replay contract, structural
minimality witness, exact invalidators, and proof roots. It receives no
session, makes no request, copies no concrete arguments or projection values,
and cannot issue a capability. Replay, minimization, promotion, and warm use
remain later Gate 5 work.

R43E generalizes that same forge rather than adding a second adapter pipeline.
It accepts a completed canonical declared lifecycle, recompiles its natural
phase list, invocation constraints, guards, and mixed body/status settlements
against the symbolic account slot, and preserves the frozen R31 behavior for
the original four-phase lifecycle. `apc provider cleanup` writes the verified
lifecycle result first and then emits this unpromoted candidate to the required
distinct `--candidate-output` with zero additional target requests. Candidate
synthesis failure is a typed non-fatal byproduct gap; it never grants authority
or retroactively changes the settled operation.

R32 adds `adapter-reconciliation.mjs` and `apc adapter reconcile`. The graph
materializer and settlement evaluator now accept the parent journal's verified
declared projections as a private alternative to raw response bodies. For two
to sixteen completed runs with one structural adapter identity and at least two
distinct sealed input bindings, reconciliation rematerializes every effect and
readback request, requires its digest to equal the durable live evidence, then
recomputes every portable identity/state settlement as `effect`. The emitted
artifact contains only candidate evidence roots, replay digests, topology, and
counts; it includes no raw input value or input commitment, performs no target
request, and remains non-authoritative. Behavioral minimization, current drift,
live shadow was still a later gate at R32; R36 now closes one read-only edge,
while promotion and warm execution remain later Gate 5 work.

R43E-1 generalizes the same reconciler for declared lifecycles while preserving
the legacy R32 version. It replays the natural phase set, rematerializes every
fresh guard request, validates an owned-state guard projection from the exact
durable child recovery record, re-evaluates the declared guard, and selects the
body or status settlement evaluator by schema. Two distinct private inputs now
produce one order-invariant reconciled candidate with exact cleanup 404 proof,
zero target requests, and no authority.

R43F-0 adds `response-correlation.mjs` and extends the same graph, settlement,
runtime, and adapter path for server-generated identity. Protocol claims retain
array-item fields, bounded numeric/default parameters, and scalar `anyOf` type
unions; cold plans can bind exact query parameters. A compile-time RFC 9535 AST
oracle admits only a member path followed by one array wildcard. APC itself
checks a bounded complete page, typed predicates, and exact-one cardinality,
then stores only named scalar projections. A resource may recover its identity
from an independent readback with `correlation_unique`; state remains strict
equality and the mutation response stays excluded. EXP73 loses two committed
POST responses, recovers two server IDs, completes guarded cleanup and 404
settlement with zero duplicate writes, then forges and reconciles one value-free
adapter identity with zero replay traffic.

R43F-1 extends R33/R34 through that declared correlated program without changing
their legacy artifact versions. Reduction recompiles invocation constraints,
fresh guards, and mixed body/status settlements for every variant and can
certify a complete zero-deletion fixed point when the input is already tight.
Falsification attacks seven correlation obligations per node/run and both
response-to-cleanup request edges, while `correlation_unique` is never treated
as a fabricated scalar equality. EXP74 kills 14 correlation and four provenance
mutants over two lost-response runs, emits identical direct/CLI artifacts, and
performs zero target requests.

R43F-2 extends R35 through the same declared correlated program while preserving
the legacy verifier version and artifact shape. The current-evidence gate
compares complete correlation, invocation, phase, guard, recovery, and mixed
settlement semantics, normalizes only graph-derived digests created by symbolic
account rebinding, and then requires the exact portable program to recompile.
EXP75 matches one retained correlation and two natural phases, rejects a valid
total-pointer drift under response and verification roots, and emits identical
direct/CLI artifacts with zero target requests.

R43F-3 extends R36 through the correlated provision readback while preserving
the legacy live-shadow version and artifact shape. It validates the settled
declared-lifecycle source capability, consumes one signed exact-read permit,
recompiles exact-one correlation from the live GET, compares four retained
output digests, and re-evaluates body settlement. EXP76 passes directly and
through separate-process `apc graph lifecycle-step`; an injected duplicate
match invalidates after one GET with no shadow write or redispatch. Declared
terminal-status shadowing and whole-lifecycle accumulation are added separately
in R43F-4.

R43F-4 adds a value-free verified response envelope beside each declared
lifecycle projection and binds it to the settled edge. Status-settlement
shadows freeze the exact candidate GET after any required read-only primary
guard and before effect approval/dispatch, then compare the graph-declared
status without parsing or equating the body. R37 now accepts the declared
natural phase list as well as its legacy four-phase artifact. EXP77 seals the
correlated provision and 404 cleanup into one two-phase lifecycle shadow;
invalid non-JSON content under exact 404 still matches, a wrong status
invalidates after one GET, and envelope tampering refuses.

R43F-5 extends R38 through that declared mixed-settlement lifecycle while
preserving `r38-independent-trial-v1` and its four-phase artifact. The declared
verifier binds the R43F-4 proof type, ordered phase/effect/readback/settlement
topology, and per-run response-envelope evidence root. EXP78 reconstructs two
durable natural lifecycles with distinct private inputs, sessions, and trusted
signed deployment identities into one order-invariant proposal with zero
proposal traffic. Reused deployment evidence, resealed topology, artifact
rebinding, and legacy/declared proof mixing refuse. The artifact remains
proposal-only; R39 signing, capability issue, warm reuse, and dispatch stay
closed.

R43F-6 extends R39 through the declared proposal while preserving
`r39-cartesian-promotion-v1` and its 36-request legacy body. Nine natural
lifecycle shadows cover three private inputs by three signed deployments under
nine sessions. The separate declared verifier binds one topology reproduced
from the embedded portable program, nine response-envelope evidence roots,
three canonical R43F-5 Latin batches, an active artifact-only drift
invalidation, explicit approval, a dedicated Ed25519 key, and atomic deployment
watermarks. EXP79 accounts for 18 shadow GETs and zero promotion traffic;
direct/CLI artifacts match and durable replay, rollback, equivocation, proof-
type, topology, and envelope tampering behave deterministically. The signature
grants only eligibility for a separately adapted R40 gate.

R43F-7 adapts that R40 join while preserving the historical validation schema,
verifier, and ID domain. A shared lifecycle recompilation primitive now serves
both current-evidence projection and authenticated rebinding, covering legacy
body settlements or declared mixed body/status settlements, invocation
constraints, natural phases, and guards. The separately typed declared receipt
binds the R43F-6/R43F-4 proof model and topology, the invocation contract, and
the privately materialized first absence-guard GET plus first provision POST.
EXP80 records and exactly replays the receipt with zero binder traffic and no
private values.

R43F-8 adapts R41 without creating a second executor. A separately typed
declared claim, capability binding, receipt, digest domain, verifier, and
capability policy carry the signed topology, invocation contract, exact first
guard request/response, and complete first-effect request digest through the
existing declared parent, guard evaluator, signer, D3 policy, FULL-sync
journal, and exact approval boundary. EXP81 performs one 404 guard GET and zero
mutations, replays the durable receipt, preserves legacy R41, and proves both
direct child dispatch and the declared R42 execution claim remain closed.

R43F-9 adapts R42 through that exact approval without creating a second
dispatcher. The shared unique execution row authorizes one existing child,
makes intent durable, emits one provision POST, and settles only after an
independent correlated readback. EXP82 kills the owner after dispatch and
proves a replacement can reattach only exact private arguments, recover the
server-generated identity privately, and finish with zero mutation redispatch.
The separately typed receipt binds the R43F-8 through R43F-4 proof chain and
the full request digest, then stops at unprepared cleanup with no DELETE.

R43F-10 completes that natural authenticated lifecycle without creating a
second executor. `auth admit` becomes iterative: at the settled first-edge
boundary it creates a new phase-scoped claim, restores verified response-
derived identity only from an AES-256-GCM private continuation capsule,
performs a fresh owned-state GET, and signs the exact cleanup request under a
new approval. The next `auth dispatch` consumes a distinct continuation row,
issues one DELETE, and independently settles declared 404/410 absence. EXP83
kills the owner after DELETE; a replacement owner performs readback only,
issues no second DELETE, and completes both the parent and auth flow. Public
and durable cleartext contains no raw arguments, session reference, server ID,
or decoded projection.

R33 adds `adapter-minimization.mjs` and `apc adapter minimize`. It uses the R32
projection replay as an explicit interestingness oracle for canonical deletion
transforms over graph inputs, declared response outputs, dependency edges,
request headers, and top-level body fields. Every variant must recompile through
the existing graph, settlement, and lifecycle compilers, monotonically shrink,
reproduce all durable request digests, and preserve every settlement. Identity/
state assertions, destination/source evidence, effect classifications,
generation guards, ownership, and cleanup semantics are outside the search
space. The output records accepted/refused transforms and a complete final
fixpoint pass, and claims one-minimality only within that transform set. It has
no network, capability, warm-use, promotion, or dispatch authority.

R34 adds `adapter-falsification.mjs` and `apc adapter falsify`. It regenerates
the R33 candidate from two to sixteen completed runs, then performs two
value-free intervention families. Each retained settlement observation is
changed once and must make exactly its targeted assertion fail to `unknown`;
each response value used by an effect URL/header/body is changed once and must
change the rematerialized request digest. The certificate exposes only graph
topology, JSON type, mutation strategy, aggregate coverage, and sealed composite
digests. It performs no target request and grants no capability, warm-use,
promotion, or dispatch authority.

R35 adds `adapter-current-evidence.mjs` and `apc adapter check-current`. It
validates one R34 artifact plus a newly compiled canonical graph/lifecycle,
normalizes the current account to the symbolic adapter slot, and compares exact
artifact, origin/account, destination/source, request, retained-response, and
verification-policy roots. It tolerates only additive response outputs R33
already removed and requires a matching current projection to reproduce the
minimized portable-program digest byte-for-byte. Drift returns a sealed typed
invalidation with no target request; a match grants only eligibility for live
shadow, never capability, warm-use, promotion, or dispatch authority.

R36 adds `adapter-live-shadow.mjs`, the exact-read kernel on
`VerifiedReadEngine`, and an optional live-shadow mode on `apc graph
lifecycle-step`. The candidate readback is privately materialized before the
primary edge. After the unchanged edge settles, APC validates its signed source
capability, re-derives the pre-edge plan, reserves the generated read capability
exactly once in the FULL-sync journal, and sends one mediated GET. It compares
retained canonical-value digests and recomputes settlement, then emits a
value-free match or invalidation. The primary lifecycle result remains
authoritative; complete-lifecycle accumulation, cross-deployment verification,
promotion, warm reuse, and effect authority remain later gates.

R37 adds `adapter-live-shadow-lifecycle.mjs`, an append-only per-phase receipt
table in `AttemptJournal`, automatic durable receipt recording on shadowed
`lifecycle-step`, and `apc adapter shadow-lifecycle`. Each positive receipt is
bound to the exact completed parent edge and its verified one-shot read attempt;
SQLite refuses duplicate phase/artifact inserts without replacement. The
accumulator revalidates the parent and R35 check, requires either the legacy
four ordered receipts or the declared natural phase set, and emits a
deterministic value-free lifecycle artifact with zero new target traffic. It
grants only eligibility for a distinct
session/deployment trial. Promotion signing, capability issue, warm reuse, and
effect authority remain later gates.

R38 adds `deployment-witness.mjs`, `adapter-independent-trial.mjs`, and `apc
adapter propose-promotion`. A trial descriptor points to one completed R37 run,
its current-evidence check, and an externally issued deployment witness. The
witness is Ed25519-signed under an explicit trust document, commits to an
opaque deployment identity, and binds that identity to the exact current
artifact, origin, and positive deployment generation. APC reopens each journal
and reconstructs every R37 lifecycle rather than accepting a supplied summary;
two to eight rows must have distinct runs, lifecycle proofs, private inputs,
sessions, deployments, and witness IDs while sharing one exact adapter and
semantic subject. The order-invariant proposal contains no raw values,
materialized requests, session references, deployment identities, or descriptor
paths and performs zero target requests. It is intentionally unsigned and
sets promotion, capability, warm-reuse, and effect authority to false.

R39 adds `adapter-promotion.mjs`, dedicated promotion-key initialization, and
`apc adapter promote|verify-promotion`. It reconstructs exactly nine R38
trials as a complete three-input by three-deployment Cartesian product, hashes
typed inputs separately from sessions, composes three deterministic R38 Latin
batches, reruns one exact current-artifact drift invalidation, and applies an
explicit generation floor/span policy plus `--yes`. Capability,
deployment-witness, and promotion keys must be distinct. The signed promoted
adapter and three deployment high-water marks commit atomically; lower witness
generations, same-generation equivocation, wrong prior links, altered
signatures, and authority tampering refuse. Promotion permits only later warm
validation. Capability issue, warm execution, and effect dispatch remain false.

R43F-31 adapts that same signer and journal to the native single-action proof
model. Nine R43F-30 jobs must cover the exact three-input by three-deployment
product with distinct sessions, action shadows, and trial roots. Action cells
retain `actionShadowDigest` and `actionEvidenceRootDigest` rather than fictional
lifecycle fields. The signed subject binds the action proof version and exact
one-edge topology; the portable action program must reproduce both. The same
artifact-drift control, generation policy, dedicated promotion key, atomic
rollback/equivocation watermarks, and deterministic replay remain in force.
Promotion accounts for nine shadow GETs and performs zero traffic. It grants
only eligibility for a separately invalidated warm-validation pass—never a
capability, warm reuse, or effect dispatch.

R43F-32 extends that warm-validation pass to the promoted single-action model.
It recompiles the current graph/action program under one broker-owned account,
binds exact typed inputs plus the fresh 404/410 guard and base provision
request, and records a separately typed domain-separated validation with zero
session calls. The base request is explicitly incomplete: no provider proof,
idempotency identity/header, materialized body, capability, or approval is
present. A digest-bound `requalification_required` obligation forces the next
capability gate to verify a current account-scoped provider-idempotency contract
and derive the final identity only after a capability ID exists. Direct action
capability admission therefore still refuses.

R43F-33 closes that capability gate without dispatching the action. The live
coordinator verifies a current provider-idempotency proof under a trust set
separate from APC's capability signer, scopes the proof to a broker-derived
account surrogate, and synthesizes a fresh D2 manifest from the current action
program rather than reviving its historical package. APC mints the existing
one-use capability first, derives the idempotency identity and full request from
that capability, performs exactly one fresh 404/410 absence GET, and durably
records a separate action-admission receipt. The journal retains only scoped
digests and structural evidence—never raw arguments, provider proof, session,
credential, request body, or idempotency key. Capability substitution,
proof/account/origin/resource drift, detached recovery, and direct dispatch all
refuse. The result is an exact approved action capability with zero mutation
requests. R43F-34 now consumes that admission through a distinct atomic
execution claim, substitutes only its exact approval into the existing
`VerifiedActionEngine`, and dispatches at most one mutation. A fresh engine
after durable intent may attach only exact private arguments and session state
for the compiled GET readback; it cannot rematerialize the POST. Independent
settlement emits a fixed value-free execution receipt and an adapter candidate
without another target request. R43F-35 carries the same seam through the
installed `apc cold-job` broker descriptor, MFA continuation, provider-proof
trust file, public `auth admit|dispatch|status` commands, and candidate output.
EXP107 passes numeric-loopback conformance with an ambiguous committed POST,
one independent GET settlement, and zero redispatches. Independent real-origin
and multi-family qualification remain gated as R43F-36.

R43F-36F1 independently operates the installed DigitalOcean tag lifecycle with
one client-identified POST/readback and separately approved DELETE/404 cleanup.
R43F-36F2 carries server-generated identity through the installed route: a
deliberately lost create response settles only from one complete, bounded,
exact-one correlated collection readback. R43F-36F3 adds
`application-security-lease.mjs` for one exact JavaScript HTML-meta token motif.
The compiler emits a value-free recipe; the broker privately leases the live
value, derives a custody-keyed material epoch, and seals it to the final request
without changing the canonical graph digest. Detached execution must reproduce
the binding, while post-intent recovery is readback-only and never reacquires
the token. EXP111 proves rotation refusal, zero redispatch, no public/durable
token or bare-token hash, and a zero-request candidate byproduct. R43F-36F4 /
EXP112 now installs the same contract in `AuthenticatedMediatedSession` and
`apc cold-job --application-package`: rendererless login, SSO, OTP, exact
approval, a pre-intent epoch freshness read, one ambiguous POST, independent
settlement, terminal replay, and offline candidate forging all pass. The next
gate is an independently operated MFA-heavy SPA family, not another auth or
dispatch subsystem. R43F-36F5/F5B/F5C/F5D/F5E now emit current projected
recipes from that family's shipped response-driven authentication programs
without target-code execution:
producer JSON can feed a recognized base64 hidden form, a query-bound metadata
GET can define one required MFA field and invocation-local submit, and a query-
bound return GET can define a bounded hidden form POST. F5D recognizes a unique
zero-argument helper's created input, attributes, captured encoded value,
return, append receiver, and submit sink. The installed broker accepts the cold
read switch but no broader policy flags. F5E recognizes an immutable same-origin
producer base, a fallback-assigned local form, and an unused minifier callback
index while refusing their currently analyzed variants.
Conformance passes for all five slices. A fresh operated factor POST reached
the return SPA, and its exact current main bundle and routed module produce one
producer and one consumer recipe under the guarded projection; the final cold
target transition remains pending one fresh rotating MFA value. EXP183
(`e072f2f`) proves the frozen pre-guard projection is not lossless: five
behavior-relevant source mutations left its historical recipes byte-identical.
Its source-bound replay audit also finds that the private HMAC omits method,
commitment state is scoped to one authentication invocation, restart loses it,
and the metadata/return producer GETs are uncommitted. Guard commit `d5cbf2e`
and EXP184 (`4d07432`) retain the five accepted `JSON.stringify` recipe bytes
while refusing the 103-case semantic matrix, including those five historical
collisions and 98 other semantic mutations, plus one separately counted
supplemental duplicate-`cid` append. Ten compatibility cases are separate, for
114 total generated variants; all ten are benign sibling-scope conservative
false refusals. Existing runtime observations remain historical; the stronger
typed IR is synthetic, not emitted or consumed here, and finite guard closure
supplies no lossless/universal IR, executable runtime, durable cursor/replay
fence, origin authority, P2/P3 completion, real-origin or production coverage.
No application effect authority is added.

R40, R43F-7, and R43F-32 use `authenticated-adapter-continuation.mjs`, the shared
`operation-graph-lifecycle-recompile.mjs`, a durable
`adapter_session_validations` journal seam, and an authenticated validation mode
on `apc cold-job`. The four adapter files—signed promotion, explicit trust,
current graph, and current lifecycle—are atomic and cannot be combined with
`--execute-read`. After the existing broker-owned login and OTP continuation,
APC rechecks the R39/R43F-6 signature, projects current evidence onto the portable
program, binds its symbolic account to the stable broker account plus fresh
session scope and owner generation, validates the exact typed inputs, and
privately materializes the first lifecycle frontier. Declared adapters enforce
their compiled invocation constraints and bind both the first status guard and
the first effect under a separate receipt type and ID domain; action adapters
bind a fresh-absence guard, base effect digest, and explicit idempotency
requalification obligation under another receipt/domain. The public receipt
contains only digests and structural metadata. The binder makes zero requests and grants
no capability, lifecycle start, warm reuse, or effect dispatch; owner loss
closes the session and requires reauthentication.

R41 adds `authenticated-adapter-capability-admission.mjs`, a one-use
`adapter_session_admissions` journal, and `apc auth admit`. The live coordinator
privately converts the symbolic D3 manifest to its digest-bound account and
bound graph/lifecycle closure, consumes the R40 validation once, and performs
one fresh provision-absence GET. It then reuses the R30 lifecycle parent,
capability signer, PARC decision, and exact approval machinery to stop at
`adapter_capability_ready`. R41 cannot dispatch the effect, auto-advance,
redispatch, or enter warm reuse. Raw typed values, the source
account handle, and the session reference are absent from its durable recovery.

R42 adds `authenticated-adapter-first-edge-execution.mjs`, the unique
`adapter_session_executions` journal seam, private projection references, and
`apc auth dispatch`. One immediate transaction substitutes only the exact held
R41 approval into a child-specific execution ID while the global authenticated
dispatch gate stays closed. The existing R30 child records durable intent,
dispatches at most one mutation, independently reads back and settles, emits
the complete evidence loop, and advances the parent once before stopping.
Pre-intent owner replacement requires reauthentication. Post-intent recovery
accepts only digest-matching private argument reattachment and can read back or
import, never redispatch. Raw arguments and response projections remain out of
durable/public state.

R43F-10 adds `authenticated-adapter-phase-continuation.mjs`,
`private-continuation-capsule.mjs`, and the unique
`adapter_session_continuations` journal. The same `auth admit` / `auth dispatch`
pair can be called again for the declared cleanup phase. The first-edge permit
cannot substitute, the global adapter dispatch gate remains false, and every
post-intent recovery path remains readback-only.

R43A–R43C-1 add the independent-provider cold front end. A pinned sparse
OpenAPI closure projects exact request, response, status, representation,
security, and scope claims; `cold-lifecycle-plan.mjs` combines those facts with
one explicit declarative action/ownership plan and lowers them into the sole
operation graph IR. The DigitalOcean tag witness is a natural six-node,
two-effect graph with provision body settlement, a fresh owned-state cleanup
guard, and status-aware terminal absence settlement. Its declared lifecycle
contains no dummy mutate or compensate phase and grants no dispatch authority.

R43C-2 adds `declared-invocation-contract.mjs` and adapts the existing R30
parent plus `VerifiedActionEngine` child to that natural phase list. Provider
path/body constraints are digest-bound inside the lifecycle and checked before
any request. Provision and cleanup each receive a distinct D3 approval and use
the same signed capability, FULL-sync intent, one-shot dispatcher, independent
readback, settlement, evidence loop, and durable parent cursor. Pre-intent
restart abandons approval; post-intent restart is readback/import only. EXP67
passed the public lifecycle CLI across separate processes, 204-empty cleanup,
deceptive-response and state-drift falsifiers, and eight post-intent crash
cases with zero duplicate writes. This remains numeric-loopback conformance;
R43D-0 adds `provider-preflight.mjs` and the fixed broker-only
`apc provider preflight` lane. It byte-pins the provider profile, inventory, and
plan; binds the graph to the opaque broker account; hashes rather than returns
the account identity; observes exactly two GETs; and durably prepares the first
effect challenge without consuming it. EXP68 passed conformance. The first live
DigitalOcean credential proved the account read and returned HTTP 403 at the
declared tag-read precondition, so no approval or mutation occurred.

R43D-1 adds `provider-first-effect.mjs` and `apc provider execute-first` through
the same fixed bearer broker profile. A fresh process validates the exact
short-lived preflight challenge and explicit approval, abandons the old local
permit, refreshes account and absence evidence, requires the new action's
method/origin/path/body/effect to equal the proposal, then consumes one fresh
permit in the existing R30 child. One provision is independently read back and
settled; the parent stops before cleanup. Wrong/expired approval, account drift,
present state, lost response, replay, and pre/post-dispatch crash cases make no
duplicate mutation. EXP69 passes conformance; live use remains blocked before
approval by the saved credential's missing `tag:read` scope.

R43D-2 extends the same module and durable parent with `apc provider cleanup`.
A separate fixed broker call validates the exact preflight and first-effect
artifacts, same account and compiler roots, and durable provision settlement;
it then proves a fresh owned-state guard, dispatches the declared DELETE once,
and completes only after independent 404 absence settlement. Exact replay,
lost response, and post-intent restart never emit a second DELETE. Artifact,
account, and owned-state drift refuse before cleanup mutation. EXP70 passes
conformance; no live effect was attempted because the scope block precedes the
first approval.

R43E attaches the declared-lifecycle adapter forge after that verified cleanup.
The broker requires and injects a ninth distinct absolute candidate-output path;
the candidate contains exactly provision and cleanup, keeps the cleanup 404
status settlement, includes no concrete tag/account values, and remains
unpromoted and non-authoritative. EXP71 passes conformance and R43E-1 closes
declared multi-run replay. R43F-0 closes server-generated-identity correlation,
lost-response recovery, and correlated forge/replay compatibility in
conformance. R43F-1 closes the offline declared correlation-aware
minimization/falsification gate, R43F-2 closes its current-evidence
compatibility gate, R43F-3/R43F-4 close correlated mixed-settlement live shadow,
and R43F-5 closes declared independent-trial proposal evidence. Declared R39
signed promotion closes in R43F-6; R43F-7 closes declared authenticated
validation; R43F-8 closes declared first-edge capability admission; and
R43F-9 closes declared one-shot provision/readback settlement. R43F-10 closes
the separately approved owned cleanup and terminal absence settlement.

R44G-E-B5I1B1-D2 adds `application-security-phase-evidence.mjs` and a strict
phase-evidence table to `attempt-journal.mjs`. Every new D1-backed effect signs
one value-free in-toto/DSSE intent over the exact materialized request,
approval, attempt, D1 job attestation, binding receipt, live freshness, and
recipe-specific proof. The journal inserts it atomically with the durable
attempt intent. A second signed record closes that intent over the evidence
loop and is written in the existing atomic outcome/evidence/attempt/job
settlement transaction. Recovery requires the same digest at every reached
post-intent phase and refuses missing or substituted records before readback.
EXP157 exercises the complete installed phase pair for Bearer and
ambient-cookie routes; document-token materialization/rotation remains a green
prerequisite but its full D2 phase-pair test is still open. D2 adds evidence,
not capability or dispatch authority.

R44G-E-B5I1B1-D3a adds `authenticated-source-sandwich.mjs` and the journal's
single digest-chained cross-table chronology. EXP158 registers a signed
authenticated-deployment witness plus anonymous exact-byte revalidation before
the untouched lifecycle, atomically records each durable mutation intent and
terminal cleanup absence, then accepts a distinct matching post pair and signs
one closure over the run, exact B5I0 protocol-to-lifecycle mapping, settled
children, and evidence-loop roots. Early post capture, source/protocol drift,
late pre registration, replay, and chronology tamper refuse. This is callable
numeric-loopback conformance only: C3/D1/D2 per-child projection joins (D3b),
installed broker-controlled capture (D3c), complete D3, real-origin
qualification, and every new authority remain false.

It intentionally does not implement unrestricted origins, general JavaScript
semantic closure, session export, installed OS-process-persistent or real-origin
cookie checkpoint custody, general factor-selection submission, or production
execution.

P1 through J2-C commit `a202674` provides a programmatic numeric-loopback
conformance seam for ambient-cookie owner-instance replacement inside one
still-live OS process, response-bound checkpointing of normal protected
presence/compiler GETs, and exact externalization of the complete local
authority projection. Both owner instances must receive the same explicitly
injected in-memory `EphemeralCheckpointKeyring`; cookie-mutating reads settle
the exact child before response/result visibility, while unchanged reads retain
the parent and still recheck the release fence. The historical live-response
suite passes 27/27, the historical affected P1 gate passes 153/153, and
EXP172/EXP173 verify.

`authenticated-session-authority-head.mjs` is J0's pure redacted authority
contract. It binds the exact flow-event prefix, selected current/staged capsule
frontier, custody head, and sorted value-free operation frontier to adjacent
predecessor-linked revisions. Terminal restart enrollment, intermediate MFA/
authentication events, post-terminal operation settlement, and fresh-
capability checkpoint activation have explicit transition shapes; commit
`1cd1982` fixes the final terminal replacement activation boundary.

`attempt-journal.mjs` at J1 commit `bf6470d` adds STRICT immutable authority
history and one exact current head inside the existing SQLite journal. Its
prepare/project/finalize seam runs before commit around headed checkpoint,
flow-event, and operation claim/settle/ack mutations; mismatch rolls the raw
mutation back. First checkpoint creation is the only enrollment path, legacy
state is never silently backfilled, adapter raw writers refuse headed/orphaned
checkpoint state, and head/history readers return redacted data only after
bounded reprojection. Its historical four-file focused gate passes 78/78; the
historical post-freeze full suite passes 898/898 and `apc doctor` is green.

`authenticated-session-checkpoint-keyring.mjs` at J2-A commit `e79df6c`
extends `EphemeralCheckpointKeyring` with a full redacted authority-anchor CAS.
`readAuthorityAnchor(scope)` returns the exact current anchor, while
`advanceAuthorityAnchor(expected, next)` accepts only the internally derived
adjacent transition. The anchor carries the complete J0 restore authority,
including the bounded owner-generation ledger and canonical operation
frontier; legacy high-water and authority-CAS modes cannot be implicitly
migrated into one another. This is still an in-memory process-local test
keyring, not a device root.

`attempt-journal.mjs` at J2-B commit `a1d3b73` adds the opt-in
`authenticatedSessionAuthorityExternalizationRequired` mode. Every headed raw
mutation and its J1 shadow now atomically leave the exact next authority as
`pending`; bounded readers expose the target proof, sorted pending/scope
inventories support recovery, and acknowledgement changes only the matching
head to `externalized`. Existing `unqualified` chains are not migrated. The
option defaults to `false`, preserving the legacy installed behavior.

`authenticated-session-authority-externalization-driver.mjs` at J2-C commit
`a202674` binds one exact journal object to one exact keyring object. Its
`reconcileFlow()` derives and compare-and-swaps the exact pending target, reads
it back, acknowledges the journal, and idempotently recovers lost CAS or
acknowledgement responses. `reconcileAll()` performs bounded pending, complete
journal-scope, and fresh rescan passes. `cold-flow.mjs` invokes that driver
before and after authority mutations and before authority-dependent public
visibility: restore, authentication/MFA continuation, checkpoint activation,
owner adoption/release, operation claim/settle/ack, status/result reads, and
close all fail closed on unreconciled authority. A committed operation claim is
not dispatched twice, and result-spool discard waits for the externalized
acknowledgement. `job-coordinator.mjs` constructs this exact mode only when its
same-named programmatic option is `true`, reconciles before restore/listen and
after close drain, and otherwise constructs the unchanged legacy journal.

The J2-A keyring gate passes 9/9, the J2-B journal-externalization gate passes
13/13, and the J2-C driver/ColdFlow/coordinator gate passes 30/30. The combined
authority gate passes 85/85, the affected gate passes 242/242, and the J2 pre-
freeze full run passes 948/950 with only the two expected stale `doctor` freeze
assertions. After the test-only restore-lease stabilization at `56ba390` and
freeze regeneration, the full suite passes 950/950 and `apc doctor` passes all
138 current checks. The earlier J0/J1 78/78 and post-freeze 898/898 results
remain historical evidence, not replacements for these additive runs.

J2-C does not close P1. No CLI grammar enables the opt-in mode, so the installed
`session` surface remains `unqualified`. The only exercised external anchor is
the shared in-memory `EphemeralCheckpointKeyring` inside one still-live OS
process. There is no Keychain/device custody, OS-process restart, multiprocess
CAS, bearer checkpoint, mutation-response checkpoint, or real-origin resume.
Because this keyring has no scope-inventory API, `reconcileAll()` cannot detect
a journal authority scope deleted in its entirety; `reconcileFlow(flowId)` does
refuse the orphan when that flow ID is known. The accepted privileged-broker
architecture now supersedes the former DPK-first route. The merged provider-off
custody store and async authority-store adapter are preparatory only: the driver,
`ColdFlowManager`, and job coordinator do not await the adapter, and capsule
seal/open/high-water still use `EphemeralCheckpointKeyring`. P1 independently
requires engine propagation of that adapter through unchanged J2-B/J2-C
ordering, a broker-owned opaque capsule seal/store/consume/rotate/revoke
contract, an installed fixed resume grammar, and actual owner/coordinator
process-restart proof. Only after P1 closes may the dormant P2 graph be admitted;
P3 remains later. EXP174–176 remain the modeled obligation record, and EXP177–
EXP182 remain historical native/protocol falsifiers rather than prerequisites or
promotion evidence.

The historical native admission experiment was explicitly red. EXP177 (`568822c`)
and corrected-TeamIdentifier EXP178 (`b2302d2`) both failed the first
run-unique Data Protection Keychain add with `errSecMissingEntitlement`
(`-34018`), and exact cleanup failed at the same boundary. Both source-bound
results contain zero successful Keychain calls and do not claim absence. The
second signature carried only the parsed-team application identifier, so that
local correction was insufficient. At the 2026-08-10 host check, `profiles
list -type provisioning` reported no installed provisioning profiles. At that
time APC's proposed DPK path required profile-backed authorization before any
selector-CAS, scope-inventory, OS-process restart, or `device_only` promotion
claim. EXP179 (`1ab9fb4`) adds only a source-bound, fail-closed admission
preflight. Its committed no-profile run received no explicit profile, performed
no ambient profile discovery, read no profile file, invoked no external
command, and ran no profile decoder or profile-specific validator. Profile-
specific policy validation and profile-backed DPK admission remained false. At
that revision, the proposed explicit-profile arm would have kept the authorized
bundle identifier fixed and moved run uniqueness to the Keychain service,
account, and record selector. Its
EXP180 (`afe8870`) then proves only, with synthetic nested CMS fixtures, that
outer-only verification is unsound when inner signed semantics carry authority.
TN3125 independently identifies modern `DER-Encoded-Profile` CMS bytes as the
system source of truth and warns that their format is not a stable product API.
EXP180 reads no real profile or Apple anchor and qualifies no production parser,
Apple signer/schema/trust/revocation, profile authorization, runtime admission,
or DPK gate. No custom offline parser is available absent a public stable
Apple-specific policy.

EXP181 (`f01ff84`) separately passes the fixed source-bound native authority-
record ABI in a compiled Swift/Foundation + CryptoKit helper. Its unsigned,
process-local in-memory record retains issued-owner dispositions and rejects a
burned pre-J2 owner that the unchanged inner J2 constructor would treat as
unseen. It does not alter production source and makes no Security,
Keychain/`SecItem`, profile, signing, network, broker, or authority-store
filesystem call. DPK/OS admission, authenticated persistence, multiprocess CAS,
coordinator/driver integration, restart, real-origin use, and production remain
false.

EXP182 (`116fd3e`) changes no production source. Its separate numeric-loopback
primary and witness child processes pass a bounded create-once exact-CAS,
inventory, concurrency, lost-ack, and retained-checkpoint protocol model. A
surviving witness rejects a primary regression and same-revision fork, but joint
rollback of client, primary, and the sole witness accepts a new sibling from the
older prefix. DPK custody is not a monotonic rollback counter; EXP182 likewise
proves no deployed remote service, TLS, durable storage, writer signature,
independent administration, transparency, linearizability, operator rollback
prevention, P1 advancement, real-origin use, or production integration.

That exact-profile/opaque-DPK step is no longer the current dependency. The
accepted production admission target is a privileged root-owned networkless
broker, immutable non-setuid native shim, authenticated private IPC, and broker-
issued one-use admission; Apple provisioning, Xcode, and DPK are not
prerequisites. The checked-in provider-off store proves none of those production
properties. External exact-CAS authority with complete scope inventory and any
retained-witness policy remain separate later gates before the corresponding
rollback/fork claim; EXP182 is only the protocol-model precursor. EXP177–EXP181
do not infer a universal platform requirement; browser use remains permanently
forbidden.

Authenticated coordinator bootstrap and factor continuation are installed only
for the exact registered-profile `cold-job` shapes described above. The mutation lowering
and application-operation dispatch paths remain bounded: the legacy
EXP26/EXP27 and R28 numeric-loopback classes, the installed D1c signed-package
numeric-loopback path, and separately qualified provider-family trials. R26
separately permits the
unchanged R25 six-trial certification state machine through a broker-owned
authenticated session and pinned public transport; this is conformance evidence,
not production action authority. R16 and R27 permit credential-free public read-like
GET form dispatch with no mutation claim. Generic `cold-job` conformance still
enforces numeric-loopback origins at both launcher and cold-flow-engine
boundaries. The fixed signed KeeVault grammar additionally admits only the
registered HTTPS D1c package/forge union, but an actual broker-to-APC
public-HTTPS D1c run remains unqualified. EXP109 closes one independently
operated DigitalOcean provision/readback/cleanup family; broader provider
families, live principal proof, sealed holdout coverage, production mutation
authority, and warm adapter execution remain open. R30 closes numeric-loopback
D3 authority for one canonical four-edge generation-guarded lifecycle through
the durable parent. General D3 remains open. R31 closes the first offline
adapter-candidate forge, R32 closes deterministic multi-run historical
projection replay, and R33 closes the first guarded replay-backed reduction
fixpoint. R34 closes targeted historical assertion/dependency falsification.
R35 closes exact current-evidence compatibility/invalidation, and R36 closes
one signed read-only live-shadow edge. R37 closes durable complete-lifecycle
shadow accumulation. R38 closes the first trusted independent-session and
deployment proposal seam. R39 closes the full Cartesian promotion,
negative-control, freshness/rollback, explicit-decision, and signature seam.
R40 closes non-authoritative current-session validation through the broker/MFA
CLI. R41 closes one-use first-edge capability admission plus its fresh absence
read and exact approval request. R42 closes the one-shot authenticated
approval-to-effect/readback/settlement bridge in numeric-loopback conformance.
R43C-2 closes the cold declared-phase durable runtime and agent-callable CLI in
the same conformance envelope. R43D-0 closes the installed fixed bearer broker
grammar and stopped-before-effect provider preflight. R43D-1 closes explicit
fresh-process first-effect execution and settlement in conformance while
preserving permit abandonment and readback-only recovery. Independent-provider
effect/readback/cleanup promotion now waits on a correctly scoped broker token.
R43D-2 closes the separately approved cleanup and absence-settlement process
seam in conformance. Independently operated live execution now waits on that
same token. R43F-0 closes generic correlated server identity in conformance,
R43F-1 closes its offline declared reduction/falsification proof, and R43F-2
closes current-evidence matching. R43F-3 closes one correlated body-readback
shadow through the callable CLI; R43F-4 closes its declared status and complete
R37 lifecycle-shadow seam; R43F-5 closes independent R38 declared proposal
evidence; R43F-6 closes R39 declared signing; R43F-7 closes declared R40
validation; and R43F-8 closes declared R41 capability admission. Declared R42
provision dispatch/settlement closes in R43F-9; R43F-10 closes separately
approved declared cleanup with sealed crash-durable continuation state. Warm
reuse and independent-provider production authority remain open.

R44B promotes the R44A warm-evidence seam into the installed CLI without
promoting reusable authority. `apc app` provides the qualified
`--warm-store DIR` path; optional `--journal FILE` and `--key FILE` pin the
verified-read journal and Ed25519 planning signer. Direct authenticated
`apc cold --warm-store` is still parsed, but session-private planning remains a
typed unavailable result rather than qualified warm reuse. The store keeps immutable SHA-256/size-checked bodies
behind a bounded SQLite generation/history/tombstone index, applies conditional
validators only to the exact representation, and admits a `304` body only after
local verification. Authenticated requests expose only a broker-HMACed opaque
account/origin scope and the exact current request variant, so a verified object
may rebind across session rotation for the same account but never across
accounts. The signed planning record is bound to the current evidence root,
intent, arguments, compiler/tactic/verifier/policy versions, and account scope;
it contains no credential, cookie, signing key, capability, permit, or dispatch
authority. Every `--execute-read` call still creates a fresh one-use permit,
distinct durable attempt, live GET, and independently verified response.

```text
apc app --url HTTPS_URL --intent TEXT --execute-read \
  --warm-store DIR --journal FILE --key FILE --json
```

EXP118 proves a two-process public settled read with three verified CAS hits,
44.452% lower wall time, stable result/capability identity, distinct permits and
attempts, a tamper-refusing signature, and 46/46 independent checks. This does
not promote warm adapter or execution-capability reuse, nor claim an
authenticated real-origin warm settlement.

The optional reliability runtime adds labels and diagnostics around this same
path; it does not add a second compiler or a provider dependency. `apc app`
accepts `--reliability-mode pure-cold|assisted-evidence|fast-warm|max-reliability`,
an optional audit-only `--reliability-evidence FILE` in the assisted/max modes,
and `--reliability-trace FILE`. Direct `apc cold` accepts only fresh
`pure-cold|assisted-evidence`, including proved GET reads; session-private
`fast-warm|max-reliability` and deployment-witness combinations fail closed
before credential access. Zero evidence records is valid. Pure and warm-only
modes reject optional records; the app max mode requires a verified read for
any claimed success. The fixed evidence shape explicitly denies publisher,
integrity, semantic, effect, verifier, authentication and dispatch authority.
It carries no candidate values and never enters `compileApplication()`.

The resulting `apc-reliability-trace.v1` is value-free and non-authoritative.
It projects existing compiler-stage observations, warm/CAS disposition, fresh
dispatch and verification state, typed failure/recovery, and a separate core
outcome digest. URLs, intents, arguments, headers, bodies, cookies and
credentials are omitted. Acquisition/compiler exceptions also emit a trace;
recovery never authorizes blind redispatch. EXP187 falsifies the local contract
across 12,000 builds (17/17 structural checks, p95 0.045–0.171 ms) and records
one installed provider-disabled public read with one dispatch, zero replay and
an equal pure/assisted core digest. This is integration evidence, not proof
that an external provider improves task success. EXP186's live route-source
404 and EXP117/118's positive snapshot/CAS measurements still control provider
and snapshot decisions.

R44C closes a distinct cold-compilation gap in the same `apc app` path. The
linked-AST proof layer now resolves unambiguous Rolldown-style module assignments
and exact ESM aliases, recognizes Angular class-field `inject(HttpClient)`,
evaluates bounded imported object/class-field URL constants, and proves the
documented DI class-interceptor bridge through its root provider array and
`handler.handle(request)` forwarding. Dynamic, ambiguous, computed, escaping,
or destination-changing motifs remain typed refusals. The finite protocol ledger
also retains the selected operation deterministically when more than 32 proved
candidates exist and reports the omitted count.

EXP119 acquired eight current public artifacts, upgraded 48 of 53 operations,
and executed one exact product-search GET through a fresh one-use permit and
independent response verification: HTTP 200, one dispatch, zero replay, 48/48
independent checks, and no browser, DOM, target-code, credential, or mutation
authority. Conditional local-state authentication headers remain unproved; this
is a bounded anonymous family result, not Angular-wide or authenticated proof.

R44D extends the same compiler and read engine with a typed URL-binding layer,
not a second application path. It structurally proves immutable Angular
`HttpParams` construction with self-rebinding `.set(...)`, reproduces the exact
default `HttpUrlEncodingCodec`, retains strict finite path choices, and carries
both constructs through proposal, fixed ProofState, signed capability, and
request materialization. Operation-specific header proof can also close the
exact GET short-circuit in Angular's XSRF interceptor and optional
`Authorization` only when its guard/value relation is exact and its anonymous
branch adds nothing. Custom codecs, append/multi-value updates, dynamic
branches, mismatched guards, and query-key drift refuse.

EXP120 acquired 22 current public Angular RealWorld artifacts, proved 17 of 18
destinations and six closed reads, then executed exactly
`GET https://api.realworld.show/api/articles?limit=20&offset=0`: HTTP 200, one
dispatch, zero replay, 84/84 independent checks, and no browser, DOM,
target-code, credential, or mutation authority. This is an independent
esbuild/Angular functional-interceptor result; authenticated header values,
arbitrary query builders, mutations, and Angular-wide compatibility remain
unproved.

R44E hardens the warm layer around the R44D compiler. Warm build identity is no
longer a curated file list: APC parses exact transitive relative-ESM closures
for the build, tactics, verifier, and policy roots and binds package manifests
plus Node major. A reachable non-literal dynamic import, missing extension,
symbolic link, or repository escape refuses. If a publisher says `no-store` or
`Vary: *`, the current cold compile and fresh read may still complete, but APC
emits `warm_planning_unavailable` and writes no planning record.

EXP121 passed 57/57 independent checks. Juice Shop reused one signed planning
product after eight verified CAS hits while issuing fresh permits and attempts.
RealWorld completed the same typed article read twice, validated 22 cacheable
secondary artifacts on the repeat, and retained zero entry/planning records
because its entry says `no-store`. Changing only a copied production URL-
binding leaf changed all applicable build roots and made the real signed plan
refuse with `warm_planning_input_drift`. Proof-causal omission of unrelated
third-party artifacts remains gated; no hostname allowlist is installed.

R44F turns the JSONPlaceholder falsifier into the full-current-snapshot oracle
for that next optimization. Revalidation visits every signed transcript URL
once and seals each current response in a client with no credential accessor,
generic network handle, mutation method, capability, or permit. The complete
artifact/description/proof/reconciliation/ranking compiler then runs against
those bytes without another acquisition pass. A genuinely new graph input may
cross the existing pinned bounded client once before it too is sealed. The stale
proposal is never used: semantic equivalence is diagnostic, the current product
is signed, and every live read receives a new artifact-bound capability,
one-use permit, durable attempt, and independent settlement.

EXP122 passed 42/42 independent checks. A changing live Google Tag Manager
artifact altered JSONPlaceholder's artifact root but not its selected protocol;
APC performed five snapshot replays, zero expansion requests, replaced the
planning record, and settled the same exact todo GET with fresh authority. Juice
Shop remained the unchanged eight-CAS-hit control. The 11/11 focused suite also
proved changed selected requests, competitive ambiguity with no dispatch, one-
time import expansion, publisher no-store refusal, request-scope drift, corrupt
snapshot refusal, and expansion-budget refusal.

R44G-A adds the first bounded proof-causal fact family in
`proof-causal-artifact-facts.mjs`. The existing direct built-artifact extractor
now emits a deterministic, value-free fact bound to exact current bytes,
artifact/runtime URLs, argument-name shape, and the transitive tactic root. APC
signs each capsule with its existing Ed25519 key and installs it atomically in a
private bounded store. Signature/identity/input drift quarantines and
recomputes; publisher storage refusal compiles in memory without reading or
writing a capsule. Changed negatives are always reclassified.

EXP123 passed 21/21 independent checks and 15/15 focused clean-oracle and
adversarial tests. During a live JSONPlaceholder drift, five of six exact
artifact facts hit signed capsules and only the changed Google Tag Manager fact
was recomputed. The complete current global compiler still reproduced the R44F
plan contract and settled the same todo GET through a fresh capability and
permit. Source-map, client-flow, description, global reconciliation, ranking,
transition, response-verification, and materialization fact reuse remain false;
R44G-B used a non-semantic observer to measure 15 compiler stages across 18
installed-CLI compiles on JSONPlaceholder, Juice Shop, and RealWorld. Observer
state and clocks never enter compilation or signed planning. Client-flow
reconciliation was the largest non-I/O stage on all three, and a CPU profile
showed repeated semantic tree walks—not Babel parsing—as the dominant work.

`proof-causal-client-flow.mjs` therefore stores a signed exact-root link result,
not a serialized AST. Its input binds every artifact digest, the exact incoming
static-operation set, runtime base, argument-name shape, tactic root, signer,
and lifetime. Any drift or tamper recomputes; invalid capsules quarantine; an
entry or artifact `no-store` response prevents loading and persistence. EXP124
passed 13/13. Juice Shop's client-flow stage fell from 1,567.655 to 45.544 ms
median and total CLI wall time fell 53.327% with 3/3 semantic equality.
JSONPlaceholder produced both exact hits and honest dynamic-root misses;
RealWorld produced three publisher-policy refusals. `warmReuse` exposes the
non-authoritative `proofCausalClientFlow` and `compilerStageAttribution`
records. EXP124 identified acquisition as the largest total stage on every
measured family.

R44G-C addresses that acquisition ceiling without changing request semantics.
`PublicHttpsClient` now offers a compiler-scoped session that retains at most 32
per-origin Undici agents created by APC's existing public-DNS pin. The compiler,
warm public/authenticated wrappers, authenticated cross-origin public-artifact
client, and sealed-snapshot fallback forward the exact session boundary.
Requests, redirects, and cookie changes remain sequential; connections are not
pipelined; no request is added; every retained dispatcher closes (or is forcibly
destroyed after a failed graceful close) in `finally` on success or refusal.
Overlapping compiler sessions on one mutable client refuse before acquisition.
Connection metrics are observational methods on the public client and never
enter a compiler report or signed product.

EXP125 passed 15/15 checks across nine alternating real A/B pairs, including an
installed `apc app` compile. All request
counts matched and all seven current-byte-comparable pairs produced identical
semantic products. Juice Shop acquisition fell 34.078%, RealWorld 66.342%, and
aggregate acquisition 48.036%. JSONPlaceholder's five distinct origins
produced zero hits, proving bounded no-op behavior. Parallel artifact fetching
remains gated because a concurrency limiter alone cannot preserve mutable
cookie/request-state order.

R44G-D adds the first red-green client-flow module slice. `client-flow-proof.mjs`
now builds one exact-current-byte node/parent index per artifact and consumes
ordered candidates for whole-module registration, sink, wrapper, and Webpack
queries; it does not serialize the AST. The signed global result includes a
canonical influence/dependency summary for every artifact. If a later root
changes, only a module that was previously a dependency-free proved negative
may be recomputed independently. Its current semantic fingerprint must remain
green, the artifact URL set and operation/runtime/argument/tactic roots must
remain exact, and APC signs a replacement link capsule under the new exact
artifact root. New influence, imports, parse failure, operation drift, tamper,
expiry, or `no-store` runs the full current oracle or refuses persistence.

EXP126 passed 14/14 checks over nine real pairs. JSONPlaceholder produced a
real selective hit for changed Google Tag Manager bytes. Separate real audit
lanes exercised exact-root clean-oracle reuse, while focused tests required the
selective path to equal the current clean compiler and falsified new influence
or imports. Juice Shop retained exact hits; RealWorld retained three publisher
`no-store` refusals. The one-pass index lowered cold client-flow medians from EXP124's
414.191/1,567.655/326.943 ms to 211.255/812.587/156.075 ms across the three
families.

R44G-E adds the first dependency-sensitive positive-query slice. Every module
now carries a complete positional-syntax leaf, exact side-effect/import/re-export
edges, raw framework-version facts, and stable selectors for APC-generated byte
evidence. A changed positive leaf may reuse the prior global semantic result
only when its complete current leaf stays green, its dependency component is
acyclic, the source-sensitive operation/wrapper boundaries are absent, and
every prior selector resolves against current bytes. APC then rematerializes
current byte offsets, snippet hashes, artifact provenance, and destination-proof
digests before signing the new exact root. Cycles, semantic/position/dependency
drift, untracked anchors, tamper, expiry, and `no-store` run the clean compiler
or refuse persistence.

EXP127 passed 14/14 independent checks over freshly acquired Juice Shop,
RealWorld Angular, and JSONPlaceholder shapes. A controlled raw-spelling change
to an actual Juice Shop Angular chunk kept the complete leaf equal, produced one
audited positive-query hit, rematerialized 430 evidence occurrences, and matched
the current clean compiler byte-for-byte. Its selective lane measured 213.938 ms
against a 734.223 ms clean reconciliation (70.862% lower). Three red mutations,
a cycle formed from a real dependency edge, signed-capsule tamper, and
RealWorld's live `no-store` response all refused. The run proves the E-A lossless
boundary. R44G-E-B0/EXP128 now adds a process-independent `get`/membership/
own-property/enumeration witness and one ESM module-interface query product.
Seventeen closed products across the same three public shapes carried 17,050
observations; an unread private-definition edit stayed green and matched clean
recomputation, while export-definition, binding, shape, and tamper controls went
red or refused. This is an experimental callable library, not a whole-flow warm
hit. R44G-E-B1/EXP129 now moves exact-one Angular registration adjudication and
operation-to-injected-sink admission onto pure query functions used by the
ordinary compiler; opt-in tracing emits the durable products off the critical
path. The two independent Angular families selected one registration each and
matched 71/71 current framework operations, the non-Angular control stayed
empty, and 17/17 checks retained clean-oracle equality. R44G-E-B2/EXP130 now
adds an exhaustive content-keyed candidate frontier for every current artifact,
including empty frontiers. It covered all 106 real cold registration/sink
candidates, caught injected private candidates, exact-replayed 7.073×–7.953×
faster, and passed 18/18. R44G-E-B2-RESOLUTION/EXP131 adds a lean import/export
fact product, immutable cross-module binding paths, exact parent replay,
current-selector rematerialization, affected-path rebind, and ordinary B1
compiler consumption. It resolved 174 paths across two Angular build families,
preserved cold-oracle equality, improved full Angular reconciliation
1.236×–1.295×, and passed 23/23. The product is callable only as an explicit
non-authoritative compiler input. R44G-E-B3-COMPOSITION/EXP132 now adds an
explicit product for ordered interceptor effects, linked destinations, and
closed request options. It emitted 71 flow facts across the same two Angular
families, rematerialized current selectors, reproduced the B2-only cold oracle,
invalidated interceptor/destination/option/root drift, and passed 23/23.
Retained full-reconciliation ratios were 0.985× and 0.973×, so this is a
deterministic audit/adapter seam—not an automatic latency cache.
The B3 product is unsigned: the explicit compiler input is an APC-produced
local bundle, while any persisted or cross-process installation must first pass
the separately signed warm-store trust contract. Validation returns detached
canonical copies so caller mutation cannot poison memoized replay state.
R44G-E-B4-ARENA/EXP133-134 profiles the actual consumer hotspot and adds one
opaque process-local exact-byte arena, bounded to 24 parsed records and
canonical detached query leaves. It reproduced every current cold oracle and
made repeated B3 reconciliation 4.572× and 7.994× faster on the two Angular
families. Equal-byte object clones remained eligible; current-byte drift made
B2/B3 fall back; retained RSS stayed within 1.005× on those families. Fresh
single-use Juice reconciliation missed the 1% gate at 1.032×, and complete
product-first-use remained 4.800×–5.495× slower than cold, so unconditional
installed capture was removed and default product construction stays gated.
R44G-E-B5/EXP135-138 resolves that producer fork. Profiling measured exhaustive
construction at 3.877×–3.979× cold cost with three independent parse families.
A correct Babel semantic-Merkle adaptation was 2.269×–4.514× slower and now
lives only under EXP136. The application compiler instead emits a detached
proof-reached candidate seed from facts the ordinary cold proof already
produced. Across two Angular families and a non-Angular control, construction
kept combined cold latency at 1.000×–1.009×, retained 65 proved operations,
and passed exact replay, changed-byte, mutation-isolation, nested-tamper, and
strict source-verification controls. The seed has no cache, planning,
capability, permit, or dispatch authority and cannot self-promote. A lifted
source-map dependency outside the acquired set returns a typed nonfatal
byproduct refusal. `src/client-flow-adapter-forge.mjs` now supplies B5F off the
ordinary path: strict seed/source verification, direct and exact inline
source-map closure, content-addressed protocol-program synthesis, exact-program
deduplication, full-cold replay, and an authority-free promotion proposal.
EXP138 passed 12/12 across three real families; forge plus replay cost at most
0.143× cold and made zero target requests. Agents can request this explicitly
with `apc app --candidate-output FILE`. The result cannot enter the existing
R31 forge until a settled task evidence loop is joined at B5G. B5G now exposes
`apc app --forge-store DIR` plus `apc adapter bridge-client-flow`, retaining
only eligible credential-free publisher-storable inputs and joining exact cold
aliases to one mature journal-forged action candidate. B5H adds
`apc adapter admit-client-flow-spine`: it requires two to sixteen matching
signed bridges with distinct private input/session bindings, re-forges every
mature candidate from the journal, and passes only sorted action job IDs to the
unchanged R32–R35 action spine. EXP140 passed 12/12 with byte-identical direct
native products and zero admission traffic. B5I0 now exposes
`apc adapter bridge-client-flow-lifecycle` and
`apc adapter admit-client-flow-lifecycle-spine`: an explicit topology binding
maps current cold aliases to every guard, effect, and readback in a mature D3
provision/cleanup lifecycle, and two to sixteen independently bound lifecycle
journals enter the unchanged generic R32–R35 spine. EXP141 passed 13/13 with
three cold aliases covering six topology roles across two independent runs,
five native modules byte-identical to B5H, exact direct/native products, and
zero added traffic. The result remains non-authoritative; a genuine
publisher-shipped-JavaScript real-origin lifecycle and warm consumption were
still gated at B5I0. B5I1B1-A/B/C now installs the provenance adaptation:
brokered cold compilation emits a value-free DSSE/in-toto deployment witness;
one anonymous exact-byte refetch per query-free JavaScript subject creates a
signed receipt; and only publisher-storable public bytes enter a signed,
content-addressed `authenticated_deployment_public_refetch` forge record. A
fresh `apc adapter bridge-authenticated-client-flow-lifecycle` process
revalidates that chain and invokes the existing B5I0 lifecycle bridge without
changing it. EXP149 made the adapted and legacy bridge products exact-equal and
added zero bridge requests. C2 adds
`apc adapter admit-authenticated-client-flow-lifecycle-spine`: a fresh process
reloads two to sixteen capsules, derives every guard/effect/readback binding by
exact-one HTTP protocol-operation shape compatibility, requires independent witnesses,
authenticated sessions, public refetches, lifecycle sessions, typed inputs,
and evidence loops, joins the witness account commitment to both each
historical settled-run graph and the fresh current graph,
then invokes the unchanged B5I0 R32–R35 spine. EXP150 proves duplicate-source,
cross-account, ambiguous-alias, unrepresentable-flow/security, oversized-list,
and signature-tamper refusal while preserving the exact inner
spine product and adding zero target requests. Two independent reversible
real-origin tasks from current deployed application JavaScript remain
B5I1B1-D; the signed admission grants no lifecycle, live-shadow, warm,
capability, or dispatch authority and does not claim source/run session
causality. URL placeholder names and URI-component codec shape are compared,
but the cold operation does not claim the graph's argument/response binding
value flow. Explicit mapped cold URL/query/payload/header/security semantics
that cannot be represented refuse; the outer status is non-authoritative and
cannot proceed to live shadow. The compiler recomputes the historical account
join from the journal; because account objects are intentionally absent from
the portable spine, standalone validation verifies the outer signer's
attestation of that join rather than replaying the journal. C3 closes the
request value-flow seam through the installed
`apc adapter admit-authenticated-client-flow-lifecycle-value-flow` command.
C3 reconstructs each authenticated cold request program and proves its
URL/body/public-header value tree equals the operation graph after only strict
settlement and fresh-guard equalities available before the request. Two source
proofs must share one semantics digest. The output is a DSSE v1 / Ed25519
in-toto attestation around unchanged C2/R32–R35 products. It grants mapping
authority only for `typed_request_value_flow`; it records historical
live-shadow preconditions but requires a separate fresh live-shadow admission.
That record is not live-shadow, real-origin, capability, warm, promotion, or
dispatch authority. B5I1A now closes
the preceding packaging frontier in the installed
application compiler. Exact entry metadata can select one registered Module
Federation remote, and a side-effect-free Webpack interpreter resolves literal
public paths, finite chunk-hash maps, module-factory aliases, and exposed
chunks. Causal assets outrank advisory preloads under the unchanged 24-artifact,
72-frontier, and 32 MiB limits. EXP142 reached DigitalOcean's current public
active registration chunk at artifact index 4 and extracted seven operations;
two GET snapshots retained the same causal frontier and operation census while
their non-compiler entry bytes changed. No container/page code, browser, DOM,
credential, mutation, warm, capability, or dispatch authority was added.
EXP143 adds the adjacent publisher-SDK lifecycle path: current Octokit route
tables and request/response transport reconcile with a pinned OpenAPI root,
compile into the existing six-node declared lifecycle, and complete through the
installed GitHub-keyring broker. EXP144 adds
`protocol-lifecycle-evidence-bridge.mjs`,
`protocol-lifecycle-spine-entry.mjs`, and the shared
`declared-lifecycle-native-spine.mjs`. The first command signs an exact
publisher-operation-to-lifecycle mapping against one settled journal; the
second privately requires at least two independent sessions and inputs and
feeds only their run IDs into unchanged R32–R35. Both
`apc adapter bridge-protocol-lifecycle` and
`apc adapter admit-protocol-lifecycle-spine` passed fresh-process CLI
conformance with zero bridge/admission requests. The result is non-authoritative
and keeps publisher-SDK provenance distinct from deployed-application code.
EXP145 expands the compiler side of that publisher path to a second request
dialect. Current `stripe@22.4.0` resource classes and their shared transport
chain reconcile with a pinned current Stripe OpenAPI root into four Product
operations, including form-v1 request encoding, fixed JSON responses, opaque
Bearer materialization, and a publisher idempotency hook. Ordinary `apc app`
returns the resulting `compilerByproducts.publisherProtocolDialect`; it is a
detached evidence product with no credential, target request, lifecycle,
capability, or dispatch authority. Exact filtered-collection absence is the
remaining P2B settlement obligation.

R44G-E-B5I1B1-D3B5A/B/C/D and D3B6 now close the installed source-derived
reversible-lifecycle path. `client-flow-lifecycle-motif.mjs` selects one
bounded request-derived POST/GET/DELETE triplet from the current authenticated
forge input; `client-flow-lifecycle-baseline.mjs` records one broker-bound
structural 404/410 baseline; and `client-flow-lifecycle-lowering.mjs` emits the
exact six-node graph and two D3 manifests consumed by the existing broker,
journal, approval, executor, readback, and cleanup engine. The fixed KeeVault
descriptor-3 grammar exposes baseline and separately approved lifecycle calls
without generic process or credential flags.

When no usable publisher response description exists, D3B6's
`response-object-witness.mjs` compiles only exact identifier morphs of shipped
URL placeholders, argument names, and request-body members. The readback must
be an exact GET/200 JSON response containing exactly one bounded co-parent
object whose scalar identity and state strictly equal the typed invocation.
Provision and cleanup responses use `representation: opaque`, carry no
accepted statuses or outputs, and cannot settle an effect. EXP170 proves the
installed absent/present/absent lifecycle even when those responses lie with
503/500, and refuses no-effect, status-drift, state/cardinality/alias,
fresh-guard, and cleanup failures without mutation redispatch. This remains
one numeric-loopback conformance family with no real-origin, adapter-promotion,
or production authority.


## Linked OAuth account discovery

When an identity operation reads a verified GitHub viewer marker at the exact
GitHub origin, the broker automatically saves a GitHub OAuth account if it is
not already present. For example, GitHub reached through an existing Google
profile becomes `GitHub - <username> (via google)`. Account discovery currently
supports GitHub; a page URL, caller-supplied authentication selector, sign-in
form, or pending verification alone cannot create an entry.

The new account has its own immutable broker and identity IDs but references
the original native browser profile through `profile identity` and `profile
account` metadata. Credentials, cookies, and device state are never copied.
Selecting the linked GitHub account reuses that profile. Before active use,
the kernel checks the signed-in GitHub viewer; an expired or different account
returns `identity_linked_account_unverified` before the requested action.
The source profile can then be used to restore the intended sign-in.

All linked identities share the profile's queue and exclusive custody. Their
provider/account metadata remains separate. Existing independent profiles are
not rebound, and repeated discovery is idempotent within the vault. Automatic
registration requires a writable, unlocked broker; otherwise the successful
browser operation remains successful and `accountDiscovery` reports deferral.
The same applies to a metadata save failure: do not repeat the website action.
A later observation can retry registration.

Results may contain `providerAccount` (verified provider, public account name,
origin and timestamp) and `accountDiscovery` (created/existing/deferred/conflict,
account ID and linked profile ID). The OAuth listing displays the new account
through the existing UI. Native profile resets are refused while accounts share
that profile; reset of shared session state requires explicit coordination.
