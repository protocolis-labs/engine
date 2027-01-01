// HOSTEDSWITCH (HOSTED-SWITCH-BUILD-BRIEF.md §1, 10.2, 10.3, 10.15, 10.17.2, C4): the one module that knows whether THIS
// process is the hosted service's. It reads APC_HOSTED once, when it is evaluated, and keeps the answer for the life of
// the process: never lazily, so a variable removed or set afterwards changes nothing (C4).
//
// On a person's own machine APC_HOSTED is unset (src/apc.mjs removes a stray one first, src/apc-hosted-strip.mjs), and
// this module then does nothing at all: no file is read, nothing is computed; isHosted() is a constant false.
//
// Hosted, it reads the starter's hand-over (10.2, 10.15): a small record, named by APC_HOSTED_RECORD, directly in the
// start's sessions folder (EXP239_SESSIONS_ROOT), a regular 0600 file owned by this user, never a link. It carries no
// secret: the tenant, one task or many, and the starter's settings. The settings in effect are then the engine's hosted
// table (src/pure/hosted-table.mjs) with what the record names, a safety key never from the record. Anything wrong with
// the switch or the record leaves the process hosted (no settings file is ever read) and makes hostedStartRefusal()
// answer; the session program then refuses to start (it stops accidents, not malice: a pipe replaces the file at the
// planned native build, before anything secret travels).
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, linkSync, lstatSync, openSync, readFileSync, readSync, realpathSync, unlinkSync, writeSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { HOSTED_SAFETY_KEYS, HOSTED_SETTINGS } from './pure/hosted-table.mjs';
import { validatedSettings } from './pure/apc-settings-schema.mjs';

// Every module that asks this one (proof 1, §5.1, 10.11.1): a new place fails the static row until it is added here.
export const HOSTED_SWITCH_SITES = Object.freeze([
  { file: 'src/apc-owner-env.mjs', reason: "the session program's first import: the holder is evaluated before anything removes the switch (C4), and the owner's own removal lives there" },
  { file: 'research/experiments/exp239-warm-session-owner/owner.mjs', reason: 'the start refusal, status and hello, the op table, listed pages, one task, no window (§1.3, §3, 10.5-10.7, 10.2)' },
  { file: 'src/apc-settings.mjs', reason: 'the two loaders answer from the record and the table; key files, replay and the writers (10.17.1, 10.16.2, F1, C5)' },
  { file: 'src/apc-site-router-settings.mjs', reason: 'the browserless operation switch is a separate person file; hosted it must never read local settings' },
  { file: 'src/apc-auto-map-settings.mjs', reason: 'automatic site learning is a separate person file; hosted it must never read local settings' },
  { file: 'src/apc-agent-command.mjs', reason: 'agent command catalogue hides the person-only mapped-site switch while hosted' },
  { file: 'src/apc-broker-tui.mjs', reason: 'person settings UI omits the mapped-site switch while hosted' },
  { file: 'src/apc-browser-cli.mjs', reason: 'browser front door bypasses mapped-site routing while hosted' },
  { file: 'src/apc-viewer-api.mjs', reason: 'person settings API omits the mapped-site switch while hosted' },
  { file: 'src/apc-broker-graphical-settings.mjs', reason: 'graphical settings closure reaches the hosted guard through the person-only settings surface' },
  { file: 'src/apc-history-settings.mjs', reason: 'history settings closure reaches the hosted guard without opening local settings' },
  { file: 'src/apc-logs-settings.mjs', reason: 'logs settings closure reaches the hosted guard without opening local settings' },
  { file: 'src/apc-reviewed-navigation.mjs', reason: 'reviewed navigation closure asks the hosted holder before local navigation state' },
  { file: 'src/apc-window-consent.mjs', reason: 'census K: reads the settings file itself; hosted, the settings in effect and no window (C3, §3.5)' },
  { file: 'src/task-done-settings.mjs', reason: "census L: reads the settings file itself; hosted, its receipt digests the settings in effect (C3)" },
  { file: 'src/apc-agent-settings.mjs', reason: "the settings op's own reader and its change log: refused hosted (§3.1, C3)" },
  { file: 'src/apc-failure-log.mjs', reason: "the owner's failure log parses the settings file and the ON/OFF switches itself (not in the census; F2)" },
  { file: 'src/apc-failure-client.mjs', reason: 'census G: parses settings.json itself, and the ON/OFF switches in the home folder (10.17.6, F2)' },
  { file: 'src/request-approval-gate.mjs', reason: "census N: builds its path from the OS account's home; hosted it reads no folder (10.17.6)" },
  { file: 'src/apc-broker-review-config.mjs', reason: "the reviewing model's configuration beside the settings file: no reviewing model hosted (C3)" },
  { file: 'src/apc-broker-relay-pin.mjs', reason: "the relay PIN's state beside the settings file: no PIN hosted (C3)" },
  { file: 'src/apc-broker-confirm.mjs', reason: "the broker's own separate settings file: not read hosted (C3)" },
  { file: 'src/apc-broker-vault.mjs', reason: 'no vault object in hosted mode: create and open refuse (10.4)' },
  { file: 'src/apc-credentials-fence.mjs', reason: 'hosted credentials cannot inspect or change local vault fences' },
  { file: 'src/apc-corpus-client.mjs', reason: 'the shared corpus is off hosted whatever the environment says; its key file is never looked for (code-mode 1 Dec, ruling 1)' },
  { file: 'src/apc-document-scan-host.mjs', reason: 'hosted, the scan model folder is the one the start record names, or none; never under HOME, never the account home (ruling 2)' },
  { file: 'src/attempt-journal.mjs', reason: "hosted, its attempts store lives in the session's own state folder, never under the account's home (ruling 3)" },
  { file: 'src/apc-vault-key-store.mjs', reason: "0.10.14.7's own vault-key store: hosted, no call touches the filesystem (H4); the switch has left the environment by then (10.14), so it asks here" },
  { file: 'src/apc-recipe-build-job.mjs', reason: "B2 teaches nothing hosted (F1): its build job asks the holder, or, on the recorder's worker thread (whose environment the switch has already left), the main thread's answer handed in at the worker's start" },
  { file: 'src/apc-recipe-build-runner.mjs', reason: "hands the recorder's worker the main thread's holder answer at start (workerData.hosted), since a worker's own holder never sees the switch (10.14)" },
  { file: 'src/apc-identity-kernel.mjs', reason: "SIGNINLANE01419 D1: the account lane installs its own browser on a person's machine only; hosted, the image carries it and nothing is downloaded at request time (code-mode 14:27Z, D1 (4))" },
  { file: 'src/apc-broker-private-transfer.mjs', reason: "AGENTPAYS01431: an unset payment setting means the agent pays on a person's own machine; hosted keeps the legacy wallet rule (no vault object there in any case, 10.4)" },
  { file: 'src/apc-person-notify.mjs', reason: 'AGENTPAYS01431: a desktop notification for a request that waits for the person; never sent hosted (no person at that machine)' },
  { file: 'src/apc-document-nemotron-host.mjs', reason: "NEMOTRONLANE01015: hosted gets nothing (DESIGN-B): the second table reader answers unsupported before it reads a folder, probes CUDA or starts a process" },
  { file: 'src/apc-document-nemotron-install.mjs', reason: "NEMOTRONLANE01015: the lane never installs hosted: installNemotron refuses, its status says why, and its component folder is never looked for under the account's home" },
  { file: 'src/no-auth-read-r3-source-owned-executor.mjs', reason: "hosted, its state folders live in the session's own state folder; the account's home is never asked for (ruling 3)" },
  { file: 'src/apc-site-map-index-source.mjs', reason: "ENTRYHINTS1112 part 5 (ruling 214): hosted, the certificate index (CertSpotter) is asked only with a key the operator configured" },
]);

// The environment census (10.3, 10.16.7; a reviewer's v2.13 ruling on m5): DATA, one class for every APC_*/EXP239_* name the
// hosted import closure names (comments removed; strings included), the switch itself aside:
//   honoured-by-owner  the session program honours it on a hosted start (the adapter's owner environment, the record's
//                      path, the supervisor's own, the starter's TLS pin, its own loopback bypass, 10.9's two);
//   honoured-by-drive  read through an environment object by the drive, in the adapter's own process (the per-run values,
//                      ADAPTER-SEEDED-KEYS E);
//   ignored            not part of the hosted contract: no starter sets it (among them names that are constants, not
//                      environment variables). NOTHING is removed from any environment at run time in this release.
//   outside            read only in shipped files the hosted path does not import (a reviewer 17:07Z): not `ignored`, so a
//                      file that later joins the hosted path fails the closure row until its names are classed again.
// 193 names: 25 honoured-by-owner, 55 honoured-by-drive, 93 ignored, 20 outside (AGENTPAYS01431 adds APC_PERSON_NOTIFY, ignored;
// FINISHREPLIES01431 adds APC_FINISH_REPLIES_FILE, honoured-by-drive like APC_GEARBOX_FILE: the drive's own file, read from its env object;
// NEMOTRONLANE01015 adds its 11 APC_NEMOTRON_* names, ignored). Generated by the builder from the
// closure, the outside class from every shipped file; the freeze's static rows recompute the names (the closure and every
// shipped file) and fail on one with no class, or on a closure name classed outside.
const HONOURED_BY_OWNER = Object.freeze([
  'APC_AGENT_MODE', 'APC_AGENT_NAME', 'AI_AGENT', 'APC_BROKER_STATE_ROOT', 'APC_DRIVER_IMPL', 'APC_DRIVE_CLIENT', 'APC_DRIVE_MODE',
  'APC_FAILURE_LOG_DIR', 'APC_HOSTED_RECORD', 'APC_HOSTED_TENANT', 'APC_HOSTFACTS_DIR', 'APC_IDENTITY_STATE_ROOT',
  'APC_KNOWLEDGE_ROOT', 'APC_PROXY_LOOPBACK_BYPASS', 'APC_PROXY_PUBLIC_ONLY', 'APC_RECIPE_CAPTURE_DIR',
  'APC_RECIPE_RECORDING_DISABLED', 'APC_REPLAY', 'APC_SESSION_LABEL', 'APC_SETTINGS_ROOT', 'APC_SITE_ROUTER_SETTINGS_FILE', 'EXP239_EXECUTABLE',
  'EXP239_RESTART_REASON', 'EXP239_SESSIONS_ROOT', 'EXP239_STATE_ROOT', 'EXP239_SUPERVISOR_PID',
  'EXP239_SUPERVISOR_STARTED_AT_MS', 'EXP239_TRUST_SPKI_SHA256',
]);
const HONOURED_BY_DRIVE = Object.freeze([
  'APC_AGENT_EFFORT', 'APC_AGENT_FINISH_CORRECTION', 'APC_AGENT_FINISH_KEEP', 'APC_AGENT_HANDBACK_MODEL',
  'APC_AGENT_HANDBACK_TIER', 'APC_AGENT_MODEL', 'APC_AGENT_MODE_KEY_FILE', 'APC_AGENT_MODE_MODEL',
  'APC_AGENT_MODE_ROUTE', 'APC_AGENT_MODE_URL', 'APC_AGENT_OBSERVE', 'APC_AGENT_OPENING', 'APC_AGENT_POLICY_RECEIPT',
  'APC_AGENT_POLICY_TABLE', 'APC_AGENT_REASONING_ECHO', 'APC_AGENT_REASONING_EFFORT', 'APC_AGENT_REPLY_FD',
  'APC_AGENT_XAI_EFFORT', 'APC_ARRIVAL_MOTION', 'APC_CONFORMANCE_LOOPBACK', 'APC_CONSUMER_ID', 'APC_DRIVE_AVAILABLE',
  'APC_DRIVE_CHOOSER_READY', 'APC_DRIVE_EXPECT_MODE', 'APC_DRIVE_NEGOTIATE', 'APC_DRIVE_SYSTEM_CA',
  'APC_FAST_ACTION_CONFIDENCE', 'APC_FAST_API', 'APC_FAST_DONE_CONFIDENCE', 'APC_FAST_FIRST_TIMEOUT_MS',
  'APC_FAST_HANDBACK_MODEL', 'APC_FAST_KEY_FILE', 'APC_FAST_MAX_STEPS', 'APC_FAST_MIN_CONFIDENCE', 'APC_FAST_MODEL',
  'APC_FAST_ROUTE', 'APC_FAST_TIMEOUT_MS', 'APC_FAST_URL', 'APC_FAST_WRITER_API', 'APC_FAST_WRITER_KEY_FILE',
  'APC_FAST_WRITER_MODEL', 'APC_FAST_WRITER_ROUTE', 'APC_FAST_WRITER_URL', 'APC_FINISH_REPLIES_FILE', 'APC_FINISH_TYPED', 'APC_FRAMES_DIR',
  'APC_GEARBOX', 'APC_GEARBOX_DONE_TO_AGENT', 'APC_GEARBOX_FILE', 'APC_IDENTITY_SLOT_PROBE', 'APC_READCOST',
  'APC_READINESS_CONTINUATION', 'APC_REQUEST_CALL_SITES', 'APC_REQUEST_OPEN_ARTIFACTS', 'APC_WINDOW_GROW',
]);
const IGNORED_HOSTED = Object.freeze([
  // AUTO-MAP 1.0.25: mapped-site state, proxy, and browser-handoff idle controls are local-session inputs;
  // a hosted start does not receive or honor them.
  'APC_MAPPED_SITES_DIR', 'APC_MAPPED_SITES_PROXY', 'APC_S2_BROWSER_HANDOFF_IDLE_MS',
  // AGENTPAYS01431: the person's desktop notification switch; the notifier sends nothing hosted whatever it says.
  'APC_PERSON_NOTIFY',
  // (CARDPOPUP1017, two more than the count above: a host on a person's machine asks its own person before a saved card is
  // used, and vouches with its secret. No hosted starter sets them: hosted has no vault object and no card to hold.)
  'APC_CARD_APPROVAL', 'APC_CARD_APPROVAL_TOKEN',
  'APC_ACCOUNT_LANE', 'APC_ACTIVATION_VERBS_FILE', 'APC_AGENT_FINISH_CONDITIONS', 'APC_BOT_WALL_ARGS',
  'APC_BROKER_BROWSER_PORT_MAX_CAPTURE_CHARS', 'APC_BROKER_BROWSER_PORT_MAX_REVIEW_CHARS',
  'APC_BROKER_CONFIRM_SCHEMA', 'APC_BROKER_KEYFILE', 'APC_BROKER_PASSPHRASE', 'APC_BROKER_RELAY_PIN_SCHEMA',
  'APC_BROKER_REVIEW_API_KEY', 'APC_BROKER_REVIEW_ENDPOINT', 'APC_BROKER_REVIEW_MODEL',
  'APC_BROKER_REVIEW_TIMEOUT_MS', 'APC_BROKER_REVIEW_UPSTREAM', 'APC_BROKER_REVIEW_VERSION',
  'APC_BROKER_SESSIONS_SCHEMA', 'APC_BROKER_VAULT', 'APC_BROKER_VAULT_SCHEMA', 'APC_CLOUD_CORPUS', 'APC_CLOUD_URL',
  // (DESTPUBLIC2212, one more than the count above: limits a session's connections to public addresses; no hosted starter sets it.)
  'APC_DESTINATIONS_PUBLIC_ONLY',
  // 1.0.17 B: a host-start policy, not a model setting; it is read by the entry-hints owner and is not
  // part of the hosted start record contract.
  'APC_ENTRY_HINTS_OUTSIDE_LOOKUPS',
  'APC_DESTINATION_PIN_FAMILY_MISMATCH', 'APC_DESTINATION_PIN_MISMATCH', 'APC_DISABLE_FEATURES',
  'APC_DISPLAY_PROFILE', 'APC_DOCUMENT_PARSER_PROCESS', 'APC_DOCUMENT_SCAN_PROCESS', 'APC_DOWNLOAD_SUPERSEDED_MS',
  'APC_DRIVE_CONFIGURED_MODE', 'APC_DRIVE_MODE_RESOLVED', 'APC_ENGINE_COMMIT', 'APC_FAILURE_LOG',
  'APC_FAULT_CONNECT_TIMEOUT', 'APC_FINAL_FINISH_FD', 'APC_WARM_DRIVE_FD', 'APC_FIREFOX_PASSKEYS', 'APC_FIREFOX_TRACKER_GUARD',
  'APC_FIREFOX_TRACKER_PROTECTION', 'APC_FIREFOX_UBLOCK', 'APC_GATE_MODE', 'APC_HARNESS_PROTOCOL',
  'APC_HEADED_LOGIN', 'APC_HOST', 'APC_HOST_SESSION', 'APC_IDENTITY_KERNEL_SCHEMA', 'APC_IDENTITY_LOOPBACK_FIXTURES',
  'APC_LEARNED_ROUTES', 'APC_LEARNED_ROUTE_DISPATCH', 'APC_LEARN_CLEAN', 'APC_LEGACY_CLASSIFIER_IGNORED',
  // (APC_KEEP_AWAKE_TEST_PACE_MS: read only beside APC_TEST_ISOLATED=1, and keep-awake is off hosted.)
  'APC_KEEP_AWAKE_TEST_PACE_MS', 'APC_TEST_ISOLATED',
  'APC_MODEL_RULES', 'APC_OP_LIMIT_MS', 'APC_OP_TIMING_LOG', 'APC_PICTURE_INLINE', 'APC_REPLAY_MODES',
  'APC_REPLAY_SCHEMA', 'APC_REPLIES', 'APC_RUN_CLASS', 'APC_RUN_TASK', 'APC_RUN_TOKEN', 'APC_SCAN_MODEL_ROOT',
  'APC_SETTINGS_SCHEMA', 'APC_SHAPE_MIN_CONFIRMED', 'APC_SHAPE_MIN_RATE', 'APC_SHAPE_MIN_SITES', 'APC_SHAPE_PROBE',
  'APC_SHAPE_SHARE', 'APC_SITELOCK_TEST_READ_GUARD', 'APC_SITE_ACCOUNT_PROVENANCE_SCHEMA', 'APC_STATE_ROOT',
  'APC_TASK_COMPLEXITY', 'APC_TEST_PHRASE_SCROLL_BARRIER', 'APC_TEST_SCAN_MODEL_ROOT', 'APC_TUNNEL_BLOCK',
  'APC_TUNNEL_BLOCKLIST_FILES', 'APC_TUNNEL_HOST_LOG',
  // (stacked on 0.10.14.1: release A's test seam that holds an automatic recording's build. Recording is off hosted, so
  // the owner never reaches it there, and no starter sets it.)
  'APC_WARM_RECORDING_TEST_HOLD_MS',
  // (stacked on 0.10.14.8: edge-nav reads DEBUG only to refuse a brokerAuth navigate while the drivers' protocol log is on,
  // A.9 r11. Hosted, brokerAuth is refused before that by the fixed approval gate, and the adapter hands no DEBUG.)
  'DEBUG',
  // (stacked on the .30 candidate, FRICTION01431: the local handoff reads it to find the person's Hyprland desktop. Hosted,
  // owner.mjs never builds that path: a hosted session has no window, and the adapter hands no such variable.)
  'HYPRLAND_INSTANCE_SIGNATURE',
  // (stacked for 0.10.15, NEMOTRONLANE01015 round 7: the optional second table reader's names. Hosted gets nothing (DESIGN-B):
  // the lane answers unsupported before any is read, and its installer refuses; no starter sets them. The census has no
  // test-only class: APC_NEMOTRON_STUB_CRASH, _STUB_DIR, _STUB_LOG, _PIN_FILE, _PROBE and _VRAM_FREE_MIB are the rows' seams.)
  'APC_NEMOTRON_IDLE_MS', 'APC_NEMOTRON_LANE', 'APC_NEMOTRON_PIN_FILE', 'APC_NEMOTRON_PROBE', 'APC_NEMOTRON_ROOT',
  'APC_NEMOTRON_SIDECAR', 'APC_NEMOTRON_STUB_CRASH', 'APC_NEMOTRON_STUB_DIR', 'APC_NEMOTRON_STUB_LOG',
  'APC_NEMOTRON_VRAM_FREE_MIB', 'APC_NEMOTRON_WEIGHTS',
  'EXP239_FACTOR_DEBUG', 'EXP239_FIREFOX_NO_EGRESS_LOOKUP',
  'EXP239_FORM_DEBUG', 'EXP239_GESTURE_SETTLE_MS', 'EXP239_HOLD_DEBUG',
]);
const OUTSIDE_HOSTED = Object.freeze([
  'APC_BROKER_CLIPBOARD_SECONDS', 'APC_BROKER_IDLE_LOCK_MINUTES', 'APC_BROKER_NO_MOUSE', 'APC_BROKER_OAUTH_POLL_MS',
  'APC_BROKER_REVEAL_SECONDS', 'APC_BROKER_THEME', 'APC_CONFORMANCE_BROKER_ACCOUNT_EQUIVALENCE_TRUST',
  'APC_CREDENTIAL_BROKER_PROTOCOL', 'APC_CREDENTIAL_BROKER_REQUEST_SCHEMA', 'APC_CREDENTIAL_BROKER_RESPONSE_SCHEMA',
  'APC_GUARDIAN_CLEANUP_DEADLINE_MS', 'APC_GUARDIAN_LAUNCH_NONCE', 'APC_GUARDIAN_PROXY_PORT', 'APC_HOSTFACTS_DEBUG',
  'APC_REGISTRY_BY', 'APC_RUN_PASS', 'APC_SOLVER_SETUP_FRESH', 'APC_SOURCE_ACTION_IPC_TIMEOUT_MS',
  'APC_TEST_CONTAINMENT_TOKEN', 'APC_TEST_DESCENDANT_PID_PATH',
]);
export const HOSTED_ENV_CENSUS = Object.freeze(Object.fromEntries([...HONOURED_BY_OWNER.map(name => [name, 'honoured-by-owner']),
  ...HONOURED_BY_DRIVE.map(name => [name, 'honoured-by-drive']), ...IGNORED_HOSTED.map(name => [name, 'ignored']),
  ...OUTSIDE_HOSTED.map(name => [name, 'outside'])]));
// The closed list the session program honours hosted (10.3): the census's owner class and the plain names the adapter hands
// it (adapter v7.12 C list).
export const HOSTED_ENV_HONOURED = Object.freeze(['PATH', 'LANG', 'TMPDIR', 'HOME', 'XDG_RUNTIME_DIR', 'ADAPTER_ENGINE_ROOT',
  'PP_OWNER_INIT_URL', 'PP_OWNER_INIT_MARKER', ...HONOURED_BY_OWNER]);
// What the session program reads on a person's machine and does NOT honour hosted: the census's ignored class.
export const HOSTED_ENV_IGNORED = IGNORED_HOSTED;
const VAULT_ENV = Object.freeze(['APC_BROKER_PASSPHRASE', 'APC_BROKER_KEYFILE', 'APC_BROKER_VAULT']);

export const HOSTED_RECORD_SCHEMA = 'apc-hosted-start.v1';
const RECORD_MAX_BYTES = 64 * 1024;
const TASK_MARK = 'hosted-task.taken';

// The fixed sentences of a refused hosted start: each names APC_HOSTED (how to clear it, §1.3), none a path or a value.
const CLEAR = 'On a person\'s own machine, unset APC_HOSTED (it is for the hosted service only) and start again.';
const REFUSALS = Object.freeze({
  no_record: `This session program was started with APC_HOSTED set and no hosted start record, so it does not start. ${CLEAR}`,
  switch_value: `This session program was started with APC_HOSTED set to a value other than 1, so it does not start. ${CLEAR}`,
  record_unusable: `This session program was started with APC_HOSTED set, and its hosted start record is not a private regular file directly in the start's sessions folder, so it does not start. ${CLEAR}`,
  record_invalid: `This session program was started with APC_HOSTED set, and its hosted start record does not hold a valid ${HOSTED_RECORD_SCHEMA} record, so it does not start. ${CLEAR}`,
  safety_key: `This session program was started with APC_HOSTED set, and its hosted start record names a setting that only the engine's hosted table may set, so it does not start. ${CLEAR}`,
  vault_env: `This session program was started with APC_HOSTED set and a vault variable beside it; a hosted copy has no vault in this release, so it does not start. ${CLEAR}`,
});

const at = (value, dotted) => dotted.split('.').reduce((v, key) => (v === null || v === undefined || typeof v !== 'object' ? undefined : v[key]), value);
const plainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// The table without its nulls ("absent": the stock default), groups left empty dropped.
function present(value) {
  if (!plainObject(value)) return value;
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    if (item === null || item === undefined) continue;
    const kept = present(item);
    if (plainObject(kept) && Object.keys(kept).length === 0) continue;
    out[key] = Array.isArray(kept) ? [...kept] : kept;
  }
  return out;
}
function deepFreeze(value) {
  if (value && typeof value === 'object') { for (const item of Object.values(value)) deepFreeze(item); Object.freeze(value); }
  return value;
}

// The settings in effect: the table, each engine or broker key the record names replacing the table's (a group whole),
// replay always the table's (F1: a record naming it is ignored for it). Validated as a settings file is.
function effectiveSettings(recordSettings) {
  const { replay: _replay, ...table } = HOSTED_SETTINGS;
  const out = present(table);
  // The schema's required keys whose stock value is null: kept as the schema writes them.
  out.engine = { stateRoot: null, ...out.engine };
  out.broker = { pinSalt: null, pinHash: null, ...out.broker };
  for (const section of ['engine', 'broker']) {
    const named = recordSettings?.[section];
    if (!plainObject(named)) continue;
    out[section] = { ...(out[section] ?? {}) };
    for (const [key, value] of Object.entries(named)) {
      if (value === null || value === undefined) delete out[section][key];
      else out[section][key] = structuredClone(value);
    }
  }
  // m1 (a reviewer's v2.13 ruling): a group the record names whole must not give a safety leaf another value than the
  // table's (engine.apcCloud named with its url only would drop use:'local'; an empty engine.signIn would drop its person).
  // Such a record is invalid: refused at start, reason record_invalid (readRecord), never silently overridden.
  const unchanged = key => JSON.stringify(at(out, key) ?? null) === JSON.stringify(at(HOSTED_SETTINGS, key) ?? null);
  if (!HOSTED_SAFETY_KEYS.every(unchanged)) throw new Error('a group named in the record would change a safety leaf');
  // And, as a second hold, each safety key is the table's again after the merge (present where the table has a value,
  // absent where it has none).
  for (const key of HOSTED_SAFETY_KEYS) {
    const parts = key.split('.'), last = parts.pop(), value = at(HOSTED_SETTINGS, key);
    if (value === null || value === undefined) {
      // Absent in the table: absent in effect (a group is not made for it).
      const group = parts.reduce((g, part) => (plainObject(g?.[part]) ? g[part] : undefined), out);
      if (group !== undefined) delete group[last];
      continue;
    }
    let group = out;
    for (const part of parts) { group[part] = plainObject(group[part]) ? { ...group[part] } : {}; group = group[part]; }
    group[last] = structuredClone(value);
  }
  out.broker = { pinSalt: null, pinHash: null, ...out.broker }; // (the schema writes these two as null when absent)
  return deepFreeze(validatedSettings(out));
}

function readRecord(file, sessionsRoot) {
  // Checked as it is read (10.15): named, absolute or not, directly in the sessions folder; lstat, so a link is refused.
  if (typeof file !== 'string' || file === '') return { refusal: 'no_record' };
  let stat;
  try { stat = lstatSync(file); } catch { return { refusal: 'record_unusable' }; }
  const usable = st => st.isFile() && !st.isSymbolicLink() && (st.mode & 0o077) === 0 && st.nlink === 1
    && (typeof process.getuid !== 'function' || st.uid === process.getuid()) && st.size <= RECORD_MAX_BYTES;
  if (!usable(stat)) return { refusal: 'record_unusable' };
  try {
    if (typeof sessionsRoot !== 'string' || sessionsRoot === ''
      || realpathSync(path.dirname(path.resolve(file))) !== realpathSync(path.resolve(sessionsRoot))) return { refusal: 'record_unusable' };
  } catch { return { refusal: 'record_unusable' }; }
  let value;
  try {
    const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    try {
      // m2 of the verify: the file opened is the one checked (same device and inode, still private, one link).
      const opened = fstatSync(fd);
      if (!usable(opened) || opened.dev !== stat.dev || opened.ino !== stat.ino || opened.mode !== stat.mode || opened.uid !== stat.uid) return { refusal: 'record_unusable' };
      value = JSON.parse(readFileSync(fd, 'utf8'));
    } finally { closeSync(fd); }
  } catch { return { refusal: 'record_invalid' }; }
  if (!plainObject(value) || value.schema !== HOSTED_RECORD_SCHEMA
    || Object.keys(value).some(key => !['schema', 'tenant', 'tasks', 'settings', 'scanModelRoot'].includes(key))
    || (value.scanModelRoot !== undefined && (typeof value.scanModelRoot !== 'string' || !path.isAbsolute(value.scanModelRoot)
      || value.scanModelRoot.length > 1024 || /[\u0000-\u001f\u007f]/u.test(value.scanModelRoot)))
    || typeof value.tenant !== 'string' || value.tenant.trim() === '' || value.tenant.length > 128 || /[\u0000-\u001f\u007f]/u.test(value.tenant)
    || !['one', 'many'].includes(value.tasks)
    || (value.settings !== undefined && (!plainObject(value.settings)
      || Object.keys(value.settings).some(key => !['engine', 'broker', 'replay'].includes(key))))) return { refusal: 'record_invalid' };
  // A safety leaf is the table's only (10.3). A record that names one with another value is invalid (a reviewer's final ruling
  // on m1: refused, never silently overridden); one that names it with the table's own value is still refused (10.3).
  const named = HOSTED_SAFETY_KEYS.filter(key => at(value.settings ?? {}, key) !== undefined);
  if (named.some(key => JSON.stringify(at(value.settings, key)) !== JSON.stringify(at(HOSTED_SETTINGS, key) ?? null))) return { refusal: 'record_invalid' };
  if (named.length > 0) return { refusal: 'safety_key' };
  let settings;
  try { settings = effectiveSettings(value.settings ?? {}); } catch { return { refusal: 'record_invalid' }; }
  return { record: Object.freeze({ tenant: value.tenant, tasks: value.tasks, sessionsRoot: path.dirname(path.resolve(file)),
    ...(value.scanModelRoot !== undefined ? { scanModelRoot: path.resolve(value.scanModelRoot) } : {}) }), settings };
}

// ---- read ONCE, when this module is evaluated -------------------------------------------------------------------------
const SWITCH_VALUE = process.env.APC_HOSTED;
const HOSTED = typeof SWITCH_VALUE === 'string' && SWITCH_VALUE !== '';
let RECORD = null, SETTINGS = null, REFUSAL = null, STATE_ROOT = null;
if (HOSTED) {
  // The session's own state folder (adapter v7.12 C14), else its sessions folder; with neither (a process that is not a
  // session program and was handed no root), a private folder under the temporary directory. Never the account's home.
  const root = process.env.EXP239_STATE_ROOT || process.env.EXP239_SESSIONS_ROOT;
  STATE_ROOT = root ? path.resolve(root) : path.join(os.tmpdir(), `apc-hosted-${typeof process.getuid === 'function' ? process.getuid() : 'user'}`);
  const read = readRecord(process.env.APC_HOSTED_RECORD, process.env.EXP239_SESSIONS_ROOT);
  RECORD = read.record ?? null;
  // Refused or not, a hosted process answers from the table: it never falls through to a person's defaults or file.
  SETTINGS = read.settings ?? effectiveSettings({});
  REFUSAL = SWITCH_VALUE !== '1' ? 'switch_value' : VAULT_ENV.some(name => Object.hasOwn(process.env, name)) ? 'vault_env' : read.refusal ?? null;
}

/** Whether this process is hosted: the constant read when this module was evaluated. */
export const isHosted = () => HOSTED;

/** A hosted start that must not go on: the owner's start-refusal line, or null (always null on a person's machine). */
export function hostedStartRefusal() {
  if (!HOSTED || REFUSAL === null) return null;
  return { ok: false, code: 'hosted_start_refused', startRefusal: true, reason: REFUSAL, error: REFUSALS[REFUSAL] };
}

/** The start record's tenant and task count (null on a person's machine or when it was refused). */
export const hostedRecord = () => RECORD;

/** The settings in effect, hosted: a fresh copy each call (the loaders' answer). null on a person's machine. */
export const hostedSettings = () => (HOSTED ? structuredClone(SETTINGS) : null);

/** The digest of the settings in effect (a receipt's, in place of a file's, C3). */
export const hostedSettingsDigest = () => (HOSTED ? createHash('sha256').update(JSON.stringify(SETTINGS)).digest('hex') : null);

/** The safety values in effect, by dotted key (what status and hello carry, C5). */
export function hostedSafetyValues() {
  if (!HOSTED) return null;
  return Object.fromEntries(HOSTED_SAFETY_KEYS.map(key => [key, structuredClone(at(SETTINGS, key) ?? null)]));
}

/** The session's own state folder, hosted (ruling 3: where the attempts store and the source-owned state live). */
export const hostedStateRoot = () => STATE_ROOT;

/** The scan model folder the start record names, or null: hosted, there is no other (ruling 2). */
export const hostedScanModelRoot = () => RECORD?.scanModelRoot ?? null;

/** The replay mode, hosted: the table's, always (F1). */
export const hostedReplayMode = () => (HOSTED ? HOSTED_SETTINGS.replay.mode : null);

/**
 * "One task" (10.2, 10.15): a record saying one task serves the first task it is given and no other, also after a
 * restart: a mark in the sessions folder holds the task's digest. Returns 'served' (the first task, or the same one
 * again: a resend after a restart) or 'second'. A record saying many serves every task. Hosted only.
 */
export function hostedTakeTask(task) {
  if (!HOSTED || RECORD === null || RECORD.tasks !== 'one') return 'served';
  const digest = createHash('sha256').update(`${task}`).digest('hex');
  const mark = path.join(RECORD.sessionsRoot, TASK_MARK);
  const NOFOLLOW = constants.O_NOFOLLOW ?? 0;
  const held = () => {
    // The mark as it stands: its digest, or '' (an empty mark from an earlier build is unclaimed).
    const buffer = Buffer.alloc(80);
    const reader = openSync(mark, constants.O_RDONLY | NOFOLLOW);
    try { return buffer.subarray(0, readSync(reader, buffer, 0, buffer.length, 0)).toString('utf8').trim(); } finally { closeSync(reader); }
  };
  // Code-mode's final ruling on m3: the digest is written to a private temporary file, then linked into place, so the mark is
  // never empty. A crash before the link leaves no mark (the first task stays resendable); after it, the whole mark.
  const temporary = path.join(RECORD.sessionsRoot, `.${TASK_MARK}.${process.pid}.${Date.now()}.tmp`);
  try {
    const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW, 0o600);
    try { writeSync(fd, `${digest}\n`); } finally { closeSync(fd); }
    try { linkSync(temporary, mark); return 'served'; }
    catch (error) {
      if (error?.code !== 'EEXIST') return 'second'; // a mark that cannot be made serves nothing more
      const claimed = held();
      if (claimed === digest) return 'served';
      if (claimed !== '') return 'second';
      // An empty mark (never made by this build) is unclaimed: replaced by this one, atomically.
      unlinkSync(mark);
      linkSync(temporary, mark);
      return 'served';
    }
  } catch { return 'second'; }
  finally { try { unlinkSync(temporary); } catch { /* already gone */ } }
}
