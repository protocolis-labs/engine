// REQUEST33: a write's release is human-bound. The gate is the broker's: the relay PIN, typed in the Relay tab, checked
// here by `verifyRelayPin` under its lockout. A grant is an in-process object: it cannot be sent over a socket, read from
// a reply or written to a file, so nothing an agent reads or writes stands in for it. The challenge no longer authorises
// anything on the contract route and never leaves in a reply. Contract actions always require this grant.
// Scope: request contracts and inferred client operations only (src/request-operation-scope.mjs); older jobs run main's approval path.
import { userInfo } from 'node:os';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { relayPinStatePath, verifyRelayPin as brokerVerifyRelayPin } from './apc-broker-relay-pin.mjs';
import { apcSettingsPath, loadApcSettings } from './apc-settings.mjs';
// HOSTEDSWITCH 10.17.6: on a runner the OS account's home is the service account's, shared by every customer. Hosted, this
// gate reads no folder at all: no stored PIN (no grant), and the floor for its policy (no lighter form). Locally unchanged.
import { isHosted } from './apc-hosted.mjs';

const GRANTS = new WeakMap();

// The settings of the OS user, from the password database. An override in the environment or a HOME the caller set
// would let whoever started this process name the PIN that approves its own write.
const ownerSettingsPath = () => apcSettingsPath({ env: {}, home: userInfo().homedir });

export function ownerRequestPolicyForm(origin, settingsPath = isHosted() ? null : ownerSettingsPath()) {
  if (isHosted()) return null;
  try {
    const policy = JSON.parse(readFileSync(join(dirname(settingsPath), 'request-policy.json'), 'utf8'));
    return Array.isArray(policy?.lighterForm) && policy.lighterForm.includes(origin) ? 'read_write_read' : null;
  } catch { return null; }
}

function ownerVerifyRelayPin(pin) {
  if (isHosted()) return { allowed: false, code: 'broker_pin_unavailable' };
  const settingsPath = ownerSettingsPath();
  try {
    return brokerVerifyRelayPin(pin, { settings: loadApcSettings({ filePath: settingsPath }), filePath: relayPinStatePath({ settingsPath }) });
  } catch { return { allowed: false, code: 'broker_pin_unavailable' }; }
}

/** Verify a PIN for one displayed request. Answers a grant, or a broker code; the PIN is not kept. */
export function mintRequestApprovalGrant({ pin, displaySha256, verify = ownerVerifyRelayPin }) {
  if (typeof pin !== 'string' || !/^\d{4}$/u.test(pin) || !/^[a-f0-9]{64}$/u.test(displaySha256 ?? '')) return { ok: false, code: 'broker_pin_incorrect' };
  const verdict = verify(pin);
  if (verdict?.allowed !== true) return { ok: false, code: typeof verdict?.code === 'string' ? verdict.code : 'broker_pin_incorrect' };
  const grant = Object.freeze({});
  GRANTS.set(grant, { displaySha256, used: false });
  return { ok: true, grant };
}
/** One use, for the display it was minted against. */
export function consumeRequestApprovalGrant(grant, displaySha256) {
  const record = grant !== null && typeof grant === 'object' ? GRANTS.get(grant) : undefined;
  if (!record || record.used || record.displaySha256 !== displaySha256) return false;
  record.used = true;
  return true;
}
