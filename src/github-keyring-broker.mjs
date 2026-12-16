import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';

import { BrokerBearerMediatedSession } from './bearer-mediated-session.mjs';
import { EphemeralBearerCredential } from './credential-packet.mjs';

const DEFAULT_GH = '/opt/homebrew/bin/gh';
const MAX_OUTPUT_BYTES = 32 * 1024;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class GitHubKeyringBrokerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'GitHubKeyringBrokerError';
    this.code = code;
  }
}

function runCommand(binary, args, { timeoutMs = 10_000, maxBytes = MAX_OUTPUT_BYTES } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(binary, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true,
    });
    const stdout = [];
    const stderr = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(value);
    };
    const overflow = () => {
      child.kill('SIGKILL');
      finish(new GitHubKeyringBrokerError(
        'github_keyring_broker_output_exceeded',
        'GitHub credential broker output exceeded its fixed memory budget',
      ));
    };
    child.stdout.on('data', chunk => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > maxBytes) overflow();
      else stdout.push(Buffer.from(chunk));
    });
    child.stderr.on('data', chunk => {
      stderrBytes += chunk.length;
      if (stderrBytes > maxBytes) overflow();
      else stderr.push(Buffer.from(chunk));
    });
    child.once('error', () => finish(new GitHubKeyringBrokerError(
      'github_keyring_broker_unavailable',
      'the fixed GitHub CLI credential broker could not be started',
    )));
    child.once('close', code => {
      const errorBytes = Buffer.concat(stderr);
      try {
        if (code !== 0) {
          finish(new GitHubKeyringBrokerError(
            'github_keyring_broker_rejected',
            `the GitHub CLI credential broker refused the request (exit ${code})`,
          ));
          return;
        }
        finish(null, { stdout: Buffer.concat(stdout), stderrBytes: errorBytes.length });
      } finally {
        errorBytes.fill(0);
      }
    });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      finish(new GitHubKeyringBrokerError(
        'github_keyring_broker_timeout',
        'the GitHub CLI credential broker exceeded its fixed time budget',
      ));
    }, timeoutMs);
    timer.unref?.();
  });
}

function activeAccount(statusBytes) {
  let decoded;
  try {
    decoded = JSON.parse(statusBytes.toString('utf8'));
  } catch {
    throw new GitHubKeyringBrokerError(
      'github_keyring_account_unproved',
      'GitHub CLI did not return one bounded account-status document',
    );
  }
  const accounts = decoded?.hosts?.['github.com'];
  const active = Array.isArray(accounts)
    ? accounts.filter(account => account?.active === true && account?.state === 'success') : [];
  if (active.length !== 1 || typeof active[0].login !== 'string'
    || !/^[A-Za-z0-9-]{1,39}$/u.test(active[0].login)) {
    throw new GitHubKeyringBrokerError(
      'github_keyring_account_unproved',
      'GitHub CLI does not have one active authenticated github.com account',
    );
  }
  return active[0].login;
}

function tokenBytes(output) {
  let start = 0;
  let end = output.length;
  while (start < end && (output[start] === 0x0a || output[start] === 0x0d)) start += 1;
  while (end > start && (output[end - 1] === 0x0a || output[end - 1] === 0x0d)) end -= 1;
  const token = Buffer.from(output.subarray(start, end));
  output.fill(0);
  if (token.length < 16 || token.length > 16 * 1024
    || [...token].some(byte => byte < 0x21 || byte > 0x7e)) {
    token.fill(0);
    throw new GitHubKeyringBrokerError(
      'github_keyring_credential_invalid',
      'GitHub CLI returned an invalid private credential packet',
    );
  }
  return token;
}

export async function openGitHubKeyringBrokerSession({
  sessionRef,
  ghBinary = DEFAULT_GH,
  commandRunner = runCommand,
  sessionFactory = options => BrokerBearerMediatedSession.create(options),
} = {}) {
  if (typeof sessionRef !== 'string' || sessionRef.length < 1
    || Buffer.byteLength(sessionRef, 'utf8') > 256 || ghBinary !== DEFAULT_GH) {
    throw new GitHubKeyringBrokerError(
      'github_keyring_broker_input_invalid',
      'GitHub keyring mediation requires the fixed CLI binary and one bounded opaque session reference',
    );
  }
  const status = await commandRunner(ghBinary, [
    'auth', 'status', '--hostname', 'github.com', '--json', 'hosts',
  ]);
  const login = activeAccount(status.stdout);
  status.stdout.fill(0);
  const credentialPacket = await commandRunner(ghBinary, [
    'auth', 'token', '--hostname', 'github.com', '--user', login,
  ]);
  const privateToken = tokenBytes(credentialPacket.stdout);
  const loginSha256 = sha256(`github.com\0${login}`);
  const credential = new EphemeralBearerCredential(
    privateToken,
    `gh-keyring://github.com/${loginSha256.slice(0, 24)}`,
  );
  privateToken.fill(0);
  const accountBinding = {
    kind: 'opaque_account',
    opaqueId: `github_account_sha256:${loginSha256}`,
  };
  let session;
  try {
    session = await sessionFactory({
      targetOrigin: 'https://api.github.com',
      credential,
      accountBinding,
      sessionRef,
    });
  } catch (error) {
    credential.destroy();
    throw error;
  }
  return {
    session,
    accountBinding,
    witness: {
      schema: 'apc-github-keyring-broker-witness.v1',
      backend: 'gh_cli_login_keyring',
      targetOrigin: 'https://api.github.com',
      loginSha256,
      sessionScopeId: session.sessionScopeId,
      credentialMaterialExposed: false,
      credentialMaterialPersistedByApc: false,
      authorityReturnedToCaller: false,
    },
  };
}

export const githubKeyringBrokerDefaults = Object.freeze({ ghBinary: DEFAULT_GH });
