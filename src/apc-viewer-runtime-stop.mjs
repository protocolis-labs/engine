// LOCAL managed-viewer Stop. The shell owns the user's choice and service-manager call.
import { randomUUID } from 'node:crypto';

const error = (code, message) => Object.assign(new Error(message), { code, status: 409 });
const idOf = row => JSON.stringify([row.kind, row.id, row.label, row.session?.id, row.session?.pid, row.session?.generation, row.identityId]);
const activeRows = snapshot => [...snapshot.running, ...snapshot.accounts.filter(row => row.browser === 'running')];

export function viewerRuntimeStop({ backend, lockAndRead, rotate, drainMs = 15_000, leaseMs = 60_000 }) {
  const writes = new Set();
  let transaction = null;
  let confirmation = null;
  // Each completion replaces its marker, including repeat refusals with the same code.
  // A Stop needs only the last revision and whether any write failed in its interval.
  let lastRevision = null;
  let lastRefusal = null;

  function release(tx) {
    if (!tx || transaction !== tx) return;
    clearTimeout(tx.lease);
    try { tx.unlock?.(); } finally { transaction = null; }
  }

  // A shell that exits midway must not leave the other writers fenced indefinitely.
  function renew(tx) {
    clearTimeout(tx.lease);
    tx.lease = setTimeout(() => release(tx), leaseMs);
    tx.lease.unref();
  }

  return {
    track() {
      if (transaction) throw error('runtime_stopping', 'Stop is in progress. Wait for Stop to finish.');
      let resolve;
      const wait = new Promise(done => { resolve = done; });
      writes.add(wait);
      return outcome => {
        if (!outcome.ok) lastRefusal = { code: outcome.code || 'save_refused' };
        else if (outcome.rev) lastRevision = { rev: outcome.rev };
        writes.delete(wait);
        resolve();
      };
    },

    async command(input) {
      if (input.action === 'runtime-stop-status') {
        // Snapshot before the asynchronous roster read: an in-flight save can settle
        // during that read or while the user considers the session prompt.
        const startRevision = lastRevision;
        const startRefusal = lastRefusal;
        const rows = activeRows(await backend.snapshot());
        const roster = rows.map(idOf).sort().join('\n');
        if (!transaction && (confirmation?.roster !== roster ||
            confirmation.startRevision !== startRevision || confirmation.startRefusal !== startRefusal)) {
          confirmation = { roster, startRevision, startRefusal, id: randomUUID() };
        }
        return { ok: true, liveSessions: rows.length, statusId: confirmation.id, phase: transaction?.phase ?? 'running' };
      }
      if (input.action === 'runtime-stop-drain') {
        if (transaction) throw error('runtime_stopping', 'Another Stop is in progress.');
        const attempt = confirmation;
        if (!attempt || attempt.id !== input.statusId)
          throw error('sessions_changed', 'The live sessions changed. Choose Stop again.');
        const tx = { id: randomUUID(), phase: 'draining' };
        transaction = tx;
        // Take the queue snapshot synchronously with closing admission.
        const pending = [...writes];
        let deadline;
        try {
          const expired = new Promise((_, reject) => {
            deadline = setTimeout(() => reject(error('save_unconfirmed', 'Could not finish draining the runtime before the deadline.')), drainMs);
          });
          await Promise.race([Promise.all(pending), expired]);
          // Admission is now closed and every admitted write has settled. Keep it
          // closed through editor Lock and commit so the result cannot change.
          if (lastRefusal !== attempt.startRefusal)
            throw error(lastRefusal.code, 'A pending change was refused or its save could not be confirmed.');
          tx.rows = activeRows(await Promise.race([backend.snapshot(), expired]));
          if (tx.rows.length !== input.confirmedSessions || tx.rows.map(idOf).sort().join('\n') !== attempt.roster)
            throw error('sessions_changed', 'The live sessions changed. Choose Stop again.');
          tx.unlock = lockAndRead(lastRevision === attempt.startRevision ? null : lastRevision.rev);
          tx.phase = 'drained';
          renew(tx);
          return { ok: true, stopId: tx.id };
        } catch (cause) { confirmation = null; release(tx); throw cause; }
        finally { clearTimeout(deadline); }
      }
      const tx = transaction;
      if (!tx || tx.phase !== 'drained' || input.stopId !== tx.id)
        throw error('stop_expired', 'This Stop is no longer pending.');
      if (input.action === 'runtime-stop-cancel') { confirmation = null; release(tx); return { ok: true }; }
      if (input.action !== 'runtime-stop-commit' || typeof input.closeSessions !== 'boolean')
        throw error('invalid_stop', 'Invalid Stop decision.');
      tx.phase = 'stopping';
      clearTimeout(tx.lease);
      try {
        try { rotate(); } catch (cause) {
          confirmation = null;
          release(tx);
          throw cause;
        }
        const unreachable = input.closeSessions ? await backend.endRuntimeSessions(tx.rows) : [];
        return { ok: true, unreachable };
      } finally {
        // Normal shutdown releases the lock. If the manager refuses Stop the
        // verified shell can reattach with the replacement credential.
        if (transaction === tx) renew(tx);
      }
    },
    close() { release(transaction); },
  };
}
