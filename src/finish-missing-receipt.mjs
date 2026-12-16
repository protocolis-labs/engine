import { finishMissingReadOf } from './final-finish-transport.mjs';
import { ownerTextNormal } from './pure/finish-push.mjs';

const LIMIT = 64;
const words = list => Array.isArray(list) ? list.filter(value => typeof value === 'string').map(ownerTextNormal) : [];
const same = (left, right) => left.length === right.length && JSON.stringify([...left].sort()) === JSON.stringify([...right].sort());
const matches = (offer, sent) => offer && same(offer.values, sent);

// The first occurrence of an equal value is retained in a smaller proposal. On an
// owner's screen, assign shown occurrences first and missing ones from the end.
function positions(original, values, available, fromEnd = false) {
  const pool = fromEnd ? [...available].reverse() : [...available];
  return values.map(value => {
    const at = pool.findIndex(index => original[index] === value);
    return at < 0 ? -1 : pool.splice(at, 1)[0];
  });
}

function offerFor(original, next, available) {
  return next.length > 0 && next.length <= LIMIT ? { values: next, indexes: positions(original, next, available) } : null;
}

function describeDrops(item) {
  const { proposal } = item.row;
  if (!proposal) return;
  const absent = item.omitted.map(i => item.history[i]);
  proposal.droppedShown = absent.filter(status => status === 'shown').length;
  proposal.droppedOther = absent.filter(status => status === null).length;
  proposal.droppedMissing = absent.length - proposal.droppedShown - proposal.droppedOther;
  proposal.unresolvedMissing = absent.filter(status => status === 'cut' || status === 'unknown').length;
  proposal.missingOnly = proposal.kind === 'subset' && proposal.droppedMissing > 0
    && proposal.droppedShown === 0 && proposal.droppedOther === 0;
}

export function createFinishMissingReceipt(receipt) {
  const active = [];
  let pendingPlain = null;

  function observe({ values, reply, continuation, document, custody, stated = false, source = 'finish' }) {
    const mark = finishMissingReadOf(reply);
    if (!active.length && !mark) return;
    const sent = words(values), next = words(continuation), missing = words(reply?.missing);
    const shown = document && reply?.shown === true && sent.length === 1 ? sent : words(reply?.shown);
    const stamp = mark?.document ?? document;
    let origin = null;
    for (const item of active) {
      const { original, all, row } = item;
      if (stamp && item.document && stamp !== item.document) {
        item.closed = true;
        if (row.next === 'none') row.next = 'scope_changed';
      }
      if (item.closed || !sent.length) continue;
      const fromOriginal = !stated && matches(item.originalOffer, sent);
      const fromProposal = !stated && matches(item.proposalOffer, sent);
      const follows = fromOriginal || fromProposal;
      const indexes = positions(original, sent, fromOriginal ? item.originalOffer.indexes : fromProposal ? item.proposalOffer.indexes : all);
      if (fromOriginal && !origin && item.document && stamp === item.document)
        origin = { original, indexes, history: item.history.slice() };
      // Re-reading original occurrences is conclusive only on the same bound document.
      if (stamp && stamp === item.document) {
        const admitted = indexes.filter(index => index >= 0);
        const visible = positions(original, shown, admitted).filter(index => index >= 0);
        const absent = positions(original, missing, admitted.filter(index => !visible.includes(index)), true);
        for (const index of visible) {
          if (item.history[index] && item.history[index] !== 'shown') row.reread.shown++;
          item.history[index] = 'shown';
        }
        for (const index of absent) {
          if (index < 0 || !mark || item.history[index] === 'shown') continue;
          if (mark.status === 'complete' && ['cut', 'unknown'].includes(item.history[index])) row.reread.complete++;
          if (item.history[index] !== 'complete') item.history[index] = mark.status;
        }
      }
      const kind = follows ? 'continuation' : indexes.includes(-1) ? 'amendment'
        : sent.length === original.length ? 'resubmission' : 'subset';
      if (row.next === 'none') row.next = kind;
      if (follows) row.continuations++;
      else {
        item.omitted = all.filter(index => !indexes.includes(index));
        row.proposal = { kind, source, values: sent.length };
      }
      describeDrops(item);
      const offered = offerFor(original, next, indexes.filter(index => index >= 0 && item.history[index] !== 'shown'));
      if (fromOriginal) item.originalOffer = offered;
      if (fromProposal || !follows) item.proposalOffer = offered;
    }
    if (!mark || missing.length !== mark.count) return;
    const stats = receipt.finishMissingReads ??= { complete: 0, cut: 0, unknown: 0, overflow: 0, screens: [] };
    stats[mark.status]++;
    const held = custody && (!custody.document || custody.document === mark.document) ? words(custody.first) : null;
    const original = origin?.original ?? held ?? sent;
    if (stats.screens.length >= LIMIT || original.length > LIMIT || !original.length) { stats.overflow++; return; }
    const all = original.map((_, i) => i);
    const history = origin?.history ?? Array(original.length).fill(null);
    if (held && custody.document && custody.document === mark.document)
      for (const i of positions(original, words(custody.shown), all)) if (i >= 0) history[i] = 'shown';
    const indexes = origin?.indexes ?? positions(original, sent, all.filter(i => history[i] !== 'shown'));
    const visible = positions(original, shown, indexes.filter(i => i >= 0)).filter(i => i >= 0);
    const absent = positions(original, missing, indexes.filter(i => i >= 0 && !visible.includes(i)), true).filter(i => i >= 0);
    for (const i of visible) history[i] = 'shown';
    for (const i of absent) history[i] = mark.status;
    const row = { status: mark.status, count: mark.count, documentBound: mark.document !== null, originalValues: original.length, sentValues: sent.length,
      shown: visible.length, missing: absent.length, offered: next.length, next: 'none', continuations: 0,
      proposal: null, reread: { shown: 0, complete: 0 } };
    stats.screens.push(row);
    active.push({ row, original, all, history, document: mark.document, proposalOffer: null, closed: false,
      originalOffer: offerFor(original, next, [...indexes.filter(i => i >= 0 && !visible.includes(i) && !absent.includes(i)), ...absent]) });
  }
  function flushPlain() {
    if (pendingPlain) observe({ values: pendingPlain, source: 'plain' });
    pendingPlain = null;
  }
  return {
    get active() { return active.some(item => !item.closed); },
    needs(reply) { return active.some(item => !item.closed) || finishMissingReadOf(reply) !== null; },
    setPlain(values) { flushPlain(); if (active.length) pendingPlain = values; },
    flushPlain,
    finish(event) { pendingPlain = null; observe(event); },
    changed() {
      flushPlain();
      for (const item of active) {
        item.closed = true;
        if (item.row.next === 'none') item.row.next = 'scope_changed';
      }
    },
  };
}
