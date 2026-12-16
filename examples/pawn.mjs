// Copyright (c) 2026 Protocolis LLC
// SPDX-License-Identifier: BUSL-1.1
import { readFileSync } from 'node:fs';
import { actOutcome } from '../src/pure/act-record.mjs';

// Selected fields from two Chess.com drag replies, November 2026, build 047ef7752.
// Each example occurred six times with identical values in these fields.
const replies = JSON.parse(readFileSync(new URL('./pawn.json', import.meta.url), 'utf8'));
const [option, ...extra] = process.argv.slice(2);
if ((option !== undefined && option !== '--without-board') || extra.length) {
  console.error('Usage: node examples/pawn.mjs [--without-board]');
  process.exit(2);
}

for (const reply of replies) {
  // Retain every claim about the gesture, even when removing the observation.
  if (option === '--without-board') delete reply.grid;
  const outcome = actOutcome('drag', reply);
  console.log(`${reply.cell} → ${reply.toCell}   dragged=${reply.dragged}   observed=${reply.grid?.to ?? '—'}   ${outcome}`);
}
