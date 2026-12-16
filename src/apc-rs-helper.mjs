// Lazy per-client worker for the portions of the owner protocol that use JavaScript.
import { createInterface } from 'node:readline';
import { decodeFinalFinishWire, isFinalFinishWire } from './final-finish-transport.mjs';
import { decodeTaskReply } from './task-reply-codec.mjs';
import { ownerLiveness } from './pure/owner-liveness.mjs';
import { renderAnswer } from '../research/experiments/exp239-warm-session-owner/client-render.mjs';

function render({ op, raw, overlay, presentationText }) {
  let answer;
  try {
    const frame = decodeFinalFinishWire(raw);
    answer = decodeTaskReply(frame ? frame.answer : JSON.parse(raw));
  } catch {
    answer = isFinalFinishWire(raw) ? { ok: false, error: 'invalid native continuation reply' } : raw;
  }
  if (overlay) answer = { ...answer, ...overlay };
  if (presentationText !== undefined) answer._presentation = { ...answer._presentation, text: presentationText };
  return renderAnswer(op, answer);
}

for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  const request = JSON.parse(line);
  let result;
  switch (request.method) {
    case 'render': result = render(request); break;
    case 'back': result = ownerLiveness(request.input); break;
    case 'proxyStatus': {
      const { configuredProxyStatus } = await import('./apc-proxy-cli.mjs');
      result = configuredProxyStatus();
      break;
    }
    case 'decodePlain': {
      try { result = { value: decodeTaskReply(JSON.parse(request.raw)) }; }
      catch { result = {}; }
      break;
    }
    case 'privateReply': {
      const frame = decodeFinalFinishWire(request.raw);
      result = frame && { answer: frame.answer, ...(frame.ownerChanged && { ownerChanged: frame.ownerChanged }) };
      break;
    }
    default: throw new Error('unknown apc-rs helper request');
  }
  process.stdout.write(JSON.stringify(result) + '\n');
}
