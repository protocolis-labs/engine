import { createHash } from 'node:crypto';
import { Writable } from 'node:stream';

// ACTUATE30's deliberately narrow in-process Chromium boundary. These are the
// inspected installed Playwright/Patchright methods, not version-name guesses:
// apiPress performs instrumentation before calling press; CRSession.send ->
// CRConnection._rawSend -> PipeTransport.send writes in the caller's turn.
// Unknown drivers, transports and deferred decorators refuse the preference.
const signatures = {
  apiPress: new Set(['d97116a50fcd89f1e359e598e739d4094b53bf78954248558fab025cd6bf8c30',
    'c5d8c4496ae37ca5c6188c895bcdb09724f9f57f13e94bf9dad2a55202f0f7d5']),
  send: new Set(['d945f12292c142759c6312086a4b3a0b5ae28075da497c9d70f3e2b03ada27c1', '2daef551765a9871a2cebcec3845e7dfb4f475100998719379fe7b222d610092']),
  rawSend: new Set(['9862e98c4e9b63d5329cb668eb96656d99de6940f0e3db14c4fbab8f6ab4be9f', '686e70a05d0d66a08b79f2319503bd333f85eb9c4d89a09095951f62c038e589']),
  pipeSend: new Set(['9fb4aff5f5e25b6199e4b28a7be9e16dc862d313b7c3cc5b3718913c11a25dc1']),
};
const matches = (fn, kind) => typeof fn === 'function'
  && signatures[kind].has(createHash('sha256').update(Function.prototype.toString.call(fn)).digest('hex'));

export async function prepareKeyboardInput(page, key, { ended, signal, delay, dispatched }) {
  if (!['Enter', 'Space'].includes(key) || delay) return null;
  let impl;
  try { impl = page?._connection?.toImpl?.(page); } catch { return null; }
  const keyboard = impl?.keyboard, raw = impl?.delegate?.rawKeyboard;
  const client = raw?._client, connection = client?._connection, transport = connection?._transport;
  const apiPress = keyboard?.apiPress, send = client?.send, rawSend = connection?._rawSend, pipeSend = transport?.send;
  if (!matches(apiPress, 'apiPress') || !matches(send, 'send') || !matches(rawSend, 'rawSend') || !matches(pipeSend, 'pipeSend')) return null;
  const pipe = transport._pipeWrite;
  if (!(pipe instanceof Writable) || pipe.write !== Writable.prototype.write) return null;
  const available = () => !ended() && page._connection.toImpl(page) === impl
    && impl.keyboard === keyboard && impl.delegate.rawKeyboard === raw && raw._client === client
    && client._connection === connection && connection._transport === transport && transport._pipeWrite === pipe
    && client.send === send && connection._rawSend === rawSend && transport.send === pipeSend
    && pipe.write === Writable.prototype.write && !pipe.destroyed && !pipe.writableEnded
    && !client._crashed && !client._closed && !connection._closed && !connection._browserDisconnectedLogs && !transport._closed
    && keyboard._pressedKeys instanceof Set && keyboard._pressedKeys.size === 0
    && keyboard._pressedModifiers instanceof Set && keyboard._pressedModifiers.size === 0;
  if (!available()) return null;

  // Use each driver's actual apiPress to run its own instrumentation signature.
  // Its receiver substitutes ONLY the post-instrumentation press: no key or key
  // state is changed here. This is the driver's internal null-progress contract;
  // the enclosing surface wait owns cancellation and the bounded preparation.
  let ready = false;
  const progress = { timeout: 0, deadline: 0, signal: signal ?? new AbortController().signal,
    metadata: { id: '', startTime: 0, endTime: 0, type: '', method: '', params: {}, log: [], internal: true },
    disableTimeout() {}, log() {}, setAllowConcurrentOrNestedRaces() {},
    race: promise => Promise.race(Array.isArray(promise) ? promise : [promise]),
    wait: ms => new Promise(resolve => setTimeout(resolve, ms)),
  };
  await apiPress.call({ _page: impl, press: () => { ready = true; } }, progress, key);
  if (!ready || !available()) return null;
  const fields = { modifiers: 0, windowsVirtualKeyCode: key === 'Enter' ? 13 : 32,
    code: key, key: key === 'Enter' ? 'Enter' : ' ', location: 0 };
  const down = { ...fields, type: 'keyDown', commands: [], text: key === 'Enter' ? '\r' : ' ',
    unmodifiedText: key === 'Enter' ? '\r' : ' ', autoRepeat: false, isKeypad: false };
  const up = { ...fields, type: 'keyUp' };
  let sent = false;
  return () => {
    if (sent || !available()) throw new Error('Prepared keyboard input is no longer available');
    sent = true;
    // Both messages are submitted synchronously, including Space's activating
    // release. Acknowledgements, counting and navigation settlement happen later.
    // Browser processing between the two messages is not claimed to be atomic.
    const pressed = send.call(client, 'Input.dispatchKeyEvent', down);
    const released = send.call(client, 'Input.dispatchKeyEvent', up);
    return Promise.all([Promise.resolve(pressed).then(value => { dispatched(); return value; }), released]);
  };
}
