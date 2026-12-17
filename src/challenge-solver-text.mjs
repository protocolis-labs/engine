// Local reading of a verification picture. On this machine only: a local vision model
// first when the person turned it on (Settings, Person and consent: Typed-code vision
// reader, with a server address on this computer; it reads warped, noisy codes that
// tesseract cannot), and tesseract where it is installed. No outside network, no journal.
// The characters stay in the input action the performer types; this module never
// returns them beside a status the gate records.
import { spawn } from 'node:child_process';
import { readCaptchaVision } from './apc-settings.mjs';
import { loopbackUrl } from './pure/apc-settings-schema.mjs';

const SKIP = new Set([
  'type', 'enter', 'the', 'characters', 'character', 'code', 'shown', 'image', 'text',
  'verify', 'submit', 'security', 'please', 'below', 'above', 'box', 'what',
  'you', 'see', 'into', 'this', 'select', 'all', 'squares', 'square', 'containing',
  'images', 'image', 'click', 'skip',
]);

function failClosed() {
  return { characters: null, instructions: '' };
}

/**
 * The one code a reading may be typed. A mixed letter-and-digit token wins over
 * instruction words. Two different codes within a confidence hair are a refusal:
 * a wrong type is worse than no type.
 */
export function pickChallengeCharacters(words) {
  if (!Array.isArray(words)) return null;
  const ranked = [];
  for (const word of words) {
    const text = typeof word?.text === 'string' ? word.text.trim() : '';
    const conf = Number(word?.conf);
    if (!/^[A-Za-z0-9]{3,12}$/u.test(text) || !Number.isFinite(conf) || conf < 40) continue;
    if (SKIP.has(text.toLowerCase())) continue;
    ranked.push({ text, conf, mixed: /[A-Za-z]/u.test(text) && /\d/u.test(text) });
  }
  const mixed = ranked.filter(word => word.mixed);
  const pool = mixed.length > 0 ? mixed : ranked.filter(word => word.text.length >= 4 && word.text.length <= 8);
  if (pool.length === 0) return null;
  pool.sort((left, right) => right.conf - left.conf);
  if (pool.length > 1 && pool[0].text.toLowerCase() !== pool[1].text.toLowerCase() && pool[0].conf - pool[1].conf < 5) {
    return null;
  }
  return pool[0].text;
}

/** Words of a reading, for the instruction keyword only. Not a code. */
export function pickChallengeInstructions(words) {
  if (!Array.isArray(words)) return '';
  return words
    .filter(word => typeof word?.text === 'string' && Number(word.conf) >= 30)
    .map(word => word.text.trim())
    .filter(Boolean)
    .join(' ')
    .slice(0, 2_000);
}

export function parseTesseractTsv(tsv) {
  const words = [];
  for (const line of `${tsv ?? ''}`.split('\n').slice(1)) {
    if (!line) continue;
    const cols = line.split('\t');
    if (cols.length < 12 || cols[0] !== '5') continue;
    const text = cols[11] ?? '';
    if (!text || text === '-1') continue;
    words.push({ text, conf: Number(cols[10]) });
  }
  return words;
}

function runTesseract(image) {
  return new Promise((resolve, reject) => {
    const child = spawn('tesseract', [
      'stdin', 'stdout', '--psm', '6', 'tsv',
      '-c', 'tessedit_char_whitelist=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',
    ], { stdio: ['pipe', 'pipe', 'ignore'] });
    const out = [];
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('timeout')); }, 8_000);
    child.stdout.on('data', chunk => out.push(chunk));
    child.on('error', error => { clearTimeout(timer); reject(error); });
    child.on('close', code => {
      clearTimeout(timer);
      if (code !== 0) reject(new Error('reader failed'));
      else resolve(Buffer.concat(out).toString('utf8'));
    });
    child.stdin.on('error', () => {});
    child.stdin.end(image);
  });
}

const VISION_PROMPT = 'This picture is a verification code. Reply with only its letters and digits, exactly as shown, '
  + 'keeping upper and lower case. No spaces, no punctuation, no other words. If there is no code, reply NONE.';

/** The one code a vision reply may be typed, or null. Spaced letters are one code; any other prose is a refusal. */
export function pickVisionCharacters(reply) {
  if (typeof reply !== 'string') return null;
  const text = reply.replace(/<think>[\s\S]*?<\/think>/gu, '').trim().replace(/^["'`]+|["'`.]+$/gu, '').trim();
  const joined = /^(?:[A-Za-z0-9]\s?){3,12}$/u.test(text) ? text.replace(/\s/gu, '') : text;
  if (!/^[A-Za-z0-9]{3,12}$/u.test(joined) || /^none$/iu.test(joined)) return null;
  return joined;
}

// The picture never leaves this machine: only a loopback server is asked (the settings refuse any other address too).
function loopbackEndpoint(value) {
  return loopbackUrl(value) ? new URL(value).href.replace(/\/+$/u, '') : null;
}

// CAPTCHAVISION1712: off unless the person turned it on and named a server on this computer. APC_CAPTCHA_VISION=0 still
// turns it off whatever the settings say.
export async function readWithLocalVision(image, { env = process.env, fetchImpl = globalThis.fetch, timeoutMs = 15_000, config = readCaptchaVision() } = {}) {
  if (env.APC_CAPTCHA_VISION === '0' || typeof fetchImpl !== 'function' || config === null || typeof config?.url !== 'string') return null;
  const base = loopbackEndpoint(config.url);
  if (!base) return null;
  const mime = image[0] === 0xff && image[1] === 0xd8 ? 'image/jpeg' : 'image/png';
  const response = await fetchImpl(`${base}/chat/completions`, {
    // A redirect could take the picture off this computer: refused.
    method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(timeoutMs),
    body: JSON.stringify({
      model: config.model || 'default', temperature: 0, max_tokens: 400,
      messages: [{ role: 'user', content: [
        { type: 'text', text: VISION_PROMPT },
        { type: 'image_url', image_url: { url: `data:${mime};base64,${image.toString('base64')}` } },
      ] }],
    }),
  });
  if (!response?.ok) return null;
  const body = await response.json();
  return pickVisionCharacters(body?.choices?.[0]?.message?.content);
}

/**
 * Read one captured verification picture. `run` is the OCR seam and `vision` the
 * local vision seam (tests pass fixtures; `vision: null` skips it). Both run at
 * once; the vision code wins, tesseract's is the fallback. A missing reader, a
 * timeout, or an unreadable picture is an empty result, never a guess and never
 * a thrown page error.
 */
export async function readChallengeImage(image, { run = runTesseract, vision = readWithLocalVision } = {}) {
  if (!Buffer.isBuffer(image) || image.length < 8 || image.length > 8_000_000) return failClosed();
  const [seen, words] = await Promise.all([
    typeof vision === 'function' ? Promise.resolve().then(() => vision(image)).catch(() => null) : null,
    Promise.resolve().then(() => run(image)).then(parseTesseractTsv).catch(() => null),
  ]);
  const visionCode = pickVisionCharacters(seen);
  return {
    characters: visionCode ?? (words ? pickChallengeCharacters(words) : null),
    instructions: words ? pickChallengeInstructions(words) : '',
  };
}
