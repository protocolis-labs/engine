// TU-OBS4: pure, bounded projections. Callers own the opt-in and page I/O.
export function frameIdentityAddress(value) {
  try {
    const url = new URL(value);
    return /^https?:$/u.test(url.protocol) ? `${url.origin}${url.pathname}`.slice(0, 240) : '';
  } catch { return ''; }
}

export function frameIdentityComplete(value, redact) {
  const raw = `${value ?? ''}`;
  // Never mask a prefix. Transport of the driver's whole string is outside
  // this host-side bound; both raw and normalized masker input are bounded.
  if (raw.length > 8_192) return '';
  const text = raw.normalize('NFKC');
  if (text.length > 8_192) return '';
  return redact(text).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/gu, ' ')
    .replace(/\s+/gu, ' ').trim();
}

export function frameIdentityText(value, redact) {
  return frameIdentityComplete(value, redact).slice(0, 80);
}

export function frameIdentityTitleFacts(completeTitle, completeName) {
  return completeTitle ? { ownTitle: completeTitle.slice(0, 80),
    ...(completeTitle.length > 80 ? { ownTitleTruncated: true } : {}),
    ...(completeTitle === completeName ? { ownTitleSame: true } : {}) } : {};
}

export function frameIdentityFacts(address, title, redact, completeName) {
  const safeAddress = frameIdentityAddress(address);
  return { ...(safeAddress ? { address: safeAddress } : {}),
    ...frameIdentityTitleFacts(frameIdentityComplete(title, redact), completeName) };
}

export function selectFrameIdentity(visible, matches) {
  return { selected: matches.length === 1 ? matches[0] : null,
    candidates: matches.length > 1 ? matches.slice(0, 8).map(row => ({ index: visible.indexOf(row),
      name: row.name, ...(row.address ? { address: row.address } : {}) })) : [] };
}

export function renderFrameIdentity(frame) {
  const title = frame.ownTitle ? frame.ownTitleSame === true ? ' (its own title: the same)'
    : ` (its own title: ${JSON.stringify(frame.ownTitle + (frame.ownTitleTruncated ? '…' : ''))})` : '';
  return `${frame.address ? ` ${frame.address}` : ''}${title}`;
}
