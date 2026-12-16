// One page-local reader for image-map names, association, and display privacy.
// Serialized into isolated readers; no page mutation or retained page state.
export function imageMapReader() {
  const norm = value => `${value ?? ''}`.normalize('NFKC')
    .replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu, '').replace(/\s+/gu, ' ').trim();
  // Collision labels use a typographic separator; typing its plain-keyboard
  // spelling names the same area. Keep display names and href words intact.
  const foldName = value => norm(value).toLowerCase().replace(/\s+[–—]\s+/gu, ' - ');
  const imageCache = new WeakMap(), mapImageCache = new WeakMap(), rootCache = new WeakMap(), nameCache = new WeakMap();
  const visible = image => {
    if (!image || !(image.getClientRects?.().length > 0)) return false;
    for (let at = image, depth = 0; at && depth < 128; at = at.parentElement ?? at.getRootNode?.()?.host, depth += 1) {
      if (at.hidden || at.hasAttribute?.('inert') || at.getAttribute?.('aria-hidden') === 'true') return false;
    }
    return typeof image.checkVisibility !== 'function'
      || image.checkVisibility({ visibilityProperty: true, opacityProperty: true });
  };
  const inventory = root => {
    if (!rootCache.has(root)) rootCache.set(root, {
      maps: [...root.querySelectorAll('map[name]')].slice(0, 256),
      images: [...root.querySelectorAll('img[usemap]')].slice(0, 256),
    });
    return rootCache.get(root);
  };
  const imagesOf = area => {
    if (area?.tagName !== 'AREA') return [];
    if (imageCache.has(area)) return imageCache.get(area);
    const map = area.closest?.('map'), key = map?.getAttribute('name'), root = map?.getRootNode?.();
    if (map && mapImageCache.has(map)) {
      const images = mapImageCache.get(map); imageCache.set(area, images); return images;
    }
    const images = [];
    if (key && root?.querySelectorAll) {
      const { maps, images: candidates } = inventory(root);
      if (maps.find(candidate => candidate.getAttribute('name') === key) === map) {
        for (const image of candidates) {
          if (image.getAttribute('usemap') === `#${key}` && visible(image)) images.push(image);
        }
      }
    }
    imageCache.set(area, images);
    if (map) mapImageCache.set(map, images);
    return images;
  };
  const imageOf = area => imagesOf(area)[0] ?? null;
  const shown = area => {
    // AREA has display:none in newer Chromium by design: it has no layout
    // box. Its associated image owns visibility; only AREA's own attributes
    // restrict it. A map holder's layout is unrelated to that image.
    return area?.hasAttribute?.('href') === true && imageOf(area) !== null
      && !area.hidden && !area.hasAttribute('inert') && area.getAttribute('aria-hidden') !== 'true';
  };
  const decode = value => { try { return decodeURIComponent(value); } catch { return ''; } };
  // Equivalent to the generated-word gate used by fileWords/wordsOf: digits
  // and long consonant runs are generated, not human names. Reject whole
  // secret-looking segments before splitting, including emails and encodings.
  const pathWords = value => {
    const decoded = norm(decode(value));
    if (!decoded || /[@?=#]/u.test(decoded) || /[A-Za-z0-9+]{16,}/u.test(decoded)
      || /(?:^|[^a-z0-9])[a-f0-9]{8,}(?:$|[^a-z0-9])/iu.test(decoded)) return '';
    const stem = decoded.replace(/\.[a-z][a-z0-9]{0,9}$/iu, '');
    if (/^[A-Za-z0-9_-]{16,}$/u.test(stem) && (stem.match(/[A-Z]/gu)?.length ?? 0) >= 3
      && /[a-z]/u.test(stem)) return '';
    const parts = stem
      .replace(/([a-z])([A-Z])/gu, '$1 $2').toLowerCase().split(/[-_/.\s:]+/u).filter(Boolean);
    if (parts.some(word => /\d/u.test(word))) return '';
    const words = parts.filter(word => /^[\p{L}]+$/u.test(word) && !/\d/u.test(word)
      && !(word.length >= 4 && !/[aeiouy]/u.test(word)));
    if (!words.some(word => word.length >= 3)) return '';
    const said = words.slice(0, 8).join(' ');
    return /^(?:index|default|home|page|main|en)$/u.test(said) ? '' : said;
  };
  const explicitName = area => {
    for (const key of ['alt', 'aria-label', 'title']) {
      const words = norm(area.getAttribute(key));
      if (words) return words;
    }
    return '';
  };
  const targetName = area => {
    const raw = norm(area.getAttribute('href'));
    if (!raw || raw.startsWith('#') || raw.startsWith('?')) return '';
    try {
      const target = new URL(area.getAttribute('href'), area.baseURI);
      if (/^https?:$/u.test(target.protocol)) {
        // A fragment may hold OAuth/session state or a hash-routed email.
        // Neither it nor the query is ever a source of a visible name.
        for (const part of target.pathname.split('/').filter(Boolean).reverse()) {
          const words = pathWords(part);
          if (words) return words;
        }
      }
    } catch { /* Unusable destinations leave naming to the owning image. */ }
    return '';
  };
  const imageName = image => norm(image.getAttribute('alt')) || norm(image.getAttribute('aria-label'))
    || norm(image.getAttribute('title')) || 'image';
  const membersOf = area => [...(area.closest?.('map')?.querySelectorAll('area') ?? [])].slice(0, 600);
  const name = (area, image = imageOf(area), index = null) => {
    if (!area || !image) return '';
    const explicit = explicitName(area);
    if (explicit) return explicit;
    const map = area.closest?.('map');
    if (!nameCache.has(map)) {
      const members = membersOf(area), counts = new Map(), derived = new Map();
      for (const member of members) {
        const words = explicitName(member) || targetName(member);
        derived.set(member, words);
        if (words) counts.set(words, (counts.get(words) ?? 0) + 1);
      }
      nameCache.set(map, { members, counts, derived });
    }
    const { members, counts, derived } = nameCache.get(map);
    const words = derived.get(area) ?? targetName(area);
    const ordinal = index ?? Math.max(1, members.indexOf(area) + 1);
    // Query variants must remain distinct without revealing the query.
    return words && counts.get(words) === 1 ? words
      : `${words ? `${words} — ` : ''}${imageName(image)} area ${ordinal}`;
  };
  const safeHref = area => {
    try {
      const target = new URL(area.getAttribute('href'), area.baseURI);
      if (!/^https?:$/u.test(target.protocol)) return `${target.protocol}[masked]`;
      target.username = ''; target.password = ''; target.search = ''; target.hash = '';
      target.pathname = target.pathname.split('/').map(part => !part || pathWords(part) ? part : '[masked]').join('/');
      return target.href;
    } catch { return '[masked]'; }
  };
  const displayName = (area, secret) => {
    const image = imageOf(area);
    if (!image) return '';
    const words = secret.redact(area, { text: name(area, image), context: true });
    const safe = secret.redact(image, { text: words, context: true });
    if (safe.length <= 96) return safe;
    const ordinal = / area \d+$/u.exec(safe)?.[0] ?? '';
    const room = safe.slice(0, 95 - ordinal.length), space = room.lastIndexOf(' ');
    return `${(space > 48 ? room.slice(0, space) : room).replace(/[\s,;:.\-–—]+$/u, '')}…${ordinal}`;
  };
  const areas = root => {
    // The map may stand outside the reader's main region; its image owns
    // the visible navigation. Keep root-local associations and DOM order.
    const images = [...(root?.tagName === 'IMG' ? [root] : []),
      ...(root?.querySelectorAll?.('img[usemap]') ?? [])].slice(0, 256);
    const found = new Set();
    let scanned = 0;
    for (const image of images) {
      if (!visible(image)) continue;
      const key = image.getAttribute('usemap')?.slice(1);
      const map = inventory(image.getRootNode()).maps.find(node => node.getAttribute('name') === key);
      for (const area of map?.querySelectorAll('area[href]') ?? []) {
        if (++scanned > 600) return [...found];
        if (shown(area)) found.add(area);
      }
    }
    return [...found];
  };
  const text = (root, secret) => areas(root).map(area => displayName(area, secret)).filter(Boolean).join('\n');
  return { imageOf, imagesOf, shown, name, foldName, displayName, safeHref, areas, text };
}
