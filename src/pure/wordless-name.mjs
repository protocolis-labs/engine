// Pure rules for what a control or a link that shows no words is called (see wordless-name.spec.md beside this
// file). The page's reading gathers what it holds — words out of sight, its picture's file, its icon's class — and
// this decides:
// - link: whether a link with no words a person sees is listed, and by what: its words held out of sight (a caption
//   the page hides until a viewer opens, as a control's hidden words are its name), else the name the widget reader
//   gives a wordless control (its file, its icon, its tooltip…), said so (`from`); never when a link to the same
//   address in the same item says it in words (a card's thumbnail beside its title: that link's).
// - words: a developer's token read as words (close-button → close; a generated id names nothing).
// - testid: a test id read as words — a control's own, as `words` reads it; one of a node it holds only when it says
//   it is an icon (an icon component's data-testid="DeleteIcon" → delete).
// - tokens, classes: an icon's own name in its classes (fa-trash, bi-chevron-left, p-icon-chevron-right), never a
//   control's layout words (p-button-icon-only), a utility class (text-surface-500, border-surface) nor a component's
//   slot or modifier (MuiIconButton-root, mantine-ActionIcon-root, MuiSvgIcon-fontSizeMedium); `classes`
//   takes a control's own class list and its icons', in the page's order, and answers the first that names one.
//   `legacy` reads them as the rule did before 17 Oct 2026 (the fallback's last step).
// - fallback: a wordless control nothing else names keeps a name: its part's (data-part, data-slot), else its place
//   among a carousel's two wordless controls (previous, next), else the name the class rule gave it before.
// - carousel: whether a holder's words say a carousel (carousel, slider, swiper, splide…): where that place is read.
// - tier: whether a name came from that fallback (its part, its place): the last a phrase reaches (clickPhrase presses
//   it only when nothing else says the words).
// - linkRank: where a link stands in describe's list: what an action just opened, then a file to download, then the
//   main content, the page, its chrome — a link with no words a person sees after the ones of its tier that say words
//   (a gallery's picture leading to its full-size file is a link of its region, never a download).
// No DOM, no globals, no clock: the page is read elsewhere, and this decides. Every input comes in as plain JSON and
// every answer goes out as plain JSON (wordlessName). The golden vectors in tests/vectors/wordless-name.vectors.json
// are the contract any implementation must pass (JS today; Rust → WebAssembly later).
//
// The function is self-contained (every rule and word list is declared inside it): the page's reading inlines its
// source. The surface model (which keeps one local dependency) holds a verbatim copy, checked byte for byte against
// this one (tests/pure-wordless-name-vectors.test.mjs), so the page and this module can never disagree. Its rules are
// built once for each copy of the function and kept on the function itself (`wordlessName.rules`): constants, so an
// answer never depends on an earlier call — and the page's reading, which asks for every control it names, builds
// its word lists once per read instead of once per control.
export function wordlessName(input) {
  const rules = wordlessName.rules ??= (() => {
    const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
    // How a wordless control may be named (the widget reader's cascade, src/browser-kernel-surface-model.mjs iconName).
    const SOURCES = ['describedby', 'tooltip', 'sprite', 'icon', 'data-icon', 'testid', 'name', 'id', 'file', 'hidden-label', 'part', 'place', 'context', 'type'];
    // The words as a person reads them: compatibility forms folded, one space.
    const squash = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
    const text = value => value === undefined || value === null || typeof value === 'string';

    // link: { words, hidden?, icon?: { name, from } | null, twinNamed? } → { keep, name?, from? }.
    const link = input => {
      const { words = '', hidden = '', icon = null, twinNamed = false } = input;
      if (!text(words) || !text(hidden) || typeof twinNamed !== 'boolean'
        || !(icon === null || (plain(icon) && typeof icon.name === 'string' && typeof icon.from === 'string'))) return { error: 'bad_input' };
      const own = squash(words);
      // A link that says its words is named by them, as ever.
      if (own) return { keep: true, name: own };
      // A link with no words beside one that says them, to the same address in one item: the card's title link names
      // that destination; the picture is not listed again.
      if (twinNamed) return { keep: false };
      const held = squash(hidden);
      if (held) return { keep: true, name: held };
      const named = icon === null ? '' : squash(icon.name);
      if (named && named.length <= 80 && SOURCES.includes(icon.from)) return { keep: true, name: named, from: icon.from };
      return { keep: false };
    };

    // The words of a token: its parts split at separators and at a lower-case letter before a capital.
    const partsOf = token => `${token ?? ''}`.replace(/([a-z])([A-Z])/gu, '$1 $2').toLowerCase().split(/--|__|[-_\s:]+/u).filter(Boolean);
    // A word a build tool made rather than a person: one holding a digit (an index, a hash that mixes digits with
    // letters: a1b2c3, 3f9e2c1d), or four or more letters with no vowel (xkcdqz). Letters alone are a word, hex or
    // not (decade, facade); three are a word too (SKU, BBQ).
    const generatedWord = word => /\d/u.test(word) || (word.length >= 4 && !/[aeiouy]/u.test(word));
    // Words a developer's token says (close-button → close, iconCart → cart): no generated word, no structural word,
    // a word of three letters at least.
    const NOISE = new Set(['btn', 'button', 'buttons', 'icon', 'icons', 'ico', 'ic', 'svg', 'img', 'image', 'pic', 'link', 'lnk', 'el', 'elem',
      'element', 'component', 'comp', 'wrapper', 'wrap', 'container', 'inner', 'outer', 'js', 'qa', 'test', 'testid', 'cy', 'data', 'id', 'ui',
      'the', 'an', 'of', 'and', 'or', 'for', 'to', 'ctrl', 'control', 'trigger', 'handler', 'clickable', 'sm', 'md', 'lg', 'xl', 'xs',
      'small', 'medium', 'large', 'primary', 'secondary', 'tertiary', 'default', 'outline', 'outlined', 'filled', 'fill', 'solid', 'regular',
      'light', 'dark', 'white', 'black', 'round', 'rounded', 'sharp', 'line', 'bold', 'thin', 'duotone', 'px', 'fw', 'inline', 'glyph',
      'sprite', 'symbol', 'symbols', 'active', 'selected', 'hover', 'focus', 'disabled', 'enabled', 'show', 'hide']);
    const wordsOf = (value, strict = false) => {
      const all = partsOf(value);
      // A value holding a generated word is generated whole (an id a framework made); elsewhere such words are only
      // left out.
      if (strict && all.some(generatedWord)) return '';
      const words = all.filter(word => !NOISE.has(word) && !generatedWord(word));
      if (!words.some(word => word.length >= 3 || word === 'x')) return '';
      return words.slice(0, 4).join(' ');
    };
    // Words that say "an icon" in a class's name.
    const ICON_WORDS = new Set(['icon', 'icons', 'glyph', 'glyphs', 'symbols']);
    // A family's style, size or layout word, never an icon's name: fa-lg, bi-fill, p-button-icon-only.
    const MODIFIERS = '\\d*x|lg|xs|sm|md|xl|\\dxl|fw|spin|pulse|beat|bounce|fade|shake|flip(?:-[a-z]+)?|rotate-\\d+|swap-opacity|border|pull-(?:left|right)'
      + '|inverse|stack(?:-\\dx)?|li|ul|layers(?:-[a-z]+)?|solid|regular|light|thin|duotone|brands|outline|outlined|filled|fill|line|bold|round'
      + '|rounded|sharp|two-?tone|size-[\\w-]+|primary|secondary|white|black|muted|inline|icon|svg|wrapper|container|button|btn|o|s|m|mini|micro';
    const MODIFIER = new RegExp(`^(?:${MODIFIERS})$`, 'u');
    // Before 17 Oct 2026 `only` named a control (p-button-icon-only → "only"): a layout word now.
    const MODIFIER_NOW = new RegExp(`^(?:${MODIFIERS}|only)$`, 'u');
    // A utility framework's class families (Tailwind's: bg-surface-0, text-surface-500, border-surface, p-4): a
    // colour, a size, a place — never an icon family, however many of them a control carries.
    const UTILITIES = new Set(['bg', 'text', 'border', 'ring', 'shadow', 'outline', 'divide', 'fill', 'stroke', 'from', 'via', 'to',
      'decoration', 'accent', 'caret', 'placeholder', 'rounded', 'font', 'leading', 'tracking', 'w', 'h', 'size', 'min', 'max', 'p', 'px',
      'py', 'pt', 'pr', 'pb', 'pl', 'ps', 'pe', 'm', 'mx', 'my', 'mt', 'mr', 'mb', 'ml', 'ms', 'me', 'gap', 'space', 'inset', 'top',
      'right', 'bottom', 'left', 'start', 'end', 'z', 'opacity', 'transition', 'duration', 'ease', 'delay', 'animate', 'scale', 'rotate',
      'translate', 'skew', 'origin', 'cursor', 'select', 'items', 'justify', 'content', 'self', 'place', 'order', 'basis', 'grow',
      'shrink', 'overflow', 'overscroll', 'object', 'aspect', 'columns', 'col', 'row', 'grid', 'flex', 'auto', 'break', 'box', 'float',
      'clear', 'blur', 'brightness', 'contrast', 'drop', 'grayscale', 'hue', 'invert', 'saturate', 'sepia', 'backdrop', 'sr', 'line',
      'underline', 'indent', 'align', 'whitespace', 'list', 'table', 'transform', 'will', 'touch', 'snap', 'scroll', 'pointer', 'resize',
      'appearance', 'isolation', 'mix', 'inline', 'block', 'not', 'group', 'peer', 'focus', 'hover', 'active', 'disabled', 'dark']);
    const cleanIcon = (rest, modifier) => {
      const words = `${rest}`.split('-').filter(Boolean);
      while (words.length > 1 && modifier.test(words[0])) words.shift();
      while (words.length > 1 && /^(?:line|fill|outline|filled|solid|o|alt)$/u.test(words.at(-1))) words.pop();
      const joined = words.join('-');
      return modifier.test(joined) ? '' : wordsOf(joined);
    };
    // An icon's own name in its classes, by their shape alone: a family's token and that family's name token ("x
    // x-trash", "xs x-trash", "x-solid x-trash"), a token whose first word holds "icon" ("myicon-o-trash",
    // "icon-cart", "some-icon-trash"), or an "i-" token ("i-set-trash"). Now: a variant or an arbitrary value
    // (hover:x, [&_i]:x, bg-(--x), w-1/2, size-8!) is no token of a name, a button's style token is none either, and a
    // utility family is no icon family.
    // An icon word inside a component's own name (MuiSvgIcon, MuiIconButton, ActionIcon: written as one word, a capital
    // "Icon" after a letter or before a capital) says which component a token styles, and the words after it name its
    // slot or modifier (MuiIconButton-root, -sizeMedium; mantine-ActionIcon-root): never an icon's name. (Before 17 Oct
    // 2026 the control's own classes were read after its icon's for a day; read first again, "root" named it.)
    const componentIcon = token => {
      const segment = `${token}`.split(/--|__|[-_\s:]+/u).find(part => partsOf(part).some(word => ICON_WORDS.has(word)));
      return segment !== undefined && /[a-z\d]Icon|Icon[A-Z]/u.test(segment);
    };
    const iconOfTokens = (tokens, legacy) => {
      const modifier = legacy ? MODIFIER : MODIFIER_NOW;
      const list = tokens.filter(Boolean).slice(0, 24);
      for (const token of list) {
        if (!legacy && /[:[\]()!/.#]/u.test(token)) continue;
        const dash = token.indexOf('-');
        if (dash <= 0) continue;
        const prefix = token.slice(0, dash);
        const rest = token.slice(dash + 1);
        const family = (legacy || !UTILITIES.has(prefix)) && list.some(other => other !== token && (other === prefix
          || (!other.includes('-') && other.startsWith(prefix) && other.length <= prefix.length + 2)
          || (other.startsWith(`${prefix}-`) && modifier.test(other.slice(prefix.length + 1)))));
        const iconWord = prefix.includes('icon') || ICON_WORDS.has(prefix);
        const inner = partsOf(token);
        // A button's own style token (ant-btn-circle, p-button-secondary, mat-button-wrapper): never its icon's name.
        if (!legacy && !iconWord && ['btn', 'button'].includes(inner[1])) continue;
        const at = inner.findIndex(word => ICON_WORDS.has(word));
        let name = '';
        if (prefix === 'i' && rest.includes('-')) name = cleanIcon(rest.slice(rest.indexOf('-') + 1), modifier);
        else if (family || iconWord) name = cleanIcon(rest, modifier);
        else if (at > 0 && at < inner.length - 1 && (legacy || !componentIcon(token))) name = cleanIcon(inner.slice(at + 1).join('-'), modifier);
        if (name) return name;
      }
      return '';
    };
    const tokenList = value => Array.isArray(value) && value.length <= 256 && value.every(token => typeof token === 'string');

    // controlText: a control's text is words only when it holds a letter or
    // number. A glyph alone (arrows, bullets, close or menu marks) leaves
    // the existing title/ARIA/icon naming tiers to say what it does.
    const controlText = input => typeof input.value === 'string'
      ? { words: /[\p{L}\p{N}]/u.test(squash(input.value)) ? squash(input.value) : '' }
      : { error: 'bad_input' };
    // words: { value, strict? } → { words }.
    const words = input => {
      if (typeof input.value !== 'string' || (input.strict !== undefined && typeof input.strict !== 'boolean')) return { error: 'bad_input' };
      return { words: wordsOf(input.value, input.strict === true) };
    };
    // testid: { value, held? } → { words }. The control's own test id: its words, as `words` reads them (close-button
    // → close); a node it holds (`held`): only an id that says it is an icon names it — an icon component's (MUI's
    // data-testid="DeleteIcon" → delete, icon-close → close) — never a badge's or a wrapper's.
    const testid = input => {
      if (typeof input.value !== 'string' || (input.held !== undefined && typeof input.held !== 'boolean')) return { error: 'bad_input' };
      if (input.held === true && !partsOf(input.value).some(word => ICON_WORDS.has(word))) return { words: '' };
      return { words: wordsOf(input.value) };
    };
    // tokens: { tokens, legacy? } → { name }; classes: { lists, legacy? } → { name, at } (at: the list that named it).
    const tokens = input => {
      if (!tokenList(input.tokens) || (input.legacy !== undefined && typeof input.legacy !== 'boolean')) return { error: 'bad_input' };
      return { name: iconOfTokens(input.tokens, input.legacy === true) };
    };
    const classes = input => {
      if (!Array.isArray(input.lists) || input.lists.length > 64 || !input.lists.every(tokenList)
        || (input.legacy !== undefined && typeof input.legacy !== 'boolean')) return { error: 'bad_input' };
      for (const [at, list] of input.lists.entries()) {
        const name = iconOfTokens(list, input.legacy === true);
        if (name) return { name, at };
      }
      return { name: '', at: null };
    };
    // fallback: { part?, slot?, place?: { at, of } | null, legacy? } → { name, from } or { name: null }.
    // A component's own name for its part (data-part="next"), never a structural one (root, trigger, item…).
    const STRUCTURAL = new Set(['root', 'trigger', 'item', 'items', 'content', 'part', 'slot', 'base', 'main', 'body', 'host', 'wrapper',
      'control', 'container', 'inner', 'outer', 'element', 'component', 'node', 'action', 'actions', 'section', 'start', 'end', 'self']);
    const partName = value => {
      if (typeof value !== 'string') return '';
      const said = wordsOf(value);
      return said && !said.split(' ').every(word => STRUCTURAL.has(word)) ? said : '';
    };
    const fallback = input => {
      const { part = null, slot = null, place = null, legacy = null } = input;
      const finite = value => Number.isSafeInteger(value) && value >= 0;
      if (!text(part) || !text(slot) || !text(legacy)
        || !(place === null || (plain(place) && finite(place.at) && finite(place.of) && place.at < place.of))) return { error: 'bad_input' };
      const named = partName(part) || partName(slot);
      if (named) return { name: named, from: 'part' };
      // Exactly two wordless controls in a carousel: the first goes back, the second on (the page's order).
      if (place !== null && place.of === 2) return { name: place.at === 0 ? 'previous' : 'next', from: 'place' };
      const old = squash(legacy);
      if (old) return { name: old, from: 'icon' };
      return { name: null };
    };
    // carousel: { words } → { carousel }. A holder whose words (its role description's, its data-scope's, its classes'
    // read as words) say a carousel or a slider library's name: its two wordless controls go back and on (fallback's
    // place).
    const CAROUSEL_WORDS = new Set(['carousel', 'slider', 'slideshow', 'swiper', 'slick', 'splide', 'glide', 'flickity', 'embla', 'siema']);
    const carousel = input => (Array.isArray(input.words) && input.words.length <= 512 && input.words.every(word => typeof word === 'string')
      ? { carousel: input.words.some(word => CAROUSEL_WORDS.has(word)) } : { error: 'bad_input' });
    // tier: { from } → { tier }. A name its part or its place gives (fallback's first two steps) says what the
    // control is in its component, not what a person reads on it: the last a phrase reaches.
    const FALLBACK_SOURCES = new Set(['part', 'place', 'context', 'type']);
    const tier = input => (typeof input.from === 'string' && SOURCES.includes(input.from)
      ? { tier: FALLBACK_SOURCES.has(input.from) ? 'fallback' : 'named' } : { error: 'bad_input' });
    // linkRank: { foreground?, download?, fileLike?, region?, unworded? } → { rank }. What an action just opened, then a
    // file to download (marked so, or a link whose words lead to a file), then the main content, the page (a dialog
    // too), its chrome; a link with no words a person sees half a step after the ones of its tier that say words — and
    // its address alone never makes it a download (a gallery's picture leading to its full-size file).
    const REGION_RANKS = { main: 2, page: 3, dialog: 3, nav: 4 };
    const linkRank = input => {
      const { foreground = false, download = false, fileLike = false, unworded = false, region = null } = input;
      if (![foreground, download, fileLike, unworded].every(flag => typeof flag === 'boolean')
        || !(region === null || (typeof region === 'string' && Object.hasOwn(REGION_RANKS, region)))) return { error: 'bad_input' };
      const rank = foreground ? 0 : download || (fileLike && !unworded) ? 1 : REGION_RANKS[region ?? 'page'];
      return { rank: rank + (unworded ? 0.5 : 0) };
    };
    return { plain, link, controlText, words, testid, tokens, classes, fallback, carousel, tier, linkRank };
  })();
  if (!rules.plain(input)) return { error: 'bad_input' };
  switch (input.op) {
    case 'link': return rules.link(input);
    case 'controlText': return rules.controlText(input);
    case 'words': return rules.words(input);
    case 'testid': return rules.testid(input);
    case 'tokens': return rules.tokens(input);
    case 'classes': return rules.classes(input);
    case 'fallback': return rules.fallback(input);
    case 'carousel': return rules.carousel(input);
    case 'tier': return rules.tier(input);
    case 'linkRank': return rules.linkRank(input);
    default: return { error: 'unknown_op' };
  }
}
