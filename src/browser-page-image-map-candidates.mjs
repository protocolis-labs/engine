import { imageMapReader } from './browser-page-image-map.mjs';

// Keep the ordinary hot reader untouched. Only a frame containing AREA links
// receives these additions; display masking still belongs to display reads.
export function composeImageMapCandidates(readCandidates) {
  let source = readCandidates.toString();
  const replace = (from, to) => {
    const first = source.indexOf(from);
    if (first < 0 || source.indexOf(from, first + from.length) >= 0) {
      throw new Error('Image-map candidate reader source changed');
    }
    source = source.slice(0, first) + to + source.slice(first + from.length);
  };
  replace('datePhrase = null }) => {', `datePhrase = null }) => {
      const imageMap = (${imageMapReader})();
      const areaName = element => imageMap['name'](element);`);
  replace('      if (selector !== null) elements = deep.all(selector);', `      if (selector !== null) elements = deep.all(selector);
      const mapIndices = new Map([...elements].map((element, index) => [element, index]));
      elements = [...elements].filter(element => element.tagName !== 'AREA' || imageMap.shown(element));`);
  replace('      const hay = element => {', `      const hay = element => {
        if (element.tagName === 'AREA') {
          const name = areaName(element).normalize('NFKC').toLowerCase();
          return name + ' ' + imageMap.foldName(name);
        }`);
  replace('        const visible = element => element.getClientRects().length > 0',
    "        const visible = element => element.tagName === 'AREA' ? imageMap.shown(element) : element.getClientRects().length > 0");
  replace('        return { looked: regionCut ? 0 : elements.length, items: [], regionCut };',
    '        return { count: elements.length, looked: regionCut ? 0 : elements.length, items: [], regionCut };');
  replace("          if (element.getClientRects().length === 0 || style?.visibility === 'hidden'",
    "          if (element.tagName === 'AREA' ? !imageMap.shown(element) : element.getClientRects().length === 0 || style?.visibility === 'hidden'");
  replace(`        if (nearby.length < 512 && near.getClientRects().length > 0
          && (typeof near.checkVisibility !== 'function' || near.checkVisibility({ visibilityProperty: true, opacityProperty: true }))) {`,
  `        if (nearby.length < 512 && (near.tagName === 'AREA' ? imageMap.shown(near) : near.getClientRects().length > 0
          && (typeof near.checkVisibility !== 'function' || near.checkVisibility({ visibilityProperty: true, opacityProperty: true })))) {`);
  replace("          const text = near.getAttribute('aria-label') || near.getAttribute('title') || readText(near) || near.getAttribute('value');",
    "          const text = near.tagName === 'AREA' ? areaName(near) : near.getAttribute('aria-label') || near.getAttribute('title') || readText(near) || near.getAttribute('value');");
  replace('      const describeOne = element => {', `      const describeOne = element => {
        const isArea = element.tagName === 'AREA';`);
  replace('        const shownWords = normalize(readText(element));', `        const shownWords = normalize(isArea ? areaName(element) : readText(element));
        const areaParts = isArea ? [...new Set([shownWords, imageMap.foldName(shownWords)])] : null;`);
  replace('        const parts = [labelledBy,', '        const parts = isArea ? areaParts : [labelledBy,');
  replace('          ...recipeForm,', `          ...recipeForm,
          ...(isArea ? { imageMap: true } : {}),`);
  replace('          name: (() => {', `          name: (() => {
            if (isArea) return shownWords;`);
  replace("          role: globalThis.__apcAriaEngine?.roleUtils.getAriaRole(element) ?? element.getAttribute('role') ?? element.tagName.toLowerCase(),",
    "          role: isArea ? 'link' : globalThis.__apcAriaEngine?.roleUtils.getAriaRole(element) ?? element.getAttribute('role') ?? element.tagName.toLowerCase(),");
  replace('          partial: [labelledBy,', '          partial: isArea ? areaParts : [labelledBy,');
  replace("          visible: element.getClientRects().length > 0 && style?.visibility !== 'hidden'",
    "          visible: isArea ? imageMap.shown(element) : element.getClientRects().length > 0 && style?.visibility !== 'hidden'");
  replace("          destination: element.tagName === 'A' && /^https?:/iu.test", "          destination: (element.tagName === 'A' || isArea) && /^https?:/iu.test");
  const keptMap = ['kept', 'map'].join('.');
  replace(`      return { looked: at, regionCut, nearby, items: ${keptMap}(index => ({ at: index, ...describeOne(elements[index]), ...(hold ? { node: elements[index] } : {}) })) };`,
    "      return { count: elements.length, looked: at, regionCut, nearby, positions: kept, items: kept['map'](index => ({ at: mapIndices.get(elements[index]), ...describeOne(elements[index]), ...(hold ? { node: elements[index] } : {}) })) };");
  return new Function(`return (${source});`)();
}
