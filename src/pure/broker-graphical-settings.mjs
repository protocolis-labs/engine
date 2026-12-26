// Shared graphical preferences only. No vault metadata, extension grants,
// generator state, credentials or engine/release policy belongs in this file.
export const GRAPHICAL_DEFAULTS = Object.freeze({
  theme: null, autoSwitchTheme: false, fontSize: 0, locale: null,
  expandGroups: true, listViewWidth: null, menuViewWidth: null, tagsViewHeight: null,
  autoSave: true, autoSaveInterval: 0,
  tableView: false, colorfulIcons: true, tagStyle: 'cloud', useMarkdown: true,
  // Which Settings pages the interface lists: 'classic' (every page) or 'teams' (the customer-facing set).
  interfaceMode: 'classic',
  hideEmptyFields: false, useGroupIconForEntries: false, largeListIcons: false,
});
const themes = ['pd', 'pl', 'dark', 'light', 'sd', 'sl', 'fb', 'bl', 'db', 'lb', 'te', 'lt', 'dc', 'hc', 'sys'];
export function graphicalPatch(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid graphical settings.');
  const out = {};
  for (const [key, v] of Object.entries(value)) {
    if (!Object.hasOwn(GRAPHICAL_DEFAULTS, key)) throw new Error('Unknown graphical setting.');
    const d = GRAPHICAL_DEFAULTS[key];
    let valid;
    if (key === 'theme') valid = v === null || themes.includes(v);
    else if (key === 'locale') valid = v === null || ['en-US', 'de-DE', 'fr-FR'].includes(v);
    else if (key === 'tagStyle') valid = ['cloud', 'dot'].includes(v);
    else if (key === 'interfaceMode') valid = ['classic', 'teams'].includes(v);
    else if (key === 'fontSize') valid = [0, 1, 2].includes(v);
    else if (d === null) valid = v === null || (Number.isFinite(v) && v >= 0 && v <= 10000);
    else if (typeof d === 'boolean') valid = typeof v === 'boolean';
    else valid = Number.isFinite(v) && v >= (key === 'autoSaveInterval' ? -1 : 0) && v <= 86400;
    if (!valid) throw new Error('Invalid graphical setting value.');
    out[key] = v;
  }
  return out;
}
