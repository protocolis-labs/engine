// Synchronous head script: choose the same palette as the UI before the first paint.
(() => {
  const pairs = [['pd', 'pl'], ['dark', 'light'], ['sd', 'sl'], ['fb', 'bl'], ['db', 'lb'], ['te', 'lt'], ['dc', 'hc']];
  const media = matchMedia('(prefers-color-scheme: dark)');
  const apply = () => {
    const preference = window.__PROTOCOLIS_APPEARANCE;
    const pair = pairs.find(pair => pair.includes(preference?.theme));
    const valid = pair && typeof preference.autoSwitchTheme === 'boolean';
    const id = valid ? (preference.autoSwitchTheme ? pair[media.matches ? 0 : 1] : preference.theme) : 'pd';
    const root = document.documentElement;
    for (const id of pairs.flat()) root.classList.remove('th-' + id);
    root.classList.add('th-' + id);
    root.dataset.theme = id;
  };
  window.__protocolisApplyAppearance = apply;
  apply();
  media.addEventListener('change', apply);
})();
