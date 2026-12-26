// Synchronous head script: choose the same palette as the UI before the first paint.
(() => {
  const pairs = [['pd', 'pl'], ['dark', 'light'], ['sd', 'sl'], ['fb', 'bl'], ['db', 'lb'], ['te', 'lt'], ['dc', 'hc']];
  const media = matchMedia('(prefers-color-scheme: dark)');
  const apply = () => {
    const preference = window.__PROTOCOLIS_APPEARANCE;
    const system = preference?.theme === 'sys';
    const look = system ? window.__PROTOCOLIS_SYSTEM_LOOK : null;
    const pair = system ? pairs[0] : pairs.find(pair => pair.includes(preference?.theme));
    const valid = pair && typeof preference.autoSwitchTheme === 'boolean';
    const id = valid ? (system || preference.autoSwitchTheme ? pair[(look?.dark ?? media.matches) ? 0 : 1] : preference.theme) : 'pd';
    const root = document.documentElement;
    for (const id of pairs.flat()) root.classList.remove('th-' + id);
    root.classList.add('th-' + id);
    root.dataset.theme = id;
    const colors = { '--background-color': look?.background, '--text-color': look?.text, '--action-color': look?.accent,
      '--action-text-color': look?.accentInk, '--secondary-background-color': look?.sidebar };
    for (const [name, value] of Object.entries(colors)) {
      if (/^#[\da-f]{6}$/i.test(value)) root.style.setProperty(name, value);
      else root.style.removeProperty(name);
    }
  };
  window.__protocolisApplyAppearance = apply;
  apply();
  media.addEventListener('change', apply);
})();
