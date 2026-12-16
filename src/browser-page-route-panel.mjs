// Only the state of the named directions panel leaves this read.
export function routePanelInDocument() {
  const visible = element => !!element && !element.closest('[hidden], [aria-hidden="true"]')
    && element.checkVisibility({ visibilityProperty: true, opacityProperty: true })
    && [...element.getClientRects()].some(r => r.width > 0 && r.height > 0 && r.bottom > 0 &&
      r.right > 0 && r.left < innerWidth && r.y < innerHeight);
  const nameOf = element => element.getAttribute('aria-label')
    || (element.getAttribute('aria-labelledby') ?? '').split(/\s+/u)
      .map(id => document.getElementById(id)?.innerText ?? '').join(' ').trim()
    || element.querySelector(':scope > h1,:scope > h2,:scope > h3,:scope > [role="heading"]')?.innerText || '';
  const panelName = /^(?:directions|itinerar(?:y|ies)|(?:(?:trip|route|journey|transit|directions) (?:results|options|details|routes)))$/iu;
  const panels = [...document.querySelectorAll('main,section,article,[role="region"],[role="feed"],[role="tabpanel"],[aria-busy][aria-label]')];
  if (panels.length > 256) return null;
  const results = panels.filter(el => visible(el) && panelName.test(nameOf(el).trim()));
  if (results.length !== 1) return null;
  const panel = results[0];
  if ([...panel.querySelectorAll('li,[role="listitem"],article,[role="article"],a[href]')].some(el => visible(el) && el.innerText.trim())) return null;
  // Some layouts leave the old status panel visible beside a new itinerary.
  const entries = document.querySelectorAll('li,[role="listitem"],article,[role="article"],p,[role="row"],a[href]');
  if (entries.length > 800) return null;
  for (const el of entries) {
    if (panel.contains(el) || !visible(el)) continue;
    const words = el.innerText.trim();
    if (/\b(?:via|turn (?:left|right)|head (?:north|south|east|west)|take .+ to|walk .+ to)\b/iu.test(words)
      || /\b\d+(?:[.,]\d+)?\s*(?:mi(?:les?)?|km|meters?|metres?)\b/iu.test(words)
        && /\b\d+\s*(?:min(?:utes?)?|h(?:ours?)?)\b/iu.test(words)) return null;
  }
  const text = panel.innerText.trim();
  const failed = /^(?:(?:route (?:options|details)|directions|routes|itineraries) (?:could not (?:be )?load(?:ed)?|failed to load|did not load)|(?:unable|failed) to load (?:route (?:options|details)|routes|directions|itineraries))[.!]?$/iu;
  const pending = /^(?:loading|searching for|finding) (?:route (?:options|details)|routes|directions|itineraries)[. …]*$/iu;
  const lines = text.split(/\n+/u).map(part => part.trim()).filter(part => part && !panelName.test(part));
  if (lines.length && lines.every(line => failed.test(line))) return 'failed';
  if (lines.length) return lines.every(line => pending.test(line)) ? 'pending' : null;
  return panel.getAttribute('aria-busy') === 'true' ? 'pending' : null;
}
