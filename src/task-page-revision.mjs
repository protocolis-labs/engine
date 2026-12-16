// Finish may scroll a history-synchronized result page. Such a history event
// is harmless only within the same document and with every non-paging part
// of the passive revision unchanged. Verify retains its strict revision.
export function sameTaskFinishRevision(left, right) {
  if (left === null || left === undefined || right === null || right === undefined) return false;
  if (left === right) return true;
  try {
    const canonical = revision => {
      const parsed = JSON.parse(revision);
      if (!Array.isArray(parsed) || parsed.length !== 3) return null;
      const [epoch, page, secrets] = parsed;
      if (!page || page.navigationPending || page.documentGeneration === null || page.documentGeneration === undefined) return null;
      const url = new URL(page.url);
      for (const name of [...url.searchParams.keys()]) {
        if (/^(?:page|scroll|scroll[_-]?[xy])$/iu.test(name)) url.searchParams.delete(name);
      }
      url.searchParams.sort();
      const { navigationEpoch, ...stable } = page;
      return JSON.stringify([epoch, { ...stable, url: url.href }, secrets]);
    };
    const a = canonical(left), b = canonical(right);
    return a !== null && b !== null && a === b;
  } catch { return false; }
}
