// Compose existing name/ancestry safety without changing the shared classifier.
export function budgetedTaskLinksDisplay(contract) {
  let source = contract.toString();
  const edits = [
    ['function framesetDisplayContract(secret)', 'function framesetDisplayContract(secret, spend, inspect, incomplete)'],
    ['      if (secret.explicit(at)', '      spend();\n      if (secret.explicit(at)'],
    ['    return !!at;', '    if (at) incomplete();\n    return false;'],
    ['      if (seen.has(at)) continue;', '      spend();\n      if (seen.has(at)) continue;'],
    ["      if (++visits > 6_000) return '[masked]';", '      if (++visits > 6_000) incomplete();'],
    ['      const root = at.getRootNode?.() ?? at.ownerDocument;', "      if (!inspect(at)) return '[masked]';\n      const root = at.getRootNode?.() ?? at.ownerDocument;"],
    ['        if (source) pending.push(source);', '        spend();\n        if (!source) incomplete();\n        pending.push(source);'],
    ['      for (const label of at.labels ?? []) pending.push(label);', '      for (const label of at.labels ?? []) { spend(); pending.push(label); }'],
    ['      for (const child of children) if (child.nodeType === 1) pending.push(child);', '      for (const child of children) { spend(); if (child.nodeType === 1) pending.push(child); }'],
  ];
  for (const [before, after] of edits) {
    if (source.split(before).length !== 2) throw new Error('task links display hook unavailable');
    source = source.replace(before, after);
  }
  return source;
}

// Both composed readers call this exact function; no replica in the tests.
export function taskLinksPrivacyInDocument(nodes, secret, displayContract, allowance, kind, imageMap = null) {
  const version = 'task-links-privacy.v3';
  const started = Date.now();
  const limits = allowance ?? {};
  const bound = { visits: limits.visits, chars: limits.chars,
    until: Math.min(limits.until ?? Infinity, started + limits.milliseconds) };
  let count = 0, dropped = 0, incompleteName = false;
  const unknown = {};
  const incomplete = () => { incompleteName = true; throw unknown; };
  const spend = (visits = 1, chars = 0) => {
    if (bound.exhausted || !(bound.visits >= visits) || !(bound.chars >= chars) || !(Date.now() < bound.until)) {
      bound.exhausted = true; throw unknown;
    }
    bound.visits -= visits; bound.chars -= chars;
  };
  const safeText = (node, value) => {
    spend(1, value.length);
    const redacted = secret.redact(node, { text: value, context: true, bound });
    spend(0);
    const folded = value.normalize('NFKC');
    // The advice-only credentialShaped/text detector is intentionally unused.
    return redacted === value && secret.redactLabelled(folded) === folded;
  };
  const inspect = node => {
    if (!node?.ownerDocument || !node.getRootNode) incomplete();
    for (const key of ['aria-labelledby', 'aria-label', 'title', 'alt', 'name', 'placeholder', 'aria-placeholder', 'data-placeholder']) {
      if (!safeText(node, node.getAttribute?.(key) ?? '')) return false;
    }
    return safeText(node, `${node.textContent ?? ''}`);
  };
  const display = displayContract(secret, spend, inspect, incomplete);
  const finish = (rows, complete) => {
    const usage = { count, dropped, visits: limits.visits - bound.visits,
      chars: limits.chars - bound.chars, milliseconds: Date.now() - started, bytes: 0 };
    const envelope = { version, kind, complete, rows, usage };
    // Fixed point accounts for every field, including the accounting envelope.
    const workChars = usage.chars;
    let encoded = false;
    for (let n = 0; n < 8; n++) {
      const json = JSON.stringify(envelope);
      let bytes = 0;
      for (const char of json) { const cp = char.codePointAt(0); bytes += cp <= 127 ? 1 : cp <= 2047 ? 2 : cp <= 65535 ? 3 : 4; }
      const elapsed = Date.now() - started;
      if (usage.bytes === bytes && usage.chars === workChars + json.length
        && String(usage.milliseconds).length === String(elapsed).length) {
        usage.milliseconds = elapsed; encoded = true; break;
      }
      usage.bytes = bytes; usage.chars = workChars + json.length; usage.milliseconds = elapsed;
    }
    if (!encoded || usage.bytes > limits.bytes || usage.chars > limits.chars || usage.milliseconds >= limits.milliseconds
      || Date.now() >= bound.until || bound.exhausted) {
      envelope.complete = false; envelope.rows = null;
      // Overflow remains visible to host settlement; never pretend less work.
    }
    return envelope;
  };
  try {
    spend(0);
    if (!Array.isArray(nodes) || nodes.length > limits.count) throw unknown;
    const rows = [];
    for (const [index, candidate] of nodes.entries()) {
      spend(); count++;
      const element = kind === 'owners' ? candidate : candidate.element;
      incompleteName = false;
      let safe = !!element, complete = true;
      try {
        if (kind === 'owners') {
          const value = element.getAttribute('title') || element.getAttribute('aria-label') || element.getAttribute('name') || '';
          safe = display.name(element, value) === value;
          if (safe) for (const key of ['src', 'name', 'id', 'title', 'aria-label']) {
            if (!safeText(element, element.getAttribute(key) ?? '')) { safe = false; break; }
          }
        } else {
          const image = element?.tagName === 'AREA' ? imageMap?.imageOf(element) : null;
          const { element: ignored, rank, pageOrder, listed, ...row } = candidate;
          safe &&= element.tagName !== 'AREA' || !!image;
          safe &&= !row.unworded && !row.nameFrom;
          if (safe) for (const node of image ? [element, image] : [element]) {
            if (display.name(node, row.phrase) !== row.phrase || !safeText(node, `${element.href ?? ''}`)) { safe = false; break; }
            for (const value of Object.values(row)) if (typeof value === 'string' && !safeText(node, value)) { safe = false; break; }
            if (!safe) break;
          }
          if (safe) rows.push(row);
        }
      } catch (error) {
        if (bound.exhausted || error !== unknown) throw error;
        safe = false; complete = !incompleteName;
      }
      if (kind === 'owners') rows.push({ index, state: complete ? safe ? 'public' : 'blocked' : 'unknown', complete });
      if (!safe) dropped++;
      spend(0);
    }
    return finish(rows, true);
  } catch { return finish(null, false); }
}

export function composeTaskLinksOwnerReader(reader, secretSource, displayContract) {
  const marker = '  if (handles) return { facts: JSON.stringify(facts), elements };\n  return facts;';
  const source = reader.toString();
  if (source.split(marker).length !== 2) throw new Error('owner reader hook unavailable');
  const block = `  const privacy = (${taskLinksPrivacyInDocument})(elements, (${secretSource})(), ${budgetedTaskLinksDisplay(displayContract)}, arguments[0]?.privacyBudget, 'owners');
  if (handles) return { facts: JSON.stringify(facts), elements, privacy: JSON.stringify(privacy) };
  return { facts, privacy };`;
  return new Function('return (' + source.replace(marker, () => block) + ')')();
}
export function composeTaskLinksFallbackReader(reader, secretSource, displayContract) {
  return new Function(`return function ownerWithPrivacy(node, options) {
    const facts = (${reader})(node);
    const privacy = (${taskLinksPrivacyInDocument})([node], (${secretSource})(), ${budgetedTaskLinksDisplay(displayContract)}, options?.privacyBudget, 'owners');
    return { facts, privacy };
  }`)();
}
export function composeTaskLinksFactsReader(reader, displayContract) {
  const marker = '  return withElements ? { facts, fieldElements, activationElements, linkElements, stepElements, imageElements, openerElements, openerItemElements } : facts;';
  const source = reader.toString();
  if (source.split(marker).length !== 2) return reader;
  return new Function('return (' + source.replace(marker, () => `
  if (options?.exportTaskLinks === true && !withElements
    && ((priorityScope && compactLinks) || (options?.navigationRankFull === true
      && options?.query === undefined && options?.refine !== true && options?.integrity !== true
      && (options?.full === undefined || options?.full === true)
      && (options?.linkLimit === undefined || Number.isSafeInteger(options?.linkLimit))
      && !(options?.controlLimit > 1)))) {
    facts._taskLinks36 = (${taskLinksPrivacyInDocument})(options?.navigationRankFull === true ? kept : eligibleLinks, secret, ${budgetedTaskLinksDisplay(displayContract)}, options.privacyBudget, 'candidates', imageMap);
  }
` + marker) + ')')();
}
