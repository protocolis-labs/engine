// FC-0092: client.mjs stdin parsing, before expandThen; no caller text in errors.
export function parseCommandText(text) {
  const trimmed = text.trim();
  const commands = [];
  if (trimmed) {
    let parsed;
    try { parsed = JSON.parse(trimmed); }
    catch {
      for (const line of trimmed.split('\n').map(row => row.trim()).filter(Boolean)) {
        try { commands.push(JSON.parse(line)); }
        catch { return { refused: 'not_json' }; }
      }
    }
    if (parsed !== undefined) {
      if (Array.isArray(parsed)) commands.push(...parsed);
      else commands.push(parsed);
    }
  }
  if (!commands.length || commands.some(row => row === null || typeof row !== 'object' || Array.isArray(row))) {
    return { refused: 'not_object' };
  }
  return { commands };
}
