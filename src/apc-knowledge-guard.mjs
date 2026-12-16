// KNOWLEDGE32: session admission is cached; only a writer rechecks it. A failed recheck closes this session permanently.
export function createKnowledgeGuard(recheck, validate = () => {}) {
  let refusal = null;
  const pending = new WeakMap();
  const read = () => { if (refusal !== null) throw refusal; };
  const guard = leaf => {
    validate(leaf);
    read();
    try { return recheck(leaf); }
    catch (error) {
      refusal = Object.assign(new Error('knowledge store closed'), { code: 'EACCES', knowledgeReason: error?.knowledgeReason ?? 'unreadable' });
      throw refusal;
    }
  };
  guard.read = read;
  guard.notice = reply => refusal === null ? reply : { ...reply, knowledge: { state: 'closed', reason: refusal.knowledgeReason } };
  guard.defer = (context, write) => {
    read();
    if (!context || typeof context !== 'object') return; // no delivery witness, no write
    const writes = pending.get(context) ?? [];
    writes.push(write);
    pending.set(context, writes);
  };
  guard.delivered = (context, delivered) => {
    const writes = pending.get(context);
    pending.delete(context);
    if (!delivered || !writes) return;
    setImmediate(() => { for (const write of writes) { try { read(); write(); } catch { /* the guard retains its closed reason */ } } });
  };
  return guard;
}
