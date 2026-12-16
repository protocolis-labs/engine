// TIGHTEN20 A. The person's sign-in preference (engine.signIn.person), applied wherever a reply offers both
// routes: the preferred route leads and says it is the person's default; the other stays callable, marked
// "only if the person asks". "agent" — the default, and an absent setting — prefers the broker route (APC
// fills from the vault, the person gives codes in chat); "window" prefers the person at a window.
// Presentation only: neither route is disabled or invoked here, and a reply is never marked twice.
const DEFAULT = "person's default: ", ASKED = 'only if the person asks: ';
const marked = value => typeof value === 'string' && (value.startsWith(DEFAULT) || value.startsWith(ASKED));

export function preferSignInWindow(reply, person = 'agent') {
  if (!reply || typeof reply !== 'object') return reply;
  const atWindow = person === 'window';
  const routes = hints => {
    if (!hints || typeof hints !== 'object' || typeof hints.person !== 'string' || typeof hints.broker !== 'string') return hints;
    if (marked(hints.person) || marked(hints.broker)) return hints;
    const { person: window, broker, ...rest } = hints;
    // 0.10.14 item 11: a passkey step's saved-password route (offered only under `agent`) leads; the window is second.
    if (!atWindow && typeof rest.password === 'string' && !marked(rest.password)) {
      const { password, ...others } = rest;
      return { password: DEFAULT + password, person: ASKED + window, broker, ...others };
    }
    return atWindow ? { person: DEFAULT + window, broker: ASKED + broker, ...rest }
      : { broker: DEFAULT + broker, person: ASKED + window, ...rest };
  };
  if (reply.handoff && typeof reply.handoff === 'object') reply.handoff = routes(reply.handoff);
  // A local-handoff refusal names the window's availability and the broker route beside it.
  if (reply.handoff === 'unavailable' && typeof reply.broker === 'string' && typeof reply.why === 'string'
    && !marked(reply.broker) && !marked(reply.why)) {
    if (atWindow) { reply.why = DEFAULT + reply.why; reply.broker = ASKED + reply.broker; }
    else reply.broker = DEFAULT + reply.broker;
  }
  if (reply.view && typeof reply.view === 'object') preferSignInWindow(reply.view, person);
  return reply;
}
