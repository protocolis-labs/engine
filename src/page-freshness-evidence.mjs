// Self-contained for serialization into the existing trusted isolated producer.
export function freshnessEvidenceInDocument(op, args) {
  try {
    const key = Symbol.for('apc.pageFreshness.reader.v1');
    const descriptor = Object.getOwnPropertyDescriptor(globalThis, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.writable || descriptor.configurable) return null;
    const state = descriptor.value;
    if (!state || typeof state.document !== 'string' || !/^[0-9a-f-]{36}$/u.test(state.document) ||
        !(state.controls instanceof WeakMap) || !Number.isSafeInteger(state.next) || state.next < 0) return null;
    const id = node => {
      let value = state.controls.get(node);
      if (value === undefined) { if (!Number.isSafeInteger(state.next + 1)) return null; value = ++state.next; state.controls.set(node, value); }
      return Number.isSafeInteger(value) && value > 0 ? String(value) : null;
    };
    const connected = node => node && node.isConnected === true && node.ownerDocument === document;
    // The same DOM identity can change purpose or gain payment siblings after
    // the earlier fill. Revalidate its bounded native ownership in this same
    // candidate/post-act evaluation; old structural facts cannot promote it.
    const eligible = held => {
      const prompt=held?.prompt,form=held?.form;
      if (!connected(prompt) || !connected(form) || prompt.form !== form || form.tagName !== 'FORM'
        || prompt.tagName !== 'INPUT' || !['text','tel','number'].includes(prompt.type)
        || prompt.disabled === true || prompt.matches(':disabled') || prompt.readOnly === true
        || prompt.getAttribute('aria-disabled') === 'true'
        || !`${prompt.getAttribute('autocomplete') ?? ''}`.toLowerCase().split(/\s+/u).includes('one-time-code')
        || typeof prompt.checkVisibility === 'function' && !prompt.checkVisibility({visibilityProperty:true,contentVisibilityAuto:true})) return false;
      const controls=form.elements,count=controls?.length;
      if (!Number.isSafeInteger(count) || count<1 || count>400 || typeof controls.item !== 'function') return false;
      let codes=0,found=false;
      for(let at=0;at<count;at++) {
        const control=controls.item(at);
        if (!control || control.form !== form || typeof control.matches !== 'function' || typeof control.getAttribute !== 'function') return false;
        if(control===prompt)found=true;
        if(control.type==='password')return false;
        // A newly added un-tokened code field is ambiguous to the full
        // gather. Do not duplicate its text classifier here: this narrower
        // producer supports one entry control plus buttons/hidden bookkeeping.
        // Any additional entry (even ordinary text) stays unknown, without
        // reading labels, names or values or doing another page evaluation.
        if(control!==prompt && control.tagName!=='BUTTON' && control.tagName!=='FIELDSET'
          && !(control.tagName==='INPUT' && ['hidden','submit','button','reset','image'].includes(control.type)))return false;
        if(control.matches('[autocomplete^="cc-" i], [autocomplete*=" cc-" i], input[name*="card" i], input[id*="card" i], input[name*="cvv" i], input[name*="cvc" i]')) return false;
        if(`${control.getAttribute('autocomplete') ?? ''}`.toLowerCase().split(/\s+/u).includes('one-time-code'))codes++;
      }
      return found && codes===1;
    };
    // How much status text the last sample found: a number only, never text.
    let shownStatusSize = 0;
    const sample = held => {
      if (!connected(held.prompt) || !connected(held.form) || held.prompt.form !== held.form) return null;
      const nodes = new Set();
      const scoped = held.form.querySelectorAll('[role="alert"], [role="status"], [aria-live]');
      if (!scoped || scoped.length > 16) return null;
      for (const node of scoped) nodes.add(node);
      for (const attr of ['aria-errormessage', 'aria-describedby']) {
        const ids = held.prompt.getAttribute(attr);
        if (ids !== null) {
          if (typeof ids !== 'string' || ids.length > 512) return null;
          for (const token of ids.trim().split(/\s+/u).filter(Boolean)) {
            const node = document.getElementById(token); if (!node) return null;
            nodes.add(node); if (nodes.size > 16) return null;
          }
        }
      }
      const found = {wrongValue:false, explicitExpiry:false, genericRejection:false, success:false};
      let size = 0;
      for (const node of nodes) {
        if (!connected(node) || node.hidden === true || node.getAttribute('aria-hidden') === 'true') return null;
        const text = node.innerText;
        if (typeof text !== 'string' || (size += text.length) > 2048) return null;
        if (!text.trim()) continue;
        if (typeof node.checkVisibility === 'function' && !node.checkVisibility({visibilityProperty:true,contentVisibilityAuto:true})) return null;
        const style = getComputedStyle(node);
        if (!style || style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse') return null;
        const normalized = text.toLowerCase().replace(/\s+/gu, ' ').trim();
        if (/\b(?:not|never)\b/u.test(normalized)) return null;
        if (/^(?:(?:incorrect|invalid|wrong) (?:verification |one[- ]time )?code|(?:(?:the|your|this) )?(?:verification |one[- ]time )?code (?:is |was )?(?:incorrect|invalid|wrong))[.!]?$/u.test(normalized)) found.wrongValue = true;
        if (/^(?:(?:(?:the|your|this) )?(?:verification |one[- ]time )?(?:code|step) (?:has |is |was )?expired|expired (?:verification |one[- ]time )?(?:code|step))[.!]?$/u.test(normalized)) found.explicitExpiry = true;
        // A rejection that gives no reason. The second form is the statement a real sign-in page gave for a code
        // submitted on a 17 minute old prompt (13 Nov 2026): whole statements only, nothing that names a cause.
        if (/^(?:bad request(?:[.!] unable to process (?:the |your |this )?request)?|unable to (?:verify|process (?:the |your |this )?request)(?:[.!] please contact support)?)[.!]?$/u.test(normalized)) found.genericRejection = true;
        if (/^(?:the )?verification (?:was |is )?(?:accepted|successful)[.!]?$/u.test(normalized)) found.success = true;
      }
      if (Object.values(found).filter(Boolean).length > 1) return null;
      shownStatusSize = size;
      return found;
    };
    if (op === 'clear') { state.prompt = null; return true; }
    if (op === 'retain') {
      const prompt = args?.prompt, observation = args?.observation, facts = observation?.facts;
      if (!connected(prompt) || prompt.tagName !== 'INPUT' || !connected(prompt.form) || prompt.form.tagName !== 'FORM' ||
          observation?.document !== state.document || (!Number.isSafeInteger(state.controls.get(prompt)) || String(state.controls.get(prompt)) !== observation.control) ||
          !Number.isSafeInteger(observation.fieldIndex) || observation.fieldIndex < 0 || observation.fieldIndex > 399 ||
          facts?.complete !== true || facts.ambiguous !== false || facts.cardContext !== false ||
          facts.codeFieldCount !== 1 || facts.passwordFieldCount !== 0 || facts.signInForm !== false) return null;
      const clean = {document:state.document, control:observation.control, fieldIndex:observation.fieldIndex,
        facts:{complete:true, ambiguous:false, codeFieldCount:1, passwordFieldCount:0, signInForm:facts.signInForm, cardContext:false}};
      if (!state.freshnessSubmitListener) {
        const listener = event => {
          try {
            const held = state.prompt;
            if (!held || event.isTrusted !== true || event.target !== held.form) return;
            if (!Number.isSafeInteger(state.freshnessSubmitCount + 1)) { state.freshnessSubmitCount = NaN; return; }
            state.freshnessSubmitCount++;
            state.freshnessLastSubmitter = event.submitter;
          } catch {}
        };
        state.freshnessSubmitCount = 0;
        document.addEventListener('submit', listener, true);
        state.freshnessSubmitListener = listener;
      }
      if (!id(prompt.form)) return null;
      state.prompt = {control:observation.control, prompt, form:prompt.form, observation:clean};
      return true;
    }
    const held = state.prompt;
    if (!held || !connected(held.prompt) || !connected(held.form) || held.prompt.form !== held.form ||
        id(held.prompt) !== held.control || !Number.isSafeInteger(state.freshnessSubmitCount) || !eligible(held)) return null;
    if (op === 'submitter') {
      const submitter = args;
      if (!connected(submitter) || submitter.form !== held.form || submitter.disabled === true ||
          !((submitter.tagName === 'BUTTON' && (submitter.type === 'submit' || submitter.type === '')) ||
            (submitter.tagName === 'INPUT' && submitter.type === 'submit'))) return null;
      const before = sample(held), form = id(held.form), submitterId = id(submitter);
      if (!before || !form || !submitterId) return null;
      const submission = {document:state.document, control:held.control, form, submitter:submitterId, count:state.freshnessSubmitCount, before, seen:shownStatusSize};
      return {observation:{...held.observation, facts:{...held.observation.facts}}, submission:{...submission, before:{...before}}};
    }
    // Has the page answered the one submission this proof was taken before? Read-only: it consumes nothing and
    // returns one closed word. 'waiting' is the only answer that justifies looking again.
    //   not_submitted  the act did not submit this form (no trusted submit event since the proof)
    //   waiting        submitted; the bound status regions say nothing new yet
    //   answered       submitted; exactly one outcome statement was added (the outcome read will classify it)
    //   changed        submitted; the status regions changed in a way this reader does not classify
    //   unknown        anything else (another submission, a consumed one, an unreadable or ambiguous status)
    // `answer` is the same question asked by the act that waits: on "answered" it returns the outcome itself and consumes
    // the submission in this one read, so the first sight of the answer is the one reported (a statement that shows and
    // goes, or changes again, cannot fall between a look and a later read).
    if (op === 'state' || op === 'answer') {
      const names = ['wrongValue','explicitExpiry','genericRejection','success'];
      const word = (() => {
        if (!args || args.document !== state.document || args.control !== held.control || args.form !== id(held.form)
            || !Number.isSafeInteger(args.count) || args.count < 0 || !Number.isSafeInteger(args.seen) || args.seen < 0 || !args.before
            || names.some(k => typeof args.before[k] !== 'boolean')) return ['unknown', null];
        if (state.freshnessSubmitCount === args.count) return ['not_submitted', null];
        if (state.freshnessSubmitCount !== args.count + 1 || state.freshnessConsumedCount === state.freshnessSubmitCount
            || !connected(state.freshnessLastSubmitter) || state.freshnessLastSubmitter.form !== held.form
            || args.submitter !== id(state.freshnessLastSubmitter)) return ['unknown', null];
        const now = sample(held); if (!now) return ['unknown', null];
        const added = names.filter(name => now[name] && !args.before[name]);
        if (added.length === 1) return ['answered', added[0]];
        if (added.length > 1) return ['unknown', null];
        return [shownStatusSize !== args.seen ? 'changed' : 'waiting', null];
      })();
      if (op === 'state') return word[0];
      if (word[0] !== 'answered') return {state: word[0]};
      state.freshnessConsumedCount = state.freshnessSubmitCount;
      return {state: 'answered', outcome: {correlated:true, ...Object.fromEntries(names.map(name => [name, name === word[1]]))}};
    }
    if (op === 'outcome') {
      if (!args || args.document !== state.document || args.control !== held.control || args.form !== id(held.form)
          || !Number.isSafeInteger(args.count) || args.count < 0 || state.freshnessSubmitCount !== args.count + 1
          || state.freshnessConsumedCount === state.freshnessSubmitCount
          || !connected(state.freshnessLastSubmitter) || state.freshnessLastSubmitter.form !== held.form
          || args.submitter !== id(state.freshnessLastSubmitter) || !args.before
          || ['wrongValue','explicitExpiry','genericRejection','success'].some(k => typeof args.before[k] !== 'boolean')) return null;
      const after = sample(held); if (!after) return null;
      const names = ['wrongValue', 'explicitExpiry', 'genericRejection', 'success'];
      const added = names.filter(name => after[name] && !args.before[name]);
      if (added.length !== 1) return null;
      state.freshnessConsumedCount = state.freshnessSubmitCount;
      return {correlated:true, ...Object.fromEntries(names.map(name => [name, name === added[0]]))};
    }
    return null;
  } catch { return null; }
}
