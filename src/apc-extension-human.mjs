import { humanOrigin, validateHumanRequest } from './apc-extension-human-matching.mjs';
import { validateAuthoringRequest } from './apc-extension-human-authoring.mjs';
export * from './apc-extension-human-matching.mjs';
export { authoringAction, validateAuthoringRequest } from './apc-extension-human-authoring.mjs';

// This interface is exclusively for the extension native host. payloadB64 is
// private native transport, never an agent-facing receipt or audit field.
export class HumanAutofillService {
    #openVault; #tail = Promise.resolve(); #closed = false; #pending = 0;
    constructor({openVault}) {
        if (typeof openVault !== 'function') throw new TypeError('openVault required');
        this.#openVault = openVault;
    }
    shutdown() { this.#closed = true; return this.#tail; }
    handle(request) {
        if (this.#closed) return Promise.resolve({ok:false, error:'vault_unavailable', credentialValueExposed:false, systemClipboardUsed:false});
        if (this.#pending >= 4) return Promise.resolve({ok:false, error:'capacity_exceeded', credentialValueExposed:false, systemClipboardUsed:false});
        this.#pending++;
        const work = this.#tail.then(() => this.#handle(request)).finally(() => { this.#pending--; });
        this.#tail = work.catch(() => {});
        return work;
    }
    async #handle(request) {
        const safe = value => ({credentialValueExposed:false, systemClipboardUsed:false, ...value});
        const errors = new Set(['invalid_argument','site_not_associated','revision_conflict','credential_unavailable','not_found','existing_entry_conflict','idempotency_conflict','replay_stale','authoring_failed','save_result_unknown','vault_unavailable','broker_site_locked']);
        try {
            if (this.#closed) throw Error('vault_unavailable');
            if (!request || typeof request !== 'object' || Array.isArray(request) || !['matches','fill','authoring'].includes(request.action)) throw Error('invalid_argument');
            const origin = humanOrigin(request.origin);
            let op;
            if (request.action === 'authoring') {
                if (request.request !== undefined) {
                    if (Object.keys(request).some(k => !['action','origin','request'].includes(k)) || !request.request || typeof request.request !== 'object' || Array.isArray(request.request)) throw Error('invalid_argument');
                    op = {...request.request, origin};
                } else op = Object.fromEntries(Object.entries(request).filter(([k]) => k !== 'action'));
                validateAuthoringRequest(op);
            } else if (request.action === 'matches') {
                if (Object.keys(request).some(k => !['action','origin','query'].includes(k))) throw Error('invalid_argument');
                op = {action:'human-login-matches', origin, query:request.query};
                validateHumanRequest(op);
            } else {
                if (Object.keys(request).some(k => !['action','origin','ref','revision','mode','allowTitleMatch'].includes(k))) throw Error('invalid_argument');
                op = {action:'human-login-fill', origin, ref:request.ref, expectedRevision:request.revision, mode:request.mode, allowTitleMatch:request.allowTitleMatch};
                validateHumanRequest(op);
            }
            const vault = await this.#openVault();
            if (!vault || typeof vault.humanExtensionAction !== 'function') throw Error('vault_unavailable');
            const result = await vault.humanExtensionAction(op);
            if (this.#closed) throw Error(op.operation?.startsWith('save-') ? 'save_result_unknown' : 'vault_unavailable');
            if (request.action === 'matches') return safe(result);
            const bytes = Buffer.from(JSON.stringify(result), 'utf8');
            try {
                if (bytes.length > 65536) throw Error('authoring_failed');
                return safe({ok:true, payloadB64:bytes.toString('base64')});
            } finally { bytes.fill(0); }
        } catch (e) {
            const code = e?.code === 'broker_site_locked' ? e.code : e?.message;
            return safe({ok:false, error:errors.has(code) ? code : 'vault_unavailable'});
        }
    }
}
