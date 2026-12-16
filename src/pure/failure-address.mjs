// Portable address projection: callers parse addresses and the public suffix.
// This table is deliberately explicit. The coverage test fails on new parameters.
export const NEEDLE_SOURCES = {
  "settings": {
    "set": "value",
    "site": "value",
    "idle": "control",
    "closeAfter": "control",
    "remove": "control",
    "forgetAccount": "control"
  },
  "session": {
    "closeIn": "control",
    "closeAt": "control",
    "idle": "control"
  },
  "taskContract": {
    "contract": "value",
    "claims": "value"
  },
  "hello": {
    "replayCapable": "control"
  },
  "ping": {},
  "sessions": {},
  "status": {},
  "close": {},
  "closePopup": {
    "popup": "control"
  },
  "taskReport": {},
  "recipe": {
    "id": "control",
    "requestId": "control",
    "slots": "value",
    "from": "value",
    "lookFirst": "control",
    "run": "control",
    "complete": "control",
    "allow": "control"
  },
  "replay": {
    "id": "control",
    "slots": "value",
    "from": "value",
    "lookFirst": "control",
    "allow": "control"
  },
  "claim": {
    "agent": "value",
    "ttlMs": "control"
  },
  "release": {},
  "firefoxRead": {
    "url": "value",
    "timeoutMs": "control"
  },
  "profile": {
    "origin": "value"
  },
  "challengeTools": {},
  "challengeResolve": {
    "gateBudgetMs": "control"
  },
  "brokerAttach": {
    "path": "value",
    "keyFile": "value",
    "passphrase": "value",
    "create": "control"
  },
  "brokerUnlock": {
    "passphrase": "value",
    "create": "control"
  },
  "clearCookies": {
    "domainContains": "value"
  },
  "brokerSignup": {
    "url": "value",
    "entryId": "control",
    "title": "value",
    "identity": "value",
    "length": "control",
    "classes": "control",
    "folder": "value"
  },
  "brokerCompleteSignup": {
    "entryId": "control",
    "fields": "value"
  },
  "brokerRemoveEntry": {
    "entryId": "control"
  },
  "brokerPersonalRef": {
    "entryId": "control",
    "field": "control",
    "origin": "value"
  },
  "brokerPersonalFill": {
    "origin": "value",
    "records": "value",
    "documents": "control",
    "frames": "value",
    "within": "target",
    "identityId": "control",
    "transferSession": "control"
  },
  "brokerTransferOpen": {},
  "brokerTransferClose": {
    "transferSession": "control"
  },
  "brokerTransferRelease": {
    "transferSession": "control",
    "transferId": "control",
    "slot": "control"
  },
  "brokerPrivateDiscover": {
    "transferSession": "control",
    "source": "value",
    "identityId": "control"
  },
  "brokerPrivateCopy": {
    "transferSession": "control",
    "source": "value",
    "destinationOrigin": "value",
    "mode": "control",
    "identityId": "control"
  },
  "brokerPrivatePaste": {
    "transferSession": "control",
    "slot": "control",
    "target": "target",
    "identityId": "control"
  },
  "brokerPrivateFill": {
    "transferSession": "control",
    "entryId": "control",
    "field": "control",
    "target": "target",
    "identityId": "control"
  },
  "brokerPrivateStore": {
    "transferSession": "control",
    "slot": "control",
    "entryId": "control",
    "field": "control",
    "replace": "control",
    "expectedModifiedAt": "control"
  },
  "brokerTransferComplete": {
    "transferSession": "control",
    "transferId": "control",
    "cancel": "control",
    "pin": "value",
    "approved": "control",
    "relayApproved": "control"
  },
  "brokerFill": {
    "values": "value",
    "transferSession": "control",
    "identityId": "control"
  },
  "signIn": {
    "login": "control",
    "submit": "control",
    "fields": "target",
    "transferSession": "control"
  },
  "brokerUpdateEntry": {
    "entryId": "control",
    "title": "value",
    "notes": "value",
    "folder": "value"
  },
  "brokerUpdateField": {
    "entryId": "control",
    "label": "target",
    "value": "value",
    "secret": "control"
  },
  "brokerAudit": {},
  "brokerByTitle": {
    "title": "value"
  },
  "brokerConfirm": {
    "mode": "control"
  },
  "brokerOAuthSetup": {
    "provider": "control",
    "entryId": "control",
    "accountId": "control",
    "account": "control",
    "create": "control",
    "credentialEntryId": "control",
    "clientId": "value",
    "scopes": "value",
    "clientSecret": "value",
    "refreshToken": "value",
    "recoveryCodes": "value",
    "title": "value"
  },
  "brokerOAuthRef": {
    "provider": "control",
    "field": "control",
    "accountId": "control",
    "entryId": "control"
  },
  "sessionAuth": {},
  "brokerMarkVerified": {
    "origin": "value",
    "title": "value"
  },
  "brokerHeadlessLogin": {
    "url": "value",
    "steps": "value",
    "sessionId": "control",
    "holdMs": "control"
  },
  "brokerLock": {},
  "brokerList": {
    "limit": "control",
    "after": "control"
  },
  "brokerFind": {
    "words": "value",
    "limit": "control",
    "after": "control"
  },
  "brokerPasskey": {
    "action": "control",
    "entryId": "control",
    "transferSession": "control",
    "identityId": "control"
  },
  "handoff": {
    "personSaidYes": "control", // CONSENT27: boolean permission assertion, never page content.
    "personAskedAfterClose": "control", // WINDOWS01013 W5: boolean statement, never page content.
    "restart": "control", // WINDOWS01013 W7
    "confirm": "control", // WINDOWS01013 W7
    "action": "control",
    "mode": "control",
    "text": "value",
    "window": "control",
    "picture": "control",
    "ref": "control", // TYPEDCHECK0105 (F3): a typed check's 32-hex key from describe, never page content.
    "identityId": "control" // OAUTH16 part 2: the account whose own window is shown, never page content.
  },
  "brokerCreateEntry": {
    "type": "value",
    "title": "value",
    "origin": "value",
    "folder": "value",
    "username": "value",
    "password": "value",
    "fields": "value",
    "notes": "value",
    "tags": "value",
    "generate": "control",
    "length": "control",
    "classes": "control",
    "passphraseWords": "control"
  },
  "brokerAddField": {
    "entryId": "control",
    "label": "target",
    "value": "value",
    "secret": "control"
  },
  "brokerSaveAddress": {
    "values": "value",
    "title": "value"
  },
  "brokerProposeEntryTidy": {
    "entryId": "control",
    "changes": "value"
  },
  "siteMap": {
    "site": "value",
    "for": "value",
    "waitMs": "control"
  },
  "identityStatus": {},
  "identitySetup": {
    "provider": "control",
    "entryId": "control",
    "accountId": "control",
    "account": "control",
    "create": "control",
    "credentialEntryId": "control",
    "clientId": "value",
    "scopes": "value",
    "clientSecret": "value",
    "refreshToken": "value",
    "recoveryCodes": "value",
    "title": "value"
  },
  "identityRead": {
    "identityId": "control",
    "provider": "control",
    "accountId": "control",
    "account": "control",
    "siteOrigin": "value",
    "relyingPartyUrl": "value",
    "useDifferentAccount": "control",
    "url": "value",
    "timeoutMs": "control",
    "expectedAuthenticated": "control"
  },
  "identityLogin": {
    "identityId": "control",
    "provider": "control",
    "accountId": "control",
    "account": "control",
    "siteOrigin": "value",
    "relyingPartyUrl": "value",
    "useDifferentAccount": "control",
    "url": "value",
    "navigate": "value",
    "requestId": "control",
    "timeoutMs": "control",
    "expectedAuthenticated": "control",
    "steps": "value"
  },
  "identityConnect": {
    "identityId": "control",
    "provider": "control",
    "accountId": "control",
    "account": "control",
    "siteOrigin": "value",
    "relyingPartyUrl": "value",
    "useDifferentAccount": "control",
    "url": "value",
    "navigate": "value",
    "requestId": "control",
    "timeoutMs": "control",
    "expectedAuthenticated": "control"
  },
  "identityRespondChallenge": {
    "identityId": "control",
    "challengeId": "control",
    "code": "value",
    "requestId": "control",
    "expectedAuthenticated": "control"
  },
  "identityObserve": {
    "identityId": "control",
    "provider": "control",
    "accountId": "control",
    "account": "control",
    "siteOrigin": "value",
    "relyingPartyUrl": "value",
    "useDifferentAccount": "control",
    "timeoutMs": "control",
    "expectedAuthenticated": "control"
  },
  "identityPage": {
    "words": "value",
    "original": "control",
    "drop": "control",
    "action": "control",
    "identityId": "control",
    "provider": "control",
    "accountId": "control",
    "account": "control",
    "siteOrigin": "value",
    "label": "target",
    "value": "value",
    "phrase": "target",
    "group": "target",
    "checked": "control",
    "limit": "control",
    "timeoutMs": "control",
    "paths": "value",
    "path": "value",
    "viaPhrase": "target",
    "download": "control",
    "awaitReply": "control",
    "replyTimeoutMs": "control",
    "pick": "control",
    "key": "value",
    "links": "control",
    "dialog": "value",
    "within": "target",
    "to": "control",
    "toPick": "control",
    "times": "control",
    "text": "value",
    "around": "control",
    "frame": "control",
    "show": "control",
    "query": "value",
    "full": "control",
    "what": "value",
    "fields": "value",
    "budget": "control",
    "sort": "value",
    "keys": "control",
    "like": "value",
    "since": "control",
    "body": "control",
    "contains": "control",
    "pages": "control",
    "then": "control"
  },
  "identityNavigate": {
    "identityId": "control",
    "provider": "control",
    "accountId": "control",
    "account": "control",
    "siteOrigin": "value",
    "relyingPartyUrl": "value",
    "useDifferentAccount": "control",
    "url": "value",
    "timeoutMs": "control",
    "wallPatienceMs": "control",
    "then": "control"
  },
  "identityClose": {
    "identityId": "control",
    "provider": "control",
    "accountId": "control",
    "account": "control",
    "siteOrigin": "value",
    "relyingPartyUrl": "value",
    "useDifferentAccount": "control",
    "timeoutMs": "control"
  },
  "identityForget": {
    "identityId": "control",
    "provider": "control",
    "accountId": "control",
    "account": "control",
    "siteOrigin": "value",
    "relyingPartyUrl": "value",
    "useDifferentAccount": "control",
    "timeoutMs": "control",
    "device": "control"
  },
  "identityShutdown": {},
  "navigate": {
    "url": "value",
    "back": "control",
    "forward": "control",
    "record": "control",
    "task": "value",
    "taskBy": "control",
    "budget": "control",
    "today": "control",
    "then": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "observe": {
    "gateBudgetMs": "control"
  },
  "read": {
    "limit": "control",
    "frame": "control",
    "show": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "dismissConsent": {
    "then": "control"
  },
  "settle": {
    "ms": "control",
    "then": "control"
  },
  "dispatch": {
    "dispatchClass": "control",
    "values": "value",
    "activate": "control",
    "fillEmptyOnly": "control",
    "forceFills": "control",
    "transferSession": "control"
  },
  "localStorage": {
    "keyContains": "value"
  },
  "runFlow": {
    "bindings": "value",
    "message": "value",
    "startUrl": "value",
    "maxSteps": "control",
    "credentials": "value",
    "phrases": "value",
    "startSettleMs": "control",
    "tail": "control",
    "tailSettleMs": "control",
    "awaitReply": "control",
    "replyTimeoutMs": "control",
    "gateBudgetMs": "control"
  },
  "eval": {
    "source": "value",
    "expression": "value",
    "then": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "ariaRegion": {
    "phrase": "target",
    "selector": "value",
    "point": "control",
    "token": "control",
    "scope": "control",
    "live": "control",
    "maxNodes": "control"
  },
  "frameworkState": {
    "markers": "value"
  },
  "journal": {
    "limit": "control"
  },
  "capability": {
    "url": "value"
  },
  "artifacts": {},
  "help": {
    "topic": "value",
    "full": "control"
  },
  "network": {
    "since": "control",
    "contains": "control",
    "body": "control",
    "limit": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "screenshot": {
    "path": "value",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "image": {
    "words": "value",
    "pick": "control",
    "path": "value",
    "original": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "responses": {
    "sinceMs": "control",
    "urlContains": "value"
  },
  "readData": {
    "url": "value"
  },
  "download": {
    "url": "value",
    "path": "value",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "upload": {
    "drop": "control",
    "paths": "value",
    "path": "value",
    "phrase": "target",
    "label": "target",
    "viaPhrase": "target",
    "pick": "control",
    "identityId": "control",
    "then": "control",
    "siteOrigin": "value"
  },
  "embeddedState": {
    "maximumBytes": "control"
  },
  "describe": {
    "links": "control",
    "query": "value",
    "full": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "scan": {
    "query": "value",
    "frame": "control",
    "interactive": "control",
    "limit": "control",
    "offset": "control",
    "text": "value",
    "identityId": "control"
  },
  "extract": {
    "what": "value",
    "near": "value",
    "fields": "value",
    "sort": "value",
    "pages": "control",
    "limit": "control",
    "links": "control",
    "from": "value",
    "where": "value",
    "offset": "control",
    "budget": "control",
    "keys": "control",
    "like": "value",
    "pageTurn": "control",
    "show": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "find": {
    "text": "value",
    "around": "control",
    "frame": "control",
    "show": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "document": {
    "maximumBytes": "control"
  },
  "refine": {
    "filters": "value",
    "sort": "value",
    "address": "value",
    "then": "control",
    "identityId": "control"
  },
  "clickPhrase": {
    "confirm": "value",
    "phrase": "target",
    "within": "target",
    "pick": "control",
    "download": "control",
    "dialog": "value",
    "settle": "control",
    "follow": "control",
    "then": "control",
    "text": "value",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "primeOrigin": {
    "url": "value",
    "stages": "control"
  },
  "holdChallenge": {
    "holdMs": "control"
  },
  "check": {
    "confirm": "value",
    "phrase": "target",
    "checked": "control",
    "group": "target",
    "pick": "control",
    "within": "target",
    "then": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "fill": {
    "confirm": "value",
    "label": "target",
    "value": "value",
    "group": "target",
    "pick": "control",
    "within": "target",
    "typeOnly": "control",
    "then": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "submit": {
    "confirm": "value",
    "label": "target",
    "value": "value",
    "group": "target",
    "awaitReply": "control",
    "replyTimeoutMs": "control",
    "then": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "press": {
    "confirm": "value",
    "key": "value",
    "label": "target",
    "within": "target",
    "pick": "control",
    "settle": "control",
    "dialog": "value",
    "then": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "back": {
    "then": "control"
  },
  "forward": {
    "then": "control"
  },
  "search": {
    "text": "value",
    "label": "target",
    "then": "control"
  },
  "hover": {
    "phrase": "target",
    "pick": "control",
    "within": "target",
    "then": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "explore": {
    "budgetMs": "control",
    "limit": "control"
  },
  "scroll": {
    "to": "control",
    "times": "control",
    "frame": "control",
    "then": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "verify": {
    "answer": "value"
  },
  "finish": {
    "text": "value",
    "what": "value",
    "from": "value",
    "close": "control",
    "ref": "control",
    "refs": "control"
  },
  "dismiss": {
    "then": "control"
  },
  "drag": {
    "confirm": "value",
    "phrase": "target",
    "to": "target",
    "within": "target",
    "pick": "control",
    "toPick": "control",
    "settle": "control",
    "then": "control",
    "identityId": "control",
    "siteOrigin": "value"
  },
  "waitFor": {
    "text": "value",
    "gone": "control",
    "timeoutMs": "control",
    "ms": "control",
    "then": "control"
  },
  "advance": {
    "then": "control"
  },
  "readDocument": {
    "url": "value",
    "link": "target",
    "pages": "control",
    "from": "control",
    "limit": "control",
    "boxes": "control",
    "doc": "control",
    "pageImage": "control",
    "path": "value",
    "held": "control"
  }
};
export const ROUTE_WORDS = Object.freeze(('about account accounts admin api app apps archive archives article articles blog browse c cart category categories checkout collections component components conditions contact content dashboard data detail details docs documentation download downloads dp en en-us en-gb es es-es es-mx fr fr-fr de de-de it it-it pt pt-br ja ja-jp ko ko-kr zh zh-cn zh-tw ru ru-ru nl nl-nl pl pl-pl sv sv-se tr tr-tr flights form forms help home in index item items latest legal library list listing listings login logout mail main member members news p page pages people post posts preferences pricing privacy product products profile public q query read record records ref register report reports results s search section settings shop signin signup signout static status store support tag tags terms topic topics u update updates user users v view').split(' '));
export const HOST_WORDS = Object.freeze(('www m docs api app help support blog shop store mail login accounts auth en en-us en-gb es fr de it pt ja ko zh ru nl pl sv tr').split(' '));
export const HOST_WORD_LIST = HOST_WORDS;
const FREE_TEXT_PARENTS = 'search s q query find results tag tags user users u profile people member author account in @'.split(' ');
const FORM_TYPES = 'radio checkbox option switch menuitemradio menuitemcheckbox gridcell group toggle row treeitem'.split(' ');
// One comparison key for typed values, phrases, error tokens and URL paths.
// Grammar eligibility is checked separately, before this lossy comparison fold.
export const foldFailureText = text => `${text ?? ''}`.normalize('NFKD')
  .replace(/[\p{M}\p{Default_Ignorable_Code_Point}]/gu, '').normalize('NFKC').toLowerCase()
  .replace(/ı/gu, 'i').replace(/ß/gu, 'ss').replace(/[\u02bb\u02bc]/gu, "'")
  .replace(/[łđðħŧøæœþ]/gu, c => ({ł:'l', đ:'d', ð:'d', ħ:'h', ŧ:'t', ø:'o', æ:'ae', œ:'oe', þ:'th'})[c]);
export const spacelessFailureText = text => /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}]/u.test(text);
const words = text => foldFailureText(text).match(/[\p{L}\p{N}]+/gu) ?? [];
const tokens = text => {
  const parts = words(text), result = parts.filter(p => p.length >= 3 || p.length >= 2 && spacelessFailureText(p));
  for (let i = 0; i + 1 < parts.length; i++) if (parts[i].length + parts[i + 1].length >= 3) {
    result.push(parts[i] + parts[i + 1], parts[i + 1] + parts[i]);
  }
  return result;
};
// This scanner only extracts quoted strings; it never interprets or evaluates JS.
export function evalStringLiterals(source) {
  if (typeof source !== 'string') return [];
  const result = []; let i = 0;
  while (i < source.length) {
    if (source[i] === '/' && source[i + 1] === '/') { while (i < source.length && source[i] !== '\n') i++; continue; }
    if (source[i] === '/' && source[i + 1] === '*') { i += 2; while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) i++; i += 2; continue; }
    const quote = source[i++]; if (!["'", '"', '`'].includes(quote)) continue;
    let text = '';
    while (i < source.length) { const c = source[i++]; if (c === quote) break;
      if (c === '\\' && i < source.length) {
        const e = source[i++];
        if (e === 'u' || e === 'x') {
          let hex = '', end = i;
          if (e === 'u' && source[i] === '{') {
            end = source.indexOf('}', i + 1);
            if (end >= 0) { hex = source.slice(i + 1,end); end++; }
          } else { const width = e === 'u' ? 4 : 2; hex = source.slice(i,i+width); end = i + width; }
          if (/^[0-9a-f]{2,6}$/iu.test(hex) && parseInt(hex,16) <= 0x10ffff) { text += String.fromCodePoint(parseInt(hex,16)); i = end; }
          else text += e;
        } else text += ({n:' ',r:' ',t:' ',b:' ',f:' '}[e] ?? e);
      } else text += c;
    }
    if (text.length >= 3) result.push(text);
  }
  return result;
}
export function* failureUrlComponents(value) {
  // Callers cap the original bytes before decoding. Authority/userinfo never
  // becomes a needle. A malformed neighbour cannot hide valid encoded words.
  const content = value.replace(/^(?:[a-z][a-z0-9+.-]*:)?\/\/[^/?#]*/iu, '');
  for (const raw of content.split(/[/?#&=;]/u)) {
    let decoded = raw.replace(/\+/gu, ' ');
    for (let depth = 0; depth < 4 && decoded.includes('%'); depth++) {
      try { decoded = decodeURIComponent(decoded); } catch {
        decoded = decoded.replace(/(?:%[0-9a-f]{2})+/giu, run => {
          try { return decodeURIComponent(run); } catch { return ' '; }
        }).replace(/%[^%&=;?]*/gu, ' ');
      }
    }
    // Residual encoding beyond the bound stays withheld locally.
    decoded = decoded.replace(/%[^%&=;?]*/gu, ' ');
    if (decoded.trim()) yield decoded;
  }
}
// LEARNCLEAN35 is opt-in; the legacy decoder above remains untouched.
const segmentSpelling = value => value.replace(/[^\p{L}\p{M}\p{N}]+/gu, ' ').trim();
const alternateSpelling = value => value.replace(/[äöüåø]/gu, c => ({ä:'ae', ö:'oe', ü:'ue', å:'aa', ø:'oe'})[c]);
// One bounded normalization for source components and confirmations. Null is dirty.
export function normalizeLearnText(raw) {
  if (typeof raw !== 'string' || raw.length > 8192) return null;
  let bytes = 0;
  for (const char of raw) { const cp = char.codePointAt(0); bytes += cp < 128 ? 1 : cp < 2048 ? 2 : cp < 65536 ? 3 : 4; }
  if (bytes > 8192) return null;
  let value = raw;
  for (let depth = 0; depth < 4 && value.includes('%'); depth++) {
    try { value = decodeURIComponent(value); } catch { return null; }
  }
  if (value.includes('%')) return null;
  value = value.normalize('NFKC').toLowerCase();
  const spellings = [...new Set([value, alternateSpelling(value)].map(v => segmentSpelling(foldFailureText(v))))];
  return { value, spellings };
}
const tokenShaped = word => /\p{N}/u.test(word) || /^[a-f0-9]{8,}$/iu.test(word) || /^[a-z0-9+/_-]{12,}={0,2}$/iu.test(word);
const cappedSegment = value => value.slice(0, 64).replace(/[\uD800-\uDBFF]$/u, '').trimEnd();
function* urlNeedleParts(value) {
  const normalized = raw => {
    const result = normalizeLearnText(raw);
    if (!result) throw new Error('invalid URL component');
    return result;
  };
  const authority = /^(?:[a-z][a-z0-9+.-]*:)?\/\/([^/?#]*)/iu.exec(value);
  if (authority) {
    const at = authority[1].lastIndexOf('@');
    if (at >= 0) yield { ...normalized(authority[1].slice(0, at)) };
    value = value.slice(authority[0].length);
  }
  const hash = value.indexOf('#');
  const fragment = hash < 0 ? '' : value.slice(hash + 1);
  if (hash >= 0) value = value.slice(0, hash);
  const question = value.indexOf('?');
  const query = question < 0 ? '' : value.slice(question + 1);
  const pathname = question < 0 ? value : value.slice(0, question);
  for (const raw of pathname.split('/')) {
    const segment = normalized(raw);
    if (!segment.value.trim()) continue;
    yield { ...segment, whole: true };
    // Inspect the uncut segment so a long ordinary prefix cannot hide a secret suffix.
    const address = segment.value.includes('@');
    const lexical = segment.value.replace(/[\p{M}\p{Default_Ignorable_Code_Point}]/gu, '');
    for (const word of lexical.match(/[\p{L}\p{M}\p{N}]+/gu) ?? []) {
      const shaped = tokenShaped(word);
      // Changed transliterations are protected individually (Müller -> Mueller).
      if (address || shaped || alternateSpelling(word) !== word) yield { ...normalized(word), whole: true, token: shaped };
    }
    for (const spelling of segment.spellings) for (const word of spelling.split(' ')) {
      if (tokenShaped(word)) yield { ...normalized(word), whole: true, token: true };
    }
    // Base64 punctuation stays inside its payload, unlike a route's hyphen qualifier.
    for (const word of lexical.match(/[a-z0-9+/_]+={0,2}/giu) ?? []) {
      if (/[+/_=]/u.test(word) && tokenShaped(word)) yield { ...normalized(word), whole: true, token: true };
    }
    const matrix = segment.value.split(';');
    for (let i = 0; i < matrix.length; i++) {
      const equals = matrix[i].indexOf('=');
      if (equals >= 0) yield { ...normalized(matrix[i].slice(equals + 1)) };
      else if (i > 0 && !matrix[i - 1].includes('=')) yield { ...normalized(matrix[i]) };
    }
    const stem = segment.value.replace(/\.[a-z0-9]{1,5}$/u, '');
    if (stem !== segment.value) yield { ...normalized(stem), whole: true };
  }
  for (const parameter of query.split('&')) {
    const equals = parameter.indexOf('=');
    yield { ...normalized((equals < 0 ? parameter : parameter.slice(0, equals)).replace(/\+/gu, ' ')) };
    if (equals >= 0) yield { ...normalized(parameter.slice(equals + 1).replace(/\+/gu, ' ')) };
  }
  if (fragment) yield { ...normalized(fragment) };
}
export function* urlNeedleComponents(value) {
  // Sealed expansion receives only separator-safe spellings, never decoded URL syntax.
  for (const part of urlNeedleParts(value)) {
    const spellings = new Set(part.spellings);
    // Non-path payloads retain the legacy delimiter pieces (including query semicolons).
    if (!part.whole) for (const component of failureUrlComponents(part.value)) {
      const normalized = normalizeLearnText(component);
      if (!normalized) throw new Error('invalid URL component');
      for (const spelling of normalized.spellings) spellings.add(spelling);
    }
    for (const spelling of spellings) {
      if (part.token && spelling.length > 64) throw new Error('URL token overflow');
      if (spelling) yield part.whole ? cappedSegment(spelling) : spelling;
    }
  }
}
// Whole multiword segments cannot contribute prefixes of their individual words.
export const wholeSegmentNeedle = word => word.includes(' ');
export function wholeSegmentHit(text, needles) {
  const normalized = normalizeLearnText(text);
  if (!normalized) return true;
  for (const spelling of normalized.spellings) {
    const joined = spelling.replace(/ /gu, '');
    for (const needle of needles) if (wholeSegmentNeedle(needle) && joined.includes(needle.replace(/ /gu, ''))) return true;
  }
  return false;
}
// MEM29 (fix round 4): a consumer's key run, as the failure log keeps it per consumer — a press of one printable
// character extends the run (bounded to 256), a read between presses keeps it, any other act ends it. One pure rule for
// the log and for the confirm memory's own typed set, so both see the same run for the same consumer.
export const KEY_RUN_KEEPERS = Object.freeze(['read', 'scan', 'describe', 'find', 'extract', 'screenshot', 'image', 'settle', 'waitFor', 'journal', 'status', 'help']);
/**
 * The run after this command: extended by a printable key, kept across a read, else null (ended, or none). `op` is the
 * engine op — an identity page's press action is a press, its read actions reads (MEM29 fix round 6: the log passes
 * `engineOp`); the command's own op when the caller names none.
 */
export function keyRunAfter(prior, command, op = command?.op) {
  const run = typeof prior === 'string' ? prior : '';
  if (op === 'press' && typeof command?.key === 'string' && command.key.length === 1) return (run + command.key).slice(-256);
  return KEY_RUN_KEEPERS.includes(op) && run !== '' ? run : null;
}
// MEM29 (fix round 4; audited against every arm in fix round 5): the sources of what the engine TYPES or SENDS into a
// page or its address bar, by op — the confirm memory asks the log only for these (`typedInputWords`): a fill's, a
// submit's or an identity act's value, a press's key (its consumer's run) and a dialog's text, a search's text, a flow's
// bindings, message, credentials and start address, a broker fill's values, a recipe's or a replay's slots, eval code's
// literals, a navigated, opened, primed or downloaded address, a dispatch's caller values (typed through the atomic
// dispatch), a refine's filters (its range and date bounds are typed and sent; the words of a box or an option it chose
// count too: more silence, never less), an upload's file names (the page shows the name it was given), a headless
// sign-in's address and steps, the identity lane's addresses, steps and challenge code, an identity page's text (its
// search action types it) and key (its press action: one printable character extends its consumer's run, as a press
// on the Chrome lane does — fix round 6). Never a read query — a waitFor or find text, a describe or scan query, extract words, a
// then-view's texts, a verify's answer (looked for on the page), a navigate's task, a finish's words: what the agent
// looked for or said, not what it typed; never a local path that stays local (a screenshot's, a download's), a vault
// field, a setting. Every name here is a `value` source of NEEDLE_SOURCES for that op.
export const TYPED_INPUT_SOURCES = Object.freeze({
  fill: ['value'], submit: ['value'], press: ['key', 'dialog'], clickPhrase: ['dialog'], search: ['text'],
  navigate: ['url'], download: ['url'], firefoxRead: ['url'], primeOrigin: ['url'], runFlow: ['bindings', 'message', 'credentials', 'startUrl'],
  brokerFill: ['values'], dispatch: ['values'], refine: ['filters'], upload: ['paths', 'path'], recipe: ['slots'], replay: ['slots'], eval: ['source', 'expression'],
  brokerHeadlessLogin: ['url', 'steps'], identityLogin: ['url', 'steps'], identityConnect: ['url'], identityRead: ['url'], identityNavigate: ['url'],
  identityRespondChallenge: ['code'], identityPage: ['value', 'dialog', 'words', 'paths', 'path', 'text', 'key'],
});
// Caps apply before normalization, collection, recursion or evaluation scanning.
// A truncated result is deliberately incomplete: adapters must use strict mode.
export function needlesFrom(command, replyTargetType = null, priorKeyRun = '', limits = {}) {
  const cap = Math.max(0, Math.min(4096, limits.maxTokens ?? 4096));
  let bytes = 0, nodes = 0, truncated = false, stopped = cap === 0;
  const maxBytes = Math.max(0, Math.min(8192, limits.maxBytes ?? 8192)), out = new Set();
  const stop = () => { truncated = true; stopped = true; };
  const add = word => {
    if (stopped || word.length < 3 && !(word.length >= 2 && spacelessFailureText(word))) return;
    // Preserve every eligible reverse prefix of a long token without retaining it.
    if (word.length > 64) word = word.slice(0, 64);
    out.add(word); if (out.size >= cap) stop();
  };
  const text = (value, url = false, code = false) => {
    if (stopped) return;
    // UTF-16 length is a constant-time lower bound on UTF-8 bytes.
    if (value.length > maxBytes - bytes) { stop(); return; }
    let size = 0;
    for (const char of value) { const cp = char.codePointAt(0); size += cp < 128 ? 1 : cp < 2048 ? 2 : cp < 65536 ? 3 : 4; }
    if (size > maxBytes - bytes) { stop(); return; }
    bytes += size;
    if (code) { for (const literal of evalStringLiterals(value)) { if (stopped) break; tokenize(literal); } }
    else if (url && limits.learnClean === 'on') {
      try {
        for (const part of urlNeedleParts(value)) {
          if (stopped) break;
          for (const spelling of part.spellings) {
            if (part.token && spelling.length > 64) { stop(); break; }
            if (part.whole) {
              const whole = cappedSegment(spelling);
              add(limits.joinWords === true ? whole.replace(/ /gu, '') : whole);
            } else tokenize(spelling);
          }
        }
      } catch { stop(); }
    }
    else if (url) { for (const component of failureUrlComponents(value)) { if (stopped) break; tokenize(component); } }
    else tokenize(value);
  };
  const tokenize = value => {
    tokenizeWords(value);
    if (stopped) return;
    // Index conventional two-letter spellings on the needle side only. The
    // comparison fold still maps the non-decomposing letters on both sides.
    const normalized = value.normalize('NFKC').toLowerCase();
    const alternate = normalized.replace(/[äöüåø]/gu, c => ({ä:'ae', ö:'oe', ü:'ue', å:'aa', ø:'oe'})[c]);
    if (alternate !== normalized) tokenizeWords(alternate);
  };
  const tokenizeWords = value => {
    let previous = '';
    // MEM29 (fix round 16): the memory's containment index alone may name its own canonical fold (`limits.fold`), whose
    // words keep their combining marks; the log's own extraction never names one, so its fold and words are unchanged.
    const own = typeof limits.fold === 'function';
    const normalized = own ? `${limits.fold(value)}` : foldFailureText(value);
    // Only the memory's separate containment index asks for this whole-value spelling. Ordinary log extraction
    // and token matching keep their existing behavior, including their adjacent-token and prefix rules.
    if (limits.joinWords === true) {
      const joined = normalized.replace(own ? /[^\p{L}\p{M}\p{N}]/gu : /[^\p{L}\p{N}]/gu, '');
      if (joined.length >= 4) add(joined);
    }
    const rx = own ? /[\p{L}\p{M}\p{N}]+/gu : /[\p{L}\p{N}]+/gu;
    for (let match; !stopped && (match = rx.exec(normalized));) {
      const word = match[0]; add(word);
      if (previous && !stopped) { add(previous + word); add(word + previous); }
      previous = word;
    }
  };
  const visit = (value, url = false, code = false) => {
    if (stopped || value === undefined || value === null) return;
    if (++nodes > 256) { stop(); return; }
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') text(`${value}`, url, code);
    else if (typeof value === 'object') for (const key in value) {
      if (stopped) break;
      if (Object.hasOwn(value, key)) visit(value[key], url, code);
    }
  };
  const collect = (cmd, run = '') => {
    if (stopped || !cmd || typeof cmd !== 'object') return;
    if (++nodes > 256) { stop(); return; }
    if (Array.isArray(cmd)) {
      for (const item of cmd) { if (stopped) break; collect(item,run); run = item?.op === 'press' && typeof item.key === 'string' && item.key.length === 1 ? (run+item.key).slice(-256) : ''; }
      return;
    }
    const op = cmd.op === 'identityPage' ? cmd.action : cmd.op;
    const rules = NEEDLE_SOURCES[cmd.op] ?? NEEDLE_SOURCES[op] ?? {};
    const form = FORM_TYPES.includes(replyTargetType) || Array.isArray(replyTargetType) && replyTargetType.some(t => FORM_TYPES.includes(t));
    for (const [key, kind] of Object.entries(rules)) {
      if (stopped) break;
      const value = cmd[key];
      if ((key === 'source' || key === 'expression') && op === 'eval') visit(value,false,true);
      else if (key === 'dialog') visit(value?.text);
      else if (key === 'key' && op === 'press') { if (typeof value === 'string' && [...value].length === 1) visit(run + value); }
      else if (kind === 'value' || kind === 'target' && (form || op === 'check' || op === 'drag' && key === 'to')) visit(value,/^(?:url|from|startUrl|origin|siteOrigin|relyingPartyUrl)$/u.test(key));
    }
    if (!stopped && cmd.then && typeof cmd.then === 'object') {
      const t = cmd.then;
      for (const key of ['find','waitFor','query']) if (typeof t[key] === 'string') visit(t[key]);
      if (t.op) collect(t);
      else for (const key of ['find','extract','describe','read','scan','waitFor']) if (t[key] && typeof t[key] === 'object') collect({op:key,...t[key]});
    }
  };
  collect(command,priorKeyRun);
  const result = [...out];
  if (truncated || cap === 0) Object.defineProperty(result,'truncated',{value:true});
  return result;
}
export function needleTokenHit(token, needles, prefixes = needles.prefixes) {
  if (!needles.size) return false;
  if (needles.has(token)) return true;
  if (spacelessFailureText(token)) {
    // Two-character overlaps cover honorifics and words inside unspaced runs.
    // Both sides are bounded by extraction/component limits, and the Set cap.
    for (const needle of needles) if (!wholeSegmentNeedle(needle) && spacelessFailureText(needle)) {
      if (token.includes(needle)) return true;
      for (let i = 0; i + 1 < token.length; i++) if (needle.includes(token.slice(i, i + 2))) return true;
    }
  }
  for (let k = 4; k <= Math.min(token.length, 64); k++) if (needles.has(token.slice(0, k))) return true;
  if (token.length >= 4) {
    if (prefixes) return prefixes.has(token);
    for (const needle of needles) if (!wholeSegmentNeedle(needle) && needle.startsWith(token)) return true;
  }
  return false;
}
const needleHit = (part, needles, prefixes) => tokens(part).some(token => needleTokenHit(token, needles, prefixes));
const personalKey = part => /(?:^|[^a-z])(?:sid|sessionid|session|sess|phpsessid|jsessionid|token|csrf|xsrf|nonce|auth|signature|sig|hmac|jwt|ticket|apikey|api_key|access_token|refresh_token|otp)(?:$|[^a-z])/iu.test(part);
const literal = part => /^[a-z0-9_-]{1,24}$/u.test(part) && !/\d{3,}/u.test(part) && !/^[0-9a-f]{8,}$/iu.test(part) && !personalKey(part);
// Receipt query names use exactly the same literal/privacy decision.
export { literal as isFailureAddressLiteral };
export function addressTemplate(input = {}) {
  try {
    const { scheme = 'https', host = '', registrable, ipKind, lane = 'chrome', strict = false, needles = [] } = input;
    const cleanScheme = `${scheme}`.toLowerCase().replace(/:$/u, '');
    if (!['http','https','file','data','blob','about','chrome','chrome-extension','moz-extension','extension'].includes(cleanScheme)) return { site:null, path:null };
    if (!['http','https'].includes(cleanScheme)) return { scheme:cleanScheme, site:null, path:null };
    const hostname = `${host}`.toLowerCase().replace(/\.$/u, '');
    if (!hostname || /[@/?#\s]/u.test(hostname)) return { site:null, path:null };
    let site, sub = '', privateHost = false;
    if (ipKind === 'loopback' || hostname === 'localhost' || hostname.endsWith('.localhost') || /^127\./u.test(hostname) || ['::1','[::1]'].includes(hostname)) site = 'loopback';
    else if (['private','private-ip','link-local','linklocal'].includes(ipKind)) { site = 'private-ip'; privateHost = true; }
    else if (['ip','public','ipv4','ipv6'].includes(ipKind)) site = 'ip';
    else if (registrable && (hostname === registrable || hostname.endsWith(`.${registrable}`)) && /^[a-z0-9.-]+$/u.test(registrable)) {
      site = registrable.toLowerCase();
      const prefix = hostname === site ? '' : hostname.slice(0, -(site.length + 1));
      sub = prefix.split('.').filter(Boolean).map(label => HOST_WORDS.includes(label) ? label : ':x').join('.');
    } else { site = 'private-host'; privateHost = true; }
    const account = lane === 'account' || privateHost || strict;
    const closedPath = input.runClass === 'field' || input.partition === 'canonical';
    const rawPath = typeof input.path === 'string' ? input.path : '/';
    const rawSegments = rawPath.split(/[?#]/u)[0].split('/').filter(Boolean);
    const normalizedNeedles = needles instanceof Set ? needles : new Set(needles.filter(n => typeof n === 'string').map(foldFailureText));
    let parent = '';
    const kept = rawSegments.slice(0,8).map((raw, i) => {
      let p;
      try { const decoded = decodeURIComponent(raw); p = closedPath && decoded === '…' ? decoded : decoded.normalize('NFKC').split(';')[0]; } catch { parent = ''; return ':w'; }
      const low = p.toLowerCase(); let out;
      if (closedPath && /^(?::(?:w|x|typed|slug|n|email|uuid|hash|token|id)|…)$/u.test(p)) out = p;
      else if (p.includes('@')) out = ':email';
      else if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(p)) out = ':uuid';
      else if (/^\d+$/u.test(p)) out = ':n';
      else if (/^[0-9a-f]{8,}$/iu.test(p)) out = ':hash';
      else if (p.length >= 16 && /^[A-Za-z0-9+/=_.~-]+$/u.test(p) && /\d/u.test(p) && /[A-Za-z]/u.test(p) && !/^[a-z]+(?:[_-][a-z0-9]+)*$/u.test(p)) out = ':token';
      else if (/\d{3,}/u.test(p) || p.length >= 5 && /[a-z]/iu.test(p) && /\d/u.test(p)) out = ':id';
      else if (input.runClass === 'field' && spacelessFailureText(p) || needleHit(low, normalizedNeedles, input.needlePrefixes)) out = ':typed';
      else if (FREE_TEXT_PARENTS.includes(parent)) out = ':w';
      else if (closedPath) out = ROUTE_WORDS.includes(low) ? low : ':w';
      else if (i === 0 && !ROUTE_WORDS.includes(low)) out = account ? ':x' : ':w';
      else if (account) out = ROUTE_WORDS.includes(low) ? low : ':x';
      else if (literal(low) && !/[-_]/u.test(low)) out = low;
      else if (literal(low) && /[-_]/u.test(low)) out = ROUTE_WORDS.includes(low) ? low : ':slug';
      else out = ':w';
      parent = low; return out;
    });
    return { scheme:cleanScheme, site, sub, path:'/' + kept.join('/') + (rawSegments.length > 8 ? '/…' : ''), depth:rawSegments.length,
      query:Number.isInteger(input.query) && input.query >= 0 ? input.query : 0, hash:input.hash === true, port:input.port === true };
  } catch { return { site:null, path:null }; }
}
