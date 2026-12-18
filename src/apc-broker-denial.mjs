import { isBrokerPortCheck } from './apc-broker-browser-port-error.mjs';
import { routeNext } from './pure/route-order.mjs';

// Fixed, value-blind recovery guidance. Never copy exception/provider text into
// a refusal: it may contain a credential, PIN or page value.
const guidance = {
  vault_fenced: ['The vault writer fence refused the save.', 'Check apc credentials fence status and wait for the holder to finish.'],
  // 0.10.14 item 7 (R1, R2): brokerPrivateCopy's refusals name the next step.
  apc_broker_browser_port_mode_invalid: ['mode is field (the default: the box or display source names), selection (the text selected inside it) or copy-button (its own copy button, read from its copy event).', 'Try field first, then selection; copy-button only for a button the page copies through a copy event.'],
  apc_broker_browser_port_selection_empty: ['Nothing is selected inside that element.', 'Select the text first, or use mode field (the default), which reads the element itself; look at the page with describe.'],
  apc_broker_browser_port_copy_not_observable: ['The button raised no copy event APC can read: it writes to the clipboard directly (navigator.clipboard.writeText), so it cannot be captured.', 'Reveal the value on the page and capture it as a field or a selection (look with describe), or the person presses the button and runs apc credentials create-from-clipboard.'],
  apc_broker_browser_port_target_not_unique: ['The selector must match exactly one element in the selected document.', 'Call brokerPrivateDiscover for capture handles, or narrow the selector to one element.'],
  // LINKTRAPS R1/R5: the receiving document's own origin (read inside it) is not the approved one, or it has none.
  apc_broker_browser_port_origin_changed: ['The document that would receive the value is no longer the one approved (its own origin changed, a frame on the way was replaced). Nothing was written.', 'Look at the page with describe; a frame another site controls can replace what is inside it.'],
  apc_broker_browser_port_origin_opaque: ['The document that would receive the value has no origin APC releases to (a sandboxed frame without allow-same-origin, another document with an opaque origin, or one that changed document.domain). Nothing was written.', 'A person types it there, or use the site\'s own page.'],
  // EDGEFRAMES R21 (ATTACK-EDGE-FRAMES-BUILD ruling 7): the write focused the box and the page's own focus handler replaced
  // or moved it (or the document) before anything was set.
  apc_broker_browser_port_target_moved_on_focus: ['Nothing was written: when the box was focused, the page replaced or moved it (or the document) before the value was set, so the box approved is gone.', 'Look at the page with describe; the box shown now is a new one, so ask for the transfer again only if it is the one meant.'],
  // EDGEFRAMES F6 (ruling 7): target.within named no frame of the page's own site, or no box of that label in it.
  apc_broker_browser_port_within_unmatched: ['No frame of this page\'s own site has that name, or no box of that label is in it. Nothing was written.', 'Look at the page with describe and give within a frame\'s name as describe and fill candidates print it (frameName); without within, the box is looked for in the page and in the frames of its own site.'],
  apc_broker_browser_port_origin_mismatch: ['The selected page or frame does not match the requested origin.', 'Inspect the open page and use its exact origin before requesting the transfer again.'],
  apc_broker_browser_port_target_not_readable: ['The selected element cannot be read as a private source.', 'Call brokerPrivateDiscover for capture handles, or select one readable source element.'],
  apc_broker_browser_port_target_changed: ['The selected element or document changed after it was pinned.', 'Inspect the current page and select the element again before requesting the transfer.'],
  apc_broker_browser_port_capture_too_large: ['The selected private source exceeds the capture size limit.', 'Select a single smaller field or private source, then request the transfer again.'],
  // LINKTRAPS (2 Dec 2026): a fill refused before typing, on a page the agent's own eval ran on (src/apc-broker-blind-fill-guard.mjs).
  broker_frame_origin_refused: ['Site binding is on, the box is in a frame of another origin than the page, and this entry is not saved for that frame: a saved secret goes only to a document of its own site. Nothing was typed.', routeNext([{ needs: 'agent', say: 'Use an entry saved for that frame\'s site (describe names the frame).' }, // (ROUTEORDER01015)
    { needs: 'person', say: 'Otherwise let the person type it.' }])],
  broker_frame_page_binding: ['Site binding is on: the entry is saved for the frame the box is in, but the page around that frame is another site; with binding on, APC fills only on the entry\'s own site\'s page. Nothing was filled.', 'Open the entry\'s own site and fill there, or a person decides.'],
  agent_eval_before_blind_fill: ['Nothing was typed. Your own eval ran on this page before this fill, and its form sends by script, so a broker-filled value could not be sent from this copy of the page. The form did not change.', 'Load the address again and fill and press on the fresh page with no eval first (wait with describe, read or waitFor {text}); if the address works only once, get a new link first.'],
  broker_private_capture_invalid: ['The account capture could not be confirmed.', 'Call brokerPrivateDiscover on the open page; if it lists nothing, name one element with source.selector.'],
  broker_reference_ambiguous: ['No single saved entry matches this reference.', "brokerFind {words} lists entries with their ids; name one by its entryId (brokerPrivateFill, brokerPasskey) or by its whole title."],
  broker_relay_required: ['Human approval requires the Relay tab.', 'Open Relay in the app or TUI (apc relay) and approve the pending transfer. If no Relay PIN is configured, set one in Engine settings using the bound vault master password and request the transfer again.'],
  broker_approval_required: ['This transfer needs an independent review and human approval.', 'Call brokerTransferComplete to run the review; open the Relay tab (apc relay) for the human approval.'],
  broker_approval_pending: ['The transfer is waiting for approval.', 'Approve in the Relay tab (apc relay), then call brokerTransferComplete.'],
  broker_approval_denied: ['The transfer was not approved.', 'Review the destination and request a new transfer; approve only through apc relay.'],
  broker_adoption_required: ['This agent-created entry needs explicit origin adoption.', 'Use the remember-site choice in Relay for this exact origin, then approve with your relay PIN.'],
  broker_origin_mismatch: ['This entry was created for a different site, or its page, frame or form origin does not match that site.', 'Use the exact origin recorded when this entry was created, including its page, frame and form destinations.'],
  broker_site_locked: ['This credential is locked to its saved site.', 'Use the saved site, or change the entry site lock in the Broker app.'],
  broker_destination_mismatch: ['The saved entry or private reference does not match this destination.', 'Choose the matching saved entry and destination; keep site binding intact.'],
  broker_destination_refused: ['The destination did not pass the release rules.', 'Check the saved entry and its page, frame and form destinations.'],
  broker_payment_destination_refused: ['The payment destination did not pass the release rules.', 'Check the saved payment entry and its page, frame and form destinations.'],
  broker_pin_setup_required: ['A relay PIN has not been configured.', 'Set a Relay PIN in Engine settings using the bound vault master password, then open the Relay tab (apc relay).'],
  broker_pin_incorrect: ['The relay PIN was incorrect.', 'Enter your PIN again in apc relay; never send it through chat or agent arguments.'],
  broker_pin_locked: ['Relay PIN verification is temporarily locked.', 'Wait for the PIN lockout to expire, then retry in apc relay.'],
  broker_pin_unavailable: ['Relay PIN verification is unavailable.', 'Check the Relay PIN in Engine settings, then refresh the Relay tab.'],
  broker_sobriety_failed: ['The independent reviewer refused the transfer.', 'Inspect the destination and reviewer result before requesting another transfer.'],
  broker_sobriety_unavailable: ['The required review or escalation is unavailable.', 'Check the sobriety policy and reviewer settings; use human escalation with apc relay when a person is required.'],
  broker_review_context_unavailable: ['The destination could not be pinned for review.', 'Refresh the page and select a writable destination before retrying.'],
  broker_review_context_changed: ['The destination changed after it was pinned.', 'Inspect the current page and request a new transfer.'],
  broker_transfer_cancelled: ['The transfer was cancelled.', 'Request a new transfer if it is still needed.'],
  broker_transfer_policy_changed: ['The broker policy changed while the transfer was pending.', 'Request a new transfer under the current settings.'],
  broker_transfer_revoked: ['The pinned transfer is no longer valid.', 'Refresh the destination and request a new transfer.'],
  broker_settings_unavailable: ['Broker settings could not be validated.', 'Check Broker settings, then request a new transfer.'],
  broker_settings_invalid: ['The requested broker setting is invalid.', 'Choose a supported Broker setting value and retry.'],
  broker_vault_locked: ['The vault keychain cannot be read without user interaction.', 'Unlock the login keychain in your terminal and retry brokerUnlock. If the enrolled item still requires interaction, review its access settings for the noninteractive reader.'],
  broker_transfer_session_invalid: ['The private transfer session is absent or expired.', 'Call brokerTransferOpen and request a new transfer in that session.'],
  broker_person_entry: ['A person stored this entry. This edit was not made.', 'For a login use brokerUpdateField for an existing Password or UserName, or brokerProposeEntryTidy for metadata. Other changes are for the person in Broker.'],
  broker_recycle_bin_absent: ['This vault has no Recycle Bin, and an agent never removes an entry for good.', 'Ask the person to remove it in the Broker app (apc broker); nothing was changed.'],
  broker_locked: ['The broker vault is locked.', 'Send {"op":"brokerUnlock"} (with no passphrase it uses the saved one, no prompt), then retry.'],
  broker_passkey_absent: ['The vault holds no passkey for this site.', 'Register one with brokerPasskey {action:"register"} on the page that adds a passkey (a person approves it through apc relay), or sign in another way.'],
  broker_passkey_engine_unavailable: ['This page has no virtual authenticator for the broker\'s passkey.', routeNext([{ needs: 'none', say: 'Try again once the page has loaded.' }, // (ROUTEORDER01015 #6; round 3: no saved login is claimed)
      { needs: 'window', say: 'A window a person is at keeps their own authenticator; otherwise sign in another way.' }])],
  broker_passkey_algorithm_unsupported: ['This passkey\'s key type is one the Firefox lane cannot sign with (it signs ES256 only).', 'Use it on the session\'s own (Chrome) page, or sign in another way.'],
  broker_passkey_page_changed: ['The page changed before the passkey was ready.', 'Look at the page and call brokerPasskey again.'],
  broker_passkey_action_invalid: ['brokerPasskey takes action status, sign-in, register, save or cancel.', 'Call {"op":"brokerPasskey","action":"status"} to see what this page allows.'],
  broker_passkey_record_untrusted: ['The passkey record in this entry carries no signature this broker can check: it was written outside the broker, or by an older broker on another machine (its records travel only once that machine has opened the vault with an engine that adds the vault\'s own tag), so it is not used.', 'If the passkey was made on another machine, open the vault there once with the newer engine and copy the vault here again; otherwise register the broker\'s passkey again on the page that adds a passkey (a person approves it). Sign in another way meanwhile.'],
  broker_passkey_field_unreleasable: ['A passkey\'s private key never leaves the vault through a fill, copy, paste, transfer or reference: released, it would sign in anywhere and let a guess at the vault passphrase be checked offline.', 'Use brokerPasskey {action:"sign-in"} on the site\'s page; it hands the key to the page\'s authenticator for one ceremony. Nothing was released.'],
  broker_passkey_record_key_unavailable: ['The broker cannot sign a passkey record on this machine.', 'Check that the broker\'s state directory is writable; nothing was released.'],
  broker_passkey_unsaved: ['The passkey ceremony finished, but the vault did not keep its result.', 'Make the vault writable (or wait until it is free), then {"op":"brokerPasskey","action":"save"} keeps it; the record is held for that one try only.'],
  // SELECTFILL01431: a dropdown the saved value chooses no single option of, and a dropdown the page put back.
  select_option_absent: ['No option of this dropdown is the saved value, by its words, by what it means (a month, a year, a country, a state) or by its value. Nothing was written.', 'The reply lists the dropdown\'s options. Where the entry lists the value (values: an address, a card\'s holder, expiry and billing address), choose the option yourself with fill by the option\'s own words as listed, or by pick; never by a month\'s number, which a list may count from 0 or show beside another month. Otherwise the person chooses it, or corrects the saved value.'],
  select_option_ambiguous: ['The saved value chooses more than one option of this dropdown. Nothing was written.', 'The reply lists the dropdown\'s options. Where the entry lists the value (values), choose the option yourself with fill and pick; otherwise the person chooses it.'],
  apc_broker_browser_port_select_option_absent: ['No option of this dropdown is the saved value, by its words, by what it means or by its value. Nothing was written.', 'Read the dropdown with describe; where the entry lists the value (values), choose the option yourself with fill by the option\'s own words, or by pick; never by a month\'s number.'],
  apc_broker_browser_port_select_option_ambiguous: ['The saved value chooses more than one option of this dropdown. Nothing was written.', 'Read the dropdown with describe; where the entry lists the value (values), choose the option yourself with fill and pick.'],
  secret_custom_widget: ['This box is a list the page draws itself, and the value is one the broker keeps from the agent (a card\'s number or security code, a password). Such a value is never chosen from a page\'s own list: the list would hold it in its own words. Nothing was opened or pressed.', 'If the page also has an ordinary text box for it, name that box (brokerPrivateFill with its selector, or brokerFill by its label). Otherwise the person enters this one value by hand; the rest of the form can still be filled.'],
  apc_broker_browser_port_secret_custom_widget: ['A secret is never chosen from a page\'s own list. Nothing was opened or pressed.', 'Name an ordinary text box for it, or the person enters this one value by hand.'],
  broker_expiry_unreadable: ['The card\'s saved expiry month or year is not a month (1 to 12) and a year (two or four digits), so the one-box expiry could not be composed. Nothing was typed.', // (ROUTEORDER01015: the agent's own route first, the person's last.)
    routeNext([{ needs: 'agent', say: 'Where the entry lists the expiry in values, type it yourself with fill.' },
      { needs: 'person', say: 'Otherwise the person corrects the saved month and year.' }])],
  // FRICTION23 (the routing seat's ruling 1): a card's one-line billing address, asked into a box for ONE part of it.
  broker_billing_address_unsplit: ['This box asks for one part of an address (a street, a city, a state, a postal code or a country), and the card\'s saved billing address is one text that does not split plainly into parts, or has no such part (United States and Canada shapes are read); or the box asks for several parts at once, or for a part no split gives (a county). Nothing was typed; the whole line is never typed into a part\'s box.', 'Read the card\'s billing address in the card\'s values (brokerFind and brokerByTitle give them) and type this box\'s part with fill.'],
  // LOSTWRITE01431: a box written, whose read-back a moment later says the page did not keep the value (emptied, or other text).
  not_kept: ['The value was typed, and a moment later the box no longer held it: the page emptied it or put other text in its place (a page may reject, reset or rewrite what it is given). It is not counted as filled.', 'Look at the box with describe: it says whether the box is empty or holds other text, and the page\'s own message beside it may say why. Fill it again only where the page asks for the value in another form; otherwise the person enters it. Do not send the form on this reply alone.'],
  not_stuck: ['The option was chosen and the page put its own choice back a moment later (a page that keeps its dropdowns in its own state).', 'Read the dropdown with describe. Where the entry lists the value (values), choose it with fill, which presses the keys a person would; otherwise the person chooses it. Do not send the form on this reply alone.'],
  broker_find_invalid: ['brokerFind takes words to look for.', 'Name a title, a site, a folder or a field name, for example {"op":"brokerFind","words":"stripe key"}.'],
  broker_page_invalid: ['The page request is invalid.', 'Use limit 1 to 25 and, for the next page, the `next` a previous answer gave as `after`.'],
  relay_unavailable: ['The relay connection is unavailable.', 'Open Relay in the app or TUI (apc relay) for the active APC session.'],
  relay_timeout: ['The relay request timed out.', 'Reconnect apc relay and inspect the pending transfer before retrying.'],
};
// ENROLL-OWNSTORE: on Linux there is no keychain; the vault key is APC's own file (apc-vault-key-store.mjs).
const linuxGuidance = {
  broker_vault_locked: ['APC has no usable stored key for this vault: none is stored, or its key file is not private to the person (owner, permissions or links).', 'The person runs apc broker enroll in their own terminal (an agent cannot); after a changed or copied key file, apc broker unenroll first.'],
};
export function brokerDenialDetails(code, { platform = process.platform } = {}) {
  const [message, action] = (platform === 'linux' && Object.hasOwn(linuxGuidance, code) ? linuxGuidance[code] : null)
    ?? (Object.hasOwn(guidance, code) ? guidance[code] : null) ?? ['The broker refused this operation.', 'Check the session, saved entry and pinned destination, then request a new transfer.'];
  return { reason: code, message, action };
}
// reason and ruleCode are machine-readable; message is human-facing.
const ruleReasons = {
  // 0.10.14 item 7: a copy event the page stopped before APC could read it; a value copied from an http page for an entry
  // saved for the same host's https site.
  copy_event_stopped: 'Nothing was captured: a copy event was seen and stopped by the page before APC could read it.',
  https_required: 'The entry is saved for the https site, and this value came from its http page: capture it from the https page.',
  // 0.10.14 item 6: held to the saved site because the lock's record could not be read.
  lock_record_unreadable: 'This credential is locked to its saved site. Its lock record could not be read, so the lock holds; the person can review it in the Broker app.',
  // CARDFIX1212 (the Advisor's ruling of 12 Dec, points 2 and 3): the cause in the saved entry, in its own word; the
  // refusal's next (the reply's own words beside it) says what to do. A target that is not the field's keeps its word.
  saved_field_unconfirmed: 'The selected field is not usable as a saved card part for this transfer.',
  non_credential_field: 'The box does not ask for this saved field.',
  human_required: 'This transfer needs a person, but human escalation is not configured.',
  no_escalation_configured: 'The transfer needs further review, but no escalation is configured.',
  configuration_required: 'No independent reviewer is configured.',
  environment_override_incomplete: 'The reviewer environment override is incomplete.',
  reviewer_unavailable: 'The independent reviewer is unavailable.',
  configuration_invalid: 'The independent reviewer configuration is invalid.',
  credential_unavailable: 'The independent reviewer credential is unavailable.',
  inference_timeout: 'The independent reviewer timed out.',
  inference_failed: 'The independent reviewer request failed.',
  upstream_mismatch: 'The independent reviewer endpoint did not match the configured provider.',
  response_invalid: 'The independent reviewer returned an invalid response.',
  response_truncated: 'The independent reviewer response was truncated.',
  input_invalid: 'The independent reviewer could not validate the transfer context.',
  content_suspicious: 'The independent reviewer found suspicious content.',
  model_uncertain: 'The independent reviewer could not clear the transfer.',
  mcp_sampling_unavailable: 'The independent reviewer sampling service is unavailable.',
};
// Structural rules can also be returned directly by the payment release gate.
const structuralRules = new Set(`action_requires_review target_evidence_unavailable saved_site_unknown
agent_provided_origin internationalized_domain lookalike_domain site_unknown different_saved_site
cross_site_frame non_credential_field saved_field_unconfirmed credential_kind_mismatch form_unavailable insecure_form_action
cross_site_form_action form_method_requires_review form_target_requires_review payment_destination`.split(/\s+/u));
const safeRule = rule => typeof rule === 'string' && (Object.hasOwn(ruleReasons, rule)
  || structuralRules.has(rule) || /^inference_http_[1-5][0-9]{2}$/u.test(rule));
export function withBrokerDenial(reply) {
  if (reply?.ok !== false) return reply;
  const details = brokerDenialDetails(reply.code === '' ? 'broker_refused' : reply.code ?? 'broker_refused');
  const rule = safeRule(reply.reason) ? reply.reason : safeRule(reply.ruleCode) ? reply.ruleCode : null;
  const httpRule = typeof rule === 'string' && /^inference_http_[1-5][0-9]{2}$/u.test(rule);
  const { reason, ruleCode, ...rest } = reply;
  return { ...rest, ...(rule ? { ruleCode: rule } : {}), reason: rule ?? details.reason,
    message: reply.message ?? (Object.hasOwn(ruleReasons, rule) ? ruleReasons[rule] : null)
      ?? (httpRule ? `The independent reviewer returned HTTP ${rule.slice(-3)}.` : details.message),
    action: details.action };
}

// Exception codes cross adapter boundaries too. A pattern is insufficient:
// an adapter could put a private value in a syntactically valid code.
const safeErrorCodes = new Set(`
apc_broker_browser_port_capture_too_large
apc_broker_browser_port_copy_ambiguous
apc_broker_browser_port_copy_failed
apc_broker_browser_port_copy_not_observable
apc_broker_browser_port_copy_timeout
apc_broker_browser_port_discovery_invalid
apc_broker_browser_port_disposed
apc_broker_browser_port_frame_capacity
apc_broker_browser_port_frame_not_unique
apc_broker_browser_port_frame_unsupported
apc_broker_browser_port_origin_invalid
apc_broker_browser_port_origin_mismatch
apc_broker_browser_port_origin_changed
apc_broker_browser_port_origin_opaque
apc_broker_browser_port_target_moved_on_focus
apc_broker_browser_port_within_unmatched
apc_broker_browser_port_page_unavailable
apc_broker_browser_port_mode_invalid
apc_broker_browser_port_read_invalid
apc_broker_browser_port_selection_empty
apc_broker_browser_port_review_changed
apc_broker_browser_port_review_empty
apc_broker_browser_port_review_invalid
apc_broker_browser_port_review_too_large
apc_broker_browser_port_review_unavailable
apc_broker_browser_port_secret_custom_widget
apc_broker_browser_port_select_option_absent
apc_broker_browser_port_select_option_ambiguous
apc_broker_browser_port_selector_invalid
apc_broker_browser_port_target_changed
apc_broker_browser_port_target_invalid
apc_broker_browser_port_target_not_readable
apc_broker_browser_port_target_not_unique
apc_broker_browser_port_target_not_writable
apc_broker_browser_port_target_unavailable
apc_broker_browser_port_write_invalid
apc_broker_browser_port_target_not_writable broker_account_target_refused broker_adoption_required
broker_approval_denied broker_approval_pending broker_approval_required broker_capture_handle_invalid
broker_site_locked broker_close_unconfirmed broker_destination_invalid broker_destination_mismatch broker_discovery_invalid
broker_discovery_unavailable broker_enroll_cancelled broker_enroll_failed broker_enroll_invalid
broker_entry_absent broker_entry_changed broker_field_absent broker_field_exists broker_field_invalid
broker_field_not_writable broker_field_reserved broker_fill_refused broker_find_invalid broker_folder_absent broker_folder_invalid
broker_headless_busy broker_headless_capacity broker_headless_gate_unavailable broker_headless_outcome_unknown
broker_headless_plan_changed broker_headless_session_expired broker_human_approval_private
broker_input_invalid broker_keychain_unavailable broker_locked broker_oauth_account_absent
broker_oauth_account_ambiguous broker_oauth_account_exists broker_oauth_account_invalid broker_oauth_disposed
broker_oauth_login_exists broker_oauth_not_saved broker_oauth_operation_failed broker_oauth_provider_invalid
broker_oauth_ref_invalid broker_origin_invalid broker_origin_mismatch broker_page_invalid broker_passphrase_invalid
broker_passkey_absent broker_passkey_action_invalid broker_passkey_algorithm_unsupported broker_passkey_engine_unavailable broker_passkey_field_unreleasable broker_passkey_record_key_unavailable broker_passkey_record_untrusted broker_passkey_unsaved broker_passkey_page_changed broker_payment_destination_refused broker_person_approval_required broker_personal_autofill_invalid
broker_person_entry broker_personal_autofill_partial broker_personal_autofill_refused broker_personal_entry_absent
broker_personal_field_invalid broker_personal_fields_missing broker_personal_plan_invalid
broker_personal_ref_invalid broker_personal_selection_invalid broker_personal_selection_required
broker_pin_agent_input_forbidden broker_pin_incorrect broker_pin_locked broker_pin_setup_required
broker_pin_unavailable broker_policy_invalid broker_private_capture_invalid broker_private_delivery_failed
broker_private_field_invalid broker_private_payload_invalid broker_private_replace_required
broker_private_slot_invalid broker_private_store_failed broker_private_transfer_failed broker_read_only
broker_recycle_bin_absent broker_reference_ambiguous broker_reference_invalid broker_relay_busy broker_relay_required
broker_review_context_changed broker_review_context_unavailable broker_settings_invalid
broker_settings_unavailable broker_sobriety_failed broker_sobriety_unavailable broker_state_invalid
broker_transfer_cancelled broker_transfer_capacity broker_transfer_invalid broker_transfer_policy_changed
broker_transfer_refused broker_transfer_revoked broker_transfer_session_invalid broker_type_invalid
broker_unlock_failed broker_vault_absent broker_vault_exists broker_vault_locked broker_window_failed
broker_window_missing broker_window_timeout broker_write_contended broker_write_locked
vault_fenced
`.trim().split(/\s+/u));
export const isBrokerSafeErrorCode = code => typeof code === 'string' && safeErrorCodes.has(code);
// STRIPE PAYOUT (2 Dec 2026): which check refused a browser-port target (apc-broker-browser-port-error.mjs: fixed words and
// level numbers, never a page value), and what that check means, in fixed words.
export function brokerCheckMeaning(check) {
  if (!isBrokerPortCheck(check)) return null;
  const level = /^frame_level_([1-4])_/u.exec(check)?.[1];
  const where = level ? `Frame level ${level} (1 is the frame the page itself holds, 2 the frame inside it, and so on)` : null;
  const hidden = /^frame_level_[1-4]_hidden(?::([a-z_]+))?(?::ancestor_([0-9]+))?$/u.exec(check);
  if (hidden) return `${where} looks hidden to APC's invisible-frame guard${hidden[1] ? ` (test ${hidden[1]}${hidden[2] !== undefined ? `, on ancestor ${hidden[2]} of its iframe, 0 being the iframe itself` : ''})` : ''}. Nothing was typed.`;
  if (/_(?:url_)?origin$/u.test(check) && level) return `${where}: its document is not the origin it was pinned with. Nothing was typed.`;
  if (level) return `${where}: its iframe or its document was replaced, moved or could not be read. Nothing was typed.`;
  if (check === 'receiving_origin') return 'The box\'s own document has another origin than the frame named for it. Nothing was typed.';
  if (/page_origin$|^page_main_frame$/u.test(check)) return 'The page navigated after the box was pinned. Nothing was typed.';
  if (check.startsWith('field_')) return 'The box was replaced or removed from its document after it was pinned. Nothing was typed.';
  if (check.startsWith('document_')) return 'The page\'s document changed after it was pinned. Nothing was typed.';
  return 'A check on the way to the box refused it. Nothing was typed.';
}
export function brokerSafeError(error) {
  const code = isBrokerSafeErrorCode(error?.code) ? error.code : 'broker_private_transfer_failed';
  const { ok, ...details } = withBrokerDenial({ ok: false, code, reason: error?.reason, ruleCode: error?.ruleCode });
  return Object.assign(new Error(details.message), details, isBrokerPortCheck(error?.check) ? { check: error.check } : {});
}
// ROUTEORDER01015 round 3 (the routing seat's ruling: a route's condition is computed where the reply is built): a passkey
// denial puts the saved password first only where the broker that raised it found a login with a password saved for the
// page's site (`error.passwordSaved === true`, checked in the vault, src/apc-passkey-broker.mjs); otherwise the words above.
const PASSWORD_WAY = 'Sign in with the saved password instead: the page\'s own password way in, then signIn (a login with a password is saved for this site).';
export const PASSKEY_PASSWORD_FIRST = Object.freeze({
  broker_passkey_absent: routeNext([{ needs: 'agent', say: PASSWORD_WAY },
    { needs: 'person', say: 'To keep a passkey, register one with brokerPasskey {action:"register"} on the page that adds a passkey (a person approves it through apc relay).' }]),
  broker_passkey_record_untrusted: routeNext([{ needs: 'agent', say: PASSWORD_WAY },
    { needs: 'person', say: 'To use a passkey again: if it was made on another machine, open the vault there once with the newer engine and copy the vault here again; otherwise register the broker\'s passkey again on the page that adds a passkey (a person approves it).' }]),
});
export function brokerErrorReply(error) {
  const safe = brokerSafeError(error);
  const action = error?.passwordSaved === true && Object.hasOwn(PASSKEY_PASSWORD_FIRST, safe.code) ? PASSKEY_PASSWORD_FIRST[safe.code] : safe.action;
  return { ok: false, code: safe.code, reason: safe.reason, message: safe.message,
    ...(safe.ruleCode ? { ruleCode: safe.ruleCode } : {}),
    ...(isBrokerPortCheck(safe.check) ? { check: safe.check, checkMeaning: brokerCheckMeaning(safe.check) } : {}),
    action, secretExposed: false };
}
