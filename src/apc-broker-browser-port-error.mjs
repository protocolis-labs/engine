// Kept separate so the sealed account capture can recognize browser-port
// refusals without importing the browser/page implementation.
export class ApcBrokerBrowserPortError extends Error {
  constructor(code, message, check) {
    super(message);
    this.name = 'ApcBrokerBrowserPortError';
    this.code = code;
    // STRIPE PAYOUT (2 Dec 2026): which check refused, by a fixed, value-free name (never a selector, value, label or
    // address). A name outside the grammar below is never attached.
    if (isBrokerPortCheck(check)) this.check = check;
  }
}

// The grammar of a check name: fixed words, a frame level (1-4, outermost first), a hidden-frame test and the ancestor
// it tripped on (0: the iframe element itself). Nothing in it comes from the page.
const HIDDEN_TESTS = 'size|offdocument|depth|hidden_attr|inert|display|content_visibility|visibility|opacity|clip|clip_path|overflow_box|overflow_escape|exception';
const FRAME_CHECKS = 'origin|url_origin|detached|parent|content_frame|host|root|root_count|no_content|element|error';
const OTHER_CHECKS = [
  'page_origin', 'page_main_frame', 'receiving_origin',
  'field_frame', 'field_replaced', 'field_reacquire_none', 'field_reacquire_frame', 'field_document', 'field_operation',
  'review_operation',
  'document_page_origin', 'document_frame', 'document_root', 'document_ownership', 'document_operation',
  'source_page_origin', 'source_frame', 'source_root', 'source_document',
  'embedded_page_closed', 'eval_document', 'eval_frame', 'target_frame_unusable', 'target_lookup_error',
].join('|');
const CHECK = new RegExp(`^(?:${OTHER_CHECKS}|frame_level_[1-4]_(?:${FRAME_CHECKS})|frame_level_[1-4]_hidden(?::(?:${HIDDEN_TESTS})(?::ancestor_[0-9]{1,3})?)?)$`, 'u');
export const isBrokerPortCheck = value => typeof value === 'string' && value.length <= 64 && CHECK.test(value);
