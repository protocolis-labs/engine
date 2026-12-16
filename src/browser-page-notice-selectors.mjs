// DEADEND23B L1: the action notice reader's existing candidate sets, shared
// with D6. K21's announcement inventory deliberately retains its own scope.
const live = '[role~="alert"], [aria-live]:not([aria-live="off"]), [role~="status"]';
const toast = '[data-toast], [class*="toast" i], [class*="snackbar" i]';
export const NOTICE_CANDIDATE_SELECTORS = Object.freeze({ live, toast, all: `${live}, ${toast}` });
