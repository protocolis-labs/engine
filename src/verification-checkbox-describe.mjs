import { verificationCheckboxNote, verificationCheckboxAncestors } from './pure/verification-checkbox-note.mjs';
import { noteVerificationFrame } from './verification-checkbox-frame.mjs';

// Compose only describe's reader, as the surface's other reader variants do.
// The signed base reader and every fill/click scan retain their exact source.
const composed = new WeakMap();
export function verificationFactsReader(reader) {
  if (composed.has(reader)) return composed.get(reader);
  const marker = '      fields.push({\n';
  const source = reader.toString();
  if (!source.includes(marker)) throw new Error('describe checkbox facts hook is unavailable');
  const hook = `        ...(type === 'checkbox' ? (() => {
          const ancestors = (${verificationCheckboxAncestors})(element);
          const note = (${verificationCheckboxNote})({ type, role: element.getAttribute('role') }, ancestors, options.verificationContext);
          return note ? { verificationNote: note } : {};
        })() : {}),\n`;
  const result = new Function(`return (${source.replace(marker, () => marker + hook)});`)();
  composed.set(reader, result);
  return result;
}

export function verificationDescribeOptions(context) {
  return { verificationContext: context ?? { passive: process.env.APC_GATE_MODE === 'passive', person: 'off' },
    verificationFactsReader, noteVerificationFrame };
}
