// PROFILES35, the owner's Banks & Wallets page (12 Nov 2026): the broker app's card tab files cards, bank accounts and
// crypto wallets in banks the person names (`Banks & Wallets/Chase`), each with its sections (`Banks & Wallets/Chase/Credit`).
// A bank and a section are KDBX groups; an item anywhere else still lists under All wallets.
//
// A crypto wallet is a personal item like a card or a bank account, no more and no less (owner, 12 Nov): stored protected,
// shown, revealed and filled as they are, through the same personal path and transfer gate. Pure data, no I/O.

export const WALLET_FOLDER = 'Banks & Wallets';
export const CRYPTO_WALLET_TYPE = 'crypto-wallet';
export const CRYPTO_WALLET_FIELDS = Object.freeze(['network', 'public address', 'recovery phrase', 'private key']);
export const CRYPTO_WALLET_TITLES = Object.freeze({
  network: 'Network', 'public address': 'Public address', 'recovery phrase': 'Recovery phrase', 'private key': 'Private key',
});
// The parts the reply scrub treats as it treats a card number or an account number once filled.
export const CRYPTO_WALLET_SECRET_FIELDS = Object.freeze(['recovery phrase', 'private key']);
export const WALLET_EMPTY_TEXT = 'Private items are visible only to you.';

// The folder a new bank or section goes to: `Banks & Wallets/<bank>[/<section>]`. Names keep to the vault's folder rule.
export function walletFolderPath(bank = '', section = '') {
  const clean = value => {
    const name = String(value ?? '').trim();
    return name && name.length <= 64 && !name.includes('/') ? name : null;
  };
  const given = value => String(value ?? '').trim() !== '';
  if (!given(bank)) return given(section) ? null : WALLET_FOLDER;
  const b = clean(bank);
  if (!b) return null;
  if (!given(section)) return `${WALLET_FOLDER}/${b}`;
  const s = clean(section);
  return s ? `${WALLET_FOLDER}/${b}/${s}` : null;
}
