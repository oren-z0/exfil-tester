/** Field parsing + validation. Validators return an error message or null when valid. */
import { validateMnemonic as bip39Validate } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { decodeAddressScript, normalizeMnemonic, type OutputDest } from './bitcoin';

export const MAX_SATS = 2_100_000_000_000_000n; // 21M BTC
const MAX_U32 = 0xffffffff;
const MAX_HARDENED_INDEX = 0x7fffffff;

// --- parsers -----------------------------------------------------------------

export function parseMnemonic(text: string): string | null {
  const mnemonic = normalizeMnemonic(text);
  const wordCount = mnemonic ? mnemonic.split(' ').length : 0;
  if (wordCount !== 12 && wordCount !== 24) return null;
  return bip39Validate(mnemonic, wordlist) ? mnemonic : null;
}

export function parseUtxoId(text: string): { txid: string; vout: number } | null {
  const match = /^([0-9a-fA-F]{64}):(\d+)$/.exec(text.trim());
  if (!match) return null;
  const vout = Number(match[2]);
  if (!Number.isSafeInteger(vout) || vout > MAX_U32) return null;
  return { txid: match[1].toLowerCase(), vout };
}

export function parseAmount(text: string): bigint | null {
  const trimmed = text.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const value = BigInt(trimmed);
  if (value < 1n || value > MAX_SATS) return null;
  return value;
}

export function parseInputPathSuffix(
  text: string
): { account: number; change: number; addressIndex: number } | null {
  const match = /^(\d+)[h']\/([01])\/(\d+)$/.exec(text.trim());
  if (!match) return null;
  const account = Number(match[1]);
  const change = Number(match[2]);
  const addressIndex = Number(match[3]);
  if (account > MAX_HARDENED_INDEX || addressIndex > MAX_HARDENED_INDEX) return null;
  return { account, change, addressIndex };
}

export function parseSequence(text: string): number | null {
  const trimmed = text.trim();
  let value: number;
  if (/^0x[0-9a-fA-F]{1,8}$/.test(trimmed)) value = Number.parseInt(trimmed.slice(2), 16);
  else if (/^\d+$/.test(trimmed)) value = Number(trimmed);
  else return null;
  if (!Number.isSafeInteger(value) || value > MAX_U32) return null;
  return value;
}

export function parseLockTime(text: string): number | null {
  const trimmed = text.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value > MAX_U32) return null;
  return value;
}

/** Output destination: a Bitcoin address, or any BIP84 receive/change derivation path. */
export function parseOutputDest(text: string): OutputDest | null {
  const trimmed = text.trim();
  if (/^m\//i.test(trimmed)) {
    const path = parseBip84Path(trimmed);
    return path ? { kind: 'change', ...path } : null;
  }
  try {
    decodeAddressScript(trimmed);
    return { kind: 'address', address: trimmed };
  } catch {
    return null;
  }
}

// --- validators (error message or null) ---------------------------------------

export function validateMnemonicText(text: string): string | null {
  if (!text.trim()) return 'Enter a seed phrase';
  const words = normalizeMnemonic(text).split(' ');
  if (words.length !== 12 && words.length !== 24) {
    return `Seed phrase must have 12 or 24 words (got ${words.length})`;
  }
  const unknown = words.find((w) => !wordlist.includes(w));
  if (unknown) return `"${unknown}" is not a BIP-39 word`;
  if (!parseMnemonic(text)) return 'Invalid seed phrase (checksum mismatch)';
  return null;
}

export function validateLockTime(text: string): string | null {
  if (!text.trim()) return 'Enter an nLockTime (0 disables it)';
  if (parseLockTime(text) === null) return 'nLockTime must be an integer between 0 and 4294967295';
  return null;
}

export function validateUtxoId(text: string, otherIds: string[] = []): string | null {
  if (!text.trim()) return 'Enter a UTXO id';
  const parsed = parseUtxoId(text);
  if (!parsed) return 'Expected format: <64 hex chars>:<vout>';
  const normalized = `${parsed.txid}:${parsed.vout}`;
  if (otherIds.includes(normalized)) return 'Duplicate UTXO: already spent by another input';
  return null;
}

export function validateAmount(text: string): string | null {
  if (!text.trim()) return 'Enter an amount in sats';
  if (parseAmount(text) === null) return 'Amount must be a whole number of sats (at least 1)';
  return null;
}

export function validateInputPathSuffix(text: string): string | null {
  if (!text.trim()) return 'Enter a derivation path suffix';
  if (!parseInputPathSuffix(text)) {
    return 'Expected format: <account>h/<change>/<address_index> with change 0 or 1 (e.g. 0h/0/5)';
  }
  return null;
}

export function validateSequence(text: string): string | null {
  if (!text.trim()) return 'Enter an nSequence';
  if (parseSequence(text) === null) {
    return 'nSequence must be an integer or 0x-hex up to 0xffffffff';
  }
  return null;
}

/** BIP84 receive or change path: m/84h/0h/<account>h/<0|1>/<address_index>. */
export function parseBip84Path(
  text: string
): { account: number; change: number; addressIndex: number } | null {
  const match = /^m\/84[h']\/0[h']\/(\d+)[h']\/([01])\/(\d+)$/.exec(text.trim());
  if (!match) return null;
  const account = Number(match[1]);
  const change = Number(match[2]);
  const addressIndex = Number(match[3]);
  if (account > MAX_HARDENED_INDEX || addressIndex > MAX_HARDENED_INDEX) return null;
  return { account, change, addressIndex };
}

export function validateBip84Path(text: string): string | null {
  if (!text.trim()) return 'Enter a BIP84 derivation path';
  if (!parseBip84Path(text)) {
    return 'Expected format: m/84h/0h/<account>h/<0|1>/<address_index>';
  }
  return null;
}

export function validateOutputDest(text: string): string | null {
  const trimmed = text.trim();
  if (!trimmed) return 'Enter an address or BIP84 derivation path';
  if (parseOutputDest(trimmed)) return null;
  if (/^m\//i.test(trimmed)) {
    return 'Unsupported derivation path: only BIP84 paths m/84h/0h/<account>h/<0|1>/<address_index> are supported';
  }
  return 'Invalid Bitcoin address';
}

/**
 * Amount validator for the last output row, which additionally enforces that
 * the transaction does not spend more than the inputs provide.
 */
export function validateLastOutputAmount(
  text: string,
  totalIn: bigint | null,
  totalOtherOutputs: bigint | null
): string | null {
  const base = validateAmount(text);
  if (base) return base;
  if (totalIn === null || totalOtherOutputs === null) return null; // other fields incomplete
  const amount = parseAmount(text)!;
  const totalOut = totalOtherOutputs + amount;
  if (totalOut > totalIn) {
    return `Total outputs (${totalOut} sats) exceed total inputs (${totalIn} sats)`;
  }
  return null;
}
