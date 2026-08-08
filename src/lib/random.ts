/** Random generators for the fake transaction data, with the exact ranges from the spec. */
import { generateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { hex } from '@scure/base';
import { encodeWpkhAddress, pathString } from './bitcoin';

export function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

/**
 * Uniform random integer in [min, max], inclusive.
 * Uses BigInt rejection sampling so spans larger than 2^32 (common when summing
 * multi-UTXO amounts up to 1e9 sats each) cannot hang the page.
 */
export function randInt(min: number, max: number): number {
  if (!Number.isSafeInteger(min) || !Number.isSafeInteger(max) || max < min) {
    throw new Error(`Invalid randInt range [${min}, ${max}]`);
  }
  const span = BigInt(max - min + 1);
  const bitLen = span.toString(2).length;
  const byteLen = Math.max(1, Math.ceil(bitLen / 8));
  const bound = 1n << BigInt(byteLen * 8);
  const limit = (bound / span) * span;
  const buf = new Uint8Array(byteLen);
  let value: bigint;
  do {
    crypto.getRandomValues(buf);
    value = 0n;
    for (const byte of buf) value = (value << 8n) | BigInt(byte);
  } while (value >= limit);
  return min + Number(value % span);
}

export function randomMnemonic(words: 12 | 24): string {
  return generateMnemonic(wordlist, words === 12 ? 128 : 256);
}

export function randomLockTime(): number {
  return randInt(900_000, 2_000_000);
}

export function randomTxid(): string {
  return hex.encode(randomBytes(32));
}

export function randomBc1qAddress(): string {
  return encodeWpkhAddress(randomBytes(20));
}

export interface RandomInputRow {
  utxoId: string; // "<txid>:<vout>"
  amount: string; // sats, decimal string
  pathSuffix: string; // "<account>h/<change>/<index>" (after the fixed m/84h/0h/ prefix)
  sequence: string; // hex, e.g. 0xfffffffd
}

export function randomInputRow(): RandomInputRow {
  return {
    utxoId: `${randomTxid()}:${randInt(0, 100)}`,
    amount: String(randInt(2_000, 1_000_000_000)),
    pathSuffix: `0h/${randInt(0, 1)}/${randInt(0, 500)}`,
    sequence: '0xfffffffd',
  };
}

export function randomInputRows(): RandomInputRow[] {
  return Array.from({ length: randInt(2, 10) }, () => randomInputRow());
}

export interface RandomOutputRow {
  amount: string;
  dest: string; // address or m/84h/0h/... derivation path
}

/**
 * The two-output split from the spec: one random-amount payment to a random bc1q
 * address, and one "change minus fee" output to a random change derivation path.
 * Output order is random.
 */
export function randomOutputRows(totalInputSats: bigint): RandomOutputRow[] {
  if (totalInputSats < BigInt(MIN_TOTAL_FOR_RANDOM_OUTPUTS)) {
    throw new Error(
      `Need at least ${MIN_TOTAL_FOR_RANDOM_OUTPUTS} sats of inputs to generate random outputs`
    );
  }
  if (totalInputSats > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error('Total input amount is too large for the random-output generator');
  }
  const total = Number(totalInputSats);
  // Payment: random in [600, total - 742]. Change gets the rest minus a simulated fee.
  const first = randInt(600, total - 742);
  const rest = total - first; // >= 742
  const fee = randInt(141, Math.min(rest - 600, 5_000));
  const second = rest - fee; // >= 600
  const payment: RandomOutputRow = { amount: String(first), dest: randomBc1qAddress() };
  const change: RandomOutputRow = {
    amount: String(second),
    dest: pathString(0, 1, randInt(0, 500)),
  };
  return randInt(0, 1) === 0 ? [payment, change] : [change, payment];
}

/** Minimum total input amount for randomOutputRows to have valid ranges. */
export const MIN_TOTAL_FOR_RANDOM_OUTPUTS = 600 + 742;
