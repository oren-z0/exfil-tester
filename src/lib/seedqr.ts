/**
 * Standard SeedQR: the BIP-39 word indices of the mnemonic, zero-padded to four
 * digits and concatenated. Encoded as a numeric-mode QR it can be scanned by both
 * SeedSigner and Specter DIY to load a seed.
 * Spec: https://github.com/SeedSigner/seedsigner/blob/dev/docs/seed_qr/README.md
 */
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { mnemonicToEntropy } from '@scure/bip39';

export type SeedQrFormat = 'standard' | 'compact';

/** Compact SeedQR stores the mnemonic's raw entropy, without the BIP-39 checksum. */
export function compactSeedQrBytes(mnemonic: string): Uint8Array {
  return mnemonicToEntropy(mnemonic.trim().toLowerCase().split(/\s+/).join(' '), wordlist);
}

export function seedQrDigits(mnemonic: string): string {
  const words = mnemonic.trim().toLowerCase().split(/\s+/);
  return words
    .map((word) => {
      const index = wordlist.indexOf(word);
      if (index < 0) throw new Error(`Unknown BIP-39 word: ${word}`);
      return String(index).padStart(4, '0');
    })
    .join('');
}

/** Inverse of {@link seedQrDigits}; used by tests. */
export function mnemonicFromSeedQrDigits(digits: string): string {
  if (digits.length % 4 !== 0) throw new Error('SeedQR digit stream length must be a multiple of 4');
  const words: string[] = [];
  for (let i = 0; i < digits.length; i += 4) {
    const index = Number(digits.slice(i, i + 4));
    if (!Number.isInteger(index) || index >= wordlist.length) {
      throw new Error(`Invalid word index: ${digits.slice(i, i + 4)}`);
    }
    words.push(wordlist[index]);
  }
  return words.join(' ');
}
