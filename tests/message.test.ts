import { describe, expect, it } from 'vitest';
import { base64, hex } from '@scure/base';
import { secp256k1 as secp } from '@noble/curves/secp256k1.js';
import {
  addressForKey,
  analyzeSignedMessage,
  bitcoinMessageHash,
  derive84,
  expectedSignedMessages,
  parseSignedMessage,
  pathString,
  rootFromMnemonic,
  signBitcoinMessage,
  signMessageQrText,
} from '../src/lib/bitcoin';
import { parseBip84Path, validateBip84Path } from '../src/lib/validators';

const MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

describe('BIP84 message path', () => {
  it('accepts receive and change paths, including h and apostrophe', () => {
    expect(parseBip84Path('m/84h/0h/0h/0/0')).toEqual({ account: 0, change: 0, addressIndex: 0 });
    expect(parseBip84Path("m/84'/0'/2'/1/7")).toEqual({ account: 2, change: 1, addressIndex: 7 });
    expect(parseBip84Path('m/84h/0h/0h/2/0')).toBeNull();
    expect(validateBip84Path('not a path')).toMatch(/Expected format/);
  });

  it('derives the BIP84 first receive address', () => {
    const root = rootFromMnemonic(MNEMONIC);
    const path = parseBip84Path('m/84h/0h/0h/0/0')!;
    const address = addressForKey(derive84(root, path.account, path.change, path.addressIndex).publicKey!);
    expect(address).toBe('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
  });
});

describe('signmessage QR', () => {
  it('uses the Specter / SeedSigner payload', () => {
    const path = parseBip84Path('m/84h/0h/0h/1/3')!;
    expect(signMessageQrText(pathString(path.account, path.change, path.addressIndex), 'hello world')).toBe(
      'signmessage m/84h/0h/0h/1/3 ascii:hello world'
    );
  });
});

describe('BIP-137 P2WPKH message signatures', () => {
  const root = rootFromMnemonic(MNEMONIC);
  const path = { account: 0, change: 0, addressIndex: 0 };
  const key = derive84(root, 0, 0, 0);

  it('hashes the Bitcoin signed-message envelope', () => {
    // Double SHA-256 of "\x18Bitcoin Signed Message:\n" || compactSize("hi") || "hi".
    expect(hex.encode(bitcoinMessageHash('hi'))).toBe(
      'd6ae6e36c4620c5ed374b7c89e3bbfbb951c860ea062951c3da4b1e93b4fc7d3'
    );
  });

  it('does not sign an empty message', () => {
    expect(expectedSignedMessages('', root, path)).toEqual([]);
    expect(() => signBitcoinMessage('', key.privateKey!, 'plain')).toThrow(/empty message/i);
  });

  it('recovers the same compressed pubkey and uses a P2WPKH header', () => {
    const signature = signBitcoinMessage('Exfil tester', key.privateKey!, 'plain');
    const raw = base64.decode(signature);
    expect(raw.length).toBe(65);
    expect(raw[0]).toBeGreaterThanOrEqual(39);
    expect(raw[0]).toBeLessThanOrEqual(42);
    const recovered = secp.Signature.fromBytes(
      Uint8Array.of(raw[0] - 39, ...raw.subarray(1)),
      'recovered'
    );
    const pub = recovered.recoverPublicKey(bitcoinMessageHash('Exfil tester')).toBytes(true);
    expect(hex.encode(pub)).toBe(hex.encode(key.publicKey!));
  });

  it('lists low-R grinding and plain RFC 6979, deduped when they coincide', () => {
    let sawSplit = false;
    let sawMatch = false;
    for (let i = 0; i < 30 && !(sawSplit && sawMatch); i++) {
      const variants = expectedSignedMessages(`message ${i}`, root, path);
      const p2wpkh = variants.filter((v) => v.header === 'p2wpkh');
      const electrum = variants.find((v) => v.header === 'p2pkh-compressed');
      expect(electrum).toBeTruthy();
      expect(electrum!.wallets).toContain('SeedSigner');
      expect(electrum!.wallets).toContain('Specter DIY');
      expect(electrum!.wallets).toContain('Krux');
      const rawElectrum = base64.decode(electrum!.signature);
      expect(rawElectrum[0]).toBeGreaterThanOrEqual(31);
      expect(rawElectrum[0]).toBeLessThanOrEqual(34);
      const labels = p2wpkh.map((v) => v.label);
      if (p2wpkh.length === 1) {
        sawMatch = true;
        expect(labels[0]).toContain('RFC 6979 + low-R grinding');
        expect(labels[0]).toContain('RFC 6979 plain');
        expect(p2wpkh[0].wallets).toContain('bitcoinjs-lib with lowR');
        expect(p2wpkh[0].wallets).not.toContain('SeedSigner');
        expect(p2wpkh[0].wallets).not.toContain('Bitcoin Core');
        expect(p2wpkh[0].wallets).toContain('trezor-crypto family');
      } else {
        sawSplit = true;
        expect(p2wpkh.length).toBeGreaterThanOrEqual(2);
        expect(labels.some((l) => l.startsWith('RFC 6979 + low-R grinding'))).toBe(true);
        expect(labels.some((l) => l.includes('RFC 6979 plain'))).toBe(true);
        for (const variant of p2wpkh) {
          if (!variant.ids.includes('plain')) {
            const raw = base64.decode(variant.signature);
            expect(raw[1] < 0x80).toBe(true);
          }
        }
      }
      const analysis = analyzeSignedMessage(variants[0].signature, variants);
      expect(analysis.matched?.signature).toBe(variants[0].signature);
    }
    expect(sawSplit).toBe(true);
    expect(sawMatch).toBe(true);
  });

  it('parses base64, hex, whitespace, and an armored blob into canonical base64', () => {
    const signature = signBitcoinMessage('parse me', key.privateKey!, 'grind-core');
    const raw = base64.decode(signature);
    expect(parseSignedMessage(`\n${signature}\n`)).toBe(signature);
    expect(parseSignedMessage(hex.encode(raw))).toBe(signature);
    expect(parseSignedMessage(`0x${hex.encode(raw)}`)).toBe(signature);
    const armored = `-----BEGIN BITCOIN SIGNED MESSAGE-----\nparse me\n-----BEGIN SIGNATURE-----\n${signature}\n-----END BITCOIN SIGNED MESSAGE-----`;
    expect(parseSignedMessage(armored)).toBe(signature);
    expect(() => parseSignedMessage('not a signature')).toThrow(/neither/i);
  });
});
