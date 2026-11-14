import { describe, expect, it } from 'vitest';
import { hex } from '@scure/base';
import jsQR from 'jsqr';
import { compactSeedQrBytes, mnemonicFromSeedQrDigits, seedQrDigits } from '../src/lib/seedqr';
import { renderQr } from '../src/lib/qr';
import { cborDecodeBytes, cborEncodeBytes, MultiQrDecoder, psbtToUrFrames } from '../src/lib/urqr';
import {
  MIN_TOTAL_FOR_RANDOM_OUTPUTS,
  randInt,
  randomBc1qAddress,
  randomInputRow,
  randomInputRows,
  randomOutputRows,
} from '../src/lib/random';
import {
  parseAmount,
  parseInputPathSuffix,
  parseOutputDest,
  parseSequence,
  parseUtxoId,
  validateLastOutputAmount,
  validateMnemonicText,
  validateOutputDest,
  validateSequence,
  validateUtxoId,
} from '../src/lib/validators';

describe('SeedQR', () => {
  it('encodes word indices as zero-padded 4-digit groups', () => {
    const mnemonic =
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
    // "abandon" is index 0, "about" is index 3.
    expect(seedQrDigits(mnemonic)).toBe('0000'.repeat(11) + '0003');
  });

  it('encodes the SeedSigner docs example', () => {
    // From https://github.com/SeedSigner/seedsigner/blob/dev/docs/seed_qr/README.md
    const mnemonic =
      'vacuum bridge buddy supreme exclude milk consider tail expand wasp pattern nuclear';
    expect(seedQrDigits(mnemonic)).toBe('192402220235174306311124037817700641198012901210');
  });

  it('round-trips', () => {
    const mnemonic =
      'letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless';
    expect(mnemonicFromSeedQrDigits(seedQrDigits(mnemonic))).toBe(mnemonic);
  });

  // Published Compact SeedQR vectors, including bytes that text encoders can corrupt.
  const vectors = [
    {
      mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
      entropy: '00000000000000000000000000000000',
      standardVersion: 2,
      compactVersion: 1,
    },
    {
      mnemonic: 'vocal tray giggle tool duck letter category pattern train magnet excite swamp',
      entropy: 'f55cf587f2543d01090d0ae710bd3b6d',
      standardVersion: 2,
      compactVersion: 1,
    },
    {
      mnemonic: 'attack pizza motion avocado network gather crop fresh patrol unusual wild holiday candy pony ranch winter theme error hybrid van cereal salon goddess expire',
      entropy: '0e74b64107f94cc0ccfae6a13dcbec3662154fec67e0e00999c07892597d190a',
      standardVersion: 3,
      compactVersion: 2,
    },
  ];

  it.each(vectors)('encodes Compact SeedQR entropy $entropy', ({ mnemonic, entropy }) => {
    expect(hex.encode(compactSeedQrBytes(mnemonic))).toBe(entropy);
  });

  it.each(vectors)('renders and decodes both formats for $entropy', async (vector) => {
    // Capture the real QR renderer's pixels without requiring a browser canvas.
    let pixels: Uint8ClampedArray = new Uint8ClampedArray(0);
    const canvas = {
      width: 0,
      height: 0,
      style: {},
      getContext: () => ({
        createImageData: (width: number, height: number) => ({
          data: new Uint8ClampedArray(width * height * 4),
        }),
        clearRect: () => {},
        putImageData: (image: { data: Uint8ClampedArray }) => { pixels = image.data; },
      }),
    };
    // Switch back to standard on the same canvas as well.
    for (const format of ['standard', 'compact', 'standard']) {
      const payload = format === 'compact'
        ? compactSeedQrBytes(vector.mnemonic)
        : seedQrDigits(vector.mnemonic);
      await renderQr(canvas as unknown as HTMLCanvasElement, payload, 240);
      const decoded = jsQR(pixels, canvas.width, canvas.height);
      expect(decoded).not.toBeNull();
      expect(decoded!.version).toBe(format === 'compact' ? vector.compactVersion : vector.standardVersion);
      if (format === 'compact') {
        expect(hex.encode(Uint8Array.from(decoded!.binaryData))).toBe(vector.entropy);
      } else {
        expect(mnemonicFromSeedQrDigits(decoded!.data)).toBe(vector.mnemonic);
      }
    }
  });
});

describe('CBOR byte strings', () => {
  it('round-trips various lengths', () => {
    for (const len of [0, 1, 23, 24, 255, 256, 65535, 65536, 70000]) {
      const data = new Uint8Array(len).map((_, i) => i & 0xff);
      expect(hex.encode(cborDecodeBytes(cborEncodeBytes(data)))).toBe(hex.encode(data));
    }
  });
});

describe('UR animated QR', () => {
  it('round-trips a multi-fragment PSBT through the fountain decoder', () => {
    const psbt = new Uint8Array(700).map((_, i) => (i * 7) & 0xff);
    psbt.set([0x70, 0x73, 0x62, 0x74, 0xff], 0);
    const frames = psbtToUrFrames(psbt, 50);
    expect(frames.length).toBeGreaterThan(5);
    expect(frames[0].toLowerCase().startsWith('ur:crypto-psbt/')).toBe(true);
    const decoder = new MultiQrDecoder();
    let status = { done: false, progress: 0 };
    // Feed uppercased (QR alphanumeric mode) and slightly out of order.
    const shuffled = [...frames.slice(3), ...frames.slice(0, 3)];
    for (const frame of shuffled) {
      status = decoder.feed(frame.toUpperCase());
      if (status.done) break;
    }
    expect(status.done).toBe(true);
    expect(decoder.result?.kind).toBe('bytes');
    expect(hex.encode((decoder.result as { bytes: Uint8Array }).bytes)).toBe(hex.encode(psbt));
  });

  it('handles single-fragment URs', () => {
    const psbt = new Uint8Array([0x70, 0x73, 0x62, 0x74, 0xff, 1, 2, 3]);
    const frames = psbtToUrFrames(psbt, 200);
    expect(frames.length).toBe(1);
    const decoder = new MultiQrDecoder();
    const status = decoder.feed(frames[0]);
    expect(status.done).toBe(true);
    expect(hex.encode((decoder.result as { bytes: Uint8Array }).bytes)).toBe(hex.encode(psbt));
  });

  it('reassembles Specter pMofN chunks in any order and reports progress', () => {
    const payload = 'cHNidP8BAgQCAAAAAQMEAAAAAAEEAQEBBQEC';
    const chunks = [payload.slice(0, 12), payload.slice(12, 24), payload.slice(24)];
    const decoder = new MultiQrDecoder();
    let status = decoder.feed(`p2of3 ${chunks[1]}`);
    expect(status.done).toBe(false);
    expect(status.progress).toBeCloseTo(1 / 3);
    status = decoder.feed(`p2of3 ${chunks[1]}`); // duplicate frame
    expect(status.progress).toBeCloseTo(1 / 3);
    status = decoder.feed(`p1of3 ${chunks[0]}`);
    expect(status.progress).toBeCloseTo(2 / 3);
    status = decoder.feed(`p3of3 ${chunks[2]}`);
    expect(status.done).toBe(true);
    expect(decoder.result).toEqual({ kind: 'text', text: payload });
  });

  it('treats other payloads as static single QRs', () => {
    const decoder = new MultiQrDecoder();
    const status = decoder.feed('deadbeef');
    expect(status.done).toBe(true);
    expect(decoder.result).toEqual({ kind: 'text', text: 'deadbeef' });
  });
});

describe('random generators', () => {
  it('randInt covers the inclusive range', () => {
    const seen = new Set<number>();
    for (let i = 0; i < 500; i++) seen.add(randInt(1, 3));
    expect([...seen].sort()).toEqual([1, 2, 3]);
  });

  it('randInt handles spans larger than 2^32 without hanging', () => {
    // This is the failure mode that froze "generate random outputs" when the
    // summed input amounts exceeded ~4.29e9 sats.
    for (let i = 0; i < 20; i++) {
      const value = randInt(600, 8_000_000_000 - 742);
      expect(value).toBeGreaterThanOrEqual(600);
      expect(value).toBeLessThanOrEqual(8_000_000_000 - 742);
    }
  });

  it('random input rows follow the spec ranges', () => {
    for (let i = 0; i < 50; i++) {
      const row = randomInputRow();
      const utxo = parseUtxoId(row.utxoId)!;
      expect(utxo.vout).toBeGreaterThanOrEqual(0);
      expect(utxo.vout).toBeLessThanOrEqual(100);
      const amount = parseAmount(row.amount)!;
      expect(amount >= 2_000n && amount <= 1_000_000_000n).toBe(true);
      const path = parseInputPathSuffix(row.pathSuffix)!;
      expect(path.account).toBe(0);
      expect([0, 1]).toContain(path.change);
      expect(path.addressIndex).toBeGreaterThanOrEqual(0);
      expect(path.addressIndex).toBeLessThanOrEqual(500);
      expect(row.sequence).toBe('0xfffffffd');
    }
    const rows = randomInputRows();
    expect(rows.length).toBeGreaterThanOrEqual(2);
    expect(rows.length).toBeLessThanOrEqual(10);
  });

  it('random output rows respect the fee-simulation algorithm', () => {
    const totals = [
      ...Array.from({ length: 40 }, () => BigInt(randInt(MIN_TOTAL_FOR_RANDOM_OUTPUTS, 2_000_000))),
      // Large totals used to hang the old 32-bit randInt rejection sampler.
      ...Array.from({ length: 20 }, () => BigInt(randInt(4_500_000_000, 9_000_000_000))),
    ];
    for (const total of totals) {
      const rows = randomOutputRows(total);
      expect(rows.length).toBe(2);
      const amounts = rows.map((r) => parseAmount(r.amount)!);
      const sum = amounts[0] + amounts[1];
      const fee = total - sum;
      expect(fee >= 141n && fee <= 5_000n).toBe(true);
      for (const amount of amounts) expect(amount >= 600n).toBe(true);
      const dests = rows.map((r) => parseOutputDest(r.dest)!);
      const kinds = dests.map((d) => d.kind).sort();
      expect(kinds).toEqual(['address', 'change']);
      const change = dests.find((d) => d.kind === 'change')!;
      if (change.kind === 'change') {
        expect(change.account).toBe(0);
        expect(change.change).toBe(1);
        expect(change.addressIndex).toBeLessThanOrEqual(500);
      }
    }
  });

  it('random bc1q addresses are valid', () => {
    for (let i = 0; i < 20; i++) {
      const address = randomBc1qAddress();
      expect(address.startsWith('bc1q')).toBe(true);
      expect(validateOutputDest(address)).toBeNull();
    }
  });
});

describe('validators', () => {
  it('validates mnemonics', () => {
    expect(
      validateMnemonicText(
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
      )
    ).toBeNull();
    expect(validateMnemonicText('')).toMatch(/enter/i);
    expect(validateMnemonicText('abandon abandon')).toMatch(/12 or 24/);
    expect(validateMnemonicText('abandon '.repeat(11) + 'zzz')).toMatch(/not a BIP-39 word/);
    expect(validateMnemonicText('abandon '.repeat(11) + 'abandon')).toMatch(/checksum/i);
  });

  it('validates UTXO ids and duplicates', () => {
    const txid = 'a'.repeat(64);
    expect(validateUtxoId(`${txid}:5`)).toBeNull();
    expect(validateUtxoId(`${txid}:5`, [`${txid}:5`])).toMatch(/duplicate/i);
    expect(validateUtxoId(`${txid.slice(1)}:5`)).toMatch(/format/i);
    expect(validateUtxoId(`${txid}`)).toMatch(/format/i);
  });

  it('validates sequences in decimal and hex', () => {
    expect(validateSequence('0xfffffffd')).toBeNull();
    expect(validateSequence('4294967293')).toBeNull();
    expect(parseSequence('0xfffffffd')).toBe(0xfffffffd);
    expect(validateSequence('0x1ffffffff')).toMatch(/0xffffffff/);
    expect(validateSequence('nope')).toMatch(/0xffffffff/);
  });

  it('validates output destinations', () => {
    expect(validateOutputDest('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')).toBeNull();
    expect(validateOutputDest('m/84h/0h/0h/1/5')).toBeNull();
    expect(validateOutputDest('m/84h/0h/0h/0/5')).toBeNull();
    expect(parseOutputDest("m/84'/0'/3'/1/9")).toEqual({
      kind: 'change',
      account: 3,
      change: 1,
      addressIndex: 9,
    });
    expect(parseOutputDest('m/84h/0h/2h/0/11')).toEqual({
      kind: 'change',
      account: 2,
      change: 0,
      addressIndex: 11,
    });
    expect(validateOutputDest('m/84h/0h/0h/2/5')).toMatch(/BIP84/i);
    expect(validateOutputDest('m/44h/0h/0h/1/5')).toMatch(/BIP84/i);
    expect(validateOutputDest('bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq')).toMatch(/invalid/i);
    // Testnet addresses are not valid on mainnet.
    expect(validateOutputDest('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx')).toMatch(/invalid/i);
  });

  it('enforces the outputs<=inputs rule on the last row', () => {
    expect(validateLastOutputAmount('1000', 10_000n, 8_000n)).toBeNull();
    expect(validateLastOutputAmount('2000', 10_000n, 8_000n)).toBeNull();
    expect(validateLastOutputAmount('2001', 10_000n, 8_000n)).toMatch(/exceed/i);
    expect(validateLastOutputAmount('2001', null, 8_000n)).toBeNull();
  });
});
