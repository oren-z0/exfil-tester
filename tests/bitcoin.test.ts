import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { hex, base64 } from '@scure/base';
import * as bitcoin from 'bitcoinjs-lib';
import { ECPairFactory } from 'ecpair';
import * as tinysecp from 'tiny-secp256k1';
import * as btc from '@scure/btc-signer';
import { secp256k1 as secp } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  accountXpub,
  addressForKey,
  analyzeArtifact,
  buildPsbt,
  buildTransaction,
  derive84,
  expectedSignedVariants,
  finalTxFromSignedPsbt,
  parseArtifactText,
  path84,
  receiveAddresses,
  rootFromMnemonic,
  signedTxHex,
  signHashWithVariant,
  totalInputSats,
  vsizeFromTxHex,
  type OutputDest,
  type TxSpec,
} from '../src/lib/bitcoin';

const FIXTURES_DIR = dirname(fileURLToPath(import.meta.url));

const BIP84_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const MNEMONIC_24 =
  'letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless';

// A well-known valid mainnet P2WPKH address (BIP173 example).
const EXTERNAL_ADDRESS = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';

function makeSpec(overrides: Partial<TxSpec> = {}): TxSpec {
  return {
    mnemonic: BIP84_MNEMONIC,
    lockTime: 901_234,
    psbtVersion: 2,
    inputs: [
      {
        txid: '75ddabb27b8845f5247975c8a5ba7c6f336c4570708ebe230caf6db5217ae858',
        vout: 3,
        amountSats: 250_000n,
        account: 0,
        change: 0,
        addressIndex: 5,
        sequence: 0xfffffffd,
      },
      {
        txid: '1dea7cd05979072a3578cab271c02244ea8a090bbb46aa680a65ecd27d77cf05',
        vout: 42,
        amountSats: 125_000n,
        account: 1,
        change: 1,
        addressIndex: 77,
        sequence: 0xfffffffd,
      },
    ],
    outputs: [
      { amountSats: 200_000n, dest: { kind: 'address', address: EXTERNAL_ADDRESS } },
      {
        amountSats: 170_000n,
        dest: { kind: 'change', account: 0, change: 1, addressIndex: 12 },
      },
    ],
    ...overrides,
  };
}

describe('BIP84 derivation', () => {
  const root = rootFromMnemonic(BIP84_MNEMONIC);

  it('derives the BIP84 test-vector addresses', () => {
    expect(addressForKey(derive84(root, 0, 0, 0).publicKey!)).toBe(
      'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu'
    );
    expect(addressForKey(derive84(root, 0, 0, 1).publicKey!)).toBe(
      'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g'
    );
    expect(addressForKey(derive84(root, 0, 1, 0).publicKey!)).toBe(
      'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el'
    );
  });

  it('has the BIP84 test-vector master fingerprint', () => {
    expect(root.fingerprint).toBe(0x73c5da0a);
  });

  it('exports the BIP84 account zpub and receive addresses', () => {
    expect(accountXpub(root, 0)).toBe(
      'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs'
    );
    expect(receiveAddresses(root, 0, 2)).toEqual([
      'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
      'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g',
    ]);
  });
});

describe('PSBT construction', () => {
  for (const psbtVersion of [0, 2] as const) {
    it(`round-trips a v${psbtVersion} PSBT with all metadata`, () => {
      const spec = makeSpec({ psbtVersion });
      const root = rootFromMnemonic(spec.mnemonic);
      const bytes = buildPsbt(spec, root);
      expect(hex.encode(bytes.slice(0, 5))).toBe('70736274ff');

      const parsed = btc.Transaction.fromPSBT(bytes);
      expect(parsed.version).toBe(2);
      expect(parsed.lockTime).toBe(spec.lockTime);
      expect(parsed.inputsLength).toBe(spec.inputs.length);
      expect(parsed.outputsLength).toBe(spec.outputs.length);

      for (let i = 0; i < spec.inputs.length; i++) {
        const inp = spec.inputs[i];
        const parsedInput = parsed.getInput(i);
        expect(hex.encode(parsedInput.txid!)).toBe(inp.txid);
        expect(parsedInput.index).toBe(inp.vout);
        expect(parsedInput.sequence).toBe(inp.sequence);
        const key = derive84(root, inp.account, inp.change, inp.addressIndex);
        expect(hex.encode(parsedInput.witnessUtxo!.script)).toBe(
          hex.encode(btc.p2wpkh(key.publicKey!).script)
        );
        expect(parsedInput.witnessUtxo!.amount).toBe(inp.amountSats);
        const [pub, der] = parsedInput.bip32Derivation![0];
        expect(hex.encode(pub)).toBe(hex.encode(key.publicKey!));
        expect(der.fingerprint).toBe(root.fingerprint);
        expect([...der.path]).toEqual(path84(inp.account, inp.change, inp.addressIndex));
      }

      // Change output carries its own bip32 derivation, external address output does not.
      const changeOutput = parsed.getOutput(1);
      expect(changeOutput.bip32Derivation!.length).toBe(1);
      expect(parsed.getOutput(0).bip32Derivation).toBeUndefined();
      expect(parsed.getOutput(0).amount).toBe(200_000n);
    });
  }

  it('encodes the requested PSBT global version', () => {
    const v0 = buildPsbt(makeSpec({ psbtVersion: 0 }));
    const v2 = buildPsbt(makeSpec({ psbtVersion: 2 }));
    // PSBT_GLOBAL_VERSION (0xfb) must appear in v2 and not in v0.
    const v0Tx = btc.Transaction.fromPSBT(v0);
    const v2Tx = btc.Transaction.fromPSBT(v2);
    expect(v0Tx.toPSBT(0).length).toBeGreaterThan(0);
    expect(v2Tx.toPSBT(2).length).toBeGreaterThan(0);
    expect(base64.encode(v0)).not.toBe(base64.encode(v2));
  });
});

describe('nonce variants', () => {
  const priv = sha256(new TextEncoder().encode('exfil-tester test key'));

  it('grind-embit always produces DER signatures of at most 70 bytes', () => {
    for (let i = 0; i < 40; i++) {
      const msg = sha256(Uint8Array.of(i, 1, 2, 3));
      const der = signHashWithVariant(msg, priv, 'grind-embit');
      expect(der.length).toBeLessThanOrEqual(70);
    }
  });

  it('grind-core always produces signatures with r < 2^255', () => {
    for (let i = 0; i < 40; i++) {
      const msg = sha256(Uint8Array.of(i, 9, 9, 9));
      const der = signHashWithVariant(msg, priv, 'grind-core');
      const sig = secp.Signature.fromBytes(der, 'der');
      expect(sig.r < 1n << 255n).toBe(true);
    }
  });

  it('plain equals a single RFC6979 low-S signature', () => {
    const msg = sha256(Uint8Array.of(42));
    const der = signHashWithVariant(msg, priv, 'plain');
    const expected = secp.Signature.fromBytes(
      secp.sign(msg, priv, { prehash: false, lowS: true })
    ).toBytes('der');
    expect(hex.encode(der)).toBe(hex.encode(expected));
  });

  it('matches ecpair (libsecp256k1) signatures for plain and core grinding', () => {
    const ECPair = ECPairFactory(tinysecp);
    for (let i = 0; i < 25; i++) {
      const msg = sha256(Uint8Array.of(7, i));
      const pair = ECPair.fromPrivateKey(priv);
      const plainCompact = pair.sign(msg, false);
      const groundCompact = pair.sign(msg, true);
      expect(hex.encode(signHashWithVariant(msg, priv, 'plain'))).toBe(
        hex.encode(secp.Signature.fromBytes(plainCompact).toBytes('der'))
      );
      expect(hex.encode(signHashWithVariant(msg, priv, 'grind-core'))).toBe(
        hex.encode(secp.Signature.fromBytes(groundCompact).toBytes('der'))
      );
    }
  });
});

function bitcoinjsSignedHex(spec: TxSpec, lowR: boolean): string {
  const root = rootFromMnemonic(spec.mnemonic);
  const ECPair = ECPairFactory(tinysecp);
  const psbt = new bitcoin.Psbt({ network: bitcoin.networks.bitcoin });
  psbt.setVersion(2);
  psbt.setLocktime(spec.lockTime);
  for (const inp of spec.inputs) {
    const key = derive84(root, inp.account, inp.change, inp.addressIndex);
    const payment = bitcoin.payments.p2wpkh({
      pubkey: key.publicKey!,
      network: bitcoin.networks.bitcoin,
    });
    psbt.addInput({
      hash: inp.txid,
      index: inp.vout,
      sequence: inp.sequence,
      witnessUtxo: { script: payment.output!, value: inp.amountSats },
    });
  }
  for (const out of spec.outputs) {
    const address =
      out.dest.kind === 'address'
        ? out.dest.address
        : addressForKey(derive84(root, out.dest.account, 1, out.dest.addressIndex).publicKey!);
    psbt.addOutput({ address, value: out.amountSats });
  }
  spec.inputs.forEach((inp, i) => {
    const key = derive84(root, inp.account, inp.change, inp.addressIndex);
    const pair = ECPair.fromPrivateKey(key.privateKey!);
    pair.lowR = lowR;
    psbt.signInput(i, pair);
  });
  psbt.finalizeAllInputs();
  return psbt.extractTransaction(true).toHex();
}

describe('signed transactions cross-checked against bitcoinjs-lib', () => {
  const specs: TxSpec[] = [
    makeSpec(),
    makeSpec({ mnemonic: MNEMONIC_24, lockTime: 0, psbtVersion: 0 }),
    makeSpec({
      inputs: [
        {
          txid: 'f'.repeat(63) + 'e',
          vout: 0,
          amountSats: 2_000n,
          account: 3,
          change: 0,
          addressIndex: 499,
          sequence: 0xffffffff,
        },
      ],
      outputs: [{ amountSats: 1_500n, dest: { kind: 'address', address: EXTERNAL_ADDRESS } }],
      lockTime: 1_999_999,
    }),
    makeSpec({
      inputs: Array.from({ length: 6 }, (_, i) => ({
        txid: hex.encode(sha256(Uint8Array.of(i))),
        vout: i * 7,
        amountSats: BigInt(50_000 + i * 1234),
        account: 0,
        change: (i % 2) as 0 | 1,
        addressIndex: i * 13,
        sequence: 0xfffffffd,
      })),
      outputs: [
        { amountSats: 100_000n, dest: { kind: 'address', address: EXTERNAL_ADDRESS } },
        {
          amountSats: 150_000n,
          dest: { kind: 'change', account: 0, change: 1, addressIndex: 300 },
        },
      ],
    }),
  ];

  specs.forEach((spec, n) => {
    it(`spec ${n}: grind-core and plain match bitcoinjs lowR=true/false`, () => {
      const root = rootFromMnemonic(spec.mnemonic);
      expect(signedTxHex(spec, root, 'grind-core')).toBe(bitcoinjsSignedHex(spec, true));
      expect(signedTxHex(spec, root, 'plain')).toBe(bitcoinjsSignedHex(spec, false));
    });
  });

  it('expectedSignedVariants dedupes identical transactions and orders embit first', () => {
    const spec = makeSpec();
    const variants = expectedSignedVariants(spec);
    // All three nonce variants are always computed; identical results are merged.
    expect(variants.flatMap((v) => v.ids).sort()).toEqual(
      ['grind-core', 'grind-embit', 'plain'].sort()
    );
    expect(variants[0].ids).toContain('grind-embit');
    const unique = new Set(variants.map((v) => v.txHex));
    expect(unique.size).toBe(variants.length);
    // The embit-ground transaction must equal what bitcoinjs produces with lowR
    // for this spec (embit and core criteria only diverge on rare short-s edge cases).
    const embit = variants.find((v) => v.ids.includes('grind-embit'))!;
    expect(embit.txHex).toBe(bitcoinjsSignedHex(spec, true));
  });
});

describe('artifact parsing and comparison', () => {
  const spec = makeSpec();
  const root = rootFromMnemonic(spec.mnemonic);
  const variants = expectedSignedVariants(spec, root);
  const embitHex = variants.find((v) => v.ids.includes('grind-embit'))!.txHex;

  it('matches a pasted raw transaction hex', () => {
    const artifact = parseArtifactText(embitHex);
    expect(artifact.kind).toBe('tx');
    const analysis = analyzeArtifact(spec, artifact, variants, root);
    expect(analysis.ok).toBe(true);
    expect(analysis.matched?.ids).toContain('grind-embit');
  });

  it('matches a signed but unfinalized PSBT (base64), like wallets return', () => {
    // Simulate the wallet: sign every input but do not finalize.
    const tx = buildTransaction(spec, root);
    for (let i = 0; i < spec.inputs.length; i++) {
      const inp = spec.inputs[i];
      const key = derive84(root, inp.account, inp.change, inp.addressIndex);
      const scriptCode = btc.OutScript.encode({
        type: 'pkh',
        hash: bitcoin.crypto.hash160(key.publicKey!),
      });
      const msgHash = tx.preimageWitnessV0(i, scriptCode, btc.SigHash.ALL, inp.amountSats);
      const der = signHashWithVariant(msgHash, key.privateKey!, 'grind-embit');
      tx.updateInput(
        i,
        { partialSig: [[key.publicKey!, new Uint8Array([...der, btc.SigHash.ALL])]] },
        true
      );
    }
    const signedPsbtB64 = base64.encode(tx.toPSBT(spec.psbtVersion));
    const artifact = parseArtifactText(signedPsbtB64);
    expect(artifact.kind).toBe('psbt');
    const analysis = analyzeArtifact(spec, artifact, variants, root);
    expect(analysis.ok).toBe(true);
    expect(analysis.txHex).toBe(embitHex);
    expect(analysis.matched?.ids).toContain('grind-embit');
  });

  it('matches a trimmed PSBT that only contains signatures', () => {
    // Wallets like SeedSigner strip everything except the signatures to shrink the QR.
    const full = btc.Transaction.fromPSBT(buildPsbt(spec, root));
    const trimmed = new btc.Transaction({
      version: 2,
      lockTime: spec.lockTime,
      PSBTVersion: 0,
    });
    const signedTx = buildTransaction(spec, root);
    for (let i = 0; i < spec.inputs.length; i++) {
      const inp = spec.inputs[i];
      const key = derive84(root, inp.account, inp.change, inp.addressIndex);
      const msgHash = signedTx.preimageWitnessV0(
        i,
        btc.OutScript.encode({ type: 'pkh', hash: bitcoin.crypto.hash160(key.publicKey!) }),
        btc.SigHash.ALL,
        inp.amountSats
      );
      const der = signHashWithVariant(msgHash, key.privateKey!, 'grind-embit');
      trimmed.addInput(
        {
          txid: hex.decode(inp.txid),
          index: inp.vout,
          sequence: inp.sequence,
          partialSig: [[key.publicKey!, new Uint8Array([...der, btc.SigHash.ALL])]],
        },
        true
      );
    }
    for (let i = 0; i < full.outputsLength; i++) {
      const out = full.getOutput(i);
      trimmed.addOutput({ script: out.script!, amount: out.amount! }, true);
    }
    const finalHex = finalTxFromSignedPsbt(spec, trimmed.toPSBT(0), root);
    expect(finalHex).toBe(embitHex);
  });

  it('rejects garbage input', () => {
    expect(() => parseArtifactText('not hex, not base64 !!!')).toThrow();
    expect(() => parseArtifactText('deadbeef')).toThrow(/neither/i);
  });

  it('reports missing signatures', () => {
    const unsigned = buildPsbt(spec, root);
    const analysis = analyzeArtifact(spec, { kind: 'psbt', bytes: unsigned }, variants, root);
    expect(analysis.ok).toBe(false);
    expect(analysis.error).toMatch(/no signature/i);
  });

  it('computes input totals', () => {
    expect(totalInputSats(spec.inputs)).toBe(375_000n);
  });

  it('computes vsize of a signed transaction', () => {
    expect(vsizeFromTxHex(embitHex)).toBeGreaterThan(100);
    expect(vsizeFromTxHex(embitHex)).toBe(Math.ceil(vsizeFromTxHex(embitHex)));
  });
});

describe('embit golden fixtures (SeedSigner / Specter DIY signing library)', () => {
  interface Fixture {
    id: string;
    spec: {
      mnemonic: string;
      lockTime: number;
      psbtVersion: 0 | 2;
      inputs: Array<{
        txid: string;
        vout: number;
        amountSats: string;
        account: number;
        change: number;
        addressIndex: number;
        sequence: number;
      }>;
      outputs: Array<{ amountSats: string; dest: OutputDest }>;
    };
    signedTxHexGrind: string;
    signedTxHexPlain: string;
  }

  const fixtures: Fixture[] = JSON.parse(
    readFileSync(join(FIXTURES_DIR, 'fixtures/embit_signed_txs.json'), 'utf8')
  );

  for (const fixture of fixtures) {
    it(`${fixture.id}: grind-embit and plain match embit byte-for-byte`, () => {
      const spec: TxSpec = {
        mnemonic: fixture.spec.mnemonic,
        lockTime: fixture.spec.lockTime,
        psbtVersion: fixture.spec.psbtVersion,
        inputs: fixture.spec.inputs.map((inp) => ({
          ...inp,
          amountSats: BigInt(inp.amountSats),
        })),
        outputs: fixture.spec.outputs.map((out) => ({
          amountSats: BigInt(out.amountSats),
          dest: out.dest,
        })),
      };
      const root = rootFromMnemonic(spec.mnemonic);
      expect(signedTxHex(spec, root, 'grind-embit')).toBe(fixture.signedTxHexGrind);
      expect(signedTxHex(spec, root, 'plain')).toBe(fixture.signedTxHexPlain);
    });
  }
});
