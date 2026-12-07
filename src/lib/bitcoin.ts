/**
 * Core Bitcoin logic: BIP84 derivation, PSBT construction (v0/v2), deterministic
 * signing with the nonce-selection algorithms used by different hardware wallets,
 * finalization, and comparison of wallet-returned artifacts.
 */
import { base58check, base64, hex } from '@scure/base';
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { secp256k1 as secp } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import * as btc from '@scure/btc-signer';
import { SigHash } from '@scure/btc-signer';
import { concatBytes, hash160 } from '@scure/btc-signer/utils.js';

export const HARDENED = 0x80000000;
export const PSBT_MAGIC = Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff); // "psbt\xff"

/** BIP84 / SLIP-0132 version bytes for mainnet native-segwit account xpubs ("zpub"). */
const ZPUB_VERSION = Uint8Array.of(0x04, 0xb2, 0x47, 0x46);
const b58check = base58check(sha256);

export interface InputSpec {
  txid: string; // 64 hex chars, display order (as shown by block explorers)
  vout: number;
  amountSats: bigint;
  account: number;
  change: number; // 0 | 1
  addressIndex: number;
  sequence: number;
}

export type OutputDest =
  | { kind: 'address'; address: string }
  /** Wallet-owned BIP84 output (receive chain 0 or change chain 1). */
  | { kind: 'change'; account: number; change: number; addressIndex: number };

export interface OutputSpec {
  amountSats: bigint;
  dest: OutputDest;
}

export interface TxSpec {
  mnemonic: string;
  lockTime: number;
  psbtVersion: 0 | 2;
  inputs: InputSpec[];
  outputs: OutputSpec[];
}

export function rootFromMnemonic(mnemonic: string): HDKey {
  return HDKey.fromMasterSeed(mnemonicToSeedSync(normalizeMnemonic(mnemonic)));
}

export function normalizeMnemonic(mnemonic: string): string {
  return mnemonic.trim().toLowerCase().split(/\s+/).join(' ');
}

export function derive84(root: HDKey, account: number, change: number, index: number): HDKey {
  return root
    .deriveChild(84 + HARDENED)
    .deriveChild(0 + HARDENED)
    .deriveChild(account + HARDENED)
    .deriveChild(change)
    .deriveChild(index);
}

export function path84(account: number, change: number, index: number): number[] {
  return [84 + HARDENED, 0 + HARDENED, account + HARDENED, change, index];
}

export function pathString(account: number, change: number, index: number): string {
  return `m/84h/0h/${account}h/${change}/${index}`;
}

/** BIP84 account node at m/84h/0h/<account>h. */
export function derive84Account(root: HDKey, account = 0): HDKey {
  return root
    .deriveChild(84 + HARDENED)
    .deriveChild(0 + HARDENED)
    .deriveChild(account + HARDENED);
}

/**
 * Account-level extended public key for BIP84 (m/84h/0h/<account>h), serialized as a
 * SLIP-0132 "zpub" — what wallets typically show as the native-segwit account xpub.
 */
export function accountXpub(root: HDKey, account = 0): string {
  const decoded = b58check.decode(derive84Account(root, account).publicExtendedKey);
  const payload = new Uint8Array(decoded);
  payload.set(ZPUB_VERSION, 0);
  return b58check.encode(payload);
}

/** First `count` receive addresses at m/84h/0h/<account>h/0/<i>. */
export function receiveAddresses(root: HDKey, account = 0, count = 5): string[] {
  const addresses: string[] = [];
  for (let i = 0; i < count; i++) {
    addresses.push(addressForKey(derive84(root, account, 0, i).publicKey!));
  }
  return addresses;
}

export function addressForKey(pubKey: Uint8Array): string {
  return btc.p2wpkh(pubKey, btc.NETWORK).address!;
}

export function decodeAddressScript(address: string): Uint8Array {
  const decoded = btc.Address(btc.NETWORK).decode(address);
  if (!decoded) throw new Error('Invalid address');
  return btc.OutScript.encode(decoded);
}

export function encodeWpkhAddress(hash20: Uint8Array): string {
  // Copy to get an ArrayBuffer-backed Uint8Array, as the scure v2 types require.
  return btc.Address(btc.NETWORK).encode({ type: 'wpkh', hash: new Uint8Array(hash20) });
}

export function totalInputSats(inputs: { amountSats: bigint }[]): bigint {
  return inputs.reduce((a, i) => a + i.amountSats, 0n);
}

/** BIP141 virtual size (ceil(weight/4)) of a finalized network transaction. */
export function vsizeFromTxHex(txHex: string): number {
  const tx = btc.Transaction.fromRaw(hex.decode(txHex), {
    allowUnknownOutputs: true,
    allowUnknownInputs: true,
    disableScriptCheck: true,
  });
  return Math.ceil(tx.weight / 4);
}

/** TXID (display / big-endian hex) of a finalized network transaction. */
export function txidFromTxHex(txHex: string): string {
  const tx = btc.Transaction.fromRaw(hex.decode(txHex), {
    allowUnknownOutputs: true,
    allowUnknownInputs: true,
    disableScriptCheck: true,
  });
  return tx.id;
}

/** Builds the unsigned transaction with all PSBT metadata (witnessUtxo + bip32 derivations). */
export function buildTransaction(spec: TxSpec, root?: HDKey): btc.Transaction {
  const hd = root ?? rootFromMnemonic(spec.mnemonic);
  const fingerprint = hd.fingerprint;
  const tx = new btc.Transaction({
    version: 2,
    lockTime: spec.lockTime,
    PSBTVersion: spec.psbtVersion,
  });
  for (const inp of spec.inputs) {
    const key = derive84(hd, inp.account, inp.change, inp.addressIndex);
    const pubKey = key.publicKey!;
    const spend = btc.p2wpkh(pubKey, btc.NETWORK);
    tx.addInput({
      txid: hex.decode(inp.txid.toLowerCase()),
      index: inp.vout,
      sequence: inp.sequence,
      witnessUtxo: { script: spend.script, amount: inp.amountSats },
      bip32Derivation: [
        [pubKey, { fingerprint, path: path84(inp.account, inp.change, inp.addressIndex) }],
      ],
    });
  }
  for (const out of spec.outputs) {
    if (out.dest.kind === 'address') {
      tx.addOutput({
        script: decodeAddressScript(out.dest.address),
        amount: out.amountSats,
      });
    } else {
      const key = derive84(hd, out.dest.account, out.dest.change, out.dest.addressIndex);
      const pubKey = key.publicKey!;
      const spend = btc.p2wpkh(pubKey, btc.NETWORK);
      tx.addOutput({
        script: spend.script,
        amount: out.amountSats,
        bip32Derivation: [
          [
            pubKey,
            {
              fingerprint,
              path: path84(out.dest.account, out.dest.change, out.dest.addressIndex),
            },
          ],
        ],
      });
    }
  }
  return tx;
}

export function buildPsbt(spec: TxSpec, root?: HDKey): Uint8Array {
  return buildTransaction(spec, root).toPSBT(spec.psbtVersion);
}

// ---------------------------------------------------------------------------
// Deterministic signing with the nonce-selection variants used in the wild.
// ---------------------------------------------------------------------------

/**
 * - 'grind-embit': RFC 6979, then retry with 32-byte LE counter 1,2,3... as extra entropy
 *   until the DER signature is at most 70 bytes. This is embit's PrivateKey.sign(grind=True),
 *   used by SeedSigner, Specter DIY and Krux.
 * - 'grind-core': same loop, but the acceptance criterion is r < 2^255 (compact sig first
 *   byte < 0x80), as in Bitcoin Core's CKey::Sign and bitcoinjs-lib's lowR. Differs from
 *   'grind-embit' only in the rare case where s serializes shorter than 32 bytes.
 * - 'plain': single RFC 6979 attempt, no grinding (trezor-crypto family and many libraries).
 * All variants produce canonical low-S signatures with SIGHASH_ALL.
 */
export type NonceVariant = 'grind-embit' | 'grind-core' | 'plain';

const TWO_POW_255 = 1n << 255n;

function derLen(sig: { toBytes: (f: 'der') => Uint8Array }): number {
  return sig.toBytes('der').length;
}

type RecoverableSig = ReturnType<typeof secp.Signature.fromBytes>;

/** RFC 6979 signature with a recovery id. `format: 'recovered'` is `rec || r || s`. */
function signRecoverable(
  msgHash: Uint8Array,
  privateKey: Uint8Array,
  extraEntropy?: Uint8Array
): RecoverableSig {
  return secp.Signature.fromBytes(
    secp.sign(msgHash, privateKey, {
      prehash: false,
      lowS: true,
      format: 'recovered',
      ...(extraEntropy ? { extraEntropy } : {}),
    }),
    'recovered'
  );
}

/** Signs a 32-byte hash with one nonce variant, returning the recoverable signature. */
export function signHashRecoverable(
  msgHash: Uint8Array,
  privateKey: Uint8Array,
  variant: NonceVariant
): RecoverableSig {
  let sig = signRecoverable(msgHash, privateKey);
  if (variant !== 'plain') {
    const accepted = (s: RecoverableSig) =>
      variant === 'grind-embit' ? derLen(s) <= 70 : s.r < TWO_POW_255;
    const entropy = new Uint8Array(32);
    let counter = 1;
    while (!accepted(sig)) {
      // 32-byte little-endian counter, matching Bitcoin Core / embit / bitcoinjs-lib.
      entropy[0] = counter & 0xff;
      entropy[1] = (counter >>> 8) & 0xff;
      entropy[2] = (counter >>> 16) & 0xff;
      entropy[3] = (counter >>> 24) & 0xff;
      sig = signRecoverable(msgHash, privateKey, entropy);
      counter++;
      if (counter > 100000) throw new Error('low-R grinding did not converge');
    }
  }
  return sig;
}

/** Signs a 32-byte hash, returning the DER signature (without sighash byte). */
export function signHashWithVariant(
  msgHash: Uint8Array,
  privateKey: Uint8Array,
  variant: NonceVariant
): Uint8Array {
  return signHashRecoverable(msgHash, privateKey, variant).toBytes('der');
}

// ---------------------------------------------------------------------------
// BIP-137 message signatures for native segwit (P2WPKH) keys.
// ---------------------------------------------------------------------------

/** Header base for a P2WPKH key. The recovery id (0–3) is added to this. */
const BIP137_P2WPKH = 39;
/** Compressed P2PKH header base. SeedSigner, Specter DIY and Krux use this even for bc1q keys. */
const BIP137_P2PKH_COMPRESSED = 31;

export type MessageHeader = 'p2wpkh' | 'p2pkh-compressed';
const MESSAGE_MAGIC = new TextEncoder().encode('Bitcoin Signed Message:\n');

function compactSize(length: number): Uint8Array {
  if (length < 0xfd) return Uint8Array.of(length);
  if (length <= 0xffff) return Uint8Array.of(0xfd, length & 0xff, (length >> 8) & 0xff);
  return Uint8Array.of(
    0xfe,
    length & 0xff,
    (length >>> 8) & 0xff,
    (length >>> 16) & 0xff,
    (length >>> 24) & 0xff
  );
}

/**
 * Double SHA-256 of the Bitcoin message envelope:
 * `"\x18Bitcoin Signed Message:\n" || compactSize(message) || message`.
 */
export function bitcoinMessageHash(message: string): Uint8Array {
  const body = new TextEncoder().encode(message);
  const preimage = concatBytes(Uint8Array.of(MESSAGE_MAGIC.length), MESSAGE_MAGIC, compactSize(body.length), body);
  return sha256(sha256(preimage));
}

/**
 * Specter DIY / SeedSigner message-signing QR.
 * `signmessage <derivation path> ascii:<message>`
 */
export function signMessageQrText(path: string, message: string): string {
  return `signmessage ${path} ascii:${message}`;
}

/** Compact signature: base64 of `header || r || s` (65 bytes). */
export function signBitcoinMessage(
  message: string,
  privateKey: Uint8Array,
  variant: NonceVariant,
  header: MessageHeader = 'p2wpkh'
): string {
  if (message.length === 0) throw new Error('Refusing to sign an empty message');
  const sig = signHashRecoverable(bitcoinMessageHash(message), privateKey, variant);
  const recovered = sig.toBytes('recovered');
  const rec = recovered[0];
  if (rec > 3) throw new Error('invalid recovery id');
  const out = new Uint8Array(65);
  out[0] = (header === 'p2pkh-compressed' ? BIP137_P2PKH_COMPRESSED : BIP137_P2WPKH) + rec;
  out.set(recovered.subarray(1), 1);
  return base64.encode(out);
}

export interface SignedMessageVariant {
  ids: NonceVariant[];
  header: MessageHeader;
  label: string;
  wallets: string;
  /** Canonical base64 of the 65-byte compact signature. */
  signature: string;
}

const MESSAGE_VARIANT_INFO: Record<NonceVariant, { label: string; wallets: string }> = {
  'grind-embit': {
    label: 'RFC 6979 + low-R grinding — embit',
    wallets: 'embit',
  },
  'grind-core': {
    label: 'RFC 6979 + low-R grinding — bitcoinjs lowR',
    wallets: 'bitcoinjs-lib with lowR',
  },
  plain: {
    label: 'RFC 6979 plain — BIP-137 P2WPKH',
    wallets: 'trezor-crypto family and others',
  },
};

function messageVariantMeta(
  ids: readonly NonceVariant[],
  header: MessageHeader
): { label: string; wallets: string } {
  if (header === 'p2pkh-compressed') {
    return {
      label: 'RFC 6979 plain — BIP-137 compressed P2PKH',
      wallets: 'SeedSigner, Specter DIY, Krux',
    };
  }
  const set = new Set(ids);
  const labels: string[] = [];
  const wallets: string[] = [];
  if (set.has('grind-embit') && set.has('grind-core')) {
    labels.push('RFC 6979 + low-R grinding — BIP-137 P2WPKH');
    wallets.push('bitcoinjs-lib with lowR');
  } else if (set.has('grind-embit')) {
    labels.push('RFC 6979 + low-R grinding — BIP-137 P2WPKH (embit)');
    wallets.push(MESSAGE_VARIANT_INFO['grind-embit'].wallets);
  } else if (set.has('grind-core')) {
    labels.push('RFC 6979 + low-R grinding — BIP-137 P2WPKH (bitcoinjs-lib with lowR)');
    wallets.push(MESSAGE_VARIANT_INFO['grind-core'].wallets);
  }
  if (set.has('plain')) {
    labels.push(MESSAGE_VARIANT_INFO.plain.label);
    wallets.push(MESSAGE_VARIANT_INFO.plain.wallets);
  }
  return { label: labels.join(' / '), wallets: wallets.join('; ') };
}

/**
 * Expected compact signatures for one message and one BIP84 key.
 * BIP-137 P2WPKH (header 39–42): low-R grinding and plain RFC 6979.
 * BIP-137 compressed P2PKH (header 31–34): plain RFC 6979, as used by SeedSigner, Specter DIY and Krux.
 * An empty message is not signed.
 */
export function expectedSignedMessages(
  message: string,
  root: HDKey,
  path: { account: number; change: number; addressIndex: number }
): SignedMessageVariant[] {
  if (message.length === 0) return [];
  const key = derive84(root, path.account, path.change, path.addressIndex);
  const order: NonceVariant[] = ['grind-embit', 'grind-core', 'plain'];
  const result: SignedMessageVariant[] = [];
  for (const variant of order) {
    const signature = signBitcoinMessage(message, key.privateKey!, variant, 'p2wpkh');
    const existing = result.find((r) => r.signature === signature);
    if (existing) existing.ids.push(variant);
    else result.push({ ids: [variant], header: 'p2wpkh', label: '', wallets: '', signature });
  }
  const electrum = signBitcoinMessage(message, key.privateKey!, 'plain', 'p2pkh-compressed');
  result.push({
    ids: ['plain'],
    header: 'p2pkh-compressed',
    label: '',
    wallets: '',
    signature: electrum,
  });
  for (const variant of result) {
    const meta = messageVariantMeta(variant.ids, variant.header);
    variant.label = meta.label;
    variant.wallets = meta.wallets;
  }
  return result;
}

function isBip137Signature(bytes: Uint8Array): boolean {
  return bytes.length === 65 && bytes[0] >= 27 && bytes[0] <= 42;
}

function decodeCompactSignature(compact: string): Uint8Array | null {
  const hexBody = compact.replace(/^0x/i, '');
  if (/^[0-9a-fA-F]+$/.test(hexBody) && hexBody.length === 130) {
    const bytes = hex.decode(hexBody.toLowerCase());
    return isBip137Signature(bytes) ? bytes : null;
  }
  try {
    const bytes = base64.decode(compact);
    return isBip137Signature(bytes) ? bytes : null;
  } catch {
    return null;
  }
}

/**
 * Reads a BIP-137 signature from the forms wallets actually return: base64 of the
 * 65-byte `header || r || s` (Electrum, Trezor Suite, Sparrow, Bitcoin Core), or the
 * same 65 bytes as hex. Surrounding whitespace and a single armored blob are accepted.
 * Returns canonical base64.
 */
export function parseSignedMessage(text: string): string {
  const trimmed = text.trim();
  if (!trimmed) throw new Error('No data');
  const compact = trimmed.replace(/\s+/g, '');
  const direct = decodeCompactSignature(compact);
  if (direct) return base64.encode(direct);
  const chunks = trimmed.match(/[A-Za-z0-9+/]{86,88}={0,2}/g) ?? [];
  const found: Uint8Array[] = [];
  for (const chunk of chunks) {
    const bytes = decodeCompactSignature(chunk);
    if (bytes) found.push(bytes);
  }
  if (found.length === 1) return base64.encode(found[0]);
  if (found.length > 1) throw new Error('More than one signature found in the text');
  throw new Error('Data is neither a 65-byte hex signature nor a 65-byte base64 signature');
}

export interface MessageAnalysis {
  ok: boolean;
  error?: string;
  signature?: string;
  matched?: SignedMessageVariant;
}

/** Compares a canonical BIP-137 signature against the expected variants. */
export function analyzeSignedMessage(
  signature: string,
  variants: SignedMessageVariant[]
): MessageAnalysis {
  const matched = variants.find((v) => v.signature === signature);
  return { ok: true, signature, matched };
}

/** BIP143 sighash (SIGHASH_ALL) for input `idx` of a p2wpkh spend. */
export function sighashForInput(tx: btc.Transaction, idx: number, spec: TxSpec, root: HDKey): Uint8Array {
  const inp = spec.inputs[idx];
  const key = derive84(root, inp.account, inp.change, inp.addressIndex);
  const scriptCode = btc.OutScript.encode({ type: 'pkh', hash: hash160(key.publicKey!) });
  return tx.preimageWitnessV0(idx, scriptCode, SigHash.ALL, inp.amountSats);
}

export interface SignedVariant {
  ids: NonceVariant[]; // variants that produced this exact transaction
  label: string;
  wallets: string;
  txHex: string;
}

const VARIANT_INFO: Record<NonceVariant, { label: string; wallets: string }> = {
  'grind-embit': {
    label: 'RFC 6979 + low-R grinding — embit',
    wallets: 'SeedSigner, Specter DIY, Krux',
  },
  'grind-core': {
    label: 'RFC 6979 + low-R grinding — Bitcoin Core / bitcoinjs lowR',
    wallets: 'Bitcoin Core, bitcoinjs-lib with lowR',
  },
  plain: {
    label: 'RFC 6979 plain',
    wallets: 'trezor-crypto family and others',
  },
};

/** Prefer the combined label from the plan when embit and Core grinding coincide. */
function mergeVariantMeta(existing: SignedVariant, variant: NonceVariant): void {
  existing.ids.push(variant);
  const ids = new Set(existing.ids);
  const labels: string[] = [];
  const wallets: string[] = [];
  if (ids.has('grind-embit') && ids.has('grind-core')) {
    labels.push(
      'RFC 6979 + low-R grinding'
    );
    wallets.push('Bitcoin Core, embit (SeedSigner, Specter DIY, Krux), bitcoinjs-lib with lowR');
  } else if (ids.has('grind-embit')) {
    labels.push(VARIANT_INFO['grind-embit'].label);
    wallets.push(VARIANT_INFO['grind-embit'].wallets);
  } else if (ids.has('grind-core')) {
    labels.push(VARIANT_INFO['grind-core'].label);
    wallets.push(VARIANT_INFO['grind-core'].wallets);
  }
  if (ids.has('plain')) {
    labels.push(VARIANT_INFO.plain.label);
    wallets.push(VARIANT_INFO.plain.wallets);
  }
  existing.label = labels.join(' / ');
  existing.wallets = wallets.join('; ');
}

/** Signs the transaction with one nonce variant and returns the final network-serialized tx hex. */
export function signedTxHex(spec: TxSpec, root: HDKey, variant: NonceVariant): string {
  const tx = buildTransaction(spec, root);
  for (let i = 0; i < spec.inputs.length; i++) {
    const inp = spec.inputs[i];
    const key = derive84(root, inp.account, inp.change, inp.addressIndex);
    const msgHash = sighashForInput(tx, i, spec, root);
    const der = signHashWithVariant(msgHash, key.privateKey!, variant);
    tx.updateInput(
      i,
      { partialSig: [[key.publicKey!, concatBytes(der, Uint8Array.of(SigHash.ALL))]] },
      true
    );
  }
  tx.finalize();
  return hex.encode(tx.extract());
}

/** Computes all expected signed transactions, deduplicating variants that coincide. */
export function expectedSignedVariants(spec: TxSpec, root?: HDKey): SignedVariant[] {
  const hd = root ?? rootFromMnemonic(spec.mnemonic);
  const order: NonceVariant[] = ['grind-embit', 'grind-core', 'plain'];
  const result: SignedVariant[] = [];
  for (const variant of order) {
    const txHex = signedTxHex(spec, hd, variant);
    const existing = result.find((r) => r.txHex === txHex);
    if (existing) {
      mergeVariantMeta(existing, variant);
    } else {
      result.push({
        ids: [variant],
        label: VARIANT_INFO[variant].label,
        wallets: VARIANT_INFO[variant].wallets,
        txHex,
      });
    }
  }
  return result;
}

// ---------------------------------------------------------------------------
// Parsing and comparing what the hardware wallet returned.
// ---------------------------------------------------------------------------

export type Artifact = { kind: 'psbt'; bytes: Uint8Array } | { kind: 'tx'; bytes: Uint8Array };

export function bytesStartWith(bytes: Uint8Array, prefix: Uint8Array): boolean {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (bytes[i] !== prefix[i]) return false;
  return true;
}

/** Classifies raw bytes as a PSBT or a raw transaction. */
export function classifyBytes(bytes: Uint8Array): Artifact {
  if (bytesStartWith(bytes, PSBT_MAGIC)) return { kind: 'psbt', bytes };
  try {
    btc.Transaction.fromRaw(bytes, {
      allowUnknownOutputs: true,
      allowUnknownInputs: true,
      disableScriptCheck: true,
    });
    return { kind: 'tx', bytes };
  } catch {
    throw new Error('Data is neither a PSBT (missing psbt magic bytes) nor a valid raw transaction');
  }
}

/** Parses pasted text: PSBT base64, PSBT hex, raw transaction hex, or raw tx base64. */
export function parseArtifactText(text: string): Artifact {
  const compact = text.replace(/\s+/g, '');
  if (!compact) throw new Error('No data');
  if (/^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0) {
    return classifyBytes(hex.decode(compact.toLowerCase()));
  }
  let bytes: Uint8Array;
  try {
    bytes = base64.decode(compact);
  } catch {
    throw new Error('Data is neither hex nor base64');
  }
  return classifyBytes(bytes);
}

/**
 * Converts an uploaded file to the text shown in the paste box: binary PSBTs and
 * transactions become hex (per the spec), text files are passed through.
 */
export function fileToArtifactText(bytes: Uint8Array): string {
  if (bytesStartWith(bytes, PSBT_MAGIC)) return hex.encode(bytes);
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    if (/^[\t\n\r\x20-\x7e]*$/.test(text)) return text.trim();
  } catch {
    // fall through to hex
  }
  return hex.encode(bytes);
}

export interface Analysis {
  ok: boolean;
  error?: string;
  /** Final network-serialized transaction extracted from the artifact. */
  txHex?: string;
  matched?: SignedVariant;
}

/**
 * Turns a wallet-returned artifact into a final transaction and compares it against
 * the expected signed transactions. Signed PSBTs (possibly trimmed by the wallet to
 * just signatures) are merged into our locally built PSBT before finalization.
 */
export function analyzeArtifact(
  spec: TxSpec,
  artifact: Artifact,
  variants: SignedVariant[],
  root?: HDKey
): Analysis {
  try {
    let txHex: string;
    if (artifact.kind === 'tx') {
      txHex = hex.encode(artifact.bytes);
    } else {
      txHex = finalTxFromSignedPsbt(spec, artifact.bytes, root);
    }
    const matched = variants.find((v) => v.txHex === txHex);
    return { ok: true, txHex, matched };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}

/** Merges the signatures of a wallet-returned PSBT into our PSBT, finalizes, extracts the tx. */
export function finalTxFromSignedPsbt(spec: TxSpec, psbtBytes: Uint8Array, root?: HDKey): string {
  let returned: btc.Transaction;
  try {
    returned = btc.Transaction.fromPSBT(psbtBytes, {
      allowUnknownOutputs: true,
      allowUnknownInputs: true,
      allowLegacyWitnessUtxo: true,
      disableScriptCheck: true,
      allowUnknown: true,
    });
  } catch (e) {
    throw new Error(`Cannot parse returned PSBT: ${e instanceof Error ? e.message : e}`);
  }
  if (returned.inputsLength !== spec.inputs.length) {
    throw new Error(
      `Returned PSBT has ${returned.inputsLength} inputs but the transaction above has ${spec.inputs.length}`
    );
  }
  const tx = buildTransaction(spec, root);
  for (let i = 0; i < spec.inputs.length; i++) {
    const theirs = returned.getInput(i);
    if (theirs.txid && hex.encode(theirs.txid) !== spec.inputs[i].txid.toLowerCase()) {
      throw new Error(`Returned PSBT input ${i} spends a different UTXO than the transaction above`);
    }
    if (theirs.finalScriptWitness?.length) {
      tx.updateInput(i, { finalScriptWitness: theirs.finalScriptWitness }, true);
    } else if (theirs.partialSig?.length) {
      tx.updateInput(i, { partialSig: theirs.partialSig }, true);
      tx.finalizeIdx(i);
    } else {
      throw new Error(`Returned PSBT has no signature for input ${i}`);
    }
  }
  return hex.encode(tx.extract());
}
