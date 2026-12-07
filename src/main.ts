import './lib/bufferShim';
import './style.css';
import Alpine from 'alpinejs';
import { hex, base64 } from '@scure/base';
import type { HDKey } from '@scure/bip32';
import {
  analyzeArtifact,
  buildPsbt,
  fileToArtifactText,
  parseArtifactText,
  rootFromMnemonic,
  totalInputSats,
  expectedSignedVariants,
  expectedSignedMessages,
  parseSignedMessage,
  analyzeSignedMessage,
  derive84,
  addressForKey,
  pathString,
  signMessageQrText,
  bytesStartWith,
  PSBT_MAGIC,
  classifyBytes,
  accountXpub,
  receiveAddresses,
  txidFromTxHex,
  vsizeFromTxHex,
  type Analysis,
  type Artifact,
  type MessageAnalysis,
  type SignedMessageVariant,
  type SignedVariant,
  type TxSpec,
} from './lib/bitcoin';
import { compactSeedQrBytes, seedQrDigits, type SeedQrFormat } from './lib/seedqr';
import { MultiQrDecoder, psbtToUrFrames } from './lib/urqr';
import { QrAnimator, renderQr } from './lib/qr';
import { CameraQrScanner, type ScanHit } from './lib/scanner';
import {
  randomBc1qAddress,
  randomInputRow,
  randomInputRows,
  randomLockTime,
  randomMnemonic,
  randomOutputRows,
  MIN_TOTAL_FOR_RANDOM_OUTPUTS,
} from './lib/random';
import {
  parseAmount,
  parseInputPathSuffix,
  parseLockTime,
  parseBip84Path,
  parseMnemonic,
  parseOutputDest,
  parseSequence,
  parseUtxoId,
  validateAmount,
  validateBip84Path,
  validateInputPathSuffix,
  validateLastOutputAmount,
  validateLockTime,
  validateMnemonicText,
  validateOutputDest,
  validateSequence,
  validateUtxoId,
} from './lib/validators';

interface Field {
  value: string;
  error: string | null;
}

interface InputRow {
  id: number;
  utxoId: Field;
  amount: Field;
  pathSuffix: Field;
  sequence: Field;
}

interface OutputRow {
  id: number;
  amount: Field;
  dest: Field;
}

const field = (value: string): Field => ({ value, error: null });
let nextRowId = 1;

const SATS_PER_BTC = 100_000_000n;

/** Formats a satoshi amount with thousands separators, e.g. 6283834113 → "6,283,834,113". */
function formatSats(value: bigint | number): string {
  return value.toLocaleString('en-US');
}

/**
 * Formats sats as BTC with exactly 8 fractional digits using integer division only
 * (no floating point). Examples: 2366n → "0.00002366", 123777000n → "1.23777000".
 */
function formatBtcFromSats(value: bigint): string {
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const whole = abs / SATS_PER_BTC;
  const frac = abs % SATS_PER_BTC;
  return `${negative ? '-' : ''}${whole}.${frac.toString().padStart(8, '0')}`;
}

type AmountUnit = 'btc' | 'sats';

function formatAmount(value: bigint, unit: AmountUnit): string {
  if (unit === 'sats') return `${formatSats(value)} sats`;
  return `${formatBtcFromSats(value)} BTC`;
}

function inputRowFromRandom(): InputRow {
  const random = randomInputRow();
  return {
    id: nextRowId++,
    utxoId: field(random.utxoId),
    amount: field(random.amount),
    pathSuffix: field(random.pathSuffix),
    sequence: field(random.sequence),
  };
}

function makeRandomInputRows(): InputRow[] {
  return randomInputRows().map((random) => ({
    id: nextRowId++,
    utxoId: field(random.utxoId),
    amount: field(random.amount),
    pathSuffix: field(random.pathSuffix),
    sequence: field(random.sequence),
  }));
}

function makeRandomOutputRows(totalInputSats: bigint): OutputRow[] {
  return randomOutputRows(totalInputSats).map((random) => ({
    id: nextRowId++,
    amount: field(random.amount),
    dest: field(random.dest),
  }));
}

/** Same as clicking "Generate random inputs" then "Generate random outputs". */
function initialFormRows(): { inputs: InputRow[]; outputs: OutputRow[] } {
  const inputs = makeRandomInputRows();
  const total = inputs.reduce((sum, row) => sum + BigInt(row.amount.value), 0n);
  return { inputs, outputs: makeRandomOutputRows(total) };
}

// Non-reactive resources (keeping them out of Alpine's proxy).
let cachedRootMnemonic = '';
let cachedRoot: HDKey | null = null;
let psbtAnimator: QrAnimator | null = null;
let lastAnimatedPsbt = '';
let lastSeedQrKey = '';
let lastSignMessageQr = '';
let cameraScanner: CameraQrScanner | null = null;
let scanDecoder: MultiQrDecoder | null = null;
let recomputeTimer: ReturnType<typeof setTimeout> | null = null;
let currentSpec: TxSpec | null = null;
let currentVariants: SignedVariant[] = [];
let currentMessageVariants: SignedMessageVariant[] = [];

function rootFor(mnemonic: string): HDKey {
  if (mnemonic !== cachedRootMnemonic || !cachedRoot) {
    cachedRoot = rootFromMnemonic(mnemonic);
    cachedRootMnemonic = mnemonic;
  }
  return cachedRoot;
}

function clearCanvas(canvas: HTMLCanvasElement | undefined): void {
  if (!canvas) return;
  canvas.getContext('2d')?.clearRect(0, 0, canvas.width, canvas.height);
}

/** Parses pasted text, including multi-line BC-UR fragments and Specter pMofN chunks. */
export function parsePastedArtifact(text: string): Artifact {
  const trimmed = text.trim();
  if (/^ur:/i.test(trimmed)) {
    const decoder = new MultiQrDecoder();
    let progress = 0;
    for (const part of trimmed.split(/\s+/)) {
      if (!part) continue;
      const status = decoder.feed(part);
      progress = status.progress;
      if (status.done) break;
    }
    if (!decoder.result) {
      throw new Error(
        `Incomplete BC-UR sequence (about ${Math.round(progress * 100)}% received) - paste all parts`
      );
    }
    if (decoder.result.kind === 'bytes') return classifyBytes(decoder.result.bytes);
    return parseArtifactText(decoder.result.text);
  }
  if (/^p\d+of\d+\s/i.test(trimmed)) {
    const decoder = new MultiQrDecoder();
    let done = false;
    for (const line of trimmed.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const status = decoder.feed(line.trim());
      done = status.done;
      if (done) break;
    }
    if (!done || !decoder.result) throw new Error('Incomplete pMofN sequence - paste all parts');
    if (decoder.result.kind === 'text') return parseArtifactText(decoder.result.text);
    return classifyBytes(decoder.result.bytes);
  }
  return parseArtifactText(trimmed);
}

Alpine.data('app', () => {
  // Build the starting form outside Alpine so the first paint already has a
  // random 12-word seed, 2–10 random inputs, and two random outputs — as if
  // the user clicked "Random 12 words", then "Generate random inputs", then
  // "Generate random outputs".
  const starting = initialFormRows();

  return {
  githubUrl: 'https://github.com/oren-z0/exfil-tester',

  /** Which signing flow is visible. Transaction signing is the default. */
  mode: 'tx' as 'tx' | 'message',

  // --- form state ---
  seed: field(randomMnemonic(12)),
  lockTime: field('0'),
  psbtVersion: '2',
  /** Display unit for summary amounts (inputs total + outputs totals). */
  amountUnit: 'btc' as AmountUnit,
  inputs: starting.inputs,
  outputs: starting.outputs,

  // --- BIP-137 message signing ---
  message: field(''),
  messagePath: field('m/84h/0h/0h/0/0'),
  /** P2WPKH address for the current path, once the seed and path are both valid. */
  messageAddress: '',
  /** `signmessage <path> ascii:<message>` payload, empty until both are usable. */
  signMessageQr: '',
  messageBuildProblem: 'Enter a message to sign.',
  /** Both message cases stay in the page; they are shown once a signature exists. */
  msgReady: false,
  msgGrindSig: '',
  /** bitcoinjs lowR, shown only when it differs from embit's grind. */
  msgCoreSig: '',
  msgPlainSig: '',
  msgElectrumSig: '',
  msgGrindSplit: false,

  // --- results ---
  psbtBase64: '',
  /** Both transaction cases stay in the page; they are shown once a transaction exists. */
  txReady: false,
  /** embit grind, which matches Bitcoin Core / bitcoinjs lowR unless `txGrindSplit`. */
  txGrindHex: '',
  /** Bitcoin Core / bitcoinjs lowR, shown only when it differs from embit. */
  txCoreHex: '',
  txPlainHex: '',
  txGrindSplit: false,
  /** vsize of an expected signed tx once the form can be fully built; otherwise null. */
  signedVsize: null as number | null,
  /** TXID of the expected signed tx (same across nonce variants for segwit); otherwise null. */
  signedTxid: null as string | null,
  buildProblem: 'Enter a seed phrase to build the PSBT.',
  seedQrVisible: false,
  seedQrFormat: 'compact' as SeedQrFormat,
  /** BIP84 account xpub (zpub) for m/84h/0h/0h when the seed is valid. */
  accountXpub: '',
  /** First 5 receive addresses (m/84h/0h/0h/0/0..4), one per line. */
  receiveAddressesText: '',
  /** Which copy-button tooltip is visible (`'psbt'`, a variant label, or null). */
  copiedKey: null as string | null,

  // --- signed-transaction intake ---
  artifactText: '',
  analysis: null as Analysis | null,
  parseProblem: null as string | null,
  // --- signed-message intake ---
  messageArtifactText: '',
  messageAnalysis: null as MessageAnalysis | null,
  messageParseProblem: null as string | null,
  dragOver: false,
  scan: {
    active: false,
    progress: 0,
    format: null as string | null,
    error: null as string | null,
    supported:
      typeof navigator !== 'undefined' && !!navigator.mediaDevices?.getUserMedia,
  },

  init(this: any) {
    this.$watch('stateSignature', () => this.scheduleRecompute());
    this.$watch('seedQrFormat', () => this.renderSeedQr());
    this.recompute();
  },

  get stateSignature(): string {
    return JSON.stringify([
      this.seed.value,
      this.lockTime.value,
      this.psbtVersion,
      this.inputs.map((r: InputRow) => [
        r.utxoId.value,
        r.amount.value,
        r.pathSuffix.value,
        r.sequence.value,
      ]),
      this.outputs.map((r: OutputRow) => [r.amount.value, r.dest.value]),
      this.artifactText,
      this.mode,
      this.message.value,
      this.messagePath.value,
      this.messageArtifactText,
    ]);
  },

  // --- validation helpers (blur shows errors, input only clears them) ---
  blurField(f: Field, validator: (value: string) => string | null): void {
    f.error = validator(f.value);
  },
  inputField(f: Field, validator: (value: string) => string | null): void {
    if (f.error && validator(f.value) === null) f.error = null;
  },

  /**
   * Re-check the last output amount's outputs≤inputs rule. Called from every
   * section 3/4 field: blur may create the error; input only clears it.
   */
  syncLastOutputBudgetError(create: boolean): void {
    if (!this.outputs.length) return;
    const last = this.outputs[this.outputs.length - 1].amount;
    const err = validateLastOutputAmount(
      last.value,
      this.parsedTotalIn(),
      this.parsedOtherOutputsTotal()
    );
    const budgetErr = err && /exceed/i.test(err) ? err : null;
    if (create) {
      if (budgetErr) last.error = budgetErr;
      else if (last.error && /exceed/i.test(last.error)) last.error = null;
    } else if (last.error && /exceed/i.test(last.error) && !budgetErr) {
      last.error = null;
    }
  },
  /** Blur handler for section 3/4 fields: validate the field, then budget-check last output. */
  blurTxField(f: Field, validator: (value: string) => string | null): void {
    this.blurField(f, validator);
    this.syncLastOutputBudgetError(true);
  },
  /** Input handler for section 3/4 fields: clear field/budget errors when they become valid. */
  inputTxField(f: Field, validator: (value: string) => string | null): void {
    this.inputField(f, validator);
    this.syncLastOutputBudgetError(false);
  },

  otherUtxoIds(index: number): string[] {
    return this.inputs
      .filter((_: InputRow, i: number) => i !== index)
      .map((r: InputRow) => parseUtxoId(r.utxoId.value))
      .filter((p: ReturnType<typeof parseUtxoId>): p is NonNullable<typeof p> => p !== null)
      .map((p: { txid: string; vout: number }) => `${p.txid}:${p.vout}`);
  },
  utxoValidator(index: number) {
    return (value: string) => validateUtxoId(value, this.otherUtxoIds(index));
  },
  outputAmountValidator(index: number) {
    return (value: string) =>
      index === this.outputs.length - 1
        ? validateLastOutputAmount(value, this.parsedTotalIn(), this.parsedOtherOutputsTotal())
        : validateAmount(value);
  },
  validateMnemonicText,
  validateBip84Path,
  validateLockTime,
  validateAmount,
  validateInputPathSuffix,
  validateSequence,
  validateOutputDest,

  parsedTotalIn(): bigint | null {
    let total = 0n;
    for (const row of this.inputs) {
      const amount = parseAmount(row.amount.value);
      if (amount === null) return null;
      total += amount;
    }
    return total;
  },
  parsedOtherOutputsTotal(): bigint | null {
    let total = 0n;
    for (const row of this.outputs.slice(0, -1)) {
      const amount = parseAmount(row.amount.value);
      if (amount === null) return null;
      total += amount;
    }
    return total;
  },

  /**
   * Loads the published Dark Skippy demonstration transaction into the form
   * (seed, locktime, two inputs, one change output, and the wallet-returned signed tx).
   */
  loadDarkSkippyExample(this: any): void {
    if (this.scan.active) this.stopScan();
    this.mode = 'tx';
    this.seed = field(
      'flag effort pulp expire foster kite scan taste replace note hundred rural'
    );
    this.lockTime = field('852864');
    this.psbtVersion = '2';
    this.inputs = [
      {
        id: nextRowId++,
        utxoId: field('95f94ca0dfc7aa5cf231edc3986738cb0ed63d47676a9e21e2a8e57e00b9e285:0'),
        amount: field('38151'),
        pathSuffix: field('0h/0/17'),
        sequence: field('0xfffffffd'),
      },
      {
        id: nextRowId++,
        utxoId: field('4ba5fb5dfc74a7e4fe4b0b266171f8d8b1b8e390eee9fe7646b49b91dcd0af86:1'),
        amount: field('20000'),
        pathSuffix: field('0h/0/15'),
        sequence: field('0xfffffffd'),
      },
    ];
    this.outputs = [
      {
        id: nextRowId++,
        amount: field('56479'),
        dest: field('m/84h/0h/0h/0/18'),
      },
    ];
    this.artifactText =
      '0200000000010285e2b9007ee5a8e2219e6a67473dd60ecb386798c3ed31f25caac7dfa04cf9950000000000fdffffff86afd0dc919bb44676fee9ee90e3b8b1d8f87161260b4bfee4a774fc5dfba54b0100000000fdffffff019fdc00000000000016001463f4022d7c4e81c82a19e5ce3c91e9c30be4a38b02473044022045d33bfd52700d4103136801bfb968556b747def60794340f9787b2203efa76502203bcf20909ca2f75ff5908626c4ede44b14eff6b2c08f557f5be65f7b225b4f2301210366041ee7dd06f5325c78ab2ee2e015bbfabc312a17e28bfa1a9958945e7aa2d3024730440220033aa02ea64257fa0e29857f0e097a3f9ebbc2f2f024e13affe919251c53aa4202205e32165660396f8368e9624980a7efc385cd25bd8feb4371e8643f0fe096d915012103f9b2d924331348de24170061f96a839566e80a58d553a450d96a0f3877f03cf480030d00';
  },

  // --- section 1: seed ---
  setRandomSeed(words: 12 | 24): void {
    this.seed.value = randomMnemonic(words);
    this.seed.error = null;
  },

  renderSignMessageQr(this: any): void {
    const canvas = this.$refs.signMessageQrCanvas as HTMLCanvasElement | undefined;
    const payload = this.signMessageQr as string;
    if (!payload) {
      lastSignMessageQr = '';
      clearCanvas(canvas);
      return;
    }
    if (canvas && payload !== lastSignMessageQr) {
      lastSignMessageQr = payload;
      void renderQr(canvas, payload, 280);
    }
  },

  renderSeedQr(this: any): void {
    const mnemonic = parseMnemonic(this.seed.value);
    const canvas = this.$refs.seedQrCanvas as HTMLCanvasElement | undefined;
    this.seedQrVisible = !!mnemonic;
    if (!mnemonic) {
      lastSeedQrKey = '';
      clearCanvas(canvas);
      return;
    }
    const key = `${this.seedQrFormat}:${mnemonic}`;
    if (canvas && key !== lastSeedQrKey) {
      const payload = this.seedQrFormat === 'compact'
        ? compactSeedQrBytes(mnemonic)
        : seedQrDigits(mnemonic);
      lastSeedQrKey = key;
      void renderQr(canvas, payload, 240);
    }
  },

  selectMode(this: any, mode: 'tx' | 'message'): void {
    if (this.mode === mode) return;
    if (this.scan.active) this.stopScan();
    this.mode = mode;
  },

  // --- section 2: locktime ---
  setRandomLockTime(): void {
    this.lockTime.value = String(randomLockTime());
    this.lockTime.error = null;
  },

  // --- section 3: inputs ---
  addInputRow(): void {
    this.inputs.push(inputRowFromRandom());
  },
  removeInputRow(index: number): void {
    if (this.inputs.length > 1) this.inputs.splice(index, 1);
  },
  generateRandomInputs(): void {
    this.inputs = makeRandomInputRows();
  },

  // --- section 4: outputs ---
  addOutputRow(): void {
    this.outputs.push({ id: nextRowId++, amount: field(''), dest: field(randomBc1qAddress()) });
  },
  removeOutputRow(index: number): void {
    if (this.outputs.length > 1) this.outputs.splice(index, 1);
  },
  get canGenerateRandomOutputs(): boolean {
    const total = this.parsedTotalIn();
    return total !== null && total >= BigInt(MIN_TOTAL_FOR_RANDOM_OUTPUTS);
  },
  generateRandomOutputs(): void {
    const total = this.parsedTotalIn();
    if (total === null || total < BigInt(MIN_TOTAL_FOR_RANDOM_OUTPUTS)) return;
    this.outputs = makeRandomOutputRows(total);
  },

  // --- recompute pipeline ---
  clearTxExpected(this: any): void {
    this.txReady = false;
    this.txGrindHex = '';
    this.txCoreHex = '';
    this.txPlainHex = '';
    this.txGrindSplit = false;
  },

  /** Fills the two fixed transaction boxes. Core's box stays hidden unless its bytes differ. */
  showTxExpected(this: any, variants: SignedVariant[]): void {
    const embit = variants.find((v) => v.ids.includes('grind-embit'));
    const core = variants.find((v) => v.ids.includes('grind-core'));
    const plain = variants.find((v) => v.ids.includes('plain'));
    this.txGrindHex = embit?.txHex ?? '';
    this.txCoreHex = core?.txHex ?? '';
    this.txPlainHex = plain?.txHex ?? '';
    this.txGrindSplit = !!embit && !!core && embit.txHex !== core.txHex;
    this.txReady = Boolean(this.txGrindHex && this.txPlainHex);
  },

  clearMessageExpected(this: any): void {
    this.msgReady = false;
    this.msgGrindSig = '';
    this.msgCoreSig = '';
    this.msgPlainSig = '';
    this.msgElectrumSig = '';
    this.msgGrindSplit = false;
  },

  /** Fills the fixed message boxes. The bitcoinjs box stays hidden unless its bytes differ. */
  showMessageExpected(this: any, variants: SignedMessageVariant[]): void {
    const p2wpkh = (v: SignedMessageVariant) => v.header === 'p2wpkh';
    const embit = variants.find((v) => p2wpkh(v) && v.ids.includes('grind-embit'));
    const core = variants.find((v) => p2wpkh(v) && v.ids.includes('grind-core'));
    const plain = variants.find((v) => p2wpkh(v) && v.ids.includes('plain'));
    const electrum = variants.find((v) => v.header === 'p2pkh-compressed');
    this.msgGrindSig = embit?.signature ?? '';
    this.msgCoreSig = core?.signature ?? '';
    this.msgPlainSig = plain?.signature ?? '';
    this.msgElectrumSig = electrum?.signature ?? '';
    this.msgGrindSplit = !!embit && !!core && embit.signature !== core.signature;
    this.msgReady = Boolean(this.msgGrindSig && this.msgPlainSig && this.msgElectrumSig);
  },

  scheduleRecompute(): void {
    if (recomputeTimer !== null) clearTimeout(recomputeTimer);
    recomputeTimer = setTimeout(() => this.recompute(), 150);
  },

  buildSpec(): { spec: TxSpec } | { problem: string } {
    const mnemonic = parseMnemonic(this.seed.value);
    if (!mnemonic) return { problem: 'Enter a valid seed phrase to build the PSBT.' };
    const lockTime = parseLockTime(this.lockTime.value);
    if (lockTime === null) return { problem: 'Fix the nLockTime field to build the PSBT.' };
    const inputs: TxSpec['inputs'] = [];
    const seenUtxos = new Set<string>();
    for (let i = 0; i < this.inputs.length; i++) {
      const row = this.inputs[i];
      const utxo = parseUtxoId(row.utxoId.value);
      const amount = parseAmount(row.amount.value);
      const path = parseInputPathSuffix(row.pathSuffix.value);
      const sequence = parseSequence(row.sequence.value);
      if (!utxo || amount === null || !path || sequence === null) {
        return { problem: `Fix input #${i + 1} to build the PSBT.` };
      }
      const utxoKey = `${utxo.txid}:${utxo.vout}`;
      if (seenUtxos.has(utxoKey)) {
        return { problem: `Input #${i + 1} spends the same UTXO as another input.` };
      }
      seenUtxos.add(utxoKey);
      inputs.push({
        txid: utxo.txid,
        vout: utxo.vout,
        amountSats: amount,
        account: path.account,
        change: path.change,
        addressIndex: path.addressIndex,
        sequence,
      });
    }
    const outputs: TxSpec['outputs'] = [];
    for (let i = 0; i < this.outputs.length; i++) {
      const row = this.outputs[i];
      const amount = parseAmount(row.amount.value);
      const dest = parseOutputDest(row.dest.value);
      if (amount === null || !dest) return { problem: `Fix output #${i + 1} to build the PSBT.` };
      outputs.push({ amountSats: amount, dest });
    }
    const totalIn = totalInputSats(inputs);
    const totalOut = outputs.reduce((a, o) => a + o.amountSats, 0n);
    if (totalOut > totalIn) {
      return {
        problem: `Total outputs (${totalOut} sats) exceed total inputs (${totalIn} sats).`,
      };
    }
    return {
      spec: {
        mnemonic,
        lockTime,
        psbtVersion: this.psbtVersion === '0' ? 0 : 2,
        inputs,
        outputs,
      },
    };
  },

  recompute(this: any): void {
    // Seed QR (independent of the rest of the form).
    this.renderSeedQr();
    const mnemonic = parseMnemonic(this.seed.value);
    if (mnemonic) {
      const root = rootFor(mnemonic);
      this.accountXpub = accountXpub(root, 0);
      this.receiveAddressesText = receiveAddresses(root, 0, 5).join('\n');
    } else {
      this.accountXpub = '';
      this.receiveAddressesText = '';
    }

    this.recomputeMessage();

    if (this.mode !== 'tx') {
      // Leave the built PSBT in place, but don't rebuild it on every message keystroke.
      psbtAnimator?.stop();
      psbtAnimator = null;
      lastAnimatedPsbt = '';
      this.compareTransaction();
      return;
    }

    // PSBT + expected signed transactions.
    const result = this.buildSpec();
    const psbtCanvas = this.$refs.psbtQrCanvas as HTMLCanvasElement | undefined;
    if ('problem' in result) {
      currentSpec = null;
      currentVariants = [];
      this.buildProblem = result.problem;
      this.psbtBase64 = '';
      this.clearTxExpected();
      this.signedVsize = null;
      this.signedTxid = null;
      psbtAnimator?.stop();
      psbtAnimator = null;
      lastAnimatedPsbt = '';
      clearCanvas(psbtCanvas);
    } else {
      try {
        const spec = result.spec;
        const root = rootFor(spec.mnemonic);
        const psbt = buildPsbt(spec, root);
        const psbtBase64 = base64.encode(psbt);
        const variants = expectedSignedVariants(spec, root);
        currentSpec = spec;
        currentVariants = variants;
        this.buildProblem = '';
        this.psbtBase64 = psbtBase64;
        this.showTxExpected(variants);
        if (variants.length) {
          this.signedVsize = vsizeFromTxHex(variants[0].txHex);
          this.signedTxid = txidFromTxHex(variants[0].txHex);
        } else {
          this.signedVsize = null;
          this.signedTxid = null;
        }
        if (psbtBase64 !== lastAnimatedPsbt && psbtCanvas) {
          lastAnimatedPsbt = psbtBase64;
          psbtAnimator?.stop();
          psbtAnimator = new QrAnimator(psbtCanvas, psbtToUrFrames(psbt), 350, 280);
          psbtAnimator.start();
        }
      } catch (e) {
        currentSpec = null;
        currentVariants = [];
        this.buildProblem = `Cannot build the PSBT: ${e instanceof Error ? e.message : e}`;
        this.psbtBase64 = '';
        this.clearTxExpected();
        this.signedVsize = null;
        this.signedTxid = null;
        psbtAnimator?.stop();
        psbtAnimator = null;
        lastAnimatedPsbt = '';
      }
    }

    this.compareTransaction();
  },

  recomputeMessage(this: any): void {
    const mnemonic = parseMnemonic(this.seed.value);
    const path = parseBip84Path(this.messagePath.value);
    this.messageAddress = '';
    this.signMessageQr =
      path && this.message.value.length > 0
        ? signMessageQrText(pathString(path.account, path.change, path.addressIndex), this.message.value)
        : '';
    this.renderSignMessageQr();
    currentMessageVariants = [];
    this.clearMessageExpected();
    if (!mnemonic) {
      this.messageBuildProblem = 'Enter a valid seed phrase to sign the message.';
    } else if (!path) {
      this.messageBuildProblem = 'Fix the derivation path to sign the message.';
    } else {
      const root = rootFor(mnemonic);
      this.messageAddress = addressForKey(
        derive84(root, path.account, path.change, path.addressIndex).publicKey!
      );
      if (this.message.value.length === 0) {
        this.messageBuildProblem = 'Enter a message to sign.';
      } else {
        try {
          const variants = expectedSignedMessages(this.message.value, root, path);
          currentMessageVariants = variants;
          this.showMessageExpected(variants);
          this.messageBuildProblem = '';
        } catch (e) {
          this.messageBuildProblem = `Cannot sign the message: ${e instanceof Error ? e.message : e}`;
        }
      }
    }

    this.messageParseProblem = null;
    this.messageAnalysis = null;
    const text = this.messageArtifactText.trim();
    if (!text) return;
    if (!currentMessageVariants.length) {
      this.messageParseProblem =
        'Fix the message form above first - the expected signed messages cannot be computed.';
      return;
    }
    try {
      const signature = parseSignedMessage(text);
      this.messageAnalysis = analyzeSignedMessage(signature, currentMessageVariants);
      if (this.messageArtifactText.trim() !== signature) this.messageArtifactText = signature;
    } catch (e) {
      this.messageParseProblem = e instanceof Error ? e.message : String(e);
    }
  },

  compareTransaction(this: any): void {
    // Compare the returned signed transaction, if any.
    this.parseProblem = null;
    this.analysis = null;
    const artifactText = this.artifactText.trim();
    if (artifactText) {
      if (!currentSpec) {
        this.parseProblem =
          'Fix the transaction form above first - the expected signed transactions cannot be computed.';
      } else {
        try {
          const artifact = parsePastedArtifact(artifactText);
          this.analysis = analyzeArtifact(
            currentSpec,
            artifact,
            currentVariants,
            rootFor(currentSpec.mnemonic)
          );
          // Replace PSBT base64/hex, UR parts, etc. with the extracted raw transaction hex
          // in the same text box (section 7).
          if (this.analysis.ok && this.analysis.txHex && artifactText !== this.analysis.txHex) {
            this.artifactText = this.analysis.txHex;
          }
        } catch (e) {
          this.parseProblem = e instanceof Error ? e.message : String(e);
        }
      }
    }
  },

  // --- section 5/6: copy helpers ---
  selectAll(event: Event): void {
    (event.target as HTMLTextAreaElement).select();
  },
  async copyText(this: any, text: string, key: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Fallback for older browsers / restricted clipboard permissions.
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    this.showCopied(key);
  },
  async copyPsbt(this: any): Promise<void> {
    await this.copyText(this.psbtBase64, 'psbt');
  },
  showCopied(key: string): void {
    this.copiedKey = key;
    setTimeout(() => {
      if (this.copiedKey === key) this.copiedKey = null;
    }, 1600);
  },

  // --- section 7: signed transaction intake ---
  async handleFileInput(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    if (file) await this.loadFile(file);
    input.value = '';
  },
  async handleDrop(event: DragEvent): Promise<void> {
    this.dragOver = false;
    const file = event.dataTransfer?.files?.[0];
    if (file) await this.loadFile(file);
  },
  async loadFile(this: any, file: File): Promise<void> {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const text = fileToArtifactText(bytes);
    if (this.mode === 'message') this.messageArtifactText = text;
    else this.artifactText = text;
  },

  async startScan(this: any): Promise<void> {
    this.scan.error = null;
    this.scan.progress = 0;
    this.scan.format = null;
    if (!this.scan.supported) {
      this.scan.error =
        'Camera access is not available. See the note below about serving this page over localhost.';
      return;
    }
    scanDecoder = new MultiQrDecoder();
    const video = (
      this.mode === 'message' ? this.$refs.messageScanVideo : this.$refs.scanVideo
    ) as HTMLVideoElement;
    cameraScanner = new CameraQrScanner(video, (hit) => this.onScanHit(hit));
    this.scan.active = true;
    try {
      await cameraScanner.start();
    } catch (e) {
      this.scan.active = false;
      const name = e instanceof DOMException ? e.name : '';
      this.scan.error =
        name === 'NotAllowedError'
          ? 'Camera permission was denied. Allow camera access and try again.'
          : name === 'NotFoundError'
            ? 'No camera was found on this device.'
            : `Could not open the camera: ${e instanceof Error ? e.message : e}`;
    }
  },
  onScanHit(hit: ScanHit): void {
    if (!scanDecoder) return;
    if (this.mode === 'message') {
      this.onMessageScanHit(hit);
      return;
    }
    // A QR in binary mode may carry a raw PSBT directly.
    if (hit.binary.length && bytesStartWith(hit.binary, PSBT_MAGIC)) {
      this.artifactText = hex.encode(hit.binary);
      this.stopScan();
      return;
    }
    try {
      const status = scanDecoder.feed(hit.text);
      this.scan.progress = status.progress;
      this.scan.format = status.format ?? null;
      if (status.done && scanDecoder.result) {
        const result = scanDecoder.result;
        this.artifactText =
          result.kind === 'bytes' ? hex.encode(result.bytes) : result.text;
        this.stopScan();
      }
    } catch (e) {
      this.scan.error = e instanceof Error ? e.message : String(e);
      this.stopScan();
    }
  },
  onMessageScanHit(hit: ScanHit): void {
    if (!scanDecoder) return;
    // A QR whose payload is the raw 65-byte signature.
    if (hit.binary.length === 65 && hit.binary[0] >= 27 && hit.binary[0] <= 42) {
      this.messageArtifactText = base64.encode(hit.binary);
      this.stopScan();
      return;
    }
    try {
      const status = scanDecoder.feed(hit.text);
      this.scan.progress = status.progress;
      this.scan.format = status.format ?? null;
      if (status.done && scanDecoder.result) {
        const result = scanDecoder.result;
        this.messageArtifactText = result.kind === 'bytes' ? hex.encode(result.bytes) : result.text;
        this.stopScan();
      }
    } catch (e) {
      this.scan.error = e instanceof Error ? e.message : String(e);
      this.stopScan();
    }
  },
  stopScan(): void {
    cameraScanner?.stop();
    cameraScanner = null;
    scanDecoder = null;
    this.scan.active = false;
  },

  get scanPercent(): number {
    return Math.round(this.scan.progress * 100);
  },

  // --- totals footer ---
  parsedTotalOut(): bigint | null {
    let total = 0n;
    for (const row of this.outputs) {
      const amount = parseAmount(row.amount.value);
      if (amount === null) return null;
      total += amount;
    }
    return total;
  },
  /** Splits valid outputs into address payments vs change-path amounts; null if incomplete. */
  parsedOutputSplit(): { payments: bigint; change: bigint } | null {
    let payments = 0n;
    let change = 0n;
    for (const row of this.outputs) {
      const amount = parseAmount(row.amount.value);
      const dest = parseOutputDest(row.dest.value);
      if (amount === null || !dest) return null;
      if (dest.kind === 'address') payments += amount;
      else change += amount;
    }
    return { payments, change };
  },
  get totalInDisplay(): string {
    const total = this.parsedTotalIn();
    return total === null ? '?' : formatAmount(total, this.amountUnit);
  },
  get feeDisplay(): string {
    const totalIn = this.parsedTotalIn();
    const totalOut = this.parsedTotalOut();
    if (totalIn === null || totalOut === null) return '?';
    if (totalOut > totalIn) return 'negative';
    const fee = totalIn - totalOut;
    const absolute = formatAmount(fee, this.amountUnit);
    if (this.signedVsize === null || this.signedVsize <= 0) return absolute;
    const rate = Number(fee) / this.signedVsize;
    const rateText = Number.isInteger(rate) ? String(rate) : rate.toFixed(2);
    return `${absolute} (${rateText} sat/vB)`;
  },
  get paymentsDisplay(): string {
    const split = this.parsedOutputSplit();
    return split === null ? '?' : formatAmount(split.payments, this.amountUnit);
  },
  /**
   * Payments to external addresses + fee, shown as a signed wallet-balance delta
   * (e.g. "-0.00001234 BTC" / "-1,234 sats"). Change outputs are excluded.
   */
  get walletBalanceChangeDisplay(): string {
    const totalIn = this.parsedTotalIn();
    const totalOut = this.parsedTotalOut();
    const split = this.parsedOutputSplit();
    if (totalIn === null || totalOut === null || split === null) return '?';
    if (totalOut > totalIn) return 'invalid';
    const decrease = split.payments + (totalIn - totalOut);
    if (decrease === 0n) return formatAmount(0n, this.amountUnit);
    return formatAmount(-decrease, this.amountUnit);
  },
  get changeDisplay(): string {
    const split = this.parsedOutputSplit();
    return split === null ? '?' : formatAmount(split.change, this.amountUnit);
  },
  get txidDisplay(): string {
    return this.signedTxid ?? '?';
  },

  /** Shared verdict copy for the transaction and message tabs. */
  get verdictKind(): string {
    return this.mode === 'message' ? 'message' : 'transaction';
  },
  get verdictPending(): boolean {
    const text = this.mode === 'message' ? this.messageArtifactText : this.artifactText;
    return !text.trim();
  },
  get verdictProblem(): string | null {
    return this.mode === 'message' ? this.messageParseProblem : this.parseProblem;
  },
  get verdictAnalysis(): { ok: boolean; error?: string; matched?: { label: string; wallets: string } } | null {
    return this.mode === 'message' ? this.messageAnalysis : this.analysis;
  },
  };
});

Alpine.start();
