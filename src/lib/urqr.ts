/**
 * Animated QR framing for PSBTs.
 *
 * Display: BC-UR `ur:crypto-psbt` fountain-encoded frames (scannable by both
 * SeedSigner and Specter DIY).
 * Decode: BC-UR (`ur:crypto-psbt`, `ur:bytes`), Specter's legacy `pMofN` text
 * chunks, and single static QR payloads.
 */
import './bufferShim';
import { Buffer } from 'buffer';
import { UR, URDecoder, UREncoder } from '@ngraveio/bc-ur';

/** Minimal CBOR encode of a byte string (major type 2), as used by ur:crypto-psbt. */
export function cborEncodeBytes(data: Uint8Array): Uint8Array {
  const len = data.length;
  let header: number[];
  if (len < 24) header = [0x40 + len];
  else if (len < 0x100) header = [0x58, len];
  else if (len < 0x10000) header = [0x59, len >> 8, len & 0xff];
  else header = [0x5a, (len >>> 24) & 0xff, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff];
  const out = new Uint8Array(header.length + len);
  out.set(header, 0);
  out.set(data, header.length);
  return out;
}

/** Minimal CBOR decode of a byte string (major type 2). */
export function cborDecodeBytes(cbor: Uint8Array): Uint8Array {
  if (cbor.length === 0) throw new Error('Empty CBOR payload');
  const initial = cbor[0];
  if (initial >> 5 !== 2) throw new Error('CBOR payload is not a byte string');
  const additional = initial & 0x1f;
  let length: number;
  let offset: number;
  if (additional < 24) {
    length = additional;
    offset = 1;
  } else if (additional === 24) {
    length = cbor[1];
    offset = 2;
  } else if (additional === 25) {
    length = (cbor[1] << 8) | cbor[2];
    offset = 3;
  } else if (additional === 26) {
    length = cbor[1] * 0x1000000 + ((cbor[2] << 16) | (cbor[3] << 8) | cbor[4]);
    offset = 5;
  } else {
    throw new Error('Unsupported CBOR byte string length');
  }
  if (offset + length > cbor.length) throw new Error('Truncated CBOR byte string');
  return cbor.slice(offset, offset + length);
}

/**
 * Splits a PSBT into `ur:crypto-psbt` frames for an animated QR.
 * Emitting exactly `fragmentsLength` sequential parts and looping them is enough
 * for any UR fountain decoder to reconstruct the message.
 */
export function psbtToUrFrames(psbt: Uint8Array, maxFragmentLength = 90): string[] {
  const ur = new UR(Buffer.from(cborEncodeBytes(psbt)), 'crypto-psbt');
  const encoder = new UREncoder(ur, maxFragmentLength);
  const frames: string[] = [];
  for (let i = 0; i < encoder.fragmentsLength; i++) frames.push(encoder.nextPart());
  return frames;
}

export type DecodedPayload = { kind: 'bytes'; bytes: Uint8Array } | { kind: 'text'; text: string };

export interface FeedStatus {
  done: boolean;
  /** 0..1 */
  progress: number;
  /** Human-readable format of the stream being received. */
  format?: string;
}

const SPECTER_RE = /^p(\d+)of(\d+)\s+([\s\S]+)$/i;

/**
 * Incremental decoder for QR streams coming back from a hardware wallet.
 * Handles animated BC-UR, Specter's legacy `pMofN` chunks, and static QRs.
 */
export class MultiQrDecoder {
  private urDecoder: URDecoder | null = null;
  private specterParts: (string | undefined)[] | null = null;
  private specterTotal = 0;
  result: DecodedPayload | null = null;

  get active(): boolean {
    return this.urDecoder !== null || this.specterParts !== null;
  }

  feed(raw: string): FeedStatus {
    const text = raw.trim();
    if (!text) return { done: false, progress: 0 };
    if (/^ur:/i.test(text)) return this.feedUr(text);
    const specter = SPECTER_RE.exec(text);
    if (specter) return this.feedSpecter(specter);
    // Static QR: single payload, done immediately.
    this.result = { kind: 'text', text };
    return { done: true, progress: 1, format: 'static QR' };
  }

  private feedUr(text: string): FeedStatus {
    if (!this.urDecoder) this.urDecoder = new URDecoder();
    const format = 'BC-UR animated QR';
    try {
      this.urDecoder.receivePart(text.toLowerCase());
    } catch {
      // Ignore malformed/foreign frames; keep scanning.
      return { done: false, progress: this.urDecoder.estimatedPercentComplete(), format };
    }
    if (this.urDecoder.isComplete()) {
      if (!this.urDecoder.isSuccess()) throw new Error('Failed to reassemble the animated QR');
      const ur = this.urDecoder.resultUR();
      if (ur.type !== 'crypto-psbt' && ur.type !== 'bytes' && ur.type !== 'psbt') {
        throw new Error(`Unsupported UR type: ${ur.type}`);
      }
      this.result = { kind: 'bytes', bytes: cborDecodeBytes(new Uint8Array(ur.cbor)) };
      return { done: true, progress: 1, format };
    }
    return { done: false, progress: this.urDecoder.estimatedPercentComplete(), format };
  }

  private feedSpecter(match: RegExpExecArray): FeedStatus {
    const index = Number(match[1]);
    const total = Number(match[2]);
    const chunk = match[3].trim();
    const format = 'Specter animated QR (pMofN)';
    if (!this.specterParts || this.specterTotal !== total) {
      this.specterParts = new Array<string | undefined>(total);
      this.specterTotal = total;
    }
    if (index >= 1 && index <= total) this.specterParts[index - 1] = chunk;
    const received = this.specterParts.filter((p) => p !== undefined).length;
    if (received === total) {
      this.result = { kind: 'text', text: this.specterParts.join('') };
      return { done: true, progress: 1, format };
    }
    return { done: false, progress: received / total, format };
  }
}
