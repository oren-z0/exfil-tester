import QRCode from 'qrcode';

/** Numeric strings use numeric mode; raw bytes are preserved in an explicit byte segment. */
export async function renderQr(
  canvas: HTMLCanvasElement,
  payload: string | Uint8Array,
  width = 260
): Promise<void> {
  await QRCode.toCanvas(canvas, typeof payload === 'string' ? payload : [{ data: payload, mode: 'byte' }], {
    errorCorrectionLevel: 'L',
    margin: 2,
    width,
  });
}

/** Cycles animated QR frames on a canvas. UR frames are uppercased for the denser alphanumeric mode. */
export class QrAnimator {
  private timer: ReturnType<typeof setInterval> | null = null;
  private frameIndex = 0;

  constructor(
    private canvas: HTMLCanvasElement,
    private frames: string[],
    private intervalMs = 350,
    private width = 260
  ) {}

  get frameCount(): number {
    return this.frames.length;
  }

  start(): void {
    this.stop();
    void this.draw();
    if (this.frames.length > 1) {
      this.timer = setInterval(() => void this.draw(), this.intervalMs);
    }
  }

  stop(): void {
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  private async draw(): Promise<void> {
    const frame = this.frames[this.frameIndex % this.frames.length];
    this.frameIndex++;
    try {
      await renderQr(this.canvas, frame.toUpperCase(), this.width);
    } catch {
      // Canvas may be detached mid-animation; ignore.
    }
  }
}
