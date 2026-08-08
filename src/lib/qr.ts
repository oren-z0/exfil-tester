import QRCode from 'qrcode';

/** Renders a QR code onto a canvas. Numeric-only payloads use numeric mode automatically. */
export async function renderQr(canvas: HTMLCanvasElement, text: string, width = 260): Promise<void> {
  await QRCode.toCanvas(canvas, text, {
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
