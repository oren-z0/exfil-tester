import jsQR from 'jsqr';

export interface ScanHit {
  text: string;
  binary: Uint8Array;
}

/**
 * Camera QR scanner built on getUserMedia + jsQR (pure JS, so it keeps working
 * when the app is bundled as a single offline HTML file).
 */
export class CameraQrScanner {
  private stream: MediaStream | null = null;
  private rafId: number | null = null;
  private lastDecodeTime = 0;
  private lastText: string | null = null;
  private lastTextTime = 0;
  private readonly canvas = document.createElement('canvas');

  constructor(
    private video: HTMLVideoElement,
    private onCode: (hit: ScanHit) => void
  ) {}

  get running(): boolean {
    return this.stream !== null;
  }

  async start(): Promise<void> {
    if (this.stream) return;
    this.stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: 'environment' },
      audio: false,
    });
    this.video.srcObject = this.stream;
    this.video.setAttribute('playsinline', 'true'); // iOS Safari
    await this.video.play();
    const loop = () => {
      this.rafId = requestAnimationFrame(loop);
      this.decodeFrame();
    };
    loop();
  }

  stop(): void {
    if (this.rafId !== null) cancelAnimationFrame(this.rafId);
    this.rafId = null;
    if (this.stream) {
      for (const track of this.stream.getTracks()) track.stop();
      this.stream = null;
    }
    this.video.srcObject = null;
    this.lastText = null;
  }

  private decodeFrame(): void {
    const now = performance.now();
    if (now - this.lastDecodeTime < 100) return; // ~10 decodes per second
    this.lastDecodeTime = now;
    const { video } = this;
    if (video.readyState < video.HAVE_ENOUGH_DATA || !video.videoWidth) return;
    this.canvas.width = video.videoWidth;
    this.canvas.height = video.videoHeight;
    const ctx = this.canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) return;
    ctx.drawImage(video, 0, 0);
    const image = ctx.getImageData(0, 0, this.canvas.width, this.canvas.height);
    const code = jsQR(image.data, image.width, image.height, { inversionAttempts: 'dontInvert' });
    if (!code || !code.data) return;
    // Skip immediate duplicates of the same frame, but allow the same frame again
    // after a short while (animated QRs loop).
    if (code.data === this.lastText && now - this.lastTextTime < 400) return;
    this.lastText = code.data;
    this.lastTextTime = now;
    this.onCode({ text: code.data, binary: new Uint8Array(code.binaryData ?? []) });
  }
}
