// @ngraveio/bc-ur and its node-style deps expect Buffer + a minimal process global.
import { Buffer } from 'buffer';
import process from 'process';

const g = globalThis as { Buffer?: unknown; process?: unknown };
if (!g.Buffer) g.Buffer = Buffer;
if (!g.process) g.process = process;
