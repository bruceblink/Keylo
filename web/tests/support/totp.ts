import { createHmac } from 'node:crypto';

export type GeneratedTotp = {
  code: string;
  step: number;
};

// Generate a server-accepted, unused TOTP input from the isolated test seed.
// Wait only when the requested project step is too far ahead for Keylo's window.
export async function nextUnusedTotp(
  seed: string,
  lastUsedStep: number,
  minimumStep: number,
  maximumWaitMs = 35_000
): Promise<GeneratedTotp> {
  const deadline = Date.now() + maximumWaitMs;
  while (true) {
    const currentStep = Math.floor(Date.now() / 30_000);
    const step = Math.max(currentStep, minimumStep);
    if (step > lastUsedStep && step <= currentStep + 1) {
      return { code: totpAtStep(seed, step), step };
    }
    if (Date.now() >= deadline) {
      throw new Error('A fresh TOTP step did not become available before the test timeout.');
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}

function totpAtStep(seed: string, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', decodeBase32(seed)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const value = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(value % 1_000_000).padStart(6, '0');
}

function decodeBase32(value: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;

  for (const character of value.toUpperCase().replace(/=+$/, '')) {
    const digit = alphabet.indexOf(character);
    if (digit < 0) throw new Error('The test TOTP seed is not valid base32.');
    buffer = ((buffer << 5) | digit) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) {
    throw new Error('The test TOTP seed has invalid trailing bits.');
  }
  return Buffer.from(bytes);
}
