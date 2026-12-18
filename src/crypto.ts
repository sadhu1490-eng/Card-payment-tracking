import crypto from 'crypto';

const KEY_HEX = process.env.CARD_KEY || '';

if (!/^[0-9a-fA-F]{64}$/.test(KEY_HEX)) {
  console.error('\n============================================================');
  console.error('ERROR: CARD_KEY must be set in .env as exactly 64 hex chars.');
  console.error('Generate one with:');
  console.error("  node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\"");
  console.error('============================================================\n');
  process.exit(1);
}

const KEY = Buffer.from(KEY_HEX, 'hex');

export function encryptCard(number: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const ct = Buffer.concat([cipher.update(String(number), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ct]).toString('base64');
}

export function decryptCard(enc: string): string {
  if (!enc || typeof enc !== 'string') return '';
  try {
    const buf = Buffer.from(enc, 'base64');
    if (buf.length < 28) return '';
    const iv = buf.subarray(0, 12);
    const tag = buf.subarray(12, 28);
    const ct = buf.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  } catch {
    return '';
  }
}

export function last4(number: string): string {
  return String(number).replace(/\D/g, '').slice(-4);
}
