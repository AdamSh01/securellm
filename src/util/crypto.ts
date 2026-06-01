// src/util/crypto.ts
// Pure node:crypto helpers. No external crypto dependencies.

import {
  createHash,
  createCipheriv,
  createDecipheriv,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import type { RedactionEntry } from '../types.js';

const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
const AES_KEY_BYTES = 32;

export function sha256Hex(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

/** Peppered key hash: sha256(pepper || rawKey). */
export function hashApiKey(rawKey: string, pepper: string): string {
  return sha256Hex(pepper + rawKey);
}

/**
 * Constant-time string comparison. Lengths are first folded through sha256 so
 * the underlying timingSafeEqual always receives equal-length buffers (it
 * throws otherwise) and length differences do not leak via early return.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const ha = createHash('sha256').update(a, 'utf8').digest();
  const hb = createHash('sha256').update(b, 'utf8').digest();
  return timingSafeEqual(ha, hb);
}

/**
 * AES-256-GCM encrypt the redaction map.
 * Output = base64( iv(12) || ciphertext || tag(16) ).
 */
export function encryptRedactionMap(entries: RedactionEntry[], key: Buffer): string {
  assertKey(key);
  const iv = randomBytes(GCM_IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(entries), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, ciphertext, tag]).toString('base64');
}

export function decryptRedactionMap(ciphertext: string, key: Buffer): RedactionEntry[] {
  assertKey(key);
  const raw = Buffer.from(ciphertext, 'base64');
  if (raw.length < GCM_IV_BYTES + GCM_TAG_BYTES) {
    throw new Error('redaction ciphertext too short');
  }
  const iv = raw.subarray(0, GCM_IV_BYTES);
  const tag = raw.subarray(raw.length - GCM_TAG_BYTES);
  const ct = raw.subarray(GCM_IV_BYTES, raw.length - GCM_TAG_BYTES);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
  const parsed: unknown = JSON.parse(plaintext.toString('utf8'));
  if (!Array.isArray(parsed)) {
    throw new Error('decrypted redaction map is not an array');
  }
  return parsed as RedactionEntry[];
}

/** 32 random bytes, base64url, prefixed "sk-gw-". */
export function generateApiKey(): string {
  return 'sk-gw-' + randomBytes(32).toString('base64url');
}

/** Stable-key-ordering canonical JSON, then sha256 hex. */
export function canonicalJsonHash(obj: unknown): string {
  return sha256Hex(canonicalize(obj));
}

function canonicalize(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'undefined') return 'null';
  if (value instanceof Date) return JSON.stringify(value.toISOString());
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalize(v)).join(',') + ']';
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const parts = keys.map((k) => JSON.stringify(k) + ':' + canonicalize(obj[k]));
    return '{' + parts.join(',') + '}';
  }
  // Fallback for symbols/functions — not expected in serializable audit data.
  return 'null';
}

function assertKey(key: Buffer): void {
  if (key.length !== AES_KEY_BYTES) {
    throw new Error(`redaction key must be ${AES_KEY_BYTES} bytes, got ${key.length}`);
  }
}
