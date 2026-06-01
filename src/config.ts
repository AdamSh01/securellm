// src/config.ts
// Load + validate process.env at startup. Throws on missing/invalid REQUIRED
// vars. Provider keys are optional (service still boots; /v1/chat returns 503
// if a requested provider is not ready).

import { config as loadDotenv } from 'dotenv';

loadDotenv();

export interface Config {
  port: number;
  mongoUri: string;
  redisUri: string;
  apiKeyPepper: string; // length >= 32
  redactionKey: Buffer; // 32 bytes, decoded from base64
  anthropicApiKey: string | null;
  openaiApiKey: string | null;
  rateLimitDefaultPerMin: number;
  rateLimitFailClosed: boolean;
  chainEnabled: boolean;
  nodeEnv: 'development' | 'production' | 'test';
}

class ConfigError extends Error {
  constructor(message: string) {
    super(`config error: ${message}`);
    this.name = 'ConfigError';
  }
}

function requireEnv(name: string): string {
  const v = process.env[name];
  if (v === undefined || v === '') {
    throw new ConfigError(`required environment variable ${name} is missing`);
  }
  return v;
}

function optionalEnv(name: string): string | null {
  const v = process.env[name];
  return v === undefined || v === '' ? null : v;
}

function parseIntEnv(name: string, fallback: number): number {
  const v = process.env[name];
  if (v === undefined || v === '') return fallback;
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) {
    throw new ConfigError(`${name} must be a positive integer, got "${v}"`);
  }
  return n;
}

function parseNodeEnv(): Config['nodeEnv'] {
  const v = process.env.NODE_ENV ?? 'development';
  if (v === 'development' || v === 'production' || v === 'test') return v;
  throw new ConfigError(`NODE_ENV must be development|production|test, got "${v}"`);
}

function parseRedactionKey(): Buffer {
  const raw = requireEnv('REDACTION_KEY');
  let buf: Buffer;
  try {
    buf = Buffer.from(raw, 'base64');
  } catch {
    throw new ConfigError('REDACTION_KEY is not valid base64');
  }
  if (buf.length !== 32) {
    throw new ConfigError(
      `REDACTION_KEY must decode to exactly 32 bytes (got ${buf.length}); generate with: openssl rand -base64 32`,
    );
  }
  return buf;
}

function parsePepper(): string {
  const pepper = requireEnv('API_KEY_PEPPER');
  if (pepper.length < 32) {
    throw new ConfigError('API_KEY_PEPPER must be at least 32 characters');
  }
  return pepper;
}

function buildConfig(): Config {
  return {
    port: parseIntEnv('PORT', 3000),
    mongoUri: requireEnv('MONGODB_URI'),
    redisUri: requireEnv('REDIS_URI'),
    apiKeyPepper: parsePepper(),
    redactionKey: parseRedactionKey(),
    anthropicApiKey: optionalEnv('ANTHROPIC_API_KEY'),
    openaiApiKey: optionalEnv('OPENAI_API_KEY'),
    rateLimitDefaultPerMin: parseIntEnv('RATE_LIMIT_DEFAULT_PER_MIN', 30),
    rateLimitFailClosed: (process.env.RATE_LIMIT_FAIL_CLOSED ?? 'false').toLowerCase() === 'true',
    chainEnabled: (process.env.CHAIN_ENABLED ?? 'false').toLowerCase() === 'true',
    nodeEnv: parseNodeEnv(),
  };
}

// Lazily-built singleton so importing this module does not throw before the
// process is ready to validate (e.g. tests that set env in a setup hook).
let cached: Config | null = null;

export function getConfig(): Config {
  if (cached === null) {
    cached = buildConfig();
  }
  return cached;
}

/** Test helper: force a re-read of process.env on next getConfig(). */
export function resetConfigForTesting(): void {
  cached = null;
}
