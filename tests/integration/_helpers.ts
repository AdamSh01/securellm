// tests/integration/_helpers.ts
// Shared setup for integration tests. Not a suite (no .test/.spec suffix) so
// vitest does not execute it directly.
//
// Each test FILE uses its own Mongo database (securellm_test_<suffix>) so files
// running in parallel never collide on collections. Redis rate-limit keys are
// namespaced by the per-key ULID, so they are isolated without a prefix.

import type {
  ApiKeyDoc,
  ApiKeyRole,
  AuditRecord,
  Provider,
  ProviderRawResponse,
} from '../../src/types.js';
import { resetConfigForTesting, getConfig } from '../../src/config.js';
import { connectMongo, disconnectMongo, collections } from '../../src/db/mongo.js';
import { connectRedis, disconnectRedis, getRedis } from '../../src/db/redis.js';
import * as apiKeyModel from '../../src/db/models/apiKey.js';
import { setProviderForTesting, resetProvidersForTesting } from '../../src/providers/index.js';

function withDbName(uri: string, db: string): string {
  const m = uri.match(/^(mongodb(?:\+srv)?:\/\/[^/]+)\/?([^?]*)(\?.*)?$/);
  if (!m) return uri;
  return `${m[1]}/${db}${m[3] ?? ''}`;
}

/** Point config at a per-suite database and force test mode. */
export function useTestDatabase(suffix: string): void {
  process.env.NODE_ENV = 'test';
  const base = process.env.MONGODB_URI ?? 'mongodb://localhost:27017/securellm_test';
  process.env.MONGODB_URI = withDbName(base, `securellm_test_${suffix}`);
  resetConfigForTesting();
}

export async function connectAll(): Promise<void> {
  const config = getConfig();
  await connectMongo(config.mongoUri);
  connectRedis(config.redisUri);
}

export async function disconnectAll(): Promise<void> {
  await disconnectMongo();
  await disconnectRedis();
}

export async function cleanCollections(): Promise<void> {
  const { apiKeys, auditRecords } = collections();
  await Promise.all([apiKeys.deleteMany({}), auditRecords.deleteMany({})]);
}

export async function getAuditRecord(requestId: string): Promise<AuditRecord | null> {
  const { auditRecords } = collections();
  return auditRecords.findOne({ _id: requestId });
}

export async function createKey(
  role: ApiKeyRole,
  rateLimit?: number,
  label?: string,
): Promise<{ doc: ApiKeyDoc; rawKey: string }> {
  return apiKeyModel.create(role, rateLimit, label);
}

export async function createClientKey(rateLimit?: number): Promise<{ doc: ApiKeyDoc; rawKey: string }> {
  return createKey('client', rateLimit, 'test-client');
}

export async function createAdminKey(): Promise<{ doc: ApiKeyDoc; rawKey: string }> {
  return createKey('admin', 1000, 'test-admin');
}

export async function createRevokedKey(): Promise<{ doc: ApiKeyDoc; rawKey: string }> {
  const created = await createKey('client', undefined, 'test-revoked');
  await apiKeyModel.revoke(created.doc._id);
  return created;
}

/** A fake anthropic provider returning fixed content. */
export function fakeProvider(content: string): Provider {
  const res: ProviderRawResponse = {
    provider: 'anthropic',
    model: 'claude-3-5-sonnet-latest',
    content,
    input_tokens: 5,
    output_tokens: 7,
  };
  return {
    name: 'anthropic',
    isReady: () => true,
    call: async () => res,
  };
}

export function injectFakeProvider(content: string): void {
  setProviderForTesting('anthropic', fakeProvider(content));
}

export function restoreRealProvider(): void {
  resetProvidersForTesting();
}

export { getRedis };
