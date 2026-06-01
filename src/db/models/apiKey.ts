// src/db/models/apiKey.ts
// Data-access for API key documents.

import type { ApiKeyDoc, ApiKeyRole } from '../../types.js';
import { collections } from '../mongo.js';
import { getConfig } from '../../config.js';
import { generateApiKey, hashApiKey } from '../../util/crypto.js';
import { newId } from '../../util/ulid.js';

/** Returns the key doc only if it exists and is not revoked. */
export async function findActiveByHash(hash: string): Promise<ApiKeyDoc | null> {
  const { apiKeys } = collections();
  const doc = await apiKeys.findOne({ key_hash: hash });
  if (!doc) return null;
  if (doc.revoked_at !== null && doc.revoked_at !== undefined) return null;
  return doc;
}

export async function create(
  role: ApiKeyRole,
  rateLimit?: number,
  label?: string,
): Promise<{ doc: ApiKeyDoc; rawKey: string }> {
  const config = getConfig();
  const rawKey = generateApiKey();
  const doc: ApiKeyDoc = {
    _id: newId(),
    key_hash: hashApiKey(rawKey, config.apiKeyPepper),
    role,
    rate_limit_per_min: rateLimit ?? config.rateLimitDefaultPerMin,
    ...(label !== undefined ? { label } : {}),
    created_at: new Date(),
    revoked_at: null,
  };
  const { apiKeys } = collections();
  await apiKeys.insertOne(doc);
  return { doc, rawKey };
}

export async function revoke(id: string): Promise<void> {
  const { apiKeys } = collections();
  await apiKeys.updateOne({ _id: id }, { $set: { revoked_at: new Date() } });
}
