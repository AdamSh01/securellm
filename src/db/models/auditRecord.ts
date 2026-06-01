// src/db/models/auditRecord.ts
// Data-access for audit records, including optional tamper-evident hash chaining.

import type { AuditRecord } from '../../types.js';
import { collections } from '../mongo.js';
import { getConfig } from '../../config.js';
import { canonicalJsonHash } from '../../util/crypto.js';

const MAX_LIMIT = 500;

export async function insert(record: AuditRecord): Promise<void> {
  const config = getConfig();
  let toStore: AuditRecord = record;

  if (config.chainEnabled) {
    const previous_hash = await latestRecordHashForTenant();
    // Build the record with previous_hash set, then hash everything except the
    // record_hash field itself (which does not yet exist).
    const withPrev: AuditRecord = {
      ...record,
      previous_hash: previous_hash ?? undefined,
    };
    const { record_hash: _omit, ...hashable } = withPrev;
    void _omit;
    const record_hash = canonicalJsonHash(hashable);
    toStore = { ...withPrev, record_hash };
  }

  const { auditRecords } = collections();
  await auditRecords.insertOne(toStore);
}

/** Records since `since`, ascending by timestamp, limit clamped to 500. */
export async function findSince(since: Date, limit: number): Promise<AuditRecord[]> {
  const clamped = clampLimit(limit);
  const { auditRecords } = collections();
  return auditRecords
    .find({ timestamp: { $gte: since } })
    .sort({ timestamp: 1 })
    .limit(clamped)
    .toArray();
}

/** Most recent record_hash, or null if no chained record exists yet. */
export async function latestRecordHashForTenant(): Promise<string | null> {
  const { auditRecords } = collections();
  const latest = await auditRecords
    .find({ record_hash: { $exists: true } })
    .sort({ timestamp: -1 })
    .limit(1)
    .next();
  return latest?.record_hash ?? null;
}

export function clampLimit(limit: number): number {
  if (!Number.isFinite(limit) || limit <= 0) return MAX_LIMIT;
  return Math.min(Math.floor(limit), MAX_LIMIT);
}
