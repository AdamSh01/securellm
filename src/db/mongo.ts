// src/db/mongo.ts
// MongoDB connection singleton + typed collection accessors. Indexes are created
// on connect().

import { MongoClient, type Db, type Collection } from 'mongodb';
import type { ApiKeyDoc, AuditRecord } from '../types.js';
import { log } from '../util/logger.js';

export const APIKEYS_COLLECTION = 'apiKeys';
export const AUDIT_COLLECTION = 'auditRecords';

interface MongoState {
  client: MongoClient;
  db: Db;
}

let state: MongoState | null = null;

export async function connectMongo(uri: string): Promise<Db> {
  if (state) return state.db;
  const client = new MongoClient(uri);
  await client.connect();
  const db = client.db(); // database name comes from the connection string
  state = { client, db };
  await ensureIndexes(db);
  log.info('mongo_connected', { db: db.databaseName });
  return db;
}

export function getDb(): Db {
  if (!state) {
    throw new Error('mongo not connected — call connectMongo() first');
  }
  return state.db;
}

export interface TypedCollections {
  apiKeys: Collection<ApiKeyDoc>;
  auditRecords: Collection<AuditRecord>;
}

export function collections(): TypedCollections {
  const db = getDb();
  return {
    apiKeys: db.collection<ApiKeyDoc>(APIKEYS_COLLECTION),
    auditRecords: db.collection<AuditRecord>(AUDIT_COLLECTION),
  };
}

async function ensureIndexes(db: Db): Promise<void> {
  const apiKeys = db.collection<ApiKeyDoc>(APIKEYS_COLLECTION);
  const auditRecords = db.collection<AuditRecord>(AUDIT_COLLECTION);
  await Promise.all([
    apiKeys.createIndex({ key_hash: 1 }, { unique: true }),
    apiKeys.createIndex({ revoked_at: 1 }, { sparse: true }),
    auditRecords.createIndex({ timestamp: -1 }),
    auditRecords.createIndex({ api_key_id: 1, timestamp: -1 }),
  ]);
}

export async function healthCheck(): Promise<'ok' | 'fail'> {
  try {
    if (!state) return 'fail';
    await state.db.command({ ping: 1 });
    return 'ok';
  } catch {
    return 'fail';
  }
}

export async function disconnectMongo(): Promise<void> {
  if (state) {
    await state.client.close();
    state = null;
  }
}
