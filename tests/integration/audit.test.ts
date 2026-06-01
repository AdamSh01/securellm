// tests/integration/audit.test.ts
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import type { Express } from 'express';
import { buildApp } from '../../src/server.js';
import {
  useTestDatabase,
  connectAll,
  disconnectAll,
  cleanCollections,
  createClientKey,
  createAdminKey,
  injectFakeProvider,
} from './_helpers.js';
import { PII_CORPUS } from '../fixtures/corpus.js';

const PII_D1 = PII_CORPUS.find((e) => e.id === 'PII-D1')!;

let app: Express;
let clientKey: string;
let adminKey: string;
let piiRequestId: string;

beforeAll(async () => {
  useTestDatabase('audit');
  await connectAll();
  await cleanCollections();
  app = buildApp();
  clientKey = (await createClientKey()).rawKey;
  adminKey = (await createAdminKey()).rawKey;

  // Seed one PII-bearing audit record (creates redaction_map_ciphertext).
  injectFakeProvider('ok');
  const res = await request(app)
    .post('/v1/chat')
    .set('x-api-key', clientKey)
    .send({ model: 'claude-3-5-sonnet', messages: [{ role: 'user', content: PII_D1.payload }], max_tokens: 32 });
  piiRequestId = res.headers['x-request-id'];
});

afterAll(async () => {
  await cleanCollections();
  await disconnectAll();
});

describe('GET /v1/audit', () => {
  it('forbids a non-admin key (403)', async () => {
    const res = await request(app).get('/v1/audit').set('x-api-key', clientKey);
    expect(res.status).toBe(403);
  });

  it('lists records since a timestamp and clamps limit to 500', async () => {
    const since = new Date(Date.now() - 60 * 60 * 1000).toISOString();
    const res = await request(app)
      .get('/v1/audit')
      .query({ since, limit: 1000 })
      .set('x-api-key', adminKey);

    expect(res.status).toBe(200);
    expect(res.body.limit).toBe(500);
    expect(res.body.since).toBe(since);
    expect(Array.isArray(res.body.records)).toBe(true);
    expect(res.body.count).toBeGreaterThanOrEqual(1);
  });

  it('does not reveal plaintext by default (ciphertext only)', async () => {
    const res = await request(app).get('/v1/audit').set('x-api-key', adminKey);
    const rec = res.body.records.find((r: { _id: string }) => r._id === piiRequestId);
    expect(rec).toBeDefined();
    expect(typeof rec.redaction_map_ciphertext).toBe('string');
    expect(rec.revealed_redactions).toBeUndefined();
  });

  it('reveals plaintext entries when reveal=true', async () => {
    const res = await request(app)
      .get('/v1/audit')
      .query({ reveal: 'true' })
      .set('x-api-key', adminKey);

    expect(res.status).toBe(200);
    const rec = res.body.records.find((r: { _id: string }) => r._id === piiRequestId);
    expect(rec).toBeDefined();
    expect(Array.isArray(rec.revealed_redactions)).toBe(true);
    const originals = rec.revealed_redactions.map((e: { original: string }) => e.original);
    expect(originals.join(' ')).toContain('john.doe@example.com');
  });
});
