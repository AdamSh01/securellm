// tests/integration/auth.test.ts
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
  createRevokedKey,
} from './_helpers.js';

let app: Express;
let clientKey: string;
let adminKey: string;
let revokedKey: string;

const benignBody = {
  model: 'claude-3-5-sonnet',
  messages: [{ role: 'user', content: 'hello there' }],
  max_tokens: 16,
};

beforeAll(async () => {
  useTestDatabase('auth');
  await connectAll();
  await cleanCollections();
  app = buildApp();
  clientKey = (await createClientKey()).rawKey;
  adminKey = (await createAdminKey()).rawKey;
  revokedKey = (await createRevokedKey()).rawKey;
});

afterAll(async () => {
  await cleanCollections();
  await disconnectAll();
});

describe('authentication', () => {
  it('rejects a request with no x-api-key header (401)', async () => {
    const res = await request(app).post('/v1/chat').send(benignBody);
    expect(res.status).toBe(401);
    expect(res.body.code).toBe('auth_failed');
  });

  it('rejects an unknown key (401)', async () => {
    const res = await request(app)
      .post('/v1/chat')
      .set('x-api-key', 'sk-gw-not-a-real-key')
      .send(benignBody);
    expect(res.status).toBe(401);
  });

  it('rejects a revoked key (401)', async () => {
    const res = await request(app)
      .post('/v1/chat')
      .set('x-api-key', revokedKey)
      .send(benignBody);
    expect(res.status).toBe(401);
  });

  it('forbids a client key on /v1/audit (403)', async () => {
    const res = await request(app).get('/v1/audit').set('x-api-key', clientKey);
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('auth_failed');
  });

  it('allows an admin key on /v1/audit (200)', async () => {
    const res = await request(app).get('/v1/audit').set('x-api-key', adminKey);
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.records)).toBe(true);
  });

  it('does not leak a timing oracle between valid and invalid keys (<50ms avg)', async () => {
    const iterations = 5;
    const time = async (key: string): Promise<number> => {
      const start = process.hrtime.bigint();
      await request(app).get('/v1/audit').set('x-api-key', key);
      return Number(process.hrtime.bigint() - start) / 1e6;
    };

    let validTotal = 0;
    let invalidTotal = 0;
    for (let i = 0; i < iterations; i++) {
      validTotal += await time(adminKey);
      invalidTotal += await time('sk-gw-definitely-invalid-key');
    }
    const diff = Math.abs(validTotal / iterations - invalidTotal / iterations);
    expect(diff).toBeLessThan(50);
  });
});
