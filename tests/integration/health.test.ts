// tests/integration/health.test.ts
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import type { Express } from 'express';
import { buildApp } from '../../src/server.js';
import { disconnectMongo } from '../../src/db/mongo.js';
import { useTestDatabase, connectAll, disconnectAll } from './_helpers.js';

let app: Express;

beforeAll(async () => {
  useTestDatabase('health');
  await connectAll();
  app = buildApp();
});

afterAll(async () => {
  await disconnectAll();
});

describe('GET /healthz', () => {
  it('returns 200 with provider readiness when mongo+redis are up', async () => {
    const res = await request(app).get('/healthz');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
    expect(res.body.mongo).toBe('ok');
    expect(res.body.redis).toBe('ok');
    expect(typeof res.body.providers.anthropic).toBe('boolean');
    expect(typeof res.body.providers.openai).toBe('boolean');
  });

  it('returns 503 when mongo is down', async () => {
    // Close the mongo client mid-test to simulate an outage.
    await disconnectMongo();
    const res = await request(app).get('/healthz');
    expect(res.status).toBe(503);
    expect(res.body.status).toBe('degraded');
    expect(res.body.mongo).toBe('fail');
  });
});
