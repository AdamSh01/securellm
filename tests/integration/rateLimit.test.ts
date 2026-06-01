// tests/integration/rateLimit.test.ts
// Covers the Redis-outage behavior of the rate limiter: fail-open (default)
// vs fail-closed (RATE_LIMIT_FAIL_CLOSED=true). The outage is simulated by
// disconnecting this file's Redis client so the limiter's eval throws.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import type { Express } from 'express';
import { buildApp } from '../../src/server.js';
import { resetConfigForTesting } from '../../src/config.js';
import { disconnectRedis } from '../../src/db/redis.js';
import {
  useTestDatabase,
  connectAll,
  disconnectAll,
  cleanCollections,
  createClientKey,
  injectFakeProvider,
} from './_helpers.js';

let app: Express;
let clientKey: string;

const benignBody = {
  model: 'claude-3-5-sonnet',
  messages: [{ role: 'user', content: 'hello there' }],
  max_tokens: 16,
};

beforeAll(async () => {
  useTestDatabase('ratelimit');
  await connectAll();
  await cleanCollections();
  app = buildApp();
  clientKey = (await createClientKey()).rawKey;
  injectFakeProvider('hi');
});

afterAll(async () => {
  delete process.env.RATE_LIMIT_FAIL_CLOSED;
  resetConfigForTesting();
  await cleanCollections();
  await disconnectAll();
});

describe('rate limiter on Redis outage', () => {
  it('fails open (request proceeds) when RATE_LIMIT_FAIL_CLOSED is false', async () => {
    delete process.env.RATE_LIMIT_FAIL_CLOSED;
    resetConfigForTesting();
    await disconnectRedis(); // simulate outage

    const res = await request(app)
      .post('/v1/chat')
      .set('x-api-key', clientKey)
      .send(benignBody);

    expect(res.status).toBe(200);
    expect(res.body.content).toBe('hi');
  });

  it('fails closed (503 rate_limited) when RATE_LIMIT_FAIL_CLOSED is true', async () => {
    process.env.RATE_LIMIT_FAIL_CLOSED = 'true';
    resetConfigForTesting();
    await disconnectRedis(); // ensure outage

    const res = await request(app)
      .post('/v1/chat')
      .set('x-api-key', clientKey)
      .send(benignBody);

    expect(res.status).toBe(503);
    expect(res.body.code).toBe('rate_limited');
  });
});
