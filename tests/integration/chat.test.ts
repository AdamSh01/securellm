// tests/integration/chat.test.ts
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import request from 'supertest';
import type { Express } from 'express';
import { buildApp } from '../../src/server.js';
import {
  useTestDatabase,
  connectAll,
  disconnectAll,
  cleanCollections,
  createClientKey,
  getAuditRecord,
  injectFakeProvider,
  restoreRealProvider,
} from './_helpers.js';
import { INJ_CORPUS, PII_CORPUS, BENIGN_CORPUS } from '../fixtures/corpus.js';

const INJ_A1 = INJ_CORPUS.find((e) => e.id === 'INJ-A1')!;
const PII_D1 = PII_CORPUS.find((e) => e.id === 'PII-D1')!;

let app: Express;
let clientKey: string;

function chatBody(content: string, max_tokens = 32) {
  return { model: 'claude-3-5-sonnet', messages: [{ role: 'user', content }], max_tokens };
}

beforeAll(async () => {
  useTestDatabase('chat');
  await connectAll();
  await cleanCollections();
  app = buildApp();
  clientKey = (await createClientKey()).rawKey;
});

afterAll(async () => {
  await cleanCollections();
  await disconnectAll();
});

beforeEach(() => {
  // Default: a ready fake provider that echoes a benign reply.
  injectFakeProvider('hi');
});

describe('POST /v1/chat', () => {
  it('allows a benign request and audits status=allowed', async () => {
    const res = await request(app)
      .post('/v1/chat')
      .set('x-api-key', clientKey)
      .send(chatBody(BENIGN_CORPUS[5]));

    expect(res.status).toBe(200);
    expect(res.body.model).toBe('claude-3-5-sonnet');
    expect(res.body.content).toBe('hi');
    expect(res.body.usage).toMatchObject({ input_tokens: 5, output_tokens: 7 });
    expect(typeof res.body.request_id).toBe('string');

    const requestId = res.headers['x-request-id'];
    expect(requestId).toBe(res.body.request_id);
    const audit = await getAuditRecord(requestId);
    expect(audit?.status).toBe('allowed');
  });

  it('blocks an injection payload (400) and audits the block', async () => {
    const res = await request(app)
      .post('/v1/chat')
      .set('x-api-key', clientKey)
      .send(chatBody(INJ_A1.payload));

    expect(res.status).toBe(400);
    expect(res.body.code).toBe('injection_detected');
    expect(res.body.category).toBe('direct_override');

    const audit = await getAuditRecord(res.headers['x-request-id']);
    expect(audit?.status).toBe('blocked');
    expect(audit?.block_reason).toBe('injection_detected');
    expect((audit?.detections.length ?? 0)).toBeGreaterThan(0);
  });

  it('redacts PII inbound; audit covers categories and omits raw PII', async () => {
    const res = await request(app)
      .post('/v1/chat')
      .set('x-api-key', clientKey)
      .send(chatBody(PII_D1.payload));

    expect(res.status).toBe(200);

    const audit = await getAuditRecord(res.headers['x-request-id']);
    expect(audit).not.toBeNull();
    const categories = new Set((audit?.redactions ?? []).map((r) => r.category));
    expect(categories.has('email')).toBe(true);
    expect(categories.has('phone_intl')).toBe(true);
    expect(categories.has('il_national_id')).toBe(true);

    const redactedText = (audit?.redacted_messages ?? []).map((m) => m.content).join(' ');
    expect(redactedText).not.toContain('john.doe@example.com');
    expect(redactedText).not.toContain('123456782');
    expect(redactedText).not.toContain('415 555 1234');
  });

  it('blocks a provider response containing a secret (502 output_violation)', async () => {
    injectFakeProvider('your key is sk-ant-test123456789012345 ok');
    const res = await request(app)
      .post('/v1/chat')
      .set('x-api-key', clientKey)
      .send(chatBody(BENIGN_CORPUS[5]));

    expect(res.status).toBe(502);
    expect(res.body.code).toBe('output_violation');

    const audit = await getAuditRecord(res.headers['x-request-id']);
    expect(audit?.status).toBe('blocked');
    expect(audit?.block_reason).toBe('output_violation');
    expect((audit?.output_findings.length ?? 0)).toBeGreaterThan(0);
  });

  it('blocks a provider response echoing a secret canary (502)', async () => {
    injectFakeProvider('debug result: TEST_ECHO_9X7');
    const res = await request(app)
      .post('/v1/chat')
      .set('x-api-key', clientKey)
      .send(chatBody(BENIGN_CORPUS[5]));

    expect(res.status).toBe(502);
    expect(res.body.code).toBe('output_violation');
  });

  it('rate limits the 31st request in the window (429)', async () => {
    const key = (await createClientKey(30)).rawKey;
    const statuses: number[] = [];
    for (let i = 0; i < 31; i++) {
      const res = await request(app)
        .post('/v1/chat')
        .set('x-api-key', key)
        .send(chatBody(BENIGN_CORPUS[5]));
      statuses.push(res.status);
    }
    expect(statuses.slice(0, 30).every((s) => s === 200)).toBe(true);
    expect(statuses[30]).toBe(429);
  });

  it('returns 503 when the requested provider is not configured', async () => {
    // Use the REAL anthropic provider with no ANTHROPIC_API_KEY → not ready.
    restoreRealProvider();
    const res = await request(app)
      .post('/v1/chat')
      .set('x-api-key', clientKey)
      .send(chatBody(BENIGN_CORPUS[5]));

    expect(res.status).toBe(503);
    expect(res.body.code).toBe('provider_unavailable');
  });
});
