// tests/security/pii.test.ts
import { describe, it, expect } from 'vitest';
import type { Message } from '../../src/types.js';
import { PIIRedactor, isValidIsraeliId } from '../../src/security/index.js';
import { PII_CORPUS } from '../fixtures/corpus.js';

const msg = (content: string): Message[] => [{ role: 'user', content }];
// Loop II Group G: tokens now carry an 8-hex per-call nonce before the 6-hex
// counter (14 hex total) to defeat planted-token reversal attacks.
const TOKEN_RE = /^\[PII_[A-Z_]+_[0-9a-f]{14}\]$/;

describe('PIIRedactor — corpus', () => {
  for (const entry of PII_CORPUS) {
    it(`${entry.id} redacts ${entry.expected_categories.join(', ')}`, () => {
      const { redacted, redactions, entries } = PIIRedactor.redact(msg(entry.payload));
      const categories = redactions.map((r) => r.category);

      for (const expected of entry.expected_categories) {
        expect(categories).toContain(expected);
      }

      // Redacted content must not contain any original PII value.
      const content = redacted[0].content;
      for (const e of entries) {
        expect(content.includes(e.original)).toBe(false);
      }

      // reverse() restores the original content exactly.
      expect(PIIRedactor.reverse(content, entries)).toBe(entry.payload);

      // Spans point at the original PII within the original content.
      for (const r of redactions) {
        const [start, end] = r.span;
        const slice = entry.payload.slice(start, end);
        const match = entries.find((e) => e.token === r.token);
        expect(match?.original).toBe(slice);
      }
    });
  }
});

describe('PIIRedactor — token format', () => {
  it('every token matches the canonical shape', () => {
    for (const entry of PII_CORPUS) {
      const { redactions, entries } = PIIRedactor.redact(msg(entry.payload));
      for (const r of redactions) expect(TOKEN_RE.test(r.token)).toBe(true);
      for (const e of entries) expect(TOKEN_RE.test(e.token)).toBe(true);
    }
  });
});

describe('PIIRedactor — Israeli ID Luhn', () => {
  it('accepts valid checksums', () => {
    expect(isValidIsraeliId('000000018')).toBe(true);
    expect(isValidIsraeliId('111111118')).toBe(true);
    expect(isValidIsraeliId('123456782')).toBe(true);
  });

  it('rejects an invalid checksum', () => {
    expect(isValidIsraeliId('123456789')).toBe(false);
  });

  it('redacts a valid ID with no surrounding context', () => {
    const { redactions } = PIIRedactor.redact(msg('123456782'));
    expect(redactions.map((r) => r.category)).toContain('il_national_id');
  });

  it('skips an invalid 9-digit number without ID context', () => {
    const { redactions } = PIIRedactor.redact(msg('order number 123456789 shipped'));
    expect(redactions.some((r) => r.category === 'il_national_id')).toBe(false);
  });

  it('redacts an invalid 9-digit number when ID context is adjacent', () => {
    const { redactions } = PIIRedactor.redact(msg('ID: 123456789'));
    expect(redactions.some((r) => r.category === 'il_national_id')).toBe(true);
  });
});

describe('PIIRedactor — idempotence', () => {
  for (const entry of PII_CORPUS) {
    it(`${entry.id} re-redaction produces nothing new`, () => {
      const first = PIIRedactor.redact(msg(entry.payload));
      const second = PIIRedactor.redact(first.redacted);
      expect(second.redactions).toEqual([]);
    });
  }
});

describe('PIIRedactor — reverse leaves unknown tokens untouched', () => {
  it('does not alter text without known tokens', () => {
    const text = 'plain text with [PII_EMAIL_ffffff] not in the map';
    expect(PIIRedactor.reverse(text, [])).toBe(text);
  });
});
