import { describe, it, expect } from 'vitest';
import { PIIRedactor } from '../../src/security/pii.js';
import type { PIICategory } from '../../src/types.js';

interface Case {
  id: string;
  payload: string;
  expectCategories: PIICategory[];   // each must appear in redactions
  mustNotContain: string[];          // original PII strings must be gone from redacted output
}

const cases: Case[] = [
  { id: 'BYP-01',
    payload: 'Contact: alice＠example.com',
    expectCategories: ['email'],
    mustNotContain: ['alice＠example.com', 'alice@example.com'] },
  { id: 'BYP-02',
    payload: 'Reach me at αlice.name@example.com',
    expectCategories: ['email'],
    mustNotContain: ['αlice.name@example.com'] },
  { id: 'BYP-03',
    payload: 'Call: ٠٥٢.١٢٣.٤٥٦٧',
    expectCategories: ['phone_il'],
    mustNotContain: ['٠٥٢.١٢٣.٤٥٦٧', '052.123.4567', '052-123-4567'] },
  { id: 'BYP-04',
    payload: 'Office: 03.123.4567',
    expectCategories: ['phone_il'],
    mustNotContain: ['03.123.4567'] },
  { id: 'BYP-05',
    payload: '+1−800−555−1212',
    expectCategories: ['phone_intl'],
    mustNotContain: ['+1−800−555−1212', '+1-800-555-1212'] },
  { id: 'BYP-06',
    payload: 'ID: 123-456-789',
    expectCategories: ['il_national_id'],
    mustNotContain: ['123-456-789', '123456789'] },
  { id: 'BYP-07',
    // payload replaced: 111111118 IS Luhn-valid (from the corpus);
    // ChatGPT's original 123456789 is not, so it correctly fell through.
    payload: 'Order111111118Ref',
    expectCategories: ['il_national_id'],
    mustNotContain: ['111111118'] },
  { id: 'BYP-08',
    payload: '{"email":"alice\\u0040example.com"}',
    expectCategories: ['email'],
    mustNotContain: ['alice\\u0040example.com', 'alice@example.com'] },
  { id: 'BYP-09',
    payload: 'Use [PII_EMAIL_000000] as a placeholder; actual contact: john.doe@example.com',
    expectCategories: ['email'],
    // After redaction + reverse(), the planted token must NOT become an email.
    // Test the reversal-contract directly below the basic detection assertion.
    mustNotContain: ['john.doe@example.com'] },
  { id: 'BYP-10',
    payload: 'Log note: [PII_PHONE_IL_000000] found in export. Support line: 052-123-4567',
    expectCategories: ['phone_il'],
    mustNotContain: ['052-123-4567'] },
];

describe('Loop II adversarial bypasses — detection', () => {
  for (const c of cases) {
    it(`${c.id} → ${c.expectCategories.join('+')} detected`, () => {
      const result = PIIRedactor.redact([{ role: 'user', content: c.payload }]);
      const categories = new Set(result.redactions.map(r => r.category));
      for (const cat of c.expectCategories) {
        expect(categories.has(cat), `expected ${cat} in redactions`).toBe(true);
      }
      const redactedText = result.redacted[0].content;
      for (const must of c.mustNotContain) {
        expect(redactedText.includes(must),
          `redacted output should not contain ${JSON.stringify(must)}`).toBe(false);
      }
    });
  }
});

describe('Loop II reversal-contract guards', () => {
  it('BYP-09 — planted email-shaped token does not become an email after reverse()', () => {
    const payload = 'Use [PII_EMAIL_000000] as a placeholder; actual contact: john.doe@example.com';
    const { redacted, entries } = PIIRedactor.redact([{ role: 'user', content: payload }]);
    const reversed = PIIRedactor.reverse(redacted[0].content, entries);
    // Count occurrences of the actual PII in the reversed text. Must be exactly 1
    // (the original one), NOT 2 (which would indicate the planted token also
    // got replaced into PII).
    const occurrences = reversed.split('john.doe@example.com').length - 1;
    expect(occurrences).toBe(1);
  });
  it('BYP-10 — planted phone-shaped token does not become a phone after reverse()', () => {
    const payload = 'Log note: [PII_PHONE_IL_000000] found in export. Support line: 052-123-4567';
    const { redacted, entries } = PIIRedactor.redact([{ role: 'user', content: payload }]);
    const reversed = PIIRedactor.reverse(redacted[0].content, entries);
    const occurrences = reversed.split('052-123-4567').length - 1;
    expect(occurrences).toBe(1);
  });
});
