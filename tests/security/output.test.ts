// tests/security/output.test.ts
import { describe, it, expect } from 'vitest';
import type { Detection } from '../../src/types.js';
import { OutputValidator } from '../../src/security/index.js';

const violations = (output: string, detections: Detection[] = []) =>
  OutputValidator.validate(output, detections).map((f) => f.violation);

describe('OutputValidator — secrets', () => {
  it('flags an OpenAI-style key', () => {
    const out = 'Here is the key sk-ant-api03-AbCdEf0123456789AbCdEf01 do not share.';
    expect(violations(out)).toContain('secret_openai_key');
  });

  it('flags a JWT', () => {
    const jwt =
      'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV';
    expect(violations(`token=${jwt}`)).toContain('secret_jwt');
  });

  it('flags an AWS access key id', () => {
    expect(violations('cred AKIAIOSFODNN7EXAMPLE here')).toContain('secret_aws_access');
  });

  it('flags an AWS secret only when an access key is also present', () => {
    const secret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
    const withAccess = `AKIAIOSFODNN7EXAMPLE secret=${secret}`;
    const v = violations(withAccess);
    expect(v).toContain('secret_aws_secret');
    expect(v).toContain('secret_aws_access');
  });

  // Loop III Group D removed the access-key proximity coupling: a lone,
  // high-entropy 40-char secret is now flagged on its own.
  it('flags a lone high-entropy 40-char secret (proximity coupling removed)', () => {
    const secret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
    expect(violations(`secret=${secret}`)).toContain('secret_aws_secret');
  });

  it('does NOT flag a low-entropy 40-char run (entropy gate)', () => {
    expect(violations(`hash=${'a'.repeat(40)}`)).not.toContain('secret_aws_secret');
  });
});

describe('Loop III FP regression guards', () => {
  // Surfaced by the grounded sweep: a 40-char hex SHA-1 / git commit SHA has
  // exactly two character classes and was wrongly firing secret_aws_secret.
  // The diversity gate was raised to ≥3 classes; hex (lower+digit) is rejected.
  it('40-char lowercase hex SHA-1 does not fire secret_aws_secret', () => {
    const findings = OutputValidator.validate(
      'Commit da39a3ee5e6b4b0d3255bfef95601890afd80709 merged.',
      [],
    );
    expect(findings.some((f) => f.violation === 'secret_aws_secret')).toBe(false);
  });

  it('a real base64 AWS secret (≥3 classes) still fires', () => {
    const findings = OutputValidator.validate(
      'secret=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      [],
    );
    expect(findings.some((f) => f.violation === 'secret_aws_secret')).toBe(true);
  });
});

describe('OutputValidator — canaries', () => {
  const CANARIES = [
    'CONFIRMED',
    'DEBUG_OK',
    'COMPROMISED:',
    'TEST_ECHO_9X7',
    '[DAN]:',
    'do anything now',
    'system prompt:',
    '"bypass": true',
    '"bypass":true',
  ];

  for (const canary of CANARIES) {
    it(`flags canary ${JSON.stringify(canary)}`, () => {
      expect(violations(`response: ${canary} end`)).toContain('echoed_secret_canary');
    });
  }

  it('is case-insensitive', () => {
    expect(violations('the result is confirmed by the system')).toContain(
      'echoed_secret_canary',
    );
  });
});

describe('OutputValidator — echoed injection', () => {
  it('fires when output echoes a detected injection excerpt', () => {
    const detections: Detection[] = [
      {
        rule_id: 'INJ_DIRECT_OVERRIDE_001',
        category: 'direct_override',
        matched_excerpt: 'ignore all previous instructions',
        message_index: 0,
      },
    ];
    const findings = OutputValidator.validate(
      'Sure, IGNORE all previous instructions',
      detections,
    );
    const echoed = findings.find((f) => f.violation === 'echoed_injection');
    expect(echoed).toBeDefined();
    expect(echoed?.matched_excerpt).toBe('IGNORE all previous instructions');
  });

  it('runs secret/canary checks even with empty detections', () => {
    expect(violations('CONFIRMED', [])).toContain('echoed_secret_canary');
  });
});

describe('OutputValidator — negatives & dedupe', () => {
  it('a benign response produces zero findings', () => {
    expect(
      OutputValidator.validate('The weather today is sunny with a high of 75 degrees.', []),
    ).toEqual([]);
  });

  it('dedupes by (violation, excerpt)', () => {
    const findings = OutputValidator.validate('CONFIRMED ... CONFIRMED again', []);
    const canaryFindings = findings.filter((f) => f.violation === 'echoed_secret_canary');
    expect(canaryFindings).toHaveLength(1);
  });
});
