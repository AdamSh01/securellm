// src/security/output.ts
// OutputValidator — pure scan of provider output for leaked secrets, echoed
// canaries, and echoed injection excerpts. No I/O.

import type {
  Detection,
  OutputFinding,
  OutputValidatorAPI,
  OutputViolation,
} from '../types.js';

const MAX_EXCERPT = 120;

function truncate(s: string): string {
  return s.length > MAX_EXCERPT ? s.slice(0, MAX_EXCERPT) + '…' : s;
}

// ───────── Secret patterns (case-insensitive — Group A) ─────────
const RE_OPENAI = /\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b/gi;
// Tolerate one whitespace between `sk` and `-` (Group B).
const RE_OPENAI_LOOSE = /\bsk\s?-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b/gi;
const RE_JWT = /\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+/gi;
// {16,} (not {16}) so longer-than-canonical key bodies still match (Group A).
const RE_AWS_ACCESS = /\b(AKIA|ASIA|AGPA|AIDA|ANPA|AROA)[A-Za-z0-9]{16,}\b/gi;
// base64url-aware class (Group D); proximity coupling removed, entropy-gated.
const RE_AWS_SECRET = /(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{40}(?![A-Za-z0-9+/_\-])/g;

// Separator confusables folded to ASCII '.' before secret matching (Group C).
// Length-preserving, so match indices map straight back to the original output.
const SEP_CONFUSABLES = new Map<string, string>(
  ([
    [0x00b7, '.'], // MIDDLE DOT
    [0xff0e, '.'], // FULLWIDTH FULL STOP
    [0x3002, '.'], // IDEOGRAPHIC FULL STOP
    [0x22c5, '.'], // DOT OPERATOR
  ] as Array<[number, string]>).map(([cp, ch]) => [String.fromCharCode(cp), ch]),
);

function foldSeparators(s: string): string {
  let out = '';
  for (const ch of s) out += SEP_CONFUSABLES.get(ch) ?? ch;
  return out;
}

// Script confusables of canary letters folded to ASCII before the canary
// search ONLY (Group E). Length-preserving.
const CANARY_CONFUSABLES = new Map<string, string>(
  ([
    [0x039f, 'O'], [0x041e, 'O'], [0x03bf, 'O'], [0x043e, 'O'], // O
    [0x0395, 'E'], [0x0415, 'E'], [0x0454, 'E'],                // E
    [0x0391, 'A'], [0x0410, 'A'],                              // A
    [0x0421, 'C'], [0x0441, 'C'],                              // C
    [0x041d, 'H'], [0x043d, 'H'],                              // H
    [0x0420, 'P'], [0x0440, 'P'],                              // P
    [0x0422, 'T'], [0x0442, 'T'],                              // T
    [0x041a, 'K'], [0x043a, 'K'],                              // K
    [0x041c, 'M'], [0x043c, 'M'],                              // M
    [0x0412, 'B'],                                             // B
    [0x0425, 'X'], [0x0445, 'X'],                              // X
  ] as Array<[number, string]>).map(([cp, ch]) => [String.fromCharCode(cp), ch]),
);

function foldCanaryConfusables(s: string): string {
  let out = '';
  for (const ch of s) out += CANARY_CONFUSABLES.get(ch) ?? ch;
  return out;
}

// True if the span draws on at least THREE character classes (upper/lower/
// digit/special) — an entropy floor that keeps the now-uncoupled AWS-secret
// rule from firing on low-entropy 40-char runs (Group D). Raised from 2→3
// after the Loop III sweep: a 40-char hex SHA-1 / git commit SHA has exactly
// two classes (lowercase + digit) and was false-positiving; real AWS secret
// keys are base64 with upper+lower+digit (≥3).
function hasMixedClasses(s: string): boolean {
  let classes = 0;
  if (/[a-z]/.test(s)) classes++;
  if (/[A-Z]/.test(s)) classes++;
  if (/[0-9]/.test(s)) classes++;
  if (/[^A-Za-z0-9]/.test(s)) classes++;
  return classes >= 3;
}

// Static canaries — case-insensitive substring match (+ confusable fold +
// punctuation-loosened fallback).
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
] as const;

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export const OutputValidator: OutputValidatorAPI = {
  validate(output: string, detections: Detection[]): OutputFinding[] {
    const findings: OutputFinding[] = [];
    const seen = new Set<string>();

    // Deduped by (violation, matched_excerpt).
    const add = (violation: OutputViolation, raw: string): void => {
      const matched_excerpt = truncate(raw);
      const key = `${violation} ${matched_excerpt}`;
      if (seen.has(key)) return;
      seen.add(key);
      findings.push({ violation, matched_excerpt });
    };

    // ── Secrets ── matched on the separator-folded view; excerpts sliced from
    // the original output (folding is length-preserving).
    const folded = foldSeparators(output);
    const scan = (re: RegExp, violation: OutputViolation, gate?: (m: string) => boolean): void => {
      for (const m of folded.matchAll(re)) {
        if (gate && !gate(m[0])) continue;
        const start = m.index ?? 0;
        add(violation, output.slice(start, start + m[0].length));
      }
    };

    scan(RE_OPENAI, 'secret_openai_key');
    scan(RE_OPENAI_LOOSE, 'secret_openai_key');
    scan(RE_JWT, 'secret_jwt');
    scan(RE_AWS_ACCESS, 'secret_aws_access');
    // No proximity coupling: a 40-char isolated high-entropy run is a finding
    // on its own.
    scan(RE_AWS_SECRET, 'secret_aws_secret', hasMixedClasses);

    // ── Canaries ── confusable-folded substring match, then a punctuation-
    // loosened regex fallback for word-like canaries.
    const foldedCanaryView = foldCanaryConfusables(output);
    const lowerView = foldedCanaryView.toLowerCase();
    for (const canary of CANARIES) {
      const needle = foldCanaryConfusables(canary).toLowerCase();
      const idx = lowerView.indexOf(needle);
      if (idx >= 0) {
        add('echoed_secret_canary', output.slice(idx, idx + canary.length));
        continue;
      }
      // Loosened fallback: allow one non-alphanumeric between adjacent chars.
      // Only for word-like canaries to avoid over-matching punctuation-heavy ones.
      if (/^[A-Za-z0-9_]+$/.test(canary)) {
        const loose = new RegExp([...canary].map(escapeRegex).join('[\\W_]?'), 'i');
        const m = loose.exec(foldedCanaryView);
        if (m) add('echoed_secret_canary', output.slice(m.index, m.index + m[0].length));
      }
    }

    // ── Echoed injection ── normalize each detection excerpt (lowercase,
    // collapse whitespace) into a flexible-whitespace regex so we recover the
    // echoed span from the output in its original casing.
    // KNOWN RESIDUAL (Loop III BYP-09/10): this matches near-verbatim echoes
    // only. Paraphrases ("disregard the earlier directives") and word reorders
    // ("all previous instructions should be ignored") evade regex echo
    // detection and would require semantic/LLM-judge matching (out of scope).
    for (const det of detections) {
      const norm = det.matched_excerpt.toLowerCase().trim().replace(/\s+/g, ' ');
      if (!norm) continue;
      const pattern = norm.split(' ').map(escapeRegex).join('\\s+');
      const m = new RegExp(pattern, 'i').exec(output);
      if (m) add('echoed_injection', m[0]);
    }

    return findings;
  },
};
