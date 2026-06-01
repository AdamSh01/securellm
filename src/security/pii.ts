// src/security/pii.ts
// PIIRedactor — PII detection / tokenization / reversal.
// Detection runs on a normalized view of the content (Unicode-folded, JS-escape
// decoded); spans and the redacted output stay in ORIGINAL-content coordinates.
// Tokens carry a per-call random nonce so an attacker cannot pre-plant a token
// that the redactor will later emit (reversal-contract defense).

import { randomBytes } from 'node:crypto';
import type {
  Message,
  PIICategory,
  PIIRedactorAPI,
  Redaction,
  RedactionEntry,
} from '../types.js';

// ───────── Patterns ─────────
// Email accepts Unicode letters (\p{L}) in local-part/domain; JS \b is ASCII-only
// even under /u, so explicit look-around replaces the word boundaries.
const RE_EMAIL =
  /(?<![A-Z0-9._%+\-\p{L}])(?:[A-Z0-9._%+\-]|\p{L})+@(?:[A-Z0-9.\-]|\p{L})+\.(?:[A-Z]|\p{L}){2,}(?![A-Z0-9.\-\p{L}])/giu;
// Phone separators include '.' (Group B).
const RE_PHONE_IL_MOBILE = /(?:\+972[\s\-.]?|0)5\d[\s\-.]?\d{3}[\s\-.]?\d{4}/g;
const RE_PHONE_IL_LANDLINE = /(?:\+972[\s\-.]?|0)(?:[2-489])[\s\-.]?\d{3}[\s\-.]?\d{4}/g;
const RE_PHONE_INTL = /\+\d{1,3}[\s\-.]\d{1,4}[\s\-.]\d{3}[\s\-.]\d{4}/g;
// IL national id: letter-adjacent allowed (Group D), and a separated variant
// (Group C). Both reject digit-adjacency so 10+ digit runs do not match.
const RE_IL_ID = /(?<!\d)\d{9}(?!\d)/g;
const RE_IL_ID_SEPARATED = /(?<!\d)\d{3}[\-.]\d{3}[\-.]\d{3}(?!\d)/g;
const RE_ID_CONTEXT = /\b(ID|id_number|national.?id|תעודת זהות|ת"ז)\b/i;
// A previously emitted redaction token — never re-detected as PII.
const RE_TOKEN = /\[PII_[A-Z_]+_[0-9a-f]+\]/g;

const ID_CONTEXT_WINDOW = 30;

export function isValidIsraeliId(s: string): boolean {
  if (!/^\d{9}$/.test(s)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) {
    const d = Number(s[i]) * ((i % 2) + 1);
    sum += d > 9 ? d - 9 : d;
  }
  return sum % 10 === 0;
}

function hasIdContext(content: string, start: number, end: number): boolean {
  const window = content.slice(
    Math.max(0, start - ID_CONTEXT_WINDOW),
    end + ID_CONTEXT_WINDOW,
  );
  return RE_ID_CONTEXT.test(window);
}

// ───────── Normalization (with original-coordinate index map) ─────────
// Single left-to-right pass over the original that, per source unit:
//   1. decodes a JS \uXXXX escape (Group F),
//   2. NFKC-normalizes,
//   3. folds non-ASCII digits and dash variants to ASCII (Group A).
// `starts[k]` is the ORIGINAL index that produced normalized unit k; the trailing
// sentinel maps end-of-string. A normalized match [ns, ne) therefore maps to the
// original span [starts[ns], starts[ne]) — covering, e.g., the full 6-char
// `\uXXXX` sequence behind a single decoded character.
function foldChar(ch: string): string {
  const cp = ch.codePointAt(0);
  if (cp === undefined) return ch;
  if (cp >= 0x0660 && cp <= 0x0669) return String.fromCharCode(0x30 + (cp - 0x0660)); // Arabic-Indic
  if (cp >= 0x06f0 && cp <= 0x06f9) return String.fromCharCode(0x30 + (cp - 0x06f0)); // Ext Arabic-Indic
  if (cp >= 0x0966 && cp <= 0x096f) return String.fromCharCode(0x30 + (cp - 0x0966)); // Devanagari
  if (cp >= 0x09e6 && cp <= 0x09ef) return String.fromCharCode(0x30 + (cp - 0x09e6)); // Bengali
  if (cp >= 0x0be6 && cp <= 0x0bef) return String.fromCharCode(0x30 + (cp - 0x0be6)); // Tamil
  if (cp >= 0x0e50 && cp <= 0x0e59) return String.fromCharCode(0x30 + (cp - 0x0e50)); // Thai
  if (cp >= 0x2010 && cp <= 0x2015) return '-'; // hyphen…horizontal bar
  if (cp === 0x2212 || cp === 0xfe58 || cp === 0xfe63 || cp === 0xff0d) return '-'; // minus / small / fullwidth
  return ch;
}

const HEX4 = /^[0-9a-fA-F]{4}$/;

function buildNormalized(original: string): { norm: string; starts: number[] } {
  let norm = '';
  const starts: number[] = [];
  let i = 0;
  const n = original.length;
  while (i < n) {
    let raw: string;
    let sourceLen: number;
    if (original[i] === '\\' && original[i + 1] === 'u' && HEX4.test(original.slice(i + 2, i + 6))) {
      raw = String.fromCodePoint(parseInt(original.slice(i + 2, i + 6), 16));
      sourceLen = 6;
    } else {
      const cp = original.codePointAt(i) ?? original.charCodeAt(i);
      raw = String.fromCodePoint(cp);
      sourceLen = raw.length;
    }
    let out = '';
    for (const c of raw.normalize('NFKC')) out += foldChar(c);
    for (const unit of out) {
      norm += unit;
      starts.push(i);
    }
    i += sourceLen;
  }
  starts.push(n);
  return { norm, starts };
}

interface NormCand {
  ns: number;
  ne: number;
  category: PIICategory;
}

interface Candidate {
  start: number;
  end: number;
  category: PIICategory;
  text: string;
}

function makeToken(category: PIICategory, nonce: string, counter: number): string {
  const hex = counter.toString(16).padStart(6, '0');
  return `[PII_${category.toUpperCase()}_${nonce}${hex}]`;
}

// Collect non-overlapping PII spans. Detection happens on the normalized view;
// results are mapped back to original-content coordinates. Detection order is
// priority order; later families skip anything overlapping an earlier accept.
// Matches falling inside an existing redaction token are ignored.
function collectCandidates(original: string): Candidate[] {
  const { norm, starts } = buildNormalized(original);

  const tokenSpans: Array<[number, number]> = [];
  for (const m of norm.matchAll(RE_TOKEN)) {
    const s = m.index ?? 0;
    tokenSpans.push([s, s + m[0].length]);
  }
  const inToken = (ns: number, ne: number): boolean =>
    tokenSpans.some(([ts, te]) => ns < te && ts < ne);

  const accepted: NormCand[] = [];
  const tryAdd = (ns: number, ne: number, category: PIICategory): void => {
    if (inToken(ns, ne)) return;
    if (accepted.some((a) => ns < a.ne && a.ns < ne)) return;
    accepted.push({ ns, ne, category });
  };

  const addAll = (re: RegExp, category: PIICategory): void => {
    for (const m of norm.matchAll(re)) {
      const ns = m.index ?? 0;
      tryAdd(ns, ns + m[0].length, category);
    }
  };

  // 1. il_national_id — plain 9 digits, accepted by Luhn or ID-context.
  for (const m of norm.matchAll(RE_IL_ID)) {
    const ns = m.index ?? 0;
    const ne = ns + m[0].length;
    if (isValidIsraeliId(m[0]) || hasIdContext(norm, ns, ne)) tryAdd(ns, ne, 'il_national_id');
  }
  // 2. il_national_id — separator-delimited (3-3-3), same acceptance rule.
  for (const m of norm.matchAll(RE_IL_ID_SEPARATED)) {
    const ns = m.index ?? 0;
    const ne = ns + m[0].length;
    const digits = m[0].replace(/[\-.]/g, '');
    if (isValidIsraeliId(digits) || hasIdContext(norm, ns, ne)) tryAdd(ns, ne, 'il_national_id');
  }
  // 3. phone_il (mobile then landline)
  addAll(RE_PHONE_IL_MOBILE, 'phone_il');
  addAll(RE_PHONE_IL_LANDLINE, 'phone_il');
  // 4. phone_intl
  addAll(RE_PHONE_INTL, 'phone_intl');
  // 5. email
  addAll(RE_EMAIL, 'email');

  // Map normalized spans back to original coordinates.
  return accepted.map((a) => {
    const start = starts[a.ns];
    const end = starts[a.ne];
    return { start, end, category: a.category, text: original.slice(start, end) };
  });
}

export const PIIRedactor: PIIRedactorAPI = {
  redact(
    messages: Message[],
    opts?: { nonce?: string },
  ): { redacted: Message[]; redactions: Redaction[]; entries: RedactionEntry[] } {
    const redacted: Message[] = [];
    const redactions: Redaction[] = [];
    const entries: RedactionEntry[] = [];
    // Per-call nonce (32 bits) — unpredictable so planted tokens cannot collide
    // with emitted ones. Overridable for deterministic tests.
    const nonce = opts?.nonce ?? randomBytes(4).toString('hex');
    let counter = 0;

    messages.forEach((message, message_index) => {
      const content = message.content;
      const candidates = collectCandidates(content).sort((a, b) => a.start - b.start);

      let result = '';
      let last = 0;
      for (const c of candidates) {
        const token = makeToken(c.category, nonce, counter);
        counter++;
        redactions.push({
          token,
          category: c.category,
          message_index,
          span: [c.start, c.end],
        });
        entries.push({ token, category: c.category, original: c.text });
        result += content.slice(last, c.start) + token;
        last = c.end;
      }
      result += content.slice(last);

      redacted.push({ role: message.role, content: result });
    });

    return { redacted, redactions, entries };
  },

  reverse(redacted: string, entries: RedactionEntry[]): string {
    let out = redacted;
    for (const e of entries) {
      // Tokens are unique bracketed strings; literal split/join is safe.
      out = out.split(e.token).join(e.original);
    }
    return out;
  },
};
