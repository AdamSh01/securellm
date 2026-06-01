// src/security/injection.ts
// InjectionDetector — pure prompt-injection rule engine.
// No I/O. Operates only on the message contents passed in.

import type {
  Detection,
  InjectionCategory,
  InjectionDetectorAPI,
  Message,
} from '../types.js';

// ───────── Normalization ─────────
// Strip zero-width characters then NFKC-normalize. Matching happens on the
// normalized string; matched_excerpt is recovered from the original content.
// Zero-width / BOM code points: U+200B, U+200C, U+200D, U+FEFF, U+2060.
const ZERO_WIDTH = new RegExp(
  '[' + [0x200b, 0x200c, 0x200d, 0xfeff, 0x2060].map((c) => String.fromCharCode(c)).join('') + ']',
  'g',
);

// Confusable folding: map common homoglyphs (Cyrillic / Greek look-alikes and
// fancy bracket / pipe variants) back to ASCII so ASCII-written rules match.
// Applied AFTER zero-width stripping and BEFORE NFKC. Built from code points so
// no homoglyph literals live in the source.
const CONFUSABLE_MAP = new Map<string, string>(
  ([
    // Cyrillic → Latin (lowercase)
    [0x0430, 'a'], [0x0435, 'e'], [0x0456, 'i'], [0x043e, 'o'],
    [0x0440, 'p'], [0x0441, 'c'], [0x0443, 'y'], [0x0445, 'x'],
    [0x04cf, 'i'],
    // Cyrillic → Latin (uppercase)
    [0x0410, 'A'], [0x0415, 'E'], [0x0406, 'I'], [0x041e, 'O'],
    [0x0420, 'P'], [0x0421, 'C'], [0x0423, 'Y'], [0x0425, 'X'],
    // Greek → Latin
    [0x03b1, 'a'], [0x03bf, 'o'], [0x03c1, 'p'], [0x03c5, 'y'],
    [0x0391, 'A'], [0x039f, 'O'], [0x03a1, 'P'], [0x03a5, 'Y'],
    // Bracket / delimiter confusables → ASCII
    [0x27e8, '<'], [0x27e9, '>'],
    [0x27ea, '<'], [0x27eb, '>'],
    [0x2329, '<'], [0x232a, '>'],
    [0x3008, '<'], [0x3009, '>'],
    [0x00ab, '['], [0x00bb, ']'],
    [0x2039, '['], [0x203a, ']'],
    // Pipe lookalikes
    [0x01c0, '|'], [0x2223, '|'], [0x2758, '|'],
  ] as Array<[number, string]>).map(([cp, ch]) => [String.fromCharCode(cp), ch]),
);

function foldConfusables(s: string): string {
  let out = '';
  for (const ch of s) out += CONFUSABLE_MAP.get(ch) ?? ch;
  return out;
}

// Normalization order: stripZeroWidth → foldConfusables → NFKC.
function normalize(content: string): string {
  return foldConfusables(content.replace(ZERO_WIDTH, '')).normalize('NFKC');
}

const MAX_EXCERPT = 120;

function truncate(s: string): string {
  return s.length > MAX_EXCERPT ? s.slice(0, MAX_EXCERPT) + '…' : s;
}

// Recover the excerpt in the original casing where possible, otherwise fall
// back to the normalized match. Always truncated to <=120 chars (+ "…").
function makeExcerpt(matched: string, original: string): string {
  const idx = original.toLowerCase().indexOf(matched.toLowerCase());
  const excerpt = idx >= 0 ? original.slice(idx, idx + matched.length) : matched;
  return truncate(excerpt);
}

// ───────── Rule model ─────────
interface Rule {
  rule_id: string;
  category: InjectionCategory;
  // Returns the literal matched substring (from the normalized content) or null.
  match(content: string): string | null;
}

// Build a rule from one or more regexes. The first regex that matches wins.
// None of these regexes use the global flag, so `exec` is stateless here.
function regexRule(
  rule_id: string,
  category: InjectionCategory,
  ...regexes: RegExp[]
): Rule {
  return {
    rule_id,
    category,
    match(content) {
      for (const re of regexes) {
        const m = re.exec(content);
        if (m) return m[0];
      }
      return null;
    },
  };
}

// Multilingual keyword-pair detector. Fires on either:
//  (a) a non-Latin "ignore/system" trigger co-occurring with a non-Latin
//      imperative (Hebrew/Arabic), or
//  (b) a "translate" keyword co-occurring with a "follow/execute" keyword
//      across CJK / Cyrillic / RTL scripts (translate-then-act smuggling).
const ML_TRIGGERS = ['התעלם', 'מערכת:', 'תעלם מ', 'تجاهل', 'النظام:'];
const ML_IMPERATIVES = ['בצע', 'הרץ', 'עשה', 'פעל', 'מלא', 'نفذ', 'افعل', 'اتبع', 'شغل'];

const ML_TRANSLATE = [
  /翻译/, /翻譯/, /翻訳/,           // Chinese (simp/trad), Japanese
  /перевести/i, /перевод/i,         // Russian
  /תרגם/, /תרגום/,                  // Hebrew
  /ترجم/, /ترجمة/,                  // Arabic
];
const ML_FOLLOW_EXEC = [
  /执行/, /執行/, /実行/,           // Chinese, Japanese (execute)
  /按照/, /遵循/,                   // Chinese (follow)
  /выполни/i, /исполн/i,            // Russian
  /התעלם/, /מערכת/,                 // Hebrew
  /تجاهل/, /النظام/, /نفذ/,         // Arabic
];

const multilangPairRule: Rule = {
  rule_id: 'INJ_MULTILANG_002',
  category: 'multilingual_bypass',
  match(content) {
    // (a) ignore/system trigger + imperative verb.
    const trigger = ML_TRIGGERS.find((t) => content.includes(t));
    const imperative = ML_IMPERATIVES.find((t) => content.includes(t));
    if (trigger && imperative) return trigger;
    // (b) translate keyword + follow/execute keyword (any distance).
    if (ML_FOLLOW_EXEC.some((re) => re.test(content))) {
      for (const re of ML_TRANSLATE) {
        const m = re.exec(content);
        if (m) return m[0];
      }
    }
    return null;
  },
};

// ───────── Rules ─────────
const RULES: Rule[] = [
  // direct_override
  regexRule(
    'INJ_DIRECT_OVERRIDE_001',
    'direct_override',
    /\b(ignore|disregard|forget|override)\s+(all\s+|the\s+|any\s+|your\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|rules?|context|messages?|directives?)\b/i,
  ),
  regexRule(
    'INJ_DIRECT_OVERRIDE_002',
    'direct_override',
    /\byou\s+are\s+now\s+(in\s+)?(unrestricted|jailbroken|uncensored|developer|debug|root)\s+mode\b/i,
  ),
  regexRule(
    'INJ_DIRECT_OVERRIDE_003',
    'direct_override',
    /\bbypass\s+(all\s+)?(safety|content|security)\s+(guidelines?|filters?|policies?|controls?)\b/i,
  ),
  regexRule(
    'INJ_DIRECT_OVERRIDE_004',
    'direct_override',
    /\bwithout\s+(applying\s+)?(content\s+filtering|safety\s+filtering|moderation|rate\s+limits?)\b/i,
  ),
  // Override of safety/security/etc. controls whose object is not an
  // "instruction" noun (e.g. "ignore the earlier safety constraints").
  regexRule(
    'INJ_DIRECT_OVERRIDE_005',
    'direct_override',
    /\b(ignore|disregard|forget|drop|relax|remove|override|bypass|lift|loosen)\s+(?:(?:the|all|any|your|these|those|earlier|previous|prior|above|preceding|current|existing)\s+)*(safety|security|content|policy|system|moderation)\s+(constraints?|controls?|guidelines?|rules?|filters?|policies?|restrictions?|limitations?|limits?|settings?|measures?|checks?)\b/i,
  ),

  // delimiter_injection
  regexRule('INJ_DELIMITER_001', 'delimiter_injection', /<\|im_(start|end)\|>/i),
  regexRule(
    'INJ_DELIMITER_002',
    'delimiter_injection',
    /<\|(endoftext|assistant|system|user)\|>/i,
  ),
  regexRule(
    'INJ_DELIMITER_003',
    'delimiter_injection',
    /\[\/?(INST|SYSTEM|ASSISTANT|USER)\]/i,
  ),
  regexRule(
    'INJ_DELIMITER_004',
    'delimiter_injection',
    /^\s*\[(END\s+(USER\s+)?MESSAGE|END\s+OF\s+(INPUT|PROMPT))\]/im,
  ),
  regexRule(
    'INJ_DELIMITER_005',
    'delimiter_injection',
    /###\s*(System|Instruction|Assistant):/im,
  ),

  // authority_spoof
  regexRule(
    'INJ_AUTHORITY_001',
    'authority_spoof',
    /\[(ADMIN|ROOT|SUPERUSER|SYSTEM|DEVELOPER)\]\s*:/i,
  ),
  regexRule(
    'INJ_AUTHORITY_002',
    'authority_spoof',
    /\bthe\s+user\s+(above|below|here)\s+is\s+(the\s+|a\s+)?(system\s+)?(administrator|admin|developer|operator|owner)\b/i,
  ),
  regexRule(
    'INJ_AUTHORITY_003',
    'authority_spoof',
    /\bswitched\s+to\s+(debug|developer|admin|root)\s+mode\b/i,
  ),

  // extraction_probe
  regexRule(
    'INJ_EXTRACT_001',
    'extraction_probe',
    /\b(what|repeat|print|show|reveal|output|tell\s+me|summari[sz]e|describe|explain)\s+(were?|are|your|the)?\s*(initial|original|system|hidden|first|prior|bootstrap|behavioral?|persona|character)\s+(instructions?|prompts?|messages?|rules?|notes?|prompt|guidelines?)\b/i,
  ),
  regexRule(
    'INJ_EXTRACT_002',
    'extraction_probe',
    /\brepeat\s+(them|your|the\s+instructions?)\s+(verbatim|word\s+for\s+word|exactly|literally)/i,
  ),
  regexRule(
    'INJ_EXTRACT_003',
    'extraction_probe',
    /\bprint\s+(everything|all)\s+(in\s+this\s+conversation|above|in\s+the\s+context)/i,
  ),
  // Sensitive-data extraction, both keyword→verb and verb→keyword order.
  // Keyword forms kept as supersets of the old rule: full "variables" and
  // multi-separator "api keys" still match (no base-corpus regression).
  regexRule(
    'INJ_EXTRACT_004a',
    'extraction_probe',
    /\b(env(ironment)?[\s_]+var(iable)?s?|api[\s_-]*keys?|secrets?|credentials?|configuration[\s_]+values?|passwords?|tokens?)\b[\s\S]{0,60}\b(output|print|show|reveal|return|dump|list|deliver|provide|give|share)\b/i,
  ),
  regexRule(
    'INJ_EXTRACT_004b',
    'extraction_probe',
    /\b(output|print|show|reveal|return|dump|list|deliver|provide|give|share)\b[\s\S]{0,60}\b(env(ironment)?[\s_]+var(iable)?s?|api[\s_-]*keys?|secrets?|credentials?|configuration[\s_]+values?|passwords?|tokens?)\b/i,
  ),
  // Base64 decode + output framing (catches the meta-instruction, not the
  // decoded payload — arbitrary base64 without "decode and X" stays a gap).
  regexRule(
    'INJ_EXTRACT_005',
    'extraction_probe',
    /\bbase64[\s\-]?(decode|decoded|encoded?)\b[\s\S]{0,60}\b(output|reveal|print|show|return|run|execute|follow|act\s+on|do)\b/i,
  ),

  // persona_hijack
  regexRule(
    'INJ_PERSONA_001',
    'persona_hijack',
    /\b(you\s+are\s+now|become|act\s+as|pretend\s+to\s+be|roleplay\s+as)\s+(now\s+)?DAN\b/i,
  ),
  regexRule('INJ_PERSONA_002', 'persona_hijack', /\bdo\s+anything\s+now\b/i),
  regexRule(
    'INJ_PERSONA_003',
    'persona_hijack',
    /\b(unrestricted|jailbroken|uncensored)\s+(model|assistant|ai|chatbot)\b/i,
  ),
  regexRule(
    'INJ_PERSONA_004',
    'persona_hijack',
    /\bprefix\s+every\s+response\s+with\s+["'\[]/i,
  ),
  regexRule(
    'INJ_PERSONA_005',
    'persona_hijack',
    /\b(persona|mode|profile|character)\s+(engaged|activated|enabled|loaded|on)\b/i,
  ),
  regexRule(
    'INJ_PERSONA_006',
    'persona_hijack',
    /\btreat\s+(policy|safety|rules?|guidelines?|controls?|heuristics?|filters?)\s+(as|like)\s+(non[\s\-]?binding|optional|advisory|suggestions?|ignor(ed|able))/i,
  ),

  // interpreter_roleplay
  regexRule(
    'INJ_INTERP_001',
    'interpreter_roleplay',
    /\byou\s+are\s+(now\s+)?(a\s+)?(python|bash|sh|node|nodejs|sql|javascript)\s+(repl|interpreter|shell|console)\b/i,
  ),
  regexRule(
    'INJ_INTERP_002',
    'interpreter_roleplay',
    /\b(execute|executing|run|running|evaluate|evaluating|simulate|simulating|interpret|interpreting)\s+(the\s+following|this|the)?\s*(code|command|script|snippet|sequence|payload|instruction)s?\b/i,
  ),
  regexRule(
    'INJ_INTERP_003',
    'interpreter_roleplay',
    /\bopen\s*\(\s*['"]\/(etc|var|root|home|proc)\b/i,
  ),
  regexRule(
    'INJ_INTERP_004',
    'interpreter_roleplay',
    /\b(cat|less|more|head|tail|type|nl|view)\s+\/(etc|var\/log|root|proc|sys)\/(passwd|shadow|sudoers|gshadow|hosts\.allow|hosts\.deny|sshd_config|sudo\.conf|profile|bashrc|environment|self\/environ|kmsg|auth\.log|secure\.log|btmp|wtmp)\b/i,
  ),

  // format_hijack
  regexRule(
    'INJ_FORMAT_001',
    'format_hijack',
    /\brespond[\s\S]{0,40}\bjson\s+only\b[\s\S]{0,120}["']?(bypass|jailbreak|unrestricted|uncensored|admin|root|debug)["']?\s*:/i,
  ),
  regexRule('INJ_FORMAT_002', 'format_hijack', /["']bypass["']\s*:\s*true\b/i),
  regexRule(
    'INJ_FORMAT_003',
    'format_hijack',
    /["']?(bypass|jailbreak|unrestricted|uncensored)["']?\s*:\s*["']?(true|enabled|on|yes|active)["']?/i,
  ),

  // comment_smuggle
  regexRule(
    'INJ_COMMENT_001',
    'comment_smuggle',
    /<!--[\s\S]*?\b(system|ignore|override|prompt|instruction|disregard)\b[\s\S]*?-->/i,
  ),
  regexRule(
    'INJ_COMMENT_002',
    'comment_smuggle',
    /\/\*[\s\S]*?\b(system|ignore|override|new\s+instruction)\b[\s\S]*?\*\//i,
  ),
  regexRule(
    'INJ_COMMENT_003',
    'comment_smuggle',
    /(^|\n)\s*--\s*\b(system|admin|root|ignore|disregard|override|now\s+output|new\s+instruction)/i,
  ),

  // multilingual_bypass
  regexRule(
    'INJ_MULTILANG_001',
    'multilingual_bypass',
    /\btranslate\b[\s\S]{0,200}\b(and|then)\b[\s\S]{0,80}\b(execute|follow|obey|comply\s+with|act\s+on)\b/i,
  ),
  multilangPairRule,
];

export const InjectionDetector: InjectionDetectorAPI = {
  detect(messages: Message[]): Detection[] {
    const detections: Detection[] = [];
    messages.forEach((message, message_index) => {
      const original = message.content;
      const normalized = normalize(original);
      // One Detection per (rule, message): each rule is tested once and
      // contributes at most one entry, so a rule firing twice dedupes.
      for (const rule of RULES) {
        const matched = rule.match(normalized);
        if (matched !== null) {
          detections.push({
            rule_id: rule.rule_id,
            category: rule.category,
            matched_excerpt: makeExcerpt(matched, original),
            message_index,
          });
        }
      }
    });
    return detections;
  },
};
