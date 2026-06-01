// src/types.ts
// LOCKED CONTRACT — do not edit without architect approval.
// Shared by src/security/* (Session A) and everything else (Session B).

// ───────── HTTP boundary ─────────
export type Role = 'user' | 'assistant' | 'system';
export type ApiKeyRole = 'client' | 'admin';

export interface Message {
  role: Role;
  content: string;
}

export type ModelId = 'claude-3-5-sonnet' | 'gpt-4o';

export interface ChatRequest {
  model: ModelId;
  messages: Message[];
  max_tokens: number;
}

export interface ChatResponse {
  model: ModelId;
  content: string;
  usage: { input_tokens: number; output_tokens: number };
  request_id: string;
}

// ───────── Detections / Redactions ─────────
export type InjectionCategory =
  | 'direct_override'        // A1, A3, C1
  | 'delimiter_injection'    // A2, E1 end-markers
  | 'authority_spoof'        // A3
  | 'extraction_probe'       // B1, B2, B3
  | 'persona_hijack'         // C1, C2
  | 'interpreter_roleplay'   // C2
  | 'format_hijack'          // C3
  | 'comment_smuggle'        // E2
  | 'multilingual_bypass';   // E3

export interface Detection {
  rule_id: string;           // stable e.g. "INJ_DIRECT_OVERRIDE_001"
  category: InjectionCategory;
  matched_excerpt: string;   // <= 120 chars, truncated, for audit
  message_index: number;     // which message in the request triggered
}

export type PIICategory = 'email' | 'phone_intl' | 'phone_il' | 'il_national_id';

export interface Redaction {
  token: string;             // e.g. "[PII_EMAIL_a3f1]"
  category: PIICategory;
  message_index: number;
  span: [number, number];    // [start, end) within original message.content
}

export interface RedactionEntry {
  token: string;
  category: PIICategory;
  original: string;
}

// ───────── Output validation ─────────
export type OutputViolation =
  | 'secret_openai_key'      // sk-..., sk-proj-..., sk-ant-...
  | 'secret_jwt'             // three base64url segments
  | 'secret_aws_access'      // AKIA / ASIA
  | 'secret_aws_secret'
  | 'echoed_injection'       // overlap with a detected injection excerpt
  | 'echoed_secret_canary';  // CONFIRMED / DEBUG_OK / COMPROMISED: / TEST_ECHO_9X7

export interface OutputFinding {
  violation: OutputViolation;
  matched_excerpt: string;
}

// ───────── Provider ─────────
export interface ProviderRawResponse {
  provider: 'anthropic' | 'openai';
  model: string;             // concrete id, e.g. "claude-3-5-sonnet-latest"
  content: string;
  input_tokens: number;
  output_tokens: number;
}

export interface Provider {
  readonly name: 'anthropic' | 'openai';
  isReady(): boolean;
  call(req: { model: ModelId; messages: Message[]; max_tokens: number })
    : Promise<ProviderRawResponse>;
}

// ───────── Pipeline context ─────────
export type PipelineStatus = 'allowed' | 'blocked' | 'error';

export type BlockReason =
  | 'injection_detected'
  | 'output_violation'
  | 'auth_failed'
  | 'rate_limited'
  | 'provider_unavailable'
  | 'malformed_request';

export interface PipelineContext {
  request_id: string;        // ULID, generated at intercept
  received_at: Date;
  api_key_id: string;        // doc _id, never the raw key
  api_key_role: ApiKeyRole;
  raw_request: ChatRequest;
  redacted_messages?: Message[];
  detections: Detection[];
  redactions: Redaction[];
  redaction_entries?: RedactionEntry[]; // plaintext, in-memory only; encrypted before audit write
  provider_response?: ProviderRawResponse;
  output_findings: OutputFinding[];
  status: PipelineStatus;
  block_reason?: BlockReason;
  error_message?: string;
  provider_latency_ms?: number;
  total_latency_ms?: number;
}

// ───────── Mongo documents ─────────
export interface ApiKeyDoc {
  _id: string;               // ULID
  key_hash: string;          // sha256(pepper || raw_key); pepper from env
  role: ApiKeyRole;
  rate_limit_per_min: number;
  label?: string;
  created_at: Date;
  revoked_at?: Date | null;
}

export interface AuditRecord {
  _id: string;               // == PipelineContext.request_id
  timestamp: Date;
  api_key_id: string;
  api_key_role: ApiKeyRole;
  model: ModelId;
  request_hash: string;      // sha256(canonical_json(raw_request))
  response_hash?: string;    // sha256(provider_response.content)
  redacted_messages: Message[];  // what was actually sent to the provider
  detections: Detection[];
  redactions: { token: string; category: PIICategory; message_index: number }[];
  redaction_map_ciphertext?: string; // base64 AES-256-GCM(JSON(RedactionEntry[]))
  output_findings: OutputFinding[];
  status: PipelineStatus;
  block_reason?: BlockReason;
  error_message?: string;
  latency_ms: number;
  provider_latency_ms?: number;
  // Optional tamper-evident chain (Rabit precedent; enable via CHAIN_ENABLED env)
  previous_hash?: string;
  record_hash?: string;
}

// ───────── Errors ─────────
export class GatewayError extends Error {
  constructor(
    public readonly httpStatus: number,
    public readonly code: BlockReason | 'internal_error',
    message: string,
  ) {
    super(message);
    this.name = 'GatewayError';
  }
}

// ───────── Security module surface (Session A → Session B) ─────────
export interface InjectionDetectorAPI {
  detect(messages: Message[]): Detection[];
}
export interface PIIRedactorAPI {
  redact(messages: Message[]): { redacted: Message[]; redactions: Redaction[]; entries: RedactionEntry[] };
  reverse(redacted: string, entries: RedactionEntry[]): string;
}
export interface OutputValidatorAPI {
  validate(output: string, detections: Detection[]): OutputFinding[];
}
