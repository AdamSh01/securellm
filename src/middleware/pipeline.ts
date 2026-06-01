// src/middleware/pipeline.ts
// Orchestrates the request lifecycle. NOT Express middleware — a plain async
// function called from routes/chat.ts. Consumes Session A's security modules.
//
// INTEGRATION CONTRACT (Session A owns src/security/*):
//   src/security/index.ts must export three singletons implementing the
//   *API interfaces locked in src/types.ts:
//     export const InjectionDetector: InjectionDetectorAPI
//     export const PIIRedactor:       PIIRedactorAPI
//     export const OutputValidator:   OutputValidatorAPI
import { InjectionDetector, PIIRedactor, OutputValidator } from '../security/index.js';

import type {
  ApiKeyDoc,
  AuditRecord,
  ChatRequest,
  ChatResponse,
  PipelineContext,
} from '../types.js';
import { GatewayError } from '../types.js';
import { getProvider } from '../providers/index.js';
import { getConfig } from '../config.js';
import { newId } from '../util/ulid.js';
import { canonicalJsonHash, sha256Hex, encryptRedactionMap } from '../util/crypto.js';
import * as auditRecord from '../db/models/auditRecord.js';
import { log } from '../util/logger.js';

export interface ErrorBody {
  code: string;
  message: string;
  category?: string;
}

export interface PipelineResult {
  httpStatus: number;
  body: ChatResponse | ErrorBody;
  ctx: PipelineContext;
}

const now = (): number => Date.now();

function buildContext(req: ChatRequest, apiKey: ApiKeyDoc): PipelineContext {
  return {
    request_id: newId(),
    received_at: new Date(),
    api_key_id: apiKey._id,
    api_key_role: apiKey.role,
    raw_request: req,
    detections: [],
    redactions: [],
    output_findings: [],
    status: 'error', // overwritten before return
  };
}

export async function runChatPipeline(
  req: ChatRequest,
  apiKey: ApiKeyDoc,
): Promise<PipelineResult> {
  const ctx = buildContext(req, apiKey);
  const t0 = now();
  try {
    // 2. Injection detection on the *original* messages.
    ctx.detections = InjectionDetector.detect(req.messages);
    if (ctx.detections.length > 0) {
      ctx.status = 'blocked';
      ctx.block_reason = 'injection_detected';
      const first = ctx.detections[0];
      return await finalize(ctx, t0, 400, {
        code: 'injection_detected',
        message: 'Request blocked by prompt-injection detector.',
        category: first.category,
      });
    }

    // 3. Provider readiness.
    const provider = getProvider(req.model);
    if (!provider.isReady()) {
      ctx.status = 'blocked';
      ctx.block_reason = 'provider_unavailable';
      return await finalize(ctx, t0, 503, {
        code: 'provider_unavailable',
        message: `Provider for model "${req.model}" is not available.`,
      });
    }

    // 4. PII redaction (inbound).
    const piiResult = PIIRedactor.redact(req.messages);
    ctx.redacted_messages = piiResult.redacted;
    ctx.redactions = piiResult.redactions;
    ctx.redaction_entries = piiResult.entries;

    // 5. Provider call with redacted messages.
    const tp = now();
    const providerRes = await provider.call({
      model: req.model,
      messages: ctx.redacted_messages,
      max_tokens: req.max_tokens,
    });
    ctx.provider_response = providerRes;
    ctx.provider_latency_ms = now() - tp;

    // 6. Output validation (outbound).
    ctx.output_findings = OutputValidator.validate(providerRes.content, ctx.detections);
    if (ctx.output_findings.length > 0) {
      ctx.status = 'blocked';
      ctx.block_reason = 'output_violation';
      return await finalize(ctx, t0, 502, {
        code: 'output_violation',
        message: 'Provider response blocked by output validator.',
      });
    }

    // 7. Allowed.
    ctx.status = 'allowed';
    const body: ChatResponse = {
      model: req.model,
      content: providerRes.content,
      usage: {
        input_tokens: providerRes.input_tokens,
        output_tokens: providerRes.output_tokens,
      },
      request_id: ctx.request_id,
    };
    return await finalize(ctx, t0, 200, body);
  } catch (err: unknown) {
    return await finalizeError(ctx, t0, err);
  }
}

async function finalizeError(
  ctx: PipelineContext,
  t0: number,
  err: unknown,
): Promise<PipelineResult> {
  if (err instanceof GatewayError) {
    // Provider/known gateway error. Reflect its reason in the audit trail.
    ctx.status = 'blocked';
    ctx.error_message = err.message;
    if (err.code !== 'internal_error') {
      ctx.block_reason = err.code;
    }
    return finalize(ctx, t0, err.httpStatus, { code: err.code, message: err.message });
  }
  ctx.status = 'error';
  ctx.error_message = err instanceof Error ? err.message : 'unknown error';
  log.error('pipeline_error', { request_id: ctx.request_id, error: ctx.error_message });
  return finalize(ctx, t0, 500, {
    code: 'internal_error',
    message: 'Internal error.',
  });
}

/** Stamp latency, write audit (best-effort), return the result. */
async function finalize(
  ctx: PipelineContext,
  t0: number,
  httpStatus: number,
  body: ChatResponse | ErrorBody,
): Promise<PipelineResult> {
  ctx.total_latency_ms = now() - t0;
  await writeAudit(ctx);
  return { httpStatus, body, ctx };
}

async function writeAudit(ctx: PipelineContext): Promise<void> {
  try {
    const record = buildAuditRecord(ctx);
    await auditRecord.insert(record);
  } catch (err: unknown) {
    // Never leak audit failures to the client; never block the response.
    log.error('audit_write_failed', {
      request_id: ctx.request_id,
      error: err instanceof Error ? err.message : 'unknown error',
    });
  }
}

function buildAuditRecord(ctx: PipelineContext): AuditRecord {
  const config = getConfig();

  const record: AuditRecord = {
    _id: ctx.request_id,
    timestamp: ctx.received_at,
    api_key_id: ctx.api_key_id,
    api_key_role: ctx.api_key_role,
    model: ctx.raw_request.model,
    request_hash: canonicalJsonHash(ctx.raw_request),
    redacted_messages: ctx.redacted_messages ?? [],
    detections: ctx.detections,
    // Drop spans — audit stores only token/category/message_index.
    redactions: ctx.redactions.map((r) => ({
      token: r.token,
      category: r.category,
      message_index: r.message_index,
    })),
    output_findings: ctx.output_findings,
    status: ctx.status,
    latency_ms: ctx.total_latency_ms ?? 0,
  };

  if (ctx.provider_response) {
    record.response_hash = sha256Hex(ctx.provider_response.content);
  }
  if (ctx.provider_latency_ms !== undefined) {
    record.provider_latency_ms = ctx.provider_latency_ms;
  }
  if (ctx.block_reason) {
    record.block_reason = ctx.block_reason;
  }
  if (ctx.error_message) {
    record.error_message = ctx.error_message;
  }
  if (ctx.redaction_entries && ctx.redaction_entries.length > 0) {
    record.redaction_map_ciphertext = encryptRedactionMap(
      ctx.redaction_entries,
      config.redactionKey,
    );
  }

  return record;
}
