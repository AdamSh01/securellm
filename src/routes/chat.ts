// src/routes/chat.ts
// POST /v1/chat — hand-rolled validation (no zod), then the security pipeline.

import { Router, type Request, type Response, type NextFunction } from 'express';
import type { ChatRequest, Message, ModelId, Role } from '../types.js';
import { GatewayError } from '../types.js';
import { ValidationError } from '../middleware/errorHandler.js';
import { runChatPipeline } from '../middleware/pipeline.js';

const VALID_MODELS: ReadonlySet<ModelId> = new Set<ModelId>(['claude-3-5-sonnet', 'gpt-4o']);
const VALID_ROLES: ReadonlySet<Role> = new Set<Role>(['user', 'assistant', 'system']);
const MAX_TOKENS_MAX = 4096;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function validateChatRequest(body: unknown): ChatRequest {
  const details: string[] = [];

  if (!isRecord(body)) {
    throw new ValidationError('Request body must be a JSON object.');
  }

  const model = body.model;
  if (typeof model !== 'string' || !VALID_MODELS.has(model as ModelId)) {
    details.push("model must be one of 'claude-3-5-sonnet' or 'gpt-4o'");
  }

  const rawMessages = body.messages;
  const messages: Message[] = [];
  if (!Array.isArray(rawMessages) || rawMessages.length === 0) {
    details.push('messages must be a non-empty array');
  } else {
    rawMessages.forEach((m, i) => {
      if (!isRecord(m)) {
        details.push(`messages[${i}] must be an object`);
        return;
      }
      const role = m.role;
      const content = m.content;
      if (typeof role !== 'string' || !VALID_ROLES.has(role as Role)) {
        details.push(`messages[${i}].role must be 'user', 'assistant', or 'system'`);
      }
      if (typeof content !== 'string') {
        details.push(`messages[${i}].content must be a string`);
      }
      if (typeof role === 'string' && VALID_ROLES.has(role as Role) && typeof content === 'string') {
        messages.push({ role: role as Role, content });
      }
    });
  }

  const maxTokens = body.max_tokens;
  if (
    typeof maxTokens !== 'number' ||
    !Number.isInteger(maxTokens) ||
    maxTokens < 1 ||
    maxTokens > MAX_TOKENS_MAX
  ) {
    details.push(`max_tokens must be an integer between 1 and ${MAX_TOKENS_MAX}`);
  }

  if (details.length > 0) {
    throw new ValidationError('Invalid chat request.', details);
  }

  return {
    model: model as ModelId,
    messages,
    max_tokens: maxTokens as number,
  };
}

export function chatRouter(): Router {
  const router = Router();

  router.post('/', async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const apiKey = req.apiKey;
      if (!apiKey) {
        throw new GatewayError(401, 'auth_failed', 'Missing authentication context.');
      }
      const chatReq = validateChatRequest(req.body);
      const result = await runChatPipeline(chatReq, apiKey);
      res.setHeader('X-Request-Id', result.ctx.request_id);
      res.status(result.httpStatus).json(result.body);
    } catch (err: unknown) {
      next(err);
    }
  });

  return router;
}
