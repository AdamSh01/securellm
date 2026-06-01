// src/routes/audit.ts
// GET /v1/audit — admin-only audit log access with optional redaction reveal.

import { Router, type Request, type Response, type NextFunction } from 'express';
import type { AuditRecord, RedactionEntry } from '../types.js';
import { ValidationError } from '../middleware/errorHandler.js';
import * as auditRecord from '../db/models/auditRecord.js';
import { decryptRedactionMap } from '../util/crypto.js';
import { getConfig } from '../config.js';
import { log } from '../util/logger.js';

const DEFAULT_WINDOW_MS = 24 * 60 * 60 * 1000;
const MAX_LIMIT = 500;

type RevealedRecord = AuditRecord & { revealed_redactions?: RedactionEntry[] };

function parseSince(raw: unknown): Date {
  if (raw === undefined) {
    return new Date(Date.now() - DEFAULT_WINDOW_MS);
  }
  if (typeof raw !== 'string') {
    throw new ValidationError('since must be an ISO-8601 string.');
  }
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) {
    throw new ValidationError('since must be a valid ISO-8601 timestamp.');
  }
  return d;
}

function parseLimit(raw: unknown): number {
  if (raw === undefined) return MAX_LIMIT;
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) {
    throw new ValidationError('limit must be a positive integer.');
  }
  return Math.min(n, MAX_LIMIT);
}

export function auditRouter(): Router {
  const router = Router();

  router.get('/', async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const since = parseSince(req.query.since);
      const limit = parseLimit(req.query.limit);
      const reveal = req.query.reveal === 'true';

      const records = await auditRecord.findSince(since, limit);

      let payload: RevealedRecord[] = records;
      if (reveal) {
        const key = getConfig().redactionKey;
        payload = records.map((rec) => {
          if (!rec.redaction_map_ciphertext) return rec;
          try {
            const entries = decryptRedactionMap(rec.redaction_map_ciphertext, key);
            // New object — never mutate the stored doc.
            return { ...rec, revealed_redactions: entries };
          } catch (err: unknown) {
            log.error('reveal_decrypt_failed', {
              request_id: rec._id,
              error: err instanceof Error ? err.message : 'unknown error',
            });
            return { ...rec, revealed_redactions: [] };
          }
        });
      }

      res.status(200).json({
        records: payload,
        count: payload.length,
        since: since.toISOString(),
        limit,
      });
    } catch (err: unknown) {
      next(err);
    }
  });

  return router;
}
