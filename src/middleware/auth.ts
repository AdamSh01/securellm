// src/middleware/auth.ts
// API-key authentication middleware factory.

import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { GatewayError } from '../types.js';
import { getConfig } from '../config.js';
import { hashApiKey } from '../util/crypto.js';
import { findActiveByHash } from '../db/models/apiKey.js';
import { log } from '../util/logger.js';

export interface RequireAuthOptions {
  adminOnly?: boolean;
}

// Constant dummy key used when the header is absent, so the hash + DB lookup
// still run and missing-header requests are not distinguishable by timing.
const DUMMY_KEY = 'sk-gw-absent-header-placeholder-0000000000000000';

export function requireAuth(opts: RequireAuthOptions = {}): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const header = req.header('x-api-key');
      const headerMissing = header === undefined || header === '';
      const rawKey = headerMissing ? DUMMY_KEY : header;

      const pepper = getConfig().apiKeyPepper;
      const hash = hashApiKey(rawKey, pepper);
      const doc = await findActiveByHash(hash);

      if (headerMissing || doc === null) {
        log.warn('auth_failed', {
          reason: headerMissing ? 'missing_header' : 'invalid_or_revoked_key',
          path: req.path,
        });
        next(new GatewayError(401, 'auth_failed', 'Invalid or missing API key.'));
        return;
      }

      if (opts.adminOnly && doc.role !== 'admin') {
        log.warn('auth_forbidden', { reason: 'admin_required', path: req.path, api_key_id: doc._id });
        next(new GatewayError(403, 'auth_failed', 'Admin privileges required.'));
        return;
      }

      req.apiKey = doc;
      next();
    } catch (err: unknown) {
      next(err);
    }
  };
}
