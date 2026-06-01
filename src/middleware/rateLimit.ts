// src/middleware/rateLimit.ts
// Per-API-key sliding-window rate limiter backed by a Redis sorted set.
// Auth MUST run before this so req.apiKey is populated.

import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { getRedis } from '../db/redis.js';
import { getConfig } from '../config.js';
import { newId } from '../util/ulid.js';
import { log } from '../util/logger.js';

const WINDOW_MS = 60_000;
const TTL_SECONDS = 120;

// Atomic sliding-window: add this call, evict expired members, count, refresh
// TTL, and report the oldest remaining score. Returns {count, oldestScore}.
const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local member = ARGV[3]
local ttl = tonumber(ARGV[4])
redis.call('ZADD', key, now, member)
redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local count = redis.call('ZCARD', key)
redis.call('EXPIRE', key, ttl)
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local oldestScore = -1
if oldest[2] then oldestScore = tonumber(oldest[2]) end
return {count, oldestScore}
`;

export function rateLimit(): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const apiKey = req.apiKey;
    if (!apiKey) {
      // Defensive: rateLimit mounted without auth in front of it.
      next(new Error('rateLimit requires authentication to run first'));
      return;
    }

    const limit = apiKey.rate_limit_per_min || getConfig().rateLimitDefaultPerMin;
    const key = `rl:${apiKey._id}`;
    const now = Date.now();
    const member = `${now}-${newId()}`;

    try {
      const raw = (await getRedis().eval(
        SLIDING_WINDOW_LUA,
        1,
        key,
        String(now),
        String(WINDOW_MS),
        member,
        String(TTL_SECONDS),
      )) as [number, number];

      const count = Number(raw[0]);
      const oldestScore = Number(raw[1]);

      if (count > limit) {
        const retryAfterMs =
          oldestScore >= 0 ? oldestScore + WINDOW_MS - now : WINDOW_MS;
        const retryAfter = Math.max(1, Math.ceil(retryAfterMs / 1000));
        res.setHeader('Retry-After', String(retryAfter));
        log.warn('rate_limited', { api_key_id: apiKey._id, count, limit });
        res.status(429).json({ code: 'rate_limited', message: 'Rate limit exceeded.' });
        return;
      }

      next();
    } catch (err: unknown) {
      // Redis is unreachable. Default is fail-open (preserve availability;
      // /healthz surfaces Redis health independently). Set
      // RATE_LIMIT_FAIL_CLOSED=true to invert and reject instead.
      log.error('rate_limit_error', {
        api_key_id: apiKey._id,
        error: err instanceof Error ? err.message : 'unknown error',
        fail_closed: getConfig().rateLimitFailClosed,
      });
      if (getConfig().rateLimitFailClosed) {
        res.status(503).json({
          code: 'rate_limited',
          message: 'Rate limiter unavailable.',
        });
        return;
      }
      next();
    }
  };
}
