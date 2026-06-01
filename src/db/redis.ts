// src/db/redis.ts
// ioredis client singleton.

import { Redis } from 'ioredis';
import { log } from '../util/logger.js';

let client: Redis | null = null;

export function connectRedis(uri: string): Redis {
  if (client) return client;
  client = new Redis(uri, {
    lazyConnect: false,
    maxRetriesPerRequest: 3,
    retryStrategy(times: number): number | null {
      if (times > 10) {
        // Give up after 10 attempts.
        return null;
      }
      return Math.min(times * 200, 2000);
    },
  });
  client.on('error', (err: Error) => {
    log.error('redis_error', { error: err.message });
  });
  client.on('connect', () => {
    log.info('redis_connected', {});
  });
  return client;
}

export function getRedis(): Redis {
  if (!client) {
    throw new Error('redis not connected — call connectRedis() first');
  }
  return client;
}

export async function healthCheck(): Promise<'ok' | 'fail'> {
  try {
    if (!client) return 'fail';
    const pong = await client.ping();
    return pong === 'PONG' ? 'ok' : 'fail';
  } catch {
    return 'fail';
  }
}

export async function disconnectRedis(): Promise<void> {
  if (client) {
    await client.quit();
    client = null;
  }
}
