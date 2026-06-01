// src/index.ts
// Composition root: validate config, connect infra, start listening.

import { getConfig } from './config.js';
import { connectMongo } from './db/mongo.js';
import { connectRedis } from './db/redis.js';
import { buildApp } from './server.js';
import { readinessReport } from './providers/index.js';
import { log } from './util/logger.js';

async function main(): Promise<void> {
  const config = getConfig();

  await connectMongo(config.mongoUri);
  connectRedis(config.redisUri);

  const app = buildApp();
  app.listen(config.port, () => {
    log.info('gateway_started', {
      port: config.port,
      node_env: config.nodeEnv,
      chain_enabled: config.chainEnabled,
      providers: readinessReport(),
    });
  });
}

main().catch((err: unknown) => {
  log.error('startup_failed', {
    error: err instanceof Error ? err.message : 'unknown error',
  });
  process.exitCode = 1;
});
