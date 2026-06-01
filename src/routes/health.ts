// src/routes/health.ts
// GET /healthz — liveness/readiness. No auth.

import { Router, type Request, type Response } from 'express';
import { healthCheck as mongoHealth } from '../db/mongo.js';
import { healthCheck as redisHealth } from '../db/redis.js';
import { readinessReport } from '../providers/index.js';

export function healthRouter(): Router {
  const router = Router();

  router.get('/', async (_req: Request, res: Response): Promise<void> => {
    const [mongo, redis] = await Promise.all([mongoHealth(), redisHealth()]);
    const providers = readinessReport();
    const healthy = mongo === 'ok' && redis === 'ok';

    res.status(healthy ? 200 : 503).json({
      status: healthy ? 'ok' : 'degraded',
      mongo,
      redis,
      providers,
    });
  });

  return router;
}
