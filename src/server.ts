// src/server.ts
// Builds the Express app. Does NOT listen — index.ts owns the network bind so
// integration tests can drive buildApp() via supertest without binding a port.

import express, { type Express } from 'express';
import { requireAuth } from './middleware/auth.js';
import { rateLimit } from './middleware/rateLimit.js';
import { errorHandler } from './middleware/errorHandler.js';
import { chatRouter } from './routes/chat.js';
import { auditRouter } from './routes/audit.js';
import { healthRouter } from './routes/health.js';

export function buildApp(): Express {
  const app = express();

  app.disable('x-powered-by');
  app.use(express.json({ limit: '256kb' }));

  // Health first, no auth.
  app.use('/healthz', healthRouter());

  // Chat: authenticate, then rate-limit (needs apiKey._id).
  app.use('/v1/chat', requireAuth(), rateLimit(), chatRouter());

  // Audit: admin only.
  app.use('/v1/audit', requireAuth({ adminOnly: true }), auditRouter());

  // Terminal error handler.
  app.use(errorHandler);

  return app;
}
