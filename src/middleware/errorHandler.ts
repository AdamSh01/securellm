// src/middleware/errorHandler.ts
// Terminal Express error middleware. Maps known errors to safe JSON; never
// leaks stack traces or internal detail to the client.

import type { Request, Response, NextFunction } from 'express';
import { GatewayError } from '../types.js';
import { log } from '../util/logger.js';

/** Thrown by hand-rolled body validation in routes. */
export class ValidationError extends Error {
  constructor(
    message: string,
    public readonly details: string[] = [],
  ) {
    super(message);
    this.name = 'ValidationError';
  }
}

export function errorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  _next: NextFunction,
): void {
  if (res.headersSent) {
    return;
  }

  if (err instanceof GatewayError) {
    res.status(err.httpStatus).json({ code: err.code, message: err.message });
    return;
  }

  if (err instanceof ValidationError) {
    res.status(400).json({
      code: 'malformed_request',
      message: err.message,
      details: err.details,
    });
    return;
  }

  // body-parser / http-errors style errors carry a numeric status (e.g.
  // malformed JSON → 400 entity.parse.failed, oversized body → 413).
  const httpStatus = extractHttpStatus(err);
  if (httpStatus !== null) {
    const code =
      httpStatus === 413
        ? 'payload_too_large'
        : httpStatus === 400
          ? 'malformed_request'
          : 'internal_error';
    res.status(httpStatus).json({ code, message: httpStatusMessage(httpStatus) });
    return;
  }

  const message = err instanceof Error ? err.message : 'unknown error';
  log.error('unhandled_error', { error: message });
  res.status(500).json({ code: 'internal_error', message: 'Internal error.' });
}

function extractHttpStatus(err: unknown): number | null {
  if (typeof err !== 'object' || err === null) return null;
  const candidate = (err as { status?: unknown; statusCode?: unknown });
  const status = candidate.status ?? candidate.statusCode;
  if (typeof status === 'number' && status >= 400 && status < 600) {
    return status;
  }
  return null;
}

function httpStatusMessage(status: number): string {
  switch (status) {
    case 400:
      return 'Malformed request body.';
    case 413:
      return 'Request body too large.';
    default:
      return 'Request could not be processed.';
  }
}
