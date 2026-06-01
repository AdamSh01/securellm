// src/util/logger.ts
// JSON-line structured logger. NEVER accept full request bodies, raw API keys,
// or PII. Callers pass structured, already-safe fields only.

export type LogLevel = 'info' | 'warn' | 'error';

// Structured log fields. Deliberately `unknown` values so callers must pass
// primitives/safe objects; we stringify defensively.
export type LogFields = Record<string, unknown>;

function emit(level: LogLevel, message: string, fields: LogFields): void {
  const line = {
    level,
    message,
    ...fields,
  };
  const serialized = safeStringify(line);
  if (level === 'error') {
    // eslint-disable-next-line no-console
    console.error(serialized);
  } else if (level === 'warn') {
    // eslint-disable-next-line no-console
    console.warn(serialized);
  } else {
    // eslint-disable-next-line no-console
    console.log(serialized);
  }
}

function safeStringify(obj: unknown): string {
  try {
    return JSON.stringify(obj);
  } catch {
    return JSON.stringify({ level: 'error', message: 'log_serialization_failed' });
  }
}

export const log = {
  info(message: string, fields: LogFields = {}): void {
    emit('info', message, fields);
  },
  warn(message: string, fields: LogFields = {}): void {
    emit('warn', message, fields);
  },
  error(message: string, fields: LogFields = {}): void {
    emit('error', message, fields);
  },
};
