// src/types-express.d.ts
// Augment Express' Request so authenticated routes can read the resolved API
// key document in a type-safe way (no `any` casts at call sites).

import type { ApiKeyDoc } from './types.js';

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      apiKey?: ApiKeyDoc;
    }
  }
}

export {};
