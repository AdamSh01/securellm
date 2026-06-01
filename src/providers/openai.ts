// src/providers/openai.ts
// Stub provider. OpenAI is intentionally not wired in this submission (see
// README "Known limitations"). Kept so the model→provider routing surface is
// complete and future wiring is a single-file change.

import type { Message, ModelId, Provider, ProviderRawResponse } from '../types.js';
import { GatewayError } from '../types.js';

class OpenAIProvider implements Provider {
  readonly name = 'openai' as const;

  isReady(): boolean {
    return false;
  }

  async call(_req: {
    model: ModelId;
    messages: Message[];
    max_tokens: number;
  }): Promise<ProviderRawResponse> {
    void _req;
    throw new GatewayError(503, 'provider_unavailable', 'openai not enabled');
  }
}

export const openaiProvider: Provider = new OpenAIProvider();
