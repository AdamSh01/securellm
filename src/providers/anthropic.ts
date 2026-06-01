// src/providers/anthropic.ts
// Anthropic provider implementing the Provider contract from types.ts.

import Anthropic, { APIError } from '@anthropic-ai/sdk';
import type { Message, ModelId, Provider, ProviderRawResponse } from '../types.js';
import { GatewayError } from '../types.js';
import { getConfig } from '../config.js';

const MODEL_MAP: Record<string, string> = {
  'claude-3-5-sonnet': 'claude-3-5-sonnet-latest',
};

class AnthropicProvider implements Provider {
  readonly name = 'anthropic' as const;
  private client: Anthropic | null = null;

  isReady(): boolean {
    return !!getConfig().anthropicApiKey;
  }

  private getClient(): Anthropic {
    if (!this.client) {
      const apiKey = getConfig().anthropicApiKey;
      if (!apiKey) {
        throw new GatewayError(503, 'provider_unavailable', 'anthropic not configured');
      }
      this.client = new Anthropic({ apiKey });
    }
    return this.client;
  }

  async call(req: {
    model: ModelId;
    messages: Message[];
    max_tokens: number;
  }): Promise<ProviderRawResponse> {
    const mapped = MODEL_MAP[req.model];
    if (!mapped) {
      throw new GatewayError(
        502,
        'provider_unavailable',
        `anthropic cannot serve model "${req.model}"`,
      );
    }

    const systemText = req.messages
      .filter((m) => m.role === 'system')
      .map((m) => m.content)
      .join('\n\n');

    const nonSystem = req.messages
      .filter((m) => m.role !== 'system')
      .map((m) => ({
        role: m.role as 'user' | 'assistant',
        content: m.content,
      }));

    try {
      const res = await this.getClient().messages.create({
        model: mapped,
        max_tokens: req.max_tokens,
        messages: nonSystem,
        ...(systemText.length > 0 ? { system: systemText } : {}),
      });

      const content = res.content
        .filter((block): block is Anthropic.TextBlock => block.type === 'text')
        .map((block) => block.text)
        .join('');

      return {
        provider: 'anthropic',
        model: res.model,
        content,
        input_tokens: res.usage.input_tokens,
        output_tokens: res.usage.output_tokens,
      };
    } catch (err: unknown) {
      throw mapAnthropicError(err);
    }
  }
}

function mapAnthropicError(err: unknown): GatewayError {
  if (err instanceof GatewayError) return err;
  if (err instanceof APIError) {
    const status = err.status;
    if (status === 429) {
      return new GatewayError(429, 'rate_limited', 'anthropic rate limited');
    }
    // 401 and all other 4xx/5xx are surfaced as 502 provider_unavailable so we
    // never leak provider auth detail to the client.
    return new GatewayError(502, 'provider_unavailable', 'anthropic provider error');
  }
  return new GatewayError(502, 'provider_unavailable', 'anthropic provider error');
}

export const anthropicProvider: Provider = new AnthropicProvider();
