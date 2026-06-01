// src/providers/index.ts
// Provider registry. Singletons — never instantiate per call.

import type { ModelId, Provider } from '../types.js';
import { GatewayError } from '../types.js';
import { anthropicProvider } from './anthropic.js';
import { openaiProvider } from './openai.js';

// Mutable only so tests can inject a fake (gated on NODE_ENV === 'test').
let anthropic: Provider = anthropicProvider;
const openai: Provider = openaiProvider;

export function getProvider(model: ModelId): Provider {
  switch (model) {
    case 'claude-3-5-sonnet':
      return anthropic;
    case 'gpt-4o':
      return openai;
    default: {
      // Exhaustiveness guard — ModelId is a closed union.
      const _never: never = model;
      void _never;
      throw new GatewayError(502, 'provider_unavailable', `no provider for model "${String(model)}"`);
    }
  }
}

export function readinessReport(): { anthropic: boolean; openai: boolean } {
  return {
    anthropic: anthropic.isReady(),
    openai: openai.isReady(),
  };
}

/**
 * Test-only: swap the anthropic provider singleton with a fake. No-op unless
 * NODE_ENV === 'test' so production routing can never be hijacked.
 */
export function setProviderForTesting(name: 'anthropic', fake: Provider): void {
  if (process.env.NODE_ENV !== 'test') return;
  if (name === 'anthropic') {
    anthropic = fake;
  }
}

/** Test-only: restore the real anthropic provider. */
export function resetProvidersForTesting(): void {
  if (process.env.NODE_ENV !== 'test') return;
  anthropic = anthropicProvider;
}
