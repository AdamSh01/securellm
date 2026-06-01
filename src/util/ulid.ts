// src/util/ulid.ts
// Thin wrapper over the `ulid` package so the rest of the codebase depends on a
// single id-generation entry point.

import { ulid } from 'ulid';

export function newId(): string {
  return ulid();
}
