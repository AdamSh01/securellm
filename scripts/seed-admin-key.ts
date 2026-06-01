// scripts/seed-admin-key.ts
// One-shot: create a seeded admin API key and print the RAW key exactly once.
// The raw key is never stored — only its peppered hash. Copy it now.

import { getConfig } from '../src/config.js';
import { connectMongo, disconnectMongo } from '../src/db/mongo.js';
import { create } from '../src/db/models/apiKey.js';

async function main(): Promise<void> {
  const config = getConfig();
  await connectMongo(config.mongoUri);

  const { doc, rawKey } = await create('admin', 1000, 'seeded-admin');

  const banner = '='.repeat(64);
  process.stdout.write(
    [
      banner,
      '  STORE THIS NOW — it is shown exactly once and cannot be recovered.',
      banner,
      `  Admin API key: ${rawKey}`,
      `  Key id:        ${doc._id}`,
      `  Role:          ${doc.role}`,
      `  Rate limit:    ${doc.rate_limit_per_min}/min`,
      banner,
      '',
    ].join('\n'),
  );

  await disconnectMongo();
}

main()
  .then(() => {
    process.exit(0);
  })
  .catch((err: unknown) => {
    process.stderr.write(
      `seed-admin-key failed: ${err instanceof Error ? err.message : 'unknown error'}\n`,
    );
    process.exit(1);
  });
