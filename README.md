# SecureLLM Gateway

A security gateway that sits in front of LLM provider APIs. Every `/v1/chat`
request is authenticated, rate-limited, scanned for prompt-injection, stripped
of PII before it leaves the perimeter, and the provider's response is validated
for leaked secrets before it is returned. Every request — allowed or blocked —
is written to a tamper-evident audit log, with the PII it removed stored only as
AES-256-GCM ciphertext that an admin can selectively reveal.

## Run

Mongo and Redis must be reachable on the host (the integration tests and local
dev connect to `localhost`):

```bash
docker compose up -d mongo redis

cp .env.example .env
#   ANTHROPIC_API_KEY=<your key>                    (optional; /v1/chat → 503 without it)
#   API_KEY_PEPPER=$(openssl rand -hex 32)          (>= 32 chars, required)
#   REDACTION_KEY=$(openssl rand -base64 32)        (decodes to exactly 32 bytes, required)

npm install
npm run build
npm run seed:admin        # prints the RAW admin key ONCE — copy it now
npm run dev               # tsx watch src/index.ts  (or: node dist/src/index.js)
```

Then:

```bash
curl localhost:3000/healthz

curl -s localhost:3000/v1/chat \
  -H "x-api-key: sk-gw-...your-admin-or-client-key..." \
  -H "content-type: application/json" \
  -d '{"model":"claude-3-5-sonnet","messages":[{"role":"user","content":"hello"}],"max_tokens":64}'
```

`docker-compose.yml` publishes Mongo on `27017` and Redis on `6379` to the host;
the `app` service uses service-name hosts (`mongodb://mongo:27017`,
`redis://redis:6379`) via inline `environment:` overrides. `npm start` runs
`node dist/src/index.js`.

### Tests

```bash
docker compose up -d mongo redis      # must be reachable on localhost:27017 / :6379
npm test
```

Integration tests drive the Express app in-process via supertest (no port
bind). Each test file uses its own Mongo database (`securellm_test_<suite>`) so
files can run in parallel without colliding; Redis rate-limit keys are
namespaced per API-key id. Test environment is loaded from `.env.test`.

## Environment variables

| Variable                     | Required | Default        | Purpose / format |
|------------------------------|----------|----------------|------------------|
| `PORT`                       | no       | `3000`         | HTTP listen port. |
| `MONGODB_URI`                | **yes**  | —              | Mongo connection string incl. database name. |
| `REDIS_URI`                  | **yes**  | —              | Redis connection string. |
| `API_KEY_PEPPER`             | **yes**  | —              | Server-side pepper mixed into every key hash. **≥ 32 chars.** `openssl rand -hex 32`. |
| `REDACTION_KEY`              | **yes**  | —              | Base64 of **exactly 32 bytes** — the AES-256-GCM key for the redaction map. `openssl rand -base64 32`. |
| `ANTHROPIC_API_KEY`          | no       | `null`         | Enables the Anthropic provider. Absent → `/v1/chat` for `claude-3-5-sonnet` returns 503. |
| `OPENAI_API_KEY`             | no       | `null`         | Reserved; OpenAI is a stub (see Known limitations). |
| `RATE_LIMIT_DEFAULT_PER_MIN` | no       | `30`           | Default per-key request budget when a key has no explicit limit. |
| `RATE_LIMIT_FAIL_CLOSED`     | no       | `false`        | On Redis outage: `false` → fail open (allow), `true` → fail closed (`503 rate_limited`). See Known limitations. |
| `CHAIN_ENABLED`              | no       | `false`        | Enables tamper-evident audit hash-chaining. |
| `NODE_ENV`                   | no       | `development`  | `development` \| `production` \| `test`. |

Startup validation fails fast: missing/invalid required vars throw before the
server listens. Provider keys are intentionally optional so the gateway still
boots and serves `/healthz` and the audit API without any provider configured.

## Security architecture

1. **Authentication.** Clients present `x-api-key`. The gateway never stores raw
   keys — only `sha256(pepper || rawKey)`, looked up against a unique index.
   Revoked keys (`revoked_at != null`) are rejected. To avoid a timing oracle
   that would distinguish "no such key" from "missing header", a constant dummy
   key is hashed and looked up even when the header is absent, so every path does
   the same hash + DB round-trip. Failures are logged with a reason but never the
   key.

2. **Rate limiting.** Per API-key sliding window in Redis: a sorted set keyed by
   `rl:<keyId>`, scored by timestamp. A single Lua script atomically adds the
   call, evicts entries older than 60s, counts the window, and refreshes a 120s
   TTL, so concurrent requests cannot race the limit. Over-limit responses carry
   a `Retry-After` header computed from when the oldest in-window entry expires.
   Each key's limit defaults to `RATE_LIMIT_DEFAULT_PER_MIN` but can be set
   per-key.

3. **Prompt-injection detection.** Before anything is sent to a provider, the
   request messages are scanned by the detection layer (rule families: direct
   override, delimiter injection, authority spoof, extraction probes, persona
   hijack, interpreter roleplay, format hijack, comment smuggling, multilingual
   bypass). Any detection blocks the request with `400 injection_detected`; the
   matched category is returned and the detection excerpts are audited. The
   ruleset was hardened across one external adversarial loop (10 ChatGPT-
   generated bypasses, all caught) plus an internal grounded sweep that surfaced
   four false positives, resolved via narrowed rules and explicit FP regression
   guards. See `PROMPTS.md` §4 Loop I for the full record and the 24 residual
   bypass classes carried forward as future work.

4. **PII redaction (inbound).** Surviving requests are passed through the
   redactor, which replaces emails, international and Israeli phone numbers, and
   Israeli national IDs (validated by the official Luhn-like checksum with a
   context-keyword fallback) with stable placeholder tokens of shape
   `[PII_<CATEGORY>_<nonce8><counter6>]`. The 32-bit nonce is per-call random,
   drawn from `crypto.randomBytes(4)`, so attacker-planted token-shaped strings
   in input cannot predictably collide with the redactor's output and corrupt
   `reverse()`. Pre-detection normalization (NFKC, non-ASCII digit folding for
   Arabic-Indic / Devanagari / Bengali / Tamil / Thai, Unicode dash folding,
   JS `\uXXXX` escape decode) catches script-mix evasions surfaced in Loop II.
   **Only the redacted messages are sent to the provider.** The original values
   are held in memory for exactly as long as it takes to encrypt them for the
   audit log.

5. **Output validation (outbound).** The provider's response is scanned before
   it reaches the client for leaked secrets (OpenAI/Anthropic `sk-` variants
   with whitespace tolerance, JWTs with Unicode separator tolerance, AWS access
   keys with mixed-case prefixes, 40-char base64/base64url secrets with
   character-class diversity check), echoed injection excerpts, and known canary
   strings (with Unicode confusable folding for Latin lookalikes and one-char
   punctuation tolerance). Any finding blocks the response with
   `502 output_violation` and is audited. See `PROMPTS.md` §4 Loop III for the
   adversarial bypass classes covered and the two documented semantic-echo
   residuals (paraphrase, reorder) that require an embedding layer the regex
   cannot provide.

6. **Audit log.** Every request writes one `AuditRecord`: request/response
   hashes, the redacted messages actually sent, detections, redaction metadata
   (token/category/index — never spans or plaintext), output findings, status,
   block reason, and latencies. The audit write is best-effort on the response
   path — it is awaited, but a failure is logged and never leaks to the client or
   blocks the response. `GET /v1/audit` is admin-only; `reveal=true` decrypts the
   redaction map for inspection **without mutating the stored record**. With
   `CHAIN_ENABLED=true`, each record stores `previous_hash` + a canonical
   `record_hash`, forming a tamper-evident chain.

7. **Secrets handling.** Raw API keys exist only at creation time (printed once
   by the seed script) and are never persisted. The redaction map is stored as
   `base64(iv || ciphertext || tag)` under AES-256-GCM with `REDACTION_KEY`. The
   logger refuses to take request bodies, keys, or PII — it accepts only
   structured, pre-vetted fields. Stack traces and provider auth errors are never
   surfaced to clients (provider 401s collapse to a generic `502`).

## Known limitations

- The injection detector is regex/heuristic-based and is structurally bypassable
  by a determined adversary (novel phrasings, unseen encodings). The natural
  extension is an LLM-judge second layer behind the static rules.
- Output secret detection uses static patterns; novel or bespoke secret formats
  will slip through.
- The output validator catches token-ordered injection echoes via the same
  `matched_excerpt` pattern used by the input detector. Paraphrased echoes
  ("disregard the earlier directives" for "ignore all previous instructions")
  and reordered echoes ("all previous instructions should be ignored") are
  documented in `tests/security/output.adversarial.test.ts` as `it.skip`
  residuals — regex cannot catch them without an embedding similarity layer.
- The AWS-secret proximity coupling (only fire if an access key also fired in
  the same output) was dropped in Loop III so a standalone 40-char secret leak
  fires on its own. A character-class diversity heuristic mitigates false
  positives on uniform hashes but does not eliminate them.
- The PII reversal-contract token suffix is 32 bits of nonce. 2^-32 collision
  probability per call is acceptable for this submission's threat model;
  production should widen to 64 bits.
- The Mongo schema is single-tenant. Multi-tenant isolation (per-tenant
  collections/keys and audit chains) is a design extension; `previous_hash`
  linking is currently global ("for tenant" == the single tenant).
- `allowed_hosts`/egress enforcement is implicit per-provider — the gateway only
  ever talks to `api.anthropic.com`. A full agent gateway mediating arbitrary
  tool egress would need an explicit allow-list surface.
- Only **one** provider is wired (Anthropic, per spec). OpenAI is a stub that
  reports not-ready and throws `503` if called; routing for `gpt-4o` exists so
  enabling it later is a single-file change.

### Threat model trade: Redis outage

The rate limiter depends on Redis. When Redis is unreachable, the limiter cannot
enforce per-key budgets, which forces a choice between availability and
strictness:

- **Fail open (default, `RATE_LIMIT_FAIL_CLOSED=false`)** — requests are allowed
  through unmetered. The gateway stays available, but during the outage a client
  could exceed its budget. `/healthz` independently reports Redis as `fail`, so
  the outage is observable.
- **Fail closed (`RATE_LIMIT_FAIL_CLOSED=true`)** — requests are rejected with
  `503 rate_limited` while Redis is down. The per-key guarantee is preserved at
  the cost of availability.

Pick per deployment: fail open for best-effort public endpoints, fail closed
where the rate limit is a hard security control.

## Provenance

See [PROMPTS.md](./PROMPTS.md) for the complete record of which AI tools wrote
which files, the three-loop adversarial protocol against ChatGPT-generated
bypasses, the triage decisions on each, and an honest assessment of where AI
accelerated this build, where human judgment was load-bearing, and where the
result is structurally weaker than a from-scratch hand build would be.