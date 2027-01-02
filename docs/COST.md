# Cost and round-trip budget

[`README.md`](../README.md#aims) sets a goal of tens of thousands of sign-ins a month on Cloudflare's $5/month Workers Paid plan. This document records the storage and host-seam operation counts measured by [`homelab/ident-host/tests/it/cost.rs`](../homelab/ident-host/tests/it/cost.rs) and translates them into monthly capacity.

## What is measured

The integration tests wrap `ident_base::Store` and every `Shell` seam (`ObjectRpc`, `RowRpc`, `KeyCustody`, `RateGate`, `Outbox`, `Outbound`, `Hasher`) and run each flow end to end against steady-state objects (tables already created, key ring already published).

Durable Object RPC, `Store`, and seam counts are exact. SQLite row counts are derived from `homelab/ident-worker/src/rpc.rs` and `homelab/ident-worker/src/store.rs`:

- `ObjectStore::open` runs `SELECT 1 FROM pragma_table_info('ident_row') LIMIT 1` on every DO RPC (`+1` read per DO request).
- Each `load` call runs one primary-key `SELECT` per requested key (`keys_read`).
- Each `apply` call runs 1 lookup in `ident_applied`, 1 lookup per guarded key, 1 lookup per delete, and 1 `ident_version` read per put, and writes 1 `DELETE` per deleted key, 2 writes per put (`ident_version` update + `ident_row` replace), and 1 `INSERT` into `ident_applied`.
- SQLite `rowsRead` values below are an **analytical PK-probe upper bound**: misses (such as a non-retried `ident_applied` lookup) return `0` rows on Cloudflare DO SQLite.
- Each queued message counts as 3 Cloudflare Queues operations (write, read, delete).
- `HASHER` is a Service Binding to `ident-hasher`, adding 1 extra Worker invocation per password hash.

Exact counts and upper bounds are asserted in `cost.rs`, so a regression fails the test.

## Measured counts per flow

| Flow | Worker reqs | DO reqs (load + apply) | Store keys read | Guards | Puts / Deletes | SQLite rows read (upper bound) | SQLite rows written | Other seams |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Passkey sign-in: `start` | 1 | 2 (1 + 1) | 1 | 2 | 1 / 0 | 7 | 3 | 1 rate check |
| Passkey sign-in: `finish` | 1 | 4 (2 + 2) | 9 | 11 | 6 / 1 | 33 | 15 | 1 rate check |
| **Passkey sign-in (total)** | **2** | **6 (3 + 3)** | **10** | **13** | **7 / 1** | **40** | **18** | **2 rate checks** |
| **Password + TOTP sign-in** | **2*** | **5 (3 + 2)** | **13** | **14** | **8 / 1** | **43** | **19** | **1 rate check, 1 Argon2id hash** |
| OIDC `authorize` (preauthorized, S256) | 1 | 11 (9 + 2) | 20 | 7 | 3 / 0 | 43 | 8 | 1 rate check |
| OIDC `token` (code exchange) | 1 | 8 (7 + 1) | 14 | 3 | 2 / 0 | 28 | 5 | 1 rate check, 1 key sign |
| OIDC `userinfo` | 1 | 5 (5 + 0) | 9 | 0 | 0 / 0 | 14 | 0 | — |
| **OIDC authorize + token + userinfo** | **3** | **24 (21 + 3)** | **43** | **10** | **5 / 0** | **85** | **13** | **2 rate checks, 1 key sign** |
| **Refresh token rotation** | **1** | **8 (7 + 1)** | **13** | **3** | **1 / 0** | **26** | **3** | **1 rate check, 1 key sign** |
| Discovery (`openid-configuration`) | 1 | 2 (2 + 0) | 5 | 0 | 0 / 0 | 7 | 0 | — |
| JWKS (`/jwks.json`) | 1 | 2 (2 + 0) | 5 | 0 | 0 / 0 | 7 | 0 | — |
| Back-channel logout: enqueue | — | 6 (5 + 1) | 9 | 1 | 1 / 0 | 18 | 3 | 3 queue ops |
| Back-channel logout: deliver | — | 2 (2 + 0) | 5 | 0 | 0 / 0 | 7 | 0 | 1 key sign, 1 outbound POST |
| **Back-channel logout (1 client)** | **—** | **8 (7 + 1)** | **14** | **1** | **1 / 0** | **25** | **3** | **3 queue ops, 1 sign, 1 POST** |

\*1 inbound HTTP request + 1 `HASHER` Service Binding invocation.

## Monthly capacity on Cloudflare's $5/month Workers Paid plan

Included monthly allowances (published Cloudflare Workers Paid pricing):

- Workers requests: 10,000,000 ($0.30 / million over)
- Durable Object requests: 1,000,000 ($0.15 / million over)
- Durable Object SQLite rows read: 25,000,000,000 ($0.001 / million over)
- Durable Object SQLite rows written: 50,000,000 ($1.00 / million over)
- Cloudflare Queues operations: 1,000,000 ($0.40 / million over)

In every flow above, **Durable Object requests (1M/month)** hit the included ceiling first:

| Scenario | DO reqs | SQLite read (upper bound) | SQLite written | Included in $5/mo |
|---|---:|---:|---:|---:|
| Cold passkey sign-in + OIDC authorize/token/userinfo | 30 | 125 | 31 | **33,333 / month** |
| Cold password + TOTP sign-in + OIDC authorize/token/userinfo | 29 | 128 | 32 | **34,482 / month** |
| SSO hop (existing session): OIDC authorize/token/userinfo | 24 | 85 | 13 | **41,666 / month** |
| Refresh token rotation | 8 | 26 | 3 | **125,000 / month** |
| Back-channel logout (1 client, no retries) | 8 | 25 | 3 | **125,000 / month** |
| Discovery or JWKS | 2 | 7 | 0 | **500,000 / month** |

The $5/month plan meets the goal of tens of thousands of sign-ins a month even with zero caching. Past 1M Durable Object requests, another 33,333 full passkey + OIDC sign-ins cost $0.15 in DO request overage; at 100,000 full sign-ins a month, SQLite rows read (12.5M of 25B upper bound) and rows written (3.1M of 50M) remain well inside the included allowances.

## What this does not measure

- **Durable Object wall-clock duration** (400,000 GB-s included) and **Workers CPU time** (30M ms included), including Argon2id, RSA/ES256/ML-DSA-65 signing, and outbound TLS latency.
- **One-time setup per new object**: `CREATE TABLE IF NOT EXISTS` DDL and the first `set_alarm` upkeep call when an object has never been written.
- **Static assets, consent screen round trips, retries, R2 backups, email sending, and scheduled upkeep cron runs.**
- **Key ring reads on every OIDC/discovery/JWKS call**: `Ring::read` currently runs 2 DO `load` RPCs (7 SQLite reads upper bound) per request, including public metadata endpoints.
