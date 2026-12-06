# Rent Ledger

A small property-management app, used to show and test preflight. Two companies use it, Harbor Lane Properties and Birchwood Rentals, each with its own properties, leases, payments and maintenance tickets. Renters are called residents throughout, so "tenant" only ever means a customer company.

It has the two layers where cross-tenant leaks happen in a Supabase app:

- **The database** ([`db/migrations`](db/migrations)): row-level security on every table, through a `memberships` table and two helpers in a `private` schema; payments belong to an org through their lease; a `security_invoker` view of balances; an RPC that records a payment after checking the caller; a private bucket for lease PDFs. This is what a browser reaches through Supabase's Data API.
- **The server API** ([`api/app.ts`](api/app.ts), [`api/openapi.yaml`](api/openapi.yaml)): Hono over the same database, connected as its owner the way a server with the service-role key is, so every tenant and role check happens in code. Owners and managers can write; viewers can only read.

## Two builds

The **fixed build** is the app as it should be. The **flawed build** adds 17 mistakes, each one the kind that lands in a busy week:

- nine in the database, all in one migration, [`db/flaws/0900_rush_week.sql`](db/flaws/0900_rush_week.sql), with the reason someone had at the time;
- eight in the API, each a single missing check marked `FLAW A1` to `FLAW A8` in [`api/app.ts`](api/app.ts), switched on by `--flawed`.

[`expected.yaml`](expected.yaml) lists all 17 with the finding that should report each one. `npm run scan` (from the repo root) runs preflight against both builds and fails if a flaw is missed, if anything else is reported, or if the fixed build reports anything.

## Run it

```sh
npm run rent-ledger -- --flawed          # the flawed API on http://127.0.0.1:4318 (fixed: no flag, port 4317)
npm run preflight -- run -c examples/rent-ledger/preflight.flawed.yml --out reports
```

The database part needs no server: `preflight db` rebuilds it from the migrations in PGlite each run. The API seeds three local accounts at start-up (an owner at each company and a viewer at Harbor Lane), with the passwords in [`preflight.yml`](preflight.yml); they exist only in that process's memory.
