# preflight

Checks that one customer can't see another customer's data, before launch. For Postgres and Supabase databases and the APIs in front of them.

<p align="center"><img src="docs/flow.gif" width="900" alt="A terminal runs preflight db on Rent Ledger: nine findings, five critical. The HTML report opens on the first one, a policy on tickets that lets any member of any org read every ticket; the evidence shows both test users reading the other's rows, and the fix drops that one policy. Back in the terminal, the generated fixes.sql is copied into the migrations and preflight runs again: no findings."></p>

**[Open the reports](https://isaiahbjork.github.io/preflight/)** (built from this repo on every push; no sign-in) · [Rent Ledger, flawed build](https://isaiahbjork.github.io/preflight/rent-ledger-flawed/) · [VAmPI](https://isaiahbjork.github.io/preflight/vampi-vulnerable/)

- **`preflight db`** rebuilds the database from its migrations in [PGlite](https://pglite.dev) (Postgres compiled to WebAssembly: no Docker, no connection to your real database). It checks every table, policy, view, function and storage bucket, then queries each tenant table as two test users and as `anon`, inside transactions that roll back.
- **`preflight api`** signs in to your staging API as two tenants. Tenant B creates canary records; tenant A, a signed-out caller and a read-only member then try to read, list, change and delete them. A finding means data actually came back or a change actually landed, confirmed through the owner's own read.
- **Every finding** carries the request or query that proved it, a curl or SQL line to run it again, and the fix: the SQL policy, or the code change. Output is a terminal summary, JSON, SARIF for GitHub code scanning, a self-contained HTML report and, for the database, `fixes.sql`.

The worked example, [Rent Ledger](examples/rent-ledger), is a small property-management app for two companies: Supabase-style migrations with row-level security through a membership table, and a Hono API that checks tenant and role in code. A flawed build plants 17 mistakes of the kind that land in a busy week. preflight finds all 17 and reports nothing else, and the fixed build comes back clean. To check that against something this repo didn't write, it also runs against [VAmPI](https://github.com/erev0s/VAmPI), an API built to be vulnerable for testing tools: it finds the four authorization flaws in VAmPI's documented list and marks the five it doesn't test for.

## Quickstart

Node 22. No account and no key; no AI model is involved.

```sh
git clone https://github.com/isaiahbjork/preflight && cd preflight && npm install
npm run scan     # both Rent Ledger builds, database and API, scored against the planted list
npm run preflight -- db -c examples/rent-ledger/preflight.flawed.yml --out reports
```

`reports/report.html` is the report the [Pages site](https://isaiahbjork.github.io/preflight/) shows, and `reports/fixes.sql` holds every database fix. To run the API probe by hand, start the app with `npm run rent-ledger -- --flawed` and run `npm run preflight -- api -c examples/rent-ledger/preflight.flawed.yml` in a second terminal.

VAmPI needs Python 3.10 or later: `./scripts/vampi-setup.sh` fetches it at a pinned commit into `.vampi/`, and `npm run vampi` runs it on 127.0.0.1 with its vulnerable switch on, then off.

## Run it on your own app

Install it from GitHub (`npm install -D github:isaiahbjork/preflight`) and add a `preflight.yml`:

```yaml
name: Acme
db:
  migrations: [supabase/migrations] # applied in filename order, in PGlite
  seed: supabase/seed.sql # two users in different orgs, for the as-user queries
  tenant_columns: [org_id] # child tables are traced to it through foreign keys
  users:
    a: { id: 6f1c…, tenant: 1b2e… }
    b: { id: 9a04…, tenant: 77c3… }
api:
  base_url: http://localhost:3000
  openapi: openapi.yaml
  tenant_field: org_id # sent in create bodies with the other tenant's id
  auth:
    login: { request: POST /auth/login, body: { email: "{{email}}", password: "{{password}}" }, token: token }
    me: { request: GET /me, tenant: org_id }
  identities: # test accounts you created on your own staging
    a: { login: { email: preflight-a@acme.test, password: "${PREFLIGHT_PASSWORD_A}" } }
    b: { login: { email: preflight-b@acme.test, password: "${PREFLIGHT_PASSWORD_B}" } }
    a_readonly: { login: { email: preflight-viewer@acme.test, password: "${PREFLIGHT_PASSWORD_V}" } }
ignore: # accepted findings stay in the report, with the reason
  - { rule: db/policy-allows-all, target: 'public.plans policy "Plans are public"', reason: Pricing page }
```

Then `npx preflight run --out reports`. Exit code 0 is clean, 1 means open findings (`--fail-on high` fails only on high and critical), 2 a config or usage error. In GitHub Actions:

```yaml
- run: npx preflight db --out reports --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: reports/report.sarif, category: preflight }
```

Findings then show up as code-scanning alerts on the migration line or OpenAPI route that caused them. The full schema, with a comment on every key, is in [`src/config.ts`](src/config.ts); [`examples/vampi/preflight.yml`](examples/vampi/preflight.yml) shows sign-up accounts, ids taken from the request body, and accounts as their own records.

## How it works

```mermaid
flowchart LR
  M["migrations + seed"] --> L["PGlite, with a Supabase<br/>auth and storage stand-in"]
  L --> C["catalog rules<br/>src/db/lint.ts"]
  L --> Q["queries as user A, B, anon,<br/>rolled back<br/>src/db/probe.ts"]
  O["OpenAPI file"] --> H["HttpTarget<br/>src/api/http.ts"]
  P["tenant probe<br/>src/api/probe.ts"] --> H
  H --> G{"Guard"}
  G -->|"localhost or attested host,<br/>one request at a time,<br/>writes only to canaries"| A["your app"]
  C --> F["findings: evidence,<br/>repro, fix"]
  Q --> F
  P --> F
  F --> R["terminal · JSON · SARIF · HTML · fixes.sql"]
```

`src/` is about 4,400 lines of TypeScript with no framework.

| File                                                                                               | What it does                                                                                                                      |
| -------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| [`config.ts`](src/config.ts)                                                                       | `preflight.yml`: Zod schema, `extends`, `${VAR:-default}`, errors that name the key.                                              |
| [`guard.ts`](src/guard.ts)                                                                         | The rails, in one place: allowed hosts, pacing, the request budget, canary-only writes.                                           |
| [`db/load.ts`](src/db/load.ts), [`db/shim.sql`](src/db/shim.sql)                                   | Migrations into PGlite, after a stand-in for Supabase's `auth` and `storage` schemas and its default grants.                      |
| [`db/catalog.ts`](src/db/catalog.ts), [`db/tenancy.ts`](src/db/tenancy.ts)                         | Tables, policies, views, functions and buckets from `pg_catalog`; each table's path to its tenant through foreign keys.           |
| [`db/identity.ts`](src/db/identity.ts)                                                             | Whether an expression checks the caller, only checks that someone is signed in, or never looks, following the functions it calls. |
| [`db/lint.ts`](src/db/lint.ts), [`db/probe.ts`](src/db/probe.ts), [`db/index.ts`](src/db/index.ts) | The catalog rules, the as-user queries, and how the two are joined.                                                               |
| [`api/target.ts`](src/api/target.ts)                                                               | `TenantTarget`: the only way the probe talks to an app.                                                                           |
| [`api/openapi.ts`](src/api/openapi.ts), [`api/http.ts`](src/api/http.ts)                           | OpenAPI routes grouped into resources; sign-in, request bodies built from the schema, every request through the guard.            |
| [`api/probe.ts`](src/api/probe.ts)                                                                 | Canaries, the cross-tenant checks, the credential sweep, cleanup.                                                                 |
| [`report/`](src/report)                                                                            | Terminal, SARIF 2.1.0, HTML and `fixes.sql`.                                                                                      |

## Why it's built this way

**Proof, not pattern-matching.** Every API finding is a canary record coming back to the wrong caller, or a change the owner's own read confirms; a 200 alone proves nothing. A password change counts only when the owner can sign in with the new password. On the database side, the catalog rules say why something is wrong and the as-user queries show what it lets through, in the same finding ("as user B, deleted 4 of the other tenant's 4 rows, rolled back").

**Two layers, because each misses things.** The catalog rules read policy text, so they can't see a policy that checks the caller but compares the wrong thing: Rent Ledger's `"Members see tickets"` passes every rule and still lets any member of any org read every ticket. Only querying as a user finds it. preflight then drops each candidate policy in turn, inside a transaction it rolls back, and names the one whose removal closes the leak.

**Fixes that fit the schema.** A suggested fix is written against what preflight found. Re-enabling RLS names the table's existing policies, which apply again; a bad policy is dropped when a sound one already covers the command, rather than adding another; a new policy goes through the app's membership table. A test applies `fixes.sql` to the flawed build as one more migration and requires a clean rerun.

**A transport-agnostic probe.** The API checks talk to `TenantTarget`, not to HTTP. `HttpTarget` implements it from an OpenAPI file; an MCP server can implement it with tool calls, so the same cross-tenant suite can run against the tools an AI agent is given.

**Scored against flaws written down in advance.** [`expected.yaml`](examples/rent-ledger/expected.yaml) lists each planted flaw with the finding that should report it. CI fails on a miss, on anything else reported, and on any finding in the fixed build. VAmPI is scored against its own list, so the second number isn't one this repo chose.

## Results

| Target                                                        |        Found | Unexpected | Not tested |
| ------------------------------------------------------------- | -----------: | ---------: | ---------: |
| Rent Ledger, flawed build: 9 database and 8 API flaws planted | **17 of 17** |          0 |            |
| Rent Ledger, fixed build                                      |   0 findings |          0 |            |
| VAmPI, vulnerable mode                                        |   **4 of 4** |          0 |          5 |
| VAmPI, secure mode                                            |       1 of 1 |          0 |          5 |

On VAmPI, preflight finds broken object-level authorization on books (another user's book secret, by title), the unauthorized password change (tenant B can then sign in with the password tenant A set), mass assignment of `admin` at sign-up, and the debug route that lists every user's password to anyone, which VAmPI leaves open in both modes. It doesn't test for the other five, on purpose: SQL injection, user enumeration, regular-expression denial of service, missing rate limits and a weak JWT signing key. With VAmPI's switch off, the three it fixes are gone from the report.

A clean score here says these checks catch these flaws in these two apps. Rent Ledger's flaws were written alongside the checks, which is why VAmPI is there. On your own app, plant one leak of your own and confirm preflight reports it before you trust a clean run.

## Safety

preflight is for your own apps and the test accounts you created for it.

- **Localhost only** by default. Any other host has to be listed in `safety.allow_hosts`, and the config has to carry this sentence word for word: _I own these hosts and the test accounts in this file, and I am allowed to test them._
- **One request at a time**, at most 10 a second by default (20 at most), with a hard budget per run (800 by default). Redirects are never followed.
- **Writes only to records it created.** Every update or delete is checked against the run's canaries before it is sent. Canaries are deleted at the end, and the report lists any it couldn't delete. Accounts are written to only when the run signed them up itself.
- **Authorization checks only**: no injection payloads, fuzzing or load.
- **Secrets stay out of reports.** Passwords and tokens are blanked in evidence, and curl lines use `$TOKEN_A` placeholders.

## Limits

- The Supabase stand-in covers `auth.uid()`, `auth.jwt()`, `auth.role()` and `auth.email()` (read from `request.jwt.claims`, as PostgREST sets them) and the storage tables. Storage policies are not exercised over HTTP, only bucket visibility; edge functions and auth hooks are not checked.
- Extensions PGlite doesn't ship are skipped with a note, and objects that need them aren't checked.
- Tables are traced to a tenant through single-column foreign keys, up to three hops. A tenant held in a JSON field or derived in a function isn't traced; those tables get the catalog rules only, and the report lists them.
- The API probe reads the OpenAPI file: routes it doesn't list aren't probed. It recognises records by their canary marker or id, so a route that leaks another tenant's data in a different shape (a total, a count) isn't caught.
- Sign-up checks leave the throwaway account behind when the API has no route to delete accounts; the report names it.
- Two tenants and one read-only role per run. Apps with several roles need one run per role.

## Layout

```
src/                    the tool: config, guard, database checks, API probe, reports, CLI
examples/rent-ledger/   the worked example: migrations, planted flaws, seed, Hono API, expected.yaml
examples/vampi/         config and documented flaws for VAmPI
scripts/                scan (both Rent Ledger builds), vampi, the Pages site
test/                   unit tests, database and API end-to-end runs, reports, CLI
```

MIT license. Built by [Isaiah Bjorklund](https://isaiahbjork.com).
