# preflight

Checks that one customer can't see another customer's data, before launch. `preflight db` rebuilds a Postgres or Supabase database from its migrations in PGlite and checks every table, policy, view, function and bucket. `preflight api` signs in as two test tenants on your own staging and tries to reach records the other one created.
