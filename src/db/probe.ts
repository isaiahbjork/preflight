import type { PGlite, Transaction } from "@electric-sql/pglite";
import type { DbConfig } from "../config.ts";
import { ident, keyExpr, ownershipQuery, quote, type TenantPath } from "./tenancy.ts";

export type DbUser = NonNullable<DbConfig["users"]>["a"];

export type ObservationKind =
  | "cross-tenant-read"
  | "cross-tenant-write"
  | "cross-tenant-delete"
  | "cross-tenant-insert"
  | "cross-tenant-move"
  | "anon-read";

/** The statement behind an observation, kept so it can be run again with one policy dropped. */
interface Statement {
  sql: string;
  params: unknown[];
  /** How "it got through" is measured: rows counted, rows affected, or an insert that passed RLS. */
  measure: "count" | "affected" | "inserted";
}

export interface Observation {
  kind: ObservationKind;
  /** "a" reached b's rows, "b" reached a's rows, or "anon". */
  as: "a" | "b" | "anon";
  rows: number;
  /** Of how many rows the other tenant has in it. */
  of?: number;
  /** A script that shows it again, rolled back. */
  sql: string;
  statement: Statement;
}

export interface RelationProbe {
  path: TenantPath;
  observations: Observation[];
  /** Why part of it wasn't probed. */
  skipped?: string;
}

/** The value a user's rows carry on this path: their tenant, or their own id on a per-user table. */
export function ownerValue(path: TenantPath, user: DbUser): string | undefined {
  return path.user ? user.id : user.tenant;
}

/**
 * Queries each tenant-owned table and view as test user A, as test user B and as anon, the way PostgREST
 * would (role `authenticated` or `anon`, the JWT claims in `request.jwt.claims`), and counts the rows
 * that belong to the other tenant. Then, for tables, it tries to update and delete the other tenant's
 * rows, insert a row into the other tenant, and move one of its own rows there. Every write runs inside a
 * transaction that is always rolled back.
 */
export async function probeRelations(
  db: PGlite,
  paths: TenantPath[],
  users: { a: DbUser; b: DbUser },
): Promise<RelationProbe[]> {
  const out: RelationProbe[] = [];
  for (const path of paths) {
    const r = path.relation;
    const probe: RelationProbe = { path, observations: [] };
    out.push(probe);

    const anonSql = `select count(*)::int as n from ${quote(r)}`;
    const anonRows = await asCaller(db, { role: "anon" }, async (tx) => count(tx, anonSql));
    if (anonRows !== undefined && anonRows > 0) {
      probe.observations.push({
        kind: "anon-read",
        as: "anon",
        rows: anonRows,
        sql: `set role anon;\nselect count(*) from ${quote(r)};`,
        statement: { sql: anonSql, params: [], measure: "count" },
      });
    }

    const owner = { a: ownerValue(path, users.a), b: ownerValue(path, users.b) };
    if (owner.a === undefined || owner.b === undefined) {
      probe.skipped = "db.users has no tenant for user A or B, so it was queried as anon only";
      continue;
    }

    const owners = ownershipQuery(path);
    if (!owners) {
      // Views and tables without a primary key: count rows whose tenant column isn't the caller's.
      if (path.hops.length > 0) {
        probe.skipped = "no primary key, so rows can't be traced to a tenant through foreign keys";
        continue;
      }
      for (const [me, other] of [
        ["a", "b"],
        ["b", "a"],
      ] as const) {
        const sql = `select count(*)::int as n from ${quote(r)} where ${ident(path.column)}::text = $1`;
        const theirs = (await db.query<{ n: number }>(sql, [owner[other]])).rows[0]?.n ?? 0;
        const seen = await asCaller(db, claims(users[me]), (tx) => count(tx, sql, [owner[other]]));
        if (seen !== undefined && seen > 0) {
          probe.observations.push({
            kind: "cross-tenant-read",
            as: me,
            rows: seen,
            of: theirs,
            sql: sqlAs(
              users[me],
              `select * from ${quote(r)} where ${ident(path.column)} = '${owner[other]}';`,
            ),
            statement: { sql, params: [owner[other]], measure: "count" },
          });
        }
      }
      continue;
    }

    const rows = (await db.query<{ k: string; tenant: string }>(owners)).rows;
    const key = keyExpr("t", r);
    const where = `${key} = any($1::text[])`;
    for (const [me, other] of [
      ["a", "b"],
      ["b", "a"],
    ] as const) {
      const theirKeys = rows.filter((row) => row.tenant === owner[other]).map((row) => row.k);
      const myKeys = rows.filter((row) => row.tenant === owner[me]).map((row) => row.k);
      if (theirKeys.length === 0) continue;
      const exampleWhere = `${r.primaryKey.map((c) => ident(c)).join(", ")} = '${theirKeys[0]}'`;
      type Hit = { rows: number; statement: Statement } | undefined;
      const as = async (statement: Statement, fn: (tx: Transaction) => Promise<number | undefined>) => {
        const rows = (await asCaller(db, claims(users[me]), fn)) ?? 0;
        return rows > 0 ? { rows, statement } : undefined;
      };
      const observe = (kind: ObservationKind, hit: Hit, of: number, sql: string) => {
        if (hit) probe.observations.push({ kind, as: me, ...hit, of, sql: sqlAs(users[me], sql) });
      };

      const read = {
        sql: `select count(*)::int as n from ${quote(r)} t where ${where}`,
        params: [theirKeys],
      };
      observe(
        "cross-tenant-read",
        await as({ ...read, measure: "count" }, (tx) => count(tx, read.sql, read.params)),
        theirKeys.length,
        `select * from ${quote(r)} where ${exampleWhere};`,
      );

      const pk = ident(r.primaryKey[0]!);
      const update = { sql: `update ${quote(r)} t set ${pk} = t.${pk} where ${where}`, params: [theirKeys] };
      observe(
        "cross-tenant-write",
        await as({ ...update, measure: "affected" }, (tx) => affected(tx, update.sql, update.params)),
        theirKeys.length,
        `update ${quote(r)} set ${pk} = ${pk} where ${exampleWhere};`,
      );

      const del = { sql: `delete from ${quote(r)} t where ${where}`, params: [theirKeys] };
      observe(
        "cross-tenant-delete",
        await as({ ...del, measure: "affected" }, (tx) => affected(tx, del.sql, del.params)),
        theirKeys.length,
        `delete from ${quote(r)} where ${exampleWhere};`,
      );

      // The tenant table itself (orgs) has no tenant to move into: a new org is a sign-up, not a leak.
      if (path.root || r.kind !== "table") continue;
      const theirRow = (
        await db.query<{ j: Record<string, unknown> }>(
          `select row_to_json(t) as j from ${quote(r)} t where ${key} = $1`,
          [theirKeys[0]],
        )
      ).rows[0]?.j;
      if (!theirRow) continue;
      // The column that ties a row to its owner: the tenant or user column, or the first foreign key on the way.
      const link = path.hops[0]?.column ?? path.column;

      // Insert: a copy of one of their rows, signed with my own user id wherever a column names a user.
      const columns = await insertableColumns(db, r.oid);
      const copy = Object.fromEntries(columns.map((c) => [c, theirRow[c]]));
      for (const c of r.userColumns) if (c in copy && !(path.user && c === link)) copy[c] = users[me].id;
      const list = columns.map(ident).join(", ");
      const insert = {
        sql: `insert into ${quote(r)} (${list}) select ${list} from json_populate_record(null::${quote(r)}, $1::json)`,
        params: [JSON.stringify(copy)],
      };
      observe(
        "cross-tenant-insert",
        await as({ ...insert, measure: "inserted" }, (tx) => inserted(tx, insert.sql, insert.params)),
        1,
        `insert into ${quote(r)} (${list})\n  select ${list} from json_populate_record(null::${quote(r)}, '${JSON.stringify(copy).replace(/'/g, "''")}');`,
      );

      // Move: one of my own rows, updated so that it points at their tenant.
      if (myKeys.length === 0) continue;
      const move = {
        sql: `update ${quote(r)} t set ${ident(link)} = $2 where ${where}`,
        params: [myKeys.slice(0, 1), theirRow[link]],
      };
      const mine = `${r.primaryKey.map((c) => ident(c)).join(", ")} = '${myKeys[0]}'`;
      observe(
        "cross-tenant-move",
        await as({ ...move, measure: "affected" }, (tx) => affected(tx, move.sql, move.params)),
        1,
        `update ${quote(r)} set ${ident(link)} = '${String(theirRow[link])}' where ${mine};`,
      );
    }
  }
  return out;
}

function claims(user: DbUser): Record<string, string> {
  return { sub: user.id, role: "authenticated", aud: "authenticated" };
}

function sqlAs(user: DbUser, statement: string): string {
  return [
    `begin;`,
    `set local role authenticated;`,
    `select set_config('request.jwt.claims',`,
    `  '{"sub":"${user.id}","role":"authenticated"}', true);`,
    statement,
    `rollback;`,
  ].join("\n");
}

/**
 * Columns the copied row sets: not generated, not an always-identity column, and not a primary key column
 * with a default, so the copy gets a key of its own and the insert really happens.
 */
async function insertableColumns(db: PGlite, oid: number): Promise<string[]> {
  const res = await db.query<{ name: string }>(
    `select a.attname::text as name from pg_attribute a
      left join pg_constraint pk on pk.conrelid = a.attrelid and pk.contype = 'p'
      where a.attrelid = $1 and a.attnum > 0 and not a.attisdropped
        and a.attgenerated = '' and a.attidentity <> 'a'
        and not (a.atthasdef and a.attnum = any(coalesce(pk.conkey, '{}')))
      order by a.attnum`,
    [oid],
  );
  return res.rows.map((r) => r.name);
}

/** Runs `fn` as an API role with the given JWT claims, then rolls everything back. */
async function asCaller<T>(
  db: PGlite,
  jwt: Record<string, string>,
  fn: (tx: Transaction) => Promise<T>,
): Promise<T> {
  let result!: T;
  await db.transaction(async (tx) => {
    await tx.exec(`set local role ${jwt.role === "anon" ? "anon" : "authenticated"}`);
    await tx.query(`select set_config('request.jwt.claims', $1, true)`, [JSON.stringify(jwt)]);
    result = await fn(tx);
    await tx.rollback();
  });
  return result;
}

/** A count, or undefined when the role isn't allowed to run the query at all. */
async function count(tx: Transaction, sql: string, params: unknown[] = []): Promise<number | undefined> {
  return savepoint(
    tx,
    async () => {
      const res = await tx.query<{ n: number }>(sql, params);
      return res.rows[0]?.n ?? 0;
    },
    () => undefined,
  );
}

/**
 * Rows an update or delete reached. A constraint error (23xxx: a foreign key, a unique key) means
 * row-level security let the statement through and only the constraint stopped it, so it counts as
 * reached; a permission or policy error counts as zero.
 */
async function affected(tx: Transaction, sql: string, params: unknown[]): Promise<number> {
  return savepoint(
    tx,
    async () => (await tx.query(sql, params)).affectedRows ?? 0,
    (code) => (code?.startsWith("23") ? Math.max((params[0] as unknown[]).length, 1) : 0),
  );
}

/**
 * 1 when an insert got past row-level security. Postgres checks a policy's WITH CHECK before constraints,
 * so a constraint error (the copied primary key already exists) still means the policy let it through.
 */
async function inserted(tx: Transaction, sql: string, params: unknown[]): Promise<number> {
  return savepoint(
    tx,
    async () => (((await tx.query(sql, params)).affectedRows ?? 0) > 0 ? 1 : 0),
    (code) => (code?.startsWith("23") ? 1 : 0),
  );
}

async function savepoint<T>(
  tx: Transaction,
  fn: () => Promise<T>,
  onError: (code: string | undefined) => T,
): Promise<T> {
  await tx.exec("savepoint preflight_probe");
  try {
    const out = await fn();
    await tx.exec("release savepoint preflight_probe");
    return out;
  } catch (error) {
    await tx.exec("rollback to savepoint preflight_probe");
    return onError((error as { code?: string }).code);
  }
}

/**
 * The policies that, dropped one at a time inside a transaction that is rolled back, make the leak go away.
 * Empty when no single policy is responsible (two bad policies, say).
 */
export async function culprits(
  db: PGlite,
  path: TenantPath,
  obs: Observation,
  me: DbUser | undefined,
  policyNames: string[],
): Promise<string[]> {
  const r = path.relation;
  if (r.kind !== "table") return [];
  const jwt = obs.as === "anon" || !me ? { role: "anon" } : claims(me);
  const { sql, params, measure } = obs.statement;
  const out: string[] = [];
  for (const name of policyNames) {
    let reached = 0;
    await db.transaction(async (tx) => {
      await tx.exec(`drop policy ${ident(name)} on ${quote(r)}`);
      await tx.exec(`set local role ${jwt.role === "anon" ? "anon" : "authenticated"}`);
      await tx.query(`select set_config('request.jwt.claims', $1, true)`, [JSON.stringify(jwt)]);
      reached =
        measure === "count"
          ? ((await count(tx, sql, params)) ?? 0)
          : measure === "inserted"
            ? await inserted(tx, sql, params)
            : await affected(tx, sql, params);
      await tx.rollback();
    });
    if (reached === 0) out.push(name);
  }
  return out;
}
