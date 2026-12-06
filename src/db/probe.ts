import type { PGlite, Transaction } from "@electric-sql/pglite";
import type { DbConfig } from "../config.ts";
import { ident, keyExpr, ownershipQuery, quote, type TenantPath } from "./tenancy.ts";

type DbUser = NonNullable<DbConfig["users"]>["a"];

export interface Observation {
  kind: "cross-tenant-read" | "cross-tenant-write" | "cross-tenant-delete" | "anon-read";
  /** "a" read b's rows, "b" read a's rows, or "anon". */
  as: "a" | "b" | "anon";
  rows: number;
  /** Of how many rows the other tenant has in it. */
  of?: number;
  sql: string;
}

export interface RelationProbe {
  path: TenantPath;
  observations: Observation[];
  /** Why part of it wasn't probed. */
  skipped?: string;
}

/**
 * Queries each tenant-owned table and view as test user A, as test user B and as anon, the way PostgREST
 * would (role `authenticated` or `anon`, the JWT claims in `request.jwt.claims`), and counts the rows
 * that belong to the other tenant. Updates and deletes run inside a transaction that is always rolled back.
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

    const anonRows = await asCaller(db, { role: "anon" }, async (tx) =>
      count(tx, `select count(*)::int as n from ${quote(r)}`),
    );
    if (anonRows !== undefined && anonRows > 0) {
      probe.observations.push({
        kind: "anon-read",
        as: "anon",
        rows: anonRows,
        sql: `set role anon;\nselect count(*) from ${quote(r)};`,
      });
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
        const theirs = (await db.query<{ n: number }>(sql, [users[other].tenant])).rows[0]?.n ?? 0;
        const seen = await asCaller(db, claims(users[me]), (tx) => count(tx, sql, [users[other].tenant]));
        if (seen !== undefined && seen > 0) {
          probe.observations.push({
            kind: "cross-tenant-read",
            as: me,
            rows: seen,
            of: theirs,
            sql: sqlAs(
              users[me],
              `select * from ${quote(r)} where ${ident(path.column)} = '${users[other].tenant}';`,
            ),
          });
        }
      }
      continue;
    }

    const rows = (await db.query<{ k: string; tenant: string }>(owners)).rows;
    for (const [me, other] of [
      ["a", "b"],
      ["b", "a"],
    ] as const) {
      const theirKeys = rows.filter((row) => row.tenant === users[other].tenant).map((row) => row.k);
      if (theirKeys.length === 0) continue;
      const key = keyExpr("t", r);
      const where = `${key} = any($1::text[])`;
      const exampleWhere = `${r.primaryKey.map((c) => ident(c)).join(", ")} = '${theirKeys[0]}'`;

      const visible = await asCaller(db, claims(users[me]), (tx) =>
        count(tx, `select count(*)::int as n from ${quote(r)} t where ${where}`, [theirKeys]),
      );
      if (visible !== undefined && visible > 0) {
        probe.observations.push({
          kind: "cross-tenant-read",
          as: me,
          rows: visible,
          of: theirKeys.length,
          sql: sqlAs(users[me], `select * from ${quote(r)} where ${exampleWhere};`),
        });
      }

      const pk = ident(r.primaryKey[0]!);
      const updated = await asCaller(db, claims(users[me]), (tx) =>
        affected(tx, `update ${quote(r)} t set ${pk} = t.${pk} where ${where}`, [theirKeys]),
      );
      if (updated > 0) {
        probe.observations.push({
          kind: "cross-tenant-write",
          as: me,
          rows: updated,
          of: theirKeys.length,
          sql: sqlAs(users[me], `update ${quote(r)} set ${pk} = ${pk} where ${exampleWhere};`),
        });
      }
      const deleted = await asCaller(db, claims(users[me]), (tx) =>
        affected(tx, `delete from ${quote(r)} t where ${where}`, [theirKeys]),
      );
      if (deleted > 0) {
        probe.observations.push({
          kind: "cross-tenant-delete",
          as: me,
          rows: deleted,
          of: theirKeys.length,
          sql: sqlAs(users[me], `delete from ${quote(r)} where ${exampleWhere};`),
        });
      }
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
    `select set_config('request.jwt.claims', '{"sub":"${user.id}","role":"authenticated"}', true);`,
    statement,
    `rollback;`,
  ].join("\n");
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
 * Rows an update or delete reached. A foreign-key error means row-level security let the statement through
 * and only a constraint stopped it, so it counts as reached; a permission or policy error counts as zero.
 */
async function affected(tx: Transaction, sql: string, params: unknown[]): Promise<number> {
  return savepoint(
    tx,
    async () => (await tx.query(sql, params)).affectedRows ?? 0,
    (code) => (code === "23503" ? (params[0] as unknown[]).length : 0),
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

export type LeakKind = "read" | "write" | "delete" | "anon";

/**
 * The policies that, dropped one at a time inside a transaction that is rolled back, make the leak go away.
 * Empty when no single policy is responsible (two bad policies, say) or the relation can't be traced by key.
 */
export async function culprits(
  db: PGlite,
  path: TenantPath,
  kind: LeakKind,
  me: DbUser | undefined,
  otherTenant: string | undefined,
  policyNames: string[],
): Promise<string[]> {
  const r = path.relation;
  const owners = ownershipQuery(path);
  if (!owners || r.kind !== "table") return [];
  const rows = (await db.query<{ k: string; tenant: string }>(owners)).rows;
  const keys =
    kind === "anon"
      ? rows.map((row) => row.k)
      : rows.filter((row) => row.tenant === otherTenant).map((row) => row.k);
  if (keys.length === 0) return [];
  const where = `${keyExpr("t", r)} = any($1::text[])`;
  const pk = ident(r.primaryKey[0]!);
  const statement = {
    read: `select count(*)::int as n from ${quote(r)} t where ${where}`,
    anon: `select count(*)::int as n from ${quote(r)} t where ${where}`,
    write: `update ${quote(r)} t set ${pk} = t.${pk} where ${where}`,
    delete: `delete from ${quote(r)} t where ${where}`,
  }[kind];
  const jwt = kind === "anon" || !me ? { role: "anon" } : claims(me);

  const out: string[] = [];
  for (const name of policyNames) {
    let reached = 0;
    await db.transaction(async (tx) => {
      await tx.exec(`drop policy ${ident(name)} on ${quote(r)}`);
      await tx.exec(`set local role ${jwt.role === "anon" ? "anon" : "authenticated"}`);
      await tx.query(`select set_config('request.jwt.claims', $1, true)`, [JSON.stringify(jwt)]);
      reached =
        kind === "read" || kind === "anon"
          ? ((await count(tx, statement, [keys])) ?? 0)
          : await affected(tx, statement, [keys]);
      await tx.rollback();
    });
    if (reached === 0) out.push(name);
  }
  return out;
}
