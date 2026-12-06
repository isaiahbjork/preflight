import type { Catalog, Func, Policy, Relation } from "./catalog.ts";
import type { IdentityAnalyzer } from "./identity.ts";
import { ident, quote, type TenantPath } from "./tenancy.ts";

/** A table that ties users to tenants: it has a tenant column and a foreign key to auth.users. */
export interface Membership {
  relation: Relation;
  tenantColumn: string;
  userColumn: string;
}

/**
 * Picks the membership table. Other tables can have both columns too (tickets.created_by), so a name like
 * memberships or team_members wins, then the narrowest table.
 */
export function findMembership(
  catalog: Catalog,
  tenantColumns: string[],
  schemas: string[],
): Membership | undefined {
  const candidates: (Membership & { score: number })[] = [];
  for (const r of catalog.relations) {
    if (r.kind !== "table" || !schemas.includes(r.schema)) continue;
    const tenantColumn = tenantColumns.find((c) => r.columns.includes(c));
    const userColumn = r.userColumns[0];
    if (!tenantColumn || !userColumn) continue;
    const named = /member|membership|seat|role/i.test(r.name) ? -100 : 0;
    candidates.push({ relation: r, tenantColumn, userColumn, score: named + r.columns.length });
  }
  candidates.sort((a, b) => a.score - b.score);
  const best = candidates[0];
  return best && { relation: best.relation, tenantColumn: best.tenantColumn, userColumn: best.userColumn };
}

/**
 * The condition a policy on this relation should use, written against the schema preflight found:
 * through the membership table when there is one, the row's own user column otherwise, and a JWT claim
 * as a last resort.
 */
export function tenantCondition(path: TenantPath, membership: Membership | undefined): string {
  const r = path.relation;
  const self = r.name;
  const mine = path.user
    ? `(select auth.uid())`
    : membership
      ? `(select ${ident(membership.tenantColumn)} from ${quote(membership.relation)} where ${ident(membership.userColumn)} = (select auth.uid()))`
      : `((select auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid)`;
  const isIn = membership && !path.user ? "in" : "=";

  if (path.user && path.hops.length === 0) return `${ident(path.column)} = (select auth.uid())`;
  if (membership && membership.relation.oid === r.oid) {
    return `${ident(membership.userColumn)} = (select auth.uid())`;
  }
  if (path.hops.length === 0) {
    if (!membership && r.userColumns[0]) return `${ident(r.userColumns[0])} = (select auth.uid())`;
    return `${ident(path.column)} ${isIn} ${mine}`;
  }
  // Child table: walk the foreign keys up to the table that holds the tenant.
  const joins = path.hops.map((h, i) => ({ alias: `t${i + 1}`, h }));
  const last = joins[joins.length - 1]!;
  const from = joins.map((j) => `${quote(j.h.to)} ${j.alias}`).join(", ");
  const links = joins.map((j, i) => {
    const prev = i === 0 ? ident(self) : joins[i - 1]!.alias;
    return `${j.alias}.${ident(j.h.refColumn)} = ${prev}.${ident(j.h.column)}`;
  });
  return `exists (\n    select 1 from ${from}\n    where ${links.join("\n      and ")}\n      and ${last.alias}.${ident(path.column)} ${isIn} ${mine}\n  )`;
}

const COMMAND_CLAUSE: Record<Policy["cmd"], "using" | "check" | "both"> = {
  SELECT: "using",
  DELETE: "using",
  INSERT: "check",
  UPDATE: "both",
  ALL: "both",
};

/** A complete `create policy` statement scoped to the caller's tenant. */
export function tenantPolicy(
  path: TenantPath,
  membership: Membership | undefined,
  cmd: Policy["cmd"],
  name?: string,
): string {
  const cond = tenantCondition(path, membership);
  const label = name ?? `${path.relation.name}: own ${path.user ? "rows" : "tenant"} (${cmd.toLowerCase()})`;
  const clause = COMMAND_CLAUSE[cmd];
  const parts = [
    `create policy ${ident(label)} on ${quote(path.relation)}`,
    `  for ${cmd.toLowerCase()} to authenticated`,
  ];
  if (clause === "using" || clause === "both") parts.push(`  using (${cond})`);
  if (clause === "check" || clause === "both") parts.push(`  with check (${cond})`);
  return parts.join("\n") + ";";
}

export function dropPolicy(policy: Policy, table: Relation): string {
  return `drop policy ${ident(policy.name)} on ${quote(table)};`;
}

export function funcSignature(f: Func): string {
  return `${ident(f.schema)}.${ident(f.name)}(${f.args})`;
}

/**
 * Permissive policies on a table, other than `except`, that already tie rows to the caller for `cmd`.
 * When there are some, the fix for a bad policy is to drop it, not to add another.
 */
export function soundPolicies(
  catalog: Catalog,
  identity: IdentityAnalyzer,
  table: Relation,
  cmd: Policy["cmd"],
  except: string[],
): Policy[] {
  return catalog.policies.filter((p) => {
    if (p.table !== table.oid || !p.permissive || except.includes(p.name)) return false;
    if (!(p.cmd === cmd || p.cmd === "ALL")) return false;
    const exprs = [p.qual, p.withCheck].filter((e): e is string => e !== null);
    return exprs.length > 0 && exprs.every((e) => identity.expression(e) === "checks");
  });
}

/** `drop policy`, then either a note on the policies that already cover it or a replacement. */
export function replacePolicy(
  drop: string[],
  remaining: Policy[],
  path: TenantPath,
  membership: Membership | undefined,
  cmd: Policy["cmd"],
): string {
  if (remaining.length > 0) {
    const names = remaining.map((p) => `"${p.name}"`).join(" and ");
    return [
      ...drop,
      `-- ${names} already ${remaining.length > 1 ? "cover" : "covers"} ${cmd.toLowerCase()} for the caller's own ${path.user ? "rows" : "tenant"}.`,
    ].join("\n");
  }
  return [...drop, "", tenantPolicy(path, membership, cmd)].join("\n");
}
