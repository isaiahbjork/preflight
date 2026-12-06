import { qualified, type Catalog, type Relation } from "./catalog.ts";

export interface Hop {
  from: Relation;
  column: string;
  to: Relation;
  refColumn: string;
}

/**
 * How to find who a row belongs to: a column on the row itself, or a column reached through foreign keys.
 * Usually that is a tenant (org_id). Tables with no tenant but a foreign key to auth.users (profiles,
 * notes) belong to a user instead, and `user` is set.
 */
export interface TenantPath {
  relation: Relation;
  hops: Hop[];
  /** The column holding the tenant, or the owning user's id, on the last relation of the path. */
  column: string;
  /** The relation is the tenant table itself (orgs): a row's tenant is its own key. */
  root: boolean;
  /** Rows belong to a user (a foreign key to auth.users), not to a tenant. */
  user?: boolean;
}

/**
 * Finds an owner for every table and view that has one: a tenant first (a tenant column, or a foreign-key
 * path to one), otherwise a user (a foreign key to auth.users, or a path to a table that has one).
 */
export function tenantPaths(catalog: Catalog, tenantColumns: string[]): Map<number, TenantPath> {
  const paths = new Map<number, TenantPath>();
  const direct = (r: Relation) => tenantColumns.find((c) => r.columns.includes(c));

  // Tenant tables: what the tenant columns point at (orgs.id), unless that is auth.users.
  const roots = new Map<number, string>();
  for (const fk of catalog.foreignKeys) {
    const from = catalog.byOid.get(fk.table);
    const to = catalog.byOid.get(fk.refTable);
    if (from && to && direct(from) === fk.column) roots.set(to.oid, fk.refColumn);
  }

  for (const r of catalog.relations) {
    const rootColumn = roots.get(r.oid);
    if (rootColumn) {
      paths.set(r.oid, { relation: r, hops: [], column: rootColumn, root: true });
      continue;
    }
    const col = direct(r);
    if (col) paths.set(r.oid, { relation: r, hops: [], column: col, root: false });
  }

  followForeignKeys(catalog, paths);
  for (const r of catalog.relations) {
    if (paths.has(r.oid) || !r.userColumns[0]) continue;
    paths.set(r.oid, { relation: r, hops: [], column: r.userColumns[0], root: false, user: true });
  }
  followForeignKeys(catalog, paths);
  return paths;
}

/** Child tables: follow single-column foreign keys, breadth first, up to three hops, to a table with an owner. */
function followForeignKeys(catalog: Catalog, paths: Map<number, TenantPath>): void {
  for (const r of catalog.relations) {
    if (paths.has(r.oid) || r.kind !== "table") continue;
    const queue: { rel: Relation; hops: Hop[] }[] = [{ rel: r, hops: [] }];
    const seen = new Set([r.oid]);
    while (queue.length > 0) {
      const { rel, hops } = queue.shift()!;
      if (hops.length >= 3) continue;
      let found: TenantPath | undefined;
      for (const fk of catalog.foreignKeys.filter((f) => f.table === rel.oid)) {
        const to = catalog.byOid.get(fk.refTable);
        if (!to || seen.has(to.oid)) continue;
        seen.add(to.oid);
        const next = [...hops, { from: rel, column: fk.column, to, refColumn: fk.refColumn }];
        const target = paths.get(to.oid);
        if (target && target.hops.length === 0) {
          found = { relation: r, hops: next, column: target.column, root: false, user: target.user };
          break;
        }
        queue.push({ rel: to, hops: next });
      }
      if (found) {
        paths.set(r.oid, found);
        break;
      }
    }
  }
}

/** SQL that lists each row's key and tenant, run as the superuser so the joins see everything. */
export function ownershipQuery(path: TenantPath): string | undefined {
  const r = path.relation;
  if (r.kind !== "table" || r.primaryKey.length === 0) return undefined;
  const key = keyExpr("t0", r);
  let from = `${quote(r)} t0`;
  path.hops.forEach((h, i) => {
    from += ` join ${quote(h.to)} t${i + 1} on t${i + 1}.${ident(h.refColumn)} = t${i}.${ident(h.column)}`;
  });
  return `select ${key} as k, t${path.hops.length}.${ident(path.column)}::text as tenant from ${from}`;
}

/** "payments.lease_id → leases.org_id", for reports. */
export function describePath(path: TenantPath): string {
  if (path.root) return `${path.relation.name}.${path.column} (the tenant table)`;
  if (path.hops.length === 0) return `${path.relation.name}.${path.column}`;
  const parts = path.hops.map((h) => `${h.from.name}.${h.column}`);
  const last = path.hops[path.hops.length - 1]!;
  return `${parts.join(" → ")} → ${last.to.name}.${path.column}`;
}

export function keyExpr(alias: string, r: Relation): string {
  return r.primaryKey.map((c) => `${alias}.${ident(c)}::text`).join(` || '|' || `);
}

export function quote(r: { schema: string; name: string }): string {
  return `${ident(r.schema)}.${ident(r.name)}`;
}

export function ident(name: string): string {
  return /^[a-z_][a-z0-9_]*$/.test(name) ? name : `"${name.replace(/"/g, '""')}"`;
}

export { qualified };
