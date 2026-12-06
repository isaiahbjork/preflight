import type { PGlite } from "@electric-sql/pglite";

export interface Relation {
  oid: number;
  schema: string;
  name: string;
  kind: "table" | "view";
  /** A materialized view: a stored snapshot, which security_invoker can't apply to. */
  materialized?: boolean;
  rls: boolean;
  /** View option security_invoker=true. */
  securityInvoker: boolean;
  columns: string[];
  primaryKey: string[];
  /** Privileges the API roles hold on it. */
  anon: Privileges;
  authenticated: Privileges;
  /** For views: the tables it reads. */
  reads: number[];
  /** For views: the query, as Postgres prints it back. */
  definition: string | null;
  /** Foreign keys to auth.users, by column: a row's owner. */
  userColumns: string[];
}

export interface Privileges {
  select: boolean;
  insert: boolean;
  update: boolean;
  delete: boolean;
}

export interface ForeignKey {
  table: number;
  column: string;
  refTable: number;
  refColumn: string;
}

export interface Policy {
  table: number;
  name: string;
  permissive: boolean;
  roles: string[];
  cmd: "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "ALL";
  qual: string | null;
  withCheck: string | null;
}

export interface Func {
  oid: number;
  schema: string;
  name: string;
  args: string;
  language: string;
  securityDefiner: boolean;
  /** search_path pinned with `set search_path = ...`. */
  fixedSearchPath: boolean;
  returnsTrigger: boolean;
  body: string;
  anonExecute: boolean;
  authenticatedExecute: boolean;
}

export interface Bucket {
  id: string;
  name: string;
  public: boolean;
}

export interface Catalog {
  relations: Relation[];
  foreignKeys: ForeignKey[];
  policies: Policy[];
  functions: Func[];
  buckets: Bucket[];
  byOid: Map<number, Relation>;
}

const SYSTEM_SCHEMAS = ["pg_catalog", "information_schema", "pg_toast", "extensions", "storage"];

/** Reads what the rules need from pg_catalog, for the exposed schemas (functions from every user schema). */
export async function readCatalog(db: PGlite, schemas: string[]): Promise<Catalog> {
  const rels = await db.query<{
    oid: number;
    schema: string;
    name: string;
    relkind: string;
    rls: boolean;
    reloptions: string[] | null;
    columns: string[];
    pk: string[] | null;
    reads: number[] | null;
    definition: string | null;
    user_columns: string[] | null;
  }>(
    `select c.oid::int as oid, n.nspname as schema, c.relname as name, c.relkind as relkind,
            c.relrowsecurity as rls, c.reloptions,
            array(select a.attname::text from pg_attribute a
                   where a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped order by a.attnum) as columns,
            array(select a.attname::text from pg_index i
                   join pg_attribute a on a.attrelid = i.indrelid and a.attnum = any(i.indkey)
                   where i.indrelid = c.oid and i.indisprimary order by a.attnum) as pk,
            array(select distinct d.refobjid::int from pg_rewrite r
                   join pg_depend d on d.objid = r.oid and d.classid = 'pg_rewrite'::regclass
                   join pg_class t on t.oid = d.refobjid
                   where r.ev_class = c.oid and t.oid <> c.oid and t.relkind in ('r', 'p')) as reads,
            case when c.relkind in ('v', 'm') then pg_get_viewdef(c.oid) end as definition,
            array(select a.attname::text from pg_constraint k
                   join pg_attribute a on a.attrelid = k.conrelid and a.attnum = k.conkey[1]
                   where k.conrelid = c.oid and k.contype = 'f' and array_length(k.conkey, 1) = 1
                     and k.confrelid = to_regclass('auth.users')) as user_columns
       from pg_class c join pg_namespace n on n.oid = c.relnamespace
      where n.nspname = any($1::text[]) and c.relkind in ('r', 'p', 'v', 'm')
      order by n.nspname, c.relname`,
    [schemas],
  );

  const relations: Relation[] = [];
  for (const r of rels.rows) {
    const privs = await db.query<Record<string, boolean>>(
      `select ${["anon", "authenticated"]
        .flatMap((role) =>
          ["select", "insert", "update", "delete"].map(
            (p) => `has_table_privilege('${role}', $1::oid, '${p}') as "${role}_${p}"`,
          ),
        )
        .join(", ")}`,
      [r.oid],
    );
    const p = privs.rows[0] ?? {};
    const pick = (role: string): Privileges => ({
      select: Boolean(p[`${role}_select`]),
      insert: Boolean(p[`${role}_insert`]),
      update: Boolean(p[`${role}_update`]),
      delete: Boolean(p[`${role}_delete`]),
    });
    relations.push({
      oid: r.oid,
      schema: r.schema,
      name: r.name,
      kind: r.relkind === "v" || r.relkind === "m" ? "view" : "table",
      ...(r.relkind === "m" ? { materialized: true } : {}),
      rls: r.rls,
      securityInvoker: (r.reloptions ?? []).some((o) => /^security_invoker=(true|on|1)$/i.test(o)),
      columns: r.columns,
      primaryKey: r.pk ?? [],
      anon: pick("anon"),
      authenticated: pick("authenticated"),
      reads: r.reads ?? [],
      definition: r.definition,
      userColumns: r.user_columns ?? [],
    });
  }
  const byOid = new Map(relations.map((r) => [r.oid, r]));

  const fks = await db.query<ForeignKey>(
    `select c.conrelid::int as "table", a.attname::text as "column",
            c.confrelid::int as "refTable", ra.attname::text as "refColumn"
       from pg_constraint c
       join pg_attribute a on a.attrelid = c.conrelid and a.attnum = c.conkey[1]
       join pg_attribute ra on ra.attrelid = c.confrelid and ra.attnum = c.confkey[1]
      where c.contype = 'f' and array_length(c.conkey, 1) = 1`,
  );

  const policies = await db.query<{
    table: number;
    name: string;
    permissive: string;
    roles: string[];
    cmd: Policy["cmd"];
    qual: string | null;
    with_check: string | null;
  }>(
    `select (quote_ident(schemaname) || '.' || quote_ident(tablename))::regclass::oid::int as "table",
            policyname::text as name, permissive, roles::text[] as roles, cmd, qual, with_check
       from pg_policies where schemaname = any($1::text[])`,
    [schemas],
  );

  const funcs = await db.query<{
    oid: number;
    schema: string;
    name: string;
    args: string;
    language: string;
    secdef: boolean;
    config: string[] | null;
    trigger: boolean;
    body: string;
    anon: boolean;
    authenticated: boolean;
  }>(
    `select p.oid::int as oid, n.nspname as schema, p.proname as name,
            pg_get_function_identity_arguments(p.oid) as args, l.lanname as language,
            p.prosecdef as secdef, p.proconfig as config, p.prorettype = 'trigger'::regtype as trigger,
            coalesce(p.prosrc, '') as body,
            has_function_privilege('anon', p.oid, 'execute') as anon,
            has_function_privilege('authenticated', p.oid, 'execute') as authenticated
       from pg_proc p
       join pg_namespace n on n.oid = p.pronamespace
       join pg_language l on l.oid = p.prolang
      where p.prokind = 'f' and n.nspname <> all($1::text[]) and n.nspname not like 'pg\\_%'
        and not exists (select 1 from pg_depend d where d.objid = p.oid and d.deptype = 'e')`,
    [SYSTEM_SCHEMAS],
  );

  let buckets: Bucket[] = [];
  const hasBuckets = await db.query(`select to_regclass('storage.buckets') is not null as ok`);
  if ((hasBuckets.rows[0] as { ok: boolean } | undefined)?.ok) {
    buckets = (
      await db.query<Bucket>(
        `select id, name, coalesce(public, false) as public from storage.buckets order by id`,
      )
    ).rows;
  }

  return {
    relations,
    byOid,
    foreignKeys: fks.rows,
    policies: policies.rows.map((p) => ({
      table: p.table,
      name: p.name,
      permissive: p.permissive === "PERMISSIVE",
      roles: p.roles,
      cmd: p.cmd,
      qual: p.qual,
      withCheck: p.with_check,
    })),
    functions: funcs.rows.map((f) => ({
      oid: f.oid,
      schema: f.schema,
      name: f.name,
      args: f.args,
      language: f.language,
      securityDefiner: f.secdef,
      fixedSearchPath: (f.config ?? []).some((c) => c.startsWith("search_path=")),
      returnsTrigger: f.trigger,
      body: f.body,
      anonExecute: f.anon,
      authenticatedExecute: f.authenticated,
    })),
    buckets,
  };
}

export function qualified(r: { schema: string; name: string }): string {
  return `${r.schema}.${r.name}`;
}
