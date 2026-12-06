import { finding, type Finding } from "../findings.ts";
import { qualified, type Catalog, type Policy, type Relation } from "./catalog.ts";
import {
  dropPolicy,
  funcSignature,
  replacePolicy,
  soundPolicies,
  tenantPolicy,
  type Membership,
} from "./fixes.ts";
import type { IdentityAnalyzer } from "./identity.ts";
import type { SqlFile } from "./load.ts";
import { locate } from "./locate.ts";
import { quote, type TenantPath } from "./tenancy.ts";

export interface LintContext {
  catalog: Catalog;
  identity: IdentityAnalyzer;
  paths: Map<number, TenantPath>;
  membership: Membership | undefined;
  files: SqlFile[];
  /** Schemas the Data API exposes. */
  schemas: string[];
}

/** A static finding plus what it covers, so probe results on the same relation can be attached to it. */
export interface LintFinding {
  finding: Finding;
  relation?: Relation;
  /** Which probe observations this finding explains. */
  covers: Access[];
}

/** What a probe observation shows a caller could do: "move" is an update that puts a row in another tenant. */
export type Access = "read" | "write" | "delete" | "insert" | "move" | "anon";

const EVERYTHING: Access[] = ["read", "write", "delete", "insert", "move", "anon"];

const API_ROLES = new Set(["public", "anon", "authenticated"]);

/** Every catalog rule. None of these need test users: they read the schema the migrations built. */
export function lint(ctx: LintContext): LintFinding[] {
  return [...tables(ctx), ...policies(ctx), ...views(ctx), ...functions(ctx), ...buckets(ctx)];
}

function tables(ctx: LintContext): LintFinding[] {
  const out: LintFinding[] = [];
  for (const r of ctx.catalog.relations) {
    if (r.kind !== "table" || r.rls) continue;
    const roles = grantsSummary(r);
    if (!roles) continue; // No API role can reach it.
    const path = ctx.paths.get(r.oid);
    const existing = ctx.catalog.policies.filter((p) => p.table === r.oid);
    const fix = [`alter table ${quote(r)} enable row level security;`];
    if (existing.length > 0) {
      fix.push(
        `-- Its ${existing.length} existing ${existing.length === 1 ? "policy applies" : "policies apply"} again once RLS is on: ${existing.map((p) => `"${p.name}"`).join(", ")}.`,
      );
    } else if (path) {
      fix.push(
        "",
        tenantPolicy(path, ctx.membership, "ALL"),
        "-- Narrow insert, update and delete to the roles that may change data.",
      );
    }
    out.push({
      relation: r,
      covers: EVERYTHING,
      finding: finding({
        rule: "db/rls-disabled",
        title: `${qualified(r)} has row-level security turned off, and ${roles}`,
        target: qualified(r),
        detail: path
          ? `Rows belong to a ${path.user ? "user" : "tenant"} through ${describeOwner(path)}, but nothing filters them by ${path.user ? "user" : "tenant"}.`
          : "Every row is visible to every API role that has a grant on it.",
        evidence: [
          {
            label: "Catalog",
            sent: `select relrowsecurity from pg_class where oid = '${quote(r)}'::regclass;`,
            received: "false",
          },
        ],
        repro: `select relname, relrowsecurity from pg_class where oid = '${quote(r)}'::regclass;`,
        fix: fix.join("\n"),
        location: locate(ctx.files, "rls-off", r.name) ?? locate(ctx.files, "table", r.name),
      }),
    });
  }
  return out;
}

function policies(ctx: LintContext): LintFinding[] {
  const out: LintFinding[] = [];
  for (const p of ctx.catalog.policies) {
    const table = ctx.catalog.byOid.get(p.table);
    if (!table || !table.rls || !p.permissive) continue; // Restrictive policies only narrow access.
    if (!p.roles.some((role) => API_ROLES.has(role))) continue;
    const path = ctx.paths.get(table.oid);
    if (!path) continue; // Not tenant or user data (a lookup table, say); `true` can be right there.

    // USING and WITH CHECK are judged separately: an update policy that checks the tenant in USING but
    // only sign-in in WITH CHECK lets a user move their own row into another tenant.
    const clauses = (
      [
        ["using", p.qual],
        ["with check", p.withCheck],
      ] as const
    ).filter((c): c is ["using" | "with check", string] => c[1] !== null);
    const exprs = clauses.map(([, e]) => e);
    const allowsAll = exprs.some((e) => isTrue(e));
    const judged = clauses.map(([clause, e]) => ({ clause, e, use: ctx.identity.expression(e) }));
    const blind = judged.filter((j) => j.use === "none");
    const presence = judged.filter((j) => j.use === "presence");
    const shown = (list: typeof judged) =>
      list.length === judged.length
        ? `Its condition, \`${exprs.join(" / ")}\`,`
        : `Its ${list.map((j) => j.clause).join(" and ")} condition, \`${list.map((j) => j.e).join(" / ")}\`,`;
    const owner = path.user ? "user" : "tenant";
    const label = policyLabel(p, table);
    const where = `${p.cmd === "ALL" ? "all commands" : p.cmd.toLowerCase()} on ${qualified(table)}, for ${p.roles.join(", ")}`;
    const base = {
      target: label,
      evidence: [{ label: "Policy", sent: policySql(p, table) }],
      repro: `select policyname, roles, cmd, qual, with_check from pg_policies\n where schemaname = '${table.schema}' and tablename = '${table.name}' and policyname = '${p.name.replace(/'/g, "''")}';`,
      fix:
        replacePolicy(
          [dropPolicy(p, table)],
          soundPolicies(ctx.catalog, ctx.identity, table, p.cmd, [p.name]),
          path,
          ctx.membership,
          p.cmd,
        ) +
        (allowsAll && p.roles.some((r) => r === "public" || r === "anon")
          ? "\n-- If signed-out visitors need a few columns (a public listing), serve those from a view or\n-- function that selects only them."
          : ""),
      location: locate(ctx.files, "policy", p.name, table.name),
    };
    const covers = coversFor(p, allowsAll ? judged : [...blind, ...presence]);

    if (allowsAll) {
      out.push({
        relation: table,
        covers: p.roles.some((r) => r === "public" || r === "anon") ? [...covers, "anon"] : covers,
        finding: finding({
          ...base,
          rule: "db/policy-allows-all",
          title: `Policy "${p.name}" allows every row (${where})`,
          detail: `Its condition is \`true\`, so it passes rows of every tenant. Permissive policies are OR'ed together, so this one opens the table whatever the others say.`,
        }),
      });
    } else if (exprs.some((e) => /user_metadata/i.test(e))) {
      out.push({
        relation: table,
        covers: coversFor(p, judged),
        finding: finding({
          ...base,
          rule: "db/policy-user-metadata",
          title: `Policy "${p.name}" reads user_metadata, which users can change themselves (${where})`,
          detail: `${shown(judged.filter((j) => /user_metadata/i.test(j.e)))} reads the JWT's user_metadata. Users write that through supabase.auth.updateUser, so they can name any ${owner} or role they like. Keep tenant and role in app_metadata (only the service role can set it) or in a membership table.`,
        }),
      });
    } else if (blind.length > 0) {
      out.push({
        relation: table,
        covers,
        finding: finding({
          ...base,
          rule: "db/policy-no-identity",
          title: `Policy "${p.name}" never checks who is asking (${where})`,
          detail: `${shown(blind)} doesn't use auth.uid() or the JWT, directly or through a function it calls, so it passes the same rows for every ${path.user ? "user" : "user of every tenant"}.`,
        }),
      });
    } else if (presence.length > 0) {
      out.push({
        relation: table,
        covers,
        finding: finding({
          ...base,
          rule: "db/policy-no-tenant",
          title: path.user
            ? `Policy "${p.name}" checks that someone is signed in, not that the row is theirs (${where})`
            : `Policy "${p.name}" checks that someone is signed in, not which tenant they're in (${where})`,
          detail: `${shown(presence)} passes any signed-in user. Rows here belong to a ${owner} through ${describeOwner(path)}.`,
        }),
      });
    }
  }
  return out;
}

function views(ctx: LintContext): LintFinding[] {
  const out: LintFinding[] = [];
  for (const v of ctx.catalog.relations) {
    if (v.kind !== "view" || v.securityInvoker || !ctx.schemas.includes(v.schema)) continue;
    if (!v.anon.select && !v.authenticated.select) continue;
    const protectedTables = v.reads
      .map((oid) => ctx.catalog.byOid.get(oid))
      .filter((t): t is Relation => !!t?.rls);
    if (protectedTables.length === 0) continue; // Tables without RLS are reported on their own.
    if (v.definition && ctx.identity.expression(v.definition) === "checks") continue; // It filters by caller itself.
    out.push({
      relation: v,
      covers: ["read", "anon"],
      finding: finding({
        rule: "db/view-bypasses-rls",
        title: `${v.materialized ? "Materialized view" : "View"} ${qualified(v)} reads ${protectedTables.map((t) => t.name).join(", ")} with its owner's rights`,
        target: qualified(v),
        detail: v.materialized
          ? `A materialized view stores the rows its owner could read from ${protectedTables.map(qualified).join(", ")}; row-level security never applies to it. Every API role with select on it sees every tenant's rows.`
          : `The view has no security_invoker option, so it runs as its owner, who isn't subject to the row-level security on ${protectedTables
              .map(qualified)
              .join(", ")}. Every API role with select on the view sees every tenant's rows through it.`,
        evidence: [
          {
            label: "View options",
            sent: `select reloptions from pg_class where oid = '${quote(v)}'::regclass;`,
            received: "null (no security_invoker)",
          },
        ],
        repro: `select reloptions from pg_class where oid = '${quote(v)}'::regclass;`,
        fix: v.materialized
          ? `revoke select on ${quote(v)} from anon, authenticated;\n-- A materialized view can't apply the caller's row-level security. Serve it through a security\n-- invoker view or function that filters by the caller's tenant, or keep it out of the exposed schemas.`
          : `alter view ${quote(v)} set (security_invoker = true);`,
        location: locate(ctx.files, "view", v.name),
      }),
    });
  }
  return out;
}

function functions(ctx: LintContext): LintFinding[] {
  const out: LintFinding[] = [];
  for (const f of ctx.catalog.functions) {
    if (!f.securityDefiner || f.schema === "auth") continue;
    const sig = funcSignature(f);
    const location = locate(ctx.files, "function", f.name);
    if (!f.fixedSearchPath) {
      out.push({
        covers: [],
        finding: finding({
          rule: "db/definer-search-path",
          title: `Security definer function ${f.schema}.${f.name}(${f.args}) has no fixed search_path`,
          target: `${f.schema}.${f.name}(${f.args})`,
          detail: `It runs with its owner's rights but looks up unqualified names through the caller's search_path.${
            f.anonExecute || f.authenticatedExecute ? " API roles can execute it." : ""
          }`,
          evidence: [
            {
              label: "Function config",
              sent: `select proconfig from pg_proc where oid = '${sig}'::regprocedure;`,
              received: "null (no search_path)",
            },
          ],
          repro: `select proconfig from pg_proc where oid = '${sig}'::regprocedure;`,
          fix: `alter function ${sig} set search_path = '';\n-- Then schema-qualify every table and function it uses (public.leases, auth.uid()).`,
          location,
        }),
      });
    }
    const callable = ctx.schemas.includes(f.schema) && (f.anonExecute || f.authenticatedExecute);
    if (callable && !f.returnsTrigger && ctx.identity.func(f) !== "checks") {
      const who = [f.anonExecute && "anon", f.authenticatedExecute && "authenticated"]
        .filter(Boolean)
        .join(" and ");
      out.push({
        covers: [],
        finding: finding({
          rule: "db/definer-no-identity",
          title: `${f.schema}.${f.name}(${f.args}) bypasses row-level security and never checks the caller`,
          target: `${f.schema}.${f.name}(${f.args})`,
          detail: `It is security definer, ${who} can call it through the Data API (POST /rest/v1/rpc/${f.name}), and nothing in its body, or in the functions it calls, compares auth.uid() or the JWT with the rows it touches.`,
          evidence: [{ label: "Function body", sent: f.body.trim().slice(0, 600) }],
          repro: `select prosecdef, has_function_privilege('authenticated', '${sig}'::regprocedure, 'execute')\n  from pg_proc where oid = '${sig}'::regprocedure;`,
          fix: [
            `-- Either let row-level security apply to the caller:`,
            `alter function ${sig} security invoker;`,
            `-- or keep definer rights, check membership first, and take it away from roles that shouldn't call it:`,
            `-- revoke execute on function ${sig} from anon, public;`,
          ].join("\n"),
          location,
        }),
      });
    }
  }
  return out;
}

function buckets(ctx: LintContext): LintFinding[] {
  return ctx.catalog.buckets
    .filter((b) => b.public)
    .map((b) => ({
      covers: [],
      finding: finding({
        rule: "db/public-bucket",
        title: `Storage bucket "${b.id}" is public`,
        target: `storage bucket ${b.id}`,
        detail:
          "Files in a public bucket are served from /storage/v1/object/public/ to anyone who has the URL, without a token, and storage.objects policies don't apply to those downloads.",
        evidence: [
          {
            label: "Bucket",
            sent: `select id, public from storage.buckets where id = '${b.id}';`,
            received: "public = true",
          },
        ],
        repro: `select id, public from storage.buckets where id = '${b.id}';`,
        fix: `update storage.buckets set public = false where id = '${b.id}';\n-- Then serve files with signed URLs, and add storage.objects policies that check the tenant folder.`,
        location: locate(ctx.files, "bucket", b.id),
      }),
    }));
}

export function policyLabel(p: Policy, table: Relation): string {
  return `${qualified(table)} policy "${p.name}"`;
}

function policySql(p: Policy, table: Relation): string {
  const lines = [
    `create policy "${p.name}" on ${quote(table)}`,
    `  for ${p.cmd.toLowerCase()} to ${p.roles.join(", ")}`,
  ];
  if (p.qual) lines.push(`  using ${wrap(p.qual)}`);
  if (p.withCheck) lines.push(`  with check ${wrap(p.withCheck)}`);
  return lines.join("\n") + ";";
}

function wrap(expr: string): string {
  return expr.startsWith("(") && expr.endsWith(")") ? expr : `(${expr})`;
}

/**
 * The observations a weak clause explains. USING filters existing rows (read, update, delete); WITH CHECK
 * judges new ones (insert, and an update's result). Without a WITH CHECK, Postgres uses USING for both.
 */
function coversFor(p: Policy, weak: { clause: "using" | "with check" }[]): Access[] {
  const out = new Set<Access>();
  const usingWeak = weak.some((w) => w.clause === "using");
  const checkWeak = weak.some((w) => w.clause === "with check") || (usingWeak && p.withCheck === null);
  const all = p.cmd === "ALL";
  if (usingWeak) {
    if (all || p.cmd === "SELECT") out.add("read");
    if (all || p.cmd === "UPDATE") out.add("write");
    if (all || p.cmd === "DELETE") out.add("delete");
  }
  if (checkWeak) {
    if (all || p.cmd === "INSERT") out.add("insert");
    if (all || p.cmd === "UPDATE") out.add("move");
  }
  return [...out];
}

function isTrue(expr: string): boolean {
  return expr.replace(/[()\s]/g, "").toLowerCase() === "true";
}

function grantsSummary(r: Relation): string | undefined {
  const describe = (p: Relation["anon"]) => {
    const privs = (["select", "insert", "update", "delete"] as const).filter((k) => p[k]);
    if (privs.length === 4) return "can read and write it";
    return privs.length > 0 ? `can ${privs.join(", ")}` : undefined;
  };
  const anon = describe(r.anon);
  const auth = describe(r.authenticated);
  if (anon && anon === auth) return `anon and authenticated ${anon}`;
  return [anon && `anon ${anon}`, auth && `authenticated ${auth}`].filter(Boolean).join("; ") || undefined;
}

export function describeOwner(path: TenantPath): string {
  if (path.root) return `its own ${path.column} (it is the tenant table)`;
  if (path.hops.length === 0) return path.column;
  return (
    path.hops.map((h) => `${h.from.name}.${h.column}`).join(" → ") +
    ` → ${path.hops[path.hops.length - 1]!.to.name}.${path.column}`
  );
}
