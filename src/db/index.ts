import { ConfigError, type DbConfig } from "../config.ts";
import { finding, type CoverageItem, type Evidence, type Finding, type ProbeResult } from "../findings.ts";
import { qualified, readCatalog, type Catalog, type Relation } from "./catalog.ts";
import { dropPolicy, findMembership, replacePolicy, soundPolicies } from "./fixes.ts";
import { IdentityAnalyzer } from "./identity.ts";
import { describeOwner, lint, type Access, type LintFinding } from "./lint.ts";
import { loadDatabase } from "./load.ts";
import { locate } from "./locate.ts";
import {
  culprits,
  probeRelations,
  type DbUser,
  type Observation,
  type ObservationKind,
  type RelationProbe,
} from "./probe.ts";
import { tenantPaths } from "./tenancy.ts";

/** What isn't checked, stated in every database report. */
export const DB_NOT_COVERED = [
  "Storage object policies are listed but not exercised over HTTP; only bucket visibility is checked.",
  "Edge functions, auth hooks and anything outside SQL are not checked.",
  "auth.uid() and auth.jwt() come from a stand-in that reads request.jwt.claims, as PostgREST sets it; custom JWT claims work only if the seed's users carry them.",
];

/**
 * `preflight db`: rebuilds the database from its migrations in PGlite, runs the catalog rules, then (when
 * two seeded users are configured) queries every tenant table as each of them and as anon.
 */
export async function runDb(config: DbConfig, baseDir: string): Promise<ProbeResult> {
  const { db, files, notes } = await loadDatabase({
    migrations: config.migrations,
    seed: config.seed,
    baseDir,
  });
  try {
    const catalog = await readCatalog(db, config.schemas);
    const identity = new IdentityAnalyzer(catalog.functions);
    const paths = tenantPaths(catalog, config.tenant_columns);
    const membership = findMembership(catalog, config.tenant_columns, config.schemas);
    const lints = lint({ catalog, identity, paths, membership, files, schemas: config.schemas });

    let probes: RelationProbe[] = [];
    if (config.users) {
      await checkUsers(db, config.users, membership);
      const exposed = [...paths.values()].filter(
        (p) =>
          config.schemas.includes(p.relation.schema) &&
          (p.relation.anon.select || p.relation.authenticated.select),
      );
      probes = await probeRelations(db, exposed, config.users);
    } else {
      notes.push("No test users in db.users, so tables were not queried as users: catalog checks only.");
    }

    const extra: Finding[] = [];
    for (const leak of attach(lints, probes)) {
      const names = suspectPolicies(catalog, leak.probe.path.relation, leak.kind).map((p) => p.name);
      const first = leak.observations[0]!;
      const found = config.users
        ? await culprits(
            db,
            leak.probe.path,
            first,
            first.as === "anon" ? undefined : config.users[first.as],
            names,
          )
        : [];
      extra.push(probeFinding(leak, found, { files, membership, catalog, identity }));
    }
    downgradeContained(lints, probes);
    const findings = [...lints.map((l) => l.finding), ...extra];
    const coverage = coverageOf(catalog.relations, config.schemas, paths, probes);
    return {
      kind: "db",
      findings,
      coverage,
      notes: [
        ...notes,
        ...(membership ? [`Tenant membership read from ${qualified(membership.relation)}.`] : []),
      ],
      stats: {
        migrations: files.length,
        tables: catalog.relations.filter((r) => r.kind === "table" && config.schemas.includes(r.schema))
          .length,
        views: catalog.relations.filter((r) => r.kind === "view" && config.schemas.includes(r.schema)).length,
        policies: catalog.policies.length,
        // Not the auth.uid() and storage stand-ins preflight adds itself.
        functions: catalog.functions.filter((f) => f.schema !== "auth" && f.schema !== "storage").length,
        "tables queried as users": probes.length,
      },
    };
  } finally {
    await db.close();
  }
}

type Kind = Access;

const KIND_OF: Record<ObservationKind, Kind> = {
  "cross-tenant-read": "read",
  "cross-tenant-write": "write",
  "cross-tenant-delete": "delete",
  "cross-tenant-insert": "insert",
  "cross-tenant-move": "move",
  "anon-read": "anon",
};

interface Leak {
  kind: Kind;
  observations: Observation[];
  probe: RelationProbe;
}

/**
 * Probe results either prove a static finding on the same relation (and become its evidence), or, when
 * no rule explains them, are returned as leaks: the ones a policy's text didn't reveal.
 */
function attach(lints: LintFinding[], probes: RelationProbe[]): Leak[] {
  const leaks: Leak[] = [];
  for (const probe of probes) {
    const r = probe.path.relation;
    const unexplained = new Map<Kind, Observation[]>();
    for (const obs of probe.observations) {
      const kind = KIND_OF[obs.kind];
      const owner = lints.find((l) => l.relation?.oid === r.oid && l.covers.includes(kind));
      if (owner) owner.finding.evidence.push(evidenceOf(obs, r, probe.path.user));
      else unexplained.set(kind, [...(unexplained.get(kind) ?? []), obs]);
    }
    for (const [kind, observations] of unexplained) leaks.push({ kind, observations, probe });
  }
  return leaks;
}

const COMMANDS: Record<Kind, readonly string[]> = {
  read: ["SELECT", "ALL"],
  write: ["UPDATE", "ALL"],
  delete: ["DELETE", "ALL"],
  insert: ["INSERT", "ALL"],
  move: ["UPDATE", "ALL"],
  anon: ["SELECT", "ALL"],
};

function suspectPolicies(catalog: Catalog, r: Relation, kind: Kind) {
  return catalog.policies.filter((p) => p.table === r.oid && p.permissive && COMMANDS[kind].includes(p.cmd));
}

interface ProbeContext {
  identity: IdentityAnalyzer;
  files: Parameters<typeof locate>[0];
  membership: ReturnType<typeof findMembership>;
  catalog: Catalog;
}

function probeFinding(
  { kind, observations, probe }: Leak,
  culpritNames: string[],
  ctx: ProbeContext,
): Finding {
  const r = probe.path.relation;
  const rule =
    kind === "read" ? "db/cross-tenant-read" : kind === "anon" ? "db/anon-read" : "db/cross-tenant-write";
  const first = observations[0]!;
  const cmd = (
    {
      read: "SELECT",
      write: "UPDATE",
      delete: "DELETE",
      insert: "INSERT",
      move: "UPDATE",
      anon: "SELECT",
    } as const
  )[kind];
  const user = probe.path.user;
  const other = user ? "another user's" : "the other tenant's";
  const title = {
    anon: `Signed-out callers can read ${first.rows} rows of ${qualified(r)}`,
    read: `A user ${user ? "" : "in one tenant "}can read ${other} rows in ${qualified(r)}`,
    write: `A user ${user ? "" : "in one tenant "}can update ${other} rows in ${qualified(r)}`,
    delete: `A user ${user ? "" : "in one tenant "}can delete ${other} rows in ${qualified(r)}`,
    insert: `A user can insert rows into ${user ? "another user's account" : "the other tenant"} in ${qualified(r)}`,
    move: `A user can move their own rows into ${user ? "another user's account" : "the other tenant"} in ${qualified(r)}`,
  }[kind];
  const suffix = {
    read: "",
    anon: "",
    write: "",
    delete: " (delete)",
    insert: " (insert)",
    move: " (update into another tenant)",
  }[kind];
  const suspects = suspectPolicies(ctx.catalog, r, kind).map(
    (p) =>
      `"${p.name}": ${kind === "insert" || kind === "move" ? (p.withCheck ?? p.qual) : (p.qual ?? p.withCheck ?? "(no condition)")}`,
  );
  const culpritPolicies = suspectPolicies(ctx.catalog, r, kind).filter((p) => culpritNames.includes(p.name));
  const blame =
    culpritPolicies.length > 0
      ? ` Dropping ${culpritPolicies.map((p) => `"${p.name}"`).join(" or ")} on its own (inside a rolled-back transaction) closes the leak.`
      : "";
  return finding({
    rule,
    title,
    target: `${qualified(r)}${suffix}`,
    detail:
      kind === "anon"
        ? "Queried as the anon role, which anyone holding the project's public API key can use."
        : `No catalog rule explains this: a policy names the caller, but doesn't tie the row's ${user ? "owner" : "tenant"} (${describeOwner(probe.path)}) to the caller's${kind === "insert" || kind === "move" ? " in its WITH CHECK" : ""}.${blame || " Look for a membership subquery that isn't correlated with the row."}`,
    evidence: [
      ...observations.map((o) => evidenceOf(o, r, user)),
      ...(suspects.length > 0
        ? [
            {
              label: "Permissive policies that apply (any one that passes lets the row through)",
              sent: suspects.join("\n"),
            },
          ]
        : []),
    ],
    repro: first.sql,
    fix:
      r.kind === "table"
        ? replacePolicy(
            culpritPolicies.map((p) => dropPolicy(p, r)),
            culpritPolicies.length > 0 ? soundPolicies(ctx.catalog, ctx.identity, r, cmd, culpritNames) : [],
            probe.path,
            ctx.membership,
            cmd,
          )
        : r.materialized
          ? `revoke select on ${qualified(r)} from anon, authenticated;`
          : `alter view ${qualified(r)} set (security_invoker = true);`,
    location:
      (culpritPolicies[0] && locate(ctx.files, "policy", culpritPolicies[0].name, r.name)) ??
      locate(ctx.files, r.kind === "view" ? "view" : "table", r.name),
  });
}

function evidenceOf(obs: Observation, r: Relation, user = false): Evidence {
  const who = obs.as === "anon" ? "As anon" : `As user ${obs.as.toUpperCase()}`;
  const other = user ? "the other user" : "the other tenant";
  const what = {
    "anon-read": `read ${obs.rows} rows`,
    "cross-tenant-read": `read ${obs.rows} of ${other}'s ${obs.of ?? "?"} rows`,
    "cross-tenant-write": `updated ${obs.rows} of ${other}'s ${obs.of ?? "?"} rows`,
    "cross-tenant-delete": `deleted ${obs.rows} of ${other}'s ${obs.of ?? "?"} rows`,
    "cross-tenant-insert": `inserted a row that belongs to ${other}`,
    "cross-tenant-move": `moved one of its own rows to ${other}`,
  }[obs.kind];
  const read = obs.kind === "anon-read" || obs.kind === "cross-tenant-read";
  return { label: `${who}, ${qualified(r)}: ${what}${read ? "" : " (rolled back)"}`, sent: obs.sql };
}

/**
 * The configured test users must exist after the seed, and belong to the tenants the config says. A typo
 * would otherwise drop one direction of the probe without a word.
 */
async function checkUsers(
  db: Parameters<typeof readCatalog>[0],
  users: { a: DbUser; b: DbUser },
  membership: ReturnType<typeof findMembership>,
): Promise<void> {
  for (const [label, u] of Object.entries(users)) {
    const found = await db.query(`select 1 from auth.users where id::text = $1`, [u.id]);
    if (found.rows.length === 0) {
      throw new ConfigError(`db.users.${label}.id ${u.id} is not in auth.users once the seed has run`);
    }
    if (u.tenant && membership) {
      const m = membership;
      const member = await db.query(
        `select 1 from ${quoteRel(m.relation)} where "${m.userColumn}"::text = $1 and "${m.tenantColumn}"::text = $2`,
        [u.id, u.tenant],
      );
      if (member.rows.length === 0) {
        throw new ConfigError(
          `db.users.${label}: user ${u.id} is not a member of tenant ${u.tenant} in ${qualified(m.relation)}`,
        );
      }
    }
  }
  if (users.a.tenant && users.a.tenant === users.b.tenant) {
    throw new ConfigError("db.users.a and db.users.b are in the same tenant; they must be in different ones");
  }
}

function quoteRel(r: Relation): string {
  return `"${r.schema}"."${r.name}"`;
}

function coverageOf(
  relations: Relation[],
  schemas: string[],
  paths: ReturnType<typeof tenantPaths>,
  probes: RelationProbe[],
): CoverageItem[] {
  const probed = new Map(probes.map((p) => [p.path.relation.oid, p]));
  return relations
    .filter((r) => schemas.includes(r.schema))
    .map((r) => {
      const path = paths.get(r.oid);
      const probe = probed.get(r.oid);
      // Policies are judged only on tables whose rows have an owner; elsewhere `using (true)` can be right.
      const checks = [r.kind === "view" ? "security_invoker" : "row-level security"];
      if (path) checks.push(path.user ? "policies (per-user rows)" : "policies");
      // Only what actually ran is listed; anything that couldn't run is named with its reason.
      if (probe) checks.push(...mergeDirections(probe.ran));
      const skipped = !path
        ? "no tenant or user column, or foreign-key path to one: policies not judged, not queried as users"
        : probe?.gaps.length
          ? [...new Set(probe.gaps)].join("; ")
          : undefined;
      return { target: qualified(r), checks, ...(skipped ? { skipped } : {}) };
    });
}

/** "read, update as user A" and "read, update as user B" read as one line: "read, update as users A, B". */
function mergeDirections(ran: string[]): string[] {
  const a = ran.find((x) => x.endsWith(" as user A"));
  const b = ran.find((x) => x.endsWith(" as user B"));
  if (a && b && a.slice(0, -1) === b.slice(0, -1)) {
    return ran.filter((x) => x !== a && x !== b).concat(`${a.slice(0, -" as user A".length)} as users A, B`);
  }
  return ran;
}

/**
 * A weak WITH CHECK is a real mistake in the policy, but sometimes something else already stops it: a
 * trigger that sets org_id from the session, or a SELECT policy that the new row must also pass. When
 * both users tried the write and every row stayed on their own side, the finding stays, marked low, with
 * that evidence, so the fix is still offered without crying wolf.
 */
function downgradeContained(lints: LintFinding[], probes: RelationProbe[]): void {
  for (const l of lints) {
    if (!l.relation || l.covers.length === 0) continue;
    if (!l.covers.every((c) => c === "insert" || c === "move")) continue;
    const probe = probes.find((p) => p.path.relation.oid === l.relation!.oid);
    if (!probe) continue;
    const tried = (verb: string) =>
      ["A", "B"].every((u) => probe.ran.some((x) => x.endsWith(`as user ${u}`) && x.includes(verb)));
    if (!l.covers.every(tried)) continue;
    if (probe.observations.some((o) => l.covers.includes(KIND_OF[o.kind]))) continue;
    l.finding.severity = "low";
    l.finding.evidence.push({
      label: `As users A and B: every row written toward the other ${probe.path.user ? "user" : "tenant"} stayed on the caller's own side (rolled back). Something besides this policy, such as a trigger or another policy the new row must pass, stops it today; the policy alone would not.`,
    });
  }
}
