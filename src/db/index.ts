import type { DbConfig } from "../config.ts";
import { finding, type CoverageItem, type Evidence, type Finding, type ProbeResult } from "../findings.ts";
import { qualified, readCatalog, type Catalog, type Relation } from "./catalog.ts";
import { dropPolicy, findMembership, replacePolicy, soundPolicies } from "./fixes.ts";
import { IdentityAnalyzer } from "./identity.ts";
import { describeOwner, lint, type LintFinding } from "./lint.ts";
import { loadDatabase } from "./load.ts";
import { locate } from "./locate.ts";
import { culprits, probeRelations, type Observation, type RelationProbe } from "./probe.ts";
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
      const me = leak.observations[0]?.as;
      const found =
        config.users && me !== undefined
          ? await culprits(
              db,
              leak.probe.path,
              leak.kind,
              me === "anon" ? undefined : config.users[me],
              me === "anon" ? undefined : config.users[me === "a" ? "b" : "a"].tenant,
              names,
            )
          : [];
      extra.push(probeFinding(leak, found, { files, membership, catalog, identity }));
    }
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
        functions: catalog.functions.length,
        "tables queried as users": probes.length,
      },
    };
  } finally {
    await db.close();
  }
}

type Kind = LintFinding["covers"][number];

const KIND_OF: Record<Observation["kind"], Kind> = {
  "cross-tenant-read": "read",
  "cross-tenant-write": "write",
  "cross-tenant-delete": "delete",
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
      if (owner) owner.finding.evidence.push(evidenceOf(obs, r));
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
  const rule = (
    {
      read: "db/cross-tenant-read",
      write: "db/cross-tenant-write",
      delete: "db/cross-tenant-write",
      anon: "db/anon-read",
    } as const
  )[kind];
  const first = observations[0]!;
  const cmd = ({ read: "SELECT", write: "UPDATE", delete: "DELETE", anon: "SELECT" } as const)[kind];
  const verb = ({ read: "read", write: "update", delete: "delete", anon: "read" } as const)[kind];
  const title =
    kind === "anon"
      ? `Signed-out callers can read ${first.rows} rows of ${qualified(r)}`
      : `A user in one tenant can ${verb} the other tenant's rows in ${qualified(r)}`;
  const suspects = suspectPolicies(ctx.catalog, r, kind).map(
    (p) => `"${p.name}": ${p.qual ?? p.withCheck ?? "(no condition)"}`,
  );
  const culpritPolicies = suspectPolicies(ctx.catalog, r, kind).filter((p) => culpritNames.includes(p.name));
  const blame =
    culpritPolicies.length > 0
      ? ` Dropping ${culpritPolicies.map((p) => `"${p.name}"`).join(" or ")} on its own (inside a rolled-back transaction) closes the leak.`
      : "";
  return finding({
    rule,
    title,
    target: kind === "delete" ? `${qualified(r)} (delete)` : qualified(r),
    detail:
      kind === "anon"
        ? "Queried as the anon role, which anyone holding the project's public API key can use."
        : `No catalog rule explains this: a policy names the caller, but doesn't tie the row's tenant (${describeOwner(probe.path)}) to the caller's.${blame || " Look for a membership subquery that isn't correlated with the row."}`,
    evidence: [
      ...observations.map((o) => evidenceOf(o, r)),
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
        : `alter view ${qualified(r)} set (security_invoker = true);`,
    location:
      (culpritPolicies[0] && locate(ctx.files, "policy", culpritPolicies[0].name, r.name)) ??
      locate(ctx.files, r.kind === "view" ? "view" : "table", r.name),
  });
}

function evidenceOf(obs: Observation, r: Relation): Evidence {
  const who = obs.as === "anon" ? "As anon" : `As user ${obs.as.toUpperCase()}`;
  const what =
    obs.kind === "anon-read"
      ? `read ${obs.rows} rows`
      : `${obs.kind === "cross-tenant-read" ? "read" : obs.kind === "cross-tenant-write" ? "updated" : "deleted"} ${obs.rows} of the other tenant's ${obs.of ?? "?"} rows`;
  return {
    label: `${who}, ${qualified(r)}: ${what}${obs.kind === "anon-read" || obs.kind === "cross-tenant-read" ? "" : " (rolled back)"}`,
    sent: obs.sql,
  };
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
      const checks = [r.kind === "view" ? "security_invoker" : "row-level security", "policies"];
      if (probe)
        checks.push(
          r.kind === "view"
            ? "read as users A, B and anon"
            : "read, update, delete as users A, B; read as anon",
        );
      return {
        target: qualified(r),
        checks,
        ...(path ? {} : { skipped: "no tenant column or foreign-key path to one, so not queried as users" }),
        ...(probe?.skipped ? { skipped: probe.skipped } : {}),
      };
    });
}
