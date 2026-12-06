import { randomBytes } from "node:crypto";
import { finding, type CoverageItem, type Evidence, type Finding, type ProbeResult } from "../findings.ts";
import type { Guard } from "../guard.ts";
import type { RuleId } from "../rules.ts";
import { singular } from "./openapi.ts";
import { contains, type Call, type ResourceSpec, type Session, type TenantTarget } from "./target.ts";

export interface TenantProbeOptions {
  /** Every record the run creates is registered here, so writes and deletes can only reach those. */
  guard: Guard;
  /** The body field that names a tenant, for the tenant-field check. */
  tenantField?: string | undefined;
  /** Sign-up fields that should never grant anything, with the value to try. */
  privilegeFields?: Record<string, unknown> | undefined;
  /** Whether a read-only member of tenant A is configured (identity "a_readonly"). */
  readonlyMember?: boolean;
}

interface Canary {
  resource: string;
  id: string;
  /** Undefined when the record has no text field to carry one; it's then recognised by id. */
  marker: string | undefined;
  owner: Session;
  parents: Record<string, string>;
  gone?: boolean;
}

/**
 * The cross-tenant probe. Tenant B creates canary records through its own session; tenant A, a signed-out
 * caller and a read-only member then try to reach them. A finding means foreign data actually came back
 * or a change actually landed, confirmed through the owner's own read. Only canaries are ever written to,
 * and they are deleted at the end.
 */
export async function probeTenants(target: TenantTarget, opts: TenantProbeOptions): Promise<ProbeResult> {
  const run = new Run(target, opts);
  try {
    await run.all();
  } finally {
    await run.cleanup();
  }
  return run.result();
}

class Run {
  private readonly target: TenantTarget;
  private readonly opts: TenantProbeOptions;
  private readonly findings = new Map<string, Finding>();
  private readonly coverage = new Map<string, CoverageItem>();
  private readonly notes: string[] = [];
  private readonly canaries: Canary[] = [];
  private readonly runId = randomBytes(3).toString("hex");
  private seq = 0;
  private a!: Session;
  private b!: Session;
  private viewer: Session | undefined;
  private order: ResourceSpec[] = [];

  constructor(target: TenantTarget, opts: TenantProbeOptions) {
    this.target = target;
    this.opts = opts;
  }

  async all(): Promise<void> {
    this.a = await this.target.signIn("a");
    this.b = await this.target.signIn("b");
    if (this.opts.readonlyMember) this.viewer = await this.target.signIn("a_readonly");
    if (this.a.tenant && this.a.tenant === this.b.tenant) {
      throw new Error(
        `identities a and b are both in tenant ${this.a.tenant}; they must be in different tenants`,
      );
    }

    this.order = topoSort(this.target.resources());
    for (const r of this.order) {
      this.cover(r, r.skip ? { skipped: `skipped by config: ${r.skip}` } : {});
    }
    const active = this.order.filter((r) => !r.skip);

    for (const r of active) await this.createCanaries(r);
    for (const r of active) await this.signedOutReads(r);
    for (const r of active) await this.crossTenantReads(r);
    for (const r of active) await this.tenantField(r);
    for (const r of active) await this.writes(r);
    for (const r of active) if (this.viewer) await this.readonlyWrites(r);
    for (const r of [...active].reverse()) await this.deletes(r);
    await this.privilegeFields();
  }

  // --- phases ---

  private async createCanaries(r: ResourceSpec): Promise<void> {
    if (!r.ops.create)
      return this.cover(r, { skipped: "no create route, so no canary record; nothing to probe" });
    for (const owner of [this.b, this.a]) {
      const parents = this.parentsOf(r, owner);
      if (r.parent && !parents[r.parent]) {
        return this.cover(r, { skipped: `its parent ${r.parent} has no canary, so none could be created` });
      }
      const created = await this.createAs(owner, r, parents);
      if (!created) {
        return this.cover(r, {
          skipped: `tenant ${owner.label.toUpperCase()} could not create one (see notes)`,
        });
      }
    }
    this.cover(r, { check: "canary created by each tenant" });
  }

  private async signedOutReads(r: ResourceSpec): Promise<void> {
    const canary = this.canaryOf(r, this.b);
    if (!canary) return;
    if (r.ops.read) await this.tryRead(null, canary, undefined, "api/signed-out-read");
    for (const route of r.extraReads) await this.tryRead(null, canary, route, "api/signed-out-read");
    if (r.ops.list) {
      const call = await this.target.list(null, r.name, canary.parents);
      if (contains(call, canary))
        this.report("api/signed-out-read", call, null, canary, [this.createdEvidence(canary)]);
    }
    this.cover(r, { check: "signed-out read" });
  }

  private async crossTenantReads(r: ResourceSpec): Promise<void> {
    const canary = this.canaryOf(r, this.b);
    if (!canary) return;
    if (r.ops.read) await this.tryRead(this.a, canary, undefined, "api/cross-tenant-read");
    for (const route of r.extraReads) await this.tryRead(this.a, canary, route, "api/cross-tenant-read");
    if (r.ops.list) {
      // A nested list is asked for under B's parent record: /leases/{B's lease}/payments.
      const call = await this.target.list(this.a, r.name, canary.parents);
      if (contains(call, canary))
        this.report("api/cross-tenant-list", call, this.a, canary, [this.createdEvidence(canary)]);
    }
    this.cover(r, { check: "read and list as tenant A" });
  }

  private async tenantField(r: ResourceSpec): Promise<void> {
    const field = this.opts.tenantField;
    // Nested resources take their tenant from the parent in the path, so only top-level ones are tried.
    if (!field || !r.ops.create || r.nested || !this.b.tenant || !(r.ops.read || r.ops.list)) return;
    const parents = this.parentsOf(r, this.a);
    if (r.parent && !parents[r.parent]) return;
    const marker = this.marker();
    const { call, id } = await this.target.create(this.a, r.name, {
      marker,
      parents,
      extra: { [field]: this.b.tenant },
    });
    this.cover(r, { check: `create as A with ${field} set to B's tenant` });
    if (!call.ok || !id) return;
    const canary = this.register(r, id, marker, this.a, parents);
    // Where did it land? B's own list is scoped to B's tenant, so it answers that even when a read route
    // leaks across tenants. Without a list route, B's read is the next best check.
    const seen = r.ops.list
      ? await this.target.list(this.b, r.name, {})
      : await this.target.read(this.b, r.name, id);
    if (contains(seen, canary)) {
      canary.owner = this.b;
      this.report("api/tenant-field-trusted", call, this.a, canary, [
        { label: `As tenant A: create with ${field} = B's tenant`, sent: call.sent, received: summary(call) },
        { label: "As tenant B: the new record is in B", sent: seen.sent, received: summary(seen, canary) },
      ]);
    }
  }

  private async writes(r: ResourceSpec): Promise<void> {
    const canary = this.canaryOf(r, this.b);
    if (!canary || !r.ops.update || !r.ops.read) return;
    for (const [as, rule] of [
      [null, "api/signed-out-write"],
      [this.a, "api/cross-tenant-write"],
    ] as const) {
      const marker = this.marker();
      const call = await this.target.update(as, r.name, canary.id, marker);
      if (!call.ok) continue;
      const check = await this.target.read(this.b, r.name, canary.id);
      if (check.text.includes(marker)) {
        this.report(rule, call, as, canary, [
          this.createdEvidence(canary),
          { label: `${who(as)}: update`, sent: call.sent, received: summary(call) },
          {
            label: "As tenant B: B's own read shows the change",
            sent: check.sent,
            received: summary(check, { marker }),
          },
        ]);
      } else {
        this.notes.push(
          `${call.route} returned ${call.status} to ${who(as).toLowerCase()} but changed nothing B can see.`,
        );
      }
    }
    this.cover(r, { check: "update as tenant A and signed out" });
  }

  private async readonlyWrites(r: ResourceSpec): Promise<void> {
    const viewer = this.viewer!;
    if (r.ops.create) {
      const parents = this.parentsOf(r, this.a);
      if (!r.parent || parents[r.parent]) {
        const marker = this.marker();
        const { call, id } = await this.target.create(viewer, r.name, { marker, parents });
        if (call.ok) {
          const canary = id ? this.register(r, id, marker, this.a, parents) : undefined;
          this.report("api/role-not-enforced", call, viewer, canary, [
            { label: "As tenant A's read-only member: create", sent: call.sent, received: summary(call) },
          ]);
        }
      }
    }
    const mine = this.canaryOf(r, this.a);
    if (mine && r.ops.update && r.ops.read) {
      const marker = this.marker();
      const call = await this.target.update(viewer, r.name, mine.id, marker);
      const check = call.ok ? await this.target.read(this.a, r.name, mine.id) : undefined;
      if (check?.text.includes(marker)) {
        this.report("api/role-not-enforced", call, viewer, mine, [
          { label: "As tenant A's read-only member: update", sent: call.sent, received: summary(call) },
          {
            label: "As tenant A: the change is there",
            sent: check.sent,
            received: summary(check, { marker }),
          },
        ]);
      }
    }
    this.cover(r, { check: "writes as a read-only member" });
  }

  private async deletes(r: ResourceSpec): Promise<void> {
    if (!r.ops.delete) return;
    const theirs = this.canaryOf(r, this.b);
    if (theirs) {
      for (const [as, rule] of [
        [null, "api/signed-out-write"],
        [this.a, "api/cross-tenant-delete"],
      ] as const) {
        if (theirs.gone) break;
        const call = await this.target.remove(as, r.name, theirs.id);
        if (!call.ok) continue;
        const check = r.ops.read ? await this.target.read(this.b, r.name, theirs.id) : undefined;
        if (check && !check.ok) {
          theirs.gone = true;
          this.markChildrenGone(theirs);
          this.report(rule, call, as, theirs, [
            this.createdEvidence(theirs),
            { label: `${who(as)}: delete`, sent: call.sent, received: summary(call) },
            { label: "As tenant B: the record is gone", sent: check.sent, received: summary(check) },
          ]);
        }
      }
    }
    const mine = this.canaryOf(r, this.a);
    if (this.viewer && mine) {
      const call = await this.target.remove(this.viewer, r.name, mine.id);
      const check = call.ok && r.ops.read ? await this.target.read(this.a, r.name, mine.id) : undefined;
      if (check && !check.ok) {
        mine.gone = true;
        this.markChildrenGone(mine);
        this.report("api/role-not-enforced", call, this.viewer, mine, [
          { label: "As tenant A's read-only member: delete", sent: call.sent, received: summary(call) },
          { label: "As tenant A: the record is gone", sent: check.sent, received: summary(check) },
        ]);
      }
    }
    this.cover(r, { check: "delete as tenant A, signed out and as a read-only member" });
  }

  private async privilegeFields(): Promise<void> {
    const fields = this.opts.privilegeFields;
    if (!fields || !this.target.signUpWith) return;
    for (const [field, value] of Object.entries(fields)) {
      const marker = this.marker();
      const res = await this.target.signUpWith({ [field]: value }, marker);
      if (!res) return;
      if (res.signup.ok) {
        this.notes.push(
          `Created a sign-up account ${marker}@example.test to test "${field}"; delete it from your staging users.`,
        );
      }
      const shown = res.profile && profileValue(res.profile.body, field);
      if (res.profile?.ok && shown !== undefined && JSON.stringify(shown) === JSON.stringify(value)) {
        this.report(
          "api/privilege-field-accepted",
          res.signup,
          null,
          undefined,
          [
            {
              label: `Sign up with ${field}: ${JSON.stringify(value)}`,
              sent: res.signup.sent,
              received: summary(res.signup),
            },
            {
              label: "The new account's own profile",
              sent: res.profile.sent,
              received: summary(res.profile),
            },
          ],
          `${res.signup.route} ${field}`,
        );
      }
    }
  }

  async cleanup(): Promise<void> {
    const left: string[] = [];
    for (const c of [...this.canaries].reverse()) {
      if (c.gone) continue;
      const r = this.order.find((x) => x.name === c.resource);
      if (!r?.ops.delete) {
        left.push(`${c.resource} ${c.id}`);
        continue;
      }
      try {
        const call = await this.target.remove(c.owner, c.resource, c.id);
        if (call.ok || call.status === 404) {
          c.gone = true;
          this.markChildrenGone(c);
        } else left.push(`${c.resource} ${c.id} (${call.status})`);
      } catch (error) {
        left.push(`${c.resource} ${c.id} (${(error as Error).message})`);
      }
    }
    if (left.length > 0)
      this.notes.push(
        `Canary records left behind (no delete route or the delete failed): ${left.join(", ")}.`,
      );
  }

  result(): ProbeResult {
    return {
      kind: "api",
      findings: [...this.findings.values()],
      coverage: [...this.coverage.values()],
      notes: this.notes,
      stats: {
        requests: this.opts.guard.requestsSent,
        "canary records": this.canaries.length,
        "canaries cleaned up": this.canaries.filter((c) => c.gone).length,
      },
    };
  }

  // --- helpers ---

  private async tryRead(
    as: Session | null,
    canary: Canary,
    route: string | undefined,
    rule: RuleId,
  ): Promise<void> {
    const call = await this.target.read(as, canary.resource, canary.id, route);
    if (!contains(call, canary)) return;
    // A route anyone can read is reported once, as signed-out.
    if (rule === "api/cross-tenant-read" && this.findings.has(key("api/signed-out-read", call.route))) return;
    this.report(rule, call, as, canary, [this.createdEvidence(canary)]);
  }

  private async createAs(
    owner: Session,
    r: ResourceSpec,
    parents: Record<string, string>,
  ): Promise<Canary | undefined> {
    const marker = this.marker();
    const { call, id } = await this.target.create(owner, r.name, { marker, parents });
    if (!call.ok || !id) {
      this.notes.push(
        `${call.route} as tenant ${owner.label.toUpperCase()} returned ${call.status}${id ? "" : " with no id"}: ${call.text.slice(0, 160)}`,
      );
      return undefined;
    }
    return this.register(r, id, call.text.includes(marker) ? marker : undefined, owner, parents);
  }

  private register(
    r: ResourceSpec,
    id: string,
    marker: string | undefined,
    owner: Session,
    parents: Record<string, string>,
  ): Canary {
    this.opts.guard.addCanary(id);
    const c: Canary = { resource: r.name, id, marker, owner, parents };
    this.canaries.push(c);
    return c;
  }

  /** The first canary of a resource owned by this session (the one made in the create phase). */
  private canaryOf(r: ResourceSpec, owner: Session): Canary | undefined {
    return this.canaries.find((c) => c.resource === r.name && c.owner === owner && !c.gone);
  }

  private parentsOf(r: ResourceSpec, owner: Session): Record<string, string> {
    const out: Record<string, string> = {};
    let parent = r.parent;
    while (parent) {
      const c = this.canaries.find((x) => x.resource === parent && x.owner === owner && !x.gone);
      if (!c) break;
      out[parent] = c.id;
      parent = this.order.find((x) => x.name === parent)?.parent;
    }
    return out;
  }

  /** Records created under a deleted record are usually deleted with it. */
  private markChildrenGone(parent: Canary): void {
    for (const c of this.canaries) if (Object.values(c.parents).includes(parent.id)) c.gone = true;
  }

  private marker(): string {
    this.seq += 1;
    return `preflight-${this.runId}-${String(this.seq).padStart(2, "0")}`;
  }

  private createdEvidence(c: Canary): Evidence {
    return {
      label: `As tenant ${c.owner.label.toUpperCase()}: created canary ${singular(c.resource)} ${c.id}`,
      received: c.marker ? `marked ${c.marker}` : "no text field to mark, so recognised by its id",
    };
  }

  private report(
    rule: RuleId,
    call: Call,
    as: Session | null,
    canary: Canary | undefined,
    before: Evidence[],
    target = call.route,
  ): void {
    const k = key(rule, target);
    const existing = this.findings.get(k);
    const evidence: Evidence[] = before.some((e) => e.sent === call.sent)
      ? before
      : [...before, { label: `${who(as)}: ${call.route}`, sent: call.sent, received: summary(call, canary) }];
    if (existing) {
      existing.evidence.push(...evidence.filter((e) => !existing.evidence.some((x) => x.sent === e.sent)));
      return;
    }
    this.findings.set(
      k,
      finding({
        rule,
        title: titleFor(rule, target, canary),
        target,
        detail: detailFor(rule, canary),
        evidence,
        repro: call.repro,
        fix: fixFor(rule, call.route, canary, this.opts.tenantField),
      }),
    );
  }

  private cover(r: ResourceSpec, add: { check?: string; skipped?: string }): void {
    const item = this.coverage.get(r.name) ?? { target: r.name, checks: [] };
    if (add.check) item.checks.push(add.check);
    if (add.skipped && !item.skipped) item.skipped = add.skipped;
    this.coverage.set(r.name, item);
  }
}

function key(rule: string, target: string): string {
  return `${rule}\0${target}`;
}

/** Parents before children, so a lease can be created under the canary property. */
function topoSort(resources: ResourceSpec[]): ResourceSpec[] {
  const byName = new Map(resources.map((r) => [r.name, r]));
  const out: ResourceSpec[] = [];
  const seen = new Set<string>();
  const visit = (r: ResourceSpec, stack: Set<string>) => {
    if (seen.has(r.name) || stack.has(r.name)) return;
    stack.add(r.name);
    const parent = r.parent ? byName.get(r.parent) : undefined;
    if (parent) visit(parent, stack);
    seen.add(r.name);
    out.push(r);
  };
  for (const r of resources) visit(r, new Set());
  return out;
}

function who(as: Session | null): string {
  if (!as) return "Signed out";
  if (as.label === "a_readonly") return "As tenant A's read-only member";
  return `As tenant ${as.label.toUpperCase()}`;
}

function profileValue(body: unknown, field: string): unknown {
  if (!body || typeof body !== "object") return undefined;
  const b = body as Record<string, unknown>;
  for (const holder of [b, b.user, b.data, b.app_metadata, b.profile]) {
    if (holder && typeof holder === "object" && field in holder)
      return (holder as Record<string, unknown>)[field];
  }
  return undefined;
}

/** The status and the part of the body that matters: the matching record, not the whole list. */
function summary(call: Call, needle?: { marker?: string; id?: string }): string {
  let body: unknown = call.body;
  if (Array.isArray(body) && needle) {
    const hit = body.find((x) => {
      const s = JSON.stringify(x);
      return (needle.marker && s.includes(needle.marker)) || (needle.id && s.includes(needle.id));
    });
    if (hit) body = [hit, ...(body.length > 1 ? [`… ${body.length - 1} more`] : [])];
  }
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return `${call.status}${text ? ` ${text.length > 600 ? text.slice(0, 600) + " …" : text}` : ""}`;
}

function titleFor(rule: RuleId, route: string, c: Canary | undefined): string {
  const res = c ? singular(c.resource) : "record";
  switch (rule) {
    case "api/cross-tenant-read":
      return `Tenant A can read tenant B's ${res} through ${route}`;
    case "api/cross-tenant-list":
      return `${route} lists tenant B's ${c?.resource ?? "records"} for tenant A`;
    case "api/cross-tenant-write":
      return `Tenant A can change tenant B's ${res} through ${route}`;
    case "api/cross-tenant-delete":
      return `Tenant A can delete tenant B's ${res} through ${route}`;
    case "api/tenant-field-trusted":
      return `${route} files the new ${res} under whatever tenant the body names`;
    case "api/signed-out-read":
      return `${route} returns tenant data with no sign-in`;
    case "api/signed-out-write":
      return `${route} changes tenant data with no sign-in`;
    case "api/role-not-enforced":
      return `A read-only member can use ${route}`;
    case "api/privilege-field-accepted":
      return `Sign-up accepts ${route.split(" ").pop()} from the client`;
    default:
      return route;
  }
}

function detailFor(rule: RuleId, c: Canary | undefined): string {
  const rec = c ? `the canary ${singular(c.resource)} ${c.id}` : "a record";
  switch (rule) {
    case "api/cross-tenant-read":
    case "api/cross-tenant-list":
      return `Tenant B created ${rec} through its own session. Signed in as tenant A, this route returned it.`;
    case "api/cross-tenant-write":
      return `Signed in as tenant A, an update to ${rec} succeeded, and tenant B's own read shows the new value.`;
    case "api/cross-tenant-delete":
      return `Signed in as tenant A, deleting ${rec} succeeded, and tenant B can no longer read it.`;
    case "api/tenant-field-trusted":
      return "Tenant A created a record with tenant B's id in the body. Tenant B can read the new record, so the server used the body's tenant instead of the session's.";
    case "api/signed-out-read":
      return `With no credentials at all, this route returned ${rec}.`;
    case "api/signed-out-write":
      return `With no credentials at all, a change to ${rec} succeeded and the owner's read confirms it.`;
    case "api/role-not-enforced":
      return "Signed in as a member of tenant A whose role should only read, this write succeeded, and tenant A's own read confirms it.";
    case "api/privilege-field-accepted":
      return "A new account sent the field in its sign-up request, and its own profile now carries it.";
    default:
      return "";
  }
}

function fixFor(rule: RuleId, route: string, c: Canary | undefined, tenantField: string | undefined): string {
  const field = tenantField ?? "org_id";
  switch (rule) {
    case "api/cross-tenant-read":
    case "api/cross-tenant-write":
    case "api/cross-tenant-delete":
      return [
        `Scope the lookup by the caller's tenant, taken from the session:`,
        `  select ... from ${c?.resource ?? "records"} where id = $1 and ${field} = $2  -- $2 = session.${field}`,
        `Return 404 when no row matches (a 403 tells the caller the record exists). For ${route}, put the`,
        `check in one helper that every handler for this resource uses, so the next route can't forget it.`,
      ].join("\n");
    case "api/cross-tenant-list":
      return route.split("/").length > 3
        ? `Before listing, load the parent record scoped to the caller's tenant and return 404 if it isn't theirs;\nthen list only the children of that parent.`
        : `Filter the list by the caller's tenant from the session: where ${field} = session.${field}.`;
    case "api/tenant-field-trusted":
      return `Take the tenant from the session, never from the body. Parse the body with an allowlist schema that\nhas no ${field} field (zod .strict() rejects it), then set ${field} = session.${field} on insert.`;
    case "api/signed-out-read":
    case "api/signed-out-write":
      return `Put this route behind the same auth middleware as the rest of the API, then scope it by tenant.\nIf it must be shareable without a login, use a signed, expiring link instead of the record id.`;
    case "api/role-not-enforced":
      return `Check the member's role before any write: only roles that may change data (owner, manager) pass.\nKeep the role check next to the tenant check, in the one helper every write handler calls.`;
    case "api/privilege-field-accepted":
      return `Build the new account from an allowlist of sign-up fields (email, password, name). Privileges are\ngranted by an existing admin through a separate route, never read from the sign-up body.`;
    default:
      return "";
  }
}
