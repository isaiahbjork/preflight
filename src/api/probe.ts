import { randomBytes } from "node:crypto";
import { finding, type CoverageItem, type Evidence, type Finding, type ProbeResult } from "../findings.ts";
import type { Guard } from "../guard.ts";
import { scrub } from "../redact.ts";
import type { RuleId } from "../rules.ts";
import { singular } from "./openapi.ts";
import {
  contains,
  type Call,
  type CreateInput,
  type ResourceSpec,
  type Session,
  type TenantTarget,
} from "./target.ts";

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
  /** Set when the record carries the marker; it is then recognised by the marker alone. */
  marker: string | undefined;
  owner: Session;
  parents: Record<string, string>;
  /** An identity's own account (a `self` resource): never deleted in cleanup. */
  account?: boolean;
  gone?: boolean;
}

/**
 * The cross-tenant probe. Tenant B creates canary records through its own session; tenant A, a signed-out
 * caller and a read-only member then try to reach them. A finding means foreign data actually came back
 * or a change actually landed, confirmed through the owner's own read (or, for a password, by signing in
 * with it). Only canaries are ever written to, and they are deleted at the end, even when the run stops
 * early: the error then says what cleanup did.
 */
export async function probeTenants(target: TenantTarget, opts: TenantProbeOptions): Promise<ProbeResult> {
  const run = new Run(target, opts);
  let failure: unknown;
  try {
    await run.all();
  } catch (error) {
    failure = error;
  }
  const left = await run.cleanup();
  if (failure instanceof Error) {
    failure.message += left
      ? `\n${left}`
      : run.cleaned() === 0
        ? "\nThe run stopped before it created any canary records."
        : `\nThe run stopped early. Every canary record it had created (${run.cleaned()}) was deleted.`;
  }
  if (failure) throw failure;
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
  private readonly secrets = new Set<string>();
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
    this.a = await this.signIn("a");
    this.b = await this.signIn("b");
    if (this.opts.readonlyMember) this.viewer = await this.signIn("a_readonly");
    if (this.a.tenant && this.a.tenant === this.b.tenant) {
      throw new Error(
        `identities a and b are both in tenant ${this.a.tenant}; they must be in different tenants`,
      );
    }

    this.order = topoSort(this.target.resources());
    for (const r of this.order) if (r.skip) this.cover(r, { skipped: `skipped by config: ${r.skip}` });
    const active = this.order.filter((r) => !r.skip);

    for (const r of active) await (r.self ? this.accounts(r) : this.createCanaries(r));
    for (const r of active) await this.signedOutReads(r);
    for (const r of active) await this.crossTenantReads(r);
    await this.sweep(active);
    for (const r of active) await this.tenantField(r);
    for (const r of active) await this.writes(r);
    for (const r of active) if (this.viewer) await this.readonlyWrites(r);
    for (const r of [...active].reverse()) await this.deletes(r);
    await this.privilegeFields();
  }

  // --- phases ---

  private async signIn(label: string): Promise<Session> {
    const s = await this.target.signIn(label);
    for (const secret of s.secrets) if (secret.length >= 4) this.secrets.add(secret);
    return s;
  }

  private async createCanaries(r: ResourceSpec): Promise<void> {
    if (!r.ops.create) {
      return this.cover(r, { skipped: "no create route, so no canary record; its list is still swept" });
    }
    for (const owner of [this.b, this.a]) {
      const parents = this.parentsOf(r, owner);
      if (r.parent && !parents[r.parent]) {
        return this.cover(r, { skipped: `its parent ${r.parent} has no canary, so none could be created` });
      }
      if (!(await this.createAs(owner, r, parents))) {
        return this.cover(r, {
          skipped: `tenant ${owner.label.toUpperCase()} could not create one (see notes)`,
        });
      }
    }
    this.cover(r, { check: "canary created by each tenant" });
  }

  /** Accounts are their own records. They are written to only when this run created both of them. */
  private async accounts(r: ResourceSpec): Promise<void> {
    if (!this.a.created || !this.b.created) {
      return this.cover(r, {
        skipped: "accounts weren't created by this run (signup: false), so they aren't written to",
      });
    }
    for (const owner of [this.b, this.a]) {
      const id = this.target.selfId(owner, r.name);
      if (!id) return this.cover(r, { skipped: "no id template for the account (resources.<name>.self)" });
      this.opts.guard.addCanary(id);
      this.canaries.push({ resource: r.name, id, marker: undefined, owner, parents: {}, account: true });
    }
    this.cover(r, { check: "each account is its own record" });
  }

  private async signedOutReads(r: ResourceSpec): Promise<void> {
    const canary = this.canaryOf(r, this.b);
    if (!canary || canary.account) return;
    if (r.ops.read) await this.tryRead(null, canary, undefined, "api/signed-out-read");
    for (const route of r.extraReads) await this.tryRead(null, canary, route, "api/signed-out-read");
    if (r.ops.list) {
      const call = await this.target.list(null, r.name, canary.parents);
      if (contains(call, needle(canary))) {
        this.report("api/signed-out-read", call, null, canary, [this.createdEvidence(canary)]);
      }
    }
    this.cover(r, { check: "signed-out read" });
  }

  private async crossTenantReads(r: ResourceSpec): Promise<void> {
    const canary = this.canaryOf(r, this.b);
    if (!canary || canary.account) return;
    if (r.ops.read) await this.tryRead(this.a, canary, undefined, "api/cross-tenant-read");
    for (const route of r.extraReads) await this.tryRead(this.a, canary, route, "api/cross-tenant-read");
    if (r.ops.list) {
      // A nested list is asked for under B's parent record: /leases/{B's lease}/payments.
      const call = await this.target.list(this.a, r.name, canary.parents);
      if (contains(call, needle(canary))) {
        this.report("api/cross-tenant-list", call, this.a, canary, [this.createdEvidence(canary)]);
      }
    }
    this.cover(r, { check: "read and list as tenant A" });
  }

  /**
   * Every top-level list, fetched signed out and as A, searched for tenant B's password or token and for
   * any of B's canary markers. This is what finds a debug or export route nobody meant to leave open.
   */
  private async sweep(active: ResourceSpec[]): Promise<void> {
    const markers = this.canaries.filter((c) => c.owner === this.b && c.marker);
    const bSecrets = this.b.secrets.filter((s) => s.length >= 6);
    for (const r of active) {
      if (!r.ops.list || r.parent) continue;
      for (const as of [null, this.a]) {
        const call = await this.target.list(as, r.name, {});
        if (!call.ok) continue;
        const leaked = bSecrets.filter((s) => call.text.includes(s));
        if (leaked.length > 0) {
          const what = leaked.length > 1 ? "password and token" : "credentials";
          this.report("api/credential-exposed", call, as, undefined, [
            {
              label: `${who(as)}: ${call.route}. The response contains tenant B's ${what}, blanked here`,
              sent: call.sent,
              received: this.summary(call, { secrets: leaked }),
            },
          ]);
        }
        const hit = markers.find((c) => c.resource !== r.name && contains(call, needle(c)));
        if (hit) {
          this.report(as ? "api/cross-tenant-list" : "api/signed-out-read", call, as, hit, [
            this.createdEvidence(hit),
          ]);
        }
      }
      this.cover(r, { check: "swept for B's credentials and records" });
    }
  }

  private async tenantField(r: ResourceSpec): Promise<void> {
    const field = this.opts.tenantField;
    // Nested resources take their tenant from the parent in the path, so only top-level ones are tried.
    if (!field || !r.ops.create || r.self || r.nested || !this.b.tenant || !(r.ops.read || r.ops.list))
      return;
    const parents = this.parentsOf(r, this.a);
    if (r.parent && !parents[r.parent]) return;
    const marker = this.marker();
    const { call, id, marked } = await this.create(this.a, r, {
      marker,
      parents,
      extra: { [field]: this.b.tenant },
    });
    this.cover(r, { check: `create as A with ${field} set to B's tenant` });
    if (!call.ok || !id) return;
    const canary = this.register(id, marked ? marker : undefined, r, this.a, parents);
    // Where did it land? B's own list is scoped to B's tenant, so it answers that even when a read route
    // leaks across tenants. Without a list route, B's read is the next best check.
    const seen = r.ops.list
      ? await this.target.list(this.b, r.name, {})
      : await this.target.read(this.b, r.name, id, undefined, parents);
    if (contains(seen, needle(canary))) {
      canary.owner = this.b;
      this.report("api/tenant-field-trusted", call, this.a, canary, [
        {
          label: `As tenant A: create with ${field} = B's tenant`,
          sent: call.sent,
          received: this.summary(call),
        },
        {
          label: "As tenant B: the new record is in B",
          sent: seen.sent,
          received: this.summary(seen, needle(canary)),
        },
      ]);
    }
  }

  private async writes(r: ResourceSpec): Promise<void> {
    const canary = this.canaryOf(r, this.b);
    if (!canary || r.updates.length === 0) return;
    for (const route of r.updates) {
      for (const [as, rule] of [
        [null, "api/signed-out-write"],
        [this.a, "api/cross-tenant-write"],
      ] as const) {
        const res = await this.target.update(as, r.name, canary.id, this.marker(), route, canary.parents);
        if (!res) {
          this.cover(r, { check: `${route}: no field it can set and confirm` });
          break;
        }
        if (!res.call.ok) continue;
        if (res.kind === "secret") this.secrets.add(res.value);
        const proof = await this.confirm(canary, res, r);
        if (proof) {
          this.report(rule, res.call, as, canary, [
            this.createdEvidence(canary),
            { label: `${who(as)}: ${route}`, sent: res.call.sent, received: this.summary(res.call) },
            proof,
          ]);
        } else {
          this.notes.push(
            `${route} returned ${res.call.status} ${whom(as)} but changed nothing tenant B can see.`,
          );
        }
      }
    }
    this.cover(r, { check: "update as tenant A and signed out" });
  }

  /** Confirms a write through the owner: their own read shows the value, or they can sign in with it. */
  private async confirm(
    c: Canary,
    res: NonNullable<Awaited<ReturnType<TenantTarget["update"]>>>,
    r: ResourceSpec,
  ): Promise<Evidence | undefined> {
    if (res.kind === "secret") {
      const ok = await this.target.canSignIn(c.owner.label, { [res.field]: res.value });
      return ok
        ? {
            label: `Tenant ${c.owner.label.toUpperCase()} can now sign in with the ${res.field} that was set`,
          }
        : undefined;
    }
    if (!r.ops.read) return undefined;
    const check = await this.target.read(c.owner, r.name, c.id, undefined, c.parents);
    return check.text.includes(res.value)
      ? {
          label: `As tenant ${c.owner.label.toUpperCase()}: the owner's own read shows the change`,
          sent: check.sent,
          received: this.summary(check, { marker: res.value }),
        }
      : undefined;
  }

  private async readonlyWrites(r: ResourceSpec): Promise<void> {
    const viewer = this.viewer!;
    if (r.self) return;
    if (r.ops.create) {
      const parents = this.parentsOf(r, this.a);
      if (!r.parent || parents[r.parent]) {
        const marker = this.marker();
        const { call, id, marked } = await this.create(viewer, r, { marker, parents });
        if (call.ok) {
          const canary = id ? this.register(id, marked ? marker : undefined, r, this.a, parents) : undefined;
          this.report("api/role-not-enforced", call, viewer, canary, [
            {
              label: "As tenant A's read-only member: create",
              sent: call.sent,
              received: this.summary(call),
            },
          ]);
        }
      }
    }
    const mine = this.canaryOf(r, this.a);
    if (mine) {
      for (const route of r.updates) {
        const res = await this.target.update(viewer, r.name, mine.id, this.marker(), route, mine.parents);
        if (!res?.call.ok) continue;
        const proof = await this.confirm(mine, res, r);
        if (proof) {
          this.report("api/role-not-enforced", res.call, viewer, mine, [
            {
              label: `As tenant A's read-only member: ${route}`,
              sent: res.call.sent,
              received: this.summary(res.call),
            },
            proof,
          ]);
        }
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
        const call = await this.target.remove(as, r.name, theirs.id, theirs.parents);
        if (!call.ok) continue;
        const check = r.ops.read
          ? await this.target.read(this.b, r.name, theirs.id, undefined, theirs.parents)
          : undefined;
        if (check && isGone(check)) {
          this.markGone(theirs);
          this.report(rule, call, as, theirs, [
            this.createdEvidence(theirs),
            { label: `${who(as)}: delete`, sent: call.sent, received: this.summary(call) },
            { label: "As tenant B: the record is gone", sent: check.sent, received: this.summary(check) },
          ]);
        }
      }
    }
    const mine = this.canaryOf(r, this.a);
    if (this.viewer && mine && !r.self) {
      const call = await this.target.remove(this.viewer, r.name, mine.id, mine.parents);
      const check =
        call.ok && r.ops.read
          ? await this.target.read(this.a, r.name, mine.id, undefined, mine.parents)
          : undefined;
      if (check && isGone(check)) {
        this.markGone(mine);
        this.report("api/role-not-enforced", call, this.viewer, mine, [
          { label: "As tenant A's read-only member: delete", sent: call.sent, received: this.summary(call) },
          { label: "As tenant A: the record is gone", sent: check.sent, received: this.summary(check) },
        ]);
      }
    }
    this.cover(r, {
      check: `delete as tenant A and signed out${this.viewer && !r.self ? ", and as a read-only member" : ""}`,
    });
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
              received: this.summary(res.signup),
            },
            {
              label: "The new account's own profile",
              sent: res.profile.sent,
              received: this.summary(res.profile),
            },
          ],
          `${res.signup.route} ${field}`,
        );
      }
    }
  }

  /** Deletes every canary still there. Returns a sentence naming any that couldn't be deleted. */
  async cleanup(): Promise<string | undefined> {
    this.opts.guard.beginCleanup();
    const left: string[] = [];
    for (const c of [...this.canaries].reverse()) {
      if (c.gone || c.account) continue;
      const r = this.order.find((x) => x.name === c.resource);
      if (!r?.ops.delete) {
        left.push(`${singular(c.resource)} ${c.id} (the API has no delete route for ${c.resource})`);
        continue;
      }
      try {
        const call = await this.target.remove(c.owner, c.resource, c.id, c.parents);
        // With the parents in the path, a 404 means it's already gone: deleted during the run, or with its parent.
        if (call.ok || isGone(call)) this.markGone(c);
        else left.push(`${singular(c.resource)} ${c.id} (delete returned ${call.status})`);
      } catch (error) {
        left.push(`${singular(c.resource)} ${c.id} (${(error as Error).message})`);
      }
    }
    if (left.length === 0) return undefined;
    const sentence = `Canary records left behind: ${left.join(", ")}. Delete them from your staging data.`;
    this.notes.push(sentence);
    return sentence;
  }

  cleaned(): number {
    return this.canaries.filter((c) => !c.account && c.gone).length;
  }

  result(): ProbeResult {
    const records = this.canaries.filter((c) => !c.account);
    return {
      kind: "api",
      findings: [...this.findings.values()],
      coverage: [...this.coverage.values()],
      notes: this.notes,
      callers: ["two tenants", ...(this.viewer ? ["a read-only member"] : []), "a signed-out caller"],
      stats: {
        requests: this.opts.guard.requestsSent,
        "canary records": records.length,
        "canaries deleted": records.filter((c) => c.gone).length,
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
    const call = await this.target.read(as, canary.resource, canary.id, route, canary.parents);
    if (!contains(call, needle(canary))) return;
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
    const { call, id, marked } = await this.create(owner, r, { marker, parents });
    if (!call.ok || !id) {
      this.notes.push(
        `${call.route} as tenant ${owner.label.toUpperCase()} returned ${call.status}${id ? "" : " with no id"}: ${this.redact(call.text).slice(0, 160)}`,
      );
      return undefined;
    }
    return this.register(id, marked ? marker : undefined, r, owner, parents);
  }

  /**
   * Creates a record, holding back the request that will delete it before the create is sent, so a run
   * that hits its budget can still clean up everything it made.
   */
  private async create(as: Session | null, r: ResourceSpec, input: CreateInput) {
    if (r.ops.delete) this.opts.guard.reserveForCleanup(1);
    const res = await this.target.create(as, r.name, input).catch((error: unknown) => {
      if (r.ops.delete) this.opts.guard.reserveForCleanup(-1);
      throw error;
    });
    if (r.ops.delete && !(res.call.ok && res.id)) this.opts.guard.reserveForCleanup(-1);
    return res;
  }

  private register(
    id: string,
    marker: string | undefined,
    r: ResourceSpec,
    owner: Session,
    parents: Record<string, string>,
  ): Canary {
    this.opts.guard.addCanary(id);
    const c: Canary = { resource: r.name, id, marker, owner, parents };
    this.canaries.push(c);
    return c;
  }

  /** The first live canary of a resource owned by this session (the one made in the create phase). */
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
  private markGone(c: Canary): void {
    c.gone = true;
    for (const child of this.canaries) if (child.parents[c.resource] === c.id) child.gone = true;
  }

  private marker(): string {
    this.seq += 1;
    return `preflight-${this.runId}-${String(this.seq).padStart(2, "0")}`;
  }

  private createdEvidence(c: Canary): Evidence {
    const who = `As tenant ${c.owner.label.toUpperCase()}`;
    if (c.account) return { label: `${who}: its own account, ${c.id}` };
    return {
      label: `${who}: created canary ${singular(c.resource)} ${c.id}`,
      received: c.marker ? `marked ${c.marker}` : "no text field to mark, so recognised by its id",
    };
  }

  /** Every password and token this run knows, then any secret-named field or JWT, blanked. */
  private redact(text: string): string {
    let out = text;
    for (const s of this.secrets) out = out.split(s).join("********");
    return scrub(out);
  }

  /** The status and the part of the body that matters (the matching record, not the whole list), redacted. */
  private summary(
    call: Call,
    match?: { marker?: string | undefined; id?: string | undefined; secrets?: string[] },
  ): string {
    let body: unknown = call.body;
    if (match) {
      body = trimLists(body, (x) => {
        const s = JSON.stringify(x);
        return !!(
          (match.marker && s.includes(match.marker)) ||
          (match.id && s.includes(match.id)) ||
          match.secrets?.some((secret) => s.includes(secret))
        );
      });
    }
    const text = this.redact(typeof body === "string" ? body : JSON.stringify(body));
    return `${call.status}${text ? ` ${text.length > 600 ? text.slice(0, 600) + " …" : text}` : ""}`;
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
    const evidence: Evidence[] = (
      before.some((e) => e.sent === call.sent)
        ? before
        : [
            ...before,
            {
              label: `${who(as)}: ${call.route}`,
              sent: call.sent,
              received: this.summary(call, canary && needle(canary)),
            },
          ]
    ).map((e) => ({
      ...e,
      ...(e.sent ? { sent: this.redact(e.sent) } : {}),
      ...(e.received ? { received: this.redact(e.received) } : {}),
    }));
    if (existing) {
      existing.evidence.push(
        ...evidence.filter((e) => !existing.evidence.some((x) => x.sent === e.sent && x.label === e.label)),
      );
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
        repro: this.redact(call.repro),
        fix: fixFor(rule, call.route, canary, this.opts.tenantField),
      }),
    );
  }

  private cover(r: ResourceSpec, add: { check?: string; skipped?: string }): void {
    const item = this.coverage.get(r.name) ?? { target: r.name, checks: [] };
    if (add.check && !item.checks.includes(add.check)) item.checks.push(add.check);
    if (add.skipped && !item.skipped) item.skipped = add.skipped;
    this.coverage.set(r.name, item);
  }
}

/** A delete is confirmed only by "not found" from the owner's own read, not by any error. */
function isGone(check: Call): boolean {
  return check.status === 404 || check.status === 410;
}

/** A list cut down to the first matching item, at the top level or one key down ({"users": [...]}). */
function trimLists(body: unknown, hit: (item: unknown) => boolean): unknown {
  if (Array.isArray(body)) {
    const first = body.find(hit);
    return first === undefined ? body : [first, ...(body.length > 1 ? [`… ${body.length - 1} more`] : [])];
  }
  if (body && typeof body === "object") {
    return Object.fromEntries(
      Object.entries(body).map(([k, v]) => [k, Array.isArray(v) ? trimLists(v, hit) : v]),
    );
  }
  return body;
}

function needle(c: Canary): { marker?: string; id?: string } {
  return c.marker ? { marker: c.marker } : { id: c.id };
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

/** "signed out", "to tenant A": for notes. */
function whom(as: Session | null): string {
  return as ? `to ${who(as).replace(/^As /, "")}` : "signed out";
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

function titleFor(rule: RuleId, route: string, c: Canary | undefined): string {
  const res = c ? (c.account ? "account" : singular(c.resource)) : "record";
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
    case "api/credential-exposed":
      return `${route} returns another account's password or token`;
    default:
      return route;
  }
}

function detailFor(rule: RuleId, c: Canary | undefined): string {
  const rec = c
    ? c.account
      ? `tenant B's own account (${c.id})`
      : `the canary ${singular(c.resource)} ${c.id}`
    : "a record";
  switch (rule) {
    case "api/cross-tenant-read":
    case "api/cross-tenant-list":
      return `Tenant B created ${rec} through its own session. Signed in as tenant A, this route returned it.`;
    case "api/cross-tenant-write":
      return `Signed in as tenant A, a change to ${rec} succeeded, and tenant B's side confirms it.`;
    case "api/cross-tenant-delete":
      return `Signed in as tenant A, deleting ${rec} succeeded, and tenant B can no longer read it.`;
    case "api/tenant-field-trusted":
      return "Tenant A created a record with tenant B's id in the body. Tenant B's own list shows the new record, so the server used the body's tenant instead of the session's.";
    case "api/signed-out-read":
      return `With no credentials at all, this route returned ${rec}.`;
    case "api/signed-out-write":
      return `With no credentials at all, a change to ${rec} succeeded and the owner's side confirms it.`;
    case "api/role-not-enforced":
      return "Signed in as a member of tenant A whose role should only read, this write succeeded, and tenant A's own side confirms it.";
    case "api/privilege-field-accepted":
      return "A new account sent the field in its sign-up request, and its own profile now carries it.";
    case "api/credential-exposed":
      return "The response contains tenant B's password or session token, which nobody but B should ever see. Values are blanked in this report.";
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
      return c?.account
        ? `Act on the signed-in account, not the one named in the path: take the user from the session, and\nreturn 403 when the path names someone else (or drop the path parameter).`
        : [
            `Scope the lookup by the caller's tenant, taken from the session:`,
            `  select ... from ${c?.resource ?? "records"} where id = $1 and ${field} = $2  -- $2 = session.${field}`,
            `Return 404 when no row matches (a 403 tells the caller the record exists). For ${route}, put the`,
            `check in one helper that every handler for this resource uses, so the next route can't forget it.`,
          ].join("\n");
    case "api/cross-tenant-list":
      return route.split("/").length > 3 && route.includes("{")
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
    case "api/credential-exposed":
      return `Remove the route, or put it behind an admin check and return only public fields. Store passwords\nonly as salted hashes (scrypt, argon2), so a leak like this can't reveal them.`;
    default:
      return "";
  }
}
