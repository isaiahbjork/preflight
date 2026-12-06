import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ConfigError, loadConfig } from "../src/config.ts";
import { runDb } from "../src/db/index.ts";
import type { ProbeResult } from "../src/findings.ts";
import { writeReports } from "../src/report/write.ts";

// A second schema, written apart from Rent Ledger: workspaces plus per-user profiles and notes, with four
// planted mistakes that Rent Ledger doesn't have.
const fixture = resolve("test/fixtures/team-notes");
const config = () => loadConfig(join(fixture, "preflight.yml"));

describe("preflight db on Team Notes (per-user tables, insert and update checks)", () => {
  let result: ProbeResult;
  beforeAll(async () => {
    const c = config();
    result = await runDb(c.config.db!, c.dir);
  });

  it("finds the planted policies, and nothing on the ones that are right", () => {
    expect(result.findings.map((f) => `${f.severity} ${f.rule} ${f.target}`).sort()).toEqual([
      "critical db/cross-tenant-write public.projects (insert)",
      'critical db/policy-allows-all public.profiles policy "profiles are public"',
      'critical db/policy-no-tenant public.notes policy "signed in read notes"',
      'critical db/policy-user-metadata public.invoices policy "invoices by claimed org"',
      "high db/view-bypasses-rls public.org_totals",
      'low db/policy-no-tenant public.labels policy "insert labels"',
      'low db/policy-no-tenant public.projects policy "update projects"',
    ]);
  });

  it("doesn't report a row that names both users, or an insert a trigger files under the caller", () => {
    expect(result.findings.some((f) => f.target.startsWith("public.messages"))).toBe(false);
    const labels = result.findings.find((f) => f.target.startsWith("public.labels"))!;
    expect(labels.evidence.at(-1)?.label).toMatch(/stayed on the caller's own side/);
  });

  it("offers a fix for a materialized view that can actually be applied", () => {
    const totals = result.findings.find((f) => f.target === "public.org_totals")!;
    expect(totals.fix).toMatch(/^revoke select on public\.org_totals from anon, authenticated;/);
  });

  it("treats a foreign key to auth.users as the row's owner", () => {
    const notes = result.findings.find((f) => f.target.startsWith("public.notes"))!;
    expect(notes.title).toContain("not that the row is theirs");
    expect(notes.evidence.map((e) => e.label)).toContain(
      "As user A, public.notes: read 1 of the other user's 1 rows",
    );
    // "own notes" already ties select to the caller, so the fix is to drop the bad policy, not add one.
    expect(notes.fix).toBe(
      'drop policy "signed in read notes" on public.notes;\n-- "own notes" already covers select for the caller\'s own rows.',
    );
  });

  it("names the insert policy that lets a project into another workspace", () => {
    const insert = result.findings.find((f) => f.target === "public.projects (insert)")!;
    expect(insert.evidence.at(-1)?.sent).toContain('"insert projects"');
    expect(insert.fix).toContain('drop policy "insert projects" on public.projects;');
    expect(insert.fix).toContain("for insert to authenticated");
  });

  it("judges an update policy's WITH CHECK on its own", () => {
    const update = result.findings.find((f) => f.target.endsWith('"update projects"'))!;
    expect(update.detail).toMatch(/^Its with check condition/);
  });

  it("doesn't judge policies on a lookup table with no owner, and says so", () => {
    const plans = result.coverage.find((c) => c.target === "public.plans")!;
    expect(plans.checks).toEqual(["row-level security"]);
    expect(plans.skipped).toMatch(/policies not judged/);
  });
});

describe("Team Notes with the suggested fixes applied", () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "preflight-team-notes-"));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("comes back clean", async () => {
    cpSync(join(fixture, "db"), join(dir, "db"), { recursive: true });
    const c = config();
    const before = await runDb(c.config.db!, dir);
    const fixes = writeReports(join(dir, "out"), {
      name: "Team Notes",
      startedAt: "",
      finishedAt: new Date().toISOString(),
      version: "test",
      results: [before],
    }).find((f) => f.endsWith("fixes.sql"));
    mkdirSync(join(dir, "db/fixes"));
    cpSync(fixes!, join(dir, "db/fixes/0901_preflight_fixes.sql"));
    const after = await runDb({ ...c.config.db!, migrations: [...c.config.db!.migrations, "db/fixes"] }, dir);
    expect(after.findings.map((x) => `${x.rule} ${x.target}`)).toEqual([]);
  });
});

describe("test users that don't match the seed", () => {
  it("stops on a user id that isn't in auth.users", async () => {
    const c = config();
    const users = { ...c.config.db!.users!, b: { id: "b0000000-0000-4000-8000-0000000000bb", tenant: "x" } };
    await expect(runDb({ ...c.config.db!, users }, c.dir)).rejects.toThrow(
      /db\.users\.b\.id b0000000-0000-4000-8000-0000000000bb is not in auth\.users/,
    );
  });

  it("stops on a tenant the user isn't a member of", async () => {
    const c = config();
    const a = { ...c.config.db!.users!.a, tenant: "22222222-2222-4222-8222-22222222222a" };
    const run = runDb({ ...c.config.db!, users: { ...c.config.db!.users!, a } }, c.dir);
    await expect(run).rejects.toThrow(ConfigError);
    await expect(run).rejects.toThrow(/is not a member of tenant 22222222-2222-4222-8222-22222222222a/);
  });
});
