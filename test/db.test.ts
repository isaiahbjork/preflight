import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.ts";
import { runDb } from "../src/db/index.ts";
import type { ProbeResult } from "../src/findings.ts";
import { writeReports } from "../src/report/write.ts";
import { readExpected, score } from "../src/scorecard.ts";

const example = resolve("examples/rent-ledger");
const expected = readExpected(join(example, "expected.yaml"));

describe("preflight db on Rent Ledger", () => {
  let flawed: ProbeResult;
  let fixed: ProbeResult;

  beforeAll(async () => {
    const f = loadConfig(join(example, "preflight.flawed.yml"));
    const c = loadConfig(join(example, "preflight.yml"));
    [flawed, fixed] = await Promise.all([runDb(f.config.db!, f.dir), runDb(c.config.db!, c.dir)]);
  });

  it("finds every flaw planted in the flawed build, and nothing else", () => {
    const card = score(flawed.findings, expected, { sections: ["db"] });
    expect(card.missed.map((e) => e.id)).toEqual([]);
    expect(card.unexpected.map((f) => `${f.rule} ${f.target}`)).toEqual([]);
    expect(card.found).toHaveLength(9);
  });

  it("reports nothing on the fixed build, after querying every tenant table as both users", () => {
    expect(fixed.findings).toEqual([]);
    expect(fixed.stats["tables queried as users"]).toBe(7);
    expect(fixed.coverage.filter((c) => c.skipped)).toEqual([]);
  });

  it("proves a catalog finding with what the users could actually do", () => {
    const payments = flawed.findings.find((f) => f.rule === "db/rls-disabled")!;
    const labels = payments.evidence.map((e) => e.label);
    expect(labels).toContain("As user A, public.payments: read 3 of the other tenant's 3 rows");
    expect(labels).toContain(
      "As user B, public.payments: deleted 4 of the other tenant's 4 rows (rolled back)",
    );
    expect(labels).toContain("As anon, public.payments: read 7 rows");
  });

  it("names the policy behind a leak that only querying as a user reveals", () => {
    const tickets = flawed.findings.find((f) => f.target === "public.tickets")!;
    expect(tickets.rule).toBe("db/cross-tenant-read");
    expect(tickets.detail).toContain(`Dropping "Members see tickets" on its own`);
    expect(tickets.fix).toContain(`drop policy "Members see tickets" on public.tickets;`);
    expect(tickets.location).toEqual({ file: "db/flaws/0900_rush_week.sql", line: 24 });
  });

  it("points each finding at the migration line that caused it", () => {
    const at = (rule: string) => flawed.findings.find((f) => f.rule === rule)?.location;
    expect(at("db/rls-disabled")).toEqual({ file: "db/flaws/0900_rush_week.sql", line: 5 });
    expect(at("db/view-bypasses-rls")).toEqual({ file: "db/flaws/0900_rush_week.sql", line: 29 });
    expect(at("db/public-bucket")).toEqual({ file: "db/flaws/0900_rush_week.sql", line: 38 });
  });
});

describe("the suggested fixes", () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "preflight-fixes-"));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("close every finding when fixes.sql is applied as one more migration", async () => {
    cpSync(join(example, "db"), join(dir, "db"), { recursive: true });
    const f = loadConfig(join(example, "preflight.flawed.yml"));
    const before = await runDb(f.config.db!, dir);
    expect(before.findings.length).toBeGreaterThan(0);

    // The same file `--out` writes, applied as one more migration.
    const fixes = writeReports(join(dir, "out"), {
      name: "Rent Ledger",
      startedAt: "",
      finishedAt: new Date().toISOString(),
      version: "test",
      results: [before],
    }).find((f) => f.endsWith("fixes.sql"));
    mkdirSync(join(dir, "db/fixes"));
    cpSync(fixes!, join(dir, "db/fixes/0901_preflight_fixes.sql"));
    const after = await runDb({ ...f.config.db!, migrations: [...f.config.db!.migrations, "db/fixes"] }, dir);
    expect(after.findings.map((x) => `${x.rule} ${x.target}`)).toEqual([]);
  });
});
