import { join } from "node:path";
import type { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startRentLedger } from "../examples/rent-ledger/api/start.ts";
import { runApi } from "../src/api/index.ts";
import { loadConfig } from "../src/config.ts";
import type { ProbeResult } from "../src/findings.ts";
import { readExpected, score } from "../src/scorecard.ts";

const example = "examples/rent-ledger";
const expected = readExpected(join(example, "expected.yaml"));

const TABLES = ["orgs", "memberships", "properties", "leases", "payments", "tickets"];

/** Every row in every table, so a run can be shown to leave the app's own data exactly as it was. */
async function snapshot(db: PGlite): Promise<Record<string, string[]>> {
  const out: Record<string, string[]> = {};
  for (const t of TABLES)
    out[t] = (await db.query(`select * from public.${t}`)).rows.map((r) => JSON.stringify(r));
  return out;
}

for (const build of ["flawed", "fixed"] as const) {
  describe(`preflight api on Rent Ledger, ${build} build`, () => {
    let server: Awaited<ReturnType<typeof startRentLedger>>;
    let result: ProbeResult;
    let before: Record<string, string[]>;

    beforeAll(async () => {
      server = await startRentLedger({ flawed: build === "flawed" });
      before = await snapshot(server.db);
      const { config, dir } = loadConfig(
        join(example, build === "flawed" ? "preflight.flawed.yml" : "preflight.yml"),
        {
          RENT_LEDGER_URL: server.url,
        },
      );
      result = await runApi(config.api!, dir, config.safety);
    });
    afterAll(() => server.stop());

    if (build === "flawed") {
      it("finds all eight planted API flaws and nothing else", () => {
        const card = score(result.findings, expected, { sections: ["api"] });
        expect(card.missed.map((m) => m.id)).toEqual([]);
        expect(card.unexpected.map((f) => `${f.rule} ${f.target}`)).toEqual([]);
      });

      it("confirms a cross-tenant write through the owner's own read", () => {
        const f = result.findings.find((x) => x.rule === "api/cross-tenant-write")!;
        expect(f.evidence.map((e) => e.label)).toEqual([
          expect.stringMatching(/^As tenant B: created canary ticket /),
          "As tenant A: PATCH /tickets/{id}",
          "As tenant B: the owner's own read shows the change",
        ]);
        expect(f.repro).toContain("Authorization: Bearer $TOKEN_A");
      });
    } else {
      it("reports nothing, after running every check on every resource", () => {
        expect(result.findings).toEqual([]);
        expect(result.coverage.filter((c) => c.skipped)).toEqual([]);
        expect(result.coverage.find((c) => c.target === "leases")?.checks).toHaveLength(7);
      });
    }

    it("deletes every canary it created and leaves the app's own rows as they were", async () => {
      expect(result.stats["canaries deleted"]).toBe(result.stats["canary records"]);
      const after = await snapshot(server.db);
      for (const t of TABLES) {
        expect(after[t], t).toEqual(expect.arrayContaining(before[t]!));
        const added = after[t]!.filter((r) => !before[t]!.includes(r));
        // The only thing left is the sign-up account from the privilege check, which the notes name.
        if (build === "flawed" && (t === "orgs" || t === "memberships")) expect(added).toHaveLength(1);
        else expect(added, t).toEqual([]);
      }
      if (build === "flawed")
        expect(result.notes.join(" ")).toMatch(/Created a sign-up account preflight-\w+-\d+@example\.test/);
    });

    it("never puts a password or token in the evidence", () => {
      const text = JSON.stringify(result);
      expect(text).not.toMatch(/harbor-lane-owner-local|birchwood-owner-local|eyJhbGci/);
    });
  });
}

describe("a run that stops early", () => {
  // Budgets that run out while canaries are being created, mid-probe, and during the deletes.
  it.each([7, 9, 25, 43, 49])("still deletes its canaries at a budget of %i, and says so", async (budget) => {
    const server = await startRentLedger({ flawed: budget > 40 });
    try {
      const before = await snapshot(server.db);
      const { config, dir } = loadConfig(
        join(example, budget > 40 ? "preflight.flawed.yml" : "preflight.yml"),
        {
          RENT_LEDGER_URL: server.url,
        },
      );
      const run = runApi(config.api!, dir, { ...config.safety, max_requests: budget });
      await expect(run).rejects.toThrow(new RegExp(`request budget of ${budget} used up`));
      await expect(run).rejects.toThrow(
        /Every canary record it had created \(\d+\) was deleted|before it created any/,
      );
      const after = await snapshot(server.db);
      // The flawed build's sign-up check may have made its throwaway account; nothing else may remain.
      for (const t of TABLES) {
        const added = after[t]!.filter((r) => !before[t]!.includes(r));
        expect(added.length, t).toBeLessThanOrEqual(t === "orgs" || t === "memberships" ? 1 : 0);
      }
    } finally {
      await server.stop();
    }
  });
});
