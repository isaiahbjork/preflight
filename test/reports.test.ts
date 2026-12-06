import { describe, expect, it } from "vitest";
import { finding, type RunReport } from "../src/findings.ts";
import { toHtml } from "../src/report/html.ts";
import { toSarif } from "../src/report/sarif.ts";

const report: RunReport = {
  name: "Sample <app>",
  startedAt: "2026-12-06T18:00:00.000Z",
  finishedAt: "2026-12-06T18:00:05.000Z",
  version: "0.1.0",
  results: [
    {
      kind: "api",
      findings: [
        finding({
          rule: "api/cross-tenant-read",
          title: "Tenant A can read tenant B's lease through GET /leases/{id}",
          target: "GET /leases/{id}",
          detail: "detail",
          evidence: [
            {
              label: "As tenant A",
              sent: "GET /leases/1",
              received: `200 {"note":"<script>alert(1)</script>"}`,
            },
          ],
          repro: "curl -i 'http://localhost/leases/1'",
          fix: "scope it",
          location: { file: "api/openapi.yaml", line: 12 },
        }),
        {
          ...finding({
            rule: "api/signed-out-read",
            title: "t",
            target: "GET /x",
            detail: "",
            evidence: [],
            repro: "",
            fix: "",
          }),
          accepted: "public by design",
        },
      ],
      coverage: [],
      notes: [],
      stats: { requests: 1 },
    },
  ],
};

describe("reports", () => {
  it("escapes everything a response put in the HTML", () => {
    const html = toHtml(report);
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("Sample &lt;app&gt;");
  });

  it("writes SARIF that code scanning accepts: rules, levels, locations, suppressions", () => {
    const sarif = toSarif(report) as {
      runs: { tool: { driver: { rules: { id: string }[] } }; results: Record<string, any>[] }[];
    };
    const [run] = sarif.runs;
    expect(run!.tool.driver.rules.map((r) => r.id)).toContain("api/cross-tenant-read");
    const [open, accepted] = run!.results;
    expect(open!.level).toBe("error");
    expect(open!.locations[0].physicalLocation).toEqual({
      artifactLocation: { uri: "api/openapi.yaml", uriBaseId: "%SRCROOT%" },
      region: { startLine: 12 },
    });
    expect(open!.properties["security-severity"]).toBe("9.5");
    expect(accepted!.suppressions).toEqual([{ kind: "external", justification: "public by design" }]);
  });
});
