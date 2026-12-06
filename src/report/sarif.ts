import { allFindings, type RunReport, type Severity } from "../findings.ts";
import { RULES, RULE_IDS } from "../rules.ts";

const LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

/** GitHub code scanning sorts security results by this score. */
const SCORE: Record<Severity, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0" };

/** SARIF 2.1.0, for GitHub code scanning (`github/codeql-action/upload-sarif`). Accepted findings are suppressed. */
export function toSarif(report: RunReport): object {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "preflight",
            version: report.version,
            informationUri: "https://github.com/isaiahbjork/preflight",
            rules: RULE_IDS.map((id) => ({
              id,
              name: id.replace(/[/-](\w)/g, (_, c: string) => c.toUpperCase()),
              shortDescription: { text: RULES[id].title },
              fullDescription: { text: RULES[id].why },
              help: { text: RULES[id].why },
              defaultConfiguration: { level: LEVEL[RULES[id].severity] },
              properties: {
                "security-severity": SCORE[RULES[id].severity],
                tags: ["security", "multi-tenant"],
              },
            })),
          },
        },
        results: allFindings(report).map((f) => ({
          ruleId: f.rule,
          level: LEVEL[f.severity],
          message: { text: `${f.title}. ${f.detail}\n\nFix:\n${f.fix}` },
          ...(f.location
            ? {
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: f.location.file, uriBaseId: "%SRCROOT%" },
                      region: { startLine: f.location.line },
                    },
                  },
                ],
              }
            : {}),
          partialFingerprints: { preflightFinding: f.id },
          properties: { target: f.target, "security-severity": SCORE[f.severity] },
          ...(f.accepted ? { suppressions: [{ kind: "external", justification: f.accepted }] } : {}),
        })),
      },
    ],
  };
}
