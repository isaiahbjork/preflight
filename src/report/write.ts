import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { allFindings, type RunReport } from "../findings.ts";
import type { Scorecard } from "../scorecard.ts";
import { toHtml, type HtmlOptions } from "./html.ts";
import { toSarif } from "./sarif.ts";

/**
 * Writes report.json, report.sarif and report.html into `dir`, plus fixes.sql when there are database
 * findings: every suggested fix in one file, to review and add as a migration. Returns the paths.
 */
export function writeReports(
  dir: string,
  report: RunReport,
  card?: Scorecard,
  html: HtmlOptions = {},
): string[] {
  mkdirSync(dir, { recursive: true });
  const files = {
    "report.json": JSON.stringify(card ? { ...report, scorecard: card } : report, null, 2) + "\n",
    "report.sarif": JSON.stringify(toSarif(report), null, 2) + "\n",
    "report.html": toHtml(report, { ...html, scorecard: card }),
    ...fixesSql(report),
  };
  return Object.entries(files).map(([name, content]) => {
    const path = join(dir, name);
    writeFileSync(path, content);
    return path;
  });
}

function fixesSql(report: RunReport): Record<string, string> {
  const db = allFindings(report).filter((f) => f.rule.startsWith("db/") && !f.accepted);
  if (db.length === 0) return {};
  const parts = db.map((f) => `-- ${f.rule}: ${f.target}\n${f.fix}`);
  const head = `-- Fixes preflight suggests for ${report.name}, ${report.finishedAt.slice(0, 10)}.\n-- Read each one before you apply it: they are written against the schema preflight found.\n`;
  return { "fixes.sql": `${head}\n${parts.join("\n\n")}\n` };
}
