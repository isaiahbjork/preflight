import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { RunReport } from "../findings.ts";
import type { Scorecard } from "../scorecard.ts";
import { toHtml, type HtmlOptions } from "./html.ts";
import { toSarif } from "./sarif.ts";

/** Writes report.json, report.sarif and report.html into `dir`. Returns their paths. */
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
  };
  return Object.entries(files).map(([name, content]) => {
    const path = join(dir, name);
    writeFileSync(path, content);
    return path;
  });
}
