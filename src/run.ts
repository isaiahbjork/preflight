import { readFileSync } from "node:fs";
import { relative, resolve } from "node:path";
import { API_NOT_COVERED, runApi } from "./api/index.ts";
import { ConfigError, type LoadedConfig } from "./config.ts";
import { DB_NOT_COVERED, runDb } from "./db/index.ts";
import { applyIgnores, type Finding, type ProbeResult, type RunReport } from "./findings.ts";

export const VERSION = "0.1.0";

export type Section = "db" | "api";

/** Runs the requested sections of a loaded config and returns one report, paths relative to `root`. */
export async function run(
  loaded: LoadedConfig,
  sections: Section[],
  root = process.cwd(),
): Promise<RunReport> {
  const { config, dir } = loaded;
  const startedAt = new Date().toISOString();
  const results: ProbeResult[] = [];
  if (sections.length === 0) throw new ConfigError(`${loaded.path} has neither a "db" nor an "api" section`);
  for (const section of sections) {
    if (section === "db") {
      if (!config.db) throw new ConfigError(`${loaded.path} has no "db" section`);
      const r = await runDb(config.db, dir);
      r.notes.push(...DB_NOT_COVERED);
      results.push(r);
    } else {
      if (!config.api) throw new ConfigError(`${loaded.path} has no "api" section`);
      const r = await runApi(config.api, dir, config.safety);
      pinToOpenApi(r.findings, resolve(dir, config.api.openapi));
      r.notes.push(...API_NOT_COVERED);
      results.push(r);
    }
  }
  const findings = results.flatMap((r) => r.findings);
  for (const f of findings) {
    if (f.location) f.location.file = relative(root, resolve(dir, f.location.file));
  }
  const unused = applyIgnores(findings, config.ignore);
  for (const u of unused) results[0]?.notes.push(`ignore entry matched nothing: ${u.rule} ${u.target}`);
  return { name: config.name, startedAt, finishedAt: new Date().toISOString(), version: VERSION, results };
}

/** API findings point at their route in the OpenAPI file, so code scanning can show them in place. */
function pinToOpenApi(findings: Finding[], file: string): void {
  const lines = readFileSync(file, "utf8").split("\n");
  for (const f of findings) {
    const path = f.target.split(" ")[1];
    if (!path) continue;
    const index = lines.findIndex((l) => l.trim() === `${path}:` || l.trim() === `"${path}":`);
    if (index >= 0) f.location = { file, line: index + 1 };
  }
}
