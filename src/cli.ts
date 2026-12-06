#!/usr/bin/env node
import { existsSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { ConfigError, loadConfig } from "./config.ts";
import { allFindings, SEVERITY_ORDER, type Severity } from "./findings.ts";
import { GuardError } from "./guard.ts";
import { RULE_IDS, RULES } from "./rules.ts";
import { run, type Section } from "./run.ts";
import { toText } from "./report/text.ts";
import { writeReports } from "./report/write.ts";
import { passed, readExpected, score } from "./scorecard.ts";

const HELP = `preflight: check that one customer can't see another customer's data, before launch.

Usage: preflight <command> [options]

Commands:
  db       Rebuild the database from its migrations in PGlite, run the catalog rules, then
           act as two test users on every table whose rows belong to a tenant or a user.
  api      Probe the API as two tenants, a read-only member and a signed-out caller,
           using only records the run creates.
  run      Both, for the sections preflight.yml has.
  rules    List every rule.

Options:
  -c, --config <file>   preflight.yml to use (default: ./preflight.yml)
  -o, --out <dir>       also write report.json, report.sarif and report.html there
      --expect <file>   score against a list of known flaws; fail on any miss or extra
      --mode <name>     with --expect: only the flaws listed for this build of the app
      --fail-on <sev>   exit 1 when an open finding is this severe or worse
                        (critical, high, medium, low; default: low)
  -h, --help

Exit codes: 0 clean, 1 findings (or a failed --expect), 2 a config or usage error.
`;

export async function main(argv: string[]): Promise<number> {
  let args;
  try {
    args = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        config: { type: "string", short: "c", default: "preflight.yml" },
        out: { type: "string", short: "o" },
        expect: { type: "string" },
        mode: { type: "string" },
        "fail-on": { type: "string", default: "low" },
        help: { type: "boolean", short: "h" },
      },
    });
  } catch (error) {
    console.error(`${(error as Error).message}\n\n${HELP}`);
    return 2;
  }
  const { values, positionals } = args;
  const command = positionals[0];
  if (values.help || !command) {
    console.log(HELP);
    return values.help ? 0 : 2;
  }
  if (command === "rules") {
    for (const id of RULE_IDS)
      console.log(`${RULES[id].severity.padEnd(9)} ${id.padEnd(30)} ${RULES[id].title}`);
    return 0;
  }
  if (!["db", "api", "run"].includes(command)) {
    console.error(`Unknown command "${command}".\n\n${HELP}`);
    return 2;
  }
  const failOn = values["fail-on"] as Severity;
  if (!SEVERITY_ORDER.includes(failOn)) {
    console.error(`--fail-on must be one of ${SEVERITY_ORDER.join(", ")}`);
    return 2;
  }
  if (!existsSync(values.config)) {
    console.error(
      `No config at ${values.config}. Pass one with --config, or see examples/rent-ledger/preflight.yml.`,
    );
    return 2;
  }

  try {
    const loaded = loadConfig(values.config);
    const sections: Section[] =
      command === "run"
        ? (["db", "api"] as const).filter((s) => loaded.config[s] !== undefined)
        : [command as Section];
    const report = await run(loaded, sections);
    const card = values.expect
      ? score(allFindings(report), readExpected(values.expect), {
          sections,
          ...(values.mode ? { mode: values.mode } : {}),
        })
      : undefined;
    console.log(toText(report, card));
    if (values.out) {
      const files = writeReports(values.out, report, card);
      console.log(`\nWrote ${files.join(", ")}`);
    }
    if (card) return passed(card) ? 0 : 1;
    const limit = SEVERITY_ORDER.indexOf(failOn);
    const failing = allFindings(report).filter(
      (f) => !f.accepted && SEVERITY_ORDER.indexOf(f.severity) <= limit,
    );
    return failing.length > 0 ? 1 : 0;
  } catch (error) {
    if (error instanceof ConfigError || error instanceof GuardError) {
      console.error(error.message);
      return 2;
    }
    if (error instanceof Error && ["MigrationError", "OpenApiError", "TargetError"].includes(error.name)) {
      console.error(`${error.name}: ${error.message}`);
      return 2;
    }
    // Anything else is a failed run, never a finding: exit 1 would read as "found something" in CI.
    console.error(error instanceof Error ? (error.stack ?? error.message) : String(error));
    return 2;
  }
}

// Run when executed directly (node, tsx, or the npm bin symlink), not when imported by the tests.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2));
}
