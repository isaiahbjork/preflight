/**
 * npm run vampi: runs preflight against VAmPI (fetched by scripts/vampi-setup.sh) twice, with VAmPI's
 * vulnerable switch on and off, each on a fresh database bound to 127.0.0.1. Scores both against
 * examples/vampi/expected.yaml and writes reports/vampi-{vulnerable,secure}/. Exit 1 on any miss or extra.
 */
import { spawn } from "node:child_process";
import { existsSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { loadConfig } from "../src/config.ts";
import { allFindings } from "../src/findings.ts";
import { toText } from "../src/report/text.ts";
import { writeReports } from "../src/report/write.ts";
import { run } from "../src/run.ts";
import { passed, readExpected, score } from "../src/scorecard.ts";

const src = ".vampi/src";
const python = resolve(".vampi/venv/bin/python");
if (!existsSync(python) || !existsSync(src)) {
  console.error("VAmPI isn't set up. Run scripts/vampi-setup.sh first (needs git and Python 3.10 or later).");
  process.exit(2);
}

const expected = readExpected("examples/vampi/expected.yaml");
const port = Number(process.env.VAMPI_PORT ?? 5002);
const url = `http://127.0.0.1:${port}`;
let failed = false;

for (const mode of ["vulnerable", "secure"] as const) {
  rmSync(join(src, "database/database.db"), { force: true });
  const app = spawn(python, ["-c", `import config; config.vuln_app.run(host="127.0.0.1", port=${port})`], {
    cwd: src,
    env: { ...process.env, vulnerable: mode === "vulnerable" ? "1" : "0", tokentimetolive: "3600" },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let log = "";
  app.stderr.on("data", (d: Buffer) => (log += d.toString()));
  try {
    await waitFor(`${url}/`, () => log);
    // Setup of our own local copy, not part of the probe: VAmPI creates its tables on /createdb.
    await fetch(`${url}/createdb`);
    const loaded = loadConfig("examples/vampi/preflight.yml", { ...process.env, VAMPI_URL: url });
    loaded.config.name = `VAmPI, ${mode} mode`;
    const report = await run(loaded, ["api"]);
    const card = score(allFindings(report), expected, { mode });
    console.log(`\n=== VAmPI, ${mode} mode ===\n${toText(report, card)}`);
    writeReports(join("reports", `vampi-${mode}`), report, card);
    if (!passed(card)) {
      failed = true;
      for (const m of card.missed) console.log(`MISSED ${m.id}: ${m.rule} ${m.target}`);
      for (const u of card.unexpected) console.log(`UNEXPECTED ${u.rule} ${u.target}`);
    }
  } finally {
    app.kill();
  }
}
console.log(
  failed
    ? "\nvampi: FAILED"
    : "\nvampi: every documented flaw preflight tests for was found, in both modes, and nothing else",
);
process.exitCode = failed ? 1 : 0;

async function waitFor(target: string, log: () => string): Promise<void> {
  for (let i = 0; i < 100; i++) {
    try {
      await fetch(target);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  throw new Error(`VAmPI didn't start on ${target}:\n${log()}`);
}
