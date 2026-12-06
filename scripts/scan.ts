/**
 * npm run scan: runs preflight against both Rent Ledger builds, start to finish, and scores the result.
 * The flawed build must report every planted flaw in examples/rent-ledger/expected.yaml and nothing else;
 * the fixed build must report nothing. Reports go to reports/rent-ledger-{flawed,fixed}/.
 * Exit code 1 if either fails, so CI can gate on it.
 */
import { join } from "node:path";
import { startRentLedger } from "../examples/rent-ledger/api/start.ts";
import { loadConfig } from "../src/config.ts";
import { allFindings } from "../src/findings.ts";
import { toText } from "../src/report/text.ts";
import { writeReports } from "../src/report/write.ts";
import { run } from "../src/run.ts";
import { passed, readExpected, score } from "../src/scorecard.ts";

const example = "examples/rent-ledger";
const expected = readExpected(join(example, "expected.yaml"));
let failed = false;
const summary: string[] = [];

for (const build of ["flawed", "fixed"] as const) {
  // The ports `npm run rent-ledger` uses for each build, so published repro lines work as printed.
  const server = await startRentLedger({
    flawed: build === "flawed",
    port: build === "flawed" ? 4318 : 4317,
  });
  try {
    const config = loadConfig(join(example, build === "flawed" ? "preflight.flawed.yml" : "preflight.yml"), {
      ...process.env,
      RENT_LEDGER_URL: server.url,
    });
    const report = await run(config, ["db", "api"]);
    const card = score(allFindings(report), build === "flawed" ? expected : { ...expected, flaws: [] });
    console.log(`\n=== ${build} build ===\n${toText(report, build === "flawed" ? card : undefined)}`);
    writeReports(join("reports", `rent-ledger-${build}`), report, build === "flawed" ? card : undefined);
    summary.push(
      build === "flawed"
        ? `flawed build ${card.found.length} of ${card.found.length + card.missed.length} found, ${card.unexpected.length} unexpected`
        : `fixed build ${card.unexpected.length === 0 ? "clean" : `${card.unexpected.length} findings`}`,
    );
    if (!passed(card)) {
      failed = true;
      for (const m of card.missed) console.log(`MISSED ${m.id}: ${m.rule} ${m.target}`);
      for (const u of card.unexpected) console.log(`UNEXPECTED ${u.rule} ${u.target}`);
    }
  } finally {
    await server.stop();
  }
}

console.log(`\nscan: ${failed ? "FAILED: " : ""}${summary.join("; ")}`);
process.exitCode = failed ? 1 : 0;
