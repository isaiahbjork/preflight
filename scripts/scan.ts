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
import { readExpected, score } from "../src/scorecard.ts";

const example = "examples/rent-ledger";
const expected = readExpected(join(example, "expected.yaml"));
let failed = false;

for (const build of ["flawed", "fixed"] as const) {
  const server = await startRentLedger({ flawed: build === "flawed" });
  try {
    const config = loadConfig(join(example, build === "flawed" ? "preflight.flawed.yml" : "preflight.yml"), {
      ...process.env,
      RENT_LEDGER_URL: server.url,
    });
    const report = await run(config, ["db", "api"]);
    const card = score(allFindings(report), build === "flawed" ? expected : []);
    console.log(`\n=== ${build} build ===\n${toText(report, build === "flawed" ? card : undefined)}`);
    writeReports(join("reports", `rent-ledger-${build}`), report, build === "flawed" ? card : undefined);
    const ok = card.missed.length === 0 && card.unexpected.length === 0;
    if (!ok) {
      failed = true;
      for (const m of card.missed) console.log(`MISSED ${m.id}: ${m.rule} ${m.target}`);
      for (const u of card.unexpected) console.log(`UNEXPECTED ${u.rule} ${u.target}`);
    }
  } finally {
    await server.stop();
  }
}

console.log(
  failed ? "\nscan: FAILED" : "\nscan: flawed build 17 of 17 found, 0 unexpected; fixed build clean",
);
process.exitCode = failed ? 1 : 0;
