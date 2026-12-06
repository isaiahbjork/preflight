import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.ts";

async function exitCode(args: string[]): Promise<number> {
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  const err = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    return await main(args);
  } finally {
    log.mockRestore();
    err.mockRestore();
  }
}

describe("cli exit codes", () => {
  it("2 for usage and config errors", async () => {
    expect(await exitCode([])).toBe(2);
    expect(await exitCode(["scan"])).toBe(2);
    expect(await exitCode(["db", "-c", "nope.yml"])).toBe(2);
    expect(await exitCode(["db", "-c", "examples/rent-ledger/preflight.yml", "--fail-on", "severe"])).toBe(2);
    // A section the config doesn't have, or a config with neither, is an error, never "no findings".
    expect(await exitCode(["db", "-c", "test/fixtures/task-board/preflight.yml"])).toBe(2);
    const dir = mkdtempSync(join(tmpdir(), "preflight-cli-"));
    writeFileSync(join(dir, "preflight.yml"), "name: Nothing to run\n");
    expect(await exitCode(["run", "-c", join(dir, "preflight.yml")])).toBe(2);
    rmSync(dir, { recursive: true, force: true });
  });

  it("0 on a clean database, 1 on findings, and --expect gates on the planted list", async () => {
    expect(await exitCode(["db", "-c", "examples/rent-ledger/preflight.yml"])).toBe(0);
    expect(await exitCode(["db", "-c", "examples/rent-ledger/preflight.flawed.yml"])).toBe(1);
    expect(
      await exitCode([
        "db",
        "-c",
        "examples/rent-ledger/preflight.flawed.yml",
        "--expect",
        "examples/rent-ledger/expected.yaml",
      ]),
    ).toBe(0);
  });

  it("refuses a host that isn't localhost before sending anything", async () => {
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    process.env.RENT_LEDGER_URL = "https://rent-ledger.example.com";
    try {
      expect(await main(["api", "-c", "examples/rent-ledger/preflight.yml"])).toBe(2);
      expect(err.mock.calls.flat().join(" ")).toMatch(/rent-ledger\.example\.com is not localhost/);
    } finally {
      delete process.env.RENT_LEDGER_URL;
      err.mockRestore();
    }
  });
});
