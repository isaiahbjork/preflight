import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { ConfigError, loadConfig } from "../src/config.ts";
import { runDb } from "../src/db/index.ts";

const dir = mkdtempSync(join(tmpdir(), "preflight-config-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const write = (name: string, text: string) => {
  writeFileSync(join(dir, name), text);
  return join(dir, name);
};

describe("loadConfig", () => {
  it("loads the example and fills ${VAR:-default}", () => {
    const { config } = loadConfig("examples/rent-ledger/preflight.yml", {});
    expect(config.api?.base_url).toBe("http://127.0.0.1:4317");
    expect(config.db?.users?.a.tenant).toBe("11111111-1111-4111-8111-111111111111");
    expect(config.safety.max_requests).toBe(800);
  });

  it("follows extends and replaces lists rather than merging them", () => {
    const { config } = loadConfig("examples/rent-ledger/preflight.flawed.yml", {
      RENT_LEDGER_URL: "http://localhost:9",
    });
    expect(config.db?.migrations).toEqual(["db/migrations", "db/flaws"]);
    // Inherited paths are anchored to the parent's folder (here the same one).
    expect(config.db?.seed).toBe(resolve("examples/rent-ledger/db/seed.sql"));
    expect(config.api?.base_url).toBe("http://localhost:9");
    expect(config.api?.identities.a_readonly).toBeDefined();
  });

  it("names a missing environment variable", () => {
    const path = write("env.yml", "name: x\ndb:\n  migrations: [m]\n  seed: ${SEED_FILE}\n");
    expect(() => loadConfig(path, {})).toThrow(/uses \$\{SEED_FILE\}, which is not set/);
  });

  it("points at the exact key that's wrong", () => {
    const path = write("bad.yml", "name: x\ndb:\n  migrations: []\n  tenant_column: org_id\n");
    let message = "";
    try {
      loadConfig(path, {});
    } catch (error) {
      expect(error).toBeInstanceOf(ConfigError);
      message = (error as Error).message;
    }
    expect(message).toContain("db.migrations:");
    expect(message).toMatch(/db: Unrecognized key.*tenant_column/);
  });

  it("keeps an extended config's paths relative to its own folder, and takes absolute paths", async () => {
    const child = join(dir, "elsewhere");
    mkdirSync(child, { recursive: true });
    writeFileSync(
      join(child, "preflight.yml"),
      `extends: ${resolve("examples/rent-ledger/preflight.yml")}\nname: Rent Ledger, from another folder\n`,
    );
    const loaded = loadConfig(join(child, "preflight.yml"));
    expect(loaded.config.db!.migrations).toEqual([resolve("examples/rent-ledger/db/migrations")]);
    const result = await runDb(loaded.config.db!, loaded.dir);
    expect(result.findings).toEqual([]);
  });

  it("refuses an extends loop", () => {
    write("a.yml", "extends: b.yml\nname: a\n");
    const b = write("b.yml", "extends: a.yml\nname: b\n");
    expect(() => loadConfig(b, {})).toThrow(/loops back/);
  });
});
