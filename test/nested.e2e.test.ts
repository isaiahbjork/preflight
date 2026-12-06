import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runApi } from "../src/api/index.ts";
import { loadConfig } from "../src/config.ts";
import type { ProbeResult } from "../src/findings.ts";
import { writeReports } from "../src/report/write.ts";
import { ACCOUNTS, startTaskBoard } from "./fixtures/task-board/app.ts";

const fixture = "test/fixtures/task-board";

describe("preflight api on Task Board (nested routes, ids that repeat per parent)", () => {
  let server: Awaited<ReturnType<typeof startTaskBoard>>;
  let result: ProbeResult;
  let out: string;

  beforeAll(async () => {
    server = await startTaskBoard();
    const { config, dir } = loadConfig(join(fixture, "preflight.yml"), { TASK_BOARD_URL: server.url });
    result = await runApi(config.api!, dir, config.safety);
    out = mkdtempSync(join(tmpdir(), "preflight-task-board-"));
    writeReports(out, {
      name: "Task Board",
      startedAt: "",
      finishedAt: new Date().toISOString(),
      version: "test",
      results: [result],
    });
  });
  afterAll(async () => {
    await server.stop();
    if (out) rmSync(out, { recursive: true, force: true });
  });

  it("finds the two planted flaws and nothing else", () => {
    expect(result.findings.map((f) => `${f.rule} ${f.target}`).sort()).toEqual([
      "api/credential-exposed GET /debug/users",
      "api/cross-tenant-read GET /projects/{projectId}/tasks/{taskId}",
    ]);
  });

  it("puts the parent's id in the parent's place", () => {
    // Both tenants' first task is number 1. Reaching B's marker means the path named B's project.
    const read = result.findings.find((f) => f.rule === "api/cross-tenant-read")!;
    expect(read.evidence.at(-1)?.sent).toMatch(/^GET \/projects\/\d+\/tasks\/1$/);
    expect(read.evidence[0]!.label).toMatch(/^As tenant B: created canary task 1$/);
  });

  it("deletes every canary, nested ones included", () => {
    expect(result.stats["canaries deleted"]).toBe(result.stats["canary records"]);
    expect(server.projects.size).toBe(0);
  });

  it("keeps every password, token and JWT out of the written reports, at any depth", () => {
    const text = ["report.json", "report.html", "report.sarif"]
      .map((f) => readFileSync(join(out, f), "utf8"))
      .join("\n");
    for (const a of Object.values(ACCOUNTS)) expect(text).not.toContain(a.password);
    expect(text).not.toMatch(/eyJhbGci/);
    const leak = result.findings.find((f) => f.rule === "api/credential-exposed")!;
    // Trimmed to the record that holds B's credentials: A's and Cy's accounts aren't shown at all.
    expect(leak.evidence[0]!.received).toContain(ACCOUNTS.ben.email);
    expect(leak.evidence[0]!.received).not.toContain(ACCOUNTS.cy.email);
  });

  it("gives a repro line that runs as written, with the token from the environment", async () => {
    const read = result.findings.find((f) => f.rule === "api/cross-tenant-read")!;
    // Recreate the leak (the run deleted its canaries), then run the repro line through a shell.
    const signIn = async (who: keyof typeof ACCOUNTS) => {
      const { email, password } = ACCOUNTS[who];
      const res = await fetch(`${server.url}/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      return ((await res.json()) as { token: string }).token;
    };
    const [a, b] = [await signIn("ana"), await signIn("ben")];
    const post = (path: string, token: string, body: object) =>
      fetch(server.url + path, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify(body),
      }).then((r) => r.json() as Promise<{ id: string }>);
    const project = await post("/projects", b, { name: "B's project" });
    await post(`/projects/${project.id}/tasks`, b, { title: "B's task" });

    const repro = read.repro.replace(/\/projects\/\d+\/tasks\/1'/, `/projects/${project.id}/tasks/1'`);
    // Asynchronously: the server runs in this process, so a blocking call would never get an answer.
    const { stdout: output } = await promisify(execFile)("sh", ["-c", repro], {
      env: { ...process.env, TOKEN_A: a },
      timeout: 10_000,
    });
    expect(output).toMatch(/^HTTP\/1\.1 200/);
    expect(output).toContain("B's task");
  });
});
