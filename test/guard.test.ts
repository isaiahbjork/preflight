import { describe, expect, it } from "vitest";
import { ATTESTATION } from "../src/config.ts";
import { Guard, GuardError } from "../src/guard.ts";

const safety = (over: Partial<ConstructorParameters<typeof Guard>[0]> = {}) => ({
  allow_hosts: [],
  max_requests: 800,
  requests_per_second: 10,
  ...over,
});

describe("Guard", () => {
  it("allows loopback hosts and refuses anything else by default", () => {
    const g = new Guard(safety());
    for (const url of ["http://localhost:3000/x", "http://127.0.0.1/x", "http://[::1]:8080/x"]) {
      expect(() => g.checkUrl(url)).not.toThrow();
    }
    expect(() => g.checkUrl("https://api.example.com/leases")).toThrow(/not localhost/);
    expect(() => g.checkUrl("http://localhost.example.com/")).toThrow(GuardError);
  });

  it("allows a listed host only with the attestation, word for word", () => {
    expect(() => new Guard(safety({ allow_hosts: ["staging.example.com"] }))).toThrow(
      /attestation must read exactly/,
    );
    expect(
      () => new Guard(safety({ allow_hosts: ["staging.example.com"], attestation: "yes it's mine" })),
    ).toThrow(GuardError);
    const g = new Guard(safety({ allow_hosts: ["Staging.Example.com"], attestation: ATTESTATION }));
    expect(() => g.checkUrl("https://staging.example.com/leases")).not.toThrow();
    expect(() => g.checkUrl("https://prod.example.com/leases")).toThrow(GuardError);
  });

  it("refuses writes to any record the run didn't create", () => {
    const g = new Guard(safety());
    g.addCanary("c-1");
    expect(() => g.checkWrite("GET", ["someone-elses"])).not.toThrow();
    expect(() => g.checkWrite("PATCH", ["c-1"])).not.toThrow();
    expect(() => g.checkWrite("DELETE", ["someone-elses"])).toThrow(/only writes to records it created/);
    expect(() => g.checkWrite("POST", ["c-1", "someone-elses"])).toThrow(GuardError);
  });

  it("refuses a canary id under a parent the run didn't create it under", () => {
    const g = new Guard(safety());
    // Task numbers repeat per project: project 7 and task 7 are both canaries, but task 7 lives in project 1.
    g.addCanary("1", { resource: "projects", values: ["1"] });
    g.addCanary("7", { resource: "projects", values: ["7"] });
    g.addCanary("7", { resource: "tasks", values: ["1", "7"] });
    expect(() => g.checkWrite("DELETE", ["1", "7"], "tasks")).not.toThrow();
    expect(() => g.checkWrite("DELETE", ["7", "7"], "tasks")).toThrow(/created no record at that path/);
    expect(() => g.checkWrite("POST", ["7"], "projects")).not.toThrow();
  });

  it("holds back one request per canary so cleanup can always run", async () => {
    const g = new Guard(safety({ max_requests: 3 }));
    const send = async () => "ok";
    g.reserveForCleanup(2);
    await g.schedule(send);
    await expect(g.schedule(send)).rejects.toThrow(/used up .*2 held back to delete the canaries/);
    g.beginCleanup();
    await expect(g.schedule(send)).resolves.toBe("ok");
    await expect(g.schedule(send)).resolves.toBe("ok");
    await expect(g.schedule(send)).rejects.toThrow(/request budget of 3 used up/);
  });

  it("sends one request at a time, paced, within the budget", async () => {
    let now = 0;
    const waits: number[] = [];
    const g = new Guard(
      safety({ requests_per_second: 4, max_requests: 3 }),
      () => now,
      async (ms) => {
        waits.push(ms);
        now += ms;
      },
    );
    let running = 0;
    let most = 0;
    const send = async () => {
      running += 1;
      most = Math.max(most, running);
      await Promise.resolve();
      running -= 1;
      return "ok";
    };
    await Promise.all([g.schedule(send), g.schedule(send), g.schedule(send)]);
    expect(most).toBe(1);
    expect(waits).toEqual([250, 250]);
    await expect(g.schedule(send)).rejects.toThrow(/budget of 3/);
    expect(g.requestsSent).toBe(3);
  });
});
