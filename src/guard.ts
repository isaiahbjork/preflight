import { ATTESTATION, type SafetyConfig } from "./config.ts";

export class GuardError extends Error {
  override name = "GuardError";
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

/**
 * The rails every outgoing request passes through. They are enforced here, in one place, rather than left
 * to each probe:
 * - only loopback hosts, unless the config lists the host and carries the ownership attestation word for word;
 * - one request at a time, no faster than `requests_per_second`;
 * - a hard request budget per run, with part of it held back so the run can always delete its canaries;
 * - writes and deletes only to records this run created (canaries).
 */
export class Guard {
  private readonly allowed: Set<string>;
  private readonly interval: number;
  private chain: Promise<unknown> = Promise.resolve();
  private last = Number.NEGATIVE_INFINITY;
  private sent = 0;
  private reserved = 0;
  private cleaning = false;
  private readonly canaries = new Set<string>();
  /** Every list of path values that names a canary ("tasks", project id, task id), joined. */
  private readonly paths = new Set<string>();
  /** Resources whose canaries were registered with their path values. */
  private readonly pathed = new Set<string>();

  private readonly safety: SafetyConfig;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(
    safety: SafetyConfig,
    now: () => number = Date.now,
    sleep: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)),
  ) {
    this.safety = safety;
    this.now = now;
    this.sleep = sleep;
    this.allowed = new Set(safety.allow_hosts.map((h) => h.toLowerCase()));
    if (this.allowed.size > 0 && safety.attestation?.trim() !== ATTESTATION) {
      throw new GuardError(
        `safety.allow_hosts lists ${[...this.allowed].join(", ")}, so safety.attestation must read exactly:\n  "${ATTESTATION}"`,
      );
    }
    this.interval = 1000 / safety.requests_per_second;
  }

  get requestsSent(): number {
    return this.sent;
  }

  checkUrl(url: string): void {
    const host = new URL(url).hostname.toLowerCase();
    if (LOOPBACK.has(host) || this.allowed.has(host)) return;
    throw new GuardError(
      `${host} is not localhost. preflight only probes apps you run yourself: add it to safety.allow_hosts ` +
        `in preflight.yml, together with the attestation sentence, if it is your own staging host.`,
    );
  }

  /**
   * Marks a record id as created by this run, so writes and deletes may target it. A transport that puts
   * parents in the path (/projects/{projectId}/tasks/{taskId}) also passes the path values that name the
   * record; writes to that resource must then match one of those lists exactly, so a canary id under
   * someone else's parent is refused.
   */
  addCanary(id: string, path?: { resource: string; values: string[] }): void {
    this.canaries.add(id);
    if (path) {
      this.paths.add([path.resource, ...path.values].join("\0"));
      this.pathed.add(path.resource);
    }
  }

  isCanary(id: string): boolean {
    return this.canaries.has(id);
  }

  /** Refuses any write whose path names a record this run didn't create. */
  checkWrite(method: string, pathValues: string[], resource?: string): void {
    if (method === "GET") return;
    const foreign = pathValues.filter((v) => !this.canaries.has(v));
    if (foreign.length > 0) {
      throw new GuardError(
        `refused ${method} on ${foreign.join(", ")}: preflight only writes to records it created in this run`,
      );
    }
    if (resource && this.pathed.has(resource) && !this.paths.has([resource, ...pathValues].join("\0"))) {
      throw new GuardError(
        `refused ${method} on ${resource} ${pathValues.join("/")}: this run created no record at that path`,
      );
    }
  }

  /** Holds back part of the budget: one request for each canary the run will have to delete. Negative releases. */
  reserveForCleanup(requests = 1): void {
    this.reserved = Math.max(0, this.reserved + requests);
  }

  /** Cleanup has started, so the held-back budget may be spent. */
  beginCleanup(): void {
    this.cleaning = true;
  }

  /** Runs `send` when its turn comes: strictly one at a time, paced, and within the budget. */
  schedule<T>(send: () => Promise<T>): Promise<T> {
    const next = this.chain.then(async () => {
      const limit = this.cleaning ? this.safety.max_requests : this.safety.max_requests - this.reserved;
      if (this.sent >= limit) {
        throw new GuardError(
          `request budget of ${this.safety.max_requests} used up (safety.max_requests)` +
            (this.cleaning || this.reserved === 0
              ? ""
              : `, with ${this.reserved} held back to delete the canaries`),
        );
      }
      const wait = this.last + this.interval - this.now();
      if (wait > 0) await this.sleep(wait);
      this.last = this.now();
      this.sent += 1;
      return send();
    });
    this.chain = next.catch(() => undefined);
    return next;
  }
}
