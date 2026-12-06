import { createHash } from "node:crypto";
import { RULES, type RuleId } from "./rules.ts";

export type Severity = "critical" | "high" | "medium" | "low";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];

/** One observation that backs a finding: a request and its response, or a query and its result. */
export interface Evidence {
  label: string;
  /** What was sent (an HTTP request line and body, or SQL). Credentials are never included. */
  sent?: string;
  /** What came back, trimmed. */
  received?: string;
}

export interface Location {
  /** Path relative to the config file's directory. */
  file: string;
  line: number;
}

export interface Finding {
  /** Stable across runs: the rule plus the target, hashed. */
  id: string;
  rule: RuleId;
  severity: Severity;
  /** The specific sentence, e.g. "Acme's owner can read a lease that belongs to Birch". */
  title: string;
  /** The table, view, function, bucket or route it concerns. */
  target: string;
  detail: string;
  evidence: Evidence[];
  /** A command that shows the problem again: curl with token placeholders, or SQL. */
  repro: string;
  /** The change that closes it: SQL for database findings, the code rule for API findings. */
  fix: string;
  location?: Location;
  /** Set when preflight.yml's `ignore` list accepts this finding: the reason given there. */
  accepted?: string;
}

export type FindingInput = Omit<Finding, "id" | "severity" | "accepted"> & { severity?: Severity };

export function finding(input: FindingInput): Finding {
  const id = createHash("sha256").update(`${input.rule}\0${input.target}`).digest("hex").slice(0, 12);
  return { ...input, id, severity: input.severity ?? RULES[input.rule].severity };
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      a.rule.localeCompare(b.rule) ||
      a.target.localeCompare(b.target),
  );
}

/** What a probe looked at and what it skipped, so a clean report can be told apart from an empty one. */
export interface CoverageItem {
  target: string;
  checks: string[];
  skipped?: string;
}

export interface ProbeResult {
  kind: "db" | "api";
  findings: Finding[];
  coverage: CoverageItem[];
  /** Plain-language notes: leftovers, assumptions, anything a reader should know. */
  notes: string[];
  stats: Record<string, number>;
  /** API runs: who the probe acted as ("two tenants", "a read-only member", "a signed-out caller"). */
  callers?: string[];
}

export interface RunReport {
  name: string;
  startedAt: string;
  finishedAt: string;
  version: string;
  results: ProbeResult[];
}

export function allFindings(report: RunReport): Finding[] {
  return sortFindings(report.results.flatMap((r) => r.findings));
}

/** Open findings by severity. Accepted ones are left out. */
export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const out: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) if (!f.accepted) out[f.severity] += 1;
  return out;
}

/** Marks findings the config's `ignore` list accepts. Returns the ignore entries that matched nothing. */
export function applyIgnores(
  findings: Finding[],
  ignores: { rule: string; target: string; reason: string }[],
): { rule: string; target: string }[] {
  const unused = [];
  for (const ig of ignores) {
    const hits = findings.filter((f) => f.rule === ig.rule && f.target === ig.target);
    for (const f of hits) f.accepted = ig.reason;
    if (hits.length === 0) unused.push({ rule: ig.rule, target: ig.target });
  }
  return unused;
}

/** "1 view", "2 views", "1 policy", "1 canary record". Stats keys are written in the plural. */
export function statLabel(key: string, n: number): string {
  if (n !== 1) return `${n} ${key}`;
  // The noun is the first plural word: "migration files", "canary records", "tables queried as users".
  const words = key.split(" ");
  const i = words.findIndex((w) => w.endsWith("s"));
  if (i >= 0) words[i] = words[i]!.endsWith("ies") ? words[i]!.slice(0, -3) + "y" : words[i]!.slice(0, -1);
  return `${n} ${words.join(" ")}`;
}
