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
}

export type FindingInput = Omit<Finding, "id" | "severity"> & { severity?: Severity };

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

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const out: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) out[f.severity] += 1;
  return out;
}
