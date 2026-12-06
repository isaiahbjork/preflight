import {
  allFindings,
  countBySeverity,
  SEVERITY_ORDER,
  statLabel,
  type RunReport,
  type Severity,
} from "../findings.ts";
import type { Scorecard } from "../scorecard.ts";

const useColor = process.env.FORCE_COLOR
  ? process.env.FORCE_COLOR !== "0"
  : !process.env.NO_COLOR && process.stdout.isTTY;
const paint = (code: string) => (s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = paint("1");
const dim = paint("2");
const SEV: Record<Severity, (s: string) => string> = {
  critical: paint("1;31"),
  high: paint("31"),
  medium: paint("33"),
  low: paint("36"),
};

/** The terminal summary: one block per finding, then the totals. */
export function toText(report: RunReport, card?: Scorecard): string {
  const out: string[] = [];
  const findings = allFindings(report);
  for (const r of report.results) {
    const stats = Object.entries(r.stats)
      .map(([k, v]) => statLabel(k, v))
      .join(", ");
    out.push(dim(`preflight ${r.kind}: ${stats}`));
  }
  if (findings.length > 0) out.push("");
  for (const f of findings) {
    const where = f.location ? dim(`  ${f.location.file}:${f.location.line}`) : "";
    const tag = f.accepted ? dim("ACCEPTED".padEnd(9)) : SEV[f.severity](f.severity.toUpperCase().padEnd(9));
    out.push(`${tag} ${bold(f.rule)}  ${f.target}${where}`);
    out.push(`          ${f.title}`);
    if (f.accepted) out.push(dim(`          accepted: ${f.accepted}`));
  }
  const counts = countBySeverity(findings);
  const open = SEVERITY_ORDER.filter((s) => counts[s] > 0).map((s) => SEV[s](`${counts[s]} ${s}`));
  out.push("");
  out.push(
    open.length > 0 ? `${bold(report.name)}: ${open.join(", ")}` : `${bold(report.name)}: no findings`,
  );
  if (card) {
    const total = card.found.length + card.missed.length;
    out.push(
      `${card.title}: ${card.found.length} of ${total} found` +
        (card.missed.length ? `, missed ${card.missed.map((m) => m.id).join(", ")}` : "") +
        (card.untested.length ? `; ${card.untested.length} not tested` : "") +
        `; ${card.unexpected.length} unexpected`,
    );
  }
  return out.join("\n");
}
