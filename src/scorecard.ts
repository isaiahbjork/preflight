import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { z } from "zod";
import type { Finding } from "./findings.ts";
import { RULE_IDS } from "./rules.ts";

const expectedSchema = z.object({
  flaws: z.array(
    z
      .object({
        id: z.string(),
        rule: z.enum(RULE_IDS as [string, ...string[]]),
        target: z.string(),
        note: z.string(),
      })
      .strict(),
  ),
});

export type Expected = z.infer<typeof expectedSchema>["flaws"][number];

export interface Scorecard {
  found: { expected: Expected; finding: Finding }[];
  missed: Expected[];
  /** Findings no planted flaw accounts for: false positives, or flaws nobody planted. */
  unexpected: Finding[];
}

/** Reads a list of planted flaws (examples/rent-ledger/expected.yaml). */
export function readExpected(path: string): Expected[] {
  const parsed = expectedSchema.safeParse(parse(readFileSync(path, "utf8")));
  if (!parsed.success)
    throw new Error(
      `${path}: ${parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`,
    );
  return parsed.data.flaws;
}

/** Matches findings to planted flaws by rule and target. */
export function score(findings: Finding[], expected: Expected[]): Scorecard {
  const open = findings.filter((f) => !f.accepted);
  const used = new Set<Finding>();
  const found: Scorecard["found"] = [];
  const missed: Expected[] = [];
  for (const e of expected) {
    const hit = open.find((f) => !used.has(f) && f.rule === e.rule && f.target === e.target);
    if (hit) {
      used.add(hit);
      found.push({ expected: e, finding: hit });
    } else missed.push(e);
  }
  return { found, missed, unexpected: open.filter((f) => !used.has(f)) };
}
