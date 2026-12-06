import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { z } from "zod";
import type { Finding } from "./findings.ts";
import { RULE_IDS } from "./rules.ts";

const flawSchema = z
  .object({
    id: z.string(),
    note: z.string(),
    rule: z.enum(RULE_IDS as [string, ...string[]]).optional(),
    target: z.string().optional(),
    /** A known flaw preflight doesn't test for, and why. It is listed, never counted as missed. */
    untested: z.string().optional(),
    /** Which builds of the app have the flaw (VAmPI's secure mode fixes some). Default: all. */
    modes: z.array(z.string()).optional(),
  })
  .strict()
  .refine((f) => (f.untested ? !f.rule && !f.target : !!f.rule && !!f.target), {
    message: "each flaw needs either rule and target, or untested",
  });

const fileSchema = z
  .object({ title: z.string().default("Planted flaws"), flaws: z.array(flawSchema) })
  .strict();

export type Expected = z.infer<typeof flawSchema>;

export interface Scorecard {
  title: string;
  found: { expected: Expected; finding: Finding }[];
  missed: Expected[];
  /** Known flaws outside what preflight tests, with the reason. */
  untested: Expected[];
  /** Findings no listed flaw accounts for: false positives, or flaws nobody listed. */
  unexpected: Finding[];
}

export interface ExpectedFile {
  title: string;
  flaws: Expected[];
}

/** Reads a list of known flaws (examples/rent-ledger/expected.yaml). */
export function readExpected(path: string): ExpectedFile {
  const parsed = fileSchema.safeParse(parse(readFileSync(path, "utf8")));
  if (!parsed.success) {
    throw new Error(
      `${path}: ${parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`,
    );
  }
  return parsed.data;
}

/**
 * Matches open findings to the expected flaws by rule and target. `mode` keeps only the flaws present in
 * that build; `sections` keeps only db/ or api/ rules when only one part was run.
 */
export function score(
  findings: Finding[],
  file: ExpectedFile,
  opts: { mode?: string; sections?: string[] } = {},
): Scorecard {
  const flaws = file.flaws.filter(
    (f) =>
      (!opts.mode || !f.modes || f.modes.includes(opts.mode)) &&
      (!opts.sections || !f.rule || opts.sections.some((s) => f.rule!.startsWith(`${s}/`))),
  );
  const open = findings.filter((f) => !f.accepted);
  const used = new Set<Finding>();
  const found: Scorecard["found"] = [];
  const missed: Expected[] = [];
  for (const e of flaws.filter((f) => !f.untested)) {
    const hit = open.find((f) => !used.has(f) && f.rule === e.rule && f.target === e.target);
    if (hit) {
      used.add(hit);
      found.push({ expected: e, finding: hit });
    } else missed.push(e);
  }
  return {
    title: file.title,
    found,
    missed,
    untested: flaws.filter((f) => f.untested),
    unexpected: open.filter((f) => !used.has(f)),
  };
}

/** True when nothing was missed and nothing unexpected was reported. */
export function passed(card: Scorecard): boolean {
  return card.missed.length === 0 && card.unexpected.length === 0;
}
