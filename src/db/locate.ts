import type { Location } from "../findings.ts";
import { maskComments, type SqlFile } from "./load.ts";

export type ObjectKind = "table" | "rls-off" | "view" | "policy" | "function" | "bucket";

/**
 * Where a database object was last defined in the migrations, for the report and for SARIF annotations.
 * Later migrations win, since they're the ones that shaped the object as it is now.
 */
export function locate(
  files: SqlFile[],
  kind: ObjectKind,
  name: string,
  table?: string,
): Location | undefined {
  const pattern = patternFor(kind, name, table);
  let found: Location | undefined;
  for (const file of files) {
    const text = maskComments(file.sql);
    for (const m of text.matchAll(pattern)) {
      if (m.index === undefined) continue;
      found = { file: file.rel, line: text.slice(0, m.index).split("\n").length };
    }
  }
  return found;
}

function patternFor(kind: ObjectKind, name: string, table?: string): RegExp {
  const n = identPattern(name);
  switch (kind) {
    case "table":
      return new RegExp(
        String.raw`create\s+table\s+(?:if\s+not\s+exists\s+)?${qualifiedPattern(n)}[\s(]`,
        "gi",
      );
    case "rls-off":
      return new RegExp(
        String.raw`alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${qualifiedPattern(n)}\s+disable\s+row\s+level\s+security`,
        "gi",
      );
    case "view":
      return new RegExp(
        String.raw`create\s+(?:or\s+replace\s+)?(?:materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?${qualifiedPattern(n)}[\s(]|alter\s+view\s+${qualifiedPattern(n)}\s`,
        "gi",
      );
    case "policy":
      return new RegExp(
        String.raw`create\s+policy\s+${n}\s+on\s+${qualifiedPattern(identPattern(table ?? ""))}[\s;]`,
        "gi",
      );
    case "function":
      return new RegExp(
        String.raw`create\s+(?:or\s+replace\s+)?function\s+${qualifiedPattern(n)}\s*\(|alter\s+function\s+${qualifiedPattern(n)}\s*\(`,
        "gi",
      );
    case "bucket":
      return new RegExp(
        String.raw`(?:insert\s+into|update)\s+storage\.buckets\b[^;]*'${escape(name)}'`,
        "gi",
      );
  }
}

/** Matches an identifier written bare or double-quoted. */
function identPattern(name: string): string {
  return `(?:"${escape(name.replace(/"/g, '""'))}"|${escape(name)}\\b)`;
}

/** Matches `name`, `schema.name` and the quoted forms. */
function qualifiedPattern(ident: string): string {
  return String.raw`(?:(?:"[^"]+"|[a-z_][a-z0-9_]*)\s*\.\s*)?${ident}`;
}

function escape(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
