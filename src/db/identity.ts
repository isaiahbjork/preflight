import type { Func } from "./catalog.ts";

/**
 * What an expression knows about the caller:
 * - "checks": it compares the caller's id or claims with something (a row, a membership);
 * - "presence": it only asks whether someone is signed in (auth.uid() is not null, role = 'authenticated');
 * - "none": it never looks at the caller.
 */
export type IdentityUse = "checks" | "presence" | "none";

const IDENTITY = /\bauth\s*\.\s*(uid|jwt|email|role)\s*\(\s*\)|current_setting\s*\(\s*'request\.jwt\.claim/i;

/** Presence-only tests, in the forms Postgres prints them back (pg_policies.qual) and as people write them. */
const PRESENCE: RegExp[] = [
  /\bauth\.uid\(\)\s+is\s+(not\s+)?null\b/gi,
  /\bauth\.role\(\)\s*(=|<>|!=)\s*'(authenticated|anon)'(::text)?/gi,
  /'(authenticated|anon)'(::text)?\s*(=|<>|!=)\s*auth\.role\(\)/gi,
  /\(?\s*auth\.jwt\(\)\s*->>\s*'role'(::text)?\s*\)?\s*(=|<>|!=)\s*'(authenticated|anon)'(::text)?/gi,
];

/** `( SELECT auth.uid() AS uid)`, the form Supabase recommends for caching, reads the same as `auth.uid()`. */
function normalize(expr: string): string {
  return expr
    .replace(/\(\s*select\s+(auth\s*\.\s*\w+\s*\(\s*\))(?:\s+as\s+\w+)?\s*\)/gi, "$1")
    .replace(/\s+/g, " ");
}

export class IdentityAnalyzer {
  private readonly byName = new Map<string, Func[]>();
  private readonly memo = new Map<number, IdentityUse>();

  constructor(functions: Func[]) {
    for (const f of functions) {
      const list = this.byName.get(f.name) ?? [];
      list.push(f);
      this.byName.set(f.name, list);
    }
  }

  expression(expr: string | null): IdentityUse {
    if (!expr) return "none";
    return this.analyze(expr, new Set());
  }

  func(f: Func): IdentityUse {
    return this.analyzeFunc(f, new Set());
  }

  /** The user-defined functions an expression calls. */
  calls(expr: string): Func[] {
    const out: Func[] = [];
    for (const m of expr.matchAll(/(?:"?([a-z_][a-z0-9_$]*)"?\s*\.\s*)?"?([a-z_][a-z0-9_$]*)"?\s*\(/gi)) {
      const schema = m[1]?.toLowerCase();
      const name = (m[2] ?? "").toLowerCase();
      if (schema === "auth") continue;
      for (const f of this.byName.get(name) ?? []) if (!schema || f.schema === schema) out.push(f);
    }
    return out;
  }

  private analyze(raw: string, seen: Set<number>): IdentityUse {
    const expr = normalize(raw);
    let stripped = expr;
    for (const p of PRESENCE) stripped = stripped.replace(p, " ");
    if (IDENTITY.test(stripped)) return "checks";
    let result: IdentityUse = IDENTITY.test(expr) ? "presence" : "none";
    for (const f of this.calls(expr)) {
      const use = this.analyzeFunc(f, seen);
      if (use === "checks") return "checks";
      if (use === "presence") result = "presence";
    }
    return result;
  }

  private analyzeFunc(f: Func, seen: Set<number>): IdentityUse {
    const cached = this.memo.get(f.oid);
    if (cached) return cached;
    if (seen.has(f.oid)) return "none";
    seen.add(f.oid);
    const use = this.analyze(stripSqlComments(f.body), seen);
    this.memo.set(f.oid, use);
    return use;
  }
}

function stripSqlComments(sql: string): string {
  return sql.replace(/--[^\n]*/g, " ").replace(/\/\*[\s\S]*?\*\//g, " ");
}
