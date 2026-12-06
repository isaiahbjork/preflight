import { describe, expect, it } from "vitest";
import type { Func } from "../src/db/catalog.ts";
import { IdentityAnalyzer } from "../src/db/identity.ts";

const fn = (oid: number, schema: string, name: string, body: string): Func => ({
  oid,
  schema,
  name,
  args: "",
  language: "sql",
  securityDefiner: true,
  fixedSearchPath: true,
  returnsTrigger: false,
  body,
  anonExecute: false,
  authenticatedExecute: true,
});

const analyzer = new IdentityAnalyzer([
  fn(1, "private", "my_org_ids", "select org_id from public.memberships where user_id = (select auth.uid())"),
  fn(2, "private", "is_signed_in", "select auth.uid() is not null"),
  fn(3, "public", "active_only", "select status = 'active'"),
  fn(4, "private", "loop_a", "select private.loop_b()"),
  fn(5, "private", "loop_b", "select private.loop_a()"),
]);

describe("IdentityAnalyzer", () => {
  it.each([
    ["true", "none"],
    ["(status = 'active'::text)", "none"],
    ["(auth.uid() IS NOT NULL)", "presence"],
    ["(auth.role() = 'authenticated'::text)", "presence"],
    ["((auth.jwt() ->> 'role'::text) = 'authenticated'::text)", "presence"],
    ["(user_id = auth.uid())", "checks"],
    ["(user_id = ( SELECT auth.uid() AS uid))", "checks"],
    ["(org_id = ((auth.jwt() -> 'app_metadata'::text) ->> 'org_id'::text)::uuid)", "checks"],
    ["(org_id IN ( SELECT private.my_org_ids() AS my_org_ids))", "checks"],
    ["private.is_signed_in()", "presence"],
    ["active_only()", "none"],
    ["private.loop_a()", "none"],
  ] as const)("%s → %s", (expr, expected) => {
    expect(analyzer.expression(expr)).toBe(expected);
  });

  it("is not fooled by a presence check next to a real one", () => {
    expect(analyzer.expression("((auth.uid() IS NOT NULL) AND (owner_id = auth.uid()))")).toBe("checks");
  });
});
