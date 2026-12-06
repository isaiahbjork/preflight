import type { ApiConfig, SafetyConfig } from "../config.ts";
import type { ProbeResult } from "../findings.ts";
import { Guard } from "../guard.ts";
import { HttpTarget } from "./http.ts";
import { probeTenants } from "./probe.ts";

/** What isn't checked, stated in every API report. */
export const API_NOT_COVERED = [
  "Only authorization is tested: no injection, fuzzing or load. Routes the OpenAPI file doesn't list aren't probed.",
  "Records are recognised by their canary marker or id; a route that returns another tenant's data in a different shape (a total, a count) isn't caught.",
];

/** `preflight api`: the two-tenant probe against an HTTP API described by an OpenAPI file. */
export async function runApi(config: ApiConfig, baseDir: string, safety: SafetyConfig): Promise<ProbeResult> {
  const guard = new Guard(safety);
  guard.checkUrl(config.base_url);
  const target = new HttpTarget(config, baseDir, guard);
  return probeTenants(target, {
    guard,
    tenantField: config.tenant_field,
    privilegeFields: config.auth.privilege_fields,
    readonlyMember: !!config.identities.a_readonly,
  });
}
