import type { Severity } from "./findings.ts";

export interface Rule {
  title: string;
  severity: Severity;
  /** One or two sentences on why it matters, shown in the report and in SARIF. */
  why: string;
}

/**
 * Every rule preflight can report. Database rules come from the catalog of a Postgres rebuilt from your
 * migrations; the `db/cross-tenant-*` and `db/anon-read` rules come from querying it as your test users.
 * API rules come from canary records: a finding means foreign data actually came back, or a write actually landed.
 */
export const RULES = {
  "db/rls-disabled": {
    title: "Table has row-level security turned off",
    severity: "critical",
    why: "API roles can read and change every row through the Data API. With RLS off, the policies on the table are ignored.",
  },
  "db/policy-allows-all": {
    title: "Policy allows every row",
    severity: "critical",
    why: "A policy of `true` lets every role it names see or change every row, whichever tenant it belongs to.",
  },
  "db/policy-user-metadata": {
    title: "Policy trusts user_metadata, which users set themselves",
    severity: "critical",
    why: "Any signed-in user can rewrite their own user_metadata (supabase.auth.updateUser), so a tenant or role read from it is whatever the user says. Supabase's own advisor flags this.",
  },
  "db/policy-no-identity": {
    title: "Policy never checks who is asking",
    severity: "critical",
    why: "The policy's expression doesn't use auth.uid() or the JWT, directly or through a function, so it can't tell one user from another.",
  },
  "db/policy-no-tenant": {
    title: "Policy checks that someone is signed in, not which tenant they belong to",
    severity: "critical",
    why: "Any signed-in user from any organization passes it. Sign-up is usually open, so that means anyone.",
  },
  "db/view-bypasses-rls": {
    title: "View reads its tables with the owner's rights",
    severity: "high",
    why: "A view without security_invoker runs as its owner, who bypasses row-level security, so it shows every tenant's rows.",
  },
  "db/definer-search-path": {
    title: "Security definer function has no fixed search_path",
    severity: "high",
    why: "It runs with its owner's rights and resolves names through the caller's search_path, so a caller can shadow a table or function it uses.",
  },
  "db/definer-no-identity": {
    title: "Security definer function never checks the caller",
    severity: "medium",
    why: "It bypasses row-level security and API roles can call it, but nothing in it looks at auth.uid() or the JWT.",
  },
  "db/public-bucket": {
    title: "Storage bucket is public",
    severity: "high",
    why: "Anyone with a file's URL can download it, with no sign-in and no policy check.",
  },
  "db/cross-tenant-read": {
    title: "A user can read another tenant's rows",
    severity: "critical",
    why: "Queried as one test user, the table returned rows that belong to the other test user's tenant.",
  },
  "db/cross-tenant-write": {
    title: "A user can change or delete another tenant's rows",
    severity: "critical",
    why: "Queried as one test user, an update or delete reached rows of the other tenant (rolled back).",
  },
  "db/anon-read": {
    title: "Signed-out callers can read tenant rows",
    severity: "critical",
    why: "As the anon role, which anyone with your public API key has, the table returned rows.",
  },
  "api/cross-tenant-read": {
    title: "One tenant can read another tenant's record",
    severity: "critical",
    why: "Signed in as tenant A, the route returned a canary record that tenant B created.",
  },
  "api/cross-tenant-list": {
    title: "A list route returns another tenant's records",
    severity: "critical",
    why: "Signed in as tenant A, the list included a canary record that tenant B created.",
  },
  "api/cross-tenant-write": {
    title: "One tenant can change another tenant's record",
    severity: "critical",
    why: "Signed in as tenant A, the write succeeded, and tenant B's own read shows the change.",
  },
  "api/cross-tenant-delete": {
    title: "One tenant can delete another tenant's record",
    severity: "critical",
    why: "Signed in as tenant A, the delete succeeded, and tenant B can no longer read the record.",
  },
  "api/tenant-field-trusted": {
    title: "The server takes the tenant from the request body",
    severity: "critical",
    why: "Tenant A sent another tenant's id in the body and the record was created in that tenant.",
  },
  "api/signed-out-read": {
    title: "Signed-out callers can read tenant data",
    severity: "critical",
    why: "With no credentials, the route returned a canary value from a tenant's record.",
  },
  "api/signed-out-write": {
    title: "Signed-out callers can change tenant data",
    severity: "critical",
    why: "With no credentials, a write to a canary record succeeded and the owner's read shows it.",
  },
  "api/role-not-enforced": {
    title: "A read-only member can make changes",
    severity: "high",
    why: "Signed in with a role that should only read, a create, update or delete succeeded.",
  },
  "api/credential-exposed": {
    title: "A route returns another account's password or token",
    severity: "critical",
    why: "Signed out or as tenant A, a response contained tenant B's password or session token.",
  },
  "api/privilege-field-accepted": {
    title: "Sign-up accepts a privilege field from the client",
    severity: "critical",
    why: "A new account sent a field like admin or role in its sign-up request, and its own profile now shows it.",
  },
} as const satisfies Record<string, Rule>;

export type RuleId = keyof typeof RULES;

export const RULE_IDS = Object.keys(RULES) as RuleId[];
