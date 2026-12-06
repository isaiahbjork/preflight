import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parse } from "yaml";
import { z } from "zod";

/** The sentence a config must contain before preflight will send a request to any host other than localhost. */
export const ATTESTATION =
  "I own these hosts and the test accounts in this file, and I am allowed to test them.";

const requestLine = z
  .string()
  .regex(/^(GET|POST|PUT|PATCH|DELETE) \/\S*$/, 'a method and a path, like "POST /auth/login"');

const template = z.record(z.string(), z.unknown());

const credentials = z
  .object({
    /** Values for the {{placeholders}} in auth.login.body and auth.signup.body. */
    login: z.record(z.string(), z.string()),
    /** Create this account through auth.signup before logging in. Use for throwaway accounts. */
    signup: z.boolean().default(false),
    /** The tenant this identity belongs to. If omitted, read from auth.me. */
    tenant: z.string().optional(),
  })
  .strict();

const resource = z
  .object({
    /**
     * Overrides for the generated create body. {{canary}} is the marker the probe looks for; {{name}} is a
     * different unique value, for fields that are public by design (a title shown in every list).
     */
    body: template.optional(),
    /** Where a new record's id is found: "response.<path>" or "body.<field>". Default: response.id, then body.id. */
    id: z.string().optional(),
    /**
     * Each identity's own account is its record, with this template as its id ("{{username}}"). Writes to
     * it run only when both accounts are created by the run (signup: true).
     */
    self: z.string().optional(),
    /** Don't probe this resource, with the reason (shown in the report). */
    skip: z.string().optional(),
  })
  .strict();

const apiSchema = z
  .object({
    base_url: z.url(),
    openapi: z.string(),
    /** The body field that names a tenant (org_id, workspace_id ...). Used by the tenant-field probe. */
    tenant_field: z.string().optional(),
    auth: z
      .object({
        login: z.object({ request: requestLine, body: template, token: z.string() }).strict(),
        signup: z.object({ request: requestLine, body: template }).strict().optional(),
        me: z.object({ request: requestLine, tenant: z.string() }).strict().optional(),
        /** Header templates; {{token}} is the login token. */
        header: z.record(z.string(), z.string()).default({ Authorization: "Bearer {{token}}" }),
        /** Fields a client should never be able to set at sign-up, with the value to try. Checked through auth.me. */
        privilege_fields: z.record(z.string(), z.unknown()).optional(),
      })
      .strict(),
    identities: z
      .object({
        a: credentials,
        b: credentials,
        /** Optional: a member of tenant A whose role should only read. */
        a_readonly: credentials.optional(),
      })
      .strict(),
    resources: z.record(z.string(), resource).default({}),
  })
  .strict();

const dbUser = z.object({ id: z.uuid(), tenant: z.string().optional() }).strict();

const dbSchema = z
  .object({
    /** Folders of .sql files, applied in filename order, folder by folder. */
    migrations: z.array(z.string()).min(1),
    seed: z.string().optional(),
    schemas: z.array(z.string()).default(["public"]),
    /** Column names that hold the tenant on a row. Child tables are traced to one through foreign keys. */
    tenant_columns: z
      .array(z.string())
      .default(["org_id", "organization_id", "tenant_id", "workspace_id", "team_id", "account_id"]),
    /** Two users from the seed, in different tenants. Without them only the catalog checks run. */
    users: z.object({ a: dbUser, b: dbUser }).strict().optional(),
  })
  .strict();

const safetySchema = z
  .object({
    /** Hosts other than localhost that may be probed. Requires `attestation`. */
    allow_hosts: z.array(z.string()).default([]),
    attestation: z.string().optional(),
    max_requests: z.number().int().positive().max(5000).default(800),
    requests_per_second: z.number().positive().max(20).default(10),
  })
  .strict();

/** A finding someone has looked at and accepted. It stays in the report, marked with the reason. */
const ignoreSchema = z
  .object({
    rule: z.string(),
    /** The finding's target exactly as the report prints it, e.g. "public.plans" or "storage bucket avatars". */
    target: z.string(),
    reason: z.string().min(1, "say why it's accepted"),
  })
  .strict();

export const configSchema = z
  .object({
    name: z.string(),
    db: dbSchema.optional(),
    api: apiSchema.optional(),
    safety: safetySchema.default({ allow_hosts: [], max_requests: 800, requests_per_second: 10 }),
    ignore: z.array(ignoreSchema).default([]),
  })
  .strict();

export type Config = z.infer<typeof configSchema>;
export type ApiConfig = z.infer<typeof apiSchema>;
export type DbConfig = z.infer<typeof dbSchema>;
export type SafetyConfig = z.infer<typeof safetySchema>;
export type IdentityKey = keyof ApiConfig["identities"];

export interface LoadedConfig {
  config: Config;
  /** Directory of the config file; relative paths in it resolve against this. */
  dir: string;
  path: string;
}

export class ConfigError extends Error {
  override name = "ConfigError";
}

/** Reads a preflight.yml, follows `extends`, fills ${ENV} values and validates it. */
export function loadConfig(path: string, env: NodeJS.ProcessEnv = process.env): LoadedConfig {
  const full = resolve(path);
  const raw = readMerged(full, new Set());
  const filled = interpolate(raw, env, full);
  const parsed = configSchema.safeParse(filled);
  if (!parsed.success) {
    const lines = parsed.error.issues.map((i) => `  ${i.path.join(".") || "(root)"}: ${i.message}`);
    throw new ConfigError(`${path} is not a valid preflight config:\n${lines.join("\n")}`);
  }
  return { config: parsed.data, dir: dirname(full), path: full };
}

function readMerged(file: string, seen: Set<string>): Record<string, unknown> {
  if (seen.has(file)) throw new ConfigError(`${file}: "extends" loops back to itself`);
  seen.add(file);
  let doc: unknown;
  try {
    doc = parse(readFileSync(file, "utf8"));
  } catch (error) {
    throw new ConfigError(`Could not read ${file}: ${(error as Error).message}`);
  }
  if (!isPlainObject(doc)) throw new ConfigError(`${file} must be a YAML mapping`);
  const { extends: parent, ...rest } = doc;
  if (parent === undefined) return rest;
  if (typeof parent !== "string") throw new ConfigError(`${file}: "extends" must be a path`);
  const parentFile = resolve(dirname(file), parent);
  const base = anchorPaths(readMerged(parentFile, seen), dirname(parentFile));
  return deepMerge(base, rest);
}

/**
 * Paths in a config are relative to its own folder. An extended config may live elsewhere, so its paths
 * are made absolute before the child's values are merged over them.
 */
function anchorPaths(doc: Record<string, unknown>, dir: string): Record<string, unknown> {
  const anchor = (p: unknown) => (typeof p === "string" && !p.includes("${") ? resolve(dir, p) : p);
  const out = { ...doc };
  if (isPlainObject(out.db)) {
    const db = { ...out.db };
    if (Array.isArray(db.migrations)) db.migrations = db.migrations.map(anchor);
    if (db.seed !== undefined) db.seed = anchor(db.seed);
    out.db = db;
  }
  if (isPlainObject(out.api) && out.api.openapi !== undefined)
    out.api = { ...out.api, openapi: anchor(out.api.openapi) };
  return out;
}

function deepMerge(base: Record<string, unknown>, over: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(over)) {
    const prev = out[key];
    out[key] = isPlainObject(prev) && isPlainObject(value) ? deepMerge(prev, value) : value;
  }
  return out;
}

function interpolate(value: unknown, env: NodeJS.ProcessEnv, file: string): unknown {
  if (typeof value === "string") {
    return value.replace(
      /\$\{([A-Z0-9_]+)(?::-([^}]*))?\}/g,
      (_, name: string, fallback: string | undefined) => {
        const v = env[name] ?? fallback;
        if (v === undefined)
          throw new ConfigError(`${file} uses \${${name}}, which is not set in the environment`);
        return v;
      },
    );
  }
  if (Array.isArray(value)) return value.map((v) => interpolate(v, env, file));
  if (isPlainObject(value)) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, interpolate(v, env, file)]));
  }
  return value;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
