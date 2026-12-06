import { randomBytes, randomUUID } from "node:crypto";
import { resolve as resolvePath } from "node:path";
import type { ApiConfig } from "../config.ts";
import type { Guard } from "../guard.ts";
import { redactValue, SECRET_FIELD } from "../redact.ts";
import {
  operations,
  readOpenApi,
  resourceForField,
  type ApiResource,
  type JsonSchema,
  type Route,
} from "./openapi.ts";
import type { Call, CreateInput, ResourceSpec, Session, TenantTarget, UpdateResult } from "./target.ts";

export class TargetError extends Error {
  override name = "TargetError";
}

interface HttpCredentials {
  headers: Record<string, string>;
}

/** The tenant probe's view of an HTTP API, built from its OpenAPI file and preflight.yml. */
export class HttpTarget implements TenantTarget {
  private readonly cfg: ApiConfig;
  private readonly guard: Guard;
  private readonly api: Map<string, ApiResource>;
  /** The parent ids each created record was made under, to fill nested paths. */
  private readonly parentsOf = new Map<string, Record<string, string>>();

  constructor(cfg: ApiConfig, baseDir: string, guard: Guard) {
    this.cfg = cfg;
    this.guard = guard;
    const authPaths = [cfg.auth.login.request, cfg.auth.signup?.request, cfg.auth.me?.request]
      .filter((r): r is string => !!r)
      .map((r) => r.split(" ")[1]!);
    this.api = new Map(readOpenApi(resolvePath(baseDir, cfg.openapi), authPaths).map((r) => [r.name, r]));
  }

  resources(): ResourceSpec[] {
    return [...this.api.values()].map((r) => {
      const cfg = this.cfg.resources[r.name];
      return {
        name: r.name,
        ...(r.parent ? { parent: r.parent.resource, nested: true } : this.parentFromBody(r)),
        ...(cfg?.self ? { self: true } : {}),
        ops: operations(r),
        extraReads: r.extraReads.map((x) => `${x.method} ${x.path}`),
        updates: [r.routes.update, ...r.extraWrites].filter((x) => !!x).map((x) => `${x.method} ${x.path}`),
        ...(cfg?.skip ? { skip: cfg.skip } : {}),
      };
    });
  }

  async signIn(label: string): Promise<Session> {
    const creds = this.cfg.identities[label as keyof ApiConfig["identities"]];
    if (!creds) throw new TargetError(`no identity "${label}" in api.identities`);
    const vars = creds.login;
    if (creds.signup) {
      if (!this.cfg.auth.signup)
        throw new TargetError(`identities.${label}.signup is set, but auth.signup isn't`);
      const call = await this.send(
        null,
        this.cfg.auth.signup.request,
        {},
        fill(this.cfg.auth.signup.body, vars),
      );
      if (!call.ok)
        throw new TargetError(
          `sign-up for identity ${label} failed: ${call.status} ${call.text.slice(0, 200)}`,
        );
    }
    const login = await this.send(
      null,
      this.cfg.auth.login.request,
      {},
      fill(this.cfg.auth.login.body, vars),
    );
    const token = pick(login.body, this.cfg.auth.login.token);
    if (!login.ok || typeof token !== "string") {
      throw new TargetError(
        `login for identity ${label} failed (${login.status}); expected a token at "${this.cfg.auth.login.token}"`,
      );
    }
    const session: Session = {
      label,
      tenant: creds.tenant,
      credentials: { headers: this.headers(token) },
      secrets: [
        token,
        ...Object.entries(vars)
          .filter(([k]) => SECRET_FIELD.test(k))
          .map(([, v]) => v),
      ],
      created: creds.signup,
    };
    if (!session.tenant && this.cfg.auth.me) {
      const me = await this.send(session, this.cfg.auth.me.request, {});
      const tenant = pick(me.body, this.cfg.auth.me.tenant);
      if (tenant !== undefined && tenant !== null) session.tenant = String(tenant);
    }
    return session;
  }

  async canSignIn(label: string, overrides: Record<string, string>): Promise<boolean> {
    const creds = this.cfg.identities[label as keyof ApiConfig["identities"]];
    if (!creds) return false;
    const { login } = this.cfg.auth;
    const call = await this.send(null, login.request, {}, fill(login.body, { ...creds.login, ...overrides }));
    return call.ok && typeof pick(call.body, login.token) === "string";
  }

  selfId(session: Session, resource: string): string | undefined {
    const template = this.cfg.resources[resource]?.self;
    const creds = this.cfg.identities[session.label as keyof ApiConfig["identities"]];
    if (!template || !creds) return undefined;
    return template.replace(/\{\{(\w+)\}\}/g, (_, k: string) => creds.login[k] ?? "");
  }

  async create(as: Session | null, resource: string, input: CreateInput) {
    const r = this.resource(resource);
    const route = r.routes.create!;
    const params = pathParams(route, r.name, undefined, input.parents);
    const body = this.createBody(r, route, input);
    const call = await this.send(as, route, params, body, r.parent?.resource);
    // "body.book_title": the id is a field the request set, for APIs that answer with a bare "created".
    const idPath = this.cfg.resources[resource]?.id;
    const id = idPath?.startsWith("body.")
      ? pick(body, idPath.slice(5))
      : idPath
        ? pick(call.body, idPath)
        : (pick(call.body, "id") ?? pick(call.body, "data.id"));
    const created = call.ok && id !== undefined && id !== null ? String(id) : undefined;
    if (created) {
      this.parentsOf.set(`${r.name}\0${created}`, input.parents);
      // Each route that names the new record, with its parents filled in, is the only place it may be written.
      for (const item of [r.routes.update, r.routes.delete, ...r.extraWrites]) {
        if (item)
          this.guard.addCanary(created, { resource: r.name, values: this.itemValues(r, item, created) });
      }
    }
    return { call, id: created, marked: JSON.stringify(body).includes(input.marker) };
  }

  read(as: Session | null, resource: string, id: string, route?: string): Promise<Call> {
    const r = this.resource(resource);
    const target = route ? r.extraReads.find((x) => `${x.method} ${x.path}` === route) : r.routes.read;
    if (!target) throw new TargetError(`${resource} has no read route ${route ?? ""}`);
    return this.send(as, target, this.itemParams(r, target, id));
  }

  list(as: Session | null, resource: string, parents: Record<string, string>): Promise<Call> {
    const r = this.resource(resource);
    return this.send(as, r.routes.list!, pathParams(r.routes.list!, r.name, undefined, parents));
  }

  async update(
    as: Session | null,
    resource: string,
    id: string,
    marker: string,
    routeLine: string,
  ): Promise<UpdateResult | undefined> {
    const r = this.resource(resource);
    const route = [r.routes.update, ...r.extraWrites].find((x) => x && `${x.method} ${x.path}` === routeLine);
    if (!route) throw new TargetError(`${resource} has no update route ${routeLine}`);
    const props = Object.entries(route.body?.properties ?? {}).filter(([, s]) => !s.readOnly);
    const secret = props.find(([k]) => SECRET_FIELD.test(k))?.[0];
    const text = markerField(route.body);
    const email = props.find(([k, s]) => s.format === "email" || /email/i.test(k))?.[0];
    const [field, value, kind]: [string | undefined, string, UpdateResult["kind"]] = text
      ? [text, marker, "text"]
      : email
        ? [email, `${marker}@example.test`, "text"]
        : [secret, `${marker}-${randomBytes(6).toString("hex")}`, "secret"];
    if (!field) return undefined;
    // A full replace (PUT on the record itself) needs the rest of the record too.
    const base =
      route === r.routes.update && route.method === "PUT"
        ? this.createBody(r, r.routes.create ?? route, { marker, parents: {} })
        : {};
    const call = await this.send(
      as,
      route,
      this.itemParams(r, route, id),
      { ...base, [field]: value },
      r.name,
    );
    return { call, kind, field, value };
  }

  remove(as: Session | null, resource: string, id: string): Promise<Call> {
    const r = this.resource(resource);
    return this.send(as, r.routes.delete!, this.itemParams(r, r.routes.delete!, id), undefined, r.name);
  }

  async signUpWith(fields: Record<string, unknown>, marker: string) {
    const { signup, login, me } = this.cfg.auth;
    if (!signup || !me) return undefined;
    const password = randomBytes(18).toString("base64url");
    const vars = new Proxy({} as Record<string, string>, {
      get: (_, key: string) =>
        /email/i.test(key) ? `${marker}@example.test` : /pass/i.test(key) ? password : marker,
    });
    const signupCall = await this.send(null, signup.request, {}, { ...fill(signup.body, vars), ...fields });
    if (!signupCall.ok) return { signup: signupCall, profile: undefined };
    const loginCall = await this.send(null, login.request, {}, fill(login.body, vars));
    const token = pick(loginCall.body, login.token);
    if (typeof token !== "string") return { signup: signupCall, profile: undefined };
    const session: Session = {
      label: "new",
      tenant: undefined,
      credentials: { headers: this.headers(token) },
      secrets: [token, password],
      created: true,
    };
    return { signup: signupCall, profile: await this.send(session, me.request, {}) };
  }

  // --- internals ---

  private resource(name: string): ApiResource {
    const r = this.api.get(name);
    if (!r) throw new TargetError(`no resource "${name}" in ${this.cfg.openapi}`);
    return r;
  }

  /** Top-level resources can still need a parent: a lease's required property_id. */
  private parentFromBody(r: ApiResource): { parent?: string } {
    const body = r.routes.create?.body;
    for (const field of body?.required ?? []) {
      const parent = resourceForField(field, [...this.api.keys()]);
      if (parent && parent !== r.name) return { parent };
    }
    return {};
  }

  /** A record's path parameters: its own id, and the ids of the parents it was created under. */
  private itemParams(r: ApiResource, route: Route, id: string): Record<string, string> {
    return pathParams(route, r.name, id, this.parentsOf.get(`${r.name}\0${id}`) ?? {});
  }

  private itemValues(r: ApiResource, route: Route, id: string): string[] {
    return Object.values(this.itemParams(r, route, id));
  }

  private createBody(r: ApiResource, route: Route, input: CreateInput): Record<string, unknown> {
    const names = [...this.api.keys()];
    const schema = route.body;
    const body: Record<string, unknown> = {};
    const filler = `pf-${randomBytes(4).toString("hex")}`;
    const required = new Set(schema?.required ?? []);
    for (const [key, s] of Object.entries(schema?.properties ?? {})) {
      if (s.readOnly || key === this.cfg.tenant_field) continue;
      const parent = resourceForField(key, names);
      if (parent) {
        if (input.parents[parent]) body[key] = input.parents[parent];
        continue;
      }
      if (required.has(key)) body[key] = sampleValue(s, input.marker, filler);
    }
    const field = markerField(schema);
    if (field) body[field] = input.marker;
    const override = this.cfg.resources[r.name]?.body;
    if (override) Object.assign(body, fill(override, { canary: input.marker, name: filler }));
    return { ...body, ...input.extra };
  }

  private headers(token: string): Record<string, string> {
    return Object.fromEntries(
      Object.entries(this.cfg.auth.header).map(([k, v]) => [k, v.replace("{{token}}", token)]),
    );
  }

  /**
   * Sends one request through the guard. `route` is a Route or a "METHOD /path" line from the config.
   * `owner` is the resource whose record the path values name, for the guard's write check.
   */
  private async send(
    as: Session | null,
    route: Route | string,
    params: Record<string, string>,
    body?: unknown,
    owner?: string,
  ): Promise<Call> {
    const [method, template] =
      typeof route === "string" ? (route.split(" ") as [string, string]) : [route.method, route.path];
    const values = Object.values(params);
    const path = template.replace(/\{([^}]+)\}/g, (_, name: string) =>
      encodeURIComponent(params[name] ?? ""),
    );
    const url = this.cfg.base_url.replace(/\/$/, "") + path;
    this.guard.checkUrl(url);
    const isAuthRoute = typeof route === "string";
    if (!isAuthRoute) this.guard.checkWrite(method, values, owner);

    const headers: Record<string, string> = { accept: "application/json" };
    if (body !== undefined) headers["content-type"] = "application/json";
    Object.assign(headers, (as?.credentials as HttpCredentials | undefined)?.headers);

    const res = await this.guard.schedule(async () => {
      try {
        return await fetch(url, {
          method,
          headers,
          body: body === undefined ? undefined : JSON.stringify(body),
          redirect: "manual",
          signal: AbortSignal.timeout(15_000),
        });
      } catch (error) {
        const cause = (error as { cause?: { code?: string } }).cause?.code ?? (error as Error).message;
        throw new TargetError(
          `${method} ${url} failed (${cause}). Is the app running at ${this.cfg.base_url}?`,
        );
      }
    });
    const text = await res.text();
    let parsed: unknown = text;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      // Not JSON; keep the text.
    }
    const shownBody = redactValue(body);
    return {
      route: `${method} ${template}`,
      status: res.status,
      ok: res.status >= 200 && res.status < 300,
      body: parsed,
      text,
      sent: `${method} ${path}${shownBody === undefined ? "" : `\n${JSON.stringify(shownBody)}`}`,
      repro: this.curl(method, url, as, shownBody),
    };
  }

  private curl(method: string, url: string, as: Session | null, body: unknown): string {
    const parts = [`curl -i -X ${method} '${url}'`];
    if (as) {
      // Double quotes, so the shell expands $TOKEN_A; everything else in the header is escaped.
      const token = `$TOKEN_${as.label.toUpperCase()}`;
      for (const [k, v] of Object.entries(this.cfg.auth.header))
        parts.push(`-H "${`${k}: ${v}`.replace(/["\\`$]/g, "\\$&").replace("{{token}}", token)}"`);
    }
    if (body !== undefined)
      parts.push(`-H 'content-type: application/json' -d '${JSON.stringify(body).replace(/'/g, "'\\''")}'`);
    return parts.join(" \\\n  ");
  }
}

/** The text field a canary marker goes in: a name-like field first, then any plain string. */
export function markerField(schema: JsonSchema | undefined): string | undefined {
  const props = Object.entries(schema?.properties ?? {}).filter(
    ([, s]) => typeOf(s) === "string" && !s.format && !s.enum && !s.readOnly,
  );
  const preferred = props.find(([k]) => /^(name|title|label|subject|description|note|notes|body)$/i.test(k));
  return (preferred ?? props.find(([k]) => !/(_id|Id|email|url|password|token)$/.test(k)))?.[0];
}

const VERSION_SEGMENT = /^v\d+(\.\d+)?$/i;

/**
 * Fills a route's path parameters. Each parameter names a record of the collection just before it:
 * /projects/{projectId}/tasks/{taskId} takes the project from `parents` and the task from `id`.
 */
export function pathParams(
  route: Route,
  resource: string,
  id: string | undefined,
  parents: Record<string, string>,
): Record<string, string> {
  const segments = route.path.split("/").filter((s) => s && !VERSION_SEGMENT.test(s));
  const out: Record<string, string> = {};
  segments.forEach((segment, i) => {
    const param = /^\{(.+)\}$/.exec(segment)?.[1];
    if (!param) return;
    const collection = segments[i - 1] ?? "";
    out[param] = (collection === resource ? id : parents[collection]) ?? "";
  });
  return out;
}

/** A value for a required field: an email or text field carries the marker only if it's the marker field. */
function sampleValue(s: JsonSchema, marker: string, filler: string): unknown {
  if (s.example !== undefined) return s.example;
  if (s.default !== undefined) return s.default;
  if (s.enum?.length) return s.enum[0];
  switch (typeOf(s)) {
    case "string":
      if (s.format === "email") return `${marker}@example.test`;
      if (s.format === "date") return new Date().toISOString().slice(0, 10);
      if (s.format === "date-time") return new Date().toISOString();
      if (s.format === "uuid") return randomUUID();
      return filler;
    case "integer":
    case "number":
      return Math.max(s.minimum ?? 1, 1);
    case "boolean":
      return false;
    case "array":
      return [];
    case "object":
      return {};
    default:
      return filler;
  }
}

function typeOf(s: JsonSchema): string | undefined {
  return Array.isArray(s.type) ? s.type.find((t) => t !== "null") : s.type;
}

/** Reads "token" or "data.session.access_token" from a JSON body. A leading "response." is allowed. */
export function pick(body: unknown, path: string): unknown {
  let node = body;
  for (const part of path.replace(/^response\./, "").split(".")) {
    if (node === null || typeof node !== "object") return undefined;
    node = (node as Record<string, unknown>)[part];
  }
  return node;
}

/** Fills {{placeholders}} in a body template. A value that is exactly "{{x}}" takes x's value as is. */
export function fill(
  template: Record<string, unknown>,
  vars: Record<string, string>,
): Record<string, unknown> {
  const one = (v: unknown): unknown => {
    if (typeof v === "string") return v.replace(/\{\{(\w+)\}\}/g, (_, k: string) => vars[k] ?? "");
    if (Array.isArray(v)) return v.map(one);
    if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, one(x)]));
    return v;
  };
  return one(template) as Record<string, unknown>;
}
