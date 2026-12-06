import { readFileSync } from "node:fs";
import { parse } from "yaml";
import type { Operations } from "./target.ts";

export interface JsonSchema {
  type?: string | string[];
  format?: string;
  enum?: unknown[];
  example?: unknown;
  default?: unknown;
  minimum?: number;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  readOnly?: boolean;
  items?: JsonSchema;
  allOf?: JsonSchema[];
  $ref?: string;
}

export interface Route {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  /** The path template from the spec, e.g. "/leases/{leaseId}/payments". */
  path: string;
  /** Request body schema (application/json), with local $refs resolved. */
  body?: JsonSchema;
}

export interface ApiResource {
  name: string;
  collection?: string;
  item?: string;
  routes: Partial<Record<"list" | "create" | "read" | "update" | "delete", Route>>;
  /** GET routes under the item path that aren't resources of their own: /payments/{id}/receipt. */
  extraReads: Route[];
  /** PUT or PATCH routes under the item path that change one field: /users/{username}/password. */
  extraWrites: Route[];
  /** Nested collections name their parent in the path: /leases/{leaseId}/payments. */
  parent?: { resource: string; param: string };
}

export class OpenApiError extends Error {
  override name = "OpenApiError";
}

const METHODS = ["get", "post", "put", "patch", "delete"] as const;

/** Reads an OpenAPI 3 file and groups its routes into resources. `exclude` drops paths (the auth routes). */
export function readOpenApi(file: string, exclude: string[] = []): ApiResource[] {
  let doc: Record<string, unknown>;
  try {
    doc = parse(readFileSync(file, "utf8")) as Record<string, unknown>;
  } catch (error) {
    throw new OpenApiError(`Could not read ${file}: ${(error as Error).message}`);
  }
  const paths = doc?.paths as Record<string, Record<string, unknown>> | undefined;
  if (!paths) throw new OpenApiError(`${file} has no "paths"`);

  const routes: Route[] = [];
  for (const [path, item] of Object.entries(paths)) {
    if (exclude.includes(path)) continue;
    for (const m of METHODS) {
      const op = item[m] as Record<string, unknown> | undefined;
      if (!op) continue;
      const body = (op.requestBody as { content?: Record<string, { schema?: JsonSchema }> } | undefined)
        ?.content?.["application/json"]?.schema;
      routes.push({
        method: m.toUpperCase() as Route["method"],
        path,
        ...(body ? { body: resolve(body, doc) } : {}),
      });
    }
  }
  return group(routes);
}

function group(routes: Route[]): ApiResource[] {
  const byName = new Map<string, ApiResource>();
  const get = (name: string) => {
    let r = byName.get(name);
    if (!r) byName.set(name, (r = { name, routes: {}, extraReads: [], extraWrites: [] }));
    return r;
  };
  const isParam = (s: string | undefined) => !!s && /^\{.+\}$/.test(s);
  // Names come from the path without version segments: /books/v1/{title} is the books resource.
  const names = (p: string) => p.split("/").filter((x) => x && !/^v\d+(\.\d+)?$/i.test(x));

  // Item paths first: /leases/{id} makes "leases" a resource.
  const itemPaths = new Map<string, string>();
  for (const r of routes) {
    const s = names(r.path);
    if (s.length >= 2 && isParam(s[s.length - 1]) && !isParam(s[s.length - 2]))
      itemPaths.set(r.path, s[s.length - 2]!);
  }
  const resourceNames = new Set(itemPaths.values());

  for (const r of routes) {
    const s = names(r.path);
    const last = s[s.length - 1];
    if (itemPaths.has(r.path)) {
      const res = get(itemPaths.get(r.path)!);
      res.item = r.path;
      const op = { GET: "read", PUT: "update", PATCH: "update", DELETE: "delete", POST: undefined }[r.method];
      if (op && !(op === "update" && res.routes.update?.method === "PATCH")) res.routes[op as "read"] = r;
      continue;
    }
    if (!last || isParam(last)) continue;
    const before = s[s.length - 2];
    const methods = routes.filter((x) => x.path === r.path).map((x) => x.method);
    // A path under one record that isn't a resource of its own: /payments/{id}/receipt (a read),
    // /users/{username}/password (a write to that record).
    if (isParam(before) && !methods.includes("POST") && !resourceNames.has(last)) {
      const owner = itemPaths.get(r.path.slice(0, r.path.lastIndexOf("/")));
      if (owner && r.method === "GET") get(owner).extraReads.push(r);
      if (owner && (r.method === "PUT" || r.method === "PATCH")) get(owner).extraWrites.push(r);
      continue;
    }
    const res = get(last);
    res.collection = r.path;
    if (r.method === "GET") res.routes.list = r;
    if (r.method === "POST") res.routes.create = r;
    if (isParam(before) && s.length >= 3)
      res.parent = { resource: s[s.length - 3]!, param: before!.slice(1, -1) };
  }
  return [...byName.values()].filter(
    (r) => Object.keys(r.routes).length > 0 || r.extraReads.length > 0 || r.extraWrites.length > 0,
  );
}

export function operations(r: ApiResource): Operations {
  return {
    create: !!r.routes.create,
    read: !!r.routes.read,
    list: !!r.routes.list,
    update: !!r.routes.update,
    delete: !!r.routes.delete,
  };
}

/** Resolves local `$ref`s and merges `allOf`, enough for request bodies. */
function resolve(schema: JsonSchema, doc: Record<string, unknown>, depth = 0): JsonSchema {
  if (depth > 20) return {};
  if (schema.$ref) {
    if (!schema.$ref.startsWith("#/"))
      throw new OpenApiError(`only local $refs are supported, got ${schema.$ref}`);
    let node: unknown = doc;
    for (const part of schema.$ref.slice(2).split("/"))
      node = (node as Record<string, unknown> | undefined)?.[part];
    if (!node) throw new OpenApiError(`$ref ${schema.$ref} not found`);
    return resolve(node as JsonSchema, doc, depth + 1);
  }
  if (schema.allOf) {
    const parts = schema.allOf.map((s) => resolve(s, doc, depth + 1));
    return {
      type: "object",
      properties: Object.assign({}, ...parts.map((p) => p.properties ?? {})),
      required: parts.flatMap((p) => p.required ?? []),
    };
  }
  if (schema.properties) {
    return {
      ...schema,
      properties: Object.fromEntries(
        Object.entries(schema.properties).map(([k, v]) => [k, resolve(v, doc, depth + 1)]),
      ),
    };
  }
  return schema;
}

/** "property_id", "propertyId" or "property" → "properties" when that resource exists. */
export function resourceForField(field: string, names: string[]): string | undefined {
  const base = field
    .replace(/_?id$/i, "")
    .replace(/([a-z])([A-Z])/g, "$1_$2")
    .toLowerCase();
  if (!base || base === field.toLowerCase()) return undefined;
  return names.find((n) => singular(n) === base || n === base);
}

export function singular(name: string): string {
  if (name.endsWith("ies")) return name.slice(0, -3) + "y";
  if (/(ss|sh|ch|x)es$/.test(name)) return name.slice(0, -2);
  if (name.endsWith("s")) return name.slice(0, -1);
  return name;
}
