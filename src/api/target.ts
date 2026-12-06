/**
 * The tenant probe talks to an app only through this interface, so the same checks run over any transport.
 * `HttpTarget` implements it from an OpenAPI file; an MCP server can implement it with tool calls
 * (list = search tool, read = get tool, and so on).
 */

/** A signed-in test identity. `null` in place of a session means signed out. */
export interface Session {
  /** "a", "b" or "a_readonly". */
  label: string;
  tenant: string | undefined;
  /** Whatever the transport needs to act as this identity (headers for HTTP). Never printed. */
  credentials: unknown;
}

/** One request and its response, kept for the report. */
export interface Call {
  /** The route template, e.g. "GET /leases/{id}". Findings are keyed on it. */
  route: string;
  status: number;
  /** 2xx, for HTTP. */
  ok: boolean;
  body: unknown;
  text: string;
  /** What was sent: request line and body. Credentials are replaced with placeholders. */
  sent: string;
  /** A command that sends it again, with $TOKEN_A-style placeholders. */
  repro: string;
}

export interface Operations {
  create: boolean;
  read: boolean;
  list: boolean;
  update: boolean;
  delete: boolean;
}

export interface ResourceSpec {
  name: string;
  /** The resource whose record a new one hangs off (payments → leases), if any. */
  parent?: string;
  /** The parent is part of the path (/leases/{leaseId}/payments) rather than a body field. */
  nested?: boolean;
  ops: Operations;
  /** Route templates of extra read-only views of one record, such as "GET /payments/{id}/receipt". */
  extraReads: string[];
  /** Set when the config says not to probe it. */
  skip?: string;
}

export interface CreateInput {
  /** A unique string to put in the record, so it can be recognised in any response. */
  marker: string;
  /** Canary ids of parent records, by resource name. */
  parents: Record<string, string>;
  /** Extra body fields, used to send another tenant's id. */
  extra?: Record<string, unknown>;
}

export interface TenantTarget {
  resources(): ResourceSpec[];
  signIn(label: string): Promise<Session>;
  create(
    as: Session | null,
    resource: string,
    input: CreateInput,
  ): Promise<{ call: Call; id: string | undefined }>;
  read(as: Session | null, resource: string, id: string, route?: string): Promise<Call>;
  list(as: Session | null, resource: string, parents: Record<string, string>): Promise<Call>;
  update(as: Session | null, resource: string, id: string, marker: string): Promise<Call>;
  remove(as: Session | null, resource: string, id: string): Promise<Call>;
  /**
   * Creates a throwaway account that asks for privileges in its sign-up (`fields`), then returns what its
   * own profile says. Undefined when the target has no sign-up.
   */
  signUpWith?(
    fields: Record<string, unknown>,
    marker: string,
  ): Promise<{ signup: Call; profile: Call | undefined } | undefined>;
}

/** Whether a response contains the record: its marker, or its id in a successful, non-empty body. */
export function contains(
  call: Call,
  needle: { marker?: string | undefined; id?: string | undefined },
): boolean {
  if (!call.ok) return false;
  if (needle.marker && call.text.includes(needle.marker)) return true;
  return !!needle.id && call.text.includes(needle.id) && call.body !== null && typeof call.body === "object";
}
