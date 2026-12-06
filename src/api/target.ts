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
  /** This identity's password and token: searched for in other callers' responses, and blanked in reports. */
  secrets: string[];
  /** The account was created by this run (sign-up), so the probe may write to it. */
  created: boolean;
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
  /** Each identity's own account is its record (users/{username}); there's nothing to create. */
  self?: boolean;
  ops: Operations;
  /** Route templates of extra read-only views of one record, such as "GET /payments/{id}/receipt". */
  extraReads: string[];
  /** Every route that changes one record: the main update and per-field ones (PUT /users/{username}/password). */
  updates: string[];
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

/** What an update tried to set, so the probe knows how to confirm it landed. */
export interface UpdateResult {
  call: Call;
  /** "text": the value contains the marker; the owner's read shows it. "secret": a new password; sign in with it. */
  kind: "text" | "secret";
  field: string;
  value: string;
}

export interface TenantTarget {
  resources(): ResourceSpec[];
  signIn(label: string): Promise<Session>;
  /** Whether the identity can sign in with these credential fields swapped in. */
  canSignIn(label: string, overrides: Record<string, string>): Promise<boolean>;
  /** The record id of an identity's own account, for `self` resources. */
  selfId(session: Session, resource: string): string | undefined;
  /** `marked`: the marker is in the record, so it is recognised by that and not by its id. */
  create(
    as: Session | null,
    resource: string,
    input: CreateInput,
  ): Promise<{ call: Call; id: string | undefined; marked: boolean }>;
  /**
   * `parents`, on read, update and remove: the ids the record was created under (CreateInput.parents), for
   * transports that need them to address it (/projects/{projectId}/tasks/{taskId}). Others can ignore them.
   */
  read(
    as: Session | null,
    resource: string,
    id: string,
    route?: string,
    parents?: Record<string, string>,
  ): Promise<Call>;
  list(as: Session | null, resource: string, parents: Record<string, string>): Promise<Call>;
  /** Undefined when the route has no field the probe can set and then confirm. */
  update(
    as: Session | null,
    resource: string,
    id: string,
    marker: string,
    route: string,
    parents?: Record<string, string>,
  ): Promise<UpdateResult | undefined>;
  remove(as: Session | null, resource: string, id: string, parents?: Record<string, string>): Promise<Call>;
  /**
   * Creates a throwaway account that asks for privileges in its sign-up (`fields`), then returns what its
   * own profile says. Undefined when the target has no sign-up.
   */
  signUpWith?(
    fields: Record<string, unknown>,
    marker: string,
  ): Promise<{ signup: Call; profile: Call | undefined } | undefined>;
}

/**
 * Whether a successful response contains the record. A record that carries a marker is recognised only by
 * it, so a list showing public fields (a title, an id) doesn't count. One with no text field to mark is
 * recognised by its id as a value in the JSON body: under an id-like key when the id is a number (so B's
 * record 1 isn't found in A's `{"id": 11, "quantity": 1}`), under any key when it is a distinctive string.
 */
export function contains(
  call: Call,
  needle: { marker?: string | undefined; id?: string | undefined },
): boolean {
  if (!call.ok) return false;
  if (needle.marker) return call.text.includes(needle.marker);
  if (!needle.id || call.body === null || typeof call.body !== "object") return false;
  const id = needle.id;
  const numeric = /^\d+$/.test(id);
  const found = (node: unknown, key: string): boolean => {
    if (Array.isArray(node)) return node.some((x) => found(x, key));
    if (node && typeof node === "object") return Object.entries(node).some(([k, v]) => found(v, k));
    return String(node) === id && (!numeric || /(^|_)id$|Id$/.test(key));
  };
  return found(call.body, "");
}
