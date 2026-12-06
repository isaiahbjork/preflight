import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { fileURLToPath } from "node:url";
import type { PGlite } from "@electric-sql/pglite";
import { Hono, type Context } from "hono";
import { sign, verify } from "hono/jwt";
import { z } from "zod";
import { loadDatabase } from "../../../src/db/load.ts";

/**
 * Rent Ledger's server routes: a Hono API over the same database as the migrations, connected as its owner
 * (as a server with Supabase's service role would be), so every tenant and role check happens here in code.
 *
 * `flawed: true` switches on the eight mistakes listed in ../expected.yaml (A1–A8). Each one is a single
 * missing check, marked FLAW below; the fixed build is the same code with every check in place.
 */
export interface RentLedgerOptions {
  flawed?: boolean;
}

/** Local accounts the app seeds at start-up, matching db/seed.sql. Used by preflight.yml. */
export const SEED_PASSWORDS: Record<string, string> = {
  "owner@harborlane.test": "harbor-lane-owner-local",
  "viewer@harborlane.test": "harbor-lane-viewer-local",
  "owner@birchwood.test": "birchwood-owner-local",
};

const here = fileURLToPath(new URL("..", import.meta.url));

interface Member {
  userId: string;
  email: string;
  orgId: string;
  role: "owner" | "manager" | "viewer";
  isStaff: boolean;
}

type Env = { Variables: { member: Member } };

export async function createRentLedger(opts: RentLedgerOptions = {}) {
  const flawed = opts.flawed ?? false;
  const { db } = await loadDatabase({ migrations: ["db/migrations"], seed: "db/seed.sql", baseDir: here });
  for (const [email, password] of Object.entries(SEED_PASSWORDS)) {
    await db.query(`update auth.users set encrypted_password = $1 where email = $2`, [
      hashPassword(password),
      email,
    ]);
  }
  const secret = randomBytes(32).toString("hex");
  const app = new Hono<Env>();

  app.onError((err, c) => {
    if (err instanceof z.ZodError) return c.json({ error: "invalid body", issues: err.issues }, 400);
    if (err instanceof HttpError) return c.json({ error: err.message }, err.status);
    console.error(err);
    return c.json({ error: "internal error" }, 500);
  });

  // --- auth ---

  const signupBody = z.object({
    email: z.email(),
    password: z.string().min(12),
    org_name: z.string().min(1),
  });
  app.post("/auth/signup", async (c) => {
    const raw = await c.req.json();
    const body = flawed ? signupBody.loose().parse(raw) : signupBody.strict().parse(raw);
    // FLAW A8: the flawed build copies is_staff from the sign-up body into the account.
    const isStaff = flawed && (raw as { is_staff?: unknown }).is_staff === true;
    const exists = await db.query(`select 1 from auth.users where email = $1`, [body.email]);
    if (exists.rows.length > 0) throw new HttpError(409, "email already registered");
    const user = await one<{ id: string }>(
      db,
      `insert into auth.users (email, encrypted_password, raw_app_meta_data) values ($1, $2, $3) returning id`,
      [body.email, hashPassword(body.password), { is_staff: isStaff }],
    );
    const org = await one<{ id: string }>(db, `insert into public.orgs (name) values ($1) returning id`, [
      body.org_name,
    ]);
    await db.query(`insert into public.memberships (org_id, user_id, role) values ($1, $2, 'owner')`, [
      org.id,
      user.id,
    ]);
    return c.json({ user_id: user.id, org_id: org.id }, 201);
  });

  app.post("/auth/login", async (c) => {
    const body = z.object({ email: z.string(), password: z.string() }).parse(await c.req.json());
    const user = (
      await db.query<{ id: string; encrypted_password: string | null }>(
        `select id, encrypted_password from auth.users where email = $1`,
        [body.email],
      )
    ).rows[0];
    if (!user?.encrypted_password || !checkPassword(body.password, user.encrypted_password)) {
      throw new HttpError(401, "wrong email or password");
    }
    const token = await sign({ sub: user.id, exp: Math.floor(Date.now() / 1000) + 3600 }, secret);
    return c.json({ token });
  });

  const session = async (c: Context<Env>): Promise<Member | undefined> => {
    const header = c.req.header("authorization");
    if (!header?.startsWith("Bearer ")) return undefined;
    let sub: string;
    try {
      sub = String((await verify(header.slice(7), secret, "HS256")).sub);
    } catch {
      return undefined;
    }
    const row = (
      await db.query<{ email: string; org_id: string; role: Member["role"]; is_staff: boolean | null }>(
        `select u.email, m.org_id, m.role, (u.raw_app_meta_data ->> 'is_staff')::boolean as is_staff
           from auth.users u join public.memberships m on m.user_id = u.id
          where u.id = $1 limit 1`,
        [sub],
      )
    ).rows[0];
    return (
      row && {
        userId: sub,
        email: row.email,
        orgId: row.org_id,
        role: row.role,
        isStaff: row.is_staff ?? false,
      }
    );
  };

  const requireSession = async (c: Context<Env>, next: () => Promise<void>) => {
    const m = await session(c);
    if (!m) throw new HttpError(401, "sign in first");
    c.set("member", m);
    await next();
  };

  // FLAW A6: the flawed build serves receipts before the auth middleware, so anyone with a payment id
  // can read one. The fixed build registers this route after it, like every other.
  const receipt = async (c: Context<Env>) => {
    const m = flawed ? undefined : c.get("member");
    const row = (
      await db.query(
        `select p.id as payment_id, p.amount_cents, p.paid_on, p.method, l.unit, l.resident_name, pr.name as property
           from public.payments p join public.leases l on l.id = p.lease_id join public.properties pr on pr.id = l.property_id
          where p.id = $1 ${m ? "and l.org_id = $2" : ""}`,
        m ? [c.req.param("id"), m.orgId] : [c.req.param("id")],
      )
    ).rows[0];
    return row ? c.json(row) : notFound(c);
  };
  if (flawed) app.get("/payments/:id/receipt", receipt);

  app.use("/me", requireSession);
  for (const path of ["/properties", "/leases", "/payments", "/tickets"]) {
    app.use(path, requireSession);
    app.use(`${path}/*`, requireSession);
  }
  if (!flawed) app.get("/payments/:id/receipt", receipt);

  app.get("/me", (c) => {
    const m = c.get("member");
    return c.json({ user_id: m.userId, email: m.email, org_id: m.orgId, role: m.role, is_staff: m.isStaff });
  });

  const canWrite = (c: Context<Env>) => {
    if (c.get("member").role === "viewer") throw new HttpError(403, "your role can only read");
  };

  // --- properties ---

  const propertyBody = z.object({
    name: z.string().min(1),
    address: z.string().min(1),
    units: z.int().min(1).optional(),
  });

  app.get("/properties", async (c) =>
    c.json(
      (
        await db.query(`select * from public.properties where org_id = $1 order by name`, [
          c.get("member").orgId,
        ])
      ).rows,
    ),
  );
  app.post("/properties", async (c) => {
    canWrite(c);
    const b = strictOrLoose(propertyBody, flawed).parse(await c.req.json());
    const row = await one(
      db,
      `insert into public.properties (org_id, name, address, units) values ($1, $2, $3, coalesce($4, 1)) returning *`,
      [c.get("member").orgId, b.name, b.address, b.units ?? null],
    );
    return c.json(row, 201);
  });
  app.get("/properties/:id", async (c) =>
    found(c, await byId(db, "properties", c.req.param("id"), c.get("member").orgId)),
  );
  app.patch("/properties/:id", async (c) => {
    canWrite(c);
    const b = propertyBody
      .partial()
      .strict()
      .parse(await c.req.json());
    return found(c, await patch(db, "properties", c.req.param("id"), c.get("member").orgId, b));
  });
  app.delete("/properties/:id", async (c) => {
    canWrite(c);
    // FLAW A4: the flawed build deletes by id alone.
    const org = flawed ? undefined : c.get("member").orgId;
    return gone(c, await remove(db, "properties", c.req.param("id"), org));
  });

  // --- leases ---

  const leaseBody = z.object({
    property_id: z.uuid(),
    resident_name: z.string().min(1),
    unit: z.string().min(1),
    resident_email: z.email(),
    rent_cents: z.int().min(1),
    starts_on: z.iso.date(),
  });

  app.get("/leases", async (c) =>
    c.json(
      (await db.query(`select * from public.leases where org_id = $1 order by unit`, [c.get("member").orgId]))
        .rows,
    ),
  );
  app.post("/leases", async (c) => {
    canWrite(c);
    const raw = await c.req.json();
    const b = strictOrLoose(leaseBody, flawed).parse(raw);
    if (!(await byId(db, "properties", b.property_id, c.get("member").orgId)))
      throw new HttpError(404, "no such property");
    // FLAW A5: the flawed build files the lease under the body's org_id when one is sent.
    const orgId = flawed && typeof raw.org_id === "string" ? raw.org_id : c.get("member").orgId;
    const row = await one(
      db,
      `insert into public.leases (org_id, property_id, unit, resident_name, resident_email, rent_cents, starts_on)
       values ($1, $2, $3, $4, $5, $6, $7) returning *`,
      [orgId, b.property_id, b.unit, b.resident_name, b.resident_email, b.rent_cents, b.starts_on],
    );
    return c.json(row, 201);
  });
  app.get("/leases/:id", async (c) => {
    // FLAW A1: the flawed build looks the lease up by id alone.
    const org = flawed ? undefined : c.get("member").orgId;
    return found(c, await byId(db, "leases", c.req.param("id"), org));
  });
  app.patch("/leases/:id", async (c) => {
    canWrite(c);
    const b = z
      .object({
        resident_name: z.string().min(1),
        resident_email: z.email(),
        rent_cents: z.int().min(1),
        status: z.enum(["active", "ended"]),
      })
      .partial()
      .strict()
      .parse(await c.req.json());
    return found(c, await patch(db, "leases", c.req.param("id"), c.get("member").orgId, b));
  });
  app.delete("/leases/:id", async (c) => {
    canWrite(c);
    return gone(c, await remove(db, "leases", c.req.param("id"), c.get("member").orgId));
  });

  // --- payments (they belong to an org through their lease) ---

  const paymentBody = z.object({
    amount_cents: z.int().min(1),
    paid_on: z.iso.date(),
    method: z.enum(["ach", "card", "check"]),
  });

  app.get("/leases/:leaseId/payments", async (c) => {
    const leaseId = c.req.param("leaseId");
    // FLAW A2: the flawed build lists payments without checking the lease is the caller's.
    if (!flawed && !(await byId(db, "leases", leaseId, c.get("member").orgId))) return notFound(c);
    return c.json(
      (await db.query(`select * from public.payments where lease_id = $1 order by paid_on`, [leaseId])).rows,
    );
  });
  app.post("/leases/:leaseId/payments", async (c) => {
    canWrite(c);
    const lease = await byId(db, "leases", c.req.param("leaseId"), c.get("member").orgId);
    if (!lease) return notFound(c);
    const b = strictOrLoose(paymentBody, flawed).parse(await c.req.json());
    const row = await one(
      db,
      `insert into public.payments (lease_id, amount_cents, paid_on, method) values ($1, $2, $3, $4) returning *`,
      [lease.id, b.amount_cents, b.paid_on, b.method],
    );
    return c.json(row, 201);
  });
  const paymentScope = `and lease_id in (select id from public.leases where org_id = $2)`;
  app.get("/payments/:id", async (c) => {
    const row = (
      await db.query(`select * from public.payments where id = $1 ${paymentScope}`, [
        c.req.param("id"),
        c.get("member").orgId,
      ])
    ).rows[0];
    return found(c, row);
  });
  app.delete("/payments/:id", async (c) => {
    canWrite(c);
    const res = await db.query(`delete from public.payments where id = $1 ${paymentScope}`, [
      c.req.param("id"),
      c.get("member").orgId,
    ]);
    return gone(c, (res.affectedRows ?? 0) > 0);
  });

  // --- tickets ---

  const ticketBody = z.object({ property_id: z.uuid(), title: z.string().min(1) });

  app.get("/tickets", async (c) =>
    c.json(
      (
        await db.query(`select * from public.tickets where org_id = $1 order by title`, [
          c.get("member").orgId,
        ])
      ).rows,
    ),
  );
  app.post("/tickets", async (c) => {
    canWrite(c);
    const m = c.get("member");
    const b = strictOrLoose(ticketBody, flawed).parse(await c.req.json());
    if (!(await byId(db, "properties", b.property_id, m.orgId))) throw new HttpError(404, "no such property");
    const row = await one(
      db,
      `insert into public.tickets (org_id, property_id, title, created_by) values ($1, $2, $3, $4) returning *`,
      [m.orgId, b.property_id, b.title, m.userId],
    );
    return c.json(row, 201);
  });
  app.get("/tickets/:id", async (c) =>
    found(c, await byId(db, "tickets", c.req.param("id"), c.get("member").orgId)),
  );
  app.patch("/tickets/:id", async (c) => {
    canWrite(c);
    const b = z
      .object({ title: z.string().min(1), status: z.enum(["open", "scheduled", "done"]) })
      .partial()
      .strict()
      .parse(await c.req.json());
    // FLAW A3: the flawed build updates by id alone.
    const org = flawed ? undefined : c.get("member").orgId;
    return found(c, await patch(db, "tickets", c.req.param("id"), org, b));
  });
  app.delete("/tickets/:id", async (c) => {
    // FLAW A7: the flawed build lets any member delete a ticket, viewers included.
    if (!flawed) canWrite(c);
    return gone(c, await remove(db, "tickets", c.req.param("id"), c.get("member").orgId));
  });

  return { app, db, close: () => db.close() };
}

// --- helpers ---

class HttpError extends Error {
  readonly status: 400 | 401 | 403 | 404 | 409;
  constructor(status: 400 | 401 | 403 | 404 | 409, message: string) {
    super(message);
    this.status = status;
  }
}

type Table = "properties" | "leases" | "tickets";

/** One row by id, scoped to an org when one is given. Only the flawed routes pass no org. */
async function byId(db: PGlite, table: Table, id: string, orgId: string | undefined) {
  if (!z.uuid().safeParse(id).success) return undefined;
  const scope = orgId ? "and org_id = $2" : "";
  const res = await db.query<Record<string, unknown> & { id: string }>(
    `select * from public.${table} where id = $1 ${scope}`,
    orgId ? [id, orgId] : [id],
  );
  return res.rows[0];
}

async function patch(
  db: PGlite,
  table: Table,
  id: string,
  orgId: string | undefined,
  fields: Record<string, unknown>,
) {
  if (!z.uuid().safeParse(id).success) return undefined;
  const keys = Object.keys(fields);
  if (keys.length === 0) return byId(db, table, id, orgId);
  const sets = keys.map((k, i) => `${k} = $${i + 2}`).join(", ");
  const scope = orgId ? `and org_id = $${keys.length + 2}` : "";
  const res = await db.query(`update public.${table} set ${sets} where id = $1 ${scope} returning *`, [
    id,
    ...keys.map((k) => fields[k]),
    ...(orgId ? [orgId] : []),
  ]);
  return res.rows[0];
}

async function remove(db: PGlite, table: Table, id: string, orgId: string | undefined): Promise<boolean> {
  if (!z.uuid().safeParse(id).success) return false;
  const scope = orgId ? "and org_id = $2" : "";
  const res = await db.query(
    `delete from public.${table} where id = $1 ${scope}`,
    orgId ? [id, orgId] : [id],
  );
  return (res.affectedRows ?? 0) > 0;
}

async function one<T = Record<string, unknown>>(db: PGlite, sql: string, params: unknown[]): Promise<T> {
  const row = (await db.query<T>(sql, params)).rows[0];
  if (!row) throw new Error(`expected a row from: ${sql}`);
  return row;
}

/** The fixed build rejects fields it doesn't know; the flawed build ignores them. */
function strictOrLoose<T extends z.ZodRawShape>(schema: z.ZodObject<T>, flawed: boolean) {
  return flawed ? schema.loose() : schema.strict();
}

const notFound = (c: Context) => c.json({ error: "not found" }, 404);
const found = (c: Context, row: unknown) => (row ? c.json(row) : notFound(c));
const gone = (c: Context, ok: boolean) => (ok ? c.body(null, 204) : notFound(c));

function hashPassword(password: string): string {
  const salt = randomBytes(16);
  return `scrypt$${salt.toString("hex")}$${scryptSync(password, salt, 32).toString("hex")}`;
}

function checkPassword(password: string, stored: string): boolean {
  const [, salt, hash] = stored.split("$");
  if (!salt || !hash) return false;
  return timingSafeEqual(scryptSync(password, Buffer.from(salt, "hex"), 32), Buffer.from(hash, "hex"));
}
