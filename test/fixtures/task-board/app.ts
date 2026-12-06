import type { AddressInfo } from "node:net";
import { randomBytes } from "node:crypto";
import { serve } from "@hono/node-server";
import { Hono, type Context } from "hono";

/**
 * Task Board: a small API for the nested-route tests. Tasks live under projects and are numbered per
 * project (every project has a task 1), the shape that breaks a probe which fills every path parameter
 * with the same id. Two mistakes are planted:
 * - GET /projects/{projectId}/tasks/{taskId} finds the project by id without checking its team;
 * - GET /debug/users answers signed out, with every account's password and session nested inside.
 */
interface User {
  email: string;
  password: string;
  team: string;
  session: { token: string; refresh: string };
}
interface Project {
  id: string;
  team: string;
  name: string;
  tasks: Map<string, { id: string; title: string }>;
  next: number;
}

export const ACCOUNTS = {
  ana: { email: "ana@lindenworks.test", password: "ana-local-pass", team: "linden" },
  ben: { email: "ben@fernhill.test", password: "ben-local-pass", team: "fernhill" },
  // Never signed in by the tests: its short password must still never reach a report.
  cy: { email: "cy@lindenworks.test", password: "cy123", team: "linden" },
};

export function createTaskBoard() {
  const users: User[] = Object.values(ACCOUNTS).map((a) => ({
    ...a,
    session: {
      token: randomBytes(16).toString("hex"),
      refresh: `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub: a.email })).toString("base64url")}.c2lnbmF0dXJl`,
    },
  }));
  const projects = new Map<string, Project>();
  let nextProject = 1;
  const app = new Hono();
  const caller = (c: Context) =>
    users.find((u) => c.req.header("authorization") === `Bearer ${u.session.token}`);

  app.post("/auth/login", async (c) => {
    const { email, password } = await c.req.json();
    const user = users.find((u) => u.email === email && u.password === password);
    return user ? c.json({ token: user.session.token }) : c.json({ error: "bad credentials" }, 401);
  });
  app.get("/debug/users", (c) => c.json({ users })); // planted: no auth, secrets included

  app.use("/projects/*", async (c, next) => (caller(c) ? next() : c.json({ error: "sign in" }, 401)));
  app.use("/projects", async (c, next) => (caller(c) ? next() : c.json({ error: "sign in" }, 401)));
  app.use("/me", async (c, next) => (caller(c) ? next() : c.json({ error: "sign in" }, 401)));

  app.get("/me", (c) => c.json({ email: caller(c)!.email, team: caller(c)!.team }));
  const own = (c: Context) => {
    const p = projects.get(c.req.param("projectId")!);
    return p && p.team === caller(c)!.team ? p : undefined;
  };
  app.get("/projects", (c) =>
    c.json([...projects.values()].filter((p) => p.team === caller(c)!.team).map(view)),
  );
  app.post("/projects", async (c) => {
    const { name } = await c.req.json();
    const p: Project = { id: String(nextProject++), team: caller(c)!.team, name, tasks: new Map(), next: 1 };
    projects.set(p.id, p);
    return c.json(view(p), 201);
  });
  app.get("/projects/:projectId", (c) =>
    own(c) ? c.json(view(own(c)!)) : c.json({ error: "not found" }, 404),
  );
  app.delete("/projects/:projectId", (c) => {
    const p = own(c);
    if (!p) return c.json({ error: "not found" }, 404);
    projects.delete(p.id);
    return c.body(null, 204);
  });
  app.get("/projects/:projectId/tasks", (c) => {
    const p = own(c);
    return p ? c.json([...p.tasks.values()]) : c.json({ error: "not found" }, 404);
  });
  app.post("/projects/:projectId/tasks", async (c) => {
    const p = own(c);
    if (!p) return c.json({ error: "not found" }, 404);
    const { title } = await c.req.json();
    const task = { id: String(p.next++), title };
    p.tasks.set(task.id, task);
    return c.json(task, 201);
  });
  app.get("/projects/:projectId/tasks/:taskId", (c) => {
    const p = projects.get(c.req.param("projectId")); // planted: no team check
    const task = p?.tasks.get(c.req.param("taskId"));
    return task ? c.json(task) : c.json({ error: "not found" }, 404);
  });
  app.patch("/projects/:projectId/tasks/:taskId", async (c) => {
    const task = own(c)?.tasks.get(c.req.param("taskId"));
    if (!task) return c.json({ error: "not found" }, 404);
    Object.assign(task, { title: (await c.req.json()).title });
    return c.json(task);
  });
  app.delete("/projects/:projectId/tasks/:taskId", (c) => {
    const p = own(c);
    if (!p?.tasks.delete(c.req.param("taskId"))) return c.json({ error: "not found" }, 404);
    return c.body(null, 204);
  });
  return { app, projects };
}

function view(p: Project) {
  return { id: p.id, name: p.name, tasks: p.tasks.size };
}

export async function startTaskBoard() {
  const { app, projects } = createTaskBoard();
  const server = serve({ fetch: app.fetch, port: 0, hostname: "127.0.0.1" });
  await new Promise<void>((resolve) => server.once("listening", () => resolve()));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    projects,
    stop: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
