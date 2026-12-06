import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import { createRentLedger } from "./app.ts";

/** Starts a Rent Ledger build on a free localhost port. Used by the tests and `npm run scan`. */
export async function startRentLedger(opts: { flawed: boolean; port?: number }) {
  const { app, db, close } = await createRentLedger({ flawed: opts.flawed });
  const server = serve({ fetch: app.fetch, port: opts.port ?? 0, hostname: "127.0.0.1" });
  await new Promise<void>((resolve, reject) => {
    server.once("listening", () => resolve());
    server.once("error", reject);
  });
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    /** The app's database, for tests that check what a run left behind. */
    db,
    stop: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await close();
    },
  };
}
