import { startRentLedger } from "./start.ts";

/** npm run rent-ledger [-- --flawed] [--port 4317]: serves the API on localhost until stopped. */
const flawed = process.argv.includes("--flawed");
const portArg = process.argv.indexOf("--port");
const port = portArg > 0 ? Number(process.argv[portArg + 1]) : flawed ? 4318 : 4317;

const { url } = await startRentLedger({ flawed, port });
console.log(`Rent Ledger API, ${flawed ? "flawed" : "fixed"} build, on ${url}`);
