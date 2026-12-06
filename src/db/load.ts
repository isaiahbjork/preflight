import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { PGlite, types, type Extension } from "@electric-sql/pglite";

/** Extensions PGlite ships, by the name a migration uses in `create extension`. */
const AVAILABLE: Record<string, () => Promise<Record<string, Extension>>> = {
  pgcrypto: async () => ({ pgcrypto: (await import("@electric-sql/pglite/contrib/pgcrypto")).pgcrypto }),
  "uuid-ossp": async () => ({
    uuid_ossp: (await import("@electric-sql/pglite/contrib/uuid_ossp")).uuid_ossp,
  }),
  citext: async () => ({ citext: (await import("@electric-sql/pglite/contrib/citext")).citext }),
  pg_trgm: async () => ({ pg_trgm: (await import("@electric-sql/pglite/contrib/pg_trgm")).pg_trgm }),
  hstore: async () => ({ hstore: (await import("@electric-sql/pglite/contrib/hstore")).hstore }),
  ltree: async () => ({ ltree: (await import("@electric-sql/pglite/contrib/ltree")).ltree }),
  unaccent: async () => ({ unaccent: (await import("@electric-sql/pglite/contrib/unaccent")).unaccent }),
  btree_gist: async () => ({
    btree_gist: (await import("@electric-sql/pglite/contrib/btree_gist")).btree_gist,
  }),
  btree_gin: async () => ({ btree_gin: (await import("@electric-sql/pglite/contrib/btree_gin")).btree_gin }),
  moddatetime: async () => ({
    moddatetime: (await import("@electric-sql/pglite/contrib/moddatetime")).moddatetime,
  }),
  fuzzystrmatch: async () => ({
    fuzzystrmatch: (await import("@electric-sql/pglite/contrib/fuzzystrmatch")).fuzzystrmatch,
  }),
};

/** Always loaded: Supabase projects have both, and many migrations call them without creating them. */
const DEFAULT_EXTENSIONS = ["pgcrypto", "uuid-ossp"];

const CREATE_EXTENSION = /create\s+extension\s+(?:if\s+not\s+exists\s+)?(?:"([^"]+)"|([a-z0-9_\-]+))[^;]*;/gi;

export interface SqlFile {
  /** Absolute path. */
  path: string;
  /** Path relative to the config directory, for messages and SARIF. */
  rel: string;
  sql: string;
}

export class MigrationError extends Error {
  override name = "MigrationError";
  readonly file: string;
  readonly line: number | undefined;
  constructor(message: string, file: string, line: number | undefined) {
    super(line ? `${file}:${line}: ${message}` : `${file}: ${message}`);
    this.file = file;
    this.line = line;
  }
}

export interface LoadedDatabase {
  db: PGlite;
  files: SqlFile[];
  /** Statements preflight had to leave out, such as extensions PGlite doesn't have. */
  notes: string[];
}

export function readSqlFolders(dirs: string[], baseDir: string): SqlFile[] {
  const files: SqlFile[] = [];
  for (const dir of dirs) {
    const abs = resolve(baseDir, dir); // absolute paths work too
    if (!statSync(abs, { throwIfNoEntry: false })?.isDirectory()) {
      throw new MigrationError("migrations folder not found", relative(baseDir, abs) || abs, undefined);
    }
    for (const name of readdirSync(abs)
      .filter((n) => n.endsWith(".sql"))
      .sort()) {
      const path = join(abs, name);
      files.push({ path, rel: relative(baseDir, path), sql: readFileSync(path, "utf8") });
    }
  }
  return files;
}

/**
 * Builds a throwaway, in-memory Postgres from the migrations: the Supabase stand-in first, then every
 * migration in order, then the seed. Nothing connects to your real database.
 */
export async function loadDatabase(opts: {
  migrations: string[];
  seed?: string | undefined;
  baseDir: string;
}): Promise<LoadedDatabase> {
  const files = readSqlFolders(opts.migrations, opts.baseDir);
  const seed = opts.seed
    ? [
        {
          path: resolve(opts.baseDir, opts.seed),
          rel: relative(opts.baseDir, resolve(opts.baseDir, opts.seed)),
          sql: readFileSync(resolve(opts.baseDir, opts.seed), "utf8"),
        },
      ]
    : [];
  const notes: string[] = [];

  const wanted = new Set(DEFAULT_EXTENSIONS);
  for (const file of [...files, ...seed]) for (const name of extensionNames(file.sql)) wanted.add(name);
  const extensions: Record<string, Extension> = {};
  for (const name of wanted) {
    const load = AVAILABLE[name];
    if (load) Object.assign(extensions, await load());
  }

  // Dates come back as written (2026-12-06), not as JavaScript timestamps.
  const db = await PGlite.create({ extensions, parsers: { [types.DATE]: (v: string) => v } });
  await db.exec(`create schema extensions; set search_path = "$user", public, extensions;`);
  for (const name of DEFAULT_EXTENSIONS)
    await db.exec(`create extension if not exists "${name}" with schema extensions;`);
  await db.exec(readFileSync(fileURLToPath(new URL("./shim.sql", import.meta.url)), "utf8"));

  for (const file of [...files, ...seed]) {
    const sql = blankUnsupportedExtensions(file, notes);
    try {
      await db.exec(sql);
    } catch (error) {
      await db.close();
      const e = error as Error & { position?: string | number };
      const pos = Number(e.position);
      const line = Number.isFinite(pos) && pos > 0 ? sql.slice(0, pos).split("\n").length : undefined;
      throw new MigrationError(e.message, file.rel, line);
    }
  }
  return { db, files, notes };
}

function extensionNames(sql: string): string[] {
  return [...maskComments(sql).matchAll(CREATE_EXTENSION)].map((m) => (m[1] ?? m[2] ?? "").toLowerCase());
}

/** Replaces `create extension` for extensions PGlite lacks with blanks, keeping line numbers intact. */
function blankUnsupportedExtensions(file: SqlFile, notes: string[]): string {
  let sql = file.sql;
  for (const m of maskComments(file.sql).matchAll(CREATE_EXTENSION)) {
    const name = (m[1] ?? m[2] ?? "").toLowerCase();
    if (AVAILABLE[name] || m.index === undefined) continue;
    notes.push(
      `${file.rel}: skipped "create extension ${name}" (PGlite doesn't have it); objects that need it are not checked.`,
    );
    const end = m.index + m[0].length;
    sql = sql.slice(0, m.index) + sql.slice(m.index, end).replace(/[^\n]/g, " ") + sql.slice(end);
  }
  return sql;
}

/** The same text with comments turned into spaces, so offsets and line numbers still line up. */
export function maskComments(sql: string): string {
  return sql.replace(/--[^\n]*|\/\*[\s\S]*?\*\//g, (c) => c.replace(/[^\n]/g, " "));
}
