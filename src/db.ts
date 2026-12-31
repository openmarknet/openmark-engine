import { readdirSync, readFileSync } from "node:fs";
import pg from "pg";

export type Row = Record<string, any>;
export type Tx = { query(sql: string, params?: unknown[]): Promise<Row[]> };
export type Db = Tx & { tx<T>(work: (tx: Tx) => Promise<T>): Promise<T>; exec(sql: string): Promise<void>; close(): Promise<void> };

/** What a log may say about an error. Database and parser messages can quote customer code, so only their kind and place are kept. */
export function describeError(e: unknown): string {
  if (!(e instanceof Error)) return "unknown error";
  const { code, constraint, table } = e as { code?: string; constraint?: string; table?: string };
  const place = (e.stack ?? "").split("\n").filter(l => /^\s+at .+:\d+:\d+\)?$/.test(l)).slice(0, 6).join("\n");
  const quotes = e instanceof SyntaxError || /^[0-9A-Z]{5}$/.test(String(code)), message = quotes ? "" : e.message.slice(0, 200);
  return [[e.name, code, table, constraint, message].filter(Boolean).join(" "), place].filter(Boolean).join("\n");
}

/** True when the database gave no connection, or lost it. The same work can succeed a moment later. */
export const noConnection = (e: unknown): boolean => e instanceof Error && (/^(53300|57P0[123]|08...|ECONNREFUSED|ECONNRESET|EPIPE|ETIMEDOUT)$/.test(String((e as { code?: string }).code)) || /^(timeout exceeded when trying to connect|Connection terminated)/.test(e.message));

/** A postgres:// address opens a real server. Anything else is a local folder, and nothing at all is a database in memory. */
export async function openDb(target?: string): Promise<Db> {
  if (target?.includes("://")) {
    // Errors about a bad address repeat it, password included, so they are replaced here.
    let ok = /^postgres(ql)?:\/\//.test(target);
    try { new URL(target); } catch { ok = false; }
    if (!ok) throw new Error("The database address is not valid. It must look like postgres://user:password@host/name.");
  }
  const db = target?.startsWith("postgres") ? server(target) : await local(target);
  await migrate(db);
  return db;
}

async function local(folder?: string): Promise<Db> {
  // Only loaded when it is used: the server has a real Postgres and does not carry this package.
  const { PGlite } = await import("@electric-sql/pglite");
  const lite = folder ? await PGlite.create(folder) : await PGlite.create();
  return {
    query: async (sql, params) => (await lite.query<Row>(sql, params as any[])).rows,
    tx: work => lite.transaction(t => work({ query: async (sql, params) => (await t.query<Row>(sql, params as any[])).rows })) as Promise<any>,
    exec: async sql => { await lite.exec(sql); },
    close: () => lite.close(),
  };
}

function server(url: string): Db {
  const pool = new pg.Pool({ connectionString: url, max: 10, connectionTimeoutMillis: 5000, statement_timeout: 30_000 });
  pool.on("error", e => console.error("database connection lost:", e.message));
  return {
    query: async (sql, params) => (await pool.query(sql, params)).rows,
    async tx(work) {
      const client = await pool.connect(), lost = () => {}; // The question that was running fails with the same error. Without a listener Node would stop the whole engine.
      client.on("error", lost);
      try {
        await client.query("begin");
        const out = await work({ query: async (sql, params) => (await client.query(sql, params)).rows });
        await client.query("commit");
        client.release();
        return out;
      } catch (e) {
        await client.query("rollback").then(() => client.release(), broken => client.release(broken));
        throw e;
      } finally { client.off("error", lost); }
    },
    exec: async sql => { await pool.query(sql); },
    close: () => pool.end(),
  };
}

export async function migrate(db: Db): Promise<void> {
  const folder = new URL("../migrations/", import.meta.url);
  // The lock comes first: two programs creating the same table at once is an error in Postgres, even with "if not exists".
  const lock = "select pg_advisory_xact_lock(7041776)";
  await db.tx(async tx => { await tx.query(lock); await tx.query("create table if not exists migration (name text primary key, at timestamptz not null default now())"); });
  for (const name of readdirSync(folder).filter(n => n.endsWith(".sql")).sort()) {
    const sql = readFileSync(new URL(name, folder), "utf8");
    await db.tx(async tx => {
      await tx.query(lock);
      if ((await tx.query("select 1 from migration where name = $1", [name])).length) return;
      // The local database takes one statement at a time. Our migrations keep ';' for statement ends only.
      for (const part of sql.replace(/^--.*$/gm, "").split(";")) if (part.trim()) await tx.query(part);
      await tx.query("insert into migration (name) values ($1)", [name]);
    });
  }
}
