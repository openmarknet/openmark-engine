import { randomBytes } from "node:crypto";
import { lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createApi } from "./api.ts";
import { openDb } from "./db.ts";
import { entryOf, publish, withdraw } from "./library.ts";
import { publishOwn } from "./own.ts";
import { InputError, LIMITS, sha256, signingKey, type SourceFile } from "./manifest.ts";
import { connect, settings } from "./model.ts";
import { review, type Kind } from "./review.ts";
import { reportHtml } from "./report.ts";
import { isSerious } from "./score.ts";
import { Store, type Submission } from "./store.ts";
import { startWorker, workOnce } from "./worker.ts";
import { Orders, shop } from "./orders.ts";

const ROOT = fileURLToPath(new URL("..", import.meta.url)), KEY = process.env.OPENMARK_SIGNING_KEY ?? join(ROOT, "data", "signing.pem");
const SKIP = new Set(["node_modules", ".git", "out", "cache", "artifacts", "dist", "build", "coverage", "target", "venv", ".venv"]);
const KEEP = /(\.(sol|vy|yul|huff|eas|py|go|rs|tsx?|jsx?|mjs|json|toml|ya?ml|txt|md|cfg|ini|env|pem)|^\.env.*|^go\.mod|^Dockerfile)$/;

/** Reads a project folder. Links are never followed, so a hostile repository cannot point us at other files. */
export function readFolder(root: string): { files: SourceFile[]; skipped: number } {
  const files: SourceFile[] = [];
  let skipped = 0, bytes = 0;
  const walk = (folder: string, prefix: string) => {
    for (const name of readdirSync(folder).sort()) {
      const at = join(folder, name), info = lstatSync(at), path = prefix + name;
      if (info.isDirectory()) { if (!SKIP.has(name)) walk(at, `${path}/`); continue; }
      if (!info.isFile() || !KEEP.test(name) || info.size > 1024 * 1024) { skipped++; continue; }
      if ((bytes += info.size) > LIMITS.bytes || files.length >= LIMITS.files) throw new InputError(`This project is over the limit of ${LIMITS.files} files or ${LIMITS.bytes / 1024 / 1024} MB.`);
      const content = readFileSync(at, "utf8");
      if (content.includes("\0")) { skipped++; continue; }
      files.push({ path, content });
    }
  };
  walk(root, "");
  return { files, skipped };
}

async function runOne(store: Store, account: string, s: Submission) {
  const { id } = await store.submit(account, s);
  await workOnce(store);
  return finished(store, account, id);
}
async function finished(store: Store, account: string, id: string) {
  const who = { accountId: account, name: "local", role: "customer" as const }, state = await store.status(id, who);
  if (state?.status !== "done") throw new Error(state?.error ?? "The audit did not finish.");
  return store.sign(await store.report(id), "full");
}
function save(report: any): string {
  const folder = join(ROOT, "reports"), file = join(folder, `${report.name.replace(/[^\w-]+/g, "-").slice(0, 60)}-${report.scopeHash.slice(0, 8)}`);
  mkdirSync(folder, { recursive: true });
  writeFileSync(`${file}.json`, JSON.stringify(report, null, 2)); writeFileSync(`${file}.html`, reportHtml(report));
  return `${file}.html`;
}

export const CASES = [
  { id: "reentrancy", name: "Bank" }, { id: "open-withdraw", name: "Treasury" }, { id: "first-deposit", name: "Vault" },
  { id: "first-deposit-token", name: "SavingsPool" }, { id: "first-deposit-price", name: "Fund" }, { id: "first-deposit-nonzero", name: "Pot" },
].flatMap(c => (["vulnerable", "fixed"] as const).map(kind => ({ ...c, kind })));
export async function benchmark(store: Store) {
  const account = await store.account("benchmark");
  const waiting = [];
  for (const c of CASES) {
    const content = readFileSync(join(ROOT, "benchmark", c.id, `${c.kind}.sol`), "utf8");
    waiting.push({ c, id: (await store.submit(account, { name: `${c.name} (${c.kind} sample)`, origin: "benchmark", files: [{ path: "Target.sol", content }] })).id });
  }
  // Four at a time: quick, and light enough for a laptop.
  await Promise.all(Array.from({ length: 4 }, async () => { while (await workOnce(store)); }));
  const rows = [];
  for (const { c, id } of waiting) {
    const report = await finished(store, account, id), serious = report.findings.filter(isSerious).length;
    rows.push({ ...c, report, serious, checked: report.components.every((p: any) => p.assessed) as boolean, proven: report.findings.some((f: any) => f.basis === "reproduced") as boolean });
  }
  return rows;
}
const MEANT: Record<string, Kind[]> = { "reentrancy": ["reentrancy"], "open-withdraw": ["access"] }, SHARES: Kind[] = ["rounding", "accounting", "price"];
/** Measures the two models on our samples before they are switched on: bugs found, wrong claims, and mistakes of the skeptic. The models get no hint from the tools. */
export async function aiCheck(ask: Parameters<typeof review>[2], samples = CASES) {
  const rows: { contract: string; claims: number; found: boolean | null; wrong: number; skeptic: string; broke?: boolean }[] = [], rest = [...samples];
  await Promise.all([0, 1, 2].map(async () => { for (let c = rest.shift(); c; c = rest.shift()) {
    const content = readFileSync(join(ROOT, "benchmark", c.id, `${c.kind}.sol`), "utf8"), planted = (k: Kind) => (MEANT[c.id] ?? SHARES).includes(k), bad = c.kind === "vulnerable", contract = `${c.name}, ${bad ? "with the bug" : "repaired"}`;
    let r: Awaited<ReturnType<typeof review>>;
    // One lost answer must not throw away the others. It is shown and counts neither way.
    try { r = await review([{ path: "Target.sol", content }], [], ask); } catch (e) { rows.push({ contract, claims: 0, found: null, wrong: 0, skeptic: `broke off: ${(e as Error).message}`, broke: true }); continue; }
    const serious = r.claims.filter(x => x.severity !== "low"), found = bad ? serious.some(x => planted(x.kind)) : null, lost = bad && !found && r.refuted.some(x => planted(x.kind)), wrong = bad ? 0 : serious.length;
    rows.push({ contract, claims: r.claims.length, found, wrong, skeptic: lost ? "refuted a real bug" : wrong ? "let a wrong claim stand" : "no mistake" });
  } }));
  rows.sort((a, b) => a.contract.localeCompare(b.contract));
  const whole = rows.filter(r => !r.broke), broken = whole.filter(r => r.found !== null), good = whole.filter(r => r.found === null);
  return { rows, broke: rows.length - whole.length, found: broken.filter(r => r.found).length, bugs: broken.length, wrong: good.reduce((n, r) => n + r.wrong, 0), repaired: good.length, skeptic: whole.filter(r => r.skeptic !== "no mistake").length };
}
/** One word per sample contract. A check that did not finish is never good news. */
export function verdict(r: { kind: "vulnerable" | "fixed"; checked: boolean; proven: boolean; serious: number }): string {
  if (!r.checked) return "NOT CHECKED";
  if (r.kind === "fixed") return r.serious ? "FALSE ALARM" : "no serious alarm";
  return r.proven ? "bug found, proven" : r.serious ? "FOUND, NOT PROVEN" : "BUG MISSED";
}

async function main([command, target, ...flags]: string[]) {
  if (command === "audit" && target) {
    const db = await openDb(), store = new Store(db, signingKey(KEY)), root = resolve(target), { files, skipped } = readFolder(root);
    const report = await runOne(store, await store.account("local"), { name: basename(root), files, ai: flags.includes("--ai") }), n = report.findings.length;
    console.log(`${report.name}: ${files.length} files read, ${skipped} skipped.\n${n} ${n === 1 ? "finding" : "findings"}. Score: ${report.score ?? "none"}.`);
    for (const c of report.components) if (c.withheld) console.log(`  ${c.name}: ${c.withheld}.`);
    console.log(`Report: ${save(report)}`);
    await db.close();
  } else if (command === "bench") {
    const db = await openDb(), rows = await benchmark(new Store(db, signingKey(KEY)));
    console.table(rows.map(r => ({ contract: r.report.name, "serious leads": r.serious, proven: r.proven, score: r.report.score, result: verdict(r) })));
    for (const r of rows) save(r.report);
    await db.close();
  } else if (command === "ai-check") {
    const s = settings(); if ("missing" in s) throw new InputError(`The AI review is not connected: ${s.missing}.`);
    const used = { in: 0, out: 0 }, r = await aiCheck(connect(s, used)); console.table(r.rows);
    console.log(`Found ${r.found} of ${r.bugs} planted bugs. ${r.wrong} wrong ${r.wrong === 1 ? "claim" : "claims"} on ${r.repaired} repaired contracts. Mistakes of the skeptic: ${r.skeptic}.${r.broke ? ` ${r.broke} broke off and are not counted.` : ""}\n${used.in} tokens in, ${used.out} out. These are small contracts we wrote ourselves, so this is no measure for real projects.`);
  } else if (command === "key" && target) {
    const db = await openDb(process.env.DATABASE_URL ?? join(ROOT, "data", "db")), secret = `om_${randomBytes(32).toString("base64url")}`;
    await new Store(db, signingKey(KEY)).addKey(target, secret, flags.includes("--reviewer") ? "reviewer" : "customer");
    console.log(`Key for ${target}, shown only this once:\n${secret}\nNumber: ${sha256(secret).slice(0, 12)}. It opens nothing and is used to cancel the key.`);
    await db.close();
  } else if (command === "keys" || (command === "cancel-key" && target)) {
    const db = await openDb(process.env.DATABASE_URL ?? join(ROOT, "data", "db")), store = new Store(db, signingKey(KEY)), day = (d: unknown) => new Date(d as string).toISOString().slice(0, 10);
    try {
      if (command === "keys") { const all = await store.keys(); console.log(all.length ? all.map(k => `${k.number}  ${day(k.made)}  ${k.role.padEnd(8)}  ${k.name}${k.cancelled ? `, cancelled ${day(k.cancelled)}` : ""}`).join("\n") : "There are no keys."); }
      else { const k = await store.cancelKey(target!); if (!k) throw new InputError("There is no key with this number. The command keys shows all numbers."); console.log(k.before ? `This key of ${k.name} was already cancelled.` : `The key of ${k.name} is cancelled. It stops working at once.`); }
    } finally { await db.close(); }
  } else if ((command === "publish" || command === "withdraw") && target) {
    // Only for somebody on the server. The rules are in library.ts, and the website and Telegram follow within a minute.
    const db = await openDb(process.env.DATABASE_URL ?? join(ROOT, "data", "db"));
    try {
      if (command === "withdraw") console.log(await withdraw(db, target) ? "The report is out of the library. A post that is already in Telegram stays there until somebody deletes it." : "This report was not in the library.");
      else { const given = Object.fromEntries(flags.map(f => /^--([a-z]+)=(.*)$/s.exec(f)?.slice(1) ?? [])); await publish(db, target, entryOf(given), given.by ?? "", given.logo ? readFileSync(given.logo) : undefined); console.log("The report is in the library."); }
    } finally { await db.close(); }
  } else if (command === "send" && target) {
    // Puts code of our own into the queue of the running engine. The audit stays in the database, so its report can be published with "own".
    const db = await openDb(process.env.DATABASE_URL ?? join(ROOT, "data", "db")), store = new Store(db, signingKey(KEY)), root = resolve(target), { files, skipped } = readFolder(root);
    try { const { id } = await store.submit(await store.account("OpenMark"), { name: basename(root), files, ai: flags.includes("--ai") }); console.log(`${files.length} files sent, ${skipped} skipped. The engine works on it now.\nAudit: ${id}`); } finally { await db.close(); }
  } else if (command === "own" && target) {
    const db = await openDb(process.env.DATABASE_URL ?? join(ROOT, "data", "db")), given = Object.fromEntries(flags.map(f => /^--([a-z]+)=(.*)$/s.exec(f)?.slice(1) ?? []));
    try { if (!given.file) throw new InputError("Name the file with the answers: --file=..."); await publishOwn(db, new Store(db, signingKey(KEY)), target, JSON.parse(readFileSync(given.file, "utf8")), given.by ?? "", given.logo ? readFileSync(given.logo) : undefined); console.log("The report on our own code is in the library, with every answer."); } finally { await db.close(); }
  } else if (command === "orders") {
    const s = shop(); if ("missing" in s) throw new InputError(`There are no paid orders: ${s.missing}.`);
    const db = await openDb(process.env.DATABASE_URL ?? join(ROOT, "data", "db"));
    try { const { orders, strange } = await new Orders(new Store(db, signingKey(KEY)), s).owed(); console.log(orders.length ? "To pay back:" : "Nothing has to be paid back."); if (orders.length) console.table(orders); if (strange.length) { console.log("Payments without a fitting order:"); console.table(strange); } } finally { await db.close(); }
  } else if (command === "serve") {
    const db = await openDb(process.env.DATABASE_URL ?? join(ROOT, "data", "db")), store = new Store(db, signingKey(KEY)), worker = startWorker(store), pay = shop(), orders = "missing" in pay ? undefined : new Orders(store, pay, worker.kick), watching = orders?.run();
    if ("missing" in pay && process.env.OPENMARK_PAY === "on") console.error(`There are no paid orders: ${pay.missing}.`);
    const server = createApi(store, { onSubmit: worker.kick, orders, app: process.env.OPENMARK_APP ? { origins: process.env.OPENMARK_APP.split(","), trustProxy: process.env.OPENMARK_PROXY === "1", insecure: process.env.OPENMARK_APP.startsWith("http://localhost") } : undefined }), port = Number(process.env.PORT ?? 4180);
    server.listen(port, process.env.HOST ?? "127.0.0.1", () => console.log(`OpenMark is listening on port ${port}.`));
    const stop = () => { const done = worker.stop(); server.close(async () => { await watching?.stop(); await done; await db.close(); process.exit(0); }); server.closeIdleConnections(); };
    process.once("SIGINT", stop); process.once("SIGTERM", stop);
  } else {
    console.log("audit <folder> [--ai]     check a project and write a report, --ai asks the AI models too (costs money)\nbench                     run the sample contracts\nai-check                  measure the AI models on the sample contracts (costs money)\nkey <account> [--reviewer] make an API key\nkeys                      list the API keys, with their numbers and never the keys\ncancel-key <number>       cancel one key at once\norders                    list what has to be paid back\npublish <audit id> --slug= --project= --about= --kind=contract --category= --language= --origin=pick --by= [--logo=square.png]   show a public report in the library and on Telegram\nwithdraw <audit id>       take it out again\nserve                     start the API and the worker");
    process.exitCode = command ? 1 : 0;
  }
}
if (process.argv[1] === fileURLToPath(import.meta.url)) main(process.argv.slice(2)).catch(e => { console.error(e instanceof InputError ? e.message : e); process.exit(1); });
