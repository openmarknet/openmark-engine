// The public library: who gets in, and what a stranger can read there.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after, before } from "node:test";
import { createApi } from "../src/api.ts";
import { openDb, type Db } from "../src/db.ts";
import { entryOf, library, publish, withdraw } from "../src/library.ts";
import { signingKey } from "../src/manifest.ts";
import { publishOwn } from "../src/own.ts";
import { Store } from "../src/store.ts";
import { workOnce } from "../src/worker.ts";

const KEY = "7d41c09e5b2f8a63e1d70c94b85f3a26c07e91d4f2a86b35d918e40c7ba5263f", BY = "OpenMark", SHA = "a".repeat(40);
const GOOD = "pragma solidity 0.8.35;\n\ncontract A {\n  uint256 public n;\n  function add() external { n += 1; }\n}", LEAK = `const privateKey: Hex = "0x${KEY}";\n`;
const words = { slug: "acme-bank", project: "Acme Bank", about: "Keeps deposits.", kind: "contract", category: "Savings", language: "Solidity", origin: "pick" }, entry = (more = {}) => entryOf({ ...words, ...more });
let db: Db, store: Store, n = 0;
before(async () => { db = await openDb(); store = new Store(db, signingKey(join(mkdtempSync(join(tmpdir(), "om-")), "k.pem"))); });
after(() => db.close());
/** One finished audit. A repo number makes it a public project. */
const done = async (more: Record<string, unknown> = {}, content = GOOD, path = "src/A.sol") => {
  const { id } = await store.submit(await store.account(`customer ${n++}`), { name: "acme/bank", files: [{ path, content }], visibility: "public", authorized: true, ...more } as any);
  while (await workOnce(store)); return id;
};
const project = (repoId = 77) => ({ project: { repo: "Acme/Bank", repoId, commit: SHA, path: "" } });

test("nothing is in the library until a person lets it in, and it can be taken out again", async () => {
  const id = await done(project()); assert.deepEqual(await library(db, Date.now()), []);
  await assert.rejects(publish(db, id, entry(), " "), /who has read/);
  await publish(db, id, entry(), BY); const [p] = await library(db, Date.now());
  assert.equal(p!.project, "Acme Bank"); assert.deepEqual(p!.versions, [id]); assert.equal(p!.reports[0].sample, false); assert.ok(!JSON.stringify(p).includes(BY), "the name of the reader stays inside");
  assert.equal(await withdraw(db, id), true); assert.equal(await withdraw(db, id), false); assert.deepEqual(await library(db, Date.now()), []);
});
test("private, unfinished, visitor's and sample reports stay out", async () => {
  await assert.rejects(publish(db, await done({ visibility: "private", authorized: false }), entry(), BY), /private/);
  await assert.rejects(publish(db, await done({ origin: "benchmark", visibility: "private", authorized: false }), entry(), BY), /test contracts/);
  await assert.rejects(publish(db, "00000000-0000-4000-8000-000000000000", entry(), BY), /no audit/);
  const { id } = await store.submit(await store.account("waits"), { name: "x", files: [{ path: "A.sol", content: GOOD }], visibility: "public", authorized: true }); await assert.rejects(publish(db, id, entry(), BY), /not finished/); while (await workOnce(store));
  const guest = await store.addGuest("omg_test"), own = await store.submit(guest.accountId, { name: "x", files: [{ path: "A.sol", content: GOOD }], visibility: "public", authorized: true }); while (await workOnce(store)); await assert.rejects(publish(db, own.id, entry(), BY), /visitor/);
});
test("a serious finding needs a proof or a reviewer first, and then only its number is public", async () => {
  const id = await done(project(78), LEAK, "script/deploy.ts"); await assert.rejects(publish(db, id, entry({ slug: "leak" }), BY), /neither a proof/);
  const reviewer = { accountId: await store.account("team"), name: "team", role: "reviewer" as const };
  for (const f of (await store.report(id)).findings.filter((f: any) => ["critical", "high"].includes(f.severity))) await store.move(f.id, "confirmed", "read by hand", reviewer);
  await publish(db, id, entry({ slug: "leak", kind: "code", language: "TypeScript" }), BY); const soon = (await library(db, Date.now())).find(p => p.slug === "leak")!;
  assert.ok(soon.private > 0); for (const w of [KEY, "deploy.ts", "privateKey", "read by hand"]) assert.ok(!JSON.stringify(soon).includes(w), w); assert.ok(!soon.reports[0].findings.some((f: any) => f.severity !== "low"));
  const late = (await library(db, Date.now() + 91 * 86_400_000)).find(p => p.slug === "leak")!; assert.equal(late.private, 0); assert.ok(late.reports[0].findings.some((f: any) => f.state === "confirmed")); assert.ok(!JSON.stringify(late).includes(KEY));
  await store.db.query("delete from audit where id = $1", [id]); assert.ok(!(await library(db, Date.now())).some(p => p.slug === "leak"), "a deleted report leaves the library");
});
test("versions of one project stand together, and nobody else can use its name", async () => {
  const a = await done(project(79)), b = await done(project(79), GOOD.replace("+= 1", "+= 2")), c = await done(project(80)); await publish(db, a, entry({ slug: "two" }), BY); await publish(db, b, entry({ slug: "two" }), BY);
  assert.deepEqual((await library(db, Date.now())).find(p => p.slug === "two")!.versions, [a, b]); await assert.rejects(publish(db, c, entry({ slug: "two" }), BY), /another project/);
});
test("the words of an entry are checked", () => {
  for (const more of [{ slug: "A b" }, { slug: "" }, { project: "" }, { project: "a\u202eb" }, { about: "x".repeat(201) }, { kind: "token" }, { category: "Casino" }, { origin: "test" }, { origin: "sponsor" }, { sponsor: "Acme" }]) assert.throws(() => entry(more), /must|Only|may/, JSON.stringify(more));
  assert.equal(entry({ origin: "sponsor", sponsor: "Acme" }).sponsor, "Acme");
});
test("our own code needs an answer to every single point, and the answers are public", async () => {
  const id = await done({ visibility: "private", authorized: false }, LEAK, "script/deploy.ts"), found = (await store.report(id)).findings as any[]; assert.ok(found.length > 0);
  const notes = [["The owner can take out all money", "Whoever pays there trusts the owner."]], places = [["Bank", `0x${"aB".repeat(20)}`]], file = (answers: any[], more = {}) => ({ entry: { ...words, slug: "ours", kind: "code", notes, places, ...more }, answers });
  const all = found.map(f => ({ rule: f.rule, path: f.path, line: f.line, state: "invalid", reason: "This is a key that was made only for this test." }));
  const held = async (f: any, why: RegExp) => { await assert.rejects(publishOwn(db, store, id, f, "OpenMark"), why); assert.equal(await store.access(id, null), null, "nothing became public"); assert.ok((await store.report(id)).findings.every((x: any) => x.state !== "invalid"), "no point was moved"); };
  await held(file(all.slice(1)), /Without an answer/); await held(file([...all, { ...all[0], line: 999 }] as any[]), /Without a finding/); await held(file([...all, all[0]]), /same point/);
  await held(file(all.map(x => ({ ...x, reason: "No." }))), /reason/); await held(file(all.map(x => ({ ...x, state: "fixed" }))), /decision/); await assert.rejects(publishOwn(db, store, id, file(all) as any, " "), /who answers/);
  await publishOwn(db, store, id, file(all) as any, "OpenMark"); const p = (await library(db, Date.now())).find(x => x.slug === "ours")! as any;
  assert.equal(p.origin, "own"); assert.deepEqual(p.notes, notes); assert.deepEqual(p.places, places); assert.ok((await store.report(id)).findings.every((f: any) => f.history.at(-1).reason === all[0]!.reason)); assert.ok(!JSON.stringify(p).includes(KEY));
  for (const more of [{ places: [["Bank", "0x12"]] }, { places: [["Bank", "javascript:alert(1)"]] }, { notes: [["a"]] }, { notes: [["a\u202e", "b"]] }]) assert.throws(() => entry({ origin: "own", ...more }), /must|needs|fit/, JSON.stringify(more));
  assert.throws(() => entry({ notes }), /fit/, "only our own code carries notes"); await assert.rejects(publishOwn(db, store, await done(project(90)), file([]) as any, "OpenMark"), /not an audit of our own/);
});
test("everybody can read the list, and nobody can write to it over the internet", async () => {
  const server = createApi(store, { app: { origins: ["https://app.test"], trustProxy: true } }); await new Promise<void>(r => server.listen(0, "127.0.0.1", r)); const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/library`;
  const r = await fetch(url), list = await r.json() as any[]; assert.equal(r.status, 200); assert.ok(list.some(p => p.slug === "two")); assert.match(r.headers.get("cache-control")!, /max-age=10/);
  for (const method of ["POST", "DELETE", "PUT"]) assert.ok((await fetch(url, { method, headers: { origin: "https://app.test" } })).status >= 400, method); server.close(); server.closeAllConnections();
});
test("an earlier attack is private until it was run again on the new version, and only then called stopped", async () => {
  const a = await done(project(81)), b = await done(project(81), GOOD.replace("+= 1", "+= 3")); for (const id of [a, b]) await publish(db, id, entry({ slug: "again" }), BY);
  const edit = async (id: string, change: (body: any) => void) => { const [{ body }] = await db.query("select body from report where audit_id = $1", [id]) as any; change(body); await db.query("update report set body = $2::jsonb where audit_id = $1", [id, JSON.stringify(body)]); }, see = async (now = Date.now()) => (await library(db, now)).find(p => p.slug === "again")!;
  await edit(a, r => { r.findings = [{ id: "f1", component: "Contracts", rule: "stranger-profit", title: "Secret hole", severity: "high", basis: "tool_only", state: "confirmed", path: "src/A.sol", line: 5, evidence: "5  x", fix: "x", proof: { name: "A", rule: "stranger-profit", result: "exploit works", environment: "stress test" }, review: null, history: [] }]; });
  const soon = await see(); assert.equal(soon.private, 1); assert.ok(!JSON.stringify(soon).includes("Secret")); assert.ok(!soon.reports.some((r: any) => r.retried || r.attacked));
  const late = await see(Date.now() + 91 * 86_400_000); assert.equal(late.private, 0); assert.equal(late.reports[0].findings[0].works, true);
  const say = (status: string, detail: string) => edit(b, r => { r.tools = [...r.tools.filter((t: any) => t.tool !== "repeated attack"), { tool: "repeated attack", status, detail, ms: 1 }]; });
  for (const [s, d] of [["done", "Still works: the attack found on an earlier version was run again and got through"], ["skipped", "Could not be repeated, because the contract is gone"]]) { await say(s!, d!); assert.equal((await see()).private, 1, d); }
  await say("done", "No longer works: the attack found on an earlier version was run again and failed");
  const good = await see(); assert.equal(good.private, 0); assert.equal(good.reports[0].attacked, true); assert.equal(good.reports[1].retried, true); assert.ok(!JSON.stringify(good).includes("Secret"));
});
test("the numbers from GitHub count our own public repositories, and an hour passes before the next question", async () => {
  let asked = 0, clock = Date.now(), fine = true; const repo = (name: string, more = {}) => ({ name, private: false, fork: false, stargazers_count: 2, forks_count: 1, pushed_at: "2026-12-29T10:00:00Z", ...more });
  const git = async (path: string) => { asked++; assert.match(path, /^\/orgs\/openmarknet\/repos/); return fine ? { status: 200, text: JSON.stringify([repo("attack-tests"), repo("engine", { pushed_at: "2026-12-30T10:00:00Z" }), repo(".github"), repo("copy", { fork: true }), repo("odd", { stargazers_count: "9" })]) } : { status: 403, text: "" }; };
  const server = createApi(store, { app: { origins: ["https://app.test"], trustProxy: true }, git, now: () => clock }); await new Promise<void>(r => server.listen(0, "127.0.0.1", r)); const get = async () => (await fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/api/numbers`)).json() as any;
  const right = { github: { repositories: 3, stars: 4, forks: 3, changed: "2026-12-30T10:00:00Z" } }; assert.deepEqual(await get(), right); assert.deepEqual(await get(), right); assert.equal(asked, 1);
  fine = false; clock += 3_700_000; assert.deepEqual(await get(), right); assert.equal(asked, 2); server.close(); server.closeAllConnections();
});
