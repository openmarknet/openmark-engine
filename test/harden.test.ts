// Attacks on the service itself, 30 December 2026. Every test here failed before its fix.
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { request, type IncomingMessage } from "node:http";
import { connect, createServer as listen, type AddressInfo, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after, before, mock } from "node:test";
import { createApi } from "../src/api.ts";
import { openDb, type Db } from "../src/db.ts";
import * as guest from "../src/guest.ts";
import { InputError, canonical, signingKey, signManifest, signReport, verifyManifest } from "../src/manifest.ts";
import * as repo from "../src/repo.ts";
import { STRESS_RULES } from "../src/rules.ts";
import { Busy, publicReport, Store } from "../src/store.ts";
import { SignIns } from "../src/wallet.ts";
import * as worker from "../src/worker.ts";

const { readManifest, workOnce } = worker, fit = (r: object) => (worker as any).fit(r);
const APP = "https://app.test", CODE = "pragma solidity ^0.8.0;\ncontract A { function f() external { require(tx.origin == address(1)); } }", FILES = [{ path: "A.sol", content: CODE }];
const folder = mkdtempSync(join(tmpdir(), "om-")), KEY = signingKey(join(folder, "k.pem"));
let db: Db, store: Store, server: ReturnType<typeof createApi>, port = 0, clock = Date.now(), nextIp = 1;
const open = async (o: Record<string, unknown> = {}, s = store) => { const api = createApi(s, { now: () => clock, app: { origins: [APP], trustProxy: true }, ...o } as any); await new Promise<void>(r => api.listen(0, "127.0.0.1", r)); return { api, port: (api.address() as AddressInfo).port, shut: () => { api.close(); api.closeAllConnections(); } }; };
before(async () => { db = await openDb(); store = new Store(db, KEY); const o = await open(); server = o.api; port = o.port; });
after(async () => { server.close(); server.closeAllConnections(); await db.close(); });

type Out = { status: number; json: any; text: string; cookie: string };
type Ask = { cookie?: string; body?: unknown; raw?: string; ip?: string; port?: number };
const call = (method: string, path: string, o: Ask = {}) => new Promise<Out>((ok, no) => {
  const body = o.raw ?? (o.body === undefined ? undefined : JSON.stringify(o.body));
  const r = request({ port: o.port ?? port, host: "127.0.0.1", method, path, headers: { origin: APP, "sec-fetch-site": "same-origin", "x-real-ip": o.ip ?? "10.0.0.1", ...(o.cookie ? { cookie: o.cookie } : {}), ...(body ? { "content-type": "application/json", "content-length": Buffer.byteLength(body) } : {}) } }, (res: IncomingMessage) => {
    let text = ""; res.on("data", d => (text += d)); res.on("end", () => { let json = null; try { json = JSON.parse(text); } catch { /* no JSON */ } ok({ status: res.statusCode!, json, text, cookie: String(res.headers["set-cookie"] ?? "").split(";")[0]! }); });
  });
  r.on("error", no); r.end(body);
});
const send = (o: Ask = {}) => call("POST", "/api/audits", { ip: `10.20.${nextIp >> 8}.${nextIp++ & 255}`, body: { name: "A.sol", files: FILES }, ...o });
const clear = () => db.query("delete from audit where status = 'queued'"), waiting = async () => (await db.query("select count(*)::int as n from audit where status = 'queued'"))[0]!.n as number;
const quiet = async <T>(work: () => Promise<T>) => { const m = [mock.method(console, "error", () => {}), mock.method(console, "log", () => {})]; try { return await work(); } finally { m.forEach(x => x.mock.restore()); } };
const nothing = { tokens: [], attacks: [], findings: [], tools: [], components: [] }, part = { name: "Contracts", type: "smart contract", files: 1, assessed: true, level: "D", withheld: null };
const at = (i: number, more = {}) => ({ component: "Contracts", rule: `r${i}`, title: "t".repeat(60), severity: "low", basis: "tool_only", state: "candidate", path: "A.sol", line: i, evidence: "\u0001".repeat(900), fix: "f".repeat(100), proof: null, review: null, ...more });
/** One waiting audit, taken by this test instead of the worker. */
const taken = async () => { while (await workOnce(store)); const a = await send(); assert.equal(a.status, 202, a.text); return { a, job: (await store.claim())! }; };
const from = (ip: string) => (guest as any).placeOf({ headers: { "x-real-ip": ip }, socket: {} }, { origins: [], trustProxy: true });

// ---- Point 1: the AI costs money ----
const apart = async (work: (s: Store, own: Db, count: () => Promise<number>) => Promise<void>) => { const own = await openDb(); try { await work(new Store(own, KEY), own, async () => (await own.query("select count(*)::int as n from ai_use"))[0]!.n); } finally { await own.close(); } };
test("1: deleting an audit does not give its AI review back", () => apart(async (s, own) => {
  const me = await s.addGuest("omg_a"); let started = 0;
  for (let i = 0; i < 12; i++) { const a = await s.submit(me.accountId, { name: `n${i}`, files: FILES, ai: true }).catch(e => { assert.ok(e instanceof Busy, String(e)); return null; }); if (!a) break; started++; assert.ok(await s.remove(a.id, me)); }
  assert.equal(started, 10); await s.forgetAll(me.accountId); const again = await s.addGuest("omg_b"); await assert.rejects(s.submit(again.accountId, { name: "x", files: FILES, ai: true }), /used up for today/); await s.submit(again.accountId, { name: "x", files: FILES });
  await own.query("update ai_use set at = now() - interval '25 hours'"); await s.submit(again.accountId, { name: "y", files: FILES, ai: true });
}));
test("1: one address cannot take the AI reviews of everybody, and a refused audit costs none", () => apart(async (s, _, count) => {
  const go = async (one: string, name: string) => s.submit((await s.addGuest(`omg_${name}`)).accountId, { name, files: FILES, ai: true, from: { one, block: null } } as any);
  for (let i = 0; i < 3; i++) await go("a", `n${i}`); await assert.rejects(go("a", "n3"), /AI review/); await go("b", "n4"); assert.equal(await count(), 4);
}));
test("1: a second try after a crash is counted, because it costs again", () => apart(async (s, own, count) => {
  const me = await s.addGuest("omg_a"); await s.submit(me.accountId, { name: "x", files: FILES, ai: true }); assert.ok(await s.claim()); assert.equal(await count(), 1); await own.query("update audit set lease_until = now() - interval '1 second'"); assert.ok(await s.claim()); assert.equal(await count(), 2);
}));

// ---- Point 2: a heavy report ----
test("2: a flood of findings gives a small report that says how many are missing", async () => {
  while (await workOnce(store)); const files = Array.from({ length: 1100 }, (_, i) => ({ path: `${i}.sol`, content: "tx.origin;\n".repeat(10) })), a = await send({ body: { name: "Flood", files } }); await quiet(async () => { while (await workOnce(store)); });
  const s = await call("GET", `/api/audits/${a.json.id}`, { cookie: a.cookie }); assert.equal(s.json.status, "done", s.text);
  const r = await call("GET", `/api/audits/${a.json.id}/report`, { cookie: a.cookie }), left = r.json.leftOut; assert.ok(r.json.findings.length <= 1000); assert.equal(r.json.findings.length + left.total, 11_000);
  assert.equal(left.critical + left.high + left.medium + left.low, left.total); assert.ok(r.text.length < 3_000_000, `${r.text.length} bytes`); assert.match(r.json.notice, new RegExp(`${left.total.toLocaleString("en-GB")} more`));
});
test("2: what is left out is never the serious part, and a small report stays as it was", () => {
  const cut = fit({ ...nothing, components: [part], findings: [...Array.from({ length: 3000 }, (_, i) => at(i)), at(3000, { severity: "high", title: "the serious one" })] });
  assert.ok(cut.findings.length <= 1000); assert.equal(cut.findings[0].title, "the serious one"); assert.ok(JSON.stringify(cut.findings).length <= 2_100_000);
  const small = fit({ ...nothing, findings: [at(1), at(2, { severity: "high" })] }); assert.deepEqual(small.findings.map((f: any) => f.line), [1, 2]); assert.deepEqual(small.leftOut, []);
});
test("2: findings that are not listed count in the score as before", async () => {
  const lows = Array.from({ length: 1200 }, (_, i) => at(i, { evidence: "x", component: i < 1100 ? "Contracts" : "Other" })), full = await taken(); await store.finish(full.job, { ...nothing, components: [part, { ...part, name: "Other" }], findings: lows } as any);
  const short = await taken(); await store.finish(short.job, fit({ ...nothing, components: [part, { ...part, name: "Other" }], findings: lows })); const [a, b] = [await store.report(full.job.id), await store.report(short.job.id)];
  assert.equal(b.findings.length, 1000); assert.equal(a.score, b.score); assert.deepEqual(a.components.map((c: any) => c.score), b.components.map((c: any) => c.score));
  const grave = await taken(); await store.finish(grave.job, fit({ ...nothing, components: [part], findings: Array.from({ length: 1500 }, (_, i) => at(i, { evidence: "x", severity: "high", basis: i < 1000 ? "reproduced" : "tool_only", state: i < 1000 ? "reproduced" : "candidate", proof: i < 1000 ? { name: "p" } : null })) }));
  const r = await store.report(grave.job.id); assert.equal(r.score, null); assert.match(r.components[0].withheld, /serious leads need/);
});
test("2: reading one report many times signs it once, and other visitors are answered meanwhile", async () => {
  const { a, job } = await taken(), big = { ...nothing, findings: Array.from({ length: 9000 }, (_, i) => at(i)) }; await store.finish(job, "fit" in worker ? fit(big) : big as any);
  const signs = mock.method(store, "sign"), read = mock.method(store, "report"); let worst = 0, last = performance.now(); const beat = setInterval(() => { const n = performance.now(); worst = Math.max(worst, n - last); last = n; }, 5);
  try {
    const all = await Promise.all(Array.from({ length: 12 }, () => call("GET", `/api/audits/${job.id}/report`, { cookie: a.cookie }))); assert.ok(all.every(r => r.status === 200 && r.json.access.mine));
    assert.equal(signs.mock.callCount(), 1); assert.ok(read.mock.callCount() <= 2, `${read.mock.callCount()} loads`); assert.ok(worst < 400, `${worst} ms`);
  } finally { clearInterval(beat); signs.mock.restore(); read.mock.restore(); }
});
test("2: one address cannot hold many answers open", async () => {
  const o = await open(), m = mock.method(store, "caller", () => new Promise(r => setTimeout(r, 400, null)));
  try { const all = await Promise.all(Array.from({ length: 60 }, () => call("GET", "/api/me", { port: o.port, ip: "10.30.0.1", cookie: `om_guest=omg_${"x".repeat(43)}` }))), n = all.filter(r => r.status === 429).length; assert.ok(n >= 20 && n < 60, `${n} refused`); assert.equal((await call("GET", "/api/me", { port: o.port, ip: "10.30.0.1" })).status, 200); } finally { m.mock.restore(); o.shut(); }
});
test("2: a name of a megabyte does not get into the report, and a gap stays a gap", async () => {
  const { a, job } = await taken(); await store.finish(job, { ...nothing, tools: [{ tool: "stress test", status: "done", detail: `1 contract attacked in 5 random runs. Never worked for a stranger or could not be called: ${"N".repeat(1e6)}. Left out: B (r)`, ms: 1 }] } as any);
  const r = await call("GET", `/api/audits/${job.id}/report`, { cookie: a.cookie }); assert.ok(r.text.length < 10_000, `${r.text.length}`); assert.match(r.json.tools[0].detail, /Left out: /);
});

// ---- Point 4: numbers that JSON cannot write. The browser's side is tested in signature.test.ts. ----
test("4: the engine neither signs nor accepts a number that is not finite", () => {
  for (const n of [Infinity, -Infinity, NaN]) { assert.throws(() => canonical({ a: [n] })); assert.throws(() => signReport({ version: 2, score: n }, KEY)); }
  const m = { version: 1, scopeHash: "x", bytes: null } as any, sig = signManifest(m, KEY); assert.equal(verifyManifest(m, sig, KEY), true); assert.equal(verifyManifest({ ...m, bytes: Infinity }, sig, KEY), false);
});

// ---- Point 5: a few addresses must not take everything ----
test("5: two addresses cannot fill the waiting line, also with a new cookie each time", async () => {
  while (await workOnce(store)); for (let i = 0; i < 30; i++) await send({ ip: `10.40.0.${1 + (i % 2)}` });
  const n = await waiting(); assert.ok(n <= guest.GUEST.line / 2, `${n} waiting`); assert.equal((await send()).status, 202); await clear();
  clock += 3_600_001; assert.equal((await send({ ip: "10.40.0.1" })).status, 202, "a deleted audit gives its place back"); await clear();
});
test("5: a block of new-style addresses cannot fill the line", async () => { for (let i = 0; i < 40; i++) await send({ ip: `2001:db8:77:${i.toString(16)}::1` }); const n = await waiting(); await clear(); assert.ok(n <= guest.GUEST.line / 2, `${n} waiting`); });
test("5: an address is the same address whatever way it is written", () => {
  for (const [a, b] of [["2001:db8::5", "2001:db8::6"], ["2001:db8::5", "2001:0DB8:0:0:1::"], ["1:2:3:4::", "1:2:3:4:5:6:7:8"], ["::ffff:10.0.0.1", "10.0.0.1"], ["::ffff:a00:1", "10.0.0.1"], ["fe80::1%en0", "fe80::2"]]) assert.equal(from(a!).one, from(b!).one, `${a} ${b}`);
  assert.notEqual(from("2001:db8:0:1::").one, from("2001:db8:0:2::").one); assert.equal(from("2001:db8:0:1::").block, from("2001:db8:0:2::").block); assert.notEqual(from("2001:db8:1::").block, from("2001:db8:2::").block); assert.notEqual(from("::1").one, from("10.0.0.1").one); assert.equal(from("10.0.0.1").block, null);
});
test("5: addresses take turns, and a new cookie is no new turn", async () => {
  while (await workOnce(store)); const names: string[] = [], go = async (ip: string, name: string) => assert.equal((await send({ ip, body: { name, files: FILES } })).status, 202);
  for (const n of ["m1", "m2", "m3"]) await go("10.41.0.1", n); await go("10.41.0.2", "o1");
  for (let i = 0; i < 4; i++) { const job = (await store.claim())!; names.push((await db.query("select name from audit where id = $1", [job.id]))[0]!.name); await store.finish(job, nothing); } assert.deepEqual(names, ["m1", "o1", "m2", "m3"]);
});
test("5: the engine never stores an address, not even a scrambled one, as the privacy page says", async () => {
  const ip = "10.42.0.9", { one } = from(ip); await send({ ip }); let seen = "";
  for (const { t } of await db.query("select table_name as t from information_schema.tables where table_schema = 'public'")) seen += JSON.stringify(await db.query(`select * from "${t}"`)); await clear(); assert.ok(seen.includes("A.sol")); assert.ok(!seen.includes(ip)); assert.ok(!seen.includes(one));
});
const slowly = (p: number, ip: string) => { const s = connect(p, "127.0.0.1").on("error", () => {}); s.write(`POST /api/audits HTTP/1.1\r\nHost: x\r\nOrigin: ${APP}\r\nX-Real-IP: ${ip}\r\nContent-Type: application/json\r\nContent-Length: 5000\r\n\r\n{`); return s; };
test("5: slow uploads from a few addresses leave room for others, and are ended", async () => {
  const o = await open({ graceMs: 600 }), slow = ["10.43.0.1", "10.43.0.1", "10.43.0.2", "10.43.0.2"].map(ip => slowly(o.port, ip)), said: string[] = []; slow.forEach(s => s.on("data", d => said.push(String(d)))); await new Promise(r => setTimeout(r, 150));
  try { assert.equal((await send({ port: o.port })).status, 202); await new Promise(r => setTimeout(r, 1500)); assert.equal(said.filter(t => t.startsWith("HTTP/1.1 408")).length, 4); } finally { slow.forEach(s => s.destroy()); o.shut(); await clear(); }
});
test("5: one address cannot push the sign-ins of others out of the list", () => {
  const s = new SignIns() as any, who = `0x${"1".repeat(40)}`, first = s.start(who, APP, 0, "honest"); for (let i = 0; i < 6000; i++) s.start(who, APP, 1, "flood"); assert.ok(s.open.has(first.nonce)); assert.ok(s.open.size < 20);
});
test("5: the list of counted addresses has an end", () => { const m = new guest.Meter(5, 1e9); for (let i = 0; i < 260_000; i++) m.take(`k${i}`, 0); assert.ok(m.seen.size <= 200_000, `${m.seen.size}`); });

// ---- Point 7: a held report ----
test("7: a held report shows status and counts of the tools, and nothing that points at a finding", () => {
  const now = Date.now(), row = (tool: string, status: string, detail: string) => ({ tool, status, detail, ms: 5 }), tools = [
    row("text checks", "done", "3 files read, 9 rules, version 5"), row("slither", "done", "version 0.11, 1 of 3 files checked in the sandbox, saved result, with Solidity 0.8.1. 1 file for tests and helpers compiled but not judged, such as test/Hole.sol. Left out: src/Hole.sol (does not compile)"),
    row("own tests", "done", "4 passed, 1 failed: Hole.testSteal"), row("stress test", "done", "2 contracts attacked in 1,024 random runs. Never worked for a stranger or could not be called: Hole.withdraw. Left out: Hole (reason)"), row("token test", "done", "1 token bought and sold, 2 owner powers seen. Could not be called: Hole.x"),
    row("AI review", "done", "2 files read, 1 claim made, 0 refuted by the AI skeptic. Left out for their size: Hole.sol"), row("repeated attack", "done", "No longer works: the attack found on an earlier version was run again and failed"), row("exploit proof", "done", "exploit works, Hole"), row("new tool", "done", "Hole seen"), row("first deposit check", "failed", "None of the 3 files could be checked. Left out: Hole.sol (r)"), row("logic check", "skipped", "Not run. There is no Solidity code in this project.")];
  const shown = publicReport({ finishedAt: now, tokens: [], findings: [], tools }, now), of = (t: string) => shown.tools.find((x: any) => x.tool === t).detail; assert.ok(!JSON.stringify(shown).includes("Hole"), JSON.stringify(shown.tools)); assert.deepEqual(shown.tools.map((t: any) => t.status), tools.map(t => t.status));
  assert.match(of("text checks"), /^3 files read/); assert.match(of("slither"), /1 of 3 files checked.*Left out: /); assert.match(of("own tests"), /4 passed, 1 failed/); assert.match(of("stress test"), /^2 contracts attacked in 1,024 random runs.*Left out: /); assert.match(of("token test"), /2 owner powers/); assert.match(of("AI review"), /1 claim made/); assert.match(of("repeated attack"), /^No longer works/); assert.match(of("exploit proof"), /^exploit works/); assert.match(of("logic check"), /no Solidity/);
  assert.ok(JSON.stringify(publicReport({ finishedAt: now, tokens: [], findings: [], tools }, Infinity)).includes("Hole.withdraw"));
});

// ---- Point 8: the questions to GitHub ----
const hub = (answer: object = {}) => { const asked: string[] = []; return { asked, git: async (path: string) => { asked.push(path); return { status: 200, text: "{}", ...answer }; } }; }, careful = (git: unknown, now: () => number) => (repo as any).careful(git, { now });
test("8: the same question goes to GitHub once, also when many ask together, and a new answer is asked for later", async () => {
  const h = hub(), t = { now: 0 }, git = careful(h.git, () => t.now); await Promise.all(Array.from({ length: 20 }, () => git("/repos/a/b", "j"))); await git("/repos/a/b", "j"); assert.equal(h.asked.length, 1); await git("/repos/a/b", "other"); assert.equal(h.asked.length, 2);
  t.now = 61_000; await git("/repos/a/b", "j"); assert.equal(h.asked.length, 3); const tree = `/repos/a/b/git/trees/${"a".repeat(40)}?recursive=1`; await git(tree, "j"); t.now += 600_000; await git(tree, "j"); assert.equal(h.asked.length, 4, "a tree never changes");
  const proof = "/repos/a/b/contents/openmark.txt"; await git(proof, "j"); t.now += 16_000; await git(proof, "j"); assert.equal(h.asked.length, 6, "an owner who has just added the file is not kept waiting");
});
test("8: the shared budget ends before GitHub shuts the door, and what is known is still answered", async () => {
  const h = hub(), t = { now: 0 }, git = careful(h.git, () => t.now); await git("/repos/known/x", "j"); for (let i = 0; i < 80; i++) await git(`/repos/a/${i}`, "j").catch(() => {}); assert.ok(h.asked.length <= 55 && h.asked.length >= 40, `${h.asked.length}`);
  await assert.rejects(git("/repos/new/x", "j"), /limited number/); assert.equal((await git("/repos/known/x", "j")).status, 200); t.now = 3_600_001; await git("/repos/new/x", "j");
  const shut = hub({ status: 403, left: 0, reset: 9_000_000 }), g = careful(shut.git, () => t.now); await g("/repos/a/b", "j"); await assert.rejects(g("/repos/a/c", "j"), /limited number/); assert.equal(shut.asked.length, 1); t.now = 9_000_001; await g("/repos/a/c", "j"); assert.equal(shut.asked.length, 2);
});
test("8: a failed question is not remembered as an answer", async () => { let n = 0; const git = careful(async () => { if (!n++) throw new Error("gone"); return { status: 200, text: "ok" }; }, () => 0); await assert.rejects(git("/repos/a/b", "j")); assert.equal((await git("/repos/a/b", "j")).text, "ok"); });
test("8: a token is optional, comes from a closed file and is never shown", () => {
  const read = (repo as any).githubToken, file = join(folder, "gh"), token = `github_pat_${"a".repeat(40)}`, env = { OPENMARK_GITHUB_TOKEN_FILE: file }; assert.deepEqual(read({}), {}); writeFileSync(file, `${token}\n`); chmodSync(file, 0o644);
  const wide = read(env); assert.equal(wide.token, undefined); assert.match(wide.problem, /other users/); chmodSync(file, 0o600); assert.equal(read(env).token, token); writeFileSync(file, "two words\n"); const bad = read(env); assert.equal(bad.token, undefined); assert.ok(!bad.problem.includes("two words"));
});

// ---- What a second look found ----
test("JSON made of brackets is refused before it takes memory", async () => {
  const parse = mock.method(JSON, "parse");
  try { for (const raw of ["[".repeat(3_000_000), `[${"{},".repeat(1_000_000)}{}]`, `{"files":[${"1,".repeat(1_000_000)}1]}`]) { const was = parse.mock.callCount(), r = await send({ raw }); assert.equal(r.status, 422, r.text); assert.ok(parse.mock.calls.slice(was).every(c => String(c.arguments[0]).length < 1000), "the large text was read"); } } finally { parse.mock.restore(); }
});
test("brackets inside the code are fine", async () => { const r = await send({ body: { name: "x", files: [{ path: "A.sol", content: `${CODE}\n// ${'a "quoted" \\ [[[{{{,,, '.repeat(20_000)}` }] } }); assert.equal(r.status, 202, r.text); await clear(); });
test("a result is not lost when the database has no free connection for a moment", async () => {
  while (await workOnce(store)); const a = await send(), finish = store.finish.bind(store); let n = 0;
  const m = mock.method(store, "finish", async (...x: Parameters<typeof finish>) => { if (n++ < 2) throw new Error("timeout exceeded when trying to connect"); return finish(...x); });
  try { await quiet(() => workOnce(store)); } finally { m.mock.restore(); } const s = (await db.query("select status, attempts from audit where id = $1", [a.json.id]))[0]!; await clear(); assert.deepEqual([s.status, s.attempts], ["done", 1]);
});
test("without a free connection the engine says that it is busy, not that it is broken", async () => {
  const m = mock.method(store, "caller", async () => { throw new Error("timeout exceeded when trying to connect"); }); try { const r = await quiet(() => call("GET", "/api/me", { cookie: `om_guest=omg_${"x".repeat(43)}` })); assert.equal(r.status, 503); assert.match(r.json.error, /moment/); } finally { m.mock.restore(); }
});
test("a database that stops in the middle of a change does not stop the engine", async () => {
  // A few bytes of the Postgres language: it lets everybody in, answers "begin" and hangs up at the next question.
  const socks: Socket[] = [], ready = Buffer.from([0x5a, 0, 0, 0, 5, 0x49]), word = (kind: string, text: string) => { const b = Buffer.from(`${text}\0`), h = Buffer.alloc(5); h.write(kind); h.writeInt32BE(b.length + 4, 1); return Buffer.concat([h, b]); };
  const pg = listen(s => { socks.push(s); let hello = false; s.on("error", () => {}); s.on("data", d => { if (!hello) { hello = true; s.write(Buffer.concat([Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 0]), ready])); } else if (d.includes("begin")) s.write(Buffer.concat([word("C", "BEGIN"), ready])); else s.destroy(); }); }); await new Promise<void>(r => pg.listen(0, "127.0.0.1", r));
  const lost: unknown[] = [], note = (e: unknown) => { lost.push(e); }; process.on("uncaughtException", note);
  try { await quiet(async () => { await assert.rejects(openDb(`postgres://a@127.0.0.1:${(pg.address() as AddressInfo).port}/x`)); await new Promise(r => setTimeout(r, 100)); }); assert.deepEqual(lost, []); } finally { process.off("uncaughtException", note); socks.forEach(s => s.destroy()); pg.close(); }
});
test("a package list made of brackets is refused before it takes memory", async () => {
  for (const content of ["[".repeat(3_000_000), `{"a":[${"{},".repeat(1_000_000)}{}]}`]) await assert.rejects(readManifest([...FILES, { path: "package.json", content }], null, 20_000), /package\.json has too many parts/);
  assert.equal((await readManifest([...FILES, { path: "package.json", content: '{"dependencies":{"a":"1"}}' }], null, 20_000)).dependencies.length, 1);
});
test("an engine that was killed in the middle of an audit picks it up again, once, and the old one cannot write any more", async () => {
  while (await workOnce(store)); const a = await send(), lost = (await store.claim())!; assert.equal(lost.id, a.json.id); assert.equal(await store.claim(), null, "it is still taken");
  const next = new Store(db, KEY); await db.query("update audit set lease_until = now() - interval '1 second' where id = $1", [lost.id]); const again = (await next.claim())!; assert.equal(again.id, lost.id); assert.equal(await next.claim(), null);
  assert.equal(await store.finish(lost, nothing), false); assert.equal(await next.finish(again, nothing), true); assert.equal((await call("GET", `/api/audits/${a.json.id}`, { cookie: a.cookie })).json.status, "done");
});
test("a package list with too many lines is refused, a long normal one is not", async () => {
  const list = (path: string, line: (i: number) => string, n: number) => readManifest([...FILES, { path, content: Array.from({ length: n }, (_, i) => line(i)).join("\n") }], null, 20_000), go = (i: number) => `\tgithub.com/a/b${i} v1.0.${i}`;
  await assert.rejects(list("requirements.txt", () => "a", 1_000_000), /too many packages/); await assert.rejects(list("go.mod", go, 20_000), /too many packages/);
  assert.equal((await list("requirements.txt", i => `a${i}==1`, 3000)).dependencies.length, 3000); assert.equal((await list("go.mod", go, 3000)).dependencies.length, 3000);
});
test("code that needs too much memory stops its own thread, with the reason, and the engine goes on", async () => {
  const big = [...FILES, { path: "B.sol", content: "// é 1234567\n".repeat(500_000) }];
  await assert.rejects(readManifest(big, null, 20_000, 8), (e: Error) => e instanceof InputError && /too much memory/.test(e.message)); assert.ok(await readManifest(FILES, null, 20_000));
  while (await workOnce(store)); const a = await send({ body: { name: "B.sol", files: big } }); assert.equal(a.status, 202); assert.ok(await workOnce(store, { mb: 8 }));
  const s = (await call("GET", `/api/audits/${a.json.id}`, { cookie: a.cookie })).json; assert.equal(s.status, "failed"); assert.match(s.error, /too much memory/); assert.equal(await store.claim(), null, "it is not tried again");
});
test("a held report keeps the numbers of the new checks and the warning about tests, and no names", () => {
  const now = Date.now(), says = (tool: string, detail: string) => publicReport({ finishedAt: now, tokens: [], findings: [], tools: [{ tool, status: "done", detail, ms: 1 }] }, now).tools[0].detail, real = "A contract can behave differently on a real chain than in a test";
  assert.equal(says("attack attempts", "3 serious leads attacked, 12 attacks tried, 1 worked: Hole.withdraw"), "3 serious leads attacked, 12 attacks tried, 1 worked"); assert.equal(says("attack attempts", "1 serious lead attacked, 1 attack tried, 0 worked"), "1 serious lead attacked, 1 attack tried, 0 worked");
  assert.equal(says("deliberate mistakes", "7 of 9 deliberate mistakes were noticed by the project's own tests. Missed in Hole.withdraw"), "7 of 9 deliberate mistakes were noticed by the project's own tests");
  const stress = says("stress test", `2 contracts attacked in 1,000 random runs. Never worked for a stranger or could not be called: Hole.withdraw. ${real}. Left out: Hole (too large)`); assert.ok(!stress.includes("Hole")); assert.match(stress, /^2 contracts attacked in 1,000 random runs\. A contract can behave differently on a real chain than in a test\. Left out: /);
  assert.equal(says("token test", `1 token bought and sold, 2 owner powers seen. ${real}`), `1 token bought and sold, 2 owner powers seen. ${real}`); assert.equal(says("stress test", "2 contracts attacked in 10 random runs"), "2 contracts attacked in 10 random runs", "older reports stay as they are");
});
test("the longest audit ends, and its result can be saved, before another worker may take it", async () => {
  while (await workOnce(store)); const a = await send(), job = (await store.claim())!, [{ left }] = await db.query("select extract(epoch from lease_until - now())::float8 as left from audit where id = $1", [a.json.id]) as any; await store.finish(job, nothing);
  const saved = [{}] as any, time = (o: object, box: boolean) => worker.auditTime({ origin: "submission", ai: false, attacks: [], ...o } as any, box);
  assert.equal(time({}, false), 60_000); assert.equal(time({ ai: true }, false), 1_590_000); assert.equal(time({}, true), 390_000); assert.equal(time({ attacks: saved }, true), 450_000); assert.equal(time({ ai: true, attacks: saved }, true), 1_710_000);
  assert.equal(time({ origin: "benchmark" }, false), 300_000); assert.ok(time({ origin: "benchmark" }, true) >= time({}, true));
  for (const origin of ["submission", "benchmark"]) for (const ai of [false, true]) for (const attacks of [[], saved]) for (const box of [false, true]) assert.ok(left * 1000 - time({ origin, ai, attacks }, box) >= 120_000, JSON.stringify({ left, origin, ai, box }));
});
test("an attack of a kind that is added later is tried again on the next version too", async () => {
  while (await workOnce(store)); const rules = STRESS_RULES as any, me = await store.account("later"); rules[99] = { ...rules[1], rule: "made-up-kind" };
  try {
    const one = await store.submit(me, { name: "a", files: FILES }), job = (await store.claim())!; assert.equal(job.id, one.id);
    await store.finish(job, { ...nothing, findings: [{ component: "Contracts", rule: "made-up-kind", title: "t", severity: "high", basis: "reproduced", state: "reproduced", path: "A.sol", line: 1, evidence: "x", fix: "x", proof: { name: "A", rule: "made-up-kind", result: "exploit works", environment: "stress test", steps: [] }, review: null }] } as any);
    await store.submit(me, { name: "b", files: [{ path: "A.sol", content: "contract A { uint x; }" }], previous: one.id }); const next = (await store.claim())!; await store.finish(next, nothing);
    assert.deepEqual(next.attacks, [{ rule: 99, path: "A.sol", contract: "A", play: null }]);
  } finally { delete rules[99]; }
});
test("a long AI review does not hold up the others: the second place never takes one, and the first takes everything", async () => {
  while (await workOnce(store)); const me = await store.account("lanes"), put = (name: string, ai: boolean) => store.submit(me, { name, files: FILES, ai }), slow = await put("slow", true);
  assert.equal(await store.claim(true), null, "the AI audit waits for the first place"); const quick = await put("quick", false), next = await put("next", false);
  const one = (await store.claim())!; assert.equal(one.id, slow.id); const two = (await store.claim(true))!; assert.equal(two.id, quick.id, "it runs next to the review");
  await store.finish(two, nothing); const three = (await store.claim(true))!; assert.equal(three.id, next.id); await store.finish(three, nothing); await store.finish(one, nothing);
  const w = worker.startWorker(store, 20); try { const last = await put("last", true); w.kick(); for (let i = 0; i < 400 && (await db.query("select status from audit where id = $1", [last.id]))[0]!.status !== "done"; i++) await new Promise(r => setTimeout(r, 50)); assert.equal((await db.query("select status from audit where id = $1", [last.id]))[0]!.status, "done"); } finally { await w.stop(); }
  const after = await put("after", false); await new Promise(r => setTimeout(r, 200)); assert.equal((await db.query("select status from audit where id = $1", [after.id]))[0]!.status, "queued", "a stopped worker takes nothing new"); await clear();
});
