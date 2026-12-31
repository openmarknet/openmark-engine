// The visitor's door: private results, one browser each, code deleted after the check, and limits a stranger cannot walk around.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { request, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after, before } from "node:test";
import { createApi } from "../src/api.ts";
import { openDb, type Db } from "../src/db.ts";
import { GUEST, Meter } from "../src/guest.ts";
import { signingKey } from "../src/manifest.ts";
import { Store } from "../src/store.ts";
import { workOnce } from "../src/worker.ts";
import { signAs } from "./sign.ts";

const APP = "https://app.test", CODE = "pragma solidity ^0.8.0;\ncontract A { function f() external { require(tx.origin == address(1)); } }";
let db: Db, store: Store, server: ReturnType<typeof createApi>, port = 0, clock = Date.now(), nextIp = 1;
before(async () => {
  db = await openDb(); store = new Store(db, signingKey(join(mkdtempSync(join(tmpdir(), "om-")), "k.pem")));
  server = createApi(store, { now: () => clock, app: { origins: [APP], trustProxy: true } });
  await new Promise<void>(r => server.listen(0, "127.0.0.1", r)); port = (server.address() as AddressInfo).port;
});
after(async () => { server.close(); server.closeAllConnections(); await db.close(); });

// node:http, because fetch refuses to send Origin, Cookie and Sec-Fetch-Site.
type Out = { status: number; json: any; text: string; cookie: string; set: string };
const call = (method: string, path: string, o: { cookie?: string; body?: unknown; ip?: string; headers?: Record<string, string> } = {}) => new Promise<Out>((ok, no) => {
  const body = o.body === undefined ? undefined : JSON.stringify(o.body);
  const r = request({ port, host: "127.0.0.1", method, path, headers: { origin: APP, "sec-fetch-site": "same-origin", "x-real-ip": o.ip ?? "10.0.0.1", ...(o.cookie ? { cookie: o.cookie } : {}), ...(body ? { "content-type": "application/json" } : {}), ...o.headers } }, (res: IncomingMessage) => {
    let text = ""; res.on("data", d => (text += d)); res.on("end", () => { let json = null; try { json = JSON.parse(text); } catch {} const set = String(res.headers["set-cookie"] ?? ""); ok({ status: res.statusCode!, json, text, set, cookie: set.split(";")[0]! }); });
  });
  r.on("error", no); r.end(body);
});
const send = (o: Parameters<typeof call>[2] = {}, content = CODE) => call("POST", "/api/audits", { ip: `10.1.0.${nextIp++}`, body: { name: "A.sol", files: [{ path: "A.sol", content }] }, ...o });
const work = async () => { while (await workOnce(store)); };
const stored = async (id: string) => (await db.query("select count(*)::int as n from audit_file where audit_id = $1", [id]))[0]!.n;

test("a visitor sends code, waits and reads the result, and the code is gone", async () => {
  const a = await send(); assert.equal(a.status, 202, a.text);
  assert.match(a.set, /^om_guest=omg_[\w-]{43}; Path=\/api; HttpOnly; SameSite=Strict; Max-Age=\d+; Secure$/);
  const wait = await call("GET", `/api/audits/${a.json.id}`, { cookie: a.cookie }); assert.equal(wait.json.status, "queued"); assert.equal(typeof wait.json.ahead, "number");
  assert.equal(await stored(a.json.id), 1); await work(); assert.equal(await stored(a.json.id), 0);
  assert.equal((await call("GET", `/api/audits/${a.json.id}`, { cookie: a.cookie })).json.status, "done");
  const r = await call("GET", `/api/audits/${a.json.id}/report`, { cookie: a.cookie });
  assert.equal(r.status, 200); assert.equal(r.json.score, null); assert.ok(r.json.findings.some((f: any) => f.rule === "tx-origin"));
  assert.equal((await call("GET", "/api/audits", { cookie: a.cookie })).json.items.length, 1);
});
test("the place in the line is counted", async () => {
  await work(); const a = await send(), b = await send();
  assert.equal((await call("GET", `/api/audits/${a.json.id}`, { cookie: a.cookie })).json.ahead, 0); assert.equal((await call("GET", `/api/audits/${b.json.id}`, { cookie: b.cookie })).json.ahead, 1); await work();
});
test("another browser, no cookie and a made-up cookie see nothing", async () => {
  const a = await send(), b = await send(); await work();
  for (const cookie of [b.cookie, "", `om_guest=omg_${"x".repeat(43)}`, "om_guest=' or 1=1"]) {
    for (const [m, p] of [["GET", ""], ["GET", "/report"], ["DELETE", ""]] as const) assert.equal((await call(m, `/api/audits/${a.json.id}${p}`, { cookie })).status, 404);
  }
  assert.deepEqual((await call("GET", "/api/audits")).json.items, []); assert.equal((await call("GET", `/audits/${a.json.id}`)).status, 404);
});
test("a visitor's secret opens nothing in the customer API", async () => {
  const a = await send(), secret = a.cookie.split("=")[1]!;
  for (const path of ["/v1/audits", `/v1/audits/${a.json.id}`]) assert.equal((await call("GET", path, { headers: { authorization: `Bearer ${secret}` } })).status, 401); await work();
});
test("another website cannot send or delete for a visitor", async () => {
  const a = await send(); await work();
  const strange: Record<string, string>[] = [{ origin: "https://evil.test" }, { origin: "null" }, { origin: "" }, { "sec-fetch-site": "cross-site" }, { "sec-fetch-site": "same-site" }];
  for (const headers of strange) {
    assert.equal((await send({ headers })).status, 403); assert.equal((await call("DELETE", `/api/audits/${a.json.id}`, { cookie: a.cookie, headers })).status, 403);
  }
  assert.equal((await call("DELETE", `/api/audits/${a.json.id}`, { cookie: a.cookie })).status, 204); assert.equal((await call("GET", `/api/audits/${a.json.id}/report`, { cookie: a.cookie })).status, 404);
});
test("a visitor cannot make a result public", async () => {
  const a = await send({ body: { name: "x", files: [{ path: "A.sol", content: CODE }], visibility: "public", authorized: true } });
  assert.equal(a.status, 202); await work(); assert.equal((await call("GET", `/audits/${a.json.id}`)).status, 404);
});
test("one browser has at most four audits waiting", async () => {
  const a = await send(), more = await Promise.all([1, 2].map(n => send({ cookie: a.cookie }, `${CODE}// ${n}`)));
  assert.deepEqual(more.map(m => m.status), [202, 202]); assert.equal((await send({ cookie: a.cookie }, `${CODE}// 3`)).status, 202);
  assert.equal((await send({ cookie: a.cookie }, `${CODE}// 4`)).status, 429); await work();
});
test("the shared line has an end", async () => {
  const waiting = async () => (await db.query("select count(*)::int as n from audit where status = 'queued'"))[0]!.n; assert.equal(await waiting(), 0);
  for (let i = 0; i < GUEST.line; i++) assert.equal((await send()).status, 202);
  const full = await send(); assert.equal(full.status, 429); assert.match(full.json.error, /Many audits are waiting/); assert.equal(await waiting(), GUEST.line);
  await db.query("delete from audit where status = 'queued'");
});
test("one address cannot send without end, also with new cookies, and time opens the door again", async () => {
  const ip = "10.9.9.9"; let last = 0;
  for (let i = 0; i <= GUEST.perHour; i++) { const r = await send({ ip }); last = r.status; if (i % 5 === 4) await db.query("delete from audit where status = 'queued'"); }
  assert.equal(last, 429); clock += 3_600_001; assert.equal((await send({ ip })).status, 202); await db.query("delete from audit where status = 'queued'");
});
test("a block of new-style addresses counts as one visitor", async () => {
  let last = 0; for (let i = 0; i <= GUEST.perHour; i++) { last = (await send({ ip: `2001:db8:1:2::${i.toString(16)}` })).status; if (i % 5 === 4) await db.query("delete from audit where status = 'queued'"); }
  assert.equal(last, 429); await db.query("delete from audit where status = 'queued'");
});
test("results and empty visitors are deleted after the promised days, customers are not", async () => {
  const old = await send(), fresh = await send(), kept = await store.submit(await store.account("customer"), { name: "c", files: [{ path: "A.sol", content: CODE }] }); await work();
  await db.query("update audit set created_at = now() - make_interval(days => $2) where id = any($1::uuid[])", [[old.json.id, kept.id], GUEST.days + 1]);
  await db.query("update account set created_at = now() - interval '40 days'"); await store.sweep();
  assert.equal((await call("GET", `/api/audits/${old.json.id}`, { cookie: old.cookie })).status, 404); assert.equal((await call("GET", `/api/audits/${fresh.json.id}`, { cookie: fresh.cookie })).status, 200);
  assert.equal((await db.query("select 1 from audit where id = $1", [kept.id])).length, 1); assert.equal((await db.query("select 1 from api_key where hash is not null and account_id not in (select id from account)")).length, 0);
});
test("code is also deleted when the audit fails for good", async () => {
  const a = await send(), job = (await store.claim())!; assert.equal(job.id, a.json.id); await store.step(job, "slither");
  assert.equal((await call("GET", `/api/audits/${a.json.id}`, { cookie: a.cookie })).json.step, "slither"); await store.fail(job, "Too slow.", true);
  const s = (await call("GET", `/api/audits/${a.json.id}`, { cookie: a.cookie })).json; assert.equal(s.status, "failed"); assert.equal(s.error, "Too slow."); assert.equal(await stored(a.json.id), 0);
});
test("without the setting the door does not exist", async () => {
  const shut = createApi(store); await new Promise<void>(r => shut.listen(0, "127.0.0.1", r));
  assert.equal((await fetch(`http://127.0.0.1:${(shut.address() as AddressInfo).port}/api/ready`)).status, 404); shut.close(); shut.closeAllConnections();
});
test("the meter forgets old visitors", () => {
  const m = new Meter(1, 10); for (let i = 0; i < 20_002; i++) m.take(String(i), 0); m.take("new", 1100); assert.ok(m.seen.size < 5);
});

const signIn = async (key: bigint, o: Parameters<typeof call>[2] = {}) => {
  const { address } = signAs(key, ""), s = await call("POST", "/api/wallet/start", { ...o, body: { address } }); assert.equal(s.status, 200, s.text);
  return call("POST", "/api/wallet/finish", { ...o, body: { nonce: s.json.nonce, signature: signAs(key, s.json.message).signature } });
};
test("a wallet signs in, keeps what the visitor did before, and finds it again in another browser", async () => {
  const a = await send(); await work(); const me = await signIn(11n, { cookie: a.cookie });
  assert.equal(me.status, 200, me.text); assert.equal(me.json.wallet.toLowerCase(), signAs(11n, "").address); assert.notEqual(me.cookie, a.cookie);
  assert.equal((await call("GET", `/api/audits/${a.json.id}/report`, { cookie: me.cookie })).status, 200); assert.equal((await call("GET", `/api/audits/${a.json.id}`, { cookie: a.cookie })).status, 404);
  const other = await signIn(11n); assert.deepEqual((await call("GET", "/api/me", { cookie: other.cookie })).json, { wallet: me.json.wallet, audits: 1 });
  const stranger = await signIn(12n); assert.equal((await call("GET", `/api/audits/${a.json.id}`, { cookie: stranger.cookie })).status, 404);
  const mine = await send({ cookie: me.cookie }); await work(); assert.equal(await stored(mine.json.id), 0); assert.equal((await call("GET", "/api/me", { cookie: other.cookie })).json.audits, 2);
});
test("a wrong signature, a used text and another website do not sign in", async () => {
  const { address } = signAs(21n, ""), start = async () => (await call("POST", "/api/wallet/start", { body: { address } })).json, finish = (nonce: string, signature: string, headers = {}) => call("POST", "/api/wallet/finish", { body: { nonce, signature }, headers });
  const one = await start(); assert.equal((await finish(one.nonce, signAs(22n, one.message).signature)).status, 401); assert.equal((await finish(one.nonce, signAs(21n, one.message).signature)).status, 401);
  const two = await start(); assert.equal((await finish(two.nonce, signAs(21n, two.message).signature)).status, 200); assert.equal((await finish(two.nonce, signAs(21n, two.message).signature)).status, 401);
  const three = await start(); assert.equal((await finish(three.nonce, signAs(21n, three.message).signature, { origin: "https://evil.test" })).status, 403);
  const four = await start(), was = clock; clock += 300_001; assert.equal((await finish(four.nonce, signAs(21n, four.message).signature)).status, 401); clock = was;
  assert.equal((await finish(three.nonce, `0x${"ab".repeat(400)}`)).status, 422); assert.equal((await call("POST", "/api/wallet/start", { body: { address: "0x12" } })).status, 422);
});
test("signing out ends this sign-in only, and an old sign-in ends by itself", async () => {
  const a = await signIn(31n, { ip: "10.3.0.1" }), b = await signIn(31n, { ip: "10.3.0.1" }), who = async (cookie: string) => (await call("GET", "/api/me", { cookie })).json.wallet;
  const out = await call("POST", "/api/wallet/leave", { cookie: a.cookie }); assert.equal(out.status, 204); assert.match(out.set, /Max-Age=0/); assert.equal(await who(a.cookie), null); assert.ok(await who(b.cookie));
  await db.query("update api_key set expires_at = now() - interval '1 second' where expires_at is not null"); assert.equal(await who(b.cookie), null); await store.sweep(); assert.equal((await db.query("select 1 from api_key where expires_at is not null")).length, 0);
  assert.equal((await call("GET", "/v1/audits", { headers: { authorization: `Bearer ${(await signIn(31n, { ip: "10.3.0.1" })).cookie.split("=")[1]}` } })).status, 401);
});
test("saved tool answers are gone after a day", async () => {
  await store.toolCache.put("old", { a: 1 }); await store.toolCache.put("fresh", { a: 2 }); await db.query("update tool_cache set created_at = now() - interval '25 hours' where key = 'old'");
  await store.sweep(); assert.equal(await store.toolCache.get("old"), undefined); assert.deepEqual(await store.toolCache.get("fresh"), { a: 2 });
});
test("a wallet keeps its results, and deleting everything really deletes everything", async () => {
  const a = await signIn(41n, { ip: "10.4.0.1" }), one = await send({ cookie: a.cookie }); await work();
  await db.query("update audit set created_at = now() - interval '400 days' where id = $1", [one.json.id]); await store.sweep(); assert.equal((await call("GET", `/api/audits/${one.json.id}`, { cookie: a.cookie })).status, 200);
  assert.equal((await call("DELETE", "/api/me", { cookie: a.cookie, headers: { origin: "https://evil.test" } })).status, 403); assert.equal((await call("DELETE", "/api/me", { cookie: a.cookie })).status, 204);
  assert.equal((await db.query("select 1 from audit where id = $1", [one.json.id])).length, 0); assert.equal((await db.query("select 1 from report where audit_id = $1", [one.json.id])).length, 0); assert.equal((await db.query("select 1 from account where wallet = $1", [signAs(41n, "").address])).length, 0);
});
