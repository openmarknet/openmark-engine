// Audits of public projects: the code must really be the project's, serious details stay with the owner, and nobody can talk their way around that.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { request, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after, before } from "node:test";
import { createApi } from "../src/api.ts";
import { openDb, type Db } from "../src/db.ts";
import { GUEST } from "../src/guest.ts";
import { signingKey } from "../src/manifest.ts";
import { blobHash, pick, repoRef, verify, type Git } from "../src/repo.ts";
import { Store } from "../src/store.ts";
import { workOnce } from "../src/worker.ts";
import { signAs } from "./sign.ts";

const APP = "https://app.test", KEY = "7d41c09e5b2f8a63e1d70c94b85f3a26c07e91d4f2a86b35d918e40c7ba5263f", SHA = "a".repeat(40), SECRET_LINE = "require(tx.origin == address(1))";
const FILES = [{ path: "src/A.sol", content: `pragma solidity ^0.8.0;\n\ncontract A {\n  function f() external { ${SECRET_LINE}; }\n}` }, { path: "script/deploy.ts", content: `const privateKey: Hex = "0x${KEY}";\n` }];
// A small GitHub of our own. "forks" holds commits that GitHub shows under the original's name although a stranger made them.
const hub = { id: 77, name: "Acme/Bank", private: false, files: FILES, proof: null as string | null, status: 200, asked: [] as string[] };
const git: Git = async path => {
  hub.asked.push(path);
  const ok = (v: unknown) => ({ status: 200, text: typeof v === "string" ? v : JSON.stringify(v) }), no = { status: 404, text: "{}" };
  if (hub.status !== 200) return { status: hub.status, text: "{}" };
  if (/^\/repos\/acme\/bank$/i.test(path)) return ok({ id: hub.id, full_name: hub.name, private: hub.private });
  if (/\/commits\/(HEAD|heads\/main|tags\/v1)$/.test(path)) return ok(SHA);
  if (path.endsWith(`/git/trees/${SHA}?recursive=1`)) return ok({ tree: [...hub.files.map(f => ({ path: f.path, type: "blob", mode: "100644", sha: blobHash(f.content), size: f.content.length })), { path: "README.md", type: "blob", sha: "1" }, { path: "node_modules/x/B.sol", type: "blob", sha: "2" }, { path: "link.sol", type: "blob", mode: "120000", sha: "3" }] });
  if (path.endsWith("/contents/openmark.txt")) return hub.proof === null ? no : ok(hub.proof);
  return no;
};
let db: Db, store: Store, server: ReturnType<typeof createApi>, port = 0, clock = Date.now(), ip = 1;
before(async () => {
  db = await openDb(); store = new Store(db, signingKey(join(mkdtempSync(join(tmpdir(), "om-")), "k.pem")));
  server = createApi(store, { now: () => clock, app: { origins: [APP], trustProxy: true }, git });
  await new Promise<void>(r => server.listen(0, "127.0.0.1", r)); port = (server.address() as AddressInfo).port;
});
after(async () => { server.close(); server.closeAllConnections(); await db.close(); });
type Out = { status: number; json: any; text: string; cookie: string };
const call = (method: string, path: string, o: { cookie?: string; body?: unknown; ip?: string; headers?: Record<string, string> } = {}) => new Promise<Out>((ok, no) => {
  const body = o.body === undefined ? undefined : JSON.stringify(o.body);
  const r = request({ port, host: "127.0.0.1", method, path, headers: { origin: APP, "sec-fetch-site": "same-origin", "x-real-ip": o.ip ?? `10.2.0.${ip++ % 250}`, ...(o.cookie ? { cookie: o.cookie } : {}), ...(body ? { "content-type": "application/json" } : {}), ...o.headers } }, (res: IncomingMessage) => {
    let text = ""; res.on("data", d => (text += d)); res.on("end", () => { let json = null; try { json = JSON.parse(text); } catch { /* no JSON */ } ok({ status: res.statusCode!, json, text, cookie: String(res.headers["set-cookie"] ?? "").split(";")[0]! }); });
  });
  r.on("error", no); r.end(body);
});
const AT = { owner: "acme", repo: "bank" }, send = (more = {}, o = {}) => call("POST", "/api/audits", { body: { name: "Scam by Acme", files: FILES, repo: AT, ...more }, ...o });
const done = async (more = {}, o = {}) => { const a = await send(more, o); assert.equal(a.status, 202, a.text); while (await workOnce(store)); return a; };
const hides = (text: string, what = "") => { for (const w of ["tx.origin", "privateKey", "deploy.ts", KEY, "src/A.sol"]) assert.ok(!text.includes(w), `${what} shows ${w}`); };

test("whoever starts an audit of a public project sees what everybody sees", async () => {
  const a = await done(), id = a.json.id, mine = await call("GET", `/api/audits/${id}/report`, { cookie: a.cookie }), open = await call("GET", `/api/public/${id}`);
  for (const r of [mine, open]) {
    assert.equal(r.status, 200); hides(JSON.stringify(r.json.findings.filter((f: any) => f.severity !== "low")), "the report");
    assert.equal(r.json.access.view, "held"); assert.equal(r.json.findings.filter((f: any) => f.severity === "high").length, 1); assert.ok(r.json.findings.some((f: any) => f.rule === "floating-pragma"));
  }
  assert.equal(open.json.name, "Acme/Bank"); assert.deepEqual(open.json.project, { repo: "Acme/Bank", commit: SHA, path: "" }); assert.ok(!open.text.includes("Scam"));
  assert.equal((await call("GET", `/api/audits/${id}/report`)).status, 404, "the private door stays private");
});
test("words of a visitor never reach the report of a project", async () => {
  const a = await done({ name: "RUG PULL", components: [{ name: "Stolen money", type: "token", paths: ["src/A.sol"] }] }), r = await call("GET", `/api/public/${a.json.id}`);
  assert.ok(!/RUG|Stolen/.test(r.text)); assert.deepEqual(r.json.components.map((c: any) => c.name), ["Contracts", "Services"]);
});
test("code that is not exactly the project's is refused", async () => {
  const bad: [object, RegExp][] = [
    [{ files: [{ ...FILES[0]!, content: `${FILES[0]!.content} ` }, FILES[1]!] }, /not the same as on GitHub/], [{ files: [...FILES, { path: "src/Planted.sol", content: "contract P {}" }] }, /Planted\.sol is not the same/],
    [{ files: [FILES[0]!] }, /deploy\.ts is missing/], [{ files: [{ path: "src/a.sol", content: FILES[0]!.content }, FILES[1]!] }, /not the same/],
    [{ repo: { ...AT, ref: "b".repeat(40) } }, /without a commit/], [{ repo: { ...AT, ref: "bbbbbbb" } }, /without a commit/], [{ repo: { ...AT, ref: "refs/pull/1/head" } }, /without a commit/], [{ repo: { ...AT, ref: "pull/1/head" } }, /without a commit/],
    [{ repo: { ...AT, ref: "gone" } }, /no public code/], [{ repo: { owner: "acme", repo: "other" } }, /no public code/],
  ];
  for (const [more, words] of bad) { const r = await send(more); assert.equal(r.status, 422, JSON.stringify(more)); assert.match(r.json.error, words); }
  for (const repo of ["acme/bank", null, {}, { owner: "..", repo: "x" }, { owner: "a/b", repo: "x" }, { ...AT, ref: "../../x" }, { ...AT, ref: "x?y=1" }, { ...AT, path: "../x" }, { ...AT, host: "evil.test" }]) assert.equal((await send({ repo })).status, 422, JSON.stringify(repo));
  assert.equal((await db.query("select count(*)::int as n from audit where status = 'queued'"))[0]!.n, 0);
});
test("a private repository, and a GitHub that does not answer, start nothing", async () => {
  hub.private = true; assert.match((await send()).json.error, /no public code/); hub.private = false;
  for (const [status, words] of [[403, /limited number/], [500, /not answer as expected/]] as const) { hub.status = status; assert.match((await send()).json.error, words); } hub.status = 200;
});
test("only a file in the project opens the details to its owner", async () => {
  const a = await done(), id = a.json.id, ask = (cookie = "", check = true) => call("POST", `/api/public/${id}/owner`, { cookie, body: { check } });
  hub.proof = null; const first = await ask("", false); assert.equal(first.status, 200); assert.match(first.json.line, /^openmark-owner=[\w-]{24}$/); assert.equal(first.json.file, "openmark.txt"); assert.equal(first.json.proven, false);
  const owner = first.cookie; assert.equal((await ask(owner)).json.proven, false, "there is no file yet");
  hub.proof = `hello\r\n  ${first.json.line}  \r\n`;
  assert.equal((await ask(a.cookie)).json.proven, false, "the line of somebody else proves nothing"); assert.equal((await ask()).json.proven, false);
  hub.id = 78; assert.equal((await ask(owner)).status, 422, "the name now belongs to another project"); hub.id = 77;
  assert.equal((await call("POST", `/api/public/${id}/open`, { cookie: owner, body: {} })).status, 403);
  assert.equal((await ask(owner)).json.proven, true);
  const full = await call("GET", `/api/public/${id}`, { cookie: owner }); assert.equal(full.json.access.view, "full"); assert.ok(full.text.includes("tx.origin")); assert.ok(!full.text.includes(KEY));
  for (const cookie of ["", a.cookie]) assert.equal((await call("GET", `/api/public/${id}`, { cookie })).json.access.view, "held");
  // The owner takes the proof along when a wallet is connected, and it ends after 90 days.
  await db.query("update repo_owner set proven_at = now() - interval '91 days' where proven_at is not null"); assert.equal((await call("GET", `/api/public/${id}`, { cookie: owner })).json.access.view, "held");
  assert.equal((await ask(owner)).json.proven, true);
  const key = 7n, start = await call("POST", "/api/wallet/start", { cookie: owner, body: { address: signAs(key, "x").address } }), wallet = await call("POST", "/api/wallet/finish", { cookie: owner, body: { nonce: start.json.nonce, signature: signAs(key, start.json.message).signature } });
  assert.equal(wallet.status, 200, wallet.text); assert.equal((await call("GET", `/api/public/${id}`, { cookie: wallet.cookie })).json.access.view, "full");
  // Fixed: the owner opens it for everybody.
  for (const cookie of ["", a.cookie]) assert.equal((await call("POST", `/api/public/${id}/open`, { cookie, body: {} })).status, 403);
  assert.equal((await call("POST", `/api/public/${id}/open`, { cookie: wallet.cookie, body: {} })).status, 200);
  const now = await call("GET", `/api/public/${id}`); assert.equal(now.json.access.view, "open"); assert.ok(now.text.includes("tx.origin")); hub.proof = null;
});
test("after 90 days everybody can read the details", async () => {
  const a = await done(), was = clock; clock += 91 * 86_400_000; const r = await call("GET", `/api/public/${a.json.id}`); clock = was;
  assert.equal(r.json.access.view, "open"); assert.ok(r.json.findings.some((f: any) => f.rule === "tx-origin")); assert.ok(!r.text.includes(KEY));
  assert.ok(r.json.findings.filter((f: any) => f.severity === "high").every((f: any) => f.unproven && !f.path), "a serious lead without proof stays closed");
});
test("nobody can delete or hide the report of a project, not even with their account", async () => {
  const a = await done(), id = a.json.id, there = async () => (await call("GET", `/api/public/${id}`)).status;
  assert.equal((await call("POST", `/api/audits/${id}/share`, { cookie: a.cookie, body: { public: false } })).status, 409);
  assert.equal((await call("DELETE", `/api/audits/${id}`, { cookie: a.cookie })).status, 204); assert.equal(await there(), 200); assert.equal((await call("GET", "/api/audits", { cookie: a.cookie })).json.items.length, 0);
  const b = await done(); await call("DELETE", "/api/me", { cookie: b.cookie }); assert.equal((await call("GET", `/api/public/${b.json.id}`)).status, 200);
  const c = await done(); await db.query("update audit set created_at = now() - interval '31 days' where id = $1", [c.json.id]); await store.sweep(); assert.equal((await call("GET", `/api/public/${c.json.id}`)).status, 200); assert.equal((await call("GET", `/api/audits/${c.json.id}`, { cookie: c.cookie })).status, 404);
});
test("your own code is private until you share it, and you can take it back", async () => {
  const a = await done({ repo: undefined, name: "Mine" }), id = a.json.id, seen = async () => await call("GET", `/api/public/${id}`), share = (on: unknown, cookie = a.cookie) => call("POST", `/api/audits/${id}/share`, { cookie, body: { public: on } });
  assert.equal((await seen()).status, 404); const mine = (await call("GET", `/api/audits/${id}/report`, { cookie: a.cookie })).json; assert.equal(mine.access.view, "full"); assert.equal(mine.access.public, false);
  for (const cookie of ["", (await done({ repo: undefined })).cookie]) assert.equal((await share(true, cookie)).status, 404); assert.equal((await share("yes")).status, 422);
  assert.equal((await share(true)).status, 200); const open = await seen(); assert.equal(open.json.access.view, "held"); assert.ok(!open.text.includes("tx.origin")); assert.equal(open.json.project, undefined);
  assert.equal((await call("POST", `/api/public/${id}/owner`, { body: {} })).status, 404); assert.equal((await call("POST", `/api/public/${id}/open`, { cookie: a.cookie, body: {} })).status, 200); assert.equal((await seen()).json.access.view, "open");
  assert.equal((await share(false)).status, 200); assert.equal((await seen()).status, 404); await share(true); assert.equal((await seen()).json.access.view, "held", "sharing again starts closed");
  await call("DELETE", `/api/audits/${id}`, { cookie: a.cookie }); assert.equal((await seen()).status, 404);
});
test("another website can neither open nor share anything", async () => {
  const a = await done({ repo: undefined }), headers = { origin: "https://evil.test" };
  for (const path of [`/api/audits/${a.json.id}/share`, `/api/public/${a.json.id}/open`, `/api/public/${a.json.id}/owner`]) assert.equal((await call("POST", path, { cookie: a.cookie, headers, body: { public: true } })).status, 403);
});
test("one visitor cannot use up our questions to GitHub", async () => {
  const from = "10.7.7.7"; let last = { status: 0, json: null as any }; for (let i = 0; i <= GUEST.projects; i++) last = await send({ repo: { owner: "acme", repo: "other" } }, { ip: from }); assert.equal(last.status, 429); assert.match(last.json.error, /6 public projects an hour/);
});
test("the files of a project are chosen by one rule", async () => {
  const blob = (path: string, size = 1, mode = "100644") => ({ path, size, mode, type: "blob", sha: "x" }), names = (l: { path: string }[]) => l.map(x => x.path);
  assert.deepEqual(names(pick([blob("a.sol"), blob("b.rs"), blob("c.md"), blob(".github/x.js"), blob("node_modules/y.js"), blob("l.py", 1, "120000")], "")), ["a.sol", "b.rs"]);
  assert.deepEqual(names(pick([blob("src/a.sol"), blob("src2/b.sol"), blob("src/x/c.sol")], "src")), ["src/a.sol", "src/x/c.sol"]);
  assert.deepEqual(names(pick([blob("a.sol"), blob("big.js", 17e6)], "")), ["a.sol"]);
  assert.deepEqual(repoRef({ owner: "a", repo: "b.c" }), { owner: "a", repo: "b.c", ref: "HEAD", path: "" });
  assert.deepEqual(names(pick([blob("t.sol"), blob("a.yul", 6e6), blob("b.eas", 14e6)], "")), ["t.sol", "a.yul", "b.eas"], "one test file never stands for a project in Yul");
  hub.asked.length = 0; await verify(repoRef({ ...AT, ref: "main" }), FILES, git); await verify(repoRef({ ...AT, ref: "v1" }), FILES, git); assert.ok(hub.asked.every(p => p.startsWith("/repos/"))); assert.ok(hub.asked.includes("/repos/Acme/Bank/commits/heads/main"));
});
test("a project with the newer, longer names for its files is compared too", async () => {
  const long = "b".repeat(64), files = [{ path: "src/V.yul", content: "object \"V\" { code { } }\n" }]; let sha = blobHash(files[0]!.content, true); assert.equal(sha.length, 64);
  const newer: Git = async path => ({ status: 200, text: /\/commits\//.test(path) ? long : JSON.stringify(path.includes("/git/trees/") ? { tree: [{ path: "src/V.yul", type: "blob", mode: "100644", sha, size: 26 }] } : { id: 5, full_name: "acme/new", private: false }) });
  assert.equal((await verify(repoRef({ owner: "acme", repo: "new" }), files, newer)).commit, long); await assert.rejects(verify(repoRef({ owner: "acme", repo: "new" }), [{ ...files[0]!, content: "other" }], newer), /not the same as on GitHub/);
  sha = blobHash("something else", true); await assert.rejects(verify(repoRef({ owner: "acme", repo: "new" }), files, newer), /not the same as on GitHub/);
});
