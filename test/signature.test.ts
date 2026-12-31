// Every way a report leaves the engine carries a signature that fits exactly what was sent, also when findings are held back.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApi } from "../src/api.ts";
import { openDb, type Db } from "../src/db.ts";
import { signingKey } from "../src/manifest.ts";
import { Store } from "../src/store.ts";
// @ts-ignore The same file that the website and the app use in the browser.
import { checkReport } from "../verify/signature.js";

let db: Db, store: Store, server: ReturnType<typeof createApi>, base = "", clock = Date.now(), id = "", keys: { id: string; key: string }[] = [];
const A = "om_alice_00000000000000000000", R = "om_rita_000000000000000000000";
const get = async (path: string, who?: string) => { const r = await fetch(base + path, { headers: who ? { authorization: `Bearer ${who}` } : {} }); assert.equal(r.status, 200, path); return r.json() as Promise<any>; };
before(async () => {
  db = await openDb(); store = new Store(db, signingKey(join(mkdtempSync(join(tmpdir(), "om-")), "k.pem")));
  await store.addKey("alice", A, "customer"); await store.addKey("rita", R, "reviewer");
  server = createApi(store, { now: () => clock, app: { origins: ["https://app.test"], trustProxy: true, insecure: false } });
  await new Promise<void>(r => server.listen(0, "127.0.0.1", r)); base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const who = (await store.caller(A))!; id = (await store.submit(who.accountId, { name: "Shop", files: [{ path: "src/A.sol", content: "contract A {}\n" }], visibility: "public", authorized: true })).id;
  const job = (await store.claim())!, f = { component: "Contracts", rule: "r", title: "secret title", severity: "high", basis: "tool_and_model", state: "candidate", path: "src/A.sol", line: 1, evidence: "1  secret", fix: "secret fix", proof: null, review: null };
  assert.ok(await store.finish(job, { tokens: [], attacks: [], tools: [{ tool: "slither", status: "done", detail: "ok", ms: 5 }], components: [{ name: "Contracts", type: "smart contract", files: 1, assessed: true, level: "D", withheld: null }], findings: [f, { ...f, rule: "s", title: "small", severity: "low", line: 9, evidence: "9  x", fix: "small fix" }] } as any));
  keys = [await get("/api/key")];
});
after(async () => { server.close(); server.closeAllConnections(); await db.close(); });

test("the owner's version and the public version each have a signature of their own", async () => {
  const full = await get(`/v1/audits/${id}/report`, A), held = await get(`/audits/${id}.json`), app = await get(`/api/public/${id}`);
  assert.deepEqual([full.view, held.view, app.view], ["full", "held", "held"]); assert.ok(!JSON.stringify([held, app]).includes("secret"));
  for (const r of [full, held, app]) assert.equal(await checkReport(r, keys), "valid", r.view);
  assert.equal(await checkReport({ ...held, view: "full" }, keys), "changed", "the public version cannot pass as the complete one");
  assert.equal(await checkReport({ ...held, findings: held.findings.filter((f: any) => !f.heldUntil && !f.unproven) }, keys), "changed", "a finding that is held back cannot be cut out");
  assert.equal(await checkReport({ ...full, signature: held.signature }, keys), "changed");
});
test("a decision of a reviewer changes the date and the signature, and an old copy keeps its old date", async () => {
  const old = await get(`/v1/audits/${id}/report`, A), f = old.findings.find((x: any) => x.severity === "high"); assert.equal(old.updatedAt, old.finishedAt);
  assert.equal((await fetch(`${base}/v1/findings/${f.id}/transitions`, { method: "POST", headers: { authorization: `Bearer ${R}`, "content-type": "application/json" }, body: JSON.stringify({ to: "confirmed", reason: "seen" }) })).status, 200);
  const now = await get(`/v1/audits/${id}/report`, A); assert.equal(await checkReport(now, keys), "valid"); assert.ok(now.updatedAt > old.updatedAt); assert.equal(now.finishedAt, old.finishedAt);
  assert.equal(await checkReport({ ...now, findings: old.findings, score: old.score }, keys), "changed");
});
test("after 90 days the open version is signed too", async () => {
  clock += 91 * 86_400_000; const open = await get(`/audits/${id}.json`), app = await get(`/api/public/${id}`);
  for (const r of [open, app]) { assert.equal(r.view, "open"); assert.ok(JSON.stringify(r).includes("secret title")); assert.equal(await checkReport(r, keys), "valid"); }
});
test("the engine gives away its public key and nothing of the private one", async () => { assert.deepEqual(Object.keys(keys[0]!).sort(), ["id", "key"]); assert.equal(Buffer.from(keys[0]!.key, "base64").length, 120); });
test("a number that JSON cannot write never passes as an empty field", async () => {
  const text = JSON.stringify(await get(`/v1/audits/${id}/report`, A)); assert.equal(await checkReport(JSON.parse(text), keys), "valid");
  const empty = [...text.matchAll(/:null/g)].map(m => m.index); assert.ok(empty.length > 1);
  for (const n of ["1e999", "-1e999"]) for (const i of empty) assert.equal(await checkReport(JSON.parse(`${text.slice(0, i)}:${n}${text.slice(i + 5)}`), keys), "changed", `${text.slice(i - 20, i)} ${n}`);
});
