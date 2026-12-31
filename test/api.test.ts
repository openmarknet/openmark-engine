import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { connect, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after, before, mock } from "node:test";
import { inspect } from "node:util";
import { createApi } from "../src/api.ts";
import { migrate, openDb, type Db } from "../src/db.ts";
import { signingKey } from "../src/manifest.ts";
import { publicReport, Store } from "../src/store.ts";
import { readManifest, workOnce } from "../src/worker.ts";

const key = (n: string) => `om_test_${n.repeat(30)}`, A = key("a"), B = key("b"), R = key("r");
const FILES = [{ path: "src/A.sol", content: "pragma solidity ^0.8.0;\ncontract A { function f() external { require(tx.origin == address(1)); } }" }, { path: "deploy.env", content: `PRIVATE_KEY=${"cd".repeat(32)}` }];
let db: Db, store: Store, server: ReturnType<typeof createApi>, base = "", clock = Date.now();

before(async () => {
  db = await openDb(); store = new Store(db, signingKey(join(mkdtempSync(join(tmpdir(), "om-")), "k.pem")));
  await store.addKey("alice", A, "customer"); await store.addKey("bob", B, "customer"); await store.addKey("rita", R, "reviewer");
  server = createApi(store, { now: () => clock });
  await new Promise<void>(r => server.listen(0, "127.0.0.1", r)); base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(async () => { server.close(); server.closeAllConnections(); await db.close(); });

const call = async (method: string, path: string, who?: string, body?: unknown, headers: Record<string, string> = {}) => {
  const res = await fetch(base + path, { method, headers: { ...(who ? { authorization: `Bearer ${who}` } : {}), ...(body === undefined ? {} : { "content-type": "application/json" }), ...headers }, body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body) });
  const text = await res.text(); let json: any = null; try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text, headers: res.headers };
};
const audit = async (extra = {}) => { const r = await call("POST", "/v1/audits", A, { name: "Demo", files: FILES, ...extra }); assert.equal(r.status, 202, r.text); while (await workOnce(store)); return r.json.id as string; };

test("a submission becomes a private report without a score", async () => {
  const id = await audit(), { json, text } = await call("GET", `/v1/audits/${id}/report`, A);
  assert.equal(json.score, null); assert.equal(json.components[0].assessed, false); assert.match(json.components[0].withheld, /did not run/);
  assert.deepEqual(json.findings.map((f: any) => f.rule).sort(), ["floating-pragma", "secret-private-key", "tx-origin"]);
  assert.ok(!text.includes("cdcdcd")); assert.equal(json.tools.find((t: any) => t.tool === "slither").status, "skipped");
  assert.equal((await call("GET", `/audits/${id}`)).status, 404);
});
test("other customers see nothing, reviewers do", async () => {
  const id = await audit(), finding = (await call("GET", `/v1/audits/${id}/report`, A)).json.findings[0].id;
  for (const [m, p] of [["GET", `/v1/audits/${id}`], ["GET", `/v1/audits/${id}/report`], ["DELETE", `/v1/audits/${id}`]] as const) assert.equal((await call(m, p, B)).status, 404);
  assert.equal((await call("POST", `/v1/findings/${finding}/transitions`, B, { to: "disputed", reason: "x" })).status, 404);
  assert.equal((await call("GET", `/v1/audits/${id}/report`, R)).status, 200); assert.equal((await call("GET", `/v1/audits/${id}`)).status, 401); assert.equal((await call("GET", `/v1/audits/${id}`, key("z"))).status, 401);
});
test("public reports need permission and hide details for 90 days", async () => {
  assert.equal((await call("POST", "/v1/audits", A, { name: "x", files: FILES, visibility: "public" })).status, 422);
  const id = await audit({ visibility: "public", authorized: true }), page = await call("GET", `/audits/${id}`), data = await call("GET", `/audits/${id}.json`);
  assert.equal(page.status, 200);
  for (const t of [page.text, data.text]) for (const hidden of ["tx.origin", "deploy.env", "private key"]) assert.ok(!t.includes(hidden), hidden);
  assert.equal(data.json.findings.length, 3); assert.ok(data.text.includes("floating-pragma")); assert.equal(data.json.findings.find((f: any) => f.rule).evidence, "1  pragma solidity ^0.8.0;");
  clock += 91 * 86_400_000;
  try { assert.ok((await call("GET", `/audits/${id}`)).text.includes("tx.origin")); } finally { clock = Date.now(); }
});
test("decisions are checked, logged and change the stored report", async () => {
  const id = await audit(), report = () => call("GET", `/v1/audits/${id}/report`, A), first = await report(), f = first.json.findings.find((x: any) => x.rule === "tx-origin");
  const move = (who: string, to: string, reason: unknown = "because") => call("POST", `/v1/findings/${f.id}/transitions`, who, { to, reason });
  assert.equal((await move(A, "invalid")).status, 409); assert.equal((await move(R, "reproduced")).status, 409); assert.equal((await move(A, "nonsense")).status, 422); assert.equal((await move(A, "disputed", "")).status, 422);
  assert.equal((await move(A, "disputed")).status, 200); assert.equal((await move(R, "invalid")).status, 200);
  const last = await report(), now = last.json.findings.find((x: any) => x.id === f.id);
  assert.deepEqual(now.history.map((h: any) => [h.to, h.actor]), [["candidate", "engine"], ["disputed", "customer: alice"], ["invalid", "reviewer: rita"]]);
  assert.notEqual(first.headers.get("etag"), last.headers.get("etag"));
});
test("unchanged reports are not sent twice, deleted ones are gone at once", async () => {
  const id = await audit(), path = `/v1/audits/${id}/report`, first = await call("GET", path, A), etag = first.headers.get("etag")!;
  assert.equal((await call("GET", path, A, undefined, { "if-none-match": etag })).status, 304);
  assert.equal((await call("DELETE", `/v1/audits/${id}`, A)).status, 204);
  assert.equal((await call("GET", path, A, undefined, { "if-none-match": etag })).status, 404);
  for (const t of ["audit_file", "finding", "component", "tool_run", "report"]) assert.equal((await db.query(`select 1 from ${t} where audit_id = $1`, [id])).length, 0, t);
});
test("sending the same request twice makes one audit", async () => {
  const h = { "idempotency-key": "same" }, body = { name: "Twice", files: FILES };
  const both = await Promise.all([call("POST", "/v1/audits", A, body, h), call("POST", "/v1/audits", A, body, h)]);
  assert.equal(both[0].json.id, both[1].json.id); assert.deepEqual(both.map(r => r.status).sort(), [200, 202]);
  assert.equal((await call("POST", "/v1/audits", A, { ...body, name: "Other" }, h)).status, 409);
  while (await workOnce(store));
});
test("odd input gets a clear answer, never a crash", async () => {
  const cases: [unknown, number][] = [["{", 400], ["[]", 422], [{ name: "x" }, 422], [{ name: "x", files: [] }, 422], [{ name: "", files: FILES }, 422], [{ name: "x", files: FILES, origin: "benchmark" }, 422], [{ name: "x", files: [{ path: "../a.sol", content: "" }] }, 422],
    [{ name: "x", files: [{ path: "a.txt", content: "" }] }, 422], [{ name: "x", files: FILES, components: [{ name: "a", type: "castle", paths: ["src/A.sol"] }] }, 422], [{ name: "x", files: [{ path: "a.sol", content: "a\0b" }] }, 422], [{ name: "x", files: null }, 422]];
  for (const [body, status] of cases) { const r = await call("POST", "/v1/audits", A, body); assert.equal(r.status, status, JSON.stringify(body)); assert.ok(r.json.error); }
  assert.equal((await call("POST", "/v1/audits", A, "x", { "content-type": "text/plain" })).status, 415);
  assert.equal((await call("GET", "/v1/audits?limit=0", A)).status, 422); assert.equal((await call("GET", "/v1/audits?cursor=abc", A)).status, 422); assert.equal((await call("GET", "/nothing")).status, 404);
  assert.equal((await call("POST", "/v1/audits", A, { name: "nul \0 name", files: FILES })).status, 422);
  for (const body of [{ name: "half \ud800", files: FILES }, { name: "x", files: [{ path: "a.sol", content: "\ud800" }] }, { name: "x", files: FILES, components: [{ name: "a\0", type: "token", paths: ["src/A.sol"] }] }]) assert.equal((await call("POST", "/v1/audits", A, body)).status, 422);
});
test("too large requests are refused", async () => {
  const r = await call("POST", "/v1/audits", A, "x".repeat(25 * 1024 * 1024)).catch(() => ({ status: 413 })); assert.equal(r.status, 413);
  assert.equal((await call("GET", "/health")).status, 200);
});
test("lists come in pages without gaps, and waiting audits are limited", async () => {
  for (let i = 0; i < 20; i++) assert.equal((await call("POST", "/v1/audits", B, { name: `n${i}`, files: FILES })).status, 202);
  assert.equal((await call("POST", "/v1/audits", B, { name: "too many", files: FILES })).status, 429);
  const seen: string[] = []; let next: string | null = "";
  while (next !== null) { const r: any = (await call("GET", `/v1/audits?limit=7${next ? `&cursor=${next}` : ""}`, B)).json; seen.push(...r.items.map((i: any) => i.name)); next = r.next; }
  assert.deepEqual(seen, Array.from({ length: 20 }, (_, i) => `n${19 - i}`));
  while (await workOnce(store));
});
test("two workers never take the same job, and a lost job comes back", async () => {
  const id = (await call("POST", "/v1/audits", A, { name: "Lease", files: FILES })).json.id, [one, two] = await Promise.all([store.claim(), store.claim()]);
  const job = (one ?? two)!; assert.equal(one && two, null); assert.equal(job.id, id);
  await db.query("update audit set lease_until = now() - interval '1 minute' where id = $1", [id]);
  const again = (await store.claim())!; assert.equal(again.id, id);
  assert.equal(await store.finish(job, { findings: [], tools: [], components: [], tokens: [], attacks: [] }), false); assert.equal(await store.finish(again, { findings: [], tools: [], components: [], tokens: [], attacks: [] }), true);
});
test("the database itself refuses unsafe rows", async () => {
  const id = await audit(), add = (severity: string, basis: string, state: string) => db.query("insert into finding (audit_id, component, rule, title, severity, basis, state, path, line, evidence, fix) values ($1, 'c', gen_random_uuid()::text, 't', $2, $3, $4, 'p', 1, 'e', 'f')", [id, severity, basis, state]);
  await assert.rejects(add("high", "model_only", "candidate")); await assert.rejects(add("low", "reproduced", "candidate")); await assert.rejects(add("low", "tool_only", "reproduced"));
  const account = await store.account("alice"); await assert.rejects(db.query("insert into audit (account_id, name, origin, visibility, authorized, request_hash) values ($1, 'x', 'benchmark', 'public', true, 'x')", [account]));
});

// ---- Attacks. Each test below failed before its fix. ----
const logged = async (work: () => Promise<unknown>) => { const m = mock.method(console, "error", () => {}); try { await work(); return m.mock.calls.map(c => c.arguments.map(a => typeof a === "string" ? a : inspect(a, { depth: 9 })).join(" ")).join("\n"); } finally { m.mock.restore(); } };
const raw = (text: string) => new Promise<string>((done, bad) => { const s = connect((server.address() as AddressInfo).port, "127.0.0.1", () => s.write(text)); let out = ""; s.on("data", d => { out += d; }).on("end", () => done(out)).on("error", bad); });
const within = <T>(ms: number, p: Promise<T>) => { let t: NodeJS.Timeout; return Promise.race([p, new Promise<never>((_, no) => { t = setTimeout(() => no(new Error(`not done within ${ms} ms`)), ms); })]).finally(() => clearTimeout(t)); };

test("the 90 days start when the owner can read the report, not when the code was sent", async () => {
  const id = await audit({ visibility: "public", authorized: true });
  await db.query("update report set body = jsonb_set(body, '{createdAt}', '\"2020-01-01T00:00:00.000Z\"'), etag = 'waited-long' where audit_id = $1", [id]);
  for (const end of ["", ".json"]) assert.ok(!(await call("GET", `/audits/${id}${end}`)).text.includes("tx.origin"));
});
test("a small finding on the same line as a held one is held too", () => {
  const now = Date.now(), f = { component: "c", path: "a.sol", line: 7, title: "t", evidence: "7  x", state: "candidate", history: [] };
  const shown = publicReport({ createdAt: now, finishedAt: now, findings: [{ ...f, id: "1", severity: "high" }, { ...f, id: "2", severity: "low" }, { ...f, id: "3", severity: "low", line: 9, evidence: "9  y" }] }, now).findings;
  assert.deepEqual(shown.map((x: any) => x.path), [undefined, undefined, "a.sol"]);
});
test("strangers never see account names, nor written answers while details are held", async () => {
  const id = await audit({ visibility: "public", authorized: true }), low = (await call("GET", `/v1/audits/${id}/report`, A)).json.findings.find((f: any) => f.rule === "floating-pragma");
  assert.equal((await call("POST", `/v1/findings/${low.id}/transitions`, A, { to: "accepted", reason: "the real hole is in withdraw" })).status, 200);
  const held = (await call("GET", `/audits/${id}.json`)).text; assert.ok(!held.includes("alice")); assert.ok(!held.includes("withdraw"));
  // The owner reads the full page first, so a shared copy in memory would show up here.
  clock += 91 * 86_400_000;
  try { assert.ok((await call("GET", `/v1/audits/${id}/report`, A)).text.includes("alice")); const open = (await call("GET", `/audits/${id}.json`)).text; assert.ok(!open.includes("alice")); assert.ok(open.includes("withdraw")); } finally { clock = Date.now(); }
});
test("a report deleted while it is being read answers 404", async () => {
  const id = await audit(), tag = store.access.bind(store);
  const m = mock.method(store, "access", async (...a: Parameters<typeof tag>) => { const t = await tag(...a); await db.query("delete from audit where id = $1", [id]); return t; });
  try { let status = 0; await logged(async () => { status = (await call("GET", `/v1/audits/${id}/report`, A)).status; }); assert.equal(status, 404); } finally { m.mock.restore(); }
});
test("logs never repeat code that was sent in", async () => {
  const secret = "customer_code_marker", sent = { name: "Log", files: [{ path: "a.sol", content: secret }] };
  await db.exec("alter table audit_file add constraint broken check (length(content) > 9999) not valid");
  let out = "";
  try { out = await logged(async () => { const r = await call("POST", "/v1/audits", A, sent); assert.equal(r.status, 500); assert.ok(!r.text.includes("broken")); }); } finally { await db.exec("alter table audit_file drop constraint broken"); }
  assert.match(out, /23514/); assert.ok(!out.includes(secret), out.slice(0, 400));
  const id = (await call("POST", "/v1/audits", A, sent)).json.id;
  await db.exec("alter table component add constraint broken check (name = 'x') not valid");
  try { out = await logged(async () => { while (await workOnce(store)); }); } finally { await db.exec("alter table component drop constraint broken"); }
  assert.match(out, /23514/); assert.ok(!out.includes("Contracts"), out.slice(0, 400)); assert.equal((await call("GET", `/v1/audits/${id}`, A)).json.status, "failed");
});
test("a wrong database address never shows its password", async () => {
  for (const url of ["postgres://openmark:hunter2@[bad/x", " postgres://openmark:hunter2@localhost/x"]) await assert.rejects(openDb(url), e => { assert.ok(!inspect(e, { depth: 9 }).includes("hunter2")); return true; });
});
test("two programs starting at once create the tables one after the other", async () => {
  const seen: string[] = [], tx = { query: async (sql: string) => { seen.push(sql); return [{}]; } };
  await migrate({ ...tx, exec: async sql => { seen.push(sql); }, tx: work => work(tx), close: async () => {} });
  assert.match(seen[0]!, /advisory_xact_lock/);
});
test("strange addresses and page marks get an answer, not a crash", async () => {
  const out = await logged(async () => {
    assert.match(await raw("GET // HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"), /^HTTP\/1.1 404/);
    for (const at of ["2024-02-30 00:00:00+00", "0000-01-01 00:00:00+00"]) assert.equal((await call("GET", `/v1/audits?cursor=${Buffer.from(`${at}|00000000-0000-0000-0000-000000000000`).toString("base64url")}`, A)).status, 422, at);
  });
  assert.equal(out, "");
});
test("one caller cannot take every upload place", async () => {
  const port = (server.address() as AddressInfo).port, head = `POST /v1/audits HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${B}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{`;
  const slow = Array.from({ length: 4 }, () => connect(port, "127.0.0.1").on("error", () => {})); slow.forEach(s => s.write(head));
  await new Promise(r => setTimeout(r, 200));
  try { assert.equal((await call("POST", "/v1/audits", B, { name: "x", files: FILES })).status, 429); await audit(); } finally { slow.forEach(s => s.destroy()); }
});
test("each caller has a limit per minute, counted apart", async () => {
  const small = createApi(store, { now: () => clock, perMinute: 3 }); await new Promise<void>(r => small.listen(0, "127.0.0.1", r));
  const get = (who: string) => fetch(`http://127.0.0.1:${(small.address() as AddressInfo).port}/v1/audits`, { headers: { authorization: `Bearer ${who}` } });
  try {
    for (let i = 0; i < 3; i++) assert.equal((await get(A)).status, 200);
    const no = await get(A); assert.equal(no.status, 429); assert.ok(Number(no.headers.get("retry-after")) > 0); assert.equal((await get(B)).status, 200);
    clock += 61_000; assert.equal((await get(A)).status, 200);
  } finally { clock = Date.now(); small.close(); small.closeAllConnections(); }
});
test("an account cannot fill the disk", async () => {
  const id = await store.account("hoarder"); await db.query("insert into audit (account_id, name, origin, status, request_hash) select $1, 'n', 'submission', 'done', '' from generate_series(1, 500)", [id]);
  await assert.rejects(store.submit(id, { name: "x", files: FILES }), /500/);
  await db.query("delete from audit where account_id = $1", [id]);
});
test("a caller with many waiting audits does not hold up the others", async () => {
  while (await workOnce(store));
  const many = await store.account("many"), one = await store.account("one"), names: string[] = [];
  for (const n of ["m1", "m2", "m3"]) await store.submit(many, { name: n, files: FILES }); await store.submit(one, { name: "o1", files: FILES });
  for (let i = 0; i < 4; i++) { const job = (await store.claim())!; names.push((await db.query("select name from audit where id = $1", [job.id]))[0]!.name); await store.finish(job, { findings: [], tools: [], components: [], tokens: [], attacks: [] }); }
  assert.deepEqual(names, ["m1", "o1", "m2", "m3"]);
});
test("an audit that worked on a second try shows no old error", async () => {
  const id = (await call("POST", "/v1/audits", A, { name: "Retry", files: FILES })).json.id; await store.fail((await store.claim())!, "Something went wrong on our side.");
  while (await workOnce(store));
  const s = (await call("GET", `/v1/audits/${id}`, A)).json; assert.equal(s.status, "done"); assert.equal(s.error, null);
});
test("an audit over its time limit is stopped, and the API keeps answering", async () => {
  // The limit is set far below what this much code needs, so the test does not depend on any check being slow.
  const id = (await call("POST", "/v1/audits", A, { name: "Slow", files: [{ path: "a.sol", content: "tx.origin;\n".repeat(600_000) }] })).json.id;
  let worst = 0, last = performance.now(); const beat = setInterval(() => { const n = performance.now(); worst = Math.max(worst, n - last); last = n; }, 5);
  try { await within(5000, workOnce(store, { ms: 60 })); } finally { clearInterval(beat); }
  const s = (await call("GET", `/v1/audits/${id}`, A)).json; assert.equal(s.status, "failed"); assert.match(s.error, /too long/); assert.ok(worst < 500, `${worst} ms`);
});
test("an audit with a flood of findings gives a short list that says what is missing", async () => {
  const id = (await call("POST", "/v1/audits", A, { name: "Flood", files: Array.from({ length: 1100 }, (_, i) => ({ path: `${i}.sol`, content: "tx.origin;\n".repeat(10) })) })).json.id;
  while (await workOnce(store));
  const s = (await call("GET", `/v1/audits/${id}`, A)).json; assert.equal(s.status, "done");
  const r = (await call("GET", `/v1/audits/${id}/report`, A)).json; assert.equal(r.findings.length, 1000); assert.equal(r.leftOut.total, 10_000); assert.match(r.notice, /10,000 more did not fit/);
});
test("a huge package list is refused before it grows in the database", async () => {
  const list = `{"dependencies":{${Array.from({ length: 20_000 }, (_, i) => `"a${i}":""`).join()}}}`;
  const r = await call("POST", "/v1/audits", A, { name: "Deps", files: [...FILES, { path: `${"d".repeat(300)}/package.json`, content: list }] }); assert.equal(r.status, 422); assert.match(r.json.error, /packages/);
});
test("a submission that takes too long to read is refused and not stored", async () => {
  store.readMs = 1;
  try { const r = await call("POST", "/v1/audits", A, { name: "Too slow", files: FILES }); assert.equal(r.status, 422); assert.match(r.json.error, /too long/); } finally { store.readMs = 10_000; }
  assert.equal((await db.query("select 1 from audit where name = 'Too slow'")).length, 0);
});
test("the reading thread never loses its answer when many run at once", async () => {
  const all = await Promise.all(Array.from({ length: 60 }, (_, i) => readManifest([{ path: `${i}.sol`, content: "" }], null, 20_000)));
  assert.deepEqual(all.map(m => m.files[0]!.path), Array.from({ length: 60 }, (_, i) => `${i}.sol`));
});
// One High that a tool and a model agree on, in a public audit that did get analysed.
const withHigh = async (proof: any = null) => {
  while (await workOnce(store));
  const id = (await call("POST", "/v1/audits", A, { name: "High", files: FILES, visibility: "public", authorized: true })).json.id, job = (await store.claim())!; assert.equal(job.id, id);
  await store.finish(job, { tokens: [], attacks: [], tools: [], components: [{ name: "Contracts", type: "smart contract", files: 1, assessed: true, level: "D", withheld: null }], findings: [{ component: "Contracts", rule: "r", title: "secret title", severity: "high", basis: "tool_and_model", state: "candidate", path: "src/A.sol", line: 2, evidence: "2  secret evidence", fix: "secret fix", proof, review: null }] });
  const report = async () => (await call("GET", `/v1/audits/${id}/report`, A)).json, finding = (await report()).findings[0].id;
  const move = async (who: string, to: string) => assert.equal((await call("POST", `/v1/findings/${finding}/transitions`, who, { to, reason: "because" })).status, 200, to);
  return { id, report, move };
};
test("an unproven High keeps its details private after 90 days, until a reviewer confirms it", async () => {
  const { id, move } = await withHigh(), page = async () => (await call("GET", `/audits/${id}.json`)).text + (await call("GET", `/audits/${id}`)).text;
  clock += 91 * 86_400_000;
  try {
    assert.ok(!(await page()).includes("secret")); await move(A, "disputed"); assert.ok(!(await page()).includes("secret"));
    await move(R, "confirmed"); assert.ok((await page()).includes("secret title"));
    await move(A, "accepted"); assert.ok((await page()).includes("secret title"));
  } finally { clock = Date.now(); }
});
test("a hidden finding says that an attack worked, and never where or how", async () => {
  const { id } = await withHigh({ name: "secret name", rule: "stranger-profit", result: "exploit works", environment: "stress test", steps: ["secret step"] }), json = (await call("GET", `/audits/${id}.json`)), html = (await call("GET", `/audits/${id}`)).text;
  assert.deepEqual(json.json.findings.map((f: any) => [f.unproven, f.attacked, f.path]), [[true, true, undefined]]); assert.ok(!(json.text + html).includes("secret")); assert.match(html, /an attack worked in our test/);
  assert.equal((await call("GET", `/audits/${(await withHigh()).id}.json`)).json.findings[0].attacked, undefined);
});
test("an owner's answer does not undo what a reviewer confirmed", async () => {
  const { report, move } = await withHigh(), score = async () => (await report()).score;
  assert.equal(await score(), null); await move(R, "confirmed"); assert.equal(await score(), 69);
  await move(A, "accepted"); assert.equal(await score(), 69); await move(A, "disputed"); assert.equal(await score(), 69); assert.equal((await report()).findings[0].state, "disputed");
  await move(R, "invalid"); assert.equal(await score(), 100); await move(R, "disputed"); assert.equal(await score(), null);
});
test("an address with dots cannot slip past the web server into another part", async () => {
  const raw = (path: string) => new Promise<string>((ok, no) => { const s = connect(Number(new URL(base).port), "127.0.0.1", () => s.write(`GET ${path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n`)); let t = ""; s.on("data", d => (t += d)); s.on("end", () => ok(t.slice(9, 12))); s.on("error", no); });
  for (const path of ["/api/../health", "/api/%2e%2e/health", "/api/..\\health", "/x/./../health"]) assert.equal(await raw(path), "404", path);
  assert.equal(await raw("/health?a=/../b"), "200");
});
