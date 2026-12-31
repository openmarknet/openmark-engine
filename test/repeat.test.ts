// The repeated attack: what was found on one version is played again on the next one, step by step.
// "No longer works" is the strongest sentence we say about a repair, so most of these tests try to get it when it is not true.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after, before } from "node:test";
import { openDb, type Db } from "../src/db.ts";
import { buildManifest, signingKey, type SourceFile } from "../src/manifest.ts";
import { audit } from "../src/pipeline.ts";
import { hasBox, readStress, repeat, sound, stress, type Played, type Saved } from "../src/sandbox.ts";
import { contract } from "./ours.ts";
import { verdict } from "../src/repeat.ts";
import { Store } from "../src/store.ts";

const ready = hasBox && spawnSync(process.env.OPENMARK_BOX!, [], { input: '{"tool":"versions"}', timeout: 20_000, encoding: "utf8" }).stdout?.includes("0.11.4");
const box = (name: string, work: () => Promise<void>) => test(name, { skip: ready ? false : "the closed Linux machine is not running", timeout: 420_000 }, work);
const file = (path: string, content: string): SourceFile => ({ path, content }), HEAD = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n";
const ours = (name: string, change = (t: string) => t) => [file("Target.sol", change(contract(name)))];
const none = { get: async () => undefined, put: async () => {} };
const send = (files: SourceFile[], attacks: Saved[] = []) => audit(files, buildManifest(files), "submission", none, () => {}, undefined, attacks);
const row = (r: Awaited<ReturnType<typeof send>>) => r.tools.find(t => t.tool === "repeated attack");
const BOX = (init: string, start = "") => [file("I.sol", `${HEAD}contract Box { address public owner; uint256 public v; ${start} function initialize(address o) external { ${init} owner = o; } function set(uint256 x) external { require(msg.sender == owner); v = x; } }`)];
const TOKEN = (more: string) => [file("Token.sol", `${HEAD}contract Token { address public owner = msg.sender; uint256 public totalSupply; mapping(address => uint256) public balanceOf; function _mint(address to, uint256 n) internal { totalSupply += n; balanceOf[to] += n; } constructor() { _mint(msg.sender, 1e24); } function transfer(address to, uint256 n) external returns (bool) { balanceOf[msg.sender] -= n; balanceOf[to] += n; return true; } ${more} }`)];
/** One after the other in two lines, because the box runs two jobs side by side. */
const pairs = async <T>(list: T[], work: (x: T) => Promise<void>) => { const rest = [...list]; await Promise.all([0, 1].map(async () => { for (let x = rest.shift(); x; x = rest.shift()) await work(x); })); };

box("an attack is saved with its exact calls, runs again on the same code and fails on the repaired one", async () => {
  await pairs(["bank", "savingspool"], async name => {
    const first = await send(ours(name)); assert.equal(row(first), undefined, "without an earlier version there is nothing to say");
    assert.ok(first.attacks.length > 0 && first.attacks.every(a => a.play && sound(a.play)), JSON.stringify(first.attacks));
    assert.ok(!JSON.stringify([first.findings, first.tools]).includes(first.attacks[0]!.play!.target), "the calls stay out of the report");
    const same = await send(ours(name), first.attacks), fixed = await send(ours(`${name}-fixed`), first.attacks);
    assert.match(row(same)!.detail, /^Still works/, name); assert.equal(row(fixed)!.status, "done", JSON.stringify(row(fixed))); assert.match(row(fixed)!.detail, /^No longer works/, name);
    assert.equal(fixed.findings.filter(f => f.proof).length, 0); assert.deepEqual(fixed.attacks, first.attacks, "the next version is attacked with it too");
  });
});
box("a repair that only gives a function to its owner is a repair", async () => {
  const list: [string, SourceFile[], SourceFile[]][] = [
    ["mint", TOKEN("function mint(address to, uint256 n) external { _mint(to, n); }"), TOKEN("function mint(address to, uint256 n) external { require(msg.sender == owner); _mint(to, n); }")],
    ["start", BOX("require(owner == address(0));"), BOX("require(owner == address(0));", "constructor() { owner = msg.sender; }")],
    ["treasury", ours("treasury"), ours("treasury-fixed")],
  ];
  await pairs(list, async ([name, bad, good]) => { const { attacks } = await send(bad), r = row(await send(good, attacks))!; assert.match(r.detail, /^No longer works/, `${name}: ${JSON.stringify(r)}`); });
});
box("a contract that is closed, renamed or gone does not count as repaired", async () => {
  const { attacks } = await send(ours("bank")), name = attacks[0]!.contract, change = (from: RegExp, to: string) => ours("bank", t => { const out = t.replace(from, to); assert.notEqual(out, t, String(from)); return out; });
  await pairs([
    ["every deposit is refused", change(/(function deposit\(\) external payable \{)/, "$1 require(msg.value == 0);"), /nobody can use/],
    ["the function has another name", ours("bank-fixed", t => t.replace(/function withdraw\(/, "function takeOut(")), /gone/],
    ["the contract has another name", change(new RegExp(`contract ${name}\\b`), "contract Other"), /gone/],
    ["it cannot start", change(new RegExp(`contract ${name} \\{`), `contract ${name} { constructor() { revert(); }`), /start/],
  ] as [string, SourceFile[], RegExp][], async ([what, files, why]) => { const r = row(await send(files, attacks))!; assert.equal(r.status, "skipped", `${what}: ${JSON.stringify(r)}`); assert.match(r.detail, why, what); assert.doesNotMatch(r.detail, /No longer works/); });
});
box("a hole that only got another name is still open, and the report does not claim that the same steps ran", async () => {
  const { attacks } = await send(ours("bank")), r = row(await send(ours("bank", t => t.replace("function withdraw(", "function takeOut(")), attacks))!; assert.match(r.detail, /^Still works: an attack of the same kind/);
});
box("other numbers on the way do not hide the hole, and the old attack finds it even when the random test does not", async () => {
  const { attacks } = await send(ours("bank")), files = ours("bank", t => t.replace("+= msg.value", "+= msg.value * 99 / 100")), quiet = { ...(await stress(files)), hits: [] }, r = await repeat(files, attacks);
  const v = verdict(attacks[0]!, r[0]!, quiet); assert.ok(v.state === "works" && v.hit.rule === 1 && v.hit.steps.length > 2, JSON.stringify(r));
});

const PLAY = { target: `0x${"ab".repeat(20)}`, fund: false, eth: false, fns: [{ id: "0xd0e30db0", name: "deposit", pays: true, kinds: "", deep: 0 }, { id: "0x3ccfd60b", name: "withdraw", pays: false, kinds: "", deep: 0 }], asks: ["0x27e235e3"], totals: [], steps: [{ kind: 0, fn: 0, r: "1", value: "1", data: "0xd0e30db0", more: "0x" }, { kind: 1, fn: 1, r: "7", value: "0", data: "0x3ccfd60b", more: "0x3ccfd60b" }] };
const SAVED: Saved = { rule: 1, path: "B.sol", contract: "B", play: PLAY };
const S = { own: null, tried: [{ path: "B.sol", name: "B", tries: 10, quiet: [], worked: ["deposit", "withdraw"], skipped: [] }], left: {}, hits: [], again: [] } as any;
const OK: Played = { path: "B.sol", owner: true, token: true, asks: true, money: true, usable: [true, true], hit: null }, HIT = { rule: 1 as const, contract: "B", path: "B.sol", line: 1, steps: ["x"] };
test("the verdict says 'no longer works' only when everything speaks for it", () => {
  assert.equal(verdict(SAVED, OK, S).state, "fails");
  const quiet = { ...S, tried: [{ ...S.tried[0], worked: ["deposit"] }] }, closed = { ...OK, usable: [true, false] };
  assert.equal(verdict(SAVED, closed, S).state, "fails", "somebody could withdraw in the attack test"); assert.equal(verdict(SAVED, closed, quiet).state, "unclear");
  for (const [say, a, p, s] of [["no record", { ...SAVED, play: null }, OK, S], ["no answer", SAVED, "it could not be tested in time", S], ["no attack test", SAVED, OK, null], ["contract not attacked", SAVED, OK, { ...S, tried: [] }], ["no money in it", { ...SAVED, play: { ...PLAY, fund: true, eth: true } }, { ...OK, money: false }, S], ["no owner to ask", { ...SAVED, rule: 2 }, { ...OK, owner: false }, S], ["no longer a token", { ...SAVED, rule: 3 }, { ...OK, token: false }, S], ["no balance to ask", { ...SAVED, rule: 4 }, { ...OK, asks: false }, S], ["everything is closed", { ...SAVED, rule: 2 }, { ...OK, usable: [false, false] }, { ...S, tried: [{ ...S.tried[0], worked: [] }] }]] as [string, Saved, Played | string, any][])
    assert.equal(verdict(a, p, s).state, "unclear", say);
  assert.equal(verdict(SAVED, OK, { ...S, hits: [HIT] }).state, "works", "a close relative of the attack still works");
  assert.equal(verdict(SAVED, { ...OK, hit: HIT }, null).state, "works", "a working attack needs no second opinion");
});
test("a saved attack that was tampered with is refused before it can reach a program", () => {
  assert.ok(sound(PLAY)); const after_ = (change: (p: any) => void) => { const p = structuredClone(PLAY); change(p); return sound(p); };
  for (const change of [(p: any) => { p.target = "0x12"; }, (p: any) => { p.steps[0].data = 'dead"; revert(); //'; }, (p: any) => { p.steps[0].fn = 9; }, (p: any) => { p.steps[0].kind = 8; }, (p: any) => { p.steps[0].kind = -1; }, (p: any) => { p.steps[0].kind = 1.5; }, (p: any) => { p.steps[0].r = "1e5"; }, (p: any) => { p.fns[0].id = "0x12"; }, (p: any) => { p.fns[0].kinds = "zz"; }, (p: any) => { p.fns[0].name = "a b"; }, (p: any) => { p.steps = []; }, (p: any) => { p.steps[0].value = "-1"; }, (p: any) => { p.asks = ["x"]; }, (p: any) => { p.fund = 1; }]) assert.equal(after_(change), false, String(change));
  assert.equal(sound(null), false);
});
test("an attack without a playable record is kept as one that cannot be repeated", () => {
  const sent = new Map([["A.sol", "contract A { function f(uint a) external {} }"]]), one = { path: "A.sol", name: "A", tries: 10, deposits: 0, calls: { f: 2 }, skipped: [], fns: ["f"], table: [["0x12345678", false, "7520", 0]], asks: [], totals: [] };
  const read = (found: string) => readStress(JSON.stringify({ own: null, tried: [{ ...one, found: [found] }], left: {} }), sent).again[0]!;
  assert.equal(read("1;5;0;0:1:0:0,7").play, null); assert.ok(read(`1;5;0;0:1:0:0,7#${PLAY.target};0;0:0:9:0:0x12345678:0x`).play);
  assert.throws(() => read(`1;5;0;0:1:0:0,7#${PLAY.target};0;0:0:9:0:"evil:0x`), /makes no sense/);
});

let db: Db, store: Store; before(async () => { db = await openDb(); store = new Store(db, signingKey(join(mkdtempSync(join(tmpdir(), "om-")), "k.pem"))); }); after(() => db.close());
const code = (n: number) => [file("B.sol", `pragma solidity 0.8.35;\ncontract B { uint256 public n = ${n}; }`)];
const ended = async (id: string, attacks: Saved[], findings: any[] = []) => { const job = (await store.claim())!; assert.equal(job.id, id); assert.ok(await store.finish(job, { findings, tools: [], components: [], tokens: [], attacks })); return job; };
const FOUND = { component: "Contracts", rule: "stranger-profit", title: "t", severity: "high", basis: "tool_only", state: "candidate", path: "B.sol", line: 2, evidence: "x", fix: "x", proof: { name: "B", rule: "stranger-profit", result: "exploit works", environment: "stress test", steps: ["x"] }, review: null };
test("the next version gets the saved attacks, and nobody reads them in a report", async () => {
  const me = await store.account("me"), a = await store.submit(me, { name: "a", files: code(1) }); await ended(a.id, [SAVED], [FOUND]);
  assert.ok(!JSON.stringify(await store.report(a.id)).includes(PLAY.target));
  const b = await store.submit(me, { name: "b", files: code(2), previous: a.id }), job = await ended(b.id, [SAVED]); assert.deepEqual(job.attacks, [SAVED]);
  const c = await store.submit(me, { name: "c", files: code(3) }); assert.deepEqual((await ended(c.id, [])).attacks, [], "without an earlier version nothing is repeated");
});
test("a new version waits until the earlier one is done", async () => {
  const me = await store.account("queue"), a = await store.submit(me, { name: "a", files: code(20) }), b = await store.submit(me, { name: "b", files: code(21), previous: a.id }), first = (await store.claim())!;
  assert.equal(first.id, a.id); assert.equal(await store.claim(), null, "the second one has to wait"); await store.finish(first, { findings: [FOUND as any], tools: [], components: [], tokens: [], attacks: [SAVED] });
  assert.deepEqual((await ended(b.id, [])).attacks, [SAVED]);
});
test("nobody can use the attacks of another account or of somebody's public project", async () => {
  const me = await store.account("one"), other = await store.account("two"), a = await store.submit(me, { name: "a", files: code(4) }); await ended(a.id, [SAVED], [FOUND]);
  await assert.rejects(store.submit(other, { name: "b", files: code(5), previous: a.id }), /earlier audit/);
  const p = await store.submit(me, { name: "p", files: code(6), project: { repo: "x/y", repoId: 5, commit: "a".repeat(40), path: "" } }); await ended(p.id, [SAVED], [FOUND]);
  await assert.rejects(store.submit(me, { name: "q", files: code(7), previous: p.id }), /earlier audit/);
});
test("versions of one public project follow each other without being told", async () => {
  const at = (repoId: number, path = "") => ({ project: { repo: "x/z", repoId, commit: "b".repeat(40), path } }), who = await store.account("three"), next = await store.account("four");
  const a = await store.submit(who, { name: "a", files: code(8), ...at(6) }); await ended(a.id, [SAVED], [FOUND]);
  const other = await store.submit(next, { name: "o", files: code(9), ...at(7) }); assert.deepEqual((await ended(other.id, [])).attacks, []);
  const folder = await store.submit(next, { name: "f", files: code(10), ...at(6, "sub") }); assert.deepEqual((await ended(folder.id, [])).attacks, []);
  const b = await store.submit(next, { name: "b", files: code(11), ...at(6) }); assert.deepEqual((await ended(b.id, [SAVED])).attacks, [SAVED]);
});
test("an attack from before attacks were saved counts as one that cannot be repeated, and an invalid one is dropped", async () => {
  const me = await store.account("five"), a = await store.submit(me, { name: "a", files: code(12) }); await ended(a.id, [], [FOUND]);
  const b = await store.submit(me, { name: "b", files: code(13), previous: a.id }); assert.deepEqual((await ended(b.id, [])).attacks, [{ rule: 1, path: "B.sol", contract: "B", play: null }]);
  const c = await store.submit(me, { name: "c", files: code(14) }); await ended(c.id, [SAVED], [FOUND]); const reviewer = { accountId: me, name: "team", role: "reviewer" as const };
  await store.move((await store.report(c.id)).findings[0].id, "invalid", "meant to be so", reviewer);
  const d = await store.submit(me, { name: "d", files: code(15), previous: c.id }); assert.deepEqual((await ended(d.id, [])).attacks, []);
});
