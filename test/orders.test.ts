// Paid orders: the price comes from the engine, an audit starts once after the full price has arrived, and no payment is ever lost.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { createServer, request, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after, before, beforeEach } from "node:test";
import { createApi } from "../src/api.ts";
import { openDb, type Db } from "../src/db.ts";
import { signingKey } from "../src/manifest.ts";
import { BACK, measure, tooLongForFreeAi, ORDER, Orders, PAID, readEvent, shop, type Shop } from "../src/orders.ts";
import { ETH } from "../src/money.ts";
import { review } from "../src/review.ts";
import { Store, type Caller } from "../src/store.ts";
import { workOnce } from "../src/worker.ts";
import { signAs } from "./sign.ts";

const APP = "https://app.test", CODE = "pragma solidity ^0.8.0;\ncontract A { function f() external { require(tx.origin == address(1)); } }", FILES = [{ path: "A.sol", content: CODE }];
const CONTRACT = `0x${"c1".repeat(20)}`, USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", PAYER = `0x${"ab".repeat(20)}`, word = (x: string) => `0x${x.slice(2).padStart(64, "0")}`, hex = (n: number | bigint) => `0x${n.toString(16)}`;
let db: Db, store: Store, orders: Orders, api: ReturnType<typeof createApi>, port = 0, chain: Server, other: Server, who: Caller, block = 1000, n = 0, down = false, lies = false, price = 200000000000n, priceAge = 60, takes = [ETH, "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"], calls = 0;
const logs: any[] = [];
const w64 = (x: bigint | number) => BigInt.asUintN(256, BigInt(x)).toString(16).padStart(64, "0"), sec = () => Math.floor(Date.now() / 1000);
/** The contract says which currencies it takes, and the feed of Chainlink says 2,000 dollars for one ETH. */
const reads = (data: string) => { calls++; const at = BigInt(began - priceAge); return data.startsWith("0x313ce567") ? `0x${w64(8)}` : data.startsWith("0xfeaf968c") ? `0x${[7n, price, at, at, 7n].map(w64).join("")}` : `0x${w64(takes.includes(`0x${data.slice(-40)}`) ? 1 : 0)}`; };
// A block keeps its time, also when the two addresses are asked in different seconds.
const made_at = new Map<string, number>(); let began = 0; // The start of the test, so both addresses tell the same time of the price
const answer = (method: string, p: any[], lie: boolean) => method === "eth_call" ? reads(p[0].data) : method === "eth_getBlockByNumber" ? { number: p[0], timestamp: hex(made_at.get(p[0]) ?? (made_at.set(p[0], sec()), made_at.get(p[0])!)) } : method === "eth_chainId" ? "0x2105" : method === "eth_getCode" ? `0x${"60".repeat(200)}` : method === "eth_blockNumber" ? hex(block) : method === "eth_getLogs" ? logs.filter(l => Number(l.blockNumber) >= Number(p[0].fromBlock) && Number(l.blockNumber) <= Number(p[0].toBlock)).slice(lie ? 1 : 0) : null;
const network = (second: boolean) => createServer((q, a) => { let b = ""; q.on("data", d => (b += d)).on("end", () => { if (down) return void a.writeHead(502).end(); const { method, params } = JSON.parse(b); a.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: answer(method, params, second && lies) })); }); });
const listen = (s: Server) => new Promise<number>(r => s.listen(0, "127.0.0.1", () => r((s.address() as AddressInfo).port)));
const event = (ref: string, usd: number, o: { kind?: string; currency?: string; payer?: string } = {}) => { logs.push({ address: CONTRACT, topics: [o.kind ?? PAID, ref, word(o.payer ?? PAYER), word(o.currency ?? USDC)], data: word(hex(BigInt(Math.round(usd * 1e6)) * (o.currency === ETH ? 10n ** 12n : 1n))), transactionHash: word(hex(++n)), logIndex: "0x0", blockNumber: hex(++block), removed: false }); };
const deep = () => { block += ORDER.confirm; }, turn = async () => { deep(); await orders.watch(); await orders.settle(); }, state = async (id: string) => (await orders.one(who, id))!;
const wallet = async (k: bigint): Promise<Caller> => { const secret = `omg_${"w".repeat(37)}${String(k).padStart(6, "0")}`; await store.signIn(signAs(k, "").address, secret, null); return (await store.caller(secret))!; };
const made = (name = "A") => orders.create(who, name, FILES, null), work = async () => { while (await workOnce(store)); };
const audits = async () => (await db.query("select count(*)::int as n from audit where account_id = $1", [who.accountId]))[0]!.n;

before(async () => {
  db = await openDb(); store = new Store(db, signingKey(join(mkdtempSync(join(tmpdir(), "om-")), "k.pem"))); chain = network(false); other = network(true);
  const rpc = [await listen(chain), await listen(other)].map(p => `http://127.0.0.1:${p}`), s = shop({ OPENMARK_PAY: "on", OPENMARK_PAY_CONTRACT: CONTRACT, OPENMARK_PAY_FROM: "900", OPENMARK_PAY_PRICES: "100,250,500", OPENMARK_PAY_RPC: rpc.join() });
  assert.ok(!("missing" in s)); orders = new Orders(store, s as Shop); api = createApi(store, { orders, app: { origins: [APP], trustProxy: true } }); port = await listen(api);
});
after(async () => { for (const s of [api, chain, other]) { s.close(); s.closeAllConnections(); } await db.close(); });
beforeEach(async () => { who = await wallet(BigInt(++n + 10)); down = lies = false; began = sec(); price = 200000000000n; priceAge = 60; takes = [ETH, USDC]; orders.forget(); });
const way = (o: any, symbol: string) => o.ways.find((x: any) => x.symbol === symbol), end = (id: string, symbol = "") => db.query("update app_quote set made_at = made_at - interval '2 days', until = until - interval '2 days' where order_id = $1 and ($2 = '' or currency = $2)", [id, symbol && (symbol === "ETH" ? ETH : USDC)]);
const owes = async (id: string) => (await orders.owed()).orders.filter(x => x.id === id).map(x => [x.symbol, x.amount, x.payer]);

test("the full price starts one audit, and the code leaves the order", async () => {
  const o = await made(); assert.equal(o.price, "100000000"); assert.equal(o.size, "Small"); assert.equal(o.state, "open"); assert.match(o.ref, /^0x[0-9a-f]{64}$/); assert.equal(o.files, undefined);
  event(o.ref, 100); await orders.watch(); await orders.settle(); assert.equal((await state(o.id)).state, "open", "a fresh block is not trusted yet");
  await turn(); await turn(); const s = await state(o.id); assert.equal(s.state, "started"); assert.equal((await db.query("select files from app_order where id = $1", [o.id]))[0]!.files, null); assert.equal(await audits(), 1);
  await work(); await turn(); assert.equal((await state(o.id)).state, "done"); assert.equal((await store.status(s.audit, who))!.status, "done");
});
test("two parts make a whole, too little does not", async () => {
  const o = await made(); event(o.ref, 60); await turn(); const s = await state(o.id); assert.deepEqual([s.state, way(s, "USDC").got], ["open", "60000000"]);
  await assert.rejects(orders.cancel(who, o.id), /has a payment/); event(o.ref, 39.99); await turn(); assert.equal((await state(o.id)).state, "open");
  event(o.ref, .01); await turn(); assert.equal((await state(o.id)).state, "started"); await work();
});
test("an order names both amounts: USDC for a day, ETH for 15 minutes", async () => {
  const o = await made(), e = way(o, "ETH"), u = way(o, "USDC"); assert.deepEqual([e.amount, e.decimals, e.currency], ["50000000000000000", 18, ETH]); assert.deepEqual([u.amount, u.decimals, u.currency], ["100000000", 6, USDC]);
  assert.ok(e.left > 14 * 60 && e.left <= 15 * 60, String(e.left)); assert.ok(u.left > 23.9 * 3600 && u.left <= 24 * 3600);
});
test("the full price in ETH starts one audit", async () => {
  const o = await made(); event(o.ref, .05, { currency: ETH }); await turn(); const s = await state(o.id); assert.deepEqual([s.state, s.paidWith], ["started", "ETH"]); assert.equal(await audits(), 1); await work(); await turn(); assert.equal((await state(o.id)).state, "done"); assert.deepEqual(await owes(o.id), []);
});
test("a new price in ETH only when the old one is nearly over, and the dollars never move", async () => {
  const o = await made(); price = 100000000000n; orders.forget(); assert.equal(way(await orders.quote(who, o.id), "ETH").amount, "50000000000000000", "a fixed amount stays fixed");
  await db.query("update app_quote set until = now() + interval '2 minutes' where order_id = $1 and currency = $2", [o.id, ETH]); const again = (await orders.quote(who, o.id))!; assert.equal(way(again, "ETH").amount, "100000000000000000"); assert.ok(way(again, "ETH").left > 14 * 60); assert.equal(way(again, "USDC").amount, "100000000"); assert.equal(again.price, "100000000");
  event(o.ref, .05, { currency: ETH }); await turn(); assert.equal((await state(o.id)).state, "started", "the first amount still held when the payment came"); await work();
  assert.equal(await orders.quote(await wallet(777n), o.id), null, "a stranger gets nothing");
});
test("an old, missing or strange price leaves only USDC", async () => {
  for (const set of [() => { priceAge = 1900; }, () => { price = 0n; }, () => { price = -5n; }, () => { priceAge = -900; }, () => { takes = [USDC]; }]) {
    price = 200000000000n; priceAge = 60; takes = [ETH, USDC]; set(); orders.forget(); const o = await made(); assert.equal(way(o, "ETH").amount, null); assert.equal(way(o, "USDC").amount, "100000000"); await orders.cancel(who, o.id);
  }
  takes = [ETH]; price = 200000000000n; priceAge = 60; orders.forget(); const o = await made(); assert.equal(way(o, "USDC").amount, null); assert.ok(way(o, "ETH").amount); takes = []; orders.forget(); await assert.rejects(made(), /not open/);
});
test("a silent network leaves USDC, whose amount needs no price", async () => { await orders.offers(); down = true; orders.forget(); const o = await made(); assert.equal(way(o, "ETH").amount, null); assert.equal(way(o, "USDC").amount, "100000000"); });
test("the price is asked once for many orders", async () => { await made(); const n = calls; await made(); await orders.quote(who, (await orders.list(who))[0]!.id); assert.equal(calls, n); });
test("ETH that arrives after its 15 minutes starts nothing, is shown and can go back", async () => {
  const o = await made(); await end(o.id, "ETH"); event(o.ref, .05, { currency: ETH }); await turn(); const s = await state(o.id); assert.equal(s.state, "refund"); assert.match(s.why, /too late/); assert.equal(way(s, "ETH").got, "50000000000000000"); assert.equal(await audits(), 0); assert.deepEqual(await owes(o.id), [["ETH", "50000000000000000", PAYER]]);
  event(o.ref, .05, { kind: BACK, currency: ETH }); await turn(); assert.equal((await state(o.id)).state, "back"); assert.deepEqual(await owes(o.id), []);
});
test("USDC that arrives after its 24 hours starts nothing either", async () => { const o = await made(); await db.query("update app_order set pay_until = now() - interval '1 minute' where id = $1", [o.id]); await end(o.id); event(o.ref, 100); await turn(); assert.equal((await state(o.id)).state, "refund"); assert.equal(await audits(), 0); assert.deepEqual(await owes(o.id), [["USDC", "100000000", PAYER]]); });
test("a late payment cannot be saved by a new price", async () => {
  const o = await made(); await end(o.id, "ETH"); event(o.ref, .05, { currency: ETH }); deep(); await orders.watch(); price = 900000000000n; orders.forget(); const q = (await orders.quote(who, o.id))!; assert.equal(way(q, "ETH").left, 0, "no new price while money is in"); await orders.settle(); assert.equal((await state(o.id)).state, "refund");
});
test("too little ETH waits for the rest until its time is over", async () => {
  const o = await made(); event(o.ref, .03, { currency: ETH }); await turn(); assert.equal((await state(o.id)).state, "open"); event(o.ref, .02, { currency: ETH }); await turn(); assert.equal((await state(o.id)).state, "started"); await work();
  const p = await made(); event(p.ref, .049999, { currency: ETH }); await turn(); assert.equal((await state(p.id)).state, "open"); await end(p.id, "ETH"); await turn(); assert.equal((await state(p.id)).state, "refund"); assert.deepEqual(await owes(p.id), [["ETH", "49999000000000000", PAYER]]);
});
test("half in ETH and half in USDC is no whole, and both go back in what was paid", async () => {
  const o = await made(); event(o.ref, .03, { currency: ETH }); event(o.ref, 60); await turn(); assert.equal((await state(o.id)).state, "open"); assert.equal(await audits(), 0); await end(o.id); await turn(); assert.equal((await state(o.id)).state, "refund");
  assert.deepEqual((await owes(o.id)).sort(), [["ETH", "30000000000000000", PAYER], ["USDC", "60000000", PAYER]]); event(o.ref, 60, { kind: BACK }); await turn(); assert.equal((await state(o.id)).state, "refund", "the ETH is still here"); assert.deepEqual(await owes(o.id), [["ETH", "30000000000000000", PAYER]]);
  event(o.ref, .03, { kind: BACK, currency: ETH }); await turn(); assert.equal((await state(o.id)).state, "back");
});
test("a crumb from a stranger does not stop somebody who pays the rest", async () => { const o = await made(); event(o.ref, 60); event(o.ref, .000001, { currency: ETH, payer: `0x${"ee".repeat(20)}` }); await end(o.id, "ETH"); await turn(); assert.equal((await state(o.id)).state, "open"); event(o.ref, 40); await turn(); assert.equal((await state(o.id)).state, "started"); assert.deepEqual(await owes(o.id), [["ETH", "1000000000000", `0x${"ee".repeat(20)}`]]); await work(); });
test("too much and paid twice: one audit, and the rest is owed back", async () => {
  const a = await made(); event(a.ref, 150); await turn(); let s = await state(a.id); assert.equal(s.state, "started"); assert.deepEqual(s.extra, [{ symbol: "USDC", decimals: 6, amount: "50000000" }]); assert.deepEqual(await owes(a.id), [["USDC", "50000000", PAYER]]); event(a.ref, 50, { kind: BACK }); await turn(); assert.deepEqual(await owes(a.id), []); assert.deepEqual((await state(a.id)).extra, []);
  const b = await made(), late = `0x${"cd".repeat(20)}`; event(b.ref, .05, { currency: ETH }); await turn(); event(b.ref, .05, { currency: ETH, payer: late }); event(b.ref, 100); await turn(); assert.equal(await audits(), 2); assert.deepEqual((await owes(b.id)).sort(), [["ETH", "50000000000000000", late], ["USDC", "100000000", PAYER]]); await work();
});
test("a currency we never named starts nothing and is owed back", async () => {
  const o = await made(), odd = `0x${"9".repeat(40)}`; event(o.ref, 5000, { currency: odd }); await turn(); assert.equal((await state(o.id)).state, "refund"); assert.equal(await audits(), 0); const [x] = (await orders.owed()).orders.filter(x => x.id === o.id); assert.deepEqual([x!.currency, x!.amount], [odd, "5000000000"]);
});
test("money that comes after everything was paid back is owed again", async () => { const o = await made(); await end(o.id, "ETH"); event(o.ref, .05, { currency: ETH }); await turn(); event(o.ref, .05, { currency: ETH, kind: BACK }); await turn(); event(o.ref, 7); await turn(); assert.equal((await state(o.id)).state, "refund"); assert.deepEqual(await owes(o.id), [["USDC", "7000000", PAYER]]); });
test("an audit that broke off after ETH goes back in ETH", async () => { const o = await made(); event(o.ref, .05, { currency: ETH }); await turn(); await db.query("update audit set status = 'failed' where id = $1", [(await state(o.id)).audit]); await turn(); assert.equal((await state(o.id)).state, "refund"); assert.deepEqual(await owes(o.id), [["ETH", "50000000000000000", PAYER]]); });
test("a server that slept through the payment still counts it at the time of its block", async () => { const o = await made(); event(o.ref, .05, { currency: ETH }); deep(); await orders.watch(); await db.query("update app_quote set until = now() - interval '1 second' where order_id = $1 and currency = $2", [o.id, ETH]); await db.query("update app_payment set at = (select until - interval '1 minute' from app_quote where order_id = $1 and currency = $2) where ref = $3", [o.id, ETH, o.ref]); await db.query("update app_quote set made_at = until - interval '15 minutes' where order_id = $1 and currency = $2", [o.id, ETH]); await orders.settle(); assert.equal((await state(o.id)).state, "started"); await work(); });
test("money for an ended, a cancelled or an unknown order is owed back", async () => {
  const a = await made("late"), b = await made("small"), c = await made("cancelled"), strange = `0x${"7".repeat(64)}`; assert.equal(await orders.cancel(who, c.id), true); event(b.ref, 5); await turn();
  await db.query("update app_order set keep_until = now() - interval '1 minute' where id = any($1::uuid[])", [[a.id, b.id]]); await turn(); assert.equal((await state(a.id)).state, "expired"); assert.equal((await state(b.id)).state, "refund");
  event(a.ref, 100); event(c.ref, 100); event(strange, 100); await turn(); assert.equal((await state(a.id)).state, "refund"); assert.equal((await state(c.id)).state, "refund");
  const owed = await orders.owed(), mine = owed.orders.find(x => x.id === a.id)!; assert.equal(mine.amount, "100000000"); assert.equal(mine.payer, PAYER); assert.ok(owed.strange.some(x => x.ref === strange));
  event(a.ref, 100, { kind: BACK }); await turn(); assert.equal((await state(a.id)).state, "back"); assert.ok(!(await orders.owed()).orders.some(x => x.id === a.id));
});
test("an audit that broke off is owed back, also when only the AI review is missing", async () => {
  const a = await made(); event(a.ref, 100); await turn(); await db.query("update audit set status = 'failed' where id = $1", [(await state(a.id)).audit]); await turn(); assert.deepEqual([(await state(a.id)).state, (await state(a.id)).why], ["refund", "The audit broke off"]);
  const b = await made(); event(b.ref, 100); await turn(); await work(); const real = new Orders(store, { ...orders.shop, trial: false }); await real.settle(); assert.equal((await state(b.id)).why, "The AI review did not finish");
  const c = await made(); event(c.ref, 100); await turn(); await work(); await db.query("insert into tool_run (audit_id, tool, status, detail, ms) values ($1, 'slither', 'failed', 'test', 1) on conflict (audit_id, tool) do update set status = 'failed'", [(await state(c.id)).audit]); await orders.settle(); assert.deepEqual([(await state(c.id)).state, (await state(c.id)).why], ["refund", "Our main tool could not read the code"]);
  assert.equal(real.open, false); await assert.rejects(real.create(who, "A", FILES, null), /not open/);
});
test("a stop between the payment and the start never makes two audits", async () => {
  const o = await made(); event(o.ref, 100); await turn(); await db.query("update app_order set state = 'paid', audit_id = null, files = $2::jsonb where id = $1", [o.id, JSON.stringify(FILES)]); await orders.settle();
  assert.equal((await state(o.id)).state, "started"); assert.equal(await audits(), 1); await work();
});
test("reading the same blocks again changes nothing", async () => { const o = await made(); event(o.ref, 60); await turn(); await db.query("delete from app_chain"); await turn(); assert.equal(way(await state(o.id), "USDC").got, "60000000"); });
test("a silent network and two that disagree delay an order and lose nothing", async () => {
  const o = await made(); event(o.ref, 100); down = true; await assert.rejects(orders.watch(), (e: Error) => /did not answer/.test(e.message) && !/127\.0/.test(e.message));
  down = false; lies = true; deep(); await assert.rejects(orders.watch(), /do not agree/); await orders.settle(); assert.equal((await state(o.id)).state, "open");
  lies = false; await turn(); assert.equal((await state(o.id)).state, "started"); await work();
});
test("a deleted account loses its orders, and a late payment is still owed back", async () => {
  const o = await made(); await store.forgetAll(who.accountId); event(o.ref, 100); await turn(); const [r] = await db.query("select state, files from app_order where id = $1", [o.id]); assert.deepEqual([r!.state, r!.files], ["refund", null]);
});
test("an event that looks strange stops the reading", () => {
  const good = { address: CONTRACT, topics: [PAID, word("0x1"), word(PAYER), word(USDC)], data: word("0x5"), transactionHash: word("0x9"), logIndex: "0x0", blockNumber: "0x10" }; assert.equal(readEvent(good, CONTRACT).amount, 5n);
  for (const bad of [{ address: PAYER }, { removed: true }, { data: "0x" }, { data: `0x${"1".repeat(128)}` }, { topics: good.topics.slice(1) }, { topics: [word("0x1"), ...good.topics.slice(1)] }, { blockNumber: null }, { logIndex: "1; drop" }]) assert.throws(() => readEvent({ ...good, ...bad }, CONTRACT));
  assert.throws(() => readEvent(null, CONTRACT));
});
test("the shop stays shut when one setting is missing or wrong", () => {
  const env = { OPENMARK_PAY: "on", OPENMARK_PAY_CONTRACT: CONTRACT, OPENMARK_PAY_FROM: "5", OPENMARK_PAY_PRICES: "100,250,500", OPENMARK_PAY_RPC: "https://a.test" }, s = shop(env); assert.ok(!("missing" in s) && s.trial === false);
  for (const bad of [{ OPENMARK_PAY: "" }, { OPENMARK_PAY_CONTRACT: "" }, { OPENMARK_PAY_CONTRACT: `0x${"0".repeat(40)}` }, { OPENMARK_PAY_FROM: "" }, { OPENMARK_PAY_PRICES: "100,250" }, { OPENMARK_PAY_PRICES: "0,1,2" }, { OPENMARK_PAY_PRICES: "300,200,500" }, { OPENMARK_PAY_RPC: "http://a.test" }, { OPENMARK_PAY_RPC: "" }, { OPENMARK_PAY_CHAIN: "1" }]) assert.ok("missing" in shop({ ...env, ...bad }), JSON.stringify(bad));
});
test("only lines with code cost money, and code the AI review could not read is refused", async () => {
  assert.equal(measure([{ path: "A.sol", content: "// one\n\ncontract A {\n/* a\nb */\n}\n" }, { path: "test/A.t.sol", content: "contract T {}" }, { path: "a.js", content: "let a;" }]).lines, 2);
  const big = (k: number, size: number) => Array.from({ length: k }, (_, i) => ({ path: `F${i}.sol`, content: `contract F${i} {\n${"uint256 a;\n".repeat(size)}}` }));
  for (const files of [big(5, 9000), big(3, 100), big(12, 5000)]) assert.deepEqual(measure(files).left, (await review(files, [], async role => (role === "reviewer" ? { claims: [], leads: [] } : { verdicts: [] }))).left);
  await assert.rejects(orders.create(who, "big", big(12, 1000), null), /12,024 lines/); await assert.rejects(orders.create(who, "none", [{ path: "a.js", content: "let a;" }], null), /no Solidity/); await assert.rejects(orders.create(who, "huge", [{ path: "a.sol", content: "x".repeat(2 * 1024 * 1024 + 1) }], null), /2 MB/);
  assert.equal((await orders.create(who, "medium", big(1, 600), null)).price, "250000000");
});
test("three open orders are enough for one account", async () => { for (let i = 0; i < 3; i++) await made(); await assert.rejects(made(), /3 orders that are not paid/); });

type Out = { status: number; json: any };
const call = (method: string, path: string, secret = "", body?: unknown) => new Promise<Out>((ok, no) => {
  const text = body === undefined ? undefined : JSON.stringify(body), r = request({ port, host: "127.0.0.1", method, path, headers: { origin: APP, "sec-fetch-site": "same-origin", "x-real-ip": "10.9.0.1", ...(secret && { cookie: `om_guest=${secret}` }), ...(text ? { "content-type": "application/json" } : {}) } }, (res: IncomingMessage) => { let t = ""; res.on("data", d => (t += d)).on("end", () => { let json = null; try { json = JSON.parse(t); } catch {} ok({ status: res.statusCode!, json }); }); });
  r.on("error", no); r.end(text);
});
test("through the door: only a signed-in wallet orders, sees its own orders and cannot name a price", async () => {
  const secret = `omg_${"s".repeat(43)}`, spy = `omg_${"t".repeat(43)}`, body = { name: "A", files: FILES }; await store.signIn(signAs(90001n, "").address, secret, null); await store.signIn(signAs(90002n, "").address, spy, null);
  assert.equal((await call("GET", "/api/ready")).json.orders.sizes[0].price, "100000000"); assert.equal((await call("POST", "/api/orders", "", body)).status, 401);
  for (const more of [{ price: 1 }, { ai: false }, { visibility: "public" }, { paid: true }]) assert.equal((await call("POST", "/api/orders", secret, { ...body, ...more })).status, 422);
  const o = await call("POST", "/api/orders", secret, body); assert.equal(o.status, 201, JSON.stringify(o.json)); assert.ok(!JSON.stringify(o.json).includes("tx.origin"));
  assert.deepEqual((await call("GET", "/api/ready")).json.orders.coins, ["ETH", "USDC"]); assert.equal((await call("POST", `/api/orders/${o.json.id}/quote`, spy)).status, 404); assert.equal((await call("POST", `/api/orders/${o.json.id}/quote`)).status, 401); const q = await call("POST", `/api/orders/${o.json.id}/quote`, secret); assert.equal(q.status, 200); assert.equal(q.json.ways.length, 2); assert.equal((await call("GET", `/api/orders/${o.json.id}/quote`, secret)).status, 404);
  for (const m of ["GET", "DELETE"]) assert.equal((await call(m, `/api/orders/${o.json.id}`, spy)).status, 404);
  assert.equal((await call("GET", "/api/orders", secret)).json.items.length, 1); assert.equal((await call("GET", "/api/orders", spy)).json.items.length, 0);
  assert.equal((await call("DELETE", `/api/orders/${o.json.id}`, secret)).status, 204); assert.equal((await call("DELETE", `/api/orders/${o.json.id}`, secret)).status, 409);
});
test("the free AI review takes 500 lines, and long lines, comments and tests cannot trick it", () => {
  const of = (n: number, line = "uint a;", path = "A.sol") => [{ path, content: `${line}\n`.repeat(n) }];
  assert.equal(tooLongForFreeAi(of(500)), false); assert.equal(tooLongForFreeAi(of(501)), true); assert.equal(tooLongForFreeAi([...of(300), ...of(300, "uint b;", "B.sol")]), true);
  assert.equal(tooLongForFreeAi(of(900, "// a word")), false); assert.equal(tooLongForFreeAi(of(900, "uint a;", "test/A.t.sol")), false); assert.equal(tooLongForFreeAi(of(100, `uint a = ${"1".repeat(2000)};`)), true);
});
