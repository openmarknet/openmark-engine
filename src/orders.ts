// Orders for a paid audit. The customer pays into our contract on Base, and this file reads there that the money has arrived. It holds no key and can move no money.
// Rules: the price is in dollars and comes from here, never from the page. It can be paid in one of the currencies of money.ts. An audit starts once, after the whole amount has arrived in one single currency, in the time for which we named that amount.
// Money that came late, too little, too much, in a second currency or for an audit that broke off is never lost: the order shows it, and it is marked as owed back in the currency that was paid.
import { randomBytes } from "node:crypto";
import type { Db, Row, Tx } from "./db.ts";
import { describeError } from "./db.ts";
import { GUEST } from "./guest.ts";
import { InputError, type ComponentSpec, type SourceFile } from "./manifest.ts";
import { aiReady } from "./model.ts";
import { amountIn, coins, plain, readRate, USD, type Coin } from "./money.ts";
import { LIMITS as READ } from "./review.ts";
import { blankComments, redact } from "./rules.ts";
import { hasBox } from "./sandbox.ts";
import { Busy, Conflict, type Caller, type Store } from "./store.ts";
import { keccak256 } from "./wallet.ts";

export const ORDER = { hours: 24, keepHours: 48, open: 3, openAll: 100, bytes: 2 * 1024 * 1024, confirm: 10, span: 1000, spans: 50, renew: 3, fresh: 30_000 };
const NAMES = ["Small", "Medium", "Large"], LINES = [500, 3000, 10_000];
const topic = (event: string) => `0x${keccak256(Buffer.from(event)).toString("hex")}`;
export const PAID = topic("OrderPaid(bytes32,address,address,uint256)"), BACK = topic("PaidBack(bytes32,address,address,uint256)");
const ACCEPTED = topic("accepted(address)").slice(0, 10), ROUND = topic("latestRoundData()").slice(0, 10), DECIMALS = topic("decimals()").slice(0, 10);

export type Size = { name: string; lines: number; price: bigint };
/** trial: the chain is a private copy on this computer, so an order may run without the AI review and the sandbox. */
export type Shop = { chain: number; contract: string; coins: Coin[]; rpc: string[]; from: number; sizes: Size[]; trial: boolean };
/** Everything has to be set, or there are no orders. The reason names no value. */
export function shop(env: NodeJS.ProcessEnv = process.env): Shop | { missing: string } {
  if (env.OPENMARK_PAY !== "on") return { missing: "OPENMARK_PAY is not on" };
  const contract = String(env.OPENMARK_PAY_CONTRACT ?? "").toLowerCase(), chain = Number(env.OPENMARK_PAY_CHAIN ?? 8453), from = Number(env.OPENMARK_PAY_FROM), prices = String(env.OPENMARK_PAY_PRICES ?? "").split(","), rpc = String(env.OPENMARK_PAY_RPC ?? "").split(",").filter(Boolean);
  if (!/^0x[0-9a-f]{40}$/.test(contract) || /^0x0+$/.test(contract)) return { missing: "OPENMARK_PAY_CONTRACT is not an address" };
  if (!coins(chain).length) return { missing: "OPENMARK_PAY_CHAIN is not a network we know" };
  if (!env.OPENMARK_PAY_FROM || !Number.isSafeInteger(from) || from < 1) return { missing: "OPENMARK_PAY_FROM is not the block of the contract" };
  if (prices.length !== NAMES.length || !prices.every(p => /^[1-9]\d{0,5}$/.test(p)) || prices.some((p, i) => i > 0 && Number(p) < Number(prices[i - 1]))) return { missing: "OPENMARK_PAY_PRICES needs three whole dollar prices, the smallest first" };
  const local = (u: string) => ["127.0.0.1", "localhost"].includes(new URL(u).hostname);
  if (!rpc.length || !rpc.every(u => URL.canParse(u) && (new URL(u).protocol === "https:" || local(u)))) return { missing: "OPENMARK_PAY_RPC needs addresses that start with https" };
  return { chain, contract, coins: coins(chain), rpc, from, trial: rpc.every(local), sizes: NAMES.map((name, i) => ({ name, lines: LINES[i]!, price: BigInt(prices[i]!) * 10n ** BigInt(USD) })) };
}

const TEST = /(^|\/)(tests?|scripts?|mocks?)\/|\.[ts]\.sol$/i;
/** Lines with code in the contracts. Comments, empty lines and tests cost nothing. left: files the AI review could not take, worked out as review.ts does it. */
export function measure(files: SourceFile[]): { lines: number; signs: number; left: string[] } {
  let lines = 0, signs = 0; const groups: number[] = [], left: string[] = [];
  for (const f of files.filter(f => f.path.endsWith(".sol") && !TEST.test(f.path))) {
    const all = redact(blankComments(f.content, true)).split("\n").map(l => l.trimEnd()), size = all.reduce((n, l) => n + l.length + 7, f.path.length + 20); lines += all.filter(l => l.trim()).length; signs += size;
    if (!groups.length || groups.at(-1)! + size > READ.call) { if (groups.length === READ.calls || size > READ.call) { left.push(f.path); continue; } groups.push(0); }
    groups[groups.length - 1]! += size;
  }
  return { lines, signs, left };
}
/** The free AI review costs us money, so it takes small projects only. Very long lines count too. */
export const tooLongForFreeAi = (files: SourceFile[]) => { const { lines, signs } = measure(files); return lines > GUEST.aiLines || signs > GUEST.aiLines * 160; };

type Event = { kind: "paid" | "back"; tx: string; index: number; ref: string; payer: string; currency: string; amount: bigint; block: number };
/** Reads one event of the contract. Anything that does not look exactly like one stops the reading, because a guess about money is worse than a pause. */
export function readEvent(l: any, contract: string): Event {
  const hex = (v: unknown, n: number) => typeof v === "string" && new RegExp(`^0x[0-9a-fA-F]{${n}}$`).test(v), t = l?.topics;
  if (String(l?.address).toLowerCase() !== contract || l.removed === true || !Array.isArray(t) || t.length !== 4 || !t.every(x => hex(x, 64)) || !hex(l.data, 64) || !hex(l.transactionHash, 64) || !/^0x[0-9a-f]{1,12}$/i.test(l.logIndex) || !/^0x[0-9a-f]{1,12}$/i.test(l.blockNumber)) throw new Error("the network answered with an event we cannot read");
  const kind = t[0].toLowerCase() === PAID ? "paid" : t[0].toLowerCase() === BACK ? "back" : null; if (!kind) throw new Error("the network answered with another event than asked");
  const at = (x: string) => `0x${x.slice(26).toLowerCase()}`;
  return { kind, tx: l.transactionHash.toLowerCase(), index: Number(l.logIndex), ref: t[1].toLowerCase(), payer: at(t[2]), currency: at(t[3]), amount: BigInt(l.data), block: Number(l.blockNumber) };
}
async function rpc(url: string, method: string, params: unknown[]): Promise<any> {
  // An address can hold a key, so no error may repeat it.
  let a: any; try { const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(15_000), redirect: "error" }); a = await r.json(); } catch { throw new Error("the network did not answer"); }
  if (!a || a.error || a.result === undefined || a.result === null) throw new Error("the network refused the question");
  return a.result;
}
/* All of these speak about an order "o". Payments belong to it only when they came through its own contract. */
const OWN = "p.ref = o.ref and p.contract = o.contract and p.chain = o.chain", NET = "sum(case p.kind when 'paid' then p.amount else -p.amount end)";
/** There is money of the customer in our contract, in any currency. */
const MONEY = `exists (select 1 from app_payment p where ${OWN} group by p.currency having ${NET} > 0)`;
/** Up to which moment we have read the chain. Until then every payment is known, so only then an order can end. */
const READ_TO = "(select c.at from app_chain c where c.chain = o.chain and c.contract = o.contract)";
/** Money is in, and an amount named in the same currency still holds, so the rest can come. */
const WAITING = `exists (select 1 from app_payment p join app_quote q on q.order_id = o.id and q.currency = p.currency and coalesce(q.until >= ${READ_TO}, true) where ${OWN} group by p.currency, q.made_at having ${NET} > 0)`;
/** What came in for the amount "q" while it held, less everything that went back in this currency. 10 seconds are for clocks that differ. */
const CAME = `(select coalesce(sum(case when p.kind = 'back' then -p.amount when p.at >= q.made_at - interval '10 seconds' and p.at <= q.until then p.amount else 0 end), 0) from app_payment p where ${OWN} and p.currency = q.currency)`;
type Offer = { coin: Coin; rate: bigint | null; on: boolean };

export class Orders {
  store: Store; db: Db; shop: Shop; kick: () => void; checked = false; private kept: { at: number; offers: Promise<Offer[]> } | null = null; private takes: boolean[] | null = null;
  constructor(store: Store, shop: Shop, kick: () => void = () => {}) { this.store = store; this.db = store.db; this.shop = shop; this.kick = kick; }
  /** A paid audit needs the AI review and the sandbox. Without them nobody can order, and orders that are already paid wait. */
  get open(): boolean { return this.shop.trial || (aiReady() && hasBox); }
  offer() { return { open: this.open, chain: this.shop.chain, contract: this.shop.contract, coins: this.shop.coins.map(c => c.symbol), hours: ORDER.hours, trial: this.shop.trial, sizes: this.shop.sizes.map(s => ({ name: s.name, lines: s.lines, price: String(s.price) })) }; }

  /** What can be paid with right now: what the contract takes, and what has a fresh price. Asked at most every 30 seconds. A network that is silent or not of one mind leaves only the currencies that need no price. */
  offers(): Promise<Offer[]> {
    if (this.kept && Date.now() - this.kept.at < ORDER.fresh) return this.kept.offers;
    const offers = this.ask().catch(e => { console.error("orders: no price,", (e as Error).message); return this.shop.coins.map((coin, i) => ({ coin, rate: null, on: !coin.feed && (this.takes?.[i] ?? true) })); });
    this.kept = { at: Date.now(), offers }; return offers;
  }
  forget(): void { this.kept = null; }
  private async ask(): Promise<Offer[]> {
    // All addresses are asked about the same block, so honest ones give the same answer.
    const { rpc: urls, contract, coins: list } = this.shop, block = `0x${Math.min(...await Promise.all(urls.map(async u => Number(await rpc(u, "eth_blockNumber", []))))).toString(16)}`;
    const read = async (to: string, data: string): Promise<string> => { const all = await Promise.all(urls.map(u => rpc(u, "eth_call", [{ to, data }, block]))); if (all.some(x => typeof x !== "string" || x !== all[0])) throw new Error("two network addresses do not agree about the price"); return all[0]; };
    this.takes = await Promise.all(list.map(async c => /^0x0*1$/.test(await read(contract, `${ACCEPTED}${c.address.slice(2).padStart(64, "0")}`))));
    return Promise.all(list.map(async (coin, i) => {
      const on = this.takes![i]!; if (!coin.feed || !on) return { coin, rate: null, on };
      try { return { coin, rate: readRate(coin, await read(coin.feed.address, ROUND), await read(coin.feed.address, DECIMALS), Math.floor(Date.now() / 1000)), on }; }
      catch (e) { console.error(`orders: no price for ${coin.symbol},`, (e as Error).message); return { coin, rate: null, on: false }; }
    }));
  }
  /** Writes down what the price is in every currency on offer. An amount that still holds for a while stays as it is. */
  private async name(tx: Tx, order: string, offers: Offer[]): Promise<void> {
    for (const { coin, rate, on } of offers) {
      const [o] = await tx.query("select price::text from app_order o where id = $1 and pay_until > now() + make_interval(mins => $3) and not exists (select 1 from app_quote q where q.order_id = o.id and q.currency = $2 and q.until > now() + make_interval(mins => $3))", [order, coin.address, ORDER.renew]), amount = o && on ? amountIn(coin, BigInt(o.price), rate) : null;
      if (amount) await tx.query("insert into app_quote (order_id, currency, amount, until, rate) select id, $2, $3::numeric, least(pay_until, now() + make_interval(mins => $4)), $5::numeric from app_order where id = $1", [order, coin.address, String(amount), coin.minutes, rate === null ? null : String(rate)]);
    }
  }
  /** A new amount for the same order, once the old one is nearly over. Not while money is in: what came is measured by the amount we named for it. */
  async quote(who: Caller, id: string): Promise<Row | null> {
    const offers = await this.offers();
    await this.db.tx(async tx => {
      const [o] = await tx.query("select ref, state from app_order where account_id = $1 and id = $2 for update", [who.accountId, id]);
      if (o?.state === "open" && this.open && !(await tx.query("select 1 from app_payment where ref = $1 limit 1", [o.ref])).length) await this.name(tx, id, offers);
    });
    return this.one(who, id);
  }

  async create(who: Caller, name: string, files: SourceFile[], components: ComponentSpec[] | null): Promise<Row> {
    if (!who.wallet) throw new Conflict("Connect a wallet first, so an audit you paid for is kept in your account.");
    if (!this.open) throw new Busy("Paid audits are not open right now.");
    if (files.reduce((n, f) => n + Buffer.byteLength(f.content), 0) > ORDER.bytes) throw new InputError("This project is larger than 2 MB. Write to us and we look at it together.");
    await this.store.fits(files, components); // Says now what an audit would refuse later, before anybody pays
    const { lines, left } = measure(files), size = this.shop.sizes.find(s => lines <= s.lines);
    if (!lines) throw new InputError("There is no Solidity contract in these files. A paid audit reads Solidity.");
    if (!size || left.length) throw new InputError(`This project has ${lines.toLocaleString("en-US")} lines of code, which is more than one audit can read. Write to us and we split it into parts.`);
    const offers = await this.offers(); if (!offers.some(o => o.on)) throw new Busy("Paid audits are not open right now.");
    const id = await this.db.tx(async tx => {
      await tx.query("select pg_advisory_xact_lock(4181)");
      const [n] = await tx.query("select count(*)::int as everybody, count(*) filter (where account_id = $1)::int as mine from app_order where state = 'open'", [who.accountId]);
      if (n!.mine >= ORDER.open) throw new Busy(`You have ${ORDER.open} orders that are not paid. Pay or cancel one of them first.`);
      if (n!.everybody >= ORDER.openAll) throw new Busy("Many orders are open right now. Try again later.");
      const made = (await tx.query("insert into app_order (ref, account_id, name, lines, size, chain, contract, price, files, components, pay_until, keep_until) values ($1, $2, $3, $4, $5, $6, $7, $8::numeric, $9::jsonb, $10::jsonb, now() + make_interval(hours => $11), now() + make_interval(hours => $12)) returning id",
        [`0x${randomBytes(32).toString("hex")}`, who.accountId, name, lines, size.name, this.shop.chain, this.shop.contract, String(size.price), JSON.stringify(files), components && JSON.stringify(components), ORDER.hours, ORDER.keepHours]))[0]!.id;
      await this.name(tx, made, offers); return made;
    });
    return (await this.one(who, id))!;
  }
  async rows(where: string, params: unknown[]): Promise<Row[]> {
    const orders = await this.db.query(`select o.id, o.ref, o.name, o.lines, o.size, o.chain, o.contract, o.price::text, o.state, o.why, o.audit_id as audit, o.created_at as "createdAt", o.pay_until as "payUntil", o.pay_until < now() as late, o.paid_currency, o.paid_amount::text from app_order o where ${where} order by o.created_at desc limit 200`, params), ids = orders.map(o => o.id);
    const named = await this.db.query("select distinct on (order_id, currency) order_id, currency, amount::text, until, greatest(0, floor(extract(epoch from until - now())))::int as left from app_quote where order_id = any($1::uuid[]) order by order_id, currency, made_at desc", [ids]);
    const came = await this.db.query(`select o.id, p.currency, p.kind, sum(p.amount)::text as amount from app_order o join app_payment p on ${OWN} where o.id = any($1::uuid[]) group by o.id, p.currency, p.kind`, [ids]);
    return orders.map(({ paid_currency, paid_amount, ...o }) => {
      const mine = came.filter(c => c.id === o.id), list = [...coins(o.chain), ...[...new Set(mine.map(c => c.currency as string))].filter(c => !coins(o.chain).some(k => k.address === c)).map(address => ({ symbol: "another coin", decimals: 0, address }))];
      /** One line for every currency: the last amount we named, how many seconds it still holds, and what came in and went back. */
      const ways = list.map(c => { const q = named.find(n => n.order_id === o.id && n.currency === c.address), sum = (kind: string) => mine.find(m => m.currency === c.address && m.kind === kind)?.amount ?? "0", got = sum("paid"), back = sum("back"), paid = paid_currency === c.address; return { symbol: c.symbol, currency: c.address, decimals: c.decimals, amount: paid ? paid_amount : q?.amount ?? null, until: q?.until ?? null, left: q?.left ?? 0, got, back }; });
      const extra = ["paid", "started", "done"].includes(o.state) ? ways.map(w => ({ symbol: w.symbol, decimals: w.decimals, amount: BigInt(w.got) - BigInt(w.back) - (w.currency === paid_currency ? BigInt(paid_amount) : 0n) })).filter(x => x.amount > 0n).map(x => ({ ...x, amount: String(x.amount) })) : [];
      return { ...o, paidWith: ways.find(w => w.currency === paid_currency)?.symbol ?? null, ways, extra };
    });
  }
  async one(who: Caller, id: string): Promise<Row | null> { return (await this.rows("o.account_id = $1 and o.id = $2", [who.accountId, id]))[0] ?? null; }
  list(who: Caller): Promise<Row[]> { return this.rows("o.account_id = $1", [who.accountId]); }
  /** Only an order without any payment can be cancelled. A payment on its way at this moment is found later and owed back. */
  async cancel(who: Caller, id: string): Promise<boolean> {
    return this.db.tx(async tx => {
      const [o] = await tx.query("select id, ref, state from app_order where account_id = $1 and id = $2 for update", [who.accountId, id]); if (!o) return false;
      if (o.state !== "open" || (await tx.query("select 1 from app_payment where ref = $1", [o.ref])).length) throw new Conflict("This order has a payment or has ended, so it cannot be cancelled.");
      await tx.query("update app_order set state = 'expired', files = null, components = null, why = 'Cancelled' where id = $1", [id]); return true;
    });
  }

  /** Reads new events, each block once, and only blocks that are a little old. With several network addresses all must say the same. */
  async watch(): Promise<number> {
    const { chain, contract, rpc: urls, from } = this.shop;
    if (!this.checked) { for (const u of urls) { if (Number(await rpc(u, "eth_chainId", [])) !== chain) throw new Error("this is the wrong network"); if (String(await rpc(u, "eth_getCode", [contract, "latest"])).length < 100) throw new Error("there is no contract at this address"); } this.checked = true; }
    const top = Math.min(...await Promise.all(urls.map(async u => Number(await rpc(u, "eth_blockNumber", []))))) - ORDER.confirm; if (!Number.isSafeInteger(top)) throw new Error("the network gave no block number");
    let at = Number((await this.db.query("select block from app_chain where chain = $1 and contract = $2", [chain, contract]))[0]?.block ?? from - 1), n = 0;
    for (let i = 0; i < ORDER.spans && at < top; i++) {
      const to = Math.min(top, at + ORDER.span), ask = [{ address: contract, fromBlock: `0x${(at + 1).toString(16)}`, toBlock: `0x${to.toString(16)}`, topics: [[PAID, BACK]] }];
      const answers = await Promise.all(urls.map(async u => { const l = await rpc(u, "eth_getLogs", ask); if (!Array.isArray(l)) throw new Error("the network gave no list"); return l.map(x => readEvent(x, contract)); }));
      const sum = (l: Event[]) => l.map(e => [e.tx, e.index, e.kind, e.ref, e.payer, e.currency, e.amount, e.block].join()).sort().join("\n");
      if (answers.some(a => sum(a) !== sum(answers[0]!))) throw new Error("two network addresses do not agree about the payments");
      const list = answers[0]!; if (list.some(e => e.block <= at || e.block > to)) throw new Error("the network answered with another block than asked");
      // The time is only asked for orders we know, so nobody can keep us busy with payments for nothing.
      const known = new Set((await this.db.query("select ref from app_order where ref = any($1::text[])", [[...new Set(list.map(e => e.ref))]])).map(r => r.ref)), times = new Map<number, number>();
      for (const n of new Set([to, ...list.filter(e => known.has(e.ref)).map(e => e.block)])) times.set(n, await this.time(n));
      await this.db.tx(async tx => {
        for (const e of list) await tx.query("insert into app_payment (chain, tx, log_index, contract, kind, ref, payer, currency, amount, block, at) values ($1, $2, $3, $4, $5, $6, $7, $8, $9::numeric, $10, to_timestamp($11::float8)) on conflict do nothing", [chain, e.tx, e.index, contract, e.kind, e.ref, e.payer, e.currency, String(e.amount), e.block, times.get(e.block) ?? null]);
        await tx.query("insert into app_chain (chain, contract, block, at) values ($1, $2, $3, to_timestamp($4::float8)) on conflict (chain, contract) do update set at = case when excluded.block >= app_chain.block then excluded.at else app_chain.at end, block = greatest(app_chain.block, excluded.block)", [chain, contract, to, times.get(to)]);
      });
      at = to; n += list.length;
    }
    return n;
  }
  /** When a block was made, in seconds. */
  private async time(block: number): Promise<number> {
    const n = `0x${block.toString(16)}`, all = await Promise.all(this.shop.rpc.map(async u => { const b = await rpc(u, "eth_getBlockByNumber", [n, false]); if (Number(b.number) !== block || !/^0x[0-9a-f]{1,10}$/i.test(b.timestamp)) throw new Error("the network gave no time for a block"); return Number(b.timestamp); }));
    if (all.some(x => x !== all[0])) throw new Error("two network addresses do not agree about the time"); return all[0]!;
  }
  /** Brings every order to where its money and its audit are. Can run as often as it wants: nothing happens twice. */
  async settle(): Promise<void> {
    const move = (from: string, to: string, where: string, why: string | null = null, more = "") => this.db.query(`update app_order o set state = '${to}', why = coalesce($1, o.why)${more} where o.state = '${from}' and ${where}`, [why]), drop = ", files = null, components = null";
    for (const q of await this.db.query(`select o.id, q.currency, q.amount::text from app_order o join app_quote q on q.order_id = o.id where o.state = 'open' and o.files is not null and o.account_id is not null and ${CAME} >= q.amount order by q.amount desc`)) await this.db.query("update app_order set state = 'paid', paid_at = now(), paid_currency = $2, paid_amount = $3::numeric where id = $1 and state = 'open'", [q.id, q.currency, q.amount]);
    const over = "o.keep_until < now() or o.account_id is null";
    await move("open", "refund", `${MONEY} and (${over} or not ${WAITING})`, "The payment was too small or came too late", drop);
    await move("open", "expired", `not ${MONEY} and (${over} or o.pay_until < ${READ_TO})`, null, drop);
    await move("expired", "refund", MONEY, "The payment came after the order had ended");
    await move("back", "refund", MONEY, "More money came in later");
    if (this.open) for (const { id } of await this.db.query("select id from app_order where state = 'paid' order by paid_at limit 20")) await this.start(id);
    // The review the customer paid for has to be there. A report without it is theirs to keep, and the money goes back.
    await move("started", "refund", "exists (select 1 from audit a where a.id = o.audit_id and a.status = 'failed')", "The audit broke off");
    if (!this.shop.trial) await move("started", "refund", "exists (select 1 from audit a where a.id = o.audit_id and a.status = 'done') and not exists (select 1 from tool_run t where t.audit_id = o.audit_id and t.tool = 'AI review' and t.status = 'done')", "The AI review did not finish");
    await move("started", "refund", "exists (select 1 from audit a where a.id = o.audit_id and a.status = 'done') and exists (select 1 from tool_run t where t.audit_id = o.audit_id and t.tool = 'slither' and t.status = 'failed')", "Our main tool could not read the code");
    await move("started", "done", "(o.audit_id is null or exists (select 1 from audit a where a.id = o.audit_id and a.status = 'done'))");
    await move("refund", "back", `not ${MONEY}`, "The money was paid back");
  }
  private async start(id: string): Promise<void> {
    const [o] = await this.db.query("select account_id, name, files, components from app_order where id = $1 and state = 'paid'", [id]); if (!o) return;
    const back = (why: string) => this.db.query("update app_order set state = 'refund', why = $2, files = null, components = null where id = $1 and state = 'paid'", [id, why]);
    if (!o.account_id || !o.files) { await back("The account was deleted"); return; }
    try {
      // The number of the order is the key, so a stop between these two steps never makes a second audit.
      const a = await this.store.submit(o.account_id, { name: o.name, files: o.files, components: o.components, ai: aiReady(), idempotencyKey: `order ${id}`, paid: true });
      await this.db.query("update app_order set state = 'started', audit_id = $2, files = null, components = null where id = $1 and state = 'paid'", [id, a.id]); this.kick();
    } catch (e) { if (!(e instanceof InputError || e instanceof Conflict)) throw e; await back("The audit could not start"); }
  }
  /** For the owner: what has to be paid back, in which currency and to whom, also what somebody paid too much. And payments that belong to no order. */
  async owed(): Promise<{ orders: Row[]; strange: Row[] }> {
    const list = await this.db.query(`select o.id, o.ref, o.name, o.why, o.state, o.chain, o.paid_currency, o.paid_amount::text, p.payer, p.currency, ${NET}::text as net from app_order o join app_payment p on ${OWN} where o.state <> 'open' group by o.id, p.payer, p.currency having ${NET} > 0 order by o.created_at, o.id, p.currency, max(p.block) desc, p.payer`), orders: Row[] = [], left = new Map<string, bigint>();
    const named = (chain: number, currency: string, amount: bigint) => { const c = coins(chain).find(c => c.address === currency); return { symbol: c?.symbol ?? "unknown", currency, amount: String(amount), written: c ? `${plain(amount, c.decimals)} ${c.symbol}` : `${amount} units` }; };
    // What the audit cost stays with us. Whoever paid last gets the rest back first.
    for (const x of list) { const key = `${x.id} ${x.currency}`; if (!left.has(key)) left.set(key, list.filter(y => y.id === x.id && y.currency === x.currency).reduce((n, y) => n + BigInt(y.net), 0n) - (["paid", "started", "done"].includes(x.state) && x.currency === x.paid_currency ? BigInt(x.paid_amount) : 0n)); }
    for (const x of list) { const key = `${x.id} ${x.currency}`, rest = left.get(key)!, back = BigInt(x.net) < rest ? BigInt(x.net) : rest; if (back <= 0n) continue; left.set(key, rest - back); orders.push({ id: x.id, ref: x.ref, name: x.name, why: ["paid", "started", "done"].includes(x.state) ? "More was paid than the audit costs" : x.why, payer: x.payer, ...named(x.chain, x.currency, back) }); }
    const strange = await this.db.query(`select p.ref, p.payer, p.chain, p.currency, ${NET}::text as net from app_payment p left join app_order o on ${OWN} where o.id is null group by p.ref, p.payer, p.chain, p.currency having ${NET} > 0 order by p.ref`);
    return { orders, strange: strange.map(x => ({ ref: x.ref, payer: x.payer, ...named(x.chain, x.currency, BigInt(x.net)) })) };
  }
  /** Looks again and again. A network that does not answer delays an order and never loses one. */
  run(ms = 10_000) {
    let on = true, wake = () => {}, said = ""; const say = (e: unknown) => { const t = describeError(e); if (t !== said) console.error("orders:", t); said = t; };
    const loop = (async () => {
      while (on) {
        let ok = true;
        for (const work of [() => this.watch(), () => this.settle()]) try { await work(); } catch (e) { ok = false; say(e); }
        if (ok) said = "";
        if (on) await new Promise<void>(r => { const t = setTimeout(r, ms); wake = () => { clearTimeout(t); r(); }; });
      }
    })();
    return { stop: () => { on = false; wake(); return loop; } };
  }
}
