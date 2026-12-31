// The currencies of an order: whole units, always rounded up, and no amount without a fresh price.
import assert from "node:assert/strict";
import test from "node:test";
import { amountIn, coins, ETH, readRate, type Coin } from "../src/money.ts";

const NOW = 1_798_648_733, word = (n: number | bigint) => BigInt.asUintN(256, BigInt(n)).toString(16).padStart(64, "0"), eth = coins(8453).find(c => c.symbol === "ETH")!, usdc = coins(8453).find(c => c.symbol === "USDC")!;
const round = (answer: number | bigint, updated: number, id: number | bigint = 9) => `0x${[id, answer, updated, updated, id].map(word).join("")}`, eight = `0x${word(8)}`;

test("dollars stay dollars in USDC, and ETH is rounded up and never down", () => {
  assert.equal(amountIn(usdc, 100_000000n, null), 100_000000n);
  assert.equal(amountIn(eth, 100_000000n, 2000_00000000n), 50_000000_000000000n); // 0.05 exactly
  // 100 / 1573.98239527 = 0.063533...
  const wei = amountIn(eth, 100_000000n, 157398239527n)!; assert.equal(wei, 63534_000000000000n); assert.ok(wei * 157398239527n >= 100n * 10n ** 26n);
  for (const usd of [1n, 100n, 250n, 999_999n]) for (const rate of [1n, 3_00000000n, 157398239527n, 999_999_99999999n]) { const a = amountIn(eth, usd * 10n ** 6n, rate)!, step = 10n ** 12n; assert.ok(a * rate >= usd * 10n ** 26n, "never too little"); assert.ok((a - step) * rate < usd * 10n ** 26n, "less than one step too much"); assert.equal(a % step, 0n); }
});
test("without a price there is no amount in ETH", () => { for (const r of [null, 0n, -5n]) assert.equal(amountIn(eth, 100_000000n, r), null); });
test("a price has to be fresh, above 0 and in the form we know", () => {
  assert.equal(readRate(eth, round(157398239527n, NOW - 125), eight, NOW), 157398239527n); assert.equal(readRate(eth, round(5n, NOW - 1800), eight, NOW), 5n);
  for (const [why, data, dec] of [["stale", round(5n, NOW - 1801), eight], ["never set", round(5n, 0), eight], ["from the future", round(5n, NOW + 301), eight], ["zero", round(0n, NOW), eight], ["below zero", round(-1n, NOW), eight], ["another number of decimals", round(5n, NOW), `0x${word(18)}`], ["too short", `0x${word(5)}`, eight], ["no answer", "0x", eight], ["not text", null, eight]] as const) assert.throws(() => readRate(eth, data, dec, NOW), Error, why);
});
test("both networks have both currencies, and a token can get a rule of its own", () => {
  for (const chain of [8453, 84532]) assert.deepEqual(coins(chain).map(c => c.symbol), ["ETH", "USDC"]); assert.deepEqual(coins(1), []); assert.equal(eth.address, ETH);
  const token: Coin = { symbol: "T", decimals: 9, address: `0x${"9".repeat(40)}`, minutes: 5, feed: { address: `0x${"8".repeat(40)}`, decimals: 4, age: 60 } }; assert.equal(amountIn(token, 1_000000n, 20000n), 500_000000n);
});
