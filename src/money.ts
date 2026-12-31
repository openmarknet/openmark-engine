// What an order can be paid with. This list is the one place for currencies: a token gets a line here later, with the rule that gives its price.
// The price of an audit is always in dollars. All amounts are whole units of the currency, never numbers with a comma.
export const ETH = `0x${"0".repeat(40)}`;
/** Dollars have 6 decimals here, as USDC does. */
export const USD = 6;
/** minutes: how long an amount stays fixed. Without a feed one unit is one dollar. age: a price older than this many seconds is not used. */
export type Coin = { symbol: string; decimals: number; address: string; minutes: number; feed?: { address: string; decimals: number; age: number } };

/* ETH / USD of Chainlink. Read on 30 December 2026: both addresses stand on docs.chain.link, the one for Base is marked as official in Chainlink's own registry on Base (getFlag at 0x71c5...2cdd), and both answered with 8 decimals.
   Chainlink writes a new price at the latest every 1,200 seconds. Ten minutes on top are for a busy network.
   15 minutes are enough to open a wallet and read what it says, and short enough that the price of ETH moves little. USDC keeps its amount for as long as the price in dollars stands. */
const eth = (feed: string): Coin => ({ symbol: "ETH", decimals: 18, address: ETH, minutes: 15, feed: { address: feed, decimals: 8, age: 1800 } });
const usdc = (address: string): Coin => ({ symbol: "USDC", decimals: 6, address, minutes: 24 * 60 });
const COINS: Record<number, Coin[]> = {
  8453: [eth("0x71041dddad3595f9ced3dccfbe3d1f4b0a16bb70"), usdc("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913")],
  84532: [eth("0x4adc67696ba383f43dd60a9e78f2c97fbbfc7cb1"), usdc("0x036cbd53842c5426634e7929541ec2318f3dcf7e")],
};
export const coins = (chain: number): Coin[] => COINS[chain] ?? [];

/** Six digits after the comma are enough to be exact to less than a cent, and a person can still compare them with the wallet. */
const DIGITS = 6;
const up = (a: bigint, b: bigint) => (a + b - 1n) / b;
/** What a price in dollars is in this currency, always rounded up. null: nobody can say it, because there is no price for the currency. */
export function amountIn(coin: Coin, usd: bigint, rate: bigint | null): bigint | null {
  if (usd <= 0n || (coin.feed && (rate === null || rate <= 0n))) return null;
  const step = 10n ** BigInt(Math.max(0, coin.decimals - DIGITS)), one = 10n ** BigInt(coin.decimals), exact = coin.feed ? up(usd * one * 10n ** BigInt(coin.feed.decimals), rate! * 10n ** BigInt(USD)) : up(usd * one, 10n ** BigInt(USD));
  return up(exact, step) * step;
}
/** Reads the answer of a price feed. now: seconds. Every doubt is an error, because then the currency is simply not offered. */
export function readRate(coin: Coin, round: unknown, decimals: unknown, now: number): bigint {
  if (!coin.feed || typeof round !== "string" || !/^0x[0-9a-f]{320}$/i.test(round) || typeof decimals !== "string" || !/^0x[0-9a-f]{64}$/i.test(decimals)) throw new Error("the price feed gave no answer we can read");
  const at = (i: number) => BigInt(`0x${round.slice(2 + i * 64, 66 + i * 64)}`), rate = BigInt.asIntN(256, at(1)), age = BigInt(now) - at(3);
  if (BigInt(decimals) !== BigInt(coin.feed.decimals)) throw new Error("the price feed counts in another way than before");
  if (rate <= 0n) throw new Error("the price feed says nothing above 0");
  if (age > BigInt(coin.feed.age)) throw new Error("the price is too old"); if (age < -300n) throw new Error("the price is from the future");
  return rate;
}
/** 63534000000000000 with 18 decimals is 0.063534 */
export function plain(units: bigint, decimals: number): string { const s = units.toString().padStart(decimals + 1, "0"), rest = decimals ? s.slice(-decimals).replace(/0+$/, "") : ""; return `${decimals ? s.slice(0, -decimals) : s}${rest && `.${rest}`}`; }
