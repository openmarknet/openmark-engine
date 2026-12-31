import { createHmac, randomBytes } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { isIPv6 } from "node:net";

// The visitor's side of the engine: the app at app.openmark.net sends code without an account.
// A random secret in a cookie the page itself cannot read is the only way back to a result.
export type GuestDoor = { origins: string[]; trustProxy?: boolean; insecure?: boolean };
export const GUEST = { days: 30, waiting: 4, kept: 20, keptWallet: 200, line: 40, perHour: 20, projects: 6, requests: 240, waitingHere: 6, ai: 3, aiLines: 500, open: 30, orders: 20 };
const COOKIE = "om_guest";

export const newSecret = () => `omg_${randomBytes(32).toString("base64url")}`;
export const cookieFor = (secret: string, door: GuestDoor) => `${COOKIE}=${secret}; Path=/api; HttpOnly; SameSite=Strict; Max-Age=${GUEST.days * 86_400}${door.insecure ? "" : "; Secure"}`;
export const noCookie = (door: GuestDoor) => `${COOKIE}=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0${door.insecure ? "" : "; Secure"}`;
export const secretOf = (req: IncomingMessage) => new RegExp(`(?:^|;\\s*)${COOKIE}=(omg_[\\w-]{43})(?:;|$)`).exec(req.headers.cookie ?? "")?.[1] ?? null;
/** Another website must not be able to send code or delete results in a visitor's name. */
export const fromOurApp = (req: IncomingMessage, door: GuestDoor) => { const site = req.headers["sec-fetch-site"]; return door.origins.includes(String(req.headers.origin)) && (site === undefined || site === "same-origin"); };
/** Where a request comes from, scrambled. "one" is a visitor: an old-style address, or the /64 block that one home or phone line owns. "block" is the /48 around a new-style address, because one customer of a provider can own all of it. */
export type From = { one: string; block: string | null };
/** The privacy page promises that this stays in memory and never next to a result, so it must not go into the database or a log. The word is made at every start, so nobody can work an address out again later. */
const WORD = randomBytes(32), scramble = (text: string) => createHmac("sha256", WORD).update(text).digest("hex").slice(0, 32);
/** The eight groups of a new-style address, however it was written. */
function groups(ip: string): number[] {
  const old = /^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip), text = old ? `${old[1]}${(Number(old[2]) * 256 + Number(old[3])).toString(16)}:${(Number(old[4]) * 256 + Number(old[5])).toString(16)}` : ip;
  const [head, tail] = text.split("::") as [string, string?], read = (t?: string) => (t ? t.split(":").map(g => parseInt(g, 16)) : []), a = read(head), b = read(tail);
  return tail === undefined ? a : [...a, ...Array<number>(8 - a.length - b.length).fill(0), ...b];
}
/** The proxy in front must overwrite x-real-ip, or anybody could write their own. */
export function placeOf(req: IncomingMessage, door: GuestDoor): From {
  const ip = ((door.trustProxy ? String(req.headers["x-real-ip"] ?? "") : "") || req.socket.remoteAddress || "").replace(/%.*$/, "");
  if (!isIPv6(ip)) return { one: scramble(ip), block: null };
  const g = groups(ip);
  if (g.slice(0, 5).every(n => n === 0) && g[5] === 0xffff) return { one: scramble([g[6]! >> 8, g[6]! & 255, g[7]! >> 8, g[7]! & 255].join(".")), block: null };
  return { one: scramble(`64 ${g.slice(0, 4).join(":")}`), block: scramble(`48 ${g.slice(0, 3).join(":")}`) };
}
/** Counts per address in a fixed window. Old entries are cleared, and a full list forgets its oldest, so it cannot grow for ever. */
export class Meter {
  seen = new Map<string, { n: number; until: number }>(); max: number; ms: number; swept = 0;
  constructor(max: number, ms: number) { this.max = max; this.ms = ms; }
  /** Seconds to wait, or 0 when there is room. */
  take(key: string, now: number): number {
    // At most once a second, so a crowd of addresses cannot make every request walk the whole list.
    if (this.seen.size > 20_000 && now - this.swept >= 1000) { this.swept = now; for (const [k, v] of this.seen) if (now >= v.until) this.seen.delete(k); }
    const s = this.seen.get(key);
    if (!s || now >= s.until) { if (!s && this.seen.size >= 200_000) this.seen.delete(this.seen.keys().next().value!); this.seen.set(key, { n: 1, until: now + this.ms }); return 0; }
    return ++s.n > this.max ? Math.ceil((s.until - now) / 1000) : 0;
  }
}
/** The same count twice: per visitor, and four times as much for the whole /48 block. The block is asked first, so a refused block adds no new entries. */
export class Pair {
  one: Meter; block: Meter;
  constructor(max: number, ms: number) { this.one = new Meter(max, ms); this.block = new Meter(max * 4, ms); }
  take(from: From, now: number): number { return (from.block && this.block.take(from.block, now)) || this.one.take(from.one, now); }
}
/** What each visitor does at this moment, such as uploads that are still coming in. The block may do twice as much. */
export class Busyness {
  now = new Map<string, number>(); max: number;
  constructor(max: number) { this.max = max; }
  #add(key: string, n: number) { const v = (this.now.get(key) ?? 0) + n; if (v > 0) this.now.set(key, v); else this.now.delete(key); }
  /** Takes a place and gives back how to leave it, or null when all places are taken. */
  enter(from: From): (() => void) | null {
    const { one, block } = from; if ((this.now.get(one) ?? 0) >= this.max || (block && (this.now.get(block) ?? 0) >= this.max * 2)) return null;
    this.#add(one, 1); if (block) this.#add(block, 1);
    let left = false; return () => { if (left) return; left = true; this.#add(one, -1); if (block) this.#add(block, -1); };
  }
}
/** Who waits in the line, and when each address had its last turn. In memory only: after a restart the turns go by account until new audits come in. */
export class Line {
  waiting = new Map<string, From>(); turns = new Map<string, number>(); #n = 0;
  /** Everybody who shares a /48 block shares one turn. */
  static key = (from: From) => from.block ?? from.one;
  of(from: From): { one: string[]; block: string[] } { const one: string[] = [], block: string[] = []; for (const [id, w] of this.waiting) { if (w.one === from.one) one.push(id); if (from.block && w.block === from.block) block.push(id); } return { one, block }; }
  /** Holds a place while the audit is being stored, so two quick requests cannot both slip under the limit. */
  hold(from: From): { keep(id: string): void; drop(): void } { const place = `place ${++this.#n}`; this.waiting.set(place, from); return { keep: id => { this.waiting.delete(place); this.waiting.set(id, from); }, drop: () => { this.waiting.delete(place); } }; }
  /** The address of this audit has its turn now. */
  serve(id: string): void { const from = this.waiting.get(id); if (!from) return; const k = Line.key(from); this.turns.delete(k); if (this.turns.size >= 50_000) this.turns.delete(this.turns.keys().next().value!); this.turns.set(k, Date.now()); }
}
