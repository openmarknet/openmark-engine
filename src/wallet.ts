import { randomBytes } from "node:crypto";

// Sign in with a wallet (EIP-4361): the visitor signs one short text, and the signature says which address signed it.
// Only public values pass through here: a text, a signature, an address. No key is ever seen, and nothing goes to a chain.
// Written out because Node has no Keccak and cannot recover a signer. test/wallet.test.ts holds it against published values.
const M = (1n << 64n) - 1n, rol = (v: bigint, n: number) => ((v << BigInt(n)) | (v >> BigInt(64 - n))) & M;
const ROUND: bigint[] = [], TURN: number[] = [], STEP: number[] = [];
{
  let r = 1;
  for (let i = 0; i < 24; i++) { let c = 0n; for (let j = 0; j < 7; j++) { if (r & 1) c |= 1n << BigInt((1 << j) - 1); r = (r << 1) ^ (r & 128 ? 0x171 : 0); } ROUND.push(c); }
  let x = 1, y = 0;
  for (let t = 0; t < 24; t++) { STEP.push(x + 5 * y); TURN.push(((t + 1) * (t + 2) / 2) % 64); [x, y] = [y, (2 * x + 3 * y) % 5]; }
}

export function keccak256(data: Uint8Array): Buffer {
  const rate = 136, padded = Buffer.alloc(Math.ceil((data.length + 1) / rate) * rate), s = new Array<bigint>(25).fill(0n);
  padded.set(data); padded[data.length]! ^= 1; padded[padded.length - 1]! ^= 0x80;
  for (let at = 0; at < padded.length; at += rate) {
    for (let i = 0; i < rate / 8; i++) s[i]! ^= padded.readBigUInt64LE(at + i * 8);
    for (const round of ROUND) {
      const c = [0, 1, 2, 3, 4].map(x => s[x]! ^ s[x + 5]! ^ s[x + 10]! ^ s[x + 15]! ^ s[x + 20]!);
      for (let i = 0; i < 25; i++) s[i]! ^= c[(i + 4) % 5]! ^ rol(c[(i + 1) % 5]!, 1);
      let v = s[1]!;
      for (let t = 0; t < 24; t++) { const to = STEP[(t + 1) % 24]!, keep = s[to]!; s[to] = rol(v, TURN[t]!); v = keep; }
      for (let y = 0; y < 25; y += 5) { const row = s.slice(y, y + 5); for (let x = 0; x < 5; x++) s[y + x] = row[x]! ^ ((M ^ row[(x + 1) % 5]!) & row[(x + 2) % 5]!); }
      s[0]! ^= round;
    }
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(s[i]!, i * 8);
  return out;
}

const P = 2n ** 256n - 2n ** 32n - 977n, N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
type Point = [bigint, bigint] | null;
const G: Point = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const mod = (a: bigint, m: bigint) => ((a % m) + m) % m;
const pow = (b: bigint, e: bigint, m: bigint) => { let r = 1n; for (b = mod(b, m); e; e >>= 1n, b = b * b % m) if (e & 1n) r = r * b % m; return r; };
/** One divided by a, with Euclid's method. Everything here is public, so it does not matter that the time depends on the number. */
const inverse = (a: bigint, m: bigint) => { let [r, s, x, y] = [m, mod(a, m), 0n, 1n]; while (s) { const q = r / s; [r, s, x, y] = [s, r - q * s, y, x - q * y]; } return mod(x, m); };
const add = (a: Point, b: Point): Point => {
  if (!a) return b;
  if (!b) return a;
  if (a[0] === b[0] && mod(a[1] + b[1], P) === 0n) return null;
  const k = a[0] === b[0] ? 3n * a[0] * a[0] * inverse(2n * a[1], P) : (b[1] - a[1]) * inverse(b[0] - a[0], P), x = mod(k * k - a[0] - b[0], P);
  return [x, mod(k * (a[0] - x) - a[1], P)];
};
const times = (p: Point, n: bigint) => { let r: Point = null; for (; n; n >>= 1n, p = add(p, p)) if (n & 1n) r = add(r, p); return r; };
const big = (b: Uint8Array) => BigInt(`0x${Buffer.from(b).toString("hex")}`);

/** The address that signed this text in a wallet, in small letters, or null when the signature is not valid. */
export function signerOf(message: string, signature: string): string | null {
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) return null;
  const sig = Buffer.from(signature.slice(2), "hex"), r = big(sig.subarray(0, 32)), s = big(sig.subarray(32, 64)), v = sig[64]! >= 27 ? sig[64]! - 27 : sig[64]!, text = Buffer.from(message);
  if (r <= 0n || r >= N || s <= 0n || s > N / 2n || v > 1) return null;
  const hash = big(keccak256(Buffer.concat([Buffer.from(`\x19Ethereum Signed Message:\n${text.length}`), text]))), square = mod(r ** 3n + 7n, P);
  let y = pow(square, (P + 1n) / 4n, P);
  if (y * y % P !== square) return null;
  if (Number(y & 1n) !== v) y = P - y;
  const back = inverse(r, N), key = add(times(G, mod(-hash * back, N)), times([r, y], s * back % N));
  return key && `0x${keccak256(Buffer.from(key.map(n => n.toString(16).padStart(64, "0")).join(""), "hex")).subarray(12).toString("hex")}`;
}
/** The spelling with capital letters that wallets check for typing mistakes (EIP-55). */
export const spelled = (address: string) => { const a = address.toLowerCase().slice(2), h = keccak256(Buffer.from(a)).toString("hex"); return `0x${[...a].map((c, i) => (parseInt(h[i]!, 16) > 7 ? c.toUpperCase() : c)).join("")}`; };

/** Texts waiting for a signature. Each one works once, for five minutes, for one address. One visitor has only a few open, so a flood pushes out its own and not those of others. */
export class SignIns {
  open = new Map<string, { address: string; message: string; until: number; from: string }>(); #by = new Map<string, string[]>();
  #drop(nonce: string) { const s = this.open.get(nonce); if (!s) return; this.open.delete(nonce); const left = this.#by.get(s.from)!.filter(n => n !== nonce); if (left.length) this.#by.set(s.from, left); else this.#by.delete(s.from); }
  start(address: string, origin: string, now: number, from = ""): { nonce: string; message: string } {
    for (const [k, v] of this.open) if (now >= v.until || this.open.size >= 20_000) this.#drop(k); else break;
    const mine = this.#by.get(from) ?? []; if (mine.length >= 8) this.#drop(mine[0]!);
    const nonce = randomBytes(16).toString("hex"), at = (ms: number) => new Date(ms).toISOString(), until = now + 300_000;
    const message = `${new URL(origin).host} wants you to sign in with your Ethereum account:\n${spelled(address)}\n\nSign in to OpenMark. This is free, moves no money and gives no permission to spend.\n\nURI: ${origin}\nVersion: 1\nChain ID: 8453\nNonce: ${nonce}\nIssued At: ${at(now)}\nExpiration Time: ${at(until)}`;
    this.open.set(nonce, { address: address.toLowerCase(), message, until, from }); this.#by.set(from, [...(this.#by.get(from) ?? []), nonce]);
    return { nonce, message };
  }
  /** The address when everything fits, otherwise null. The text is used up either way. */
  finish(nonce: string, signature: string, now: number): string | null {
    const s = this.open.get(nonce);
    this.#drop(nonce);
    return s && now < s.until && signerOf(s.message, signature) === s.address ? s.address : null;
  }
}
