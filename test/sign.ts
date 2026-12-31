// Signs a text like a wallet does. For tests only: the keys are small numbers that everybody knows.
import { createHash } from "node:crypto";
import { keccak256 } from "../src/wallet.ts";
const P = 2n ** 256n - 2n ** 32n - 977n, N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const mod = (a: bigint, m: bigint) => ((a % m) + m) % m;
const inv = (a: bigint, m: bigint) => { let x = mod(a, m), y = m, u = 1n, v = 0n; while (x > 1n) { const q = y / x; [x, y, u, v] = [y - q * x, x, v - q * u, u]; } return mod(u, m); };
const add = (a: bigint[] | null, b: bigint[]) => {
  if (!a) return b;
  const k = a[0] === b[0] ? 3n * a[0]! * a[0]! * inv(2n * a[1]!, P) : (b[1]! - a[1]!) * inv(b[0]! - a[0]!, P), x = mod(k * k - a[0]! - b[0]!, P);
  return [x, mod(k * (a[0]! - x) - a[1]!, P)];
};
function mul(n: bigint): bigint[] { let r: bigint[] | null = null, p = G; for (; n; n >>= 1n, p = add(p, p)) if (n & 1n) r = add(r, p); return r!; }
const hex = (n: bigint) => n.toString(16).padStart(64, "0");
export function signAs(key: bigint, message: string) {
  const text = Buffer.from(message), z = BigInt(`0x${keccak256(Buffer.concat([Buffer.from(`\x19Ethereum Signed Message:\n${text.length}`), text])).toString("hex")}`);
  const k = mod(BigInt(`0x${createHash("sha256").update(`${key} ${message}`).digest("hex")}`), N), [x, y] = mul(k) as [bigint, bigint], r = mod(x, N);
  let s = inv(k, N) * mod(z + r * key, N) % N, v = Number(y & 1n);
  if (s > N / 2n) { s = N - s; v ^= 1; }
  return { address: `0x${keccak256(Buffer.from(mul(key).map(hex).join(""), "hex")).subarray(12).toString("hex")}`, signature: `0x${hex(r)}${hex(s)}${(27 + v).toString(16)}` };
}
