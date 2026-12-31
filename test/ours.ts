// Our own test contracts by the names they carry in the reports, such as "bank" and "bank-fixed".
import { readFileSync } from "node:fs";
const FOLDER: Record<string, string> = { bank: "reentrancy", treasury: "open-withdraw", vault: "first-deposit", savingspool: "first-deposit-token", fund: "first-deposit-price", pot: "first-deposit-nonzero" };
const KIND: Record<string, string> = { fixed: "fixed", proof: "proof" };
export function contract(name: string): string {
  const [who, kind] = name.split("-") as [string, string?], folder = FOLDER[who], file = kind ? KIND[kind] : "vulnerable";
  if (!folder || !file) throw new Error(`there is no test contract ${name}`);
  return readFileSync(new URL(`../benchmark/${folder}/${file}.sol`, import.meta.url), "utf8");
}
