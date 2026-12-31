import assert from "node:assert/strict";
import test from "node:test";
import { keccak256, signerOf, SignIns, spelled } from "../src/wallet.ts";
import { signAs } from "./sign.ts";

test("keccak-256 gives the published values", () => {
  assert.equal(keccak256(Buffer.from("")).toString("hex"), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(keccak256(Buffer.from("abc")).toString("hex"), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert.equal(keccak256(Buffer.from("transfer(address,uint256)")).toString("hex").slice(0, 8), "a9059cbb");
  assert.equal(new Set([134, 135, 136, 137, 271, 272].map(n => keccak256(Buffer.alloc(n, 97)).toString("hex"))).size, 6);
});
test("the signer of a published example is found (web3.js documentation)", () => {
  const sig = "0xb91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a0291c", who = "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23";
  assert.equal(signerOf("Some data", sig), who); assert.notEqual(signerOf("Some dat", sig), who);
});
test("addresses are spelled as in EIP-55", () => { for (const a of ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"]) assert.equal(spelled(a.toLowerCase()), a); });
test("twenty keys sign and are found again, and damaged signatures are not", () => {
  for (let i = 0; i < 20; i++) { const { address, signature } = signAs(BigInt(i * 7919 + 3), `text ${i} ä`); assert.equal(signerOf(`text ${i} ä`, signature), address); assert.notEqual(signerOf(`text ${i}`, signature), address); }
  assert.equal(signAs(1n, "x").address, "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
  const zero = "0".repeat(64);
  for (const bad of ["", "0x", `0x${zero}${zero}1b`, `0x${"f".repeat(128)}1b`, `0x${"1".repeat(128)}1f`, `0x${"1".repeat(2000)}`]) assert.equal(signerOf("x", bad), null);
});
test("a text works once, for five minutes and for one address", () => {
  const s = new SignIns(), who = signAs(5n, "").address, go = (now: number, by = 5n) => { const { nonce, message } = s.start(who, "https://app.test", 0); return [nonce, signAs(by, message).signature, now] as const; };
  const a = go(1000); assert.equal(s.finish(...a), who); assert.equal(s.finish(...a), null);
  assert.equal(s.finish(...go(300_000)), null); assert.equal(s.finish(...go(1000, 6n)), null); assert.equal(s.finish("nothing", "0x", 0), null);
  const { message } = s.start(who, "https://app.test", 0); assert.match(message, /^app\.test wants you to sign in with your Ethereum account:\n0x[0-9a-fA-F]{40}\n\n/); assert.match(message, /\nChain ID: 8453\n/);
  for (let i = 0; i < 5100; i++) s.start(who, "https://app.test", 0); assert.ok(s.open.size <= 5000);
});
