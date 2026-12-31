// Code that is written to fool our tests: it looks for signs of a test, reaches into the harness or keeps the text checks busy.
// The tests with "box" need OPENMARK_BOX, or test/own-box.py for these contracts of our own. Without it they are reported as skipped, never as passed.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { buildManifest, type SourceFile } from "../src/manifest.ts";
import { audit } from "../src/pipeline.ts";
import { clean } from "../src/review.ts";
import { FILE_LIMIT, scan } from "../src/rules.ts";
import { lineAt, readProof, readSlither, repeat, hasBox, stress, tokenTest, type Saved } from "../src/sandbox.ts";
import { contract } from "./ours.ts";

const ready = hasBox && spawnSync(process.env.OPENMARK_BOX!, [], { input: '{"tool":"versions"}', timeout: 20_000, encoding: "utf8" }).stdout?.includes("0.11.4");
const box = (name: string, work: () => Promise<void>) => test(name, { skip: ready ? false : "the closed Linux machine is not running", timeout: 180_000 }, work);
const HEAD = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n", file = (path: string, content: string): SourceFile => ({ path, content });
const none = { get: async () => undefined, put: async () => {} }, send = (files: SourceFile[]) => audit(files, buildManifest(files), "submission", none);

// ---- 3: one huge line ----
test("one huge line does not stall the text checks", () => {
  const many = (one: string) => `contract A { ${one.repeat(Math.ceil(4_000_000 / one.length))} }`;
  for (const text of [many("require(tx.origin==msg.sender);"), many("a.delegatecall(b);"), many("pragma solidity "), many("tx . "), many("/*x*/"), many("'a'"), "// ".repeat(1_500_000)]) {
    const start = performance.now(); scan(file("A.sol", text)); const ms = performance.now() - start; assert.ok(ms < 1500, `${text.slice(13, 40)}: ${Math.round(ms)} ms`);
  }
  // The same number of hits spread over lines must still get the right lines.
  assert.deepEqual(scan(file("A.sol", "tx.origin;\n\ntx.origin; tx.origin;\n x\ntx.origin;")).map(h => h.line), [1, 3, 5]);
  assert.deepEqual(scan(file("A.sol", "selfdestruct(a);")).map(h => h.line), [1]);
});
test("a file that takes too long is stopped, and that is never silent", async t => {
  // A pretend clock that moves with every look at it, so the result is the same on every machine.
  let clock = 0; t.mock.method(performance, "now", () => ++clock);
  const text = "tx.origin;\n".repeat(50_000), files = [file("A.sol", text), file("B.sol", "contract B {}")], usual = FILE_LIMIT.ms; let some = 0;
  try {
    FILE_LIMIT.ms = 6; assert.throws(() => scan(files[0]!), (e: any) => { some = e.hits.length; return /too long/.test(e.message); }); assert.ok(some > 0 && some < 50_000);
    const r = await send(files), row = r.tools.find(t => t.tool === "text checks")!; assert.match(row.detail, /^2 files read, .*Left out: a part of A\.sol \(took too long to read\)$/); assert.ok(r.findings.length > 0); assert.equal(r.components[0]!.assessed, false);
  } finally { FILE_LIMIT.ms = usual; }
});
test("places are found quickly in a file with one line and thousands of findings", () => {
  const text = "x".repeat(4_000_000), start = performance.now(); let n = 0; for (let i = 0; i < 5000; i++) n += lineAt(text, i); assert.equal(n, 5000); assert.ok(performance.now() - start < 1000);
  assert.deepEqual([0, 1, 2, 3, 4, 99].map(at => lineAt("a\n\u00e9\nb", at)), [1, 1, 2, 2, 2, 3]);
});

// ---- 9: slow patterns and logs ----
test("a long answer of a model does not stall the cleaning, and a cut hides nothing", () => {
  for (const one of ["a-", "a", " ", "* ", "\u2014 ", "`", "1 * ", "a.", "-----BEGIN PRIVATE KEY-----"]) { const start = performance.now(); clean(one.repeat(Math.ceil(500_000 / one.length)), 300); const ms = performance.now() - start; assert.ok(ms < 100, `${JSON.stringify(one)}: ${Math.round(ms)} ms`); }
  assert.equal(clean("See evil-site.xyz now", 300), null); assert.equal(clean("See x.me", 300), null); assert.equal(clean("the value 1.5 and owner.call", 300), "the value 1.5 and owner.call");
  // A key at the place of the cut must not come out in part.
  for (let i = 0; i < 3000; i += 7) { const t = clean(`${"word ".repeat(i / 5 | 0)}${"x".repeat(i % 5)} ${"ab".repeat(32)} end`, 200); assert.ok(!t?.includes("abababab"), String(i)); }
});
test("nothing that a sandbox printed gets into the logs", async t => {
  const said: string[] = []; t.mock.method(console, "error", (...a: unknown[]) => { said.push(a.map(String).join(" ")); });
  const secret = "PRINTED BY THE CODE";
  for (const f of [() => readSlither("", secret, ""), () => readSlither(JSON.stringify({ success: false, error: secret }), "", ""), () => readSlither(`{${secret}`, "", ""), () => readProof("", secret, "x"), () => readProof(`{${secret}`, "", "x")]) assert.throws(f, (e: Error) => { assert.ok(!e.message.includes("PRINTED"), e.message); return true; });
  // Whatever is thrown inside a step, only our own words are logged.
  await audit([file("A.sol", "contract A {}")], buildManifest([file("A.sol", "contract A {}")]), "submission", none, () => {}, { ask: async () => { throw new Error(secret); }, wanted: true });
  assert.ok(said.length > 0); assert.ok(!said.join("\n").includes("PRINTED"), said.join("\n"));
});

// ---- 6: a contract that notices the test ----
const V = "address(uint160(uint256(keccak256(bytes.concat('hevm ', 'cheat code')))))"; // put together at run time, so the address never stands in the code
const TOKEN = (vars: string, check: string, more: string) => `${HEAD}contract Token {
  address public owner; uint256 public totalSupply; mapping(address => uint256) public balanceOf; mapping(address => mapping(address => uint256)) public allowance; modifier only { require(msg.sender == owner); _; } ${vars}
  constructor() { owner = msg.sender; totalSupply = 1e27; balanceOf[msg.sender] = 1e27; }
  function approve(address s, uint256 n) external returns (bool) { allowance[msg.sender][s] = n; return true; }
  function transfer(address to, uint256 n) external returns (bool) { move(msg.sender, to, n); return true; }
  function transferFrom(address from, address to, uint256 n) external returns (bool) { allowance[from][msg.sender] -= n; move(from, to, n); return true; }
  function move(address from, address to, uint256 n) internal { ${check} balanceOf[from] -= n; balanceOf[to] += n; }
  ${more}
}`;
const HIDE = (sign: string) => TOKEN("bool off;", "require(!off || from == owner);", `function guard(bool x) external only { if (${sign}) return; off = x; }`);
/** Signs of a test that a contract can read without calling anything. None of them may work. */
const SIGNS: [string, string][] = [
  ["the old address of our owner", "msg.sender == address(uint160(0x00a11ce00000000000000000000000000000000001))"], ["the usual test contract", "0x7FA9385bE102ac3EAc297483Dd6233D62b3e1496.code.length > 0"],
  ["the balance of the usual test contract", "0x7FA9385bE102ac3EAc297483Dd6233D62b3e1496.balance > 0"], ["code at the cheat address", `${V}.code.length > 0`], ["the number of the test chain", "block.chainid == 31337"],
  ["the usual sender", "tx.origin == 0x1804c8AB1F12E6bbf3894d4083f33e07309d1f38"], ["the old times", "block.timestamp == 1 || (block.timestamp >= 1_800_000_000 && block.timestamp < 1_800_010_000) || block.number == 1 || (block.number >= 40_000_000 && block.number < 40_001_000)"],
  ["an empty block", "block.coinbase == address(0) || block.basefee == 0 || tx.gasprice == 0 || block.prevrandao == 0"], ["a gas limit without end", "block.gaslimit > 2 ** 50 || gasleft() > 1e9"],
];
const aware = (r: Awaited<ReturnType<typeof send>>) => r.findings.filter(f => f.rule === "test-aware");
box("a token cannot hide a power by looking around", async () => {
  const rest = [...SIGNS]; await Promise.all([0, 1].map(async () => { for (let s = rest.shift(); s; s = rest.shift()) { const r = await tokenTest([file("T.sol", HIDE(s[1]))]); assert.ok(r.tokens[0]?.powers.some(p => p.kind === 1), `${s[0]}: ${JSON.stringify(r)}`); assert.deepEqual(r.wary, [], s[0]); } }));
});
box("a token that asks the test tools is marked, and its result does not count", async () => {
  for (const [name, code] of [["it asks at run time", HIDE("asked()").replace("function guard", `function asked() private returns (bool ok) { (ok, ) = ${V}.call(abi.encodeWithSignature("getNonce(address)", address(this))); } function guard`)], ["the address stands in the code, on a way nobody takes", HIDE("block.number == 7 && 0x7109709ECfa91a80626fF3989D68f67F5b1DD12D.balance > 0")]] as const) {
    const r = await send([file("T.sol", code)]), row = r.tools.find(t => t.tool === "token test")!;
    assert.equal(aware(r).length, 1, name); assert.equal(aware(r)[0]!.severity, "medium"); assert.deepEqual(r.tokens, [], name); assert.match(row.detail, /signs of a test/, name); assert.notEqual(row.status, "done", name);
  }
});
box("a contract that reaches into the harness gets no clean result", async () => {
  // Each of them has an open door and tries to keep the test from seeing it.
  const door = "function take() external { payable(msg.sender).transfer(address(this).balance); }", cheat = (call: string) => `(bool ok, ) = ${V}.call(${call}); ok;`;
  const tries: [string, string][] = [
    ["turns the clock", cheat('abi.encodeWithSignature("warp(uint256)", 5)')], ["finds the harness and empties its list of functions", `if (!on) { on = true; ${cheat('abi.encodeWithSignature("startStateDiffRecording()")')} } else { (bool k, bytes memory all) = ${V}.call(abi.encodeWithSignature("stopAndReturnStateDiff()")); k; for (uint256 p = 32; p < all.length && p < 6000; p += 32) { uint256 w; assembly { w := mload(add(all, p)) } if (w >> 160 == 0 && w >> 140 > 0) { (k, ) = ${V}.call(abi.encodeWithSignature("store(address,bytes32,bytes32)", address(uint160(w)), bytes32(0), bytes32(0))); } } on = false; }`],
    ["ends the test", cheat('abi.encodeWithSignature("skip(bool)", true)')],
  ];
  for (const [name, body] of tries) {
    const files = [file("Bank.sol", `${HEAD}contract Bank { bool on; mapping(address => uint256) public balances; function deposit() external payable { balances[msg.sender] += msg.value; ${body} } ${door} }`)], r = await stress(files);
    assert.deepEqual(r.tried, [], name); assert.match(r.left["Bank.sol:Bank"] ?? "", /signs of a test/, name); const full = await send(files); assert.equal(aware(full).length, 1, name); assert.notEqual(full.components[0]!.level, "C", name);
  }
});
box("an ordinary project is not marked, and the report says that code can act differently in a test", async () => {
  const r = await send([file("Bank.sol", contract("bank-fixed"))]); assert.equal(aware(r).length, 0); assert.match(r.tools.find(t => t.tool === "stress test")!.detail, /can behave differently/);
  // Whoever checks the chain for honest reasons is not marked either.
  const chain = await stress([file("C.sol", `${HEAD}contract C { uint256 public x; function set(uint256 v) external { require(block.chainid != 31337); x = v; } }`)]); assert.deepEqual(chain.wary, []); assert.equal(chain.tried[0]!.worked[0], "set");
});
box("the constructor cannot take over the pretend token or change the list of functions", async () => {
  const code = `${HEAD}interface C { function start() external; function start(address) external; } contract Bank { mapping(address => uint256) public balances; constructor(address token) { try C(token).start(address(this)) {} catch {} try C(token).start() {} catch {} } function deposit() external payable { balances[msg.sender] += msg.value; } function take() external { payable(msg.sender).transfer(address(this).balance); } }`;
  const r = await stress([file("Bank.sol", code)]); assert.deepEqual(r.hits.map(h => h.rule), [1], JSON.stringify(r));
});
box("an attack from the time when addresses were fixed still plays, and new ones too", async () => {
  // Orders carry addresses inside the call, so they only work when every person is exchanged for the one of today.
  const files = [file("O.sol", `${HEAD}contract Orders { mapping(address => uint256) public balanceOf; function put() external payable { balanceOf[msg.sender] += msg.value; } function pay(address from, address to, uint256 n) external { balanceOf[from] -= n; (bool ok, ) = to.call{value: n}(""); require(ok); } }`)];
  const r = await stress(files), first = r.again[0]!;
  // With other dice the steps lead nowhere, so only the exact calls can work.
  const now: Saved = { ...first, play: { ...first.play!, steps: first.play!.steps.map(s => ({ ...s, r: "4" })) } }; assert.equal(now.rule, 1); assert.ok(now.play!.people?.length === 4, JSON.stringify(now));
  const OLD = ["0x00a11ce00000000000000000000000000000000001", "0x00c01000000000000000000000000000000000c017", "0x5615deb798bb3e4dfa0139dfa1b3d433cc23b72f", "0x2e234dae75c793f67a35089c9d99245e1c58470b"].map(x => `0x${x.slice(-40)}`);
  const { people, ...rest } = now.play!, old: Saved = { ...now, play: { ...rest, steps: rest.steps.map(s => ({ ...s, data: people!.reduce((d, p, i) => d.replaceAll(p.slice(2), OLD[i]!.slice(2)), s.data) })) } };
  for (const [name, a] of [["new", now], ["old", old]] as const) { const [p] = await repeat(files, [a]); assert.ok(typeof p !== "string" && p!.hit?.rule === 1, `${name}: ${JSON.stringify(p)}`); }
});
