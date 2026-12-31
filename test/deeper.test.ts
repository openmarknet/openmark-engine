// The rules that every vault, token and lender has to keep, on contracts of our own. Every planted mistake has a repaired twin that differs in as little as possible.
// They need OPENMARK_BOX, or test/own-box.py for these contracts. Without it they are reported as skipped, never as passed.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { aim } from "../src/aim.ts";
import { buildManifest, type SourceFile } from "../src/manifest.ts";
import { audit } from "../src/pipeline.ts";
import { attempts, breaking, hasBox, readAttempts, readBroken, repeat, stress } from "../src/sandbox.ts";

const ready = hasBox && spawnSync(process.env.OPENMARK_BOX!, [], { input: '{"tool":"versions"}', timeout: 20_000, encoding: "utf8" }).stdout?.includes("0.11.4");
const box = (name: string, work: () => Promise<void>) => test(name, { skip: ready ? false : "the closed Linux machine is not running", timeout: 180_000 }, work);
const HEAD = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n", SEND = "function pay(address to, uint256 n) private { (bool ok, ) = to.call{value: n}(\"\"); require(ok, \"pay\"); }";
const file = (content: string): SourceFile[] => [{ path: "Target.sol", content: HEAD + content }];
const COIN = "interface IERC20 { function transfer(address, uint256) external returns (bool); function transferFrom(address, address, uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }\n";

/** name, the kinds of attack that may be named, the code with the mistake, the repaired code. */
export const TWINS: [string, number[], string, string][] = [
  ...([
    ["a reward pot is shared by whoever is there", 5, `contract Pot { mapping(address => uint256) public shares; uint256 public total; uint256 public pot;
      function reward() external payable { pot += msg.value; }
      function join() external payable { shares[msg.sender] += msg.value; total += msg.value; }
      function leave() external { uint256 s = shares[msg.sender]; require(s > 0); uint256 part = pot * s / total; shares[msg.sender] = 0; total -= s; pot -= part; pay(msg.sender, s + part); } ${SEND} }`,
     `contract Pot { mapping(address => uint256) public shares; mapping(address => uint256) private seen; uint256 public total; uint256 private perShare;
      function reward() external payable { require(total > 0); perShare += msg.value * 1e18 / total; }
      function join() external payable { settle(); shares[msg.sender] += msg.value; total += msg.value; }
      function settle() private { uint256 due = shares[msg.sender] * (perShare - seen[msg.sender]) / 1e18; seen[msg.sender] = perShare; if (due > 0) pay(msg.sender, due); }
      function leave() external { settle(); uint256 s = shares[msg.sender]; require(s > 0); shares[msg.sender] = 0; total -= s; pay(msg.sender, s); } ${SEND} }`],
    ["interest counts from the start of time", 1, `contract Interest { mapping(address => uint256) public savings; mapping(address => uint256) public since; receive() external payable {}
      function save() external payable { savings[msg.sender] += msg.value; }
      function take() external { uint256 s = savings[msg.sender]; uint256 more = s * (block.timestamp - since[msg.sender]) / 36500 days; savings[msg.sender] = 0; since[msg.sender] = block.timestamp; uint256 all = s + more; pay(msg.sender, all > address(this).balance ? s : all); } ${SEND} }`,
     `contract Interest { mapping(address => uint256) public savings; mapping(address => uint256) public since; receive() external payable {}
      function save() external payable { require(savings[msg.sender] == 0); savings[msg.sender] = msg.value; since[msg.sender] = block.timestamp; }
      function take() external { uint256 s = savings[msg.sender]; uint256 more = s * (block.timestamp - since[msg.sender]) / 36500 days; savings[msg.sender] = 0; uint256 all = s + more; pay(msg.sender, all > address(this).balance ? s : all); } ${SEND} }`],
    ["a transfer to oneself makes tokens", 6, `contract Points { uint256 public totalSupply; mapping(address => uint256) public balanceOf;
      function buy() external payable { balanceOf[msg.sender] += msg.value; totalSupply += msg.value; }
      function transfer(address to, uint256 n) external returns (bool) { uint256 a = balanceOf[msg.sender]; uint256 b = balanceOf[to]; require(a >= n); balanceOf[msg.sender] = a - n; balanceOf[to] = b + n; return true; } }`,
     `contract Points { uint256 public totalSupply; mapping(address => uint256) public balanceOf;
      function buy() external payable { balanceOf[msg.sender] += msg.value; totalSupply += msg.value; }
      function transfer(address to, uint256 n) external returns (bool) { balanceOf[msg.sender] -= n; balanceOf[to] += n; return true; } }`],
    ["a burn that forgets the balance", 6, `contract Points { uint256 public totalSupply; mapping(address => uint256) public balanceOf;
      function buy() external payable { balanceOf[msg.sender] += msg.value; totalSupply += msg.value; }
      function burn(uint256 n) external { require(balanceOf[msg.sender] >= n); totalSupply -= n; } }`,
     `contract Points { uint256 public totalSupply; mapping(address => uint256) public balanceOf;
      function buy() external payable { balanceOf[msg.sender] += msg.value; totalSupply += msg.value; }
      function burn(uint256 n) external { balanceOf[msg.sender] -= n; totalSupply -= n; } }`],
    ["anyone can write off the shares of a saver", 7, `contract Vault { mapping(address => uint256) public shares; uint256 public total; address immutable host = msg.sender;
      function put() external payable { uint256 s = total == 0 ? msg.value : msg.value * total / (address(this).balance - msg.value); require(s > 0); shares[msg.sender] += s; total += s; }
      function writeOff(address who, uint256 n) external { shares[who] -= n; }
      function take(uint256 s) external { shares[msg.sender] -= s; uint256 n = s * address(this).balance / total; total -= s; pay(msg.sender, n); } ${SEND} }`,
     `contract Vault { mapping(address => uint256) public shares; uint256 public total; address immutable host = msg.sender;
      function put() external payable { require(msg.value >= 1e15); uint256 s = msg.value * (total + 1e6) / (address(this).balance - msg.value + 1); shares[msg.sender] += s; total += s; }
      function writeOff(address who, uint256 n) external { require(who == msg.sender); shares[who] -= n; }
      function take(uint256 s) external { shares[msg.sender] -= s; uint256 n = s * (address(this).balance + 1) / (total + 1e6); total -= s; pay(msg.sender, n); } ${SEND} }`],
    ["anyone can close the way out", 7, `${COIN}contract Locker { IERC20 immutable token; mapping(address => uint256) public locked; bool public closed; address immutable host = msg.sender; constructor(IERC20 t) { token = t; }
      function lock(uint256 n) external { locked[msg.sender] += n; require(token.transferFrom(msg.sender, address(this), n)); }
      function close(bool x) external { closed = x; }
      function unlock(uint256 n) external { require(!closed, "closed"); locked[msg.sender] -= n; require(token.transfer(msg.sender, n)); } }`,
     `${COIN}contract Locker { IERC20 immutable token; mapping(address => uint256) public locked; bool public closed; address immutable host = msg.sender; constructor(IERC20 t) { token = t; }
      function lock(uint256 n) external { locked[msg.sender] += n; require(token.transferFrom(msg.sender, address(this), n)); }
      function close(bool x) external { require(msg.sender == host); closed = x; }
      function unlock(uint256 n) external { require(!closed, "closed"); locked[msg.sender] -= n; require(token.transfer(msg.sender, n)); } }`],
    ["a loan paid back as a deposit", 1, `interface IBorrower { function onMoney(uint256 fee) external payable; }
      contract Bank { mapping(address => uint256) public balanceOf; function put() external payable { balanceOf[msg.sender] += msg.value; }
      function take(uint256 n) external { balanceOf[msg.sender] -= n; pay(msg.sender, n); }
      function loan(uint256 n) external { uint256 had = address(this).balance; IBorrower(msg.sender).onMoney{value: n}(n / 1000 + 1); require(address(this).balance >= had + n / 1000 + 1); } ${SEND} }`,
     `interface IBorrower { function onMoney(uint256 fee) external payable; }
      contract Bank { mapping(address => uint256) public balanceOf; bool busy; function put() external payable { require(!busy); balanceOf[msg.sender] += msg.value; }
      function take(uint256 n) external { require(!busy); balanceOf[msg.sender] -= n; pay(msg.sender, n); }
      function loan(uint256 n) external { require(!busy); busy = true; uint256 had = address(this).balance; IBorrower(msg.sender).onMoney{value: n}(n / 1000 + 1); require(address(this).balance >= had + n / 1000 + 1); busy = false; } ${SEND} }`],
  ] as [string, number, string, string][]).map(([name, rule, bad, good]): [string, number[], string, string] => [name, [rule], bad, good]),
];
/** Sound contracts of the kinds that could look wrong to the new rules: money that moves with time, other people's trades, loans and phases. */
const SOUND: [string, string][] = [
  ["a pool where strangers trade", `${COIN}contract Swap { IERC20 immutable token; mapping(address => uint256) public balanceOf; uint256 public totalSupply; uint256 public x; uint256 public y; constructor(IERC20 t) { token = t; }
    function add(uint256 most) external payable { uint256 s; uint256 n; if (totalSupply == 0) { require(msg.value >= 1e15); n = msg.value; s = msg.value; balanceOf[address(0xdead)] = 1000; totalSupply = 1000; s -= 1000; } else { n = msg.value * y / x + 1; s = msg.value * totalSupply / x; } require(n <= most && s > 0); x += msg.value; y += n; balanceOf[msg.sender] += s; totalSupply += s; require(token.transferFrom(msg.sender, address(this), n)); }
    function remove(uint256 s) external { balanceOf[msg.sender] -= s; uint256 a = s * x / totalSupply; uint256 b = s * y / totalSupply; totalSupply -= s; x -= a; y -= b; require(token.transfer(msg.sender, b)); (bool ok, ) = msg.sender.call{value: a}(""); require(ok); }
    function buy() external payable { uint256 n = y * msg.value * 997 / (x * 1000 + msg.value * 997); require(n > 0); x += msg.value; y -= n; require(token.transfer(msg.sender, n)); }
    function sell(uint256 n) external { uint256 out = x * n * 997 / (y * 1000 + n * 997); require(out > 0); y += n; x -= out; require(token.transferFrom(msg.sender, address(this), n)); (bool ok, ) = msg.sender.call{value: out}(""); require(ok); } }`],
  ["staking with rewards over time", `contract Stake { mapping(address => uint256) public balanceOf; mapping(address => uint256) paid; mapping(address => uint256) public due; uint256 public totalSupply; uint256 per; uint256 last; uint256 rate; uint256 end; address immutable host = msg.sender;
    function now_() private view returns (uint256) { return block.timestamp < end ? block.timestamp : end; }
    function settle(address who) private { if (totalSupply > 0) per += (now_() - last) * rate * 1e18 / totalSupply; last = now_(); due[who] += balanceOf[who] * (per - paid[who]) / 1e18; paid[who] = per; }
    function notify() external payable { require(msg.sender == host && block.timestamp >= end && msg.value > 0); settle(address(0)); rate = msg.value / 30 days; last = block.timestamp; end = block.timestamp + 30 days; }
    function stake() external payable { settle(msg.sender); balanceOf[msg.sender] += msg.value; totalSupply += msg.value; }
    function leave(uint256 n) external { settle(msg.sender); balanceOf[msg.sender] -= n; totalSupply -= n; uint256 all = n + due[msg.sender]; due[msg.sender] = 0; pay(msg.sender, all); } ${SEND} }`],
  ["savings that are locked for a week", `contract Lock { mapping(address => uint256) public saved; mapping(address => uint256) public until; function put() external payable { saved[msg.sender] += msg.value; until[msg.sender] = block.timestamp + 7 days; }
    function take() external { require(block.timestamp >= until[msg.sender]); uint256 n = saved[msg.sender]; saved[msg.sender] = 0; pay(msg.sender, n); } ${SEND} }`],
  ["loans against a pledge", `${COIN}contract Loans { IERC20 immutable token; mapping(address => uint256) public balanceOf; mapping(address => uint256) public pledged; mapping(address => uint256) public debt; constructor(IERC20 t) { token = t; }
    function put(uint256 n) external { balanceOf[msg.sender] += n; require(token.transferFrom(msg.sender, address(this), n)); } function take(uint256 n) external { balanceOf[msg.sender] -= n; require(token.transfer(msg.sender, n)); }
    function pledge() external payable { pledged[msg.sender] += msg.value; } function borrow(uint256 n) external { debt[msg.sender] += n; require(debt[msg.sender] * 2 <= pledged[msg.sender]); require(token.transfer(msg.sender, n)); }
    function repay(uint256 n) external { debt[msg.sender] -= n; require(token.transferFrom(msg.sender, address(this), n)); } function free(uint256 n) external { pledged[msg.sender] -= n; require(debt[msg.sender] * 2 <= pledged[msg.sender]); pay(msg.sender, n); } ${SEND} }`],
];
const pairs = async <T>(list: T[], work: (x: T) => Promise<void>) => { const rest = [...list]; await Promise.all([0, 1, 2].map(async () => { for (let x = rest.shift(); x; x = rest.shift()) await work(x); })); };
const kinds = async (code: string) => { const r = await stress(file(code)); assert.deepEqual(r.left, {}, JSON.stringify(r.left)); assert.deepEqual(r.tried[0]!.quiet, [], "every function was used"); return r; };
box("every broken rule of money, shares and totals is found", async () => { await pairs(TWINS, async ([name, want, bad]) => { const r = await kinds(bad); assert.deepEqual(r.hits.map(h => h.rule), want, `${name}: ${JSON.stringify(r.hits)}`); }); });
box("the repaired twins stay quiet", async () => { await pairs(TWINS, async ([name, , , good]) => { const r = await stress(file(good)); assert.deepEqual(r.left, {}); assert.deepEqual(r.hits, [], `${name}: ${JSON.stringify(r.hits)}`); }); });
box("trades, rewards, waiting times and loans of others are no mistake", async () => { await pairs(SOUND, async ([name, code]) => { const r = await stress(file(code)); assert.deepEqual(r.left, {}); assert.deepEqual(r.hits, [], `${name}: ${JSON.stringify(r.hits)}`); }); });
box("the new kinds of attack are saved and replayed as well", async () => {
  await pairs(TWINS, async ([name, , bad, good]) => { const { again } = await stress(file(bad)); assert.ok(again[0]?.play, name); const [now] = await repeat(file(bad), again.slice(0, 1)), [then] = await repeat(file(good), again.slice(0, 1)); assert.ok(typeof now !== "string" && now!.hit, `${name}: ${JSON.stringify(now)}`); assert.ok(typeof then !== "string" && !then!.hit, `${name}: ${JSON.stringify(then)}`); });
});

// Several attacks on one lead. The hole needs three calls in the right order, hidden among forty functions that do nothing.
const DECOYS = Array.from({ length: 40 }, (_, i) => `mapping(address => uint256) n${i}; function note${i}(uint256 x) external { n${i}[msg.sender] = x; }`).join("\n");
const hidden = (fixed: boolean) => `contract Vaulted { mapping(address => uint256) public balanceOf; mapping(address => uint256) stage;
${DECOYS}
function put() external payable { balanceOf[msg.sender] += msg.value; }
function ask() external { stage[msg.sender] = 1; }
function confirm() external { require(stage[msg.sender] == 1); stage[msg.sender] = 2; }
function finish() external { require(stage[msg.sender] == 2); uint256 n = balanceOf[msg.sender]; ${fixed ? "balanceOf[msg.sender] = 0; " : ""}
pay(msg.sender, n); ${fixed ? "" : "balanceOf[msg.sender] = 0; "}stage[msg.sender] = 0; } ${SEND} }`;
const lineOf = (f: SourceFile[], part: string) => f[0]!.content.split("\n").findIndex(l => l.includes(part)) + 1;
test("an attack aims at the functions that reach the line and at those that share its stored values", () => {
  const f = file(hidden(false)), ready = [{ path: "Target.sol", name: "Vaulted" }], [a] = aim(f, [{ path: "Target.sol", line: lineOf(f, "pay(msg.sender, n)") }], ready);
  assert.deepEqual(a, [{ path: "Target.sol", contract: "Vaulted", fns: ["finish"], mates: ["put", "ask", "confirm"] }]);
  const inner = aim(f, [{ path: "Target.sol", line: lineOf(f, "function pay(") }, { path: "Target.sol", line: 1 }, { path: "Other.sol", line: 1 }, { path: "Target.sol", line: 9999 }], ready); assert.deepEqual(inner[0]![0]!.fns, ["finish"]); assert.deepEqual(inner.slice(1), [[], [], []]);
  // A hole in a base contract is attacked in the contracts that inherit it, and one in a library where it is used.
  const base = [{ path: "B.sol", content: "abstract contract Base { uint256 x; function _in() internal {\n x = 1; } }\nlibrary L { function go() internal {\n } }" }, { path: "A.sol", content: "contract A is Base { function a() external { _in(); } function b() external { L.go(); } function c() public view { _in(); } }\ncontract Z { function z() external {} }" }], two = [{ path: "A.sol", name: "A" }, { path: "A.sol", name: "Z" }];
  assert.deepEqual(aim(base, [{ path: "B.sol", line: 2 }, { path: "B.sol", line: 4 }], two).map(x => x.map(y => [y.contract, y.fns])), [[["A", ["a"]]], [["A", ["b"]]]]);
  const start = Date.now(); aim([{ path: "Target.sol", content: "contract A {" + "function f(".repeat(100_000) }], [{ path: "Target.sol", line: 1 }], ready); assert.ok(Date.now() - start < 2000, `${Date.now() - start} ms`);
});
box("a hole that needs the right order is found by the attacks on its lead, and the repaired code stays quiet", async () => {
  for (const fixed of [false, true]) {
    const f = file(hidden(fixed)), leads = [{ path: "Target.sol", line: lineOf(f, "pay(msg.sender, n)") }], r = await attempts(f, aim(f, leads, [{ path: "Target.sol", name: "Vaulted" }]));
    assert.deepEqual(r.left, {}); assert.deepEqual(r.leads, [{ tried: 5, worked: !fixed }], JSON.stringify(r.hits));
    if (fixed) { assert.deepEqual(r.hits, []); continue; }
    assert.ok(r.hits.every(h => h.rule === 1 && h.line === lineOf(f, "function finish"))); const [p] = await repeat(f, r.again.slice(0, 1)); assert.ok(typeof p !== "string" && p!.hit); const [q] = await repeat(file(hidden(true)), r.again.slice(0, 1)); assert.ok(typeof q !== "string" && !q!.hit);
  }
});
box("no attack works on the repaired twins, whatever line is suspected", async () => {
  await pairs([...TWINS.map(t => [t[0], t[3]] as [string, string]), ...SOUND], async ([name, code]) => { const f = file(code), contract = /\bcontract (\w+)/.exec(code)![1]!, leads = f[0]!.content.split("\n").flatMap((l, i) => /\bfunction \w+\(.*(external|public)/.test(l) ? [{ path: "Target.sol", line: i + 1 }] : []).slice(0, 6);
    const r = await attempts(f, aim(f, leads, [{ path: "Target.sol", name: contract }])); assert.deepEqual(r.left, {}, name); assert.ok(r.leads.every(l => !l.worked), name); assert.deepEqual(r.hits, [], `${name}: ${JSON.stringify(r.hits)}`); });
});
test("an answer about attacks that was tampered with is refused", () => {
  const f = file(hidden(false)), sent = new Map(f.map(x => [x.path, x.content])), aims = [[{ path: "Target.sol", contract: "Vaulted", fns: ["finish"], mates: [] }]];
  const good = { tried: [{ lead: 0, aim: 0, path: "Target.sol", name: "Vaulted", tries: 100, fns: ["finish"], aims: [0], calls: { finish: 1 }, skipped: [], table: [["0x12345678", false, "", 0]], asks: [], totals: [], found: [] }], left: {} };
  assert.deepEqual(readAttempts(JSON.stringify(good), sent, aims).leads, [{ tried: 1, worked: false }]);
  for (const bad of [{ ...good, tried: [{ ...good.tried[0], lead: 3 }] }, { ...good, tried: [{ ...good.tried[0], name: "<b>" }] }, { ...good, tried: [{ ...good.tried[0], name: "Other" }] }, { ...good, tried: [{ ...good.tried[0], found: ["9;1;1;x"] }] }, { ...good, left: { 0: "because" } }, { tried: "none", left: {} }, null]) assert.throws(() => readAttempts(JSON.stringify(bad), sent, aims), /no sense/);
});

// The project's own tests on a broken copy of the code. Good tests and weak tests stand next to the same contract.
const TILL = `${HEAD}contract Till { address public owner = msg.sender; mapping(address => uint256) public saved; uint256 public total;
  modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
  function put() external payable { require(msg.value > 0, "nothing"); saved[msg.sender] += msg.value; total += msg.value; }
  function take(uint256 n) external { require(saved[msg.sender] >= n, "too much"); saved[msg.sender] -= n; total -= n; (bool ok, ) = msg.sender.call{value: n}(""); require(ok, "pay"); }
  function name(address to) external onlyOwner { owner = to; }
}`;
const TESTED = (good: boolean) => `${HEAD}import { Till } from "../src/Till.sol";
contract Stranger { function name(Till t) external returns (bool ok) { (ok, ) = address(t).call(abi.encodeCall(Till.name, (address(this)))); } }
contract TillTest { Till t; receive() external payable {} function setUp() public { t = new Till(); }
  function test_start() public view { require(t.owner() == address(this)); }
${good ? `  function test_put() public payable { t.put{value: 5}(); require(t.saved(address(this)) == 5 && t.total() == 5); t.take(2); require(t.saved(address(this)) == 3 && t.total() == 3); t.take(3); require(t.total() == 0); }
  function test_zero() public { (bool ok, ) = address(t).call(abi.encodeCall(Till.put, ())); require(!ok); }
  function test_too_much() public { t.put{value: 5}(); (bool ok, bytes memory why) = address(t).call(abi.encodeCall(Till.take, (6))); require(!ok && keccak256(why) == keccak256(abi.encodeWithSignature("Error(string)", "too much"))); }
  function test_owner() public { require(!new Stranger().name(t)); t.name(address(1)); require(t.owner() == address(1)); }` : ""}
}`;
const till = (good: boolean): SourceFile[] => [{ path: "src/Till.sol", content: TILL }, { path: "test/Till.t.sol", content: TESTED(good) }];
box("good tests notice deliberate mistakes and weak tests do not", async () => {
  const good = await breaking(till(true)), weak = await breaking(till(false)); assert.equal(good.why, null); assert.ok(good.done.length >= 6, JSON.stringify(good)); assert.ok(good.done.every(d => d.path === "src/Till.sol" && d.line > 2));
  const missed = good.done.filter(d => !d.noticed); assert.ok(missed.length <= 1, JSON.stringify(missed)); assert.ok(weak.done.length >= 6); assert.ok(weak.done.every(d => !d.noticed), JSON.stringify(weak.done)); assert.deepEqual(new Set(good.done.map(d => d.fn)), new Set(["put", "take", "name"]));
});
box("tests that already fail, or no tests at all, are not tried on broken code", async () => {
  const failing = till(true); failing[1]!.content = failing[1]!.content.replace("== address(this)); }", "== address(7)); }"); assert.equal((await breaking(failing)).why, "the tests of the project do not all pass"); assert.equal((await breaking(till(true).slice(0, 1))).why, "the project came without tests");
});
test("an answer about deliberate mistakes that was tampered with is refused", () => {
  const sent = new Map([["src/Till.sol", TILL]]), one = { path: "src/Till.sol", at: TILL.indexOf("saved[msg.sender] +="), kind: "sum", noticed: true }, good = { done: [one], places: 9, why: null };
  assert.deepEqual(readBroken(JSON.stringify(good), sent).done, [{ path: "src/Till.sol", line: 5, fn: "put", kind: "sum", noticed: true }]);
  for (const bad of [null, { ...good, done: [{ ...one, path: "x" }] }, { ...good, done: [{ ...one, kind: "toString" }] }, { ...good, done: [{ ...one, at: -1 }] }, { ...good, done: [{ ...one, noticed: "yes" }] }, { ...good, done: [] }, { ...good, why: "<b>" }, { ...good, places: "9" }]) assert.throws(() => readBroken(JSON.stringify(bad), sent), /no sense/);
});
box("the audit tells what the attacks and the deliberate mistakes showed, and an attack that proves a lead stands with it", async () => {
  const none = { get: async () => undefined, put: async () => {} }, run = (f: SourceFile[]) => audit(f, buildManifest(f), "submission", none), tool = (r: Awaited<ReturnType<typeof run>>, n: string) => r.tools.find(t => t.tool === n)!;
  const r = await run([{ path: "src/Vaulted.sol", content: HEAD + hidden(false) }]), attacks = tool(r, "attack attempts"), hit = r.findings.filter(f => f.proof?.result === "exploit works");
  assert.match(attacks.detail, /^\d+ serious leads? attacked, \d+ attacks tried, [1-9]\d* worked/); assert.equal(hit.length, 1, JSON.stringify(hit)); assert.equal(hit[0]!.basis, "tool_only"); assert.ok(r.attacks.length); assert.match(tool(r, "deliberate mistakes").detail, /^Not run\. The project came without/);
  // The lead and the attack are one bug, so they are one finding. It has the proof now, and is still not called confirmed.
  assert.match(hit[0]!.rule, /^reentrancy-/); assert.equal(hit[0]!.state, "candidate"); assert.ok(!r.findings.some(f => f.rule === "stranger-profit"));
  const t = await run(till(false)), row = tool(t, "deliberate mistakes"); assert.match(row.detail, /^0 of \d+ deliberate mistakes were noticed by the project's own tests\. Not noticed: Till\.sol line \d+ \(/); assert.ok(!t.findings.some(f => /deliberate|noticed/.test(f.title)));
});

const ASM: SourceFile[] = [{ path: "src/V.eas", content: "push 1\nstop\n" }, { path: "test/V.t.sol", content: 'pragma solidity ^0.8.24;\ncontract VTest { address o; function pay(address payable a) public { require(tx.origin == o); a.transfer(address(this).balance); } function testFile() public pure { require(false); } }\n' }];
box("a project in assembly is not judged by its tests, and tests sent alone still are", async () => {
  const none = { get: async () => undefined, put: async () => {} }, r = await audit(ASM, buildManifest(ASM), "submission", none);
  assert.deepEqual(r.findings, []); for (const t of r.tools.filter(t => !["text checks", "exploit proof"].includes(t.tool))) assert.deepEqual([t.tool, t.status, t.detail], [t.tool, "skipped", t.tool === "AI review" ? t.detail : "Not run. There is no Solidity code in this project apart from tests."]);
  assert.ok(r.components.every(c => !c.assessed && c.level === null)); assert.ok(r.components.some(c => c.withheld === "it holds only tests, and those are not judged"));
  const alone = await audit([ASM[1]!], buildManifest([ASM[1]!]), "submission", none); assert.ok(alone.findings.some(f => f.rule === "tx-origin"), "without other code the tests are the project");
});
