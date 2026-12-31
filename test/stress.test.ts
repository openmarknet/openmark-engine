// The stress test on contracts we wrote for it: it has to find every planted way in and stay quiet on the sound ones.
// Needs OPENMARK_BOX and the running closed Linux machine. Without it these tests are reported as skipped, never as passed.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { buildManifest, type SourceFile } from "../src/manifest.ts";
import { joinProven, audit } from "../src/pipeline.ts";
import { contract } from "./ours.ts";
import { amount, functionLine, hasBox, readStress, stress } from "../src/sandbox.ts";

const ready = hasBox && spawnSync(process.env.OPENMARK_BOX!, [], { input: '{"tool":"versions"}', timeout: 20_000, encoding: "utf8" }).stdout?.includes("0.11.4");
const box = (name: string, work: () => Promise<void>) => test(name, { skip: ready ? false : "the closed Linux machine is not running", timeout: 180_000 }, work);
const file = (path: string, content: string): SourceFile => ({ path, content }), HEAD = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n";
const ours = (name: string) => file("Target.sol", contract(name));
const found = async (files: SourceFile[]) => { const r = await stress(files); assert.deepEqual(r.left, {}, JSON.stringify(r.left)); return r.hits.map(h => h.rule); };
const TOKEN = (more: string) => `${HEAD}contract Token { string public name; address public owner; uint256 public totalSupply; mapping(address => uint256) public balanceOf; mapping(address => mapping(address => uint256)) public allowance;
constructor(string memory n, uint256 supply) { name = n; owner = msg.sender; _mint(msg.sender, supply); } function _mint(address to, uint256 n) internal { totalSupply += n; balanceOf[to] += n; }
function transfer(address to, uint256 n) external returns (bool) { balanceOf[msg.sender] -= n; balanceOf[to] += n; return true; } function approve(address s, uint256 n) external returns (bool) { allowance[msg.sender][s] = n; return true; }
function transferFrom(address f, address to, uint256 n) external returns (bool) { allowance[f][msg.sender] -= n; balanceOf[f] -= n; balanceOf[to] += n; return true; }
${more} }`;
const IERC = "interface IERC20 { function transfer(address,uint256) external returns (bool); function transferFrom(address,address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }\n";
const STAKE = (withdraw: string) => `${HEAD}${IERC}contract Stake { IERC20 public immutable token; mapping(address => uint256) public staked; constructor(IERC20 t) { token = t; } function stake(uint256 n) external { require(n > 0); staked[msg.sender] += n; require(token.transferFrom(msg.sender, address(this), n)); } ${withdraw} }`;

const BAD: [string, number[], SourceFile[]][] = [
  ["reentrancy", [1], [ours("bank")]], ["an open withdrawal", [1], [ours("treasury")]], ["the first deposit, without a way out", [4], [ours("vault")]], ["the first deposit with a token", [1], [ours("savingspool")]], ["the first deposit in a pot", [1], [ours("pot")]], ["the first deposit in a fund", [1], [ours("fund")]],
  ["a token anyone can create", [3], [file("Token.sol", TOKEN("function mint(address to, uint256 n) external { _mint(to, n); }"))]],
  ["reentrancy when nobody can ask for a balance", [1], [file("Hidden.sol", ours("bank").content.replace(/uint256\) public balances/, "uint256) balances"))]],
  ["an owner anyone can replace", [2], [file("Token.sol", TOKEN("function setOwner(address o) external { owner = o; }"))]],
  ["a transfer without permission", [3], [file("T.sol", TOKEN("function pull(address f, uint256 n) external { balanceOf[f] -= n; balanceOf[msg.sender] += n; }"))]],
  ["a withdrawal that is never written down", [1], [file("S.sol", STAKE("function unstake(uint256 n) external { require(staked[msg.sender] >= n); require(token.transfer(msg.sender, n)); }"))]],
  ["a withdrawal from the account of somebody else", [1], [file("S.sol", STAKE("function unstakeFor(address who, uint256 n) external { staked[who] -= n; require(token.transfer(msg.sender, n)); }"))]],
  ["a start function that anyone can call", [2], [file("I.sol", `${HEAD}contract Box { address public owner; uint256 public v; function initialize(address o) external { require(owner == address(0)); owner = o; } function set(uint256 x) external { require(msg.sender == owner); v = x; } }`)]],
  ["one claim paid for every entry of a list", [1], [file("L.sol", `${HEAD}contract Shares { mapping(address => uint256) public balanceOf; function put() external payable { balanceOf[msg.sender] += msg.value; } function takeAll(uint256[] calldata parts) external { uint256 have = balanceOf[msg.sender]; uint256 sum; for (uint256 i; i < parts.length; i++) { require(parts[i] <= have); sum += parts[i]; } balanceOf[msg.sender] = 0; (bool ok, ) = msg.sender.call{value: sum}(""); require(ok); } }`)]],
  ["a transfer to many that counts only the first amount", [3], [file("Token.sol", TOKEN("function many(address[] calldata to, uint256[] calldata n) external { require(to.length == n.length && to.length > 0); balanceOf[msg.sender] -= n[0]; for (uint256 i; i < to.length; i++) balanceOf[to[i]] += n[i]; }"))]],
  ["an order as a struct with an owner nobody checks", [1], [file("O.sol", `${HEAD}contract Orders { struct Pay { address to; uint256 amount; } struct Order { address from; Pay pay; bytes note; } mapping(address => uint256) public balanceOf; function put() external payable { balanceOf[msg.sender] += msg.value; } function run(Order calldata o) external { balanceOf[o.from] -= o.pay.amount; (bool ok, ) = o.pay.to.call{value: o.pay.amount}(""); require(ok); } }`)]],
];
const GOOD: [string, SourceFile[]][] = [
  ...["bank", "treasury", "vault", "savingspool", "pot", "fund"].map(n => [`our repaired ${n}`, [ours(`${n}-fixed`)]] as [string, SourceFile[]]),
  ["an ordinary token", [file("Token.sol", TOKEN("function mint(address to, uint256 n) external { require(msg.sender == owner); _mint(to, n); } function setOwner(address o) external { require(msg.sender == owner); owner = o; }"))]],
  ["staking", [file("S.sol", STAKE("function unstake(uint256 n) external { staked[msg.sender] -= n; require(token.transfer(msg.sender, n)); }"))]],
  ["wrapped ether", [file("W.sol", `${HEAD}contract W { uint256 public totalSupply; mapping(address => uint256) public balanceOf; receive() external payable { deposit(); } function deposit() public payable { balanceOf[msg.sender] += msg.value; totalSupply += msg.value; } function withdraw(uint256 n) external { balanceOf[msg.sender] -= n; totalSupply -= n; (bool ok, ) = msg.sender.call{value: n}(""); require(ok); } function transfer(address to, uint256 n) external returns (bool) { balanceOf[msg.sender] -= n; balanceOf[to] += n; return true; } }`)]],
  ["a crowdfunding with refunds", [file("C.sol", `${HEAD}contract Fundraiser { address public immutable owner = msg.sender; uint256 public goal; mapping(address => uint256) public given; constructor(uint256 g) { goal = g * 1000; } function give() external payable { given[msg.sender] += msg.value; } function refund() external { uint256 n = given[msg.sender]; given[msg.sender] = 0; (bool ok, ) = msg.sender.call{value: n}(""); require(ok); } function finish() external { require(msg.sender == owner && address(this).balance >= goal); payable(owner).transfer(address(this).balance); } }`)]],
  ["lists that are added up correctly", [file("L.sol", `${HEAD}contract Shares { mapping(address => uint256) public balanceOf; function put() external payable { balanceOf[msg.sender] += msg.value; } function takeAll(uint256[] calldata parts) external { uint256 sum; for (uint256 i; i < parts.length; i++) sum += parts[i]; balanceOf[msg.sender] -= sum; (bool ok, ) = msg.sender.call{value: sum}(""); require(ok); } }`)]],
  ["a transfer to many that counts every amount", [file("Token.sol", TOKEN("function many(address[] calldata to, uint256[] calldata n) external { require(to.length == n.length); for (uint256 i; i < to.length; i++) { balanceOf[msg.sender] -= n[i]; balanceOf[to[i]] += n[i]; } }"))]],
  ["an order as a struct that only its owner can send", [file("O.sol", `${HEAD}contract Orders { struct Pay { address to; uint256 amount; } struct Order { address from; Pay pay; bytes note; } mapping(address => uint256) public balanceOf; function put() external payable { balanceOf[msg.sender] += msg.value; } function run(Order calldata o) external { require(o.from == msg.sender); balanceOf[o.from] -= o.pay.amount; (bool ok, ) = o.pay.to.call{value: o.pay.amount}(""); require(ok); } }`)]],
];
/** Two at a time, as many as the box runs side by side. */
const pairs = async <T>(list: T[], work: (x: T) => Promise<void>) => { const rest = [...list]; await Promise.all([0, 1].map(async () => { for (let x = rest.shift(); x; x = rest.shift()) await work(x); })); };
box("every planted way in is found, with the steps that lead there", async () => { await pairs(BAD, async ([name, want, files]) => assert.deepEqual(await found(files), want, name)); });
box("sound contracts are left alone", async () => { await pairs(GOOD, async ([name, files]) => assert.deepEqual(await found(files), [], name)); });

const TEST = (more: string) => `${HEAD}import "../src/A.sol";\ncontract ATest { A a; function setUp() public { a = new A(); } function test_set() public { a.set(3); require(a.x() == 3); } ${more} }`, A = `${HEAD}contract A { uint256 public x; function set(uint256 v) external { x = v; } }\n`;
const send = (files: SourceFile[], cache = { get: async (_k: string) => undefined as unknown, put: async (_k: string, _v: unknown) => {} }) => audit(files, buildManifest(files), "submission", cache), row = (r: Awaited<ReturnType<typeof send>>, t: string) => r.tools.find(x => x.tool === t)!;
box("a project with passing tests reaches level C, but still gets no score", async () => {
  const r = await send([file("src/A.sol", A), file("test/A.t.sol", TEST(""))]);
  assert.equal(row(r, "own tests").detail, "1 passed, 0 failed", JSON.stringify(r.tools)); assert.equal(row(r, "stress test").status, "done"); assert.equal(r.components[0]!.level, "C"); assert.match(r.components[0]!.withheld!, /no score yet/);
});
box("failing tests are named and keep the project at level D", async () => { const r = await send([file("src/A.sol", A), file("test/A.t.sol", TEST('function test_wrong() public pure { require(false, "<b>x</b>"); }'))]); assert.equal(row(r, "own tests").detail, "1 passed, 1 failed: test_wrong", JSON.stringify(r.tools)); assert.equal(r.components[0]!.level, "D"); });
box("tests cannot bring settings that let them read files or start programs", async () => {
  const cheat = "interface V { function ffi(string[] calldata) external returns (bytes memory); function readFile(string calldata) external returns (string memory); } V constant v = V(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);";
  const r = await send([file("src/A.sol", A), file("foundry.toml", "[profile.default]\nffi = true\nfs_permissions = [{access='read', path='.'}]"), file("test/E.t.sol", `${HEAD}${cheat}\ncontract E { function test_ffi() public { string[] memory c = new string[](1); c[0] = "id"; v.ffi(c); } function test_read() public { v.readFile("foundry.toml"); } }`)]);
  assert.match(row(r, "own tests").detail, /^0 passed, 2 failed/, JSON.stringify(r.tools));
});
box("a project whose tests never end is stopped, and the rest is still checked", async () => {
  const start = Date.now(), r = await send([file("src/A.sol", A), file("test/A.t.sol", TEST("function test_loop() public { while (true) a.set(1); }"))]); assert.ok(Date.now() - start < 75_000);
  assert.notEqual(r.components[0]!.level, "C"); assert.equal(row(r, "stress test").status, "done", JSON.stringify(r.tools));
});
box("a contract that cannot be tried is named with the reason", async () => {
  const r = await send([file("A.sol", `${HEAD}library L { function f(uint256[] storage a) external { a.push(1); } } contract N { uint256[] a; function g() external { L.f(a); } } contract P { constructor(function() external) {} function s() external {} } contract R { constructor() { revert(); } function s() external {} } abstract contract Q { function z() external virtual; }`)]);
  const d = row(r, "stress test"); assert.equal(d.status, "skipped", JSON.stringify(d)); for (const w of [/N \(needs a library/, /P \(needs start values/, /R \(did not accept/]) assert.match(d.detail, w); assert.doesNotMatch(d.detail, /Q/); assert.equal(r.components[0]!.level, "D");
});
box("the finding points at the function and tells the steps, and a second run uses the saved answer", async () => {
  const kept = new Map<string, unknown>(), cache = { get: async (k: string) => kept.get(k), put: async (k: string, v: unknown) => { kept.set(k, v); } }, files = [file("Bank.sol", ours("bank").content)];
  const r = await send(files, cache), f = r.findings.find(x => x.rule === "reentrancy-eth")!, again = await send(files, cache);
  assert.ok(!r.findings.some(x => x.rule === "stranger-profit"), "the same bug stands there twice"); assert.equal(f.line, 14); assert.equal(f.severity, "high"); assert.equal(f.basis, "tool_only"); assert.equal(f.state, "candidate"); assert.deepEqual(f.proof!.steps, ["A saver calls deposit() and pays 1 ETH.", "The attacker calls deposit() and pays 1 ETH.", "The attacker calls withdraw(), then calls again while the contract is still paying.", "The attacker now has 1 ETH more than at the start."]);
  assert.deepEqual(again.findings, r.findings);
});

test("amounts and places", () => {
  assert.deepEqual([amount("0"), amount("1"), amount("1500000000000000000"), amount("199999999999999999"), amount("10000000000000000000", "tokens")], ["0 ETH", "1 wei", "1.5 ETH", "0.2 ETH", "10 tokens"]);
  const text = "contract A { function f() public {} }\n// contract B function f(\ncontract B {\n  uint256 public f;\n  function g(uint a) external {}\n}"; assert.equal(functionLine(text, "A", "f"), 1); assert.equal(functionLine(text, "B", "f"), 4); assert.equal(functionLine(text, "B", "g"), 5); assert.equal(functionLine(text, "B", "none"), 3);
});
test("an answer that was tampered with is refused", () => {
  const sent = new Map([["A.sol", "contract A { function f(uint a) external {} }"]]), one = { path: "A.sol", name: "A", tries: 10, deposits: 0, calls: { f: 2 }, skipped: [], fns: ["f"], found: ["1;5;0;0:1:0:0,7"] }, good = { own: null, tried: [one], left: {} };
  assert.deepEqual(readStress(JSON.stringify(good), sent).hits[0]!.steps[0], "The attacker calls f(7).");
  for (const change of [{ path: "B.sol" }, { name: "<b>" }, { tries: -1 }, { fns: ["f()"] }, { calls: { "a b": 1 } }, { found: ["9;5;0;0:1:0:0"] }, { found: ["1;x;0;0:1:0:0"] }, { found: ["1;5;0"] }, { found: ["1;5;0;0:1:0:9"] }, { found: ["1;5;0;0:1:0:0,<script>"] }, { skipped: ["<i>"] }]) assert.throws(() => readStress(JSON.stringify({ ...good, tried: [{ ...one, ...change }] }), sent), /makes no sense/, JSON.stringify(change));
  for (const change of [{ own: { passed: "many", failed: 0, names: [] } }, { own: { passed: 1, failed: 1, names: ["<b>"] } }, { left: { "A.sol:A": "all fine" } }, { left: { "C.sol:A": "could not be tested in time" } }, { tried: null }, { own: undefined }]) assert.throws(() => readStress(JSON.stringify({ ...good, ...change }), sent), /makes no sense/, JSON.stringify(change));
});

test("a run that the clock cut short says so, and only a real true counts", () => {
  const sent = new Map([["A.sol", "contract A { function f(uint a) external {} }"]]), one = { path: "A.sol", name: "A", tries: 5000, deposits: 0, calls: { f: 2 }, skipped: [], fns: ["f"], found: [] }, read = (more: object) => readStress(JSON.stringify({ own: null, tried: [{ ...one, ...more }], left: {}, wary: [] }), sent).tried[0]!;
  assert.equal(read({ short: true }).short, true); assert.equal(read({ short: false }).short, undefined); assert.equal(read({ short: "yes" }).short, undefined); assert.equal(read({}).tries, 5000);
});
box("a contract that wants lists and structs at its start is attacked too", async () => {
  const code = `${HEAD}contract Split { struct Part { address who; uint16 share; string name; } Part[] parts; constructor(address owner_, Part[] memory list, address[] memory more) { require(owner_ != address(0) && more.length < 9); uint256 sum; for (uint256 i; i < list.length; i++) { require(list[i].who != address(0)); sum += list[i].share; parts.push(list[i]); } require(sum == 10000); } receive() external payable {} function out() external { payable(msg.sender).transfer(address(this).balance); } }`;
  const r = await send([file("Split.sol", code)]); assert.equal(row(r, "stress test").status, "done", JSON.stringify(row(r, "stress test"))); assert.ok(r.findings.some(f => f.rule === "stranger-profit"));
});
test("a proof goes to a lead only when it is clear that both are the same bug", () => {
  const files = [file("A.sol", "contract A {\nfunction take() external {\nmsg.sender.call('');\nx = 0;\n}\nfunction other() external {\nmsg.sender.call('');\n}\n}\n")], steps = ["The attacker calls take(), then calls again while the contract is still paying.", "The attacker now has 1 ETH more than at the start."];
  const make = (told: string[], ...leads: [string, number][]) => { const m = new Map<string, any>([["hit", { rule: "stranger-profit", path: "A.sol", line: 2, severity: "high", proof: { name: "A", rule: "stranger-profit", result: "exploit works", environment: "stress test", steps: told } }], ...leads.map(([rule, line], i) => [`l${i}`, { rule, line, path: "A.sol", severity: "medium", proof: null }] as [string, any])]); joinProven(m, files); return m; };
  const joined = make(steps, ["reentrancy-no-eth", 3]); assert.ok(!joined.has("hit")); assert.equal(joined.get("l0").proof.rule, "stranger-profit"); assert.equal(joined.get("l0").severity, "high");
  for (const m of [make(["The attacker calls take()."], ["reentrancy-eth", 3]), make(steps, ["reentrancy-eth", 7]), make(steps, ["arbitrary-send-eth", 3]), make(steps, ["reentrancy-eth", 3], ["reentrancy-no-eth", 4]), make([steps[0]!, steps[0]!], ["reentrancy-eth", 3])]) assert.ok(m.has("hit"));
});
