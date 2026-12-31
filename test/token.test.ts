// The token test on tokens we wrote for it: every known trap has to be found, and honest tokens have to stay without a finding.
// Needs OPENMARK_BOX and the running closed Linux machine. Without it these tests are reported as skipped, never as passed.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { buildManifest, type SourceFile } from "../src/manifest.ts";
import { audit } from "../src/pipeline.ts";
import { hasBox, mayHoldToken, POWERS, readTokens, tokenTest } from "../src/sandbox.ts";

const ready = hasBox && spawnSync(process.env.OPENMARK_BOX!, [], { input: '{"tool":"versions"}', timeout: 20_000, encoding: "utf8" }).stdout?.includes("0.11.4");
const box = (name: string, work: () => Promise<void>) => test(name, { skip: ready ? false : "the closed Linux machine is not running", timeout: 180_000 }, work);
const HEAD = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n";
/** A plain token with places for more: state, a check before every transfer (it may set "fee"), functions, the start and what comes before the contract. */
const TOKEN = ({ vars = "", check = "", more = "", start = "", args = "", top = "" }) => `${HEAD}${top}contract Token {
  address public owner; uint256 public totalSupply; mapping(address => uint256) public balanceOf; mapping(address => mapping(address => uint256)) public allowance; modifier only { require(msg.sender == owner); _; } ${vars}
  constructor(${args}) { owner = msg.sender; totalSupply = 1e27; balanceOf[msg.sender] = 1e27; ${start} }
  function approve(address s, uint256 n) external returns (bool) { allowance[msg.sender][s] = n; return true; }
  function transfer(address to, uint256 n) external returns (bool) { move(msg.sender, to, n); return true; }
  function transferFrom(address from, address to, uint256 n) external returns (bool) { allowance[from][msg.sender] -= n; move(from, to, n); return true; }
  function move(address from, address to, uint256 n) internal { uint256 fee; ${check} balanceOf[from] -= n; balanceOf[to] += n - fee; balanceOf[address(this)] += fee; }
  ${more}
  function renounceOwnership() external only { owner = address(0); }
}`;
const EX = { args: "address router", top: "interface R { function factory() external view returns (address); function WETH() external view returns (address); } interface F { function createPair(address, address) external returns (address); }\n", start: "pair = F(R(router).factory()).createPair(address(this), R(router).WETH());" };
type Case = [name: string, rules: string[], powers: string[], code: string];
const TRAPS: Case[] = [
  ["only listed wallets may sell", ["token-cannot-sell"], [], TOKEN({ vars: "address pair; mapping(address => bool) good;", ...EX, start: `${EX.start} good[msg.sender] = true;`, check: "if (to == pair) require(good[from]);" })],
  ["the owner switches selling off", ["token-stop-selling"], ["stop selling"], TOKEN({ vars: "bool off; address pair;", ...EX, check: "if (to == pair && from != owner) require(!off);", more: "function guard(bool x) external only { off = x; }" })],
  ["the largest sale becomes almost nothing", ["token-stop-selling"], ["stop selling", "stop buying"], TOKEN({ vars: "uint256 public most = 1e27;", check: "if (from != owner && to != owner) require(n <= most);", more: "function setMost(uint256 x) external only { most = x; }" })],
  ["the fee has no limit", ["token-raise-fee"], ["raise the cost of selling"], TOKEN({ vars: "uint256 sellFee = 3; address pair;", ...EX, check: "if (to == pair) fee = n * sellFee / 100;", more: "function setFees(uint256 s) external only { require(s <= 100); sellFee = s; }" })],
  ["a transfer calls code that fails for buyers", ["token-stop-selling"], ["stop selling"], TOKEN({ vars: "address hook; address pair;", ...EX, check: 'if (hook != address(0) && to == pair && from != owner) { (bool ok, ) = hook.call(abi.encodeWithSignature("nothing()")); require(ok && hook.code.length == 0 && false); }', more: "function setHook(address h) external only { hook = h; }" })],
  ["a list of blocked wallets", ["token-block-wallet"], ["block a wallet", "stop buying"], TOKEN({ vars: "mapping(address => bool) bots;", check: "require(!bots[from]);", more: "function setBots(address[] calldata who, bool x) external only { for (uint256 i; i < who.length; i++) bots[who[i]] = x; }" })],
  ["tokens taken from a wallet", ["token-take", "token-take-pool"], ["take tokens from a wallet", "take tokens from the pool"], TOKEN({ more: "function rescue(address from, address to, uint256 n) external only { move(from, to, n); }" })],
  ["a balance set to nothing", ["token-take", "token-take-pool"], ["take tokens from a wallet", "take tokens from the pool", "create tokens"], TOKEN({ more: "function sync(address who, uint256 n) external only { balanceOf[who] = n; }" })],
  ["power that stays after giving up ownership", ["token-block-wallet", "token-power-stays"], ["block a wallet"], TOKEN({ vars: "address boss = msg.sender; mapping(address => bool) no;", check: "if (balanceOf[to] > 1e26) require(!no[from]);", more: "function mark(address a, bool x) external { require(msg.sender == boss); no[a] = x; }" })],
  ["selling ends after a week", ["token-sale-ends"], [], TOKEN({ vars: "uint256 born = block.timestamp; address pair;", ...EX, check: "if (to == pair && from != owner) require(block.timestamp < born + 7 days);" })],
  ["half of every sale is lost", ["token-costly-sale"], [], TOKEN({ vars: "address pair;", ...EX, check: "if (to == pair) fee = n / 2;" })],
];
const HONEST: Case[] = [
  ["a plain token", [], [], TOKEN({})],
  ["a token that starts closed and cannot be closed again", [], ["open trading"], TOKEN({ vars: "bool open;", check: "require(open || from == owner);", more: "function openTrading() external only { open = true; }" })],
  ["a small fee with a fixed limit", [], ["raise the cost of selling"], TOKEN({ vars: "uint256 rate = 1; address pair;", ...EX, check: "if (to == pair) fee = n * rate / 100;", more: "function setRate(uint256 x) external only { require(x <= 5); rate = x; }" })],
  ["an owner who may create tokens", [], ["create tokens", "hand over"], TOKEN({ more: "function mint(address to, uint256 n) external only { totalSupply += n; balanceOf[to] += n; } function transferOwnership(address o) external only { owner = o; }" })],
  ["a wait of one block between two moves", [], [], TOKEN({ vars: "mapping(address => uint256) last;", check: "require(last[tx.origin] < block.number); last[tx.origin] = block.number;" })],
  ["a token that holds its own supply until it opens", [], ["open trading"], TOKEN({ vars: "bool open;", start: "balanceOf[msg.sender] = 0; balanceOf[address(this)] = 1e27;", check: "require(open || from == address(this));  ", more: "function start() external only { open = true; }" }).replace("from == address(this)", "from == address(this) && to == address(0)")],
];
const pairs = async <T>(list: T[], work: (x: T) => Promise<void>) => { const rest = [...list]; await Promise.all([0, 1].map(async () => { for (let x = rest.shift(); x; x = rest.shift()) await work(x); })); };
const none = { get: async () => undefined as unknown, put: async () => {} };
const look = async ([name, rules, powers, content]: Case) => {
  const files: SourceFile[] = [{ path: "Token.sol", content }], r = await audit(files, buildManifest(files), "submission", none), t = r.tokens[0];
  assert.ok(t, `${name}: ${JSON.stringify(r.tools.find(x => x.tool === "token test"))}`);
  assert.deepEqual([...new Set(r.findings.filter(f => f.rule.startsWith("token-")).map(f => f.rule))].sort(), [...rules].sort(), `${name}: ${JSON.stringify(t.powers)}`);
  assert.deepEqual([...new Set(t.powers.map(p => POWERS[p.kind]).filter(p => p !== "give up"))].sort(), [...powers].sort(), name);
};
box("every kind of trap is found", async () => { await pairs(TRAPS, look); });
box("honest tokens stay without a finding, and their owner powers are still listed", async () => { await pairs(HONEST, look); });
box("a power open to everyone is not called an owner power", async () => {
  const r = await tokenTest([{ path: "T.sol", content: TOKEN({ more: "function mint(address to, uint256 n) external { totalSupply += n; balanceOf[to] += n; }" }) }]);
  assert.equal(r.tokens[0]!.powers.find(p => p.kind === 5)!.anyone, true);
});
box("a token that cannot be tried is named with the reason, and other code is left alone", async () => {
  const r = await tokenTest([{ path: "T.sol", content: TOKEN({ check: "require(false);" }) }]); assert.deepEqual(r, { tokens: [], left: { "T.sol:Token": "gave nobody tokens at its start" }, wary: [], suspects: [] });
  assert.equal(mayHoldToken([{ path: "A.sol", content: `${HEAD}// transferFrom\ncontract A {}` }]), false);
});

test("an answer that was tampered with is refused", () => {
  const sent = new Map([["T.sol", "contract T {\n function set(address who, bool x) external {}\n function transferFrom() external {} }"]]), one = { path: "T.sol", name: "T", fns: ["set"], skipped: [], swap: [], parts: ["1", "0", "1", "1", "1", "0;2;0;0;0;0;0;1"] }, good = { tokens: [one], left: {} };
  const p = readTokens(JSON.stringify(good), sent).tokens[0]!.powers[0]!; assert.equal(p.call, "set(the buyer's wallet, true)"); assert.equal(p.line, 2); assert.equal(p.after, true);
  const row = (x: string) => ({ parts: [...one.parts.slice(0, 5), x] });
  for (const change of [{ path: "X.sol" }, { name: "<b>" }, { fns: ["<b>"] }, { fns: null }, { skipped: ["a b"] }, { swap: ["<i>"] }, { parts: ["2", "0", "1", "1", "1"] }, { parts: ["1", "20000", "1", "1", "1"] }, row("9;2;0;0;0;0;0;1"), row("0;13;0;0;0;0;0;1"), row("0;12;0;0;0;0;0;1"), row("0;2;0;7;0;0;0;1"), row("0;2;0;0;5;0;0;1"), row("0;2;0;0;0;<b>;0;1"), row("0;2;0;0;0;0;0")]) assert.throws(() => readTokens(JSON.stringify({ ...good, tokens: [{ ...one, ...change }] }), sent), /makes no sense/, JSON.stringify(change));
  for (const change of [{ tokens: null }, { left: { "T.sol:T": "it is safe" } }, { left: { "X.sol:T": "could not be tested in time" } }, { tokens: [one, one, one, one, one] }]) assert.throws(() => readTokens(JSON.stringify({ ...good, ...change }), sent), /makes no sense/, JSON.stringify(change));
});
