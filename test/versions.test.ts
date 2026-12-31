// Our own contracts for several compilers and with libraries that are not sent, the way real projects look.
// They need OPENMARK_BOX with the compilers and libraries of box/versions.sh. Without them they are reported as skipped, never as passed.
import assert from "node:assert/strict";
import test from "node:test";
import { buildManifest, type SourceFile } from "../src/manifest.ts";
import { audit } from "../src/pipeline.ts";
import { hasBox, project, stress, tokenTest } from "../src/sandbox.ts";

const file = (path: string, content: string): SourceFile => ({ path, content });
const probe = hasBox ? await project([file("A.sol", "pragma solidity 0.7.6;\ncontract A { uint256 public x; }")]).catch(() => null) : null;
const box = (name: string, work: () => Promise<void>) => test(name, { skip: probe?.checked.length ? false : "the sandbox has only one compiler", timeout: 180_000 }, work);
const OZ = "@openzeppelin/contracts/";
/** Pays before it writes down that it paid, in the words of each compiler. */
const bank = (rule: string) => { const [, a, b] = /0\.(\d+)\.(\d+)/.exec(rule)!.map(Number), old = a! < 5; return `pragma solidity ${rule};\ncontract Bank {\n  mapping(address => uint) public own;\n  function put() public payable { own[msg.sender] += msg.value; }\n  function take() public {\n    uint n = own[msg.sender];\n    require(n > 0);\n    ${old ? 'require(msg.sender.call.value(n)());' : a! < 7 && !(a === 6 && b! > 1) ? '(bool ok, ) = msg.sender.call.value(n)(""); require(ok);' : '(bool ok, ) = msg.sender.call{value: n}(""); require(ok);'}\n    own[msg.sender] = 0;\n  }\n}\n`; };

for (const rule of ["^0.4.24", "0.5.16", "0.6.12", "=0.7.6", "^0.8.0", "0.8.19", ">=0.8.36 <0.9.0", "0.9.0"]) box(`a bug is found with the compiler that the code asks for: ${rule}`, async () => {
  const r = await project([file("Bank.sol", bank(rule))]); assert.deepEqual(r.checked, ["Bank.sol"], JSON.stringify(r)); console.log(rule, "->", Object.keys(r.versions).join());
  assert.ok(r.hits!.some(h => h.rule === "reentrancy-eth" && h.line === 8), JSON.stringify(r.hits));
});
box("one project may need several compilers, and an import decides for the file that brings it in", async () => {
  const r = await project([file("a/Old.sol", bank("0.5.16")), file("b/Mid.sol", bank("0.7.6")), file("c/New.sol", bank("^0.8.20")), file("c/Uses.sol", 'pragma solidity ^0.8.0;\nimport {P} from "./Pinned.sol";\ncontract U is P {}'), file("c/Pinned.sol", "pragma solidity 0.8.19;\ncontract P {}")]);
  assert.deepEqual(r.left, {}); assert.equal(r.checked.length, 5); assert.deepEqual(Object.keys(r.versions).sort(), ["0.5.16", "0.7.6", "0.8.19", "0.8.35"]);
  assert.deepEqual(r.hits!.filter(h => h.rule === "reentrancy-eth").map(h => h.path).sort(), ["a/Old.sol", "b/Mid.sol", "c/New.sol"]);
});
const coin = (rule: string, start: string, extra = "") => `pragma solidity ${rule};\nimport "${OZ}token/ERC20/ERC20.sol";\nimport "${OZ}access/Ownable.sol";\ncontract C is ERC20, Ownable {\n  constructor() ERC20("A", "A") ${start} { _mint(msg.sender, 1000 ether); }\n  function give(address to, uint256 n) external onlyOwner { _mint(to, n); }${extra}\n}\n`;
box("libraries that were not sent are added in the version that fits, and the report says so", async () => {
  await Promise.all(([
    [[file("C.sol", coin("^0.8.20", "Ownable(msg.sender)"))], "@openzeppelin/contracts 5.6.1"],
    [[file("C.sol", coin("0.8.20", "Ownable(msg.sender)"))], "@openzeppelin/contracts 5."],
    [[file("C.sol", coin("^0.8.0", ""))], "@openzeppelin/contracts 4.9.6"],
    [[file("C.sol", coin("^0.7.0", ""))], "@openzeppelin/contracts 3.4.2"],
    [[file("C.sol", coin("^0.8.0", "")), file("package.json", '{"dependencies":{"@openzeppelin/contracts":"^4.7.3"}}')], "@openzeppelin/contracts 4.9.6"],
    [[file("src/C.sol", coin("^0.8.0", "").replaceAll(OZ, "oz/")), file("remappings.txt", "oz/=lib/openzeppelin-contracts/contracts/")], "@openzeppelin/contracts 4.9.6"],
    [[file("src/C.sol", 'pragma solidity ^0.8.4;\nimport "solady/tokens/ERC20.sol";\ncontract C is ERC20 { function name() public pure override returns (string memory) { return "a"; } function symbol() public pure override returns (string memory) { return "a"; } }')], "solady 0.1.27"],
    [[file("src/C.sol", 'pragma solidity ^0.8.4;\nimport "solmate/src/tokens/ERC20.sol";\ncontract C is ERC20("a", "a", 18) {}')], "solmate 6.8.0"],
    [[file("src/C.sol", 'pragma solidity ^0.8.20;\nimport "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";\ncontract C is OwnableUpgradeable { function start() external initializer { __Ownable_init(msg.sender); } }')], "@openzeppelin/contracts-upgradeable 5."],
    [[file("src/C.sol", 'pragma solidity =0.7.6;\nimport "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";\ncontract C { function f(IUniswapV3Pool p) external view returns (address) { return p.token0(); } }')], "@uniswap/v3-core 1.0.1"],
  ] as [SourceFile[], string][]).map(async ([files, want]) => {
    const r = await project(files); assert.deepEqual(r.left, {}, `${want}: ${JSON.stringify(r)}`); assert.ok(r.added.some(x => x.startsWith(want)), `${want}: ${r.added}`);
    assert.ok(r.hits!.every(h => files.some(f => f.path === h.path)));
  }));
});
box("a library that was sent is used as it is, and never ours", async () => {
  const r = await project([file("src/C.sol", 'pragma solidity ^0.8.0;\nimport "@openzeppelin/contracts/access/Ownable.sol";\ncontract C is Ownable { uint256 public mine = special(); }'), file("lib/openzeppelin-contracts/contracts/access/Ownable.sol", "pragma solidity ^0.8.0;\ncontract Ownable { function special() internal pure returns (uint256) { return 1; } }"), file("remappings.txt", "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/")]);
  assert.deepEqual(r.left, {}, JSON.stringify(r)); assert.deepEqual(r.added, []);
});
box("the attack test and the project's own tests run with another compiler and our libraries", async () => {
  const s = await stress([file("src/Bank.sol", bank("0.7.6"))]); assert.ok(s.hits.some(h => h.rule === 1), JSON.stringify(s));
  const o = await stress([file("src/N.sol", "pragma solidity 0.8.19;\ncontract N { uint256 public x; function up() external { x++; } }"), file("test/N.t.sol", 'pragma solidity ^0.8.0;\nimport "forge-std/Test.sol";\nimport "../src/N.sol";\ncontract NTest is Test { function testUp() public { N n = new N(); n.up(); assertEq(n.x(), 1); } function testBad() public { assertEq(uint256(1), 2); } }')]);
  assert.deepEqual([o.own?.passed, o.own?.failed, o.own?.broke], [1, 1, false], JSON.stringify(o));
});
box("a token on an added library is bought and sold", async () => {
  const t = await tokenTest([file("C.sol", coin("^0.8.0", ""))]); assert.equal(t.tokens.length, 1, JSON.stringify(t)); assert.equal(t.tokens[0]!.sells, true); assert.ok(t.tokens[0]!.powers.some(p => p.fn === "give"));
});
box("what real projects taught us: a clock is no random number, a locked first deposit is safe, helpers are not judged", async () => {
  const pool = (lock: string) => `pragma solidity 0.6.12;\nlibrary SafeMath { function add(uint x, uint y) internal pure returns (uint z) { require((z = x + y) >= x); } }\ncontract Pool { using SafeMath for uint; uint public constant LOCK = 10**3; uint public all; mapping(address => uint) public own; uint32 public last;\n  function _mint(address to, uint n) internal { all = all.add(n); own[to] = own[to].add(n); }\n  function put() external payable { uint had = address(this).balance - msg.value; uint n;\n    if (all == 0) { n = msg.value${lock ? " - LOCK" : ""}; ${lock} } else {\n      n = msg.value * all / had; }\n    _mint(msg.sender, n); last = uint32(block.timestamp % 2**32); }\n}`;
  const safe = await project([file("Pool.sol", pool("_mint(address(0), LOCK);"))]), open = await project([file("Pool.sol", pool(""))]);
  assert.deepEqual(safe.shares, [], JSON.stringify(safe)); assert.equal(open.shares!.length, 1); assert.ok(!safe.hits!.some(h => h.rule === "weak-prng"), JSON.stringify(safe.hits));
  const dice = await project([file("D.sol", "pragma solidity 0.8.19;\ncontract D { function roll() external payable { if (uint256(blockhash(block.number - 1)) % 6 == 0) payable(msg.sender).transfer(address(this).balance); } }")]); assert.ok(dice.hits!.some(h => h.rule === "weak-prng"));
  const helper = file("certora/H.sol", bank("0.8.19")), main = file("src/M.sol", "pragma solidity 0.8.19;\ncontract M { uint256 public x; function up() external { x++; } }");
  const aside = await project([main, helper]); assert.deepEqual([aside.aside, aside.hits!.filter(h => h.path === helper.path).length], [[helper.path], 0]);
  const used = await project([file("src/M.sol", 'pragma solidity 0.8.19;\nimport "../certora/H.sol";\ncontract M is Bank {}'), helper]); assert.deepEqual(used.aside, []); assert.ok(used.hits!.some(h => h.path === helper.path), "code that the project uses is judged, wherever it lies");
  const alone = await project([helper]); assert.deepEqual(alone.aside, []); assert.ok(alone.hits!.some(h => h.rule === "reentrancy-eth"));
});
box("own tests are found by what they do, and a library named by its full path is added", async () => {
  const o = await stress([file("src/N.sol", "pragma solidity 0.8.19;\ncontract N { uint256 public x; function up() external { x++; } }\ncontract L { uint256 public x; function f(uint256[][][][] calldata a) external { x = a.length; } }"), file("test/forge/NTest.sol", 'pragma solidity ^0.8.0;\nimport "../../lib/forge-std/src/Test.sol";\nimport "../../src/N.sol";\ncontract NTest is Test { function testUp() public { N n = new N(); n.up(); assertEq(n.x(), 1); } }')]);
  assert.deepEqual([o.own?.passed, o.own?.broke], [1, false], JSON.stringify(o)); assert.equal(o.left["src/N.sol:L"], "has only functions whose arguments the test cannot make");
});
box("the report names compiler and added libraries", async () => {
  const files = [file("C.sol", coin("^0.8.0", ""))], r = await audit(files, buildManifest(files), "submission", { get: async () => undefined, put: async () => {} }), s = r.tools.find(t => t.tool === "slither")!;
  assert.match(s.detail, /with Solidity 0\.8\.\d+/); assert.match(s.detail, /added by us and possibly another version than yours: @openzeppelin\/contracts 4\.9\.6/); console.log(s.detail);
});
