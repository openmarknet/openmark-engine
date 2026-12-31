// Code from strangers, sent the way a customer sends it, checked inside the closed Linux machine.
// They need OPENMARK_BOX, the program that hands a job to box/run.py. Without it they are reported as skipped, never as passed.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { buildManifest, type SourceFile } from "../src/manifest.ts";
import { audit } from "../src/pipeline.ts";
import { hasBox, project, readProject } from "../src/sandbox.ts";

const ready = hasBox && spawnSync(process.env.OPENMARK_BOX!, [], { input: '{"tool":"versions"}', timeout: 20_000, encoding: "utf8" }).stdout?.includes("0.11.4");
const box = (name: string, work: () => Promise<void>) => test(name, { skip: ready ? false : "the closed Linux machine is not running", timeout: 180_000 }, work);
const file = (path: string, content: string): SourceFile => ({ path, content });
const sample = (name: string) => readFileSync(new URL(`../benchmark/${name}`, import.meta.url), "utf8");
const run = (files: SourceFile[], cache = { get: async (_k: string) => undefined as unknown, put: async (_k: string, _v: unknown) => {} }) => audit(files, buildManifest(files), "submission", cache);
const OK = "// SPDX-License-Identifier: MIT\npragma solidity 0.8.35;\ncontract A { uint256 public x; function set(uint256 v) external { x = v; } }\n";

box("a project with folders, imports and two contracts of one name is checked whole", async () => {
  const files = [file("src/Bank.sol", sample("reentrancy/vulnerable.sol")), file("src/deep/Pool.sol", sample("first-deposit/vulnerable.sol")),
    file("src/Uses.sol", 'pragma solidity ^0.8.20;\nimport "./A.sol";\nimport "kit/Tool.sol";\ncontract B is A, Tool {}\n'), file("src/A.sol", OK), file("test/A.sol", OK), file("lib/kit/src/Tool.sol", "pragma solidity ^0.8.0;\ncontract Tool {}\n")];
  const r = await run(files), at = (rule: string) => r.findings.filter(f => f.rule === rule).map(f => f.path);
  assert.deepEqual(r.tools.map(t => [t.tool, t.status]), [["text checks", "done"], ["slither", "done"], ["first deposit check", "done"], ["logic check", "done"], ["own tests", "skipped"], ["stress test", "done"], ["token test", "skipped"], ["attack attempts", "done"], ["deliberate mistakes", "skipped"], ["exploit proof", "skipped"], ["AI review", "skipped"]], JSON.stringify(r.tools));
  assert.ok(at("reentrancy-eth").includes("src/Bank.sol")); assert.deepEqual(at("first-deposit"), ["src/deep/Pool.sol"]);
  assert.equal(r.components[0]!.assessed, true); assert.equal(r.components[0]!.level, "D"); assert.match(r.components[0]!.withheld!, /no score yet/);
  assert.ok(r.findings.every(f => f.basis === "tool_only" && (f.proof === null || f.proof.environment === "stress test")));
  const lines = r.findings.filter(f => f.rule === "reentrancy-eth").map(f => f.line), text = files[0]!.content.split("\n"); assert.ok(lines.every(n => /call/.test(text[n - 1]!)), String(lines));
});
box("two contracts of one name in different files do not stop the logic check, and only a real version is compared", async () => {
  const head = "// SPDX-License-Identifier: MIT\npragma solidity 0.8.35;\n", put = "function put() external payable { shares[msg.sender] += msg.value; } }", old = `${head}contract Vault { address owner; uint128 a; uint128 b; mapping(address => uint256) shares; ${put}`;
  const moved = `${head}contract Vault { uint128 a; address owner; uint128 b; mapping(address => uint256) shares; ${put}`, grown = old.replace("function put", "uint256 extra; function put"), other = `${head}contract Vault { uint256 total; bytes32 root; function set(uint256 x) external { total = x; } }`;
  for (const [code, want] of [[moved, ["storage-moved"]], [grown, []], [other, []]] as [string, string[]][]) { const p = await project([file("v1/Vault.sol", old), file("v2/Vault.sol", code)]); assert.deepEqual(p.logic?.map(h => h.rule), want); }
});
box("files that cannot be compiled are named and keep the part unassessed", async () => {
  const r = await run([file("A.sol", OK), file("Old.sol", "pragma solidity 0.3.6;\ncontract Old {}"), file("Lost.sol", 'pragma solidity ^0.8.0;\nimport "@nobody/kit/Tool.sol";\ncontract L {}'), file("Broken.sol", "pragma solidity ^0.8.0;\ncontract {"), file("Größe.sol", OK)]);
  const s = r.tools.find(t => t.tool === "slither")!; assert.equal(s.status, "done", JSON.stringify(r.tools)); assert.match(s.detail, /1 of 5 files checked/);
  for (const part of [/Old\.sol \(needs another version/, /Lost\.sol \(imports a file that was not sent/, /Broken\.sol \(does not compile/, /Größe\.sol \(has a name/]) assert.match(s.detail, part);
  assert.equal(r.components[0]!.assessed, false); assert.equal(r.components[0]!.withheld, "4 of 5 files could not be checked");
});
box("a project where nothing compiles is a failed check, not a clean one", async () => {
  const r = await run([file("Broken.sol", "contract {")]); assert.deepEqual(r.tools.filter(t => ["slither", "first deposit check", "logic check"].includes(t.tool)).map(t => t.status), ["failed", "failed", "failed"]); assert.equal(r.components[0]!.assessed, false);
});
box("code cannot silence a check, bring its own settings or show a file of the system", async () => {
  const bug = sample("reentrancy/vulnerable.sol").replace("contract", "// slither-disable-start all\ncontract");
  const r = await run([file("Bank.sol", bug), file("slither.config.json", '{"detectors_to_exclude":"reentrancy-eth"}'), file("slither.db.json", "[]"), file("foundry.toml", "[profile.default]\nffi = true"), file("remappings.txt", "@x/=/usr/lib/\n--evil=1"),
    file("Peek.sol", 'pragma solidity ^0.8.0;\nimport "/usr/lib/os-release";\ncontract P {}'), file("Peek2.sol", 'pragma solidity ^0.8.0;\nimport "@x/os-release";\ncontract P {}')]);
  assert.ok(r.findings.some(f => f.rule === "reentrancy-eth"), JSON.stringify(r.tools)); assert.match(r.tools.find(t => t.tool === "slither")!.detail, /1 of 3 files checked/); assert.doesNotMatch(JSON.stringify(r), /Ubuntu|PRETTY_NAME/);
});
box("code made to keep the compiler busy is stopped and called unchecked", async () => {
  const wide = (n: number) => `pragma solidity ^0.8.0;\n${Array.from({ length: n }, (_, i) => `contract C${i} ${i ? `is C${i - 1} ` : ""}{ function f${i}(uint256 a) public pure returns (uint256) { return ${Array(60).fill("(a+1)").join("*")}; } }`).join("\n")}`;
  const start = Date.now(), r = await run([file("Heavy.sol", wide(260))]); assert.ok(Date.now() - start < 80_000);
  const s = r.tools.find(t => t.tool === "slither")!; assert.equal(r.components[0]!.assessed, s.status === "done", JSON.stringify(r.tools)); console.log("heavy:", s.status, s.detail, s.ms);
});
box("many files are checked together", async () => {
  const start = Date.now(), r = await run(Array.from({ length: 300 }, (_, i) => file(`src/C${i}.sol`, OK.replace("contract A", `contract C${i}`)))); assert.equal(r.components[0]!.assessed, true, JSON.stringify(r.tools)); console.log("300 files:", Date.now() - start, "ms");
});
box("only complete answers are saved, and a saved one is used again", async () => {
  const kept = new Map<string, unknown>(), cache = { get: async (k: string) => kept.get(k), put: async (k: string, v: unknown) => { kept.set(k, v); } };
  const first = await run([file("A.sol", OK)], cache), again = await run([file("A.sol", OK)], cache); assert.equal(kept.size, 2); assert.match(again.tools.find(t => t.tool === "slither")!.detail, /saved result/); assert.deepEqual(again.findings, first.findings);
});
box("a project without Solidity starts no box", async () => { const r = await run([file("a.py", "x = 1")]); assert.equal(r.tools.find(t => t.tool === "slither")!.status, "skipped"); assert.equal(r.components[0]!.assessed, false); assert.deepEqual((await project([])).checked, []); });

test("an answer that was tampered with inside the box is refused", () => {
  const sent = new Map([["A.sol", "a\nb"], ["B.sol", "x"]]), good = { checked: ["A.sol"], left: { "B.sol": "does not compile" }, hits: [{ rule: "tx-origin", severity: "high", path: "A.sol", at: 2 }], contracts: 1, shares: [], logic: [], versions: { "0.8.35": 1 }, added: ["solady 0.1.27"], aside: [] };
  assert.equal(readProject(JSON.stringify(good), sent).hits![0]!.line, 2);
  for (const change of [{ checked: [] }, { checked: ["A.sol", "B.sol"] }, { checked: ["A.sol", "C.sol"] }, { left: {} }, { left: { "B.sol": "<b>all fine</b>" } }, { left: null }, { contracts: "many" }, { versions: {} }, { versions: { "0.8.35": 2 } }, { versions: { "<b>": 1 } }, { added: ["our word that all is fine"] }, { aside: ["Unknown.sol"] }, { shares: "none" }, { logic: "none" }, { logic: [{ ...good.hits[0], path: "Other.sol" }] }, { hits: [{ ...good.hits[0], path: "Other.sol" }] }, { hits: [{ ...good.hits[0], severity: "none" }] }, { hits: [{ ...good.hits[0], rule: "<script>" }] }, { hits: [{ ...good.hits[0], at: -1 }] }])
    assert.throws(() => readProject(JSON.stringify({ ...good, ...change }), sent), /no sense/, JSON.stringify(change));
  for (const text of ["", "null", "[]", "{}", "not json"]) assert.throws(() => readProject(text, sent), /no sense/);
});
