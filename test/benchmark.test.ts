import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { benchmark, CASES, verdict } from "../src/cli.ts";
import { openDb } from "../src/db.ts";
import { buildManifest, signingKey } from "../src/manifest.ts";
import { audit, type ToolCache } from "../src/pipeline.ts";
import { isExplained } from "../src/rules.ts";
import { prove, sharePrice, type SlitherHit } from "../src/sandbox.ts";
import { Store } from "../src/store.ts";

const read = (name: string) => readFileSync(new URL(`../benchmark/${name}`, import.meta.url), "utf8");
const target = (name: string) => [{ path: "Target.sol", content: read(name) }];
/** Four at a time, so a small computer keeps up. */
async function each<T>(items: T[], work: (item: T) => Promise<void>) { const left = [...items]; await Promise.all([1, 2, 3, 4].map(async () => { for (let i = left.shift(); i !== undefined; i = left.shift()) await work(i); })); }

// Which finding belongs to which planted bug, and the statement its line number must point at.
const EXPECTED: Record<string, [rule: string, code: string]> = {
  "reentrancy": ["reentrancy-eth", "msg.sender.call{value: amount}"], "open-withdraw": ["arbitrary-send-eth", "to.call{value"],
  "first-deposit": ["first-deposit", "/ before"], "first-deposit-token": ["first-deposit", "part(amount, supply, pooled())"], "first-deposit-price": ["first-deposit", "/ price("], "first-deposit-nonzero": ["first-deposit", "/ before"],
};

test("known bugs are proven and fixed contracts raise no serious alarm", { timeout: 120_000 }, async () => {
  const db = await openDb(), rows = await benchmark(new Store(db, signingKey(join(mkdtempSync(join(tmpdir(), "om-")), "k.pem"))));
  assert.equal(rows.length, Object.keys(EXPECTED).length * 2);
  for (const r of rows) {
    const at = `${r.id} ${r.kind}`, lines = read(`${r.id}/${r.kind}.sol`).split("\n"), [rule, code] = EXPECTED[r.id]!;
    assert.equal(r.checked, true, at); assert.equal(r.proven, r.kind === "vulnerable", at); assert.equal(r.serious, r.kind === "vulnerable" ? 1 : 0, at);
    if (r.kind === "vulnerable") { const f = r.report.findings.find((x: any) => x.basis === "reproduced"); assert.equal(f.rule, rule, at); assert.ok(lines[f.line - 1]!.includes(code), `${at}: line ${f.line}`); }
    for (const f of r.report.findings) { assert.ok(f.evidence.split("\n").includes(`${f.line}  ${lines[f.line - 1]}`), `${at}: ${f.rule}`); assert.doesNotMatch(f.title, /slither|\b[a-z]+-[a-z]+-eth\b/i); }
  }
  const of = (id: string, kind: string) => rows.find(r => r.id === id && r.kind === kind)!.report;
  for (const r of rows) { const run = r.report.tools.find((t: any) => t.tool === "exploit proof"); assert.equal(run.status, "done", r.report.name); assert.match(run.detail, r.kind === "fixed" ? /exploit fails/ : /exploit works/, r.report.name); assert.notEqual(r.report.score, null, r.report.name); }
  assert.equal(of("reentrancy", "vulnerable").score, 69); assert.equal(of("reentrancy", "fixed").score, 100);
  await db.close();
});
test("every proof works on the broken contract and fails on the fixed one", { timeout: 120_000 }, async () => {
  await each(CASES, async ({ id, kind }) => assert.equal((await prove(target(`${id}/${kind}.sol`))).result, kind === "vulnerable" ? "exploit works" : "exploit fails", `${id} ${kind}`));
});
test("the first deposit check judges other shapes by what they do", { timeout: 120_000 }, async () => {
  const names = readdirSync(new URL("../benchmark/shapes/", import.meta.url)).filter(n => n.endsWith(".sol"));
  assert.ok(names.filter(n => n.startsWith("bug-")).length >= 7 && names.filter(n => n.startsWith("ok-")).length >= 5);
  await each(names, async name => {
    const marked = read(`shapes/${name}`).split("\n").flatMap((l, i) => l.includes("// BUG") ? [i + 1] : []);
    assert.equal(marked.length, name.startsWith("bug-") ? 1 : 0, name); assert.deepEqual((await sharePrice(target(`shapes/${name}`))).lines, marked, name);
  });
});
test("the first deposit check gives up loudly when a contract is too tangled", { timeout: 60_000 }, () => {
  const code = "import sys; sys.path.insert(0, 'src'); import share_price as s; s.MAX_CALLS = 1\nfor c in s.Slither('benchmark/shapes/bug-library-modifier.sol').contracts_derived: list(s.check(c))";
  assert.throws(() => execFileSync("python3", ["-B", "-W", "ignore", "-c", code], { cwd: new URL("..", import.meta.url), stdio: ["ignore", "ignore", "pipe"] }), /too many calls to follow/);
});
test("every check of the installed tool has a plain title", { timeout: 60_000 }, () => {
  const all: { check: string; impact: string }[] = JSON.parse(execFileSync("slither", ["--list-detectors-json"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }));
  assert.ok(all.length > 50); assert.deepEqual(all.filter(d => ["High", "Medium", "Low"].includes(d.impact) && !isExplained(d.check)).map(d => d.check), []);
});

const bank = (kind: string, hits: SlitherHit[] | Error, spoil = false) => {
  const files = target(`reentrancy/${kind}.sol`), manifest = buildManifest(files), content = files[0]!.content;
  const cache: ToolCache = { get: async () => { if (hits instanceof Error) throw hits; return hits; }, put: async () => {} };
  let reads = 0;
  if (spoil) Object.defineProperty(files[0]!, "content", { get: () => { if (++reads === 2) throw new Error("unreadable"); return content; } });
  return audit(files, manifest, "benchmark", cache);
};
const high = (rule: string, line = 14): SlitherHit => ({ rule, severity: "high", line });
test("a proof counts only for the bug it was written for", { timeout: 60_000 }, async () => {
  const states = async (kind: string, hits: SlitherHit[]) => (await bank(kind, hits)).findings.map(f => [f.rule, f.basis, f.state, f.proof?.result ?? null]);
  const lead = (rule: string) => [rule, "tool_only", "candidate", null], [other, two, wrong] = await Promise.all([states("vulnerable", [high("reentrancy-eth"), high("suicidal")]), states("vulnerable", [high("reentrancy-eth"), high("reentrancy-eth", 16)]), states("fixed", [high("reentrancy-eth")])]);
  assert.deepEqual(other, [["reentrancy-eth", "reproduced", "reproduced", "exploit works"], lead("suicidal")]);
  assert.deepEqual(await states("vulnerable", [high("suicidal")]), [lead("suicidal")]);
  assert.deepEqual(two, [lead("reentrancy-eth"), lead("reentrancy-eth")]); // Two places, one proof: nobody can say which one it proves.
  assert.deepEqual(wrong, [lead("reentrancy-eth")]);                       // The attack failed, so the lead stays a lead.
});
test("one failed check is enough to leave a part unassessed", { timeout: 60_000 }, async () => {
  const quiet = console.error; console.error = () => {};
  try {
    const failed = (r: Awaited<ReturnType<typeof audit>>) => r.tools.filter(t => t.status === "failed").map(t => t.tool), files = [{ path: "Target.sol", content: "contract X {}" }];
    const [good, noSlither, noText, noShares] = await Promise.all([bank("fixed", []), bank("fixed", new Error("down")), bank("fixed", [], true), audit(files, buildManifest(files), "benchmark", { get: async () => [], put: async () => {} })]);
    assert.deepEqual(failed(good), []); assert.equal(good.components[0]!.level, "D");
    for (const [r, tool] of [[noSlither, ["slither"]], [noText, ["text checks"]], [noShares, ["first deposit check", "logic check"]]] as const) {
      assert.deepEqual(failed(r), tool); assert.equal(r.components[0]!.assessed, false, tool[0]); assert.equal(r.components[0]!.level, null, tool[0]); assert.ok(r.components[0]!.withheld, tool[0]);
    }
    const mixed = [{ path: "Target.sol", content: read("reentrancy/fixed.sol") }], manifest = buildManifest(mixed); manifest.files[0]!.language = "Vyper";
    assert.equal((await audit(mixed, manifest, "benchmark", { get: async () => [], put: async () => {} })).components[0]!.assessed, false);
    manifest.files[0]!.language = "Solidity"; manifest.files.push({ path: "b.vy", sha256: "", bytes: 0, language: "Vyper" }); manifest.components[0]!.paths.push("b.vy");
    assert.equal((await audit(mixed, manifest, "benchmark", { get: async () => [], put: async () => {} })).components[0]!.assessed, false, "one file we cannot read is enough");
  } finally { console.error = quiet; }
});
test("without tools the sample table says so", { timeout: 60_000 }, async () => {
  const quiet = console.error, path = process.env.PATH, db = await openDb(), key = signingKey(join(mkdtempSync(join(tmpdir(), "om-")), "k.pem"));
  console.error = () => {}; process.env.PATH = "/nowhere";
  try { assert.deepEqual([...new Set((await benchmark(new Store(db, key))).map(verdict))], ["NOT CHECKED"]); } finally { console.error = quiet; process.env.PATH = path; await db.close(); }
});
