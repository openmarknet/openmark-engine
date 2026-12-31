import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Cache } from "../src/cache.ts";
import { readFolder, verdict } from "../src/cli.ts";
import { buildManifest, InputError, LIMITS, signingKey, signManifest, verifyManifest } from "../src/manifest.ts";
import { audit } from "../src/pipeline.ts";
import { reportHtml } from "../src/report.ts";
import { blankComments, evidence, isExplained, plain, redact, scan } from "../src/rules.ts";
import { fixtureName, lineAt, prove, readProof, readSlither, reviewedProof, SandboxError, sharePrice, slither, toolVersion, withoutOrders } from "../src/sandbox.ts";
import { canMove, mayMove, projectScore, score, type Basis, type Severity, type State } from "../src/score.ts";

const f = (severity: Severity, basis: Basis = "reproduced", state: State = "reproduced", id = Math.random().toString()) => ({ id, severity, basis, state });
const HEX = "ab".repeat(32);

test("score follows the brief", () => {
  assert.equal(score([]).score, 100);
  assert.equal(score([f("critical")]).score, 39);
  assert.equal(score([f("high")]).score, 69);
  assert.equal(score([f("high"), f("high"), f("high")]).score, 55);
  assert.equal(score([f("medium", "tool_and_model")]).score, 97);
  assert.equal(score([f("low", "model_only")]).score, 99.75);
  assert.equal(score(Array.from({ length: 9 }, () => f("critical"))).score, 0);
});
test("each finding shows what fixing it would give", () => {
  const s = score([f("high", "reproduced", "reproduced", "a"), f("medium", "reproduced", "reproduced", "b")]);
  assert.equal(s.score, 69); assert.deepEqual(s.deltas, { a: 26, b: 0 });
});
test("fixed and invalid findings stop counting, accepted and disputed ones do not", () => {
  for (const state of ["fixed", "invalid"] as const) assert.equal(score([f("high", "reproduced", state)]).score, 100);
  for (const state of ["accepted", "disputed"] as const) assert.equal(score([f("high", "reproduced", state)]).score, 69);
});
test("no score without proof, and a quarter for a finding from one tool", () => {
  for (const severity of ["critical", "high"] as const) for (const basis of ["tool_only", "model_only", "tool_and_model"] as const) assert.match(score([f(severity, basis, "candidate")]).withheld!, /proof/);
  assert.match(score([f("high", "tool_and_model", "accepted")]).withheld!, /proof/);
  assert.equal(score([f("low", "tool_only", "candidate")]).score, 99.75); assert.equal(score([f("medium", "tool_only", "candidate"), f("medium", "tool_only", "candidate")]).score, 97.5);
  assert.equal(score([f("high", "reproduced", "reproduced"), f("low", "tool_only", "candidate")]).score, 69);
});
test("the project gets its weakest part, or no score", () => {
  assert.equal(projectScore([{ assessed: true, score: 90 }, { assessed: true, score: 40 }, { assessed: false, score: null }]), 40);
  assert.equal(projectScore([{ assessed: true, score: 90 }, { assessed: true, score: null }]), null);
  assert.equal(projectScore([{ assessed: false, score: null }]), null);
});
test("owners cannot clear their own findings", () => {
  assert.equal(mayMove("customer", "invalid"), false); assert.equal(mayMove("customer", "fixed"), false); assert.equal(mayMove("customer", "confirmed"), false);
  assert.equal(mayMove("customer", "disputed"), true); assert.equal(mayMove("reviewer", "invalid"), true); for (const from of ["reproduced", "confirmed", "accepted", "fixed"] as const) assert.equal(canMove(from, "invalid"), false, from);
});

test("the scope fingerprint changes with content and name, not with order", () => {
  const a = { path: "a.sol", content: "1" }, b = { path: "b.sol", content: "2" }, hash = (x: typeof a[]) => buildManifest(x).scopeHash;
  assert.equal(hash([a, b]), hash([b, a]));
  assert.notEqual(hash([a, b]), hash([a, { ...b, content: "3" }])); assert.notEqual(hash([a, b]), hash([a, { ...b, path: "c.sol" }])); assert.notEqual(hash([a, b]), hash([a]));
});
test("bad paths and clashing names are refused", () => {
  for (const path of ["../x.sol", "/x.sol", "a//b.sol", "a\\b.sol", "a/./b.sol", "a\nb.sol", ""]) assert.throws(() => buildManifest([{ path, content: "x" }]), InputError, path);
  assert.throws(() => buildManifest([{ path: "A.sol", content: "" }, { path: "a.sol", content: "" }]), InputError);
  assert.throws(() => buildManifest([{ path: "a.sol", content: "" }], [{ name: "X", type: "token", paths: ["b.sol"] }]), InputError);
});
test("too much input and unclear parts are refused, loose files are counted", () => {
  const small = (n: number) => Array.from({ length: n }, (_, i) => ({ path: `${i}.sol`, content: "" })), two = small(2), part = (name: string, ...paths: string[]) => ({ name, type: "token" as const, paths });
  assert.equal(buildManifest(small(LIMITS.files)).files.length, LIMITS.files); assert.throws(() => buildManifest(small(LIMITS.files + 1)), InputError);
  assert.throws(() => buildManifest([{ path: "a.sol", content: "x".repeat(LIMITS.bytes + 1) }]), InputError); assert.throws(() => buildManifest([{ path: "a.sol", content: "a\0" }]), InputError);
  assert.throws(() => buildManifest(two, [part("A", "0.sol"), part("B", "0.sol")]), InputError); assert.throws(() => buildManifest(two, [part("A", "0.sol"), part("A", "1.sol")]), InputError);
  assert.equal(buildManifest(two, [part("A", "0.sol")]).unassigned, 1); assert.equal(buildManifest(two).unassigned, 0);
});
test("the signature survives reordering and breaks on change", () => {
  const at = join(mkdtempSync(join(tmpdir(), "om-")), "k.pem"), key = signingKey(at), m = buildManifest([{ path: "a.sol", content: "x" }]), s = signManifest(m, key);
  assert.ok(verifyManifest(m, signManifest(m, signingKey(at)), key)); assert.equal(statSync(at).mode & 0o077, 0, "only we may read the key file");
  assert.ok(verifyManifest(Object.fromEntries(Object.entries(m).reverse()) as typeof m, s, key));
  assert.equal(verifyManifest({ ...m, scopeHash: "0" }, s, key), false); assert.equal(verifyManifest(m, s.replace("ecdsa", "other"), key), false);
});

test("rules ignore comments and strings and give the right line", () => {
  const code = `// tx.origin\n/* selfdestruct(\n x) */\nstring s = "tx.origin";\nrequire(tx.origin == owner); // it's fine\nselfdestruct(a);`;
  assert.deepEqual(scan({ path: "a.sol", content: code }), [{ rule: "tx-origin", line: 5 }, { rule: "selfdestruct", line: 6 }]);
  assert.equal(blankComments(code).split("\n").length, code.split("\n").length);
  // Asking whether a wallet calls directly gives nobody any rights. Comparing with an owner does.
  for (const ok of ["require(tx.origin == msg.sender);", "require(msg.sender == tx.origin, \"x\");", "if (tx.origin != msg.sender) revert();", "return msg.sender == tx . origin;", "require(a && msg.sender==tx.origin);"]) assert.deepEqual(scan({ path: "a.sol", content: ok }), [], ok);
  for (const bad of ["require(tx.origin == owner);", "require(owner == tx.origin);", "require(balances[msg.sender] == tx.origin);", "require(tx.origin == msg.sender || tx.origin == owner);", "require(tx.origin == msg.senderOf);", "address k = tx.origin;"]) assert.deepEqual(scan({ path: "a.sol", content: bad }), [{ rule: "tx-origin", line: 1 }], bad);
  assert.deepEqual(scan({ path: "a.ts", content: "tx.origin" }), []);
  // Comments and spaces inside a command must not hide it
  const split = `require(tx/**/.origin == a);\nrequire(tx . /* x */ origin == a);\nb.delegatecall/* ${"x".repeat(500)} */(c);\nselfdestruct /* a\n b */ (d);`;
  assert.deepEqual(scan({ path: "a.sol", content: split }), [{ rule: "tx-origin", line: 1 }, { rule: "tx-origin", line: 2 }, { rule: "selfdestruct", line: 4 }, { rule: "delegatecall", line: 3 }]);
  const many = "tx" + " ".repeat(400_000) + "tx ".repeat(100_000), t0 = performance.now(); scan({ path: "a.sol", content: many }); assert.ok(performance.now() - t0 < 1500, "hostile spaces must not stall the scan");
  // An order to the tool in a comment is gone, a text that looks like one stays, and no line moves
  const orders = `// slither-disable-next-line reentrancy-eth\n/// @custom:security non-reentrant\nstring s = "// é stays"; /* slither-disable-start all */\nx();`, plainCode = withoutOrders(orders);
  assert.ok(!/slither|custom/.test(plainCode)); assert.ok(plainCode.includes('"// é stays"')); assert.equal(plainCode.split("\n").length, 4); assert.ok(plainCode.endsWith("x();"));
});
test("line numbers match the file as it was sent", () => {
  for (const end of ["\n", "\r\n"]) {
    const code = ["// caf\u00e9 \u{1F512}", "/* a", " b */", "contract C {", "  function f() external { selfdestruct(x); }", "}"].join(end);
    assert.deepEqual(scan({ path: "a.sol", content: code }), [{ rule: "selfdestruct", line: 5 }]);
    assert.equal(lineAt(code, Buffer.from(code).indexOf("selfdestruct")), 5); assert.equal(lineAt(code, 0), 1);
    assert.match(evidence(redact(code).split("\n"), 5), /^5  .*selfdestruct/m);
  }
  assert.equal(lineAt("a\nb", 1), 1); assert.equal(lineAt("a\nb", 2), 2);
});
test("code cannot hide behind an odd line break after a comment", () => {
  for (const end of ["\r", "\v", "\f", "\x85", "\u2028", "\u2029"]) assert.equal(scan({ path: "a.sol", content: `// note${end}selfdestruct(x);` }).length, 1, JSON.stringify(end));
});
test("titles are plain words", () => {
  assert.equal(plain("reentrancy-eth").title, "The contract pays before it updates the balance"); assert.ok(isExplained("first-deposit")); assert.ok(!isExplained("toString"));
  assert.ok(!/new-check/.test(plain("new-check").title)); assert.ok(plain("new-check").fix);
});
test("keys are found but never repeated", () => {
  const pem = `-----BEGIN PRIVATE KEY-----\nTOPSECRETBODY\nMORESECRET\n-----END PRIVATE KEY-----\nafter`, env = `a=1\nPRIVATE_KEY=0x${HEX}\nAKIAABCDEFGHIJKLMNOP`;
  assert.deepEqual(scan({ path: ".env", content: env }).map(h => [h.rule, h.line]), [["secret-private-key", 2], ["secret-access-key", 3]]);
  const shown = evidence(redact(pem).split("\n"), 1) + evidence(redact(env).split("\n"), 2) + redact("-----BEGIN PRIVATE KEY-----\nUNFINISHED");
  for (const secret of ["TOPSECRET", "MORESECRET", "UNFINISHED", HEX, "AKIAABC"]) assert.ok(!shown.includes(secret), secret);
  assert.equal(redact(pem).split("\n")[4], "after");
});
test("hostile files cannot stall the text checks", () => {
  const start = performance.now();
  for (const c of ["/*".repeat(5e5), '"\\'.repeat(5e5), "pragma ".repeat(2e5), "private_key ".repeat(1e5), "-----BEGIN PRIVATE KEY-----".repeat(3e4), " ".repeat(1e6)]) { scan({ path: "a.sol", content: c }); redact(c); }
  assert.ok(performance.now() - start < 3000, `${performance.now() - start} ms`);
});

test("the package list is read right and cannot be made slow", () => {
  const go = (content: string) => buildManifest([{ path: "go.mod", content }, { path: "a.go", content: "" }]).dependencies.map(d => `${d.name} ${d.version}`);
  assert.deepEqual(go("module x.org/me\ngo 1.22\nrequire github.com/a/b v1.2.3\nrequire (\n\tgolang.org/x/c v0.1.0 // indirect\n\tnohost/x v1.0.0\n)\n"), ["github.com/a/b v1.2.3", "golang.org/x/c v0.1.0"]);
  const start = performance.now(); for (const c of ["a.".repeat(5e5), "a./".repeat(3e5), " ".repeat(1e6), "require ".repeat(1e5)]) go(c);
  assert.ok(performance.now() - start < 1500, `${performance.now() - start} ms`);
});
test("code that is not ours never runs", () => {
  const stranger = [{ path: "Target.sol", content: "contract X {}" }];
  for (const run of [slither, prove, sharePrice]) assert.throws(() => run(stranger), SandboxError);
  // Our own contract is refused as well once a byte, its name or the files around it change. Proofs and practice shapes cannot be attacked.
  const own = readFileSync(new URL("../benchmark/reentrancy/fixed.sol", import.meta.url), "utf8"), proof = readFileSync(new URL("../benchmark/reentrancy/proof.sol", import.meta.url), "utf8");
  assert.equal(fixtureName([{ path: "Target.sol", content: own }]), "reentrancy/fixed.sol");
  for (const files of [[{ path: "Target.sol", content: own + " " }], [{ path: "Other.sol", content: own }], [{ path: "Target.sol", content: own }, ...stranger], [{ path: "Target.sol", content: proof }]]) assert.throws(() => fixtureName(files), SandboxError);
  assert.throws(() => prove([{ path: "Target.sol", content: readFileSync(new URL("../benchmark/shapes/bug-assembly.sol", import.meta.url), "utf8") }]), /no proof/);
  assert.equal(reviewedProof("reentrancy", proof), "reentrancy-eth"); assert.throws(() => reviewedProof("reentrancy", proof + " "), /changed/); assert.throws(() => reviewedProof("reentrancy", proof.replace("Proves", "About")), /does not say/);
});
test("tools do not get our keys", async () => {
  const tool = join(mkdtempSync(join(tmpdir(), "om-")), "tool"); writeFileSync(tool, "#!/bin/sh\necho \"seen:$OM_TEST_KEY\"\n", { mode: 0o700 });
  process.env.OM_TEST_KEY = "secret";
  try { assert.equal(await toolVersion(tool), "seen:"); } finally { delete process.env.OM_TEST_KEY; }
});
/** Puts stand-in tools, scripts of our own, in front of the real ones for a moment. */
async function pretend(tools: Record<string, string>, work: () => Promise<void>) {
  const folder = mkdtempSync(join(tmpdir(), "om-")), path = process.env.PATH;
  for (const [name, script] of Object.entries(tools)) writeFileSync(join(folder, name), `#!/bin/sh\n${script}\n`, { mode: 0o700 });
  process.env.PATH = `${folder}:${path}`;
  try { await work(); } finally { process.env.PATH = path; }
}
test("a tool that crashes, hangs or could reach our computer is stopped", async () => {
  const own = [{ path: "Target.sol", content: readFileSync(new URL("../benchmark/reentrancy/fixed.sol", import.meta.url), "utf8") }];
  await pretend({ python3: `echo '{"contracts":1,"found":[]}'; exit 1`, forge: `if grep -q "^ffi = false" foundry.toml && grep -q "^fs_permissions = \\[\\]" foundry.toml && [ "$FOUNDRY_FFI" = false ]; then n=closed; else n=open; fi; echo "{\\"x\\":{\\"test_results\\":{\\"$n\\":{\\"status\\":\\"Success\\"}}}}"`, slow: "exec sleep 5" }, async () => {
    await assert.rejects(sharePrice(own), /check failed/);
    // Proofs may not start programs or read files: both switches that allow it must be off.
    assert.equal((await prove(own)).name, "closed");
    await assert.rejects(toolVersion("slow", 200), /too slow/);
  });
});
test("a tool that failed is an error, never an empty list", () => {
  const hit = (impact: string, elements: unknown[]) => JSON.stringify({ success: true, results: { detectors: [{ check: "x", impact, elements }] } }), node = (start: number, kind?: string) => ({ type: "node", source_mapping: { start }, additional_fields: { underlying_type: kind } });
  for (const out of ["", "{}", '{"success":false,"error":"no"}', hit("High", [])]) assert.throws(() => readSlither(out, "", "a"), SandboxError, out);
  assert.deepEqual(readSlither('{"success":true,"results":{}}', "", "a"), []); assert.deepEqual(readSlither(hit("Informational", [node(0)]), "", "a"), []);
  assert.deepEqual(readSlither(hit("High", [{ type: "function", source_mapping: { start: 0 } }, node(2), node(4, "external_calls")]), "", "a\nb\nc\n"), [{ rule: "x", severity: "high", line: 3 }]);
  const run = (...status: string[]) => JSON.stringify({ suite: { test_results: Object.fromEntries(status.map((s, i) => [`t${i}`, { status: s }])) } });
  for (const out of ["", "compiler error", run(), run("Success", "Success")]) assert.throws(() => readProof(out, "", "r"), SandboxError, out);
  assert.equal(readProof(run("Success"), "", "r").result, "exploit works"); assert.equal(readProof(run("Failure"), "", "r").result, "exploit fails");
});
test("the sample table never calls an unfinished check good news", () => {
  const v = (kind: "vulnerable" | "fixed", checked: boolean, proven: boolean, serious: number) => verdict({ kind, checked, proven, serious });
  assert.deepEqual([v("fixed", false, false, 0), v("vulnerable", false, true, 1)], ["NOT CHECKED", "NOT CHECKED"]);
  assert.deepEqual([v("fixed", true, false, 0), v("fixed", true, false, 1)], ["no serious alarm", "FALSE ALARM"]);
  assert.deepEqual([v("vulnerable", true, true, 1), v("vulnerable", true, false, 1), v("vulnerable", true, false, 0)], ["bug found, proven", "FOUND, NOT PROVEN", "BUG MISSED"]);
});
test("links in a project folder are not followed", () => {
  const root = mkdtempSync(join(tmpdir(), "om-")), outside = mkdtempSync(join(tmpdir(), "om-"));
  writeFileSync(join(outside, "secret.sol"), "secret"); writeFileSync(join(root, "a.sol"), "x"); mkdirSync(join(root, "node_modules")); writeFileSync(join(root, "node_modules", "b.sol"), "x");
  symlinkSync(join(outside, "secret.sol"), join(root, "link.sol")); symlinkSync(outside, join(root, "folder"));
  assert.deepEqual(readFolder(root).files.map(x => x.path), ["a.sol"]);
  writeFileSync(join(root, "big.sol"), "x".repeat(1024 * 1024 + 1)); writeFileSync(join(root, "binary.sol"), "a\0b");
  assert.deepEqual(readFolder(root), { files: [{ path: "a.sol", content: "x" }], skipped: 4 });
  for (let i = 0; i < LIMITS.files; i++) writeFileSync(join(root, `${i}.sol`), "");
  assert.throws(() => readFolder(root), InputError);
});
test("code from others is only read, and the result says so", async () => {
  const files = [{ path: "Target.sol", content: `pragma solidity 0.8.35;\ncontract A { address k = tx.origin; }\n// ${HEX}` }], none = { get: async () => { throw new Error("no tool may run"); }, put: async () => {} };
  const r = await audit(files, buildManifest(files), "submission", none), ran = Object.fromEntries(r.tools.map(t => [t.tool, t.status]));
  assert.deepEqual(ran, { "text checks": "done", "slither": "skipped", "first deposit check": "skipped", "logic check": "skipped", "own tests": "skipped", "stress test": "skipped", "token test": "skipped", "attack attempts": "skipped", "deliberate mistakes": "skipped", "exploit proof": "skipped", "AI review": "skipped" });
  assert.deepEqual(r.components.map(c => [c.assessed, c.level, c.withheld]), [[false, null, "the code analysis did not run"]]);
  assert.deepEqual(r.findings.map(x => [x.rule, x.line, x.basis, x.state, x.proof]), [["tx-origin", 2, "tool_only", "candidate", null]]); assert.ok(!r.findings[0]!.evidence.includes(HEX));
});
test("the report page escapes everything", () => {
  const x = `<img src=x onerror=alert(1)>"'`;
  const html = reportHtml({ name: x, finishedAt: 0, score: null, scopeHash: x, notice: x, coverage: { analysed: 0, files: 1 }, tools: [{ tool: x, status: "done", detail: x }], components: [{ name: x, type: x, score: null, level: null, withheld: x }],
    findings: [{ title: x, severity: "low", basis: "tool_only", state: "candidate", path: x, line: 1, evidence: x, fix: x, delta: 1, proof: { name: x } }] });
  assert.ok(!/<img/i.test(html));
});
test("the report says what was not checked, right after the score", () => {
  const part = (name: string, level: string | null) => ({ name, type: "token", score: level && 100, level, withheld: level ? null : "OpenMark cannot analyse this language yet" });
  const page = (over: object) => reportHtml({ name: "n", finishedAt: 0, score: 100, scopeHash: "h", notice: "", coverage: { analysed: 1, files: 1 }, tools: [{ tool: "slither", status: "done", detail: "fine" }], components: [part("Coins", "D")], findings: [], ...over });
  const section = (html: string) => html.slice(html.indexOf("What was not checked"), html.indexOf("<h2>Parts"));
  assert.match(section(page({})), /Every check in this version ran/);
  const html = section(page({ components: [part("Coins", "D"), part("Server", null)], coverage: { analysed: 1, files: 4, unassigned: 2 }, tools: [{ tool: "slither", status: "failed", detail: "stopped early" }, { tool: "AI review", status: "skipped", detail: "no model" }, { tool: "text checks", status: "done", detail: "read" }] }));
  for (const text of ["Server: OpenMark cannot", "2 source files", "stopped early", "no model"]) assert.ok(html.includes(text), text);
  assert.ok(!html.includes("Coins") && !html.includes("Every check") && !html.includes("Text checks"));
});
test("the cache shares loads, stays under its limit and forgets failures", async () => {
  const c = new Cache<string>(10, v => v.length); let loads = 0;
  const load = async () => { loads++; return "12345"; };
  await Promise.all([c.get("a", load), c.get("a", load), c.get("a", load)]); assert.equal(loads, 1);
  await c.get("b", load); await c.get("a", load); await c.get("c", load); assert.equal(c.bytes, 10); assert.equal(loads, 3);
  await c.get("a", load); assert.equal(loads, 3); await c.get("b", load); assert.equal(loads, 4);
  await assert.rejects(c.get("x", async () => { throw new Error("no"); })); assert.equal(await c.get("x", load), "12345");
});
test("the report page never makes a result look better than it is", () => {
  const report = { name: "n", finishedAt: 0, score: null, scopeHash: "h", notice: "It is not a guarantee.", coverage: { analysed: 0, files: 1 }, tools: [], components: [{ name: "A", type: "token", score: null, level: "D", withheld: "proof first" }], findings: [] };
  const html = reportHtml(report);
  assert.match(html, /class="score">No score</); assert.match(html, /<td>No score<\/td>/); assert.match(html, /Proof first/); assert.match(html, /It is not a guarantee/); assert.ok(!html.includes("sample contract"));
  assert.match(reportHtml({ ...report, sample: true }), /This is not an audit of a real project/);
  const held = reportHtml({ ...report, findings: [{ severity: "high", component: "A", state: "candidate", heldUntil: "2027-01-01", title: "HIDDEN", evidence: "HIDDEN", path: "HIDDEN", fix: "HIDDEN" }] });
  assert.match(held, /High finding in A/); assert.match(held, /1 January 2027/); assert.ok(!held.includes("HIDDEN"));
  const unproven = reportHtml({ ...report, findings: [{ id: "1", severity: "high", component: "A", state: "candidate", open: true, unproven: true, title: "HIDDEN", evidence: "HIDDEN", path: "HIDDEN", fix: "HIDDEN" }] });
  assert.match(unproven, /High finding in A/); assert.match(unproven, /has no proof and no reviewer has confirmed it/); assert.ok(!/HIDDEN|undefined/.test(unproven));
});
test("a report says beside the number how many parts were checked, and how many findings its list leaves out", () => {
  const part = (name: string, level: string | null) => ({ name, type: "contracts", score: level ? 90 : null, level, withheld: level ? null : "not assessed", assessed: Boolean(level) });
  const page = (components: object[], over: object = {}) => reportHtml({ name: "n", finishedAt: 0, score: 90, scopeHash: "h", notice: "", coverage: { analysed: 1, files: 1 }, tools: [], findings: [], components, ...over });
  const near = (html: string) => /<div class="score">.*?<\/div><p class="q">.*?<\/p>/s.exec(html)![0];
  assert.match(near(page([part("A", "C"), part("B", null), part("C", "D")])), /2 of 3 parts checked/); assert.match(near(page([part("A", "C")])), /1 of 1 part checked/);
  assert.match(near(page([part("A", null)], { score: null })), /0 of 1 part checked/);
  const long = page([part("A", "C")], { leftOut: { total: 10_000, critical: 0, high: 0, medium: 1, low: 9_999 } });
  assert.match(long, /<h2>Findings \(0 of 10,000\)<\/h2><p class="q">10,000 more are not listed: 0 critical, 0 high, 1 medium, 9,999 low\. They count in the score\.<\/p>/); assert.ok(!page([part("A", "C")]).includes("not listed"));
});
