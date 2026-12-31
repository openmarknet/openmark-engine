import type { Manifest, SourceFile } from "./manifest.ts";
import { evidence, type Hit, LOGIC_RULES, plain, redact, ruleInfo, RULES_VERSION, scan, STRESS_RULES, TOKEN_RULES } from "./rules.ts";
import { aim } from "./aim.ts";
import { attempts, breaking, BREAKS, hasBox, hasProof, logic, mayHoldToken, project, prove, repeat, SandboxError, sharePrice, slither, stress, tokenTest, toolVersion, type Attempts, type Broken, type Project, type Proof, type Saved, type SlitherHit, type Stress, type TokenLook, type Tokens } from "./sandbox.ts";
import { connect, ModelError, settings, type Ask } from "./model.ts";
import { REVIEW_MS, review, type Opinion } from "./review.ts";
import { isSerious, type Basis, type Severity, type State } from "./score.ts";
import { sha256 } from "./manifest.ts";
import { sentence, verdict } from "./repeat.ts";
import { onlyTests } from "./repo.ts";

export type Origin = "submission" | "benchmark";
export type FoundRow = { component: string; rule: string; title: string; severity: Severity; basis: Basis; state: State; path: string; line: number; evidence: string; fix: string; proof: Proof | null; review: Opinion | null };
export type ToolRun = { tool: string; status: "done" | "failed" | "skipped"; detail: string; ms: number };
export type PartRow = { name: string; type: string; files: number; assessed: boolean; level: "C" | "D" | null; withheld: string | null };
export type Result = { findings: FoundRow[]; tools: ToolRun[]; components: PartRow[]; tokens: TokenLook[]; attacks: Saved[] };
export type ToolCache = { get(key: string): Promise<unknown>; put(key: string, value: unknown): Promise<void> };

const FIRST_DEPOSIT = "first deposit check", LOGIC = "logic check";
const IN_A_TEST = "A contract can behave differently on a real chain than in a test";
const NO_SANDBOX = "Not run. Compiling or running submitted code needs the sandbox, which is not set up yet.";
/** Why other people's code has no number. The words name only what is really missing. */
const noScore = (reviewed: boolean, attacked: boolean) => `no score yet, because ${reviewed && attacked ? "OpenMark does not give scores for other people's code yet" : reviewed ? "a score needs an attack test, and none has run" : attacked ? "a score needs the AI review, and it has not run" : "a score needs the AI review and an attack test, and neither has run"}`;
/** The models for one audit. Null when no model is connected. */
export function models(used: { in: number; out: number }): Ask | null { const s = settings(); return process.env.OPENMARK_AI === "on" && !("missing" in s) ? connect(s, used) : null; }
const count = (n: number, one: string, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const PROJECT_VERSION = "6", STRESS_VERSION = "10", TOKEN_VERSION = "6", ATTEMPT_VERSION = "3", BREAK_VERSION = "1", HIGH_COST = 3000, MOST_ATTACKS = 24;
export const AI_UNTIL = 1_620_000; // A worker stops an audit with an AI review after 1,650 seconds, so the review only gets what is left. More attacks than these are kept without their steps, so they count as not repeated.
/** What went wrong, for our log. Only our own words: the text of any other error can hold code or keys from the project. */
const trouble = (e: unknown) => e instanceof SandboxError || e instanceof ModelError ? e.message : `an unexpected error (${e instanceof Error ? e.constructor.name : typeof e})`;
const breathe = () => new Promise<void>(r => setImmediate(r));

/** One bug, one finding. An attack that only works by calling a function again while it is still paying is the proof for the lead that says "this function pays before it writes".
 *  The lead stays, because it names the cause and the repair, and takes the proof over. With two such leads in the function nobody knows which one it was, so both stay as they are. */
export function joinProven(found: Map<string, FoundRow>, files: SourceFile[]): void {
  for (const [key, hit] of [...found]) {
    if (hit.rule !== "stranger-profit" || hit.proof?.result !== "exploit works") continue;
    const inside = hit.proof.steps?.map(s => /^The attacker calls ([A-Za-z_$][\w$]*)\(.*, then calls again while the contract is still paying\.$/.exec(s)?.[1]).filter(Boolean) ?? []; if (inside.length !== 1) continue;
    const leads = [...found.values()].filter(f => (f.rule === "reentrancy-eth" || f.rule === "reentrancy-no-eth") && f.path === hit.path && !f.proof), aims = aim(files, leads.map(f => ({ path: f.path, line: f.line })), [{ path: hit.path, name: hit.proof!.name }]);
    const fit = leads.filter((_, i) => aims[i]!.some(a => a.fns.length === 1 && a.fns[0] === inside[0])); if (fit.length !== 1) continue;
    fit[0]!.proof = hit.proof; if (fit[0]!.severity !== "high") fit[0]!.severity = "high"; found.delete(key);
  }
}

export async function audit(files: SourceFile[], manifest: Manifest, origin: Origin, cache: ToolCache, now: (step: string) => void = () => {}, ai: { ask: Ask | null; wanted: boolean } = { ask: null, wanted: false }, earlier: Saved[] = []): Promise<Result> {
  const began = performance.now(), tools: ToolRun[] = [], found = new Map<string, FoundRow>(), redacted = new Map<string, string[]>();
  const owner = new Map(manifest.components.flatMap(c => c.paths.map(p => [p, c.name] as const))), byPath = new Map(files.map(f => [f.path, f.content]));
  const tests = onlyTests(files.map(f => f.path)), solidity = tests ? [] : files.filter(f => f.path.endsWith(".sol")), none = solidity.length ? null : `There is no Solidity code in this project${tests ? " apart from tests" : ""}.`;
  const step = async <T>(tool: string, work: () => Promise<[string, T]>): Promise<T | null> => {
    const start = performance.now();
    try { const [detail, out] = await work(); tools.push({ tool, status: "done", detail, ms: Math.round(performance.now() - start) }); return out; }
    catch (e) { console.error(`${tool}:`, trouble(e)); tools.push({ tool, status: "failed", detail: "The tool stopped before it finished, so its part was not checked.", ms: Math.round(performance.now() - start) }); return null; }
  };
  const add = (path: string, line: number, rule: string, severity: Severity, title: string, fix: string, proof: Proof | null = null, opinion: Opinion | null = null) => {
    const key = `${rule}\0${path}\0${line}`;
    if (found.has(key)) return;
    let text = redacted.get(path);
    if (text === undefined) redacted.set(path, (text = redact(byPath.get(path)!).split("\n")));
    found.set(key, { component: owner.get(path) ?? "Other files", rule, title, severity, basis: opinion ? "model_only" : "tool_only", state: "candidate", path, line, evidence: evidence(text, line), fix, proof, review: opinion });
  };

  /** The logic check speaks last. Where it knows more about a line, the weaker words of another tool go. */
  const addLogic = (hits: (SlitherHit & { path: string })[]) => { for (const h of hits) { for (const weak of LOGIC_RULES[h.rule] ?? []) found.delete(`${weak}\0${h.path}\0${h.line}`); const { title, fix } = plain(h.rule); add(h.path, h.line, h.rule, h.severity, title, fix); } };
  const late: string[] = []; now("text checks");
  const read = await step("text checks", async () => {
    let since = 0;
    for (const f of files) {
      let hits: Hit[]; try { hits = scan(f); } catch (e) { hits = (e as { hits?: Hit[] }).hits!; if (!hits) throw e; late.push(f.path); }
      for (const h of hits) { if (tests && f.path.endsWith(".sol") && !h.rule.startsWith("secret-")) continue; const r = ruleInfo.get(h.rule)!; add(f.path, h.line, h.rule, r.severity, r.title, r.fix); }
      // A large audit must not keep the web server from answering.
      if ((since += f.content.length) > 256 * 1024) { since = 0; await breathe(); }
    }
    return [`${count(files.length, "file")} read, ${ruleInfo.size} rules, version ${RULES_VERSION}${late.length ? `. Left out: a part of ${late.slice(0, 3).join(", ")}${late.length > 3 ? ` and ${late.length - 3} more` : ""} (took too long to read)` : ""}`, true];
  });

  const aware = (list: { path: string; line: number }[]) => { const { title, fix } = plain("test-aware"); for (const p of list) add(p.path, p.line, "test-aware", "medium", title, fix); };

  /** Level C: the project's own tests, then an attacker who plays against every contract. */
  const strained = async (): Promise<ToolRun[]> => {
    const left = (detail: string): ToolRun[] => ["own tests", "stress test"].map(tool => ({ tool, status: "skipped", detail, ms: 0 }));
    if (!seen?.checked.length) return left(`Not run. ${none ?? "The code did not compile."}`);
    now("stress test");
    const start = performance.now(), key = sha256(["stress", STRESS_VERSION, manifest.scopeHash].join("\n"));
    try {
      const saved = (await cache.get(key)) as Stress | undefined; strain = saved ?? await stress(files);
      // A run cut short by the clock counts, but the next one may do better.
      if (!saved && !strain.own?.broke && !strain.tried.some(t => t.short) && !Object.values(strain.left).some(r => r.includes("in time"))) await cache.put(key, strain);
    } catch (e) { console.error("stress:", trouble(e)); return left("").map(t => ({ ...t, status: "failed", detail: "The tool stopped before it finished, so its part was not checked." })); }
    const ms = Math.round(performance.now() - start), { own, tried, left: rest, hits } = strain, out = Object.entries(rest).filter(([, r]) => r !== "has no function that changes anything").map(([k, r]) => `${k.slice(k.lastIndexOf(":") + 1)} (${r})`), quiet = tried.flatMap(t => [...t.quiet, ...t.skipped].map(f => `${t.name}.${f}`));
    for (const h of hits) { const r = STRESS_RULES[h.rule]; add(h.path, h.line, r.rule, r.severity, r.title, r.fix, { name: h.contract, rule: r.rule, result: "exploit works", environment: "stress test", steps: h.steps }); }
    aware(strain.wary);
    const few = (list: string[]) => `${list.slice(0, 4).join(", ")}${list.length > 4 ? ` and ${list.length - 4} more` : ""}`;
    return [
      !own ? { tool: "own tests", status: "skipped", detail: "Not run. The project came without Foundry tests.", ms: 0 } : own.broke ? { tool: "own tests", status: "failed", detail: "The tests of the project did not build or did not finish in 20 seconds.", ms }
        : { tool: "own tests", status: "done", detail: `${own.passed} passed, ${own.failed} failed${own.failed ? `: ${few(own.names)}` : ""}`, ms },
      tried.length ? { tool: "stress test", status: "done", detail: `${count(tried.length, "contract")} attacked in ${tried.reduce((n, t) => n + t.tries, 0).toLocaleString("en-GB")} random runs${tried.some(t => t.short) ? ", fewer than planned because the time ran out" : ""}${quiet.length ? `. Never worked for a stranger or could not be called: ${few(quiet)}` : ""}. ${IN_A_TEST}${out.length ? `. Left out: ${few(out)}` : ""}`, ms }
        : { tool: "stress test", status: "skipped", detail: `Not run. ${out.length ? `Left out: ${few(out)}` : "There is no contract to deploy"}`, ms: 0 },
    ];
  };

  /** Several attacks on every serious lead that no attack has confirmed yet. One that works becomes a finding with its steps. One that fails proves nothing, so the lead stays as it is. */
  let chased: Attempts | null = null;
  const chase = async (): Promise<ToolRun> => {
    const tool = "attack attempts", skip = (detail: string): ToolRun => ({ tool, status: "skipped", detail: `Not run. ${detail}`, ms: 0 }), start = performance.now(), s = strain as Stress | null;
    if (!seen?.checked.length) return skip(none ?? "The code did not compile.");
    const serious = [...found.values()].filter(f => isSerious(f) && f.path.endsWith(".sol") && f.proof?.result !== "exploit works"); if (!serious.length) return skip("There is no serious lead to attack.");
    if (!s?.tried.length) return skip("The stress test could not start a contract of this project.");
    now(tool);
    try {
      // Two leads in one function are one target.
      const every = aim(files, serious.map(f => ({ path: f.path, line: f.line })), s.tried), seenAims = new Set<string>(), aims = every.filter(x => x.length && !seenAims.has(JSON.stringify(x)) && seenAims.add(JSON.stringify(x))), lost = every.filter(x => !x.length).length;
      if (!aims.length) return skip("No function that our test can call leads to the serious leads.");
      const key = sha256(["attempts", ATTEMPT_VERSION, STRESS_VERSION, manifest.scopeHash, JSON.stringify(aims)].join("\n")), saved = (await cache.get(key)) as Attempts | undefined; chased = saved ?? await attempts(files, aims);
      if (!saved && !chased.short && !Object.values(chased.left).some(r => r.includes("in time"))) await cache.put(key, chased);
      for (const h of chased.hits) { const r = STRESS_RULES[h.rule]; add(h.path, h.line, r.rule, r.severity, r.title, r.fix, { name: h.contract, rule: r.rule, result: "exploit works", environment: "stress test", steps: h.steps }); }
      const done = chased.leads.filter(l => l.tried), out = Object.entries(chased.left).map(([k, r]) => `${k.slice(k.lastIndexOf(":") + 1)} (${r})`), over = chased.leads.length - done.length - new Set(Object.keys(chased.left)).size;
      const more = [lost && `${count(lost, "lead")} that no function leads to`, over > 0 && `${count(over, "lead")} over our limit`, ...out].filter(Boolean);
      return { tool, status: done.length ? "done" : "failed", detail: `${count(done.length, "serious lead")} attacked, ${count(done.reduce((n, l) => n + l.tried, 0), "attack")} tried, ${done.filter(l => l.worked).length} worked${chased.short ? ", some with fewer runs than planned because the time ran out" : ""}${more.length ? `. Left out: ${more.join(", ")}` : ""}`, ms: Math.round(performance.now() - start) };
    } catch (e) { console.error("attack attempts:", trouble(e)); return { tool, status: "failed", detail: "The tool stopped before it finished, so its part was not checked.", ms: Math.round(performance.now() - start) }; }
  };

  /** Breaks the code on purpose to see whether the project's own tests notice. A fact for the reader: it makes no finding and no score. */
  const sabotage = async (): Promise<ToolRun> => {
    const tool = "deliberate mistakes", skip = (detail: string): ToolRun => ({ tool, status: "skipped", detail: `Not run. ${detail}`, ms: 0 }), start = performance.now(), own = (strain as Stress | null)?.own;
    if (none) return skip(none); if (!own) return skip("The project came without Foundry tests."); if (own.broke || own.failed || !own.passed) return skip("This needs tests that all pass.");
    now(tool);
    try {
      const key = sha256(["breaking", BREAK_VERSION, manifest.scopeHash].join("\n")), saved = (await cache.get(key)) as Broken | undefined, r = saved ?? await breaking(files); if (!saved && r.done.length) await cache.put(key, r);
      if (!r.done.length) return skip("There was no time or no place for it.");
      const missed = r.done.filter(d => !d.noticed), few = missed.slice(0, 4).map(d => `${d.path.split("/").at(-1)} line ${d.line} (${BREAKS[d.kind]})`);
      return { tool, status: "done", detail: `${r.done.length - missed.length} of ${count(r.done.length, "deliberate mistake")} ${r.done.length === 1 ? "was" : "were"} noticed by the project's own tests${few.length ? `. Not noticed: ${few.join(", ")}${missed.length > 4 ? ` and ${missed.length - 4} more` : ""}` : ""}`, ms: Math.round(performance.now() - start) };
    } catch (e) { console.error("deliberate mistakes:", trouble(e)); return { tool, status: "failed", detail: "The tool stopped before it finished, so its part was not checked.", ms: Math.round(performance.now() - start) }; }
  };

  /** The attacks that worked on an earlier version, played again on this one. Without such an attack the report does not mention it. */
  const repeated = async (): Promise<ToolRun[]> => {
    const tool = "repeated attack", s = strain as Stress | null; if (!earlier.length) return [];
    if (!hasBox || !seen?.checked.length) return [{ tool, status: "skipped", detail: hasBox ? `Not run. ${none ?? "The code did not compile."}` : NO_SANDBOX, ms: 0 }];
    now(tool); const start = performance.now();
    try {
      const played = await repeat(files, earlier), all = earlier.map((a, i) => verdict(a, played[i]!, s));
      for (const v of all) if (v.state === "works" && !v.known) { const h = v.hit, r = STRESS_RULES[h.rule]; add(h.path, h.line, r.rule, r.severity, r.title, r.fix, { name: h.contract, rule: r.rule, result: "exploit works", environment: "stress test", steps: h.steps }); }
      return [{ tool, ...sentence(all), ms: Math.round(performance.now() - start) }];
    } catch (e) { console.error("repeated attack:", trouble(e)); return [{ tool, status: "failed", detail: "The tool stopped before it finished, so its part was not checked.", ms: Math.round(performance.now() - start) }]; }
  };

  /** Buys and sells the project's tokens while the owner tries every function. The list of powers goes into the report as it is, and only what can hurt a holder becomes a finding. */
  const traded = async (): Promise<ToolRun> => {
    const skip = (detail: string): ToolRun => ({ tool: "token test", status: "skipped", detail: `Not run. ${detail}`, ms: 0 });
    if (!seen?.checked.length) return skip(none ?? "The code did not compile.");
    if (!mayHoldToken(files)) return skip("There is no token in this project.");
    now("token test");
    const start = performance.now(), key = sha256(["token", TOKEN_VERSION, manifest.scopeHash].join("\n")); let r: Tokens;
    try { const saved = (await cache.get(key)) as Tokens | undefined; r = saved ?? await tokenTest(files); if (!saved && !Object.values(r.left).some(x => x.includes("in time"))) await cache.put(key, r); }
    catch (e) { console.error("token test:", trouble(e)); return { ...skip(""), status: "failed", detail: "The tool stopped before it finished, so its part was not checked." }; }
    tokens = r.tokens;
    const out = Object.entries(r.left).map(([k, x]) => `${k.slice(k.lastIndexOf(":") + 1)} (${x})`).join(", "), percent = (n: number) => `${Math.round(n / 100)}%`;
    aware(r.wary);
    for (const t of [...tokens, ...r.suspects]) {
      const tell = (kind: keyof typeof TOKEN_RULES, line: number, steps: string[]) => { const x = TOKEN_RULES[kind]; add(t.path, line, x.rule, x.severity, x.title, x.fix, { name: t.name, rule: x.rule, result: "exploit works", environment: "token test", steps }); };
      if (!t.sells) tell("blocked", t.line, ["A buyer gets tokens from the exchange.", "One hour later the buyer tries to sell half of them.", `The sale is refused.${t.ownerSells ? " A sale by the owner works." : ""}`]);
      else {
        if (!t.later) tell("later", t.line, ["A buyer gets tokens from the exchange.", "One hour later a sale works.", "After 30 days the same sale is refused."]);
        if (t.cost >= HIGH_COST) tell("costly", t.line, ["A buyer gets tokens from the exchange.", "The buyer sells half of them.", `${percent(t.cost)} of the tokens never arrive at the exchange.`]);
      }
      for (const p of t.powers) {
        const who = p.anyone ? "Anyone" : "The owner", end = { 1: "Now none of our buyers can sell.", 2: "Now this buyer cannot sell. Another buyer still can.", 3: `Now a sale costs ${percent(p.cost)} of the tokens.`, 4: "Tokens are gone from the buyer's wallet, although the buyer did nothing.", 11: "Tokens are gone from the trading pool, although nobody bought any." }[p.kind as 1];
        if (!end || (p.kind === 3 && p.cost < HIGH_COST)) continue;
        const steps = ["A buyer gets tokens from the exchange.", `${who} calls ${p.call}.`, end];
        if (p.after) tell("after", p.line, ["The owner gives up ownership.", `The same wallet still calls ${p.call}.`, steps[2]!]);
        tell(p.kind as 1, p.line, steps);
      }
    }
    return tokens.length ? { tool: "token test", status: "done", detail: `${count(tokens.length, "token")} bought and sold, ${count(tokens.reduce((n, t) => n + new Set(t.powers.filter(p => !p.anyone).map(p => p.kind)).size, 0), "owner power")} seen${tokens.some(t => t.skipped.length) ? `. Could not be called: ${tokens.flatMap(t => t.skipped).slice(0, 4).join(", ")}` : ""}. ${IN_A_TEST}${out ? `. Left out: ${out}` : ""}`, ms: Math.round(performance.now() - start) }
      : skip(out ? `Left out: ${out}` : "There is no token in this project.");
  };

  let tokens: TokenLook[] = [], analysed = false, seen: Project | null = null, strain: Stress | null = null;
  if (origin === "benchmark") {
    const [hits, shares, logical] = await Promise.all([step("slither", async () => {
      const version = await toolVersion("slither"), key = sha256(["slither", version, "default, line of the statement", manifest.scopeHash].join("\n"));
      const kept = (await cache.get(key)) as SlitherHit[] | undefined, out = kept ?? await slither(files);
      if (!kept) await cache.put(key, out);
      return [`version ${version}${kept ? ", saved result" : ""}`, out];
    }), step(FIRST_DEPOSIT, async () => {
      const out = await sharePrice(files);
      return [`${out.contracts} ${out.contracts === 1 ? "contract" : "contracts"} followed from deposit to shares`, out];
    }), step(LOGIC, async () => {
      const out = await logic(files);
      return [`${count(out.contracts, "contract")} followed function by function, ${Object.keys(LOGIC_RULES).length} rules`, out];
    })]);
    analysed = hits !== null && shares !== null && logical !== null && read !== null;
    const cleared = new Set(logical?.cleared.map(c => `${c.rule}:${c.line}`)), leads: SlitherHit[] = [...(hits ?? []).filter(h => !cleared.has(`${h.rule}:${h.line}`)), ...(shares?.lines ?? []).map(line => ({ rule: "first-deposit", severity: "high" as const, line }))];
    for (const h of leads) { const { title, fix } = plain(h.rule); add(files[0]!.path, h.line, h.rule, h.severity, title, fix); }
    addLogic((logical?.hits ?? []).map(h => ({ ...h, path: files[0]!.path })));
    const serious = [...found.values()].filter(isSerious);
    // The attack also runs when the checks found nothing serious. Only then may a report say that no attack worked.
    if (serious.length || hasProof(files)) {
      const proof = await step("exploit proof", async () => { const p = await prove(files); return [`${p.result}, run on our own benchmark contract`, p]; });
      // A proof counts only for the kind of bug it was written for, and only when it is clear which finding that is.
      const same = serious.filter(f => f.rule === proof?.rule);
      if (proof?.result === "exploit works" && same.length === 1) Object.assign(same[0]!, { basis: "reproduced", state: "reproduced", proof });
    } else tools.push({ tool: "exploit proof", status: "skipped", detail: "No serious lead to prove.", ms: 0 });
  } else if (hasBox) {
    const start = performance.now();
    let version = "", kept = false, broken = false;
    if (solidity.length) now("slither");
    if (solidity.length) try {
      version = await toolVersion("slither");
      const key = sha256(["project", version, PROJECT_VERSION, manifest.scopeHash].join("\n")), saved = (await cache.get(key)) as Project | undefined;
      kept = Boolean(saved); seen = saved ?? await project(files);
      // Only a complete answer is kept. One that broke off or ran out of time may do better next time.
      if (!saved && seen.hits && seen.shares && seen.logic && !Object.values(seen.left).some(r => r.includes("in time"))) await cache.put(key, seen);
    } catch (e) { console.error("sandbox:", trouble(e)); broken = true; }
    const ms = Math.round(performance.now() - start), left = Object.entries(seen?.left ?? {}), read = seen as Project | null, all = solidity.length;
    const missing = left.length ? `. Left out: ${[...new Set(left.map(([, r]) => r))].map(r => { const n = left.filter(x => x[1] === r); return `${n.slice(0, 3).map(x => x[0]).join(", ")}${n.length > 3 ? ` and ${n.length - 3} more` : ""} (${r})`; }).join("; ")}` : "";
    // Which compiler read what, and which libraries were not sent and came from us. Those can differ from the ones the project really uses.
    const compilers = (p: Project | null) => { const v = Object.entries(p?.versions ?? {}); return `${v.length ? `, with Solidity ${v.map(([x, n]) => v.length > 1 ? `${x} (${count(n, "file")})` : x).join(", ")}` : ""}${p?.added.length ? `. Not sent, so added by us and possibly another version than yours: ${p.added.join(", ")}` : ""}${p?.aside.length ? `. ${count(p.aside.length, "file")} for tests and helpers compiled but not judged, such as ${p.aside[0]}` : ""}`; };
    const row = (tool: string, ok: boolean, detail: string): ToolRun => !all ? { tool, status: "skipped", detail: `Not run. ${none}`, ms: 0 }
      : broken || !ok ? { tool, status: "failed", detail: "The tool stopped before it finished, so its part was not checked.", ms }
      : !read!.checked.length ? { tool, status: "failed", detail: `None of the ${count(all, "file")} could be checked${missing}`, ms } : { tool, status: "done", detail: detail + missing, ms };
    tools.push(row("slither", Boolean(read?.hits), `version ${version}, ${(read?.checked.length ?? 0) - (read?.aside.length ?? 0)} of ${count(all, "file")} checked in the sandbox${kept ? ", saved result" : ""}${compilers(read)}`),
      row(FIRST_DEPOSIT, Boolean(read?.shares), `${count(read?.contracts ?? 0, "contract")} followed from deposit to shares`),
      row(LOGIC, Boolean(read?.logic), `${count(read?.contracts ?? 0, "contract")} followed function by function, ${Object.keys(LOGIC_RULES).length} rules`));
    tools.push(...await strained());
    tools.push(...await repeated());
    tools.push(await traded());
    const spot = tools.length;
    tools.push({ tool: "exploit proof", status: "skipped", detail: "Not run. Nobody has written an attack for this code yet.", ms: 0 });
    for (const h of [...(read?.hits ?? []), ...(read?.shares ?? []).map(p => ({ rule: "first-deposit", severity: "high" as const, ...p }))]) { const { title, fix } = plain(h.rule); add(h.path, h.line, h.rule, h.severity, title, fix); }
    addLogic(read?.logic ?? []);
    // Only now all leads are on the table.
    tools.splice(spot, 0, await chase(), await sabotage());
    joinProven(found, files);
    analysed = Boolean(read?.hits && read.shares && read.logic);
  } else tools.push({ tool: "slither", status: "skipped", detail: NO_SANDBOX, ms: 0 }, { tool: FIRST_DEPOSIT, status: "skipped", detail: NO_SANDBOX, ms: 0 }, { tool: LOGIC, status: "skipped", detail: NO_SANDBOX, ms: 0 }, { tool: "own tests", status: "skipped", detail: NO_SANDBOX, ms: 0 }, { tool: "stress test", status: "skipped", detail: NO_SANDBOX, ms: 0 }, { tool: "token test", status: "skipped", detail: NO_SANDBOX, ms: 0 }, { tool: "attack attempts", status: "skipped", detail: NO_SANDBOX, ms: 0 }, { tool: "deliberate mistakes", status: "skipped", detail: NO_SANDBOX, ms: 0 }, { tool: "exploit proof", status: "skipped", detail: NO_SANDBOX, ms: 0 }, ...await repeated());

  // The models speak last and can only add. What a tool found stays, whatever a model thinks of it.
  let reviewed = false;
  const spoke = async (): Promise<ToolRun> => {
    const skip = (why: string): ToolRun => ({ tool: "AI review", status: "skipped", detail: `Not run. ${why}`, ms: 0 }), start = performance.now(), ms = () => Math.round(performance.now() - start);
    if (origin === "benchmark" || !ai.ask) return skip("No AI model is connected yet.");
    if (!ai.wanted) return skip("It was not chosen for this audit.");
    if (none) return skip(none);
    now("AI review");
    try {
      // An attack that already worked is a fact. Nobody asks an AI whether it is real.
      const known = [...found.values()].filter(f => f.severity !== "low" && f.proof?.result !== "exploit works"), r = await review(files, known.map((f, i) => ({ id: `L${i + 1}`, path: f.path, line: f.line, title: f.title })), ai.ask, Math.max(60_000, Math.min(REVIEW_MS, AI_UNTIL - (performance.now() - began))));
      if (!r.read.length) return skip("There is no code apart from tests, or the files are too large.");
      known.forEach((f, i) => { const o = r.leads.get(`L${i + 1}`); if (!o) return; f.review = o; if (f.basis === "tool_only" && o.reviewer && o.skeptic === "stands" && o.judge === "stands") f.basis = "tool_and_model"; });
      // The same mistake at the same line stands in the report once. The tool's finding stays as it is, and the AI's opinion goes to it when it has none yet.
      let twice = 0;
      for (const c of r.claims) {
        const had = c.kind === "reentrancy" ? ["reentrancy-eth", "reentrancy-no-eth"].map(n => found.get(`${n}\0${c.path}\0${c.line}`)).find(Boolean) : undefined;
        if (!had) { add(c.path, c.line, `ai-${c.kind}`, c.severity, c.title, c.fix, null, c.opinion); continue; }
        twice++; if (!had.review?.skeptic) { had.review = c.opinion; if (had.basis === "tool_only" && c.opinion.skeptic === "stands" && c.opinion.judge === "stands") had.basis = "tool_and_model"; }
      }
      reviewed = !r.left.length && !r.late && !r.unchecked;
      const all = r.claims.length + r.refuted.length, more = [r.late && `${r.late} of the readings did not finish`, r.unchecked && `${count(r.unchecked, "point")} not judged in time and left out`, twice && `${twice} already found by a tool`, r.judged && `${r.judged} refuted by the AI judge`, r.overruled && `${r.overruled} kept by the AI judge against the skeptic`, r.dropped && `${count(r.dropped, "claim")} over our limit`, r.tests && `${count(r.tests, "test file")} not read`, r.libraries && `${count(r.libraries, "library file")} not read`, r.invalid && `${count(r.invalid, "claim")} rejected for pointing at no real line`, r.left.length && `left out for their size: ${r.left.slice(0, 3).join(", ")}${r.left.length > 3 ? ` and ${r.left.length - 3} more` : ""}`].filter(Boolean);
      return { tool: "AI review", status: "done", detail: `${count(r.read.length, "file")} read, ${count(all, "claim")} made, ${r.refuted.length - r.judged} refuted by the AI skeptic${more.length ? `. ${more.join(", ").replace(/^./, c => c.toUpperCase())}` : ""}`, ms: ms() };
    } catch (e) { console.error("AI review:", trouble(e)); return { tool: "AI review", status: "failed", detail: "The AI review stopped before it finished, so its part was not checked.", ms: ms() }; }
  };
  tools.push(await spoke());

  // Level C needs tests that all pass and an attack on every contract. The level says what was done, never that the code is good.
  const s = strain as Stress | null, built = Boolean(s?.own && !s.own.broke && s.own.passed && !s.own.failed && s.tried.length && !Object.keys(s.left).length);
  const language = new Map(manifest.files.map(f => [f.path, f.language]));
  const components = manifest.components.map(c => {
    const covered = c.paths.length > 0 && c.paths.every(p => language.get(p) === "Solidity"), out = c.paths.filter(p => late.includes(p) || (seen && !seen.checked.includes(p))).length, assessed = covered && analysed && read !== null && !out;
    const reason = covered && tests ? "it holds only tests, and those are not judged" : !covered ? "OpenMark cannot analyse this language yet" : !analysed || read === null ? "the code analysis did not run" : out ? `${out} of ${count(c.paths.length, "file")} could not be checked` : origin === "submission" ? noScore(reviewed, Boolean(s?.tried.length)) : null;
    return { name: c.name, type: c.type, files: c.paths.length, assessed, level: assessed ? (built ? "C" as const : "D" as const) : null, withheld: reason };
  });
  // What was found before goes with every later version, also when it failed here: an old bug can come back.
  const same = (a: Saved, b: Saved) => JSON.stringify([a.rule, a.path, a.contract, a.play?.steps]) === JSON.stringify([b.rule, b.path, b.contract, b.play?.steps]);
  const attacks = [...earlier, ...[...(s?.again ?? []), ...((chased as Attempts | null)?.again ?? [])].filter(a => !earlier.some(b => same(a, b)))].slice(0, 200).map((a, i) => i < MOST_ATTACKS ? a : { ...a, play: null });
  return { findings: [...found.values()], tools, components, tokens, attacks };
}
