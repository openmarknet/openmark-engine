// The only file that starts other programs. With OPENMARK_BOX set, every tool runs in the closed box (box/run.py), otherwise on this machine.
// Submitted code is never compiled or run outside the box: project() is the only way for it, and it refuses to work without the box.
// Our own benchmark contracts are the one exception, and only when their exact contents are on the list in benchmark/allowed.json.
import type { Aim } from "./aim.ts";
import { execFile, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256, type SourceFile } from "./manifest.ts";
import { blankComments } from "./rules.ts";

export class SandboxError extends Error {}
/** The tools print what the tested code wants them to print. That never becomes part of an error or a log, only a person who looks for a fault can switch it on. */
const said = (text: string) => { if (process.env.OPENMARK_DEBUG) console.error(text.slice(-2000)); };
const failed = (what: string, text: string) => { said(text); return new SandboxError(`${what} failed`); };
export type SlitherHit = { rule: string; severity: "high" | "medium" | "low"; line: number };
/** `rule` is the kind of bug the proof was written for. It proves nothing about any other finding. */
export type Proof = { name: string; rule: string; result: "exploit works" | "exploit fails"; environment: "fixture" | "stress test" | "token test"; steps?: string[] };

const SHARE_PRICE = fileURLToPath(new URL("./share_price.py", import.meta.url));
const LOGIC = fileURLToPath(new URL("./logic.py", import.meta.url));
const PROJECT = fileURLToPath(new URL("./project.py", import.meta.url));
const own = (name: string) => readFileSync(new URL(`./${name}`, import.meta.url), "utf8");
const allowed: Record<string, string> = JSON.parse(readFileSync(new URL("../benchmark/allowed.json", import.meta.url), "utf8"));
const names = new Map(Object.entries(allowed).map(([name, hash]) => [hash, name]));

const BOX = process.env.OPENMARK_BOX;
export const hasBox = Boolean(BOX);
/** One job for the box. It knows the tools by name and takes no commands. A box that refuses or stops a job is an error, never an empty result. */
function inBox(tool: "slither" | "shares" | "forge" | "project" | "versions", files: Record<string, string> = {}, script = ""): Promise<{ code: number; out: string; err: string }> {
  return new Promise((resolve, reject) => {
    const p = spawn(BOX!, [], { env: { PATH: process.env.PATH ?? "" }, stdio: ["pipe", "pipe", "ignore"], timeout: 180_000, killSignal: "SIGKILL" }), parts: Buffer[] = [];
    p.on("error", () => reject(new SandboxError("the box could not be reached"))); p.stdin.on("error", () => {}); p.stdout.on("data", (b: Buffer) => parts.push(b));
    p.on("close", () => {
      let a: any; try { a = JSON.parse(Buffer.concat(parts).toString()); } catch { return reject(new SandboxError("the box gave no answer")); }
      if (a.refused || a.stopped) return reject(new SandboxError(`the box stopped ${tool}: ${a.refused ?? a.stopped}`));
      resolve({ code: a.code, out: a.out, err: a.err });
    });
    p.stdin.end(JSON.stringify({ tool, files, script }));
  });
}

export function fixtureName(files: SourceFile[]): string {
  const name = files.length === 1 && files[0]!.path === "Target.sol" ? names.get(sha256(files[0]!.content)) : undefined;
  if (!name || name.endsWith("proof.sol")) throw new SandboxError("Only OpenMark's own benchmark contracts may run without a sandbox.");
  return name;
}

function run(command: string, args: string[], cwd: string, timeout = 60_000): Promise<{ code: number; out: string; err: string }> {
  // Nothing but the two values the tools need is passed on, so no key in our environment can reach them.
  const env = { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", FOUNDRY_FFI: "false" };
  return new Promise((resolve, reject) => execFile(command, args, { cwd, env, timeout, killSignal: "SIGKILL", maxBuffer: 8 * 1024 * 1024 }, (e, out, err) =>
    e && typeof e.code !== "number" ? reject(new SandboxError(`${command} could not finish: ${e.killed ? "too slow" : e.code}`)) : resolve({ code: typeof e?.code === "number" ? e.code : 0, out, err })));
}

function find(tool: string): string {
  const at = (process.env.PATH ?? "").split(delimiter).map(folder => join(folder, tool)).find(existsSync);
  if (!at) throw new SandboxError(`${tool} is not installed.`);
  return at;
}

async function workspace<T>(files: Record<string, string>, work: (folder: string) => Promise<T>): Promise<T> {
  const folder = mkdtempSync(join(tmpdir(), "openmark-"));
  try {
    for (const [name, text] of Object.entries(files)) { const at = join(folder, name); mkdirSync(join(at, ".."), { recursive: true }); writeFileSync(at, text); }
    return await work(folder);
  } finally { rmSync(folder, { recursive: true, force: true }); }
}

export const toolVersion = async (tool: string, timeout?: number) => { const r = BOX && tool === "slither" ? await inBox("versions") : await run(tool, ["--version"], tmpdir(), timeout); return r.out.trim().split("\n")[0]!; };

/** Tools give places in bytes. Counting the line breaks before one gives the line in the file as it was sent. The breaks of the last few files are kept, because one file can hold thousands of places. */
const breaks = new Map<string, number[]>();
export function lineAt(content: string, byte: number): number {
  let all = breaks.get(content);
  if (!all) {
    all = []; const bytes = Buffer.from(content); for (let at = bytes.indexOf(10); at >= 0; at = bytes.indexOf(10, at + 1)) all.push(at);
    if (breaks.size >= 8) breaks.delete(breaks.keys().next().value!); breaks.set(content, all);
  }
  let low = 0, high = all.length; while (low < high) { const mid = (low + high) >> 1; if (all[mid]! < byte) low = mid + 1; else high = mid; }
  return low + 1;
}
/** The statement that causes the problem says more than the function around it. */
function placeOf(elements: any[] = []): number {
  const nodes = elements.filter(e => e.type === "node");
  const at = nodes.find(e => e.additional_fields?.underlying_type === "external_calls") ?? nodes[0] ?? elements[0];
  if (typeof at?.source_mapping?.start !== "number") throw new SandboxError("slither gave a finding without a place.");
  return at.source_mapping.start;
}

/** Reads Slither's answer. An answer that says it failed, or is no answer, is an error and never an empty list. */
export function readSlither(out: string, err: string, content: string): SlitherHit[] {
  const start = out.indexOf("{"); let json: any = null; try { if (start >= 0) json = JSON.parse(out.slice(start)); } catch { /* no answer */ }
  if (!json?.success) throw failed("slither", String(json?.error ?? err));
  return (json.results?.detectors ?? []).flatMap((d: any) => {
    const severity = d.impact.toLowerCase();
    if (!["high", "medium", "low"].includes(severity)) return [];
    return [{ rule: d.check, severity, line: lineAt(content, placeOf(d.elements)) }];
  });
}
/** Slither obeys notes in comments that tell it to stay silent. So it gets the code without comments: only code may decide what is found. */
export const withoutOrders = (content: string) => blankComments(content, true);

export function slither(files: SourceFile[]): Promise<SlitherHit[]> {
  fixtureName(files);
  const code = withoutOrders(files[0]!.content);
  if (BOX) return inBox("slither", { "Target.sol": code }).then(({ out, err }) => readSlither(out, err, code));
  return workspace({ "Target.sol": code }, async folder => {
    const { out, err } = await run("slither", ["Target.sol", "--json", "-"], folder);
    return readSlither(out, err, code);
  });
}

/** Our own check for the first-deposit bug. It follows values through Slither's data, see share_price.py. */
export function sharePrice(files: SourceFile[]): Promise<{ contracts: number; lines: number[] }> {
  fixtureName(files);
  const read = ({ code, out, err }: { code: number; out: string; err: string }) => {
    if (code !== 0) throw failed("the first deposit check", err);
    const { contracts, found } = JSON.parse(out) as { contracts: number; found: number[] };
    return { contracts, lines: found.map(at => lineAt(files[0]!.content, at)) };
  };
  const input = { "Target.sol": files[0]!.content };
  return BOX ? inBox("shares", input, readFileSync(SHARE_PRICE, "utf8")).then(read) : workspace(input, async folder => read(await run("python3", ["-W", "ignore", SHARE_PRICE, "Target.sol"], folder)));
}

/** Follows money, permission, prices and signatures through whole functions, see logic.py. "cleared" are alarms of Slither that the code itself answers. */
export type Logic = { contracts: number; hits: SlitherHit[]; cleared: { rule: string; line: number }[] };
export function logic(files: SourceFile[]): Promise<Logic> {
  fixtureName(files);
  const code = files[0]!.content, read = ({ code: end, out, err }: { code: number; out: string; err: string }): Logic => {
    if (end !== 0) throw failed("the logic check", err);
    const a = JSON.parse(out) as { contracts: number; found: { rule: string; severity: SlitherHit["severity"]; at: number }[]; cleared: { rule: string; at: number }[] };
    return { contracts: a.contracts, hits: a.found.map(x => ({ rule: x.rule, severity: x.severity, line: lineAt(code, x.at) })), cleared: a.cleared.map(x => ({ rule: x.rule, line: lineAt(code, x.at) })) };
  };
  const input = { "Target.sol": code };
  return BOX ? inBox("shares", input, readFileSync(LOGIC, "utf8")).then(read) : workspace(input, async folder => read(await run("python3", ["-B", "-W", "ignore", LOGIC, "Target.sol"], folder)));
}

export type Place = { path: string; line: number };
export type Project = { checked: string[]; left: Record<string, string>; hits: (SlitherHit & Place)[] | null; contracts: number; shares: Place[] | null; logic: (SlitherHit & Place)[] | null; versions: Record<string, number>; added: string[]; aside: string[] };
const REASONS = new Set(["needs another version of the Solidity compiler", "imports a file that was not sent", "could not be compiled in time", "does not compile", "does not work with our checks"]);
const ADDED = /^(@openzeppelin\/contracts(-upgradeable)?|@chainlink\/contracts|@uniswap\/v[23]-(core|periphery)|solady|solmate|forge-std) \d{1,3}\.\d{1,3}\.\d{1,3}$/;
const BAD_NAME = "has a name the checks cannot use", PLAIN_NAME = /^(?!\.)[A-Za-z0-9_@.+\- ]{1,120}$/;
const usable = (path: string) => path.split("/").length <= 20 && path.split("/").every(p => PLAIN_NAME.test(p));

/** Reads the box's answer about a project. The code in there was hostile until proven otherwise, so nothing in the answer is taken on trust: every file and every reason has to be one we know. */
export function readProject(out: string, sent: Map<string, string>): Project {
  const bad = () => new SandboxError("the box gave an answer that makes no sense");
  let a: any; try { a = JSON.parse(out.trim().split("\n").at(-1)!); } catch { throw bad(); }
  if (!Array.isArray(a?.checked) || typeof a.left !== "object" || !a.left || !Number.isSafeInteger(a.contracts)) throw bad();
  const checked: string[] = [...new Set<string>(a.checked)], left = Object.entries(a.left as Record<string, string>);
  // Each file that was sent is either checked or left out with a reason, never neither and never both.
  if (checked.some(p => !sent.has(p) || Object.hasOwn(a.left, p)) || left.some(([p, r]) => !sent.has(p) || !REASONS.has(r)) || checked.length + left.length !== sent.size) throw bad();
  const versions = Object.entries((a.versions ?? {}) as Record<string, number>), added: unknown[] = Array.isArray(a.added) ? a.added : [];
  if (versions.some(([v, n]) => !/^0\.\d{1,2}\.\d{1,2}$/.test(v) || !Number.isSafeInteger(n) || n < 1) || versions.reduce((s, [, n]) => s + n, 0) !== checked.length || added.length > 20 || added.some(x => typeof x !== "string" || !ADDED.test(x))) throw bad();
  const aside = [...new Set<string>(a.aside ?? [])]; if (aside.some(p => !checked.includes(p)) || (aside.length > 0 && aside.length === sent.size)) throw bad();
  const place = (x: any): Place => { if (!sent.has(x?.path) || !Number.isSafeInteger(x.at) || x.at < 0) throw bad(); return { path: x.path, line: lineAt(sent.get(x.path)!, x.at) }; };
  const hit = (x: any) => {
    if (!["high", "medium", "low"].includes(x?.severity) || !/^[a-z0-9-]{1,80}$/.test(x.rule)) throw bad();
    return { rule: x.rule as string, severity: x.severity as SlitherHit["severity"], ...place(x) };
  };
  const list = <T>(x: any, one: (y: any) => T): T[] | null => { if (x === null) return null; if (!Array.isArray(x)) throw bad(); return x.map(one); };
  return { checked, left: Object.fromEntries(left), contracts: a.contracts, versions: Object.fromEntries(versions), added: added as string[], aside, shares: list(a.shares, place), logic: list(a.logic, hit), hits: list(a.hits, hit) };
}

/** The two files that say where imports lead and which library versions a project wants. They are read as data and never run. */
const hints = (files: SourceFile[]) => Object.fromEntries(files.filter(f => f.path === "remappings.txt" || f.path === "package.json").map(f => [f.path, f.content]));

/** Compiles and checks the Solidity files of a project we do not know, all in one box. */
export async function project(files: SourceFile[]): Promise<Project> {
  if (!BOX) throw new SandboxError("Code from others runs only in the sandbox.");
  const code = files.filter(f => f.path.endsWith(".sol")), sent = new Map(code.filter(f => usable(f.path)).map(f => [f.path, withoutOrders(f.content)]));
  const odd = Object.fromEntries(code.filter(f => !usable(f.path)).map(f => [f.path, BAD_NAME]));
  if (!sent.size) return { checked: [], left: odd, hits: [], contracts: 0, shares: [], logic: [], versions: {}, added: [], aside: [] };
  const script = readFileSync(SHARE_PRICE, "utf8").split('if __name__ == "__main__":')[0]! + `\nimport types\nlogic = types.ModuleType("logic")\nexec(json.loads(${JSON.stringify(JSON.stringify(readFileSync(LOGIC, "utf8")))}), logic.__dict__)\n` + own("compile.py") + "\n\n" + readFileSync(PROJECT, "utf8");
  const { code: end, out, err } = await inBox("project", { ...Object.fromEntries(sent), ...hints(files) }, script);
  if (end !== 0) throw failed("the project check", err);
  const r = readProject(out, sent);
  return { ...r, left: { ...r.left, ...odd } };
}

/** A proof runs only word for word as it was reviewed, and it has to say which kind of bug it proves. */
export function reviewedProof(folderName: string, text: string): string {
  const rule = /^\/\/ Proves: ([\w-]+)$/m.exec(text)?.[1];
  if (!rule) throw new SandboxError("The proof does not say which bug it proves.");
  if (allowed[`${folderName}/proof.sol`] !== sha256(text)) throw new SandboxError("The proof was changed since it was reviewed.");
  return rule;
}
export function readProof(out: string, err: string, rule: string): Proof {
  const line = out.split("\n").find(l => l.startsWith("{"));
  let answer: unknown; try { answer = JSON.parse(line!); } catch { throw failed("forge", err || out); }
  const tests = Object.values(answer as Record<string, any>).flatMap(s => Object.entries(s.test_results as Record<string, any>));
  if (tests.length !== 1) throw new SandboxError("The proof must hold exactly one test.");
  const [name, result] = tests[0]!;
  return { name, rule, result: result.status === "Success" ? "exploit works" : "exploit fails", environment: "fixture" };
}

/** True for our own test contracts that come with a reviewed attack, the fixed versions included. */
export function hasProof(files: SourceFile[]): boolean {
  try { return Boolean(allowed[`${fixtureName(files).split("/")[0]!}/proof.sol`]); } catch { return false; }
}

/** For our own tests: runs one test file against one of our own contracts in the box and gives back what Foundry says. */
export const runForge = async (contract: string, script: string) => (await inBox("forge", { "src/Target.sol": contract, "test/Exploit.t.sol": script })).out;

export function prove(files: SourceFile[]): Promise<Proof> {
  const folderName = fixtureName(files).split("/")[0]!;
  if (!allowed[`${folderName}/proof.sol`]) throw new SandboxError("There is no proof for this contract.");
  const proof = readFileSync(new URL(`../benchmark/${folderName}/proof.sol`, import.meta.url), "utf8"), rule = reviewedProof(folderName, proof);
  const input = { "src/Target.sol": files[0]!.content, "test/Proof.t.sol": proof, "foundry.toml": "[profile.default]\nffi = false\nfs_permissions = []\n" };
  if (BOX) return inBox("forge", input).then(({ out, err }) => readProof(out, err, rule));
  return workspace(input, async folder => {
    const { out, err } = await run("forge", ["test", "--json", "--offline", "--use", find("solc")], folder);
    return readProof(out, err, rule);
  });
}

/** The kinds of attack, numbered as in stress.sol and STRESS_RULES. */
export type Rule = 1 | 2 | 3 | 4 | 5 | 6 | 7;
export type StressHit = Place & { rule: Rule; contract: string; steps: string[] };
export type Stress = { own: { passed: number; failed: number; names: string[]; broke: boolean } | null; tried: { path: string; name: string; tries: number; /** The time ended before all runs were done. */ short?: true; quiet: string[]; worked: string[]; skipped: string[] }[]; left: Record<string, string>; hits: StressHit[]; again: Saved[]; wary: Place[] };
/** Everything needed to play an attack once more: the functions and views of the contract it was found in, and each call as it was sent. It is stored next to the audit and never shown. */
export type Play = { target: string; people?: string[]; fund: boolean; eth: boolean; fns: { id: string; name: string; pays: boolean; kinds: string; deep: number }[]; asks: string[]; totals: string[]; steps: { kind: number; fn: number; r: string; value: string; data: string; more: string }[] };
/** play is null when the attack did not work from its record alone. It is kept even so, because the next version must not look repaired only for that. */
export type Saved = { rule: Rule; path: string; contract: string; play: Play | null };
export type Played = { path: string; owner: boolean; token: boolean; asks: boolean; money: boolean; usable: boolean[]; hit: StressHit | null };
/** Contracts that ask the test tools for something or change our test. Only a bad result of theirs means anything. */
const LOOKS = "looks for signs of a test, so its result does not count";
const readWary = (a: any, sent: Map<string, string>): Place[] => {
  const list: unknown = a.wary ?? []; if (!Array.isArray(list) || list.length > 12) throw new SandboxError("the box gave an answer that makes no sense");
  return list.map(k => { const at = String(k).lastIndexOf(":"), path = String(k).slice(0, at), name = String(k).slice(at + 1), text = sent.get(path); if (text === undefined || !WORD.test(name) || a.left[k] !== LOOKS) throw new SandboxError("the box gave an answer that makes no sense"); return { path, line: functionLine(text, name, "") }; });
};
const TRIES = 24_000, WHY_NOT = new Set(["needs a library that is deployed first", "needs start values the test cannot guess", "has no function that changes anything", "has only functions that need lists or structs", "has only functions whose arguments the test cannot make", "was over the limit of 12 contracts", "did not accept any of our start values", "could not be tested in time", LOOKS]);
const WORD = /^[A-Za-z_$][\w$]{0,120}$/, WHO: Record<string, string> = { me: "its own address", target: "the contract's address", coin: "the token's address", owner: "the owner's address", saver: "the saver's address", other: "an empty address", text: "a text", list: "a list", struct: "a group of values" };

/** 1500000000000000000 becomes "1.5 ETH", and 1 stays "1 wei". */
export function amount(text: string, unit = "ETH"): string {
  const n = BigInt(text); if (n === 0n) return `0 ${unit}`; if (n < 10n ** 13n) return unit === "ETH" ? `${n} wei` : `${n} of the smallest unit`;
  const cut = (n + 5n * 10n ** 11n) / 10n ** 12n, rest = String(cut % 1_000_000n).padStart(6, "0").replace(/0+$/, "");
  return `${cut / 1_000_000n}${rest ? `.${rest}` : ""} ${unit}`;
}
const argument = (a: string) => { if (WHO[a]) return WHO[a]!; if (!/^\d{1,78}$/.test(a)) throw new SandboxError("the box gave an answer that makes no sense"); const n = BigInt(a); return n === 2n ** 256n - 1n ? "the largest number" : n >= 10n ** 15n && n % 10n ** 13n === 0n && n < 10n ** 24n ? `${amount(a, "").trim()} (18 decimals)` : a.length > 24 ? `${a.slice(0, 6)}... (${a.length} digits)` : a; };

/** The line where a function of a contract starts. The same name may stand in several contracts of one file, so the search begins at the contract. */
export function functionLine(text: string, contract: string, fn: string): number {
  const code = blankComments(text), at = Math.max(0, code.search(new RegExp(`\\b(?:contract|library)\\s+${contract.replace(/\$/g, "\\$")}\\b`))), name = fn.replace(/\$/g, "\\$"), re = new RegExp(`\\bfunction\\s+${name}\\s*\\(|\\bpublic\\s+${name}\\b`, "g");
  re.lastIndex = at; const m = re.exec(code);
  return code.slice(0, m?.index ?? at).split("\n").length;
}

const HEX = /^0x([0-9a-f]{2}){0,20000}$/, ID = /^0x[0-9a-f]{8}$/, NUMBER = /^\d{1,78}$/;
/** True for a record that can be written into a program without any risk: numbers, plain names and hex, and every step points at a function that is there. */
export function sound(p: Play | null): boolean {
  const all = (x: unknown, most: number, one: (y: any) => boolean) => Array.isArray(x) && x.length <= most && x.every(y => y !== null && y !== undefined && one(y)), is = (re: RegExp, x: unknown) => typeof x === "string" && re.test(x);
  return Boolean(p) && is(/^0x[0-9a-f]{40}$/, p!.target) && (p!.people === undefined || (all(p!.people, 4, x => is(/^0x[0-9a-f]{40}$/, x)) && p!.people.length === 4)) && typeof p!.fund === "boolean" && typeof p!.eth === "boolean" && all(p!.asks, 20, x => is(ID, x)) && all(p!.totals, 20, x => is(ID, x))
    && all(p!.fns, 60, f => is(ID, f.id) && is(WORD, f.name) && typeof f.pays === "boolean" && is(/^([0-9a-f]{2}){0,2000}$/, f.kinds) && Number.isInteger(f.deep) && f.deep >= 0 && f.deep <= 255)
    && all(p!.steps, 8, s => Number.isInteger(s.kind) && s.kind >= 0 && s.kind <= 7 && Number.isInteger(s.fn) && s.fn >= 0 && (s.data === "0x" ? s.fn === 0 : s.fn < p!.fns.length) && [s.r, s.value].every(x => is(NUMBER, x) && BigInt(x) < 2n ** 256n) && is(HEX, s.data) && is(HEX, s.more)) && p!.steps.length > 0;
}

const time = (seconds: string) => ({ 3600: "One hour", 86400: "One day", 2592000: "30 days" } as Record<string, string>)[seconds] ?? (() => { throw new SandboxError("the box gave an answer that makes no sense"); })();
/** One attack in words. Everything in it came out of the box, so every number and every name is checked. */
function tell(found: string, fns: string[], name: string, path: string, text: string): StressHit {
  const bad = () => new SandboxError("the box gave an answer that makes no sense"), [rule, eth, coins, ...steps] = found.split(";"), kind = Number(rule) as Rule; if (!/^[1-7]$/.test(rule ?? "") || !/^\d{1,78}$/.test(eth ?? "") || !/^\d{1,78}$/.test(coins ?? "") || !steps.length || steps.length > 8) throw bad();
  let last = "", told: string[] = [];
  for (const s of steps) {
    const m = /^([0-7]):([01]):(\d{1,78}):(.*)$/.exec(s); if (!m) throw bad(); const [, who, ok, value, call] = m;
    if (who === "2" || who === "3") { told.push(`The attacker sends ${amount(value!, who === "2" ? "ETH" : "tokens")} straight to the contract.`); continue; }
    if (who === "5") { told.push(`${time(value!)} pass${value === "86400" || value === "3600" ? "es" : ""}.`); continue; }
    if (who === "6" && !call) { told.push(`The owner adds ${amount(value!)} to the contract.`); continue; }
    const [f, ...args] = call!.split(","), fn = fns[Number(f)]; if (!/^\d{1,3}$/.test(f ?? "") || !fn) throw bad(); if ((who! < "4" || (who === "4" && kind === 4) || (who === "7" && !last))) last = fn;
    const pays = value === "0" ? "" : ` and pays ${amount(value!)}`, words = `${fn}(${args.filter(Boolean).map(argument).join(", ")})`;
    told.push(`${{ 4: "A saver", 6: "The owner", 7: "The saver" }[who!] ?? "The attacker"} calls ${words}${pays}${who === "1" ? ", then calls again while the contract is still paying" : ""}.${ok === "1" ? "" : " The call is refused."}`);
  }
  told.push(kind === 1 ? `The attacker now has ${eth !== "0" ? amount(eth!) : amount(coins!, "tokens")} more than at the start.` : kind === 2 ? "The attacker is now the owner." : kind === 3 ? "The attacker now holds tokens and has paid nothing." : kind === 4 ? "The saver has paid and got nothing for it." : kind === 5 ? `The attacker came last and still leaves with ${eth !== "0" ? amount(eth!) : amount(coins!, "tokens")} more than at the start.` : kind === 6 ? "All balances together are now more than the total supply." : "The saver does not get the deposit back, although the contract still holds enough.");
  return { rule: kind, contract: name, steps: told, path, line: functionLine(text, name, last) };
}
/** The record behind an attack, as the box wrote it down. Empty when there is none, an error when it is not in order. */
function record(t: any, fns: string[], text: string | undefined): Play | null {
  if (text === undefined) return null;
  const bad = () => new SandboxError("the box gave an answer that makes no sense"), [all, fund, ...steps] = text.split(";"), [target, ...people] = String(all).toLowerCase().split(","); if (!/^[012]$/.test(fund ?? "") || !Array.isArray(t.table) || t.table.length !== fns.length) throw bad();
  const p: Play = { target: target!, ...(people.length ? { people } : {}), fund: fund !== "0", eth: fund === "2", fns: t.table.map((f: any, i: number) => ({ id: f?.[0], name: fns[i]!, pays: f?.[1], kinds: f?.[2], deep: f?.[3] })), asks: t.asks, totals: t.totals, steps: steps.map(s => { const [kind, fn, r, value, data, more, ...rest] = s.split(":"); if (rest.length || !/^\d$/.test(kind ?? "") || !/^\d{1,2}$/.test(fn ?? "")) throw bad(); return { kind: Number(kind), fn: Number(fn), r: r!, value: value!, data: data!, more: more! }; }) };
  if (!sound(p)) throw bad(); return p;
}

const nonsense = () => new SandboxError("the box gave an answer that makes no sense"), counted = (x: unknown) => { if (!Number.isSafeInteger(x) || (x as number) < 0) throw nonsense(); return x as number; }, plainName = (x: unknown) => { if (typeof x !== "string" || !WORD.test(x)) throw nonsense(); return x; };
/** What the attacker did with one contract. The tested code ran in the same box, so every name and number is checked. */
function readTried(t: any, sent: Map<string, string>) {
  const bad = nonsense, count = counted, word = plainName;
  if (!sent.has(t?.path) || !Array.isArray(t.fns) || !Array.isArray(t.found) || t.found.length > 7 || !Array.isArray(t.skipped)) throw bad();
  const name = word(t.name), fns: string[] = t.fns.map(word), calls = new Map(Object.entries(t.calls ?? {}).map(([k, v]) => [word(k), count(v)] as const)), text = sent.get(t.path)!;
  const mine = (t.found as unknown[]).map(f => { const [found, saved] = String(f).split("#"); return { hit: tell(found!, fns, name, t.path as string, text), play: record(t, fns, saved) }; });
  // One hole can show itself in several ways. A saver who loses, a late reward or a wrong sum is the other half of an attack in which the stranger simply takes the money or the tokens.
  const has = (...n: number[]) => mine.some(x => n.includes(x.hit.rule)), real = mine.filter(({ hit: { rule } }) => rule < 4 || (!has(1) && (rule === 4 || rule === 5 ? true : rule === 6 ? !has(3) : !has(2, 3, 4))));
  const again: Saved[] = real.map(h => ({ rule: h.hit.rule, path: t.path as string, contract: name, play: h.play }));
  return { hits: real.map(h => h.hit), again, look: { path: t.path as string, name, tries: count(t.tries), ...(t.short === true ? { short: true as const } : {}), quiet: fns.filter(f => !calls.get(f)), worked: fns.filter(f => calls.get(f)), skipped: t.skipped.map(word) as string[] } };
}

/** Reads the answer of the stress test. The tested code ran in the same box, so every name and number is checked before it can reach a report. */
export function readStress(out: string, sent: Map<string, string>): Stress {
  const bad = nonsense, count = counted, word = plainName;
  let a: any; try { a = JSON.parse(out.trim().split("\n").at(-1)!); } catch { throw bad(); }
  if (!Array.isArray(a?.tried) || typeof a.left !== "object" || !a.left || a.own === undefined || a.tried.length > 12) throw bad();
  const own = a.own === null ? null : { passed: count(a.own.passed), failed: count(a.own.failed), broke: Boolean(a.own.broke), names: (a.own.names as unknown[]).slice(0, 5).map(word) }, hits: StressHit[] = [], again: Saved[] = [];
  for (const [k, r] of Object.entries(a.left as Record<string, string>)) { const at = k.lastIndexOf(":"); word(k.slice(at + 1)); if (!sent.has(k.slice(0, at)) || !WHY_NOT.has(r)) throw bad(); }
  const tried = (a.tried as any[]).map(t => { const r = readTried(t, sent); hits.push(...r.hits); again.push(...r.again); return r.look; });
  // A contract that looks for the test counts as left out, whatever its quiet result says.
  return { own, tried: tried.filter(t => a.left[`${t.path}:${t.name}`] !== LOOKS), left: a.left, hits, again, wary: readWary(a, sent) };
}

/** Builds the project, runs its own tests, then lets an attacker play against every contract. All of it in the box. */
export async function stress(files: SourceFile[]): Promise<Stress> {
  if (!BOX) throw new SandboxError("Code from others runs only in the sandbox.");
  const sent = new Map(files.filter(f => f.path.endsWith(".sol") && usable(f.path)).map(f => [f.path, f.content]));
  const script = `${own("compile.py")}\n\nTRIES = ${TRIES}\nDRIVER = ${JSON.stringify(own("stress.sol"))}\n${own("stress.py")}`;
  const { code, out, err } = await inBox("project", { ...Object.fromEntries(sent), ...hints(files) }, script);
  said(err); if (code !== 0) throw failed("the stress test", err);
  return readStress(out, sent);
}

/** leads: for each lead how many attacks were tried, and whether one of them worked through a function that reaches it. */
export type Attempts = { leads: { tried: number; worked: boolean }[]; hits: StressHit[]; again: Saved[]; left: Record<string, string>; /** The time ended before all runs were done. */ short?: true };
const MOST_AIMS = 6, ATTEMPTS = 36_000, NOT_AIMED = new Set(["could not be started", "has arguments the test cannot make", "looks for signs of a test", "could not be tested in time"]);
const flat = (aims: Aim[][]) => aims.flatMap((list, lead) => list.slice(0, 2).map((a, n) => ({ lead, aim: n, path: a.path, name: a.contract, fns: a.fns, mates: a.mates }))).slice(0, MOST_AIMS);
/** Reads what the attacks on the leads did. */
export function readAttempts(out: string, sent: Map<string, string>, aims: Aim[][]): Attempts {
  let a: any; try { a = JSON.parse(out.trim().split("\n").at(-1)!); } catch { throw nonsense(); }
  if (!Array.isArray(a?.tried) || typeof a.left !== "object" || !a.left || a.tried.length > MOST_AIMS * 5) throw nonsense();
  const all = flat(aims), r: Attempts = { leads: aims.map(() => ({ tried: 0, worked: false })), hits: [], again: [], left: {} }, seen = new Set<string>();
  for (const [n, why] of Object.entries(a.left)) { const x = all[Number(n)]; if (!x || !NOT_AIMED.has(why as string)) throw nonsense(); r.left[`${x.path}:${x.name}`] = why as string; }
  for (const t of a.tried) {
    const x = all.find(x => x.lead === t?.lead && x.aim === t.aim); if (!x || x.path !== t.path || x.name !== t.name || !Array.isArray(t.aims)) throw nonsense();
    const one = readTried(t, sent), to = new Set((t.aims as unknown[]).map(i => { const f = t.fns[counted(i)]; if (!x.fns.includes(f)) throw nonsense(); return i; })), lead = r.leads[x.lead]!; lead.tried++; if (one.look.short) r.short = true;
    one.hits.forEach((h, i) => {
      const saved = one.again[i]!; if (saved.play?.steps.some(s => s.kind < 2 && to.has(s.fn))) lead.worked = true;
      // Several plans may find the same way in. One of them is enough.
      const key = [h.rule, h.path, h.contract, h.line].join("|"); if (!seen.has(key)) { seen.add(key); r.hits.push(h); r.again.push(saved); }
    });
  }
  return r;
}
/** Attacks every lead in five different ways. The box starts anew for it, so it has its own time. */
export async function attempts(files: SourceFile[], aims: Aim[][]): Promise<Attempts> {
  if (!BOX) throw new SandboxError("Code from others runs only in the sandbox.");
  const sent = new Map(files.filter(f => f.path.endsWith(".sol") && usable(f.path)).map(f => [f.path, f.content])), list = flat(aims); if (!list.length) return { leads: aims.map(() => ({ tried: 0, worked: false })), hits: [], again: [], left: {} };
  const script = `${own("compile.py")}\n\nTRIES = ${ATTEMPTS}\nDRIVER = ${JSON.stringify(own("stress.sol"))}\nAIMS = json.loads(${JSON.stringify(JSON.stringify(list))})\n${own("stress.py").split("\nmain()\n")[0]}\n${own("attempts.py")}`;
  const { code, out, err } = await inBox("project", { ...Object.fromEntries(sent), ...hints(files) }, script);
  said(err); if (code !== 0) throw failed("the attacks on the leads", err);
  return readAttempts(out, sent, aims);
}

/** What we broke on purpose, and whether the project's own tests noticed. */
export type Broken = { done: { path: string; line: number; fn: string; kind: keyof typeof BREAKS; noticed: boolean }[]; places: number; why: string | null };
export const BREAKS = { check: "a check was switched off", guard: "a refusal was switched off", access: "a limit to the owner was taken away", sum: "a sum was turned around", compare: "a limit was moved by one", payment: "a payment was left out" } as const;
const NOT_BROKEN = new Set(["the tests of the project do not all pass", "the project came without tests", "there was no time or no place for it"]);
export function readBroken(out: string, sent: Map<string, string>): Broken {
  let a: any; try { a = JSON.parse(out.trim().split("\n").at(-1)!); } catch { throw nonsense(); }
  if (!Array.isArray(a?.done) || a.done.length > 16 || !(a.why === null || NOT_BROKEN.has(a.why)) || (a.why === null) !== a.done.length > 0) throw nonsense();
  return { places: counted(a.places), why: a.why, done: a.done.map((d: any) => {
    const text = sent.get(d?.path); if (text === undefined || !Object.hasOwn(BREAKS, d.kind) || typeof d.noticed !== "boolean") throw nonsense();
    const line = lineAt(text, counted(d.at)), before = [...blankComments(text).split("\n").slice(0, line).join("\n").matchAll(/\bfunction\s+([A-Za-z_$][\w$]*)|\bconstructor\b/g)].at(-1);
    return { path: d.path as string, line, fn: before?.[1]?.slice(0, 80) ?? "constructor", kind: d.kind, noticed: d.noticed };
  }) };
}
/** Puts small mistakes into the code, one at a time, and lets the project's own tests run on each. */
export async function breaking(files: SourceFile[]): Promise<Broken> {
  if (!BOX) throw new SandboxError("Code from others runs only in the sandbox.");
  const sent = new Map(files.filter(f => f.path.endsWith(".sol") && usable(f.path)).map(f => [f.path, f.content]));
  const script = `${own("compile.py")}\n\nDRIVER = ${JSON.stringify(own("stress.sol"))}\n${own("stress.py").split("\nmain()\n")[0]}\n${own("breaking.py")}`;
  const { code, out, err } = await inBox("project", { ...Object.fromEntries(sent), ...hints(files) }, script);
  said(err); if (code !== 0) throw failed("breaking the code on purpose", err);
  return readBroken(out, sent);
}

/** Plays saved attacks against this version, each one as it was and once more with fitting numbers. The answer has one entry per attack: what happened, or why it could not be played. */
export async function repeat(files: SourceFile[], attacks: Saved[]): Promise<(Played | string)[]> {
  if (!BOX) throw new SandboxError("Code from others runs only in the sandbox.");
  const out: (Played | string)[] = attacks.map(() => "its exact steps were not saved"), at = attacks.flatMap((a, i) => sound(a.play) && WORD.test(a.contract) ? [i] : []); if (!at.length) return out;
  const sent = new Map(files.filter(f => f.path.endsWith(".sol") && usable(f.path)).map(f => [f.path, f.content])), list = at.map(i => ({ ...attacks[i]!.play!, path: attacks[i]!.path, contract: attacks[i]!.contract }));
  const script = `${own("compile.py")}\n\nDRIVER = ${JSON.stringify(own("stress.sol"))}\nATTACKS = json.loads(${JSON.stringify(JSON.stringify(list))})\n${own("stress.py").split("\nmain()\n")[0]}\n${own("repeat.py")}`;
  const { code, out: text, err } = await inBox("project", { ...Object.fromEntries(sent), ...hints(files) }, script);
  said(err); if (code !== 0) throw failed("the repeated attack", err);
  readPlayed(text, sent, at.map(i => attacks[i]!)).forEach((p, n) => { out[at[n]!] = p; });
  return out;
}
const NOT_PLAYED = new Set(["the contract is gone", "a function it used is gone", "a function it used takes payments differently now", "the contract did not start in our test copy", "the contract looks for signs of a test", "it did not finish in time"]);
export function readPlayed(out: string, sent: Map<string, string>, attacks: Saved[]): (Played | string)[] {
  const bad = () => new SandboxError("the box gave an answer that makes no sense"); let a: any; try { a = JSON.parse(out.trim().split("\n").at(-1)!); } catch { throw bad(); }
  if (!Array.isArray(a?.played) || a.played.length !== attacks.length) throw bad();
  return (a.played as any[]).map((p, i) => {
    if (typeof p === "string") { if (!NOT_PLAYED.has(p)) throw bad(); return p; }
    const { contract, play } = attacks[i]!, text = sent.get(p?.path); if (text === undefined || p.name !== contract || !/^[01]{4}$/.test(p.flags) || !/^[01]*$/.test(p.usable) || p.usable.length !== play!.fns.length || typeof p.found !== "string") throw bad();
    const [owner, token, asks, money] = [...p.flags as string].map(x => x === "1") as [boolean, boolean, boolean, boolean];
    return { path: p.path, owner, token, asks, money, usable: [...p.usable as string].map(x => x === "1"), hit: p.found ? tell(p.found, play!.fns.map(f => f.name), contract, p.path, text) : null };
  });
}

/** What an owner can do to the people who hold a token. The numbers are the ones in token.sol. "swap" is read from the code, everything else happened in a run. */
export const POWERS = { 1: "stop selling", 2: "block a wallet", 3: "raise the cost of selling", 4: "take tokens from a wallet", 5: "create tokens", 6: "stop buying", 7: "stop transfers", 8: "open trading", 9: "hand over", 10: "give up", 11: "take tokens from the pool", 12: "swap the code" } as const;
export type Power = { kind: keyof typeof POWERS; fn: string; call: string; cost: number; anyone: boolean; after: boolean; line: number };
export type TokenLook = { path: string; name: string; line: number; sells: boolean; cost: number; ownerSells: boolean; later: boolean; powers: Power[]; skipped: string[] };
/** suspects: what was seen of tokens that look for a test. Bad news about them is still true, but their list of powers may have gaps. */
export type Tokens = { tokens: TokenLook[]; left: Record<string, string>; wary: Place[]; suspects: TokenLook[] };
const NO_TOKEN = new Set(["needs a library that is deployed first", "needs start values the test cannot guess", "was over the limit of 4 tokens", "did not accept any of our start values", "gave nobody tokens at its start", "did not let our test wallet buy", "could not be tested in time", LOOKS]);
const TARGETS = ["the buyer's wallet", "the trading pool", "the owner's wallet", "the exchange", "an empty address"];

/** Reads the answer of the token test. As everywhere, nothing that comes out of the box is believed unchecked. */
export function readTokens(out: string, sent: Map<string, string>): Tokens {
  const bad = () => new SandboxError("the box gave an answer that makes no sense"), word = (x: unknown) => { if (typeof x !== "string" || !WORD.test(x)) throw bad(); return x; };
  const list = (x: unknown): unknown[] => { if (!Array.isArray(x)) throw bad(); return x; }, bit = (x: string | undefined) => { if (x !== "0" && x !== "1") throw bad(); return x === "1"; };
  const part = (x: string | undefined) => { if (!/^\d{1,5}$/.test(x ?? "") || Number(x) > 10_000) throw bad(); return Number(x); };
  let a: any; try { a = JSON.parse(out.trim().split("\n").at(-1)!); } catch { throw bad(); }
  if (!Array.isArray(a?.tokens) || a.tokens.length > 4 || typeof a.left !== "object" || !a.left) throw bad();
  for (const [k, r] of Object.entries(a.left as Record<string, string>)) { const at = k.lastIndexOf(":"); word(k.slice(at + 1)); if (!sent.has(k.slice(0, at)) || !NO_TOKEN.has(r)) throw bad(); }
  const tokens = (a.tokens as any[]).map((t): TokenLook => {
    const text = sent.get(t?.path); if (text === undefined) throw bad();
    const name = word(t.name), fns = list(t.fns).map(word), [sells, cost, owner, later, , ...rows] = list(t.parts).map(String), powers: Power[] = [];
    if (rows.length > 700) throw bad();
    for (const r of rows) {
      const x = r.split(";"), kind = Number(x[1]) as Power["kind"], fn = fns[Number(x[0])]; if (x.length !== 8 || !/^\d{1,2}$/.test(x[0]!) || !/^\d{1,2}$/.test(x[1]!) || !fn || !POWERS[kind] || kind === 12 || !TARGETS[Number(x[3])] || !/^\d{1,40}$/.test(x[5]!)) throw bad();
      const line = functionLine(text, name, fn), params = parameters(text, name, fn); let named = false;
      const args = params.map(p => /^address/.test(p) ? named ? "the owner's wallet" : (named = true, TARGETS[Number(x[3])]!) : /^bool/.test(p) ? (bit(x[4]) ? "false" : "true") : /^u?int/.test(p) ? argument(x[5]!) : "a text");
      powers.push({ kind, fn, call: `${fn}(${args.join(", ")})`, cost: part(x[2]), anyone: bit(x[6]), after: bit(x[7]), line });
    }
    for (const fn of list(t.swap).map(word)) powers.push({ kind: 12, fn, call: `${fn}()`, cost: 0, anyone: false, after: false, line: functionLine(text, name, fn) });
    return { path: t.path, name, line: functionLine(text, name, "transferFrom"), sells: bit(sells), cost: part(cost), ownerSells: bit(owner), later: bit(later), powers, skipped: list(t.skipped).map(word) };
  });
  const odd = (t: TokenLook) => a.left[`${t.path}:${t.name}`] === LOOKS;
  return { tokens: tokens.filter(t => !odd(t)), left: a.left, wary: readWary(a, sent), suspects: tokens.filter(odd) };
}
/** The types in the brackets of a function, as they stand in the code. Empty when the function comes from another file. */
function parameters(text: string, contract: string, fn: string): string[] {
  const code = blankComments(text), from = Math.max(0, code.search(new RegExp(`\\b(?:contract|library)\\s+${contract.replace(/\$/g, "\\$")}\\b`))), re = new RegExp(`\\bfunction\\s+${fn.replace(/\$/g, "\\$")}\\s*\\(([^)]{0,2000})\\)`, "g");
  re.lastIndex = from; const m = re.exec(code); return m ? m[1]!.split(",").map(p => p.trim()).filter(Boolean) : [];
}
/** Only code that can hold a token is worth a box of its own. */
export const mayHoldToken = (files: SourceFile[]) => files.some(f => f.path.endsWith(".sol") && /\btransferFrom\b|\bERC20\b/.test(blankComments(f.content)));

/** Buys and sells every token of the project on a pretend exchange, and lets the owner try everything in between. */
export async function tokenTest(files: SourceFile[]): Promise<Tokens> {
  if (!BOX) throw new SandboxError("Code from others runs only in the sandbox.");
  const sent = new Map(files.filter(f => f.path.endsWith(".sol") && usable(f.path)).map(f => [f.path, f.content]));
  const script = `${own("compile.py")}\n\nDRIVER = ${JSON.stringify(own("token.sol"))}\n${own("stress.py").split("\nmain()\n")[0]}\n${own("token_test.py")}`;
  const { code, out, err } = await inBox("project", { ...Object.fromEntries(sent), ...hints(files) }, script);
  said(err); if (code !== 0) throw failed("the token test", err);
  return readTokens(out, sent);
}
