import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { InputError, LIMITS, type SourceFile } from "./manifest.ts";

// A public report carries the name of a real project, so the engine never takes a visitor's word for it.
// It asks GitHub itself which files the project has and compares every single one with what was sent.
export type RepoRef = { owner: string; repo: string; ref: string; path: string };
export type Project = { repo: string; repoId: number; commit: string; path: string };
/** left and reset: how many questions GitHub still allows, and when it starts to count again (in milliseconds). */
export type Answer = { status: number; text: string; left?: number; reset?: number };
/** One question to api.github.com. Tests use their own. */
export type Git = (path: string, accept: string) => Promise<Answer>;

const MAX_ANSWER = 12 * 1024 * 1024, JSON_TYPE = "application/vnd.github+json", RAW = "application/vnd.github.raw+json", ONLY_SHA = "application/vnd.github.sha";
export const PROOF_FILE = "openmark.txt";

/** Optional: OPENMARK_GITHUB_TOKEN_FILE names a file that only its owner can read, with a token that has no rights at all. GitHub then answers 5,000 questions an hour instead of 60. The reason never holds a value, so it can be logged. */
export function githubToken(env: NodeJS.ProcessEnv = process.env): { token?: string; problem?: string } {
  const file = env.OPENMARK_GITHUB_TOKEN_FILE; if (!file) return {};
  try {
    if (statSync(file).mode & 0o077) return { problem: "the GitHub token file can be read by other users, so it is not used (chmod 600)" };
    const token = readFileSync(file, "utf8").trim(); return /^[A-Za-z0-9_]{20,300}$/.test(token) ? { token } : { problem: "the GitHub token file does not hold one token" };
  } catch { return { problem: "the GitHub token file cannot be read" }; }
}
const { token, problem } = githubToken(); if (problem) console.error(`GitHub: ${problem}`);

const HOUR = 3_600_000, MINUTE = 60_000, MAX_KEPT = 32 * 1024 * 1024;
const USED_UP = "GitHub answers only a limited number of questions an hour. Try again later, or paste the code to check it in private.";
/** How long an answer may be used again. A tree is named by its contents and never changes. An owner who adds the proof file should not have to wait. */
const freshFor = (path: string) => (/\/git\/trees\/[0-9a-f]{40,64}\?/.test(path) ? 24 * HOUR : path.includes("/contents/") ? 15_000 : MINUTE);
/** One budget for everybody, and nothing is asked twice in a short time. It ends a little before GitHub's own limit, because GitHub would then refuse the whole server. */
export function careful(ask: Git, o: { now?: () => number; hourly?: number } = {}): Git {
  const now = o.now ?? Date.now, hourly = o.hourly ?? 50, kept = new Map<string, { until: number; size: number; answer: Promise<Answer> }>(); let used = 0, until = 0, shut = 0, bytes = 0;
  const drop = (key: string) => { const k = kept.get(key); if (k) { kept.delete(key); bytes -= k.size; } };
  return async (path, accept) => {
    const key = `${accept} ${path}`, t = now(), old = kept.get(key); if (old && t < old.until) return old.answer; drop(key);
    if (t >= until) { used = 0; until = t + HOUR; }
    if (t < shut || used >= hourly) throw new InputError(USED_UP);
    used++; const entry = { until: t + freshFor(path), size: 0, answer: ask(path, accept) }; kept.set(key, entry);
    let a: Answer; try { a = await entry.answer; } catch (e) { if (kept.get(key) === entry) drop(key); throw e; }
    if (a.reset && a.left !== undefined && a.left <= 2) shut = Math.min(a.reset, now() + HOUR * 3);
    if (kept.get(key) !== entry) return a;
    // Trouble on GitHub's side is no answer about a project, so it is not kept.
    if (a.status !== 200 && a.status !== 404) { drop(key); return a; }
    entry.size = a.text.length * 2 + 500; bytes += entry.size; for (const k of kept.keys()) { if (bytes <= MAX_KEPT) break; drop(k); }
    return a;
  };
}

const direct: Git = async (path, accept) => {
  const tooLarge = () => new InputError("This repository is too large to read this way. Paste the code to check it in private.");
  try {
    const res = await fetch(`https://api.github.com${path}`, { headers: { accept, "user-agent": "openmark-engine", "x-github-api-version": "2022-11-28", ...(token && { authorization: `Bearer ${token}` }) }, signal: AbortSignal.timeout(20_000) });
    const parts: Uint8Array[] = []; let size = 0;
    if (res.body) for await (const part of res.body) { if ((size += part.length) > MAX_ANSWER) throw tooLarge(); parts.push(part); }
    const count = (name: string) => { const v = res.headers.get(name); return v && /^\d+$/.test(v) ? Number(v) : undefined; }, reset = count("x-ratelimit-reset");
    return { status: res.status, text: Buffer.concat(parts).toString("utf8"), left: count("x-ratelimit-remaining"), reset: reset && reset * 1000 };
  } catch (e) { throw e instanceof InputError ? e : new InputError("GitHub did not answer. Try again in a few minutes."); }
};
export const github = careful(direct, { hourly: token ? 4500 : 50 });

/** The files an audit of a project reads. */
export const TAKE = /\.(sol|vy|yul|huff|eas|ts|tsx|js|jsx|mjs|cjs|rs|py|go|move|cairo|java|kt|swift|c|h|cpp|hpp|cs|php|rb)$/i, SKIP = /(^|\/)(node_modules|\.[^/]+)(\/|$)/;
/** Code that runs on the chain itself. */
export const CHAIN = /\.(sol|vy|yul|huff|eas)$/;
/** Folders and names of tests and helpers, the same as ASIDE in compile.py. A test compares the two. */
export const ASIDE = /(^|\/)(lib|tests?|scripts?|node_modules|mocks?|certora|harness(es)?|echidna|halmos|medusa|fuzz(ing)?)\/|\.(t|s)\.sol$/;
/** A project in another language whose Solidity files are all tests. Its tests are not the project, so nobody judges them. app/closer.js has the same rule. */
export const onlyTests = (paths: string[]) => { const sol = paths.filter(p => p.endsWith(".sol")); return sol.length > 0 && sol.every(p => ASIDE.test(p)) && paths.some(p => CHAIN.test(p) && !p.endsWith(".sol") && !ASIDE.test(p)); };
type Blob = { path: string; type: string; mode?: string; sha: string; size?: number };
export function pick<T extends Blob>(tree: T[], path: string): T[] {
  const all = tree.filter(x => x.type === "blob" && x.mode !== "120000" && TAKE.test(x.path) && !SKIP.test(x.path) && (!path || x.path === path || x.path.startsWith(`${path}/`)));
  // A large project with contracts is read for its contracts. Solidity alone is enough only when it is the larger part of them, so a project in Yul is never judged by its one test file.
  const size = (l: T[]) => l.reduce((n, x) => n + (x.size ?? 0), 0), fits = (l: T[]) => l.length <= LIMITS.files && size(l) <= LIMITS.bytes, own = all.filter(x => CHAIN.test(x.path)), sol = own.filter(x => x.path.endsWith(".sol"));
  return fits(all) || !own.length ? all : !fits(own) && size(sol) * 2 >= size(own) ? sol : own;
}
/** The name GitHub gives to a file. A newer project uses SHA-256 for it, which is 64 signs long instead of 40. */
export const blobHash = (content: string, long = false) => { const b = Buffer.from(content, "utf8"); return createHash(long ? "sha256" : "sha1").update(`blob ${b.length}\0`).update(b).digest("hex"); };

const NOTHING = "GitHub shows no public code at this address.", ODD = "GitHub did not answer as expected. Try again in a few minutes.";
function json(a: Answer): any {
  if ([404, 409, 451].includes(a.status)) throw new InputError(NOTHING);
  if (a.status === 403 || a.status === 429) throw new InputError(USED_UP);
  if (a.status !== 200) throw new InputError(ODD);
  try { return JSON.parse(a.text); } catch { throw new InputError(ODD); }
}
const parts = (path: string) => path.split("/").map(encodeURIComponent).join("/");
async function home(repo: string, git: Git) {
  const r = json(await git(`/repos/${parts(repo)}`, JSON_TYPE));
  if (r?.private !== false || !Number.isSafeInteger(r.id) || typeof r.full_name !== "string" || !/^[\w.-]+\/[\w.-]+$/.test(r.full_name)) throw new InputError(NOTHING);
  return { id: r.id as number, name: r.full_name as string };
}

export function repoRef(v: unknown): RepoRef {
  const bad = () => new InputError("This is not an address of a public repository.");
  if (typeof v !== "object" || v === null || Object.keys(v).some(k => !["owner", "repo", "ref", "path"].includes(k))) throw bad();
  const { owner, repo, ref = "HEAD", path = "" } = v as Record<string, unknown>;
  const name = (n: unknown): n is string => typeof n === "string" && /^[\w.-]{1,100}$/.test(n) && !/^\.+$/.test(n);
  if (!name(owner) || !name(repo)) throw bad();
  if (typeof ref !== "string" || !/^\w[\w./+@-]{0,199}$/.test(ref) || ref.includes("..")) throw bad();
  if (typeof path !== "string" || path.length > 400 || /[\\\x00-\x1f\x7f]/.test(path) || (path && path.split("/").some(p => !p || p === "." || p === ".."))) throw bad();
  return { owner, repo, ref, path };
}

/** Confirms that these files are exactly the code of the project, no file more and none less. */
export async function verify(at: RepoRef, files: SourceFile[], git: Git = github): Promise<Project> {
  // GitHub also shows commits of strangers' copies under the name of the original. Only a branch or a tag belongs to the owner, so a bare commit is never taken.
  if (/^[0-9a-f]{7,64}$/i.test(at.ref) || /^(refs|pull)\//.test(at.ref)) throw new InputError("A public audit reads a branch or a tag. Use the address of the project without a commit.");
  const { id, name } = await home(`${at.owner}/${at.repo}`, git), where = `/repos/${parts(name)}`;
  let sha = "";
  for (const ref of at.ref === "HEAD" ? ["HEAD"] : [`heads/${at.ref}`, `tags/${at.ref}`]) {
    const a = await git(`${where}/commits/${parts(ref)}`, ONLY_SHA);
    if (a.status === 200) { sha = a.text.trim(); break; }
    if (a.status !== 404 && a.status !== 422) json(a);
  }
  if (!/^([0-9a-f]{40}|[0-9a-f]{64})$/.test(sha)) throw new InputError(NOTHING);
  const tree = json(await git(`${where}/git/trees/${sha}?recursive=1`, JSON_TYPE));
  if (tree?.truncated || !Array.isArray(tree?.tree)) throw new InputError("This repository is too large to read this way. Paste the code to check it in private.");
  const real = new Map(pick(tree.tree as Blob[], at.path).map(x => [x.path, x.sha])), sent = new Set(files.map(f => f.path));
  if (!real.size) throw new InputError("There is no code at this address that OpenMark can read.");
  const other = files.find(f => real.get(f.path) !== blobHash(f.content, real.get(f.path)?.length === 64)), gone = [...real.keys()].find(p => !sent.has(p));
  if (other) throw new InputError(`${other.path} is not the same as on GitHub. The project may have changed a moment ago, so bring it in again.`);
  if (gone) throw new InputError(`${gone} is missing. A public audit needs every code file of the project.`);
  return { repo: name, repoId: id, commit: sha, path: at.path };
}

/** Looks for the owner's line in the file on the main branch. Only somebody who can change the project can put it there. */
export async function hasProofFile(repo: string, repoId: number, line: string, git: Git = github): Promise<boolean> {
  const now = await home(repo, git);
  if (now.id !== repoId) throw new InputError("This address now belongs to another project.");
  const a = await git(`/repos/${parts(now.name)}/contents/${PROOF_FILE}`, RAW);
  if (a.status === 404) return false;
  if (a.status !== 200) json(a);
  return a.text.length < 10_000 && a.text.split(/\r?\n/).some(l => l.trim() === line);
}
