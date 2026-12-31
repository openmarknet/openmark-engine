import { isMainThread, type MessagePort, parentPort, Worker, workerData } from "node:worker_threads";
import { describeError, noConnection } from "./db.ts";
import { buildManifest, InputError, type ComponentSpec, type Manifest, type SourceFile } from "./manifest.ts";
import { audit, models, type Origin, type Result, type ToolCache } from "./pipeline.ts";
import { hasBox, type Saved } from "./sandbox.ts";
import type { Basis, Severity } from "./score.ts";
import type { Job, Store } from "./store.ts";

// Uploaded code is only ever read in a thread of its own, with a time and memory limit. A file made to be slow stops itself, not the API.
// This is not a sandbox: it limits our own reading of the code, and does not make it safe to run that code.
type Task = { kind: "manifest"; files: SourceFile[]; components?: ComponentSpec[] | null } | { kind: "audit"; files: SourceFile[]; manifest: Manifest; origin: Origin; ai: boolean; attacks: Saved[] };
type Answer = { ok: unknown } | { refused: string } | { failed: string };
/** The work can never succeed as it was sent, so trying again is useless. The message is meant for the customer. */
export class GiveUp extends Error {}
/** One report stays small enough to be read, signed and sent quickly. */
const MAX_LISTED = 1000, MAX_LIST_BYTES = 2_000_000;
export type LeftOut = { component: string; severity: Severity; basis: Basis; n: number };
/** Keeps the most serious findings and counts the rest. Nothing is dropped in silence: the report says how many are missing, and the score counts them. */
export function fit(r: Result): Result & { leftOut: LeftOut[] } {
  const size = (f: Result["findings"][number]) => Buffer.byteLength(JSON.stringify(f)) + 1; let bytes = 0;
  if (r.findings.length <= MAX_LISTED && r.findings.reduce((n, f) => n + size(f), 0) <= MAX_LIST_BYTES) return { ...r, leftOut: [] };
  const rank = (f: Result["findings"][number]) => ["critical", "high", "medium", "low"].indexOf(f.severity) * 2 + (f.basis === "reproduced" ? 0 : 1), left = new Map<string, LeftOut>(), findings: Result["findings"] = [];
  let full = false;
  for (const f of [...r.findings].sort((a, b) => rank(a) - rank(b))) {
    full ||= findings.length >= MAX_LISTED || (bytes += size(f)) > MAX_LIST_BYTES; if (!full) { findings.push(f); continue; }
    const key = JSON.stringify([f.component, f.severity, f.basis]), l = left.get(key); if (l) l.n++; else left.set(key, { component: f.component, severity: f.severity, basis: f.basis, n: 1 });
  }
  return { ...r, findings, leftOut: [...left.values()] };
}

async function inside(task: Task, port: MessagePort): Promise<unknown> {
  if (task.kind === "manifest") return buildManifest(task.files, task.components);
  const waiting = new Map<number, { done: (v: unknown) => void; bad: (e: Error) => void }>();
  let n = 0;
  port.on("message", (m: { n: number; value?: unknown; error?: string }) => { const w = waiting.get(m.n); waiting.delete(m.n); if (m.error) w?.bad(new Error(m.error)); else w?.done(m.value); });
  const ask = (what: "get" | "put", key: string, value?: unknown) => new Promise<unknown>((done, bad) => { waiting.set(++n, { done, bad }); port.postMessage({ n, what, key, value }); });
  const used: { in: number; out: number; cut?: number } = { in: 0, out: 0 };
  const r = await audit(task.files, task.manifest, task.origin, { get: k => ask("get", k), put: async (k, v) => { await ask("put", k, v); } }, step => port.postMessage({ step }), { ask: models(used), wanted: task.ai }, task.attacks);
  if (used.in || used.cut) console.log(`AI review: ${used.in} tokens in, ${used.out} out${used.cut ? `, ${used.cut} answers cut off and not counted` : ""}`);
  return fit(r);
}

if (!isMainThread && workerData?.openmark) {
  // The built-in channel is used because Node delivers its messages before it reports that the thread stopped. A channel of our own can lose that race.
  const answer = (a: Answer) => parentPort!.postMessage({ answer: a });
  inside(workerData.task as Task, parentPort!).then(ok => answer({ ok }), e => answer(e instanceof InputError ? { refused: e.message } : { failed: describeError(e) }));
}

function inThread<T>(task: Task, ms: number, mb: number, cache?: ToolCache, onStep?: (step: string) => void): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const thread = new Worker(new URL(import.meta.url), { workerData: { openmark: true, task }, resourceLimits: { maxOldGenerationSizeMb: mb } });
    const end = (act: () => void) => { clearTimeout(timer); void thread.terminate(); act(); };
    const timer = setTimeout(() => end(() => reject(new GiveUp("Reading this code took too long, so we stopped. Send the project in smaller parts."))), ms);
    thread.on("message", async (m: { answer?: Answer; step?: string; n: number; what: "get" | "put"; key: string; value: unknown }) => {
      if (m.step) return onStep?.(m.step);
      const a = m.answer;
      if (a) return end(() => "ok" in a ? resolve(a.ok as T) : reject("refused" in a ? new InputError(a.refused) : new Error(a.failed)));
      try { thread.postMessage({ n: m.n, value: m.what === "get" ? await cache!.get(m.key) : await cache!.put(m.key, m.value) }); }
      catch (e) { thread.postMessage({ n: m.n, error: describeError(e) }); }
    });
    thread.on("error", e => end(() => reject((e as { code?: string }).code === "ERR_WORKER_OUT_OF_MEMORY" ? new GiveUp("Reading this code took too much memory, so we stopped. Send the project in smaller parts.") : e)));
    thread.on("exit", () => end(() => reject(new Error("The thread stopped without an answer."))));
  });
}

/** Lets only a few do something heavy at once. The others wait, and when too many wait it says so. */
export class Gate {
  free: number; most: number; line: (() => void)[] = [];
  constructor(places: number, most = Infinity) { this.free = places; this.most = most; }
  async pass<T>(work: () => Promise<T>, full: () => Error = () => new Error("Too many wait.")): Promise<T> {
    if (this.free > 0) this.free--; else { if (this.line.length >= this.most) throw full(); await new Promise<void>(r => this.line.push(r)); }
    try { return await work(); } finally { const next = this.line.shift(); if (next) next(); else this.free++; }
  }
}
// Each reading thread may use 256 MB, so only a few run at the same time.
const reading = new Gate(3);
export const readManifest = (files: SourceFile[], components: ComponentSpec[] | null | undefined, ms: number, mb = 256) => reading.pass(() => inThread<Manifest>({ kind: "manifest", files, components }, ms, mb))
  .catch(e => { throw e instanceof GiveUp ? new InputError(e.message) : e; });

/** Tries again when the database has no connection for a moment, so a finished audit is not thrown away. Storing it twice is impossible, because the first time ends the lease. */
async function patient<T>(work: () => Promise<T>): Promise<T> {
  for (let n = 1; ; n++) try { return await work(); } catch (e) { if (n >= 5 || !noConnection(e)) throw e; await new Promise(r => setTimeout(r, 250 * 2 ** n)); }
}

/** How long one audit may take. The longest is 28 and a half minutes: with AI, with the sandbox and with saved attacks. A worker may hold a job for LEASE_MINUTES (store.ts), which has to stay longer, because the result still has to be saved. */
export function auditTime(job: Pick<Job, "origin" | "ai" | "attacks">, box = hasBox): number {
  if (!box) return job.origin === "benchmark" ? 300_000 : job.ai ? 1_590_000 : 60_000;
  return (job.ai ? 1_650_000 : 390_000) + (job.attacks.length ? 60_000 : 0);
}
/** Does one waiting audit. Returns false when nothing waits. */
export async function workOnce(store: Store, limits: { ms?: number; mb?: number; quick?: boolean } = {}): Promise<boolean> {
  const job = await store.claim(limits.quick);
  if (!job) return false;
  const ms = limits.ms ?? auditTime(job);
  try { const r = await inThread<Result & { leftOut: LeftOut[] }>({ kind: "audit", files: job.files, manifest: job.manifest, origin: job.origin, ai: job.ai, attacks: job.attacks }, ms, limits.mb ?? 512, store.toolCache, step => void store.step(job, step).catch(() => {})); await patient(() => store.finish(job, r)); }
  catch (e) {
    const final = e instanceof GiveUp || e instanceof InputError;
    console.error(`audit ${job.id}: ${final ? "stopped at a limit" : describeError(e)}`);
    await patient(() => store.fail(job, final ? e.message : "Something went wrong on our side.", final));
  }
  return true;
}

/** Two audits can run side by side. The second place never takes one with an AI review, so a long review does not hold up everybody else. The sandbox has room for two boxes at a time. */
export function startWorker(store: Store, idleMs = 1000) {
  let running = true, swept = 0; const wake = [() => {}, () => {}];
  const loops = [false, true].map(async (quick, i) => {
    while (running) {
      let busy = false;
      if (!quick && Date.now() - swept > 3_600_000) { swept = Date.now(); await store.sweep().catch(e => console.error("sweep:", describeError(e))); }
      try { busy = await workOnce(store, { quick }); } catch (e) { console.error("worker:", describeError(e)); }
      if (!busy && running) await new Promise<void>(r => { const t = setTimeout(r, idleMs); wake[i] = () => { clearTimeout(t); r(); }; });
    }
  });
  const kick = () => { for (const w of wake) w(); };
  return { kick, stop: async () => { running = false; kick(); await Promise.all(loops); } };
}
