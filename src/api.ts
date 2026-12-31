import { aiReady } from "./model.ts";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { gzip as gzipCallback } from "node:zlib";
import { promisify } from "node:util";
import { Cache } from "./cache.ts";
import { describeError, noConnection } from "./db.ts";
import { Busyness, cookieFor, fromOurApp, GUEST, Pair, placeOf, newSecret, noCookie, secretOf, type From, type GuestDoor } from "./guest.ts";
import { hasBox } from "./sandbox.ts";
import { SignIns, spelled } from "./wallet.ts";
import { COMPONENT_TYPES, crowded, InputError, LIMITS } from "./manifest.ts";
import { github, hasProofFile, PROOF_FILE, repoRef, verify, type Git, type Project } from "./repo.ts";
import { library, logoOf } from "./library.ts";
import { reportHtml } from "./report.ts";
import { STATES, type State } from "./score.ts";
import { Busy, Conflict, Gone, holdEnds, publicReport, type Caller, type Store, type Submission } from "./store.ts";
import { Gate } from "./worker.ts";
import { tooLongForFreeAi, type Orders } from "./orders.ts";

class HttpError extends Error { status: number; headers: Record<string, string>; constructor(status: number, message: string, headers = {}) { super(message); this.status = status; this.headers = headers; } }
type GitNumbers = { repositories: number; stars: number; forks: number; changed: string | null };
async function gitNumbers(git: Git): Promise<GitNumbers> {
  const a = await git("/orgs/openmarknet/repos?type=public&per_page=100", "application/vnd.github+json"); if (a.status !== 200) throw new Error("no answer");
  const all = JSON.parse(a.text); if (!Array.isArray(all)) throw new Error("not a list"); const list = all.filter(r => typeof r?.name === "string" && !r.name.startsWith(".") && !r.fork && !r.private), sum = (k: string) => list.reduce((n, r) => n + (Number.isSafeInteger(r[k]) && r[k] > 0 ? r[k] : 0), 0);
  return { repositories: list.length, stars: sum("stargazers_count"), forks: sum("forks_count"), changed: list.map(r => r.pushed_at).filter(d => typeof d === "string" && /^\d{4}-\d\d-\d\dT/.test(d)).sort().at(-1) ?? null };
}
type Page = { body: Buffer; zipped: Buffer; type: string };
const gzip = promisify(gzipCallback), MAX_BODY = LIMITS.bytes * 1.5, MAX_UPLOADS = 6, MAX_UPLOADS_EACH = 2, SLOWEST = 8 * 1024, MAX_ANSWER_MS = 120_000, PER_MINUTE = 600;
const ID = "([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})";
const AUDIT = new RegExp(`^/v1/audits/${ID}(/report)?$`), MOVE = new RegExp(`^/v1/findings/${ID}/transitions$`), PUBLIC = new RegExp(`^/audits/${ID}(\\.json)?$`);
const GUEST_AUDIT = new RegExp(`^/api/audits/${ID}(/report|/share)?$`), ORDER_ONE = new RegExp(`^/api/orders/${ID}(/quote)?$`), OPEN_REPORT = new RegExp(`^/api/public/${ID}(/owner|/open)?$`);
const SAFE = { "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY", "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" };

const plain = (v: string) => v.isWellFormed() && !/[\x00-\x08\x0b-\x1f\x7f]/.test(v);
const text = (v: unknown, name: string, max: number): string => { if (typeof v !== "string" || !v.trim() || v.length > max || !plain(v)) throw new HttpError(422, `"${name}" must be plain text of 1 to ${max} characters.`); return v.trim(); };
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function submission(b: unknown): Submission {
  if (!isObject(b)) throw new HttpError(422, "Send one JSON object.");
  const extra = Object.keys(b).find(k => !["name", "files", "components", "visibility", "authorized", "ai", "previous"].includes(k));
  if (extra) throw new HttpError(422, `Unknown field: "${extra.slice(0, 40)}".`);
  if (!Array.isArray(b.files) || !b.files.every(f => isObject(f) && typeof f.path === "string" && typeof f.content === "string")) throw new HttpError(422, `"files" must be a list of { "path", "content" }.`);
  if (b.components !== undefined && !(Array.isArray(b.components) && b.components.length <= 100 && b.components.every(c => isObject(c) && typeof c.name === "string" && plain(c.name) && c.name.trim() && c.name.length <= 100 && COMPONENT_TYPES.includes(c.type as any) && Array.isArray(c.paths) && c.paths.length && c.paths.every(p => typeof p === "string")))) throw new HttpError(422, `"components" must be a list of { "name", "type", "paths" }. Types: ${COMPONENT_TYPES.join(", ")}.`);
  if (b.visibility !== undefined && b.visibility !== "private" && b.visibility !== "public") throw new HttpError(422, `"visibility" must be "private" or "public".`);
  if (b.authorized !== undefined && typeof b.authorized !== "boolean") throw new HttpError(422, `"authorized" must be true or false.`);
  if (b.ai !== undefined && typeof b.ai !== "boolean") throw new HttpError(422, `"ai" must be true or false.`);
  if (b.previous !== undefined && !(typeof b.previous === "string" && new RegExp(`^${ID}$`).test(b.previous))) throw new HttpError(422, `"previous" must be the number of an earlier audit of yours.`);
  if (b.ai && !aiReady()) throw new HttpError(422, "The AI review is not switched on yet. Start the audit without it.");
  return {
    ai: b.ai, previous: b.previous as string | undefined, name: text(b.name, "name", 120), files: b.files.map(f => ({ path: f.path, content: f.content })), visibility: b.visibility, authorized: b.authorized,
    components: (b.components as any[] | undefined)?.map(c => ({ name: c.name.trim(), type: c.type, paths: c.paths })),
  };
}

export function createApi(store: Store, options: { onSubmit?: () => void; now?: () => number; perMinute?: number; app?: GuestDoor; git?: Git; graceMs?: number; orders?: Orders } = {}): Server & { pages: Cache<Page>; shelf: { clear(): void } } {
  const pages = new Cache<Page>(32 * 1024 * 1024, p => p.body.length + p.zipped.length + 300), now = options.now ?? Date.now;
  const perMinute = options.perMinute ?? PER_MINUTE, used = new Map<string, { n: number; until: number }>(), uploading = new Map<string, number>();
  const door = options.app, asks = new Pair(GUEST.requests, 60_000), sends = new Pair(GUEST.perHour, 3_600_000), signs = new Pair(30, 600_000), projects = new Pair(GUEST.projects, 3_600_000), proofs = new Pair(10, 3_600_000), ordering = new Pair(GUEST.orders, 3_600_000), orders = options.orders,
    sending = new Busyness(MAX_UPLOADS_EACH), answering = new Busyness(GUEST.open), building = new Gate(2, 50), grace = options.graceMs ?? 10_000, git = options.git ?? github, signIns = new SignIns();
  let uploads = 0, counted: { at: number; now: Promise<GitNumbers | null>; last: GitNumbers | null } | null = null, kept: { at: number; list: ReturnType<typeof library> } | null = null;

  /** Counts per account, in this process only. Strangers are limited by the proxy in front, which knows their real address. */
  function count(accountId: string) {
    const t = now(), u = used.get(accountId);
    if (!u || t >= u.until) { used.set(accountId, { n: 1, until: t + 60_000 }); return; }
    if (++u.n > perMinute) throw new HttpError(429, `You can send ${perMinute} requests a minute. Wait a moment and try again.`, { "retry-after": String(Math.ceil((u.until - t) / 1000)) });
  }

  /** Ends an upload that crawls, so it cannot keep a place from others. */
  async function paced<T>(req: IncomingMessage, size: () => number, work: Promise<T>): Promise<T> {
    const start = performance.now(); let timer: NodeJS.Timeout;
    const slow = new Promise<never>((_, no) => { timer = setInterval(() => { const ms = performance.now() - start; if (!req.complete && ms > grace && size() < ms / 1000 * SLOWEST) no(new HttpError(408, "This upload is too slow. Try again with a better connection.")); }, Math.min(1000, grace / 2)); });
    try { return await Promise.race([work, slow]); } finally { clearInterval(timer!); }
  }
  async function readJson(req: IncomingMessage, max: number): Promise<unknown> {
    if (!/^application\/json\b/i.test(req.headers["content-type"] ?? "")) throw new HttpError(415, "Send JSON with the header Content-Type: application/json.");
    if (Number(req.headers["content-length"] ?? 0) > max) throw new HttpError(413, "This request is too large.");
    const parts: Buffer[] = [];
    let size = 0;
    await paced(req, () => size, (async () => { for await (const part of req) { if ((size += part.length) > max) throw new HttpError(413, "This request is too large."); parts.push(part); } })());
    const all = Buffer.concat(parts); if (crowded(all)) throw new HttpError(422, "This JSON has too many parts.");
    try { return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(all)); } catch { throw new HttpError(400, "This is not valid JSON."); }
  }
  async function signedIn(req: IncomingMessage): Promise<Caller> {
    const key = /^Bearer (\S{20,200})$/.exec(req.headers.authorization ?? "")?.[1], who = key ? await store.caller(key) : null;
    if (!who || who.app) throw new HttpError(401, "Send a valid API key with the header Authorization: Bearer YOUR_KEY.");
    return who;
  }
  const json = (res: ServerResponse, status: number, value: unknown, headers = {}) => { res.writeHead(status, { ...SAFE, "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }).end(JSON.stringify(value)); };

  /** One finished report as bytes, signed once and then kept. Only two are made at a time, so a crowd that opens many large reports cannot freeze the rest. */
  const pageOf = (id: string, version: string, view: "full" | "open" | "held", html: boolean) => pages.get(`${id} ${version}-${view}-${html ? "h" : "j"}`, () => building.pass(async () => {
    const full = await store.report(id), shown = view !== "full" ? publicReport(full, view === "open" ? Infinity : now()) : full, body = Buffer.from(html ? reportHtml(shown) : JSON.stringify(store.sign(shown, view)));
    return { body, zipped: await gzip(body), type: html ? "text/html; charset=utf-8" : "application/json; charset=utf-8" };
  }, () => new HttpError(503, "Many reports are being opened right now. Try again in a few seconds.", { "retry-after": "5" })));

  async function sendReport(req: IncomingMessage, res: ServerResponse, id: string, who: Caller | null, html: boolean, app: "own" | "public" | null = null) {
    const seen = await store.access(id, who, who === null || app === "public");
    if (!seen) throw new HttpError(404, "There is no report here.");
    // The version is checked in the database every time, so a deleted or changed report never comes from memory.
    const version = seen.etag;
    let view: "full" | "open" | "held" = seen.full ? "full" : seen.opened ? "open" : "held"; // "open" is what strangers read after the hold: every detail, but no account names.
    let ends = 0;
    if (view === "held" || app) { const p = await pages.get(`${id} ${version} ends`, async () => { const b = Buffer.from(String(holdEnds(await store.report(id)))); return { body: b, zipped: b, type: "" }; }); ends = Number(p.body); if (view === "held" && now() >= ends) view = "open"; }
    if (app) {
      // The signed bytes are the same for everybody with this view. Only "access" differs, and it stands outside the signature.
      const { body } = await pageOf(id, version, view, false), rest = Buffer.from(`,"access":${JSON.stringify({ view, public: seen.shared, owner: seen.owner, mine: seen.mine, opened: seen.opened, opensAt: new Date(ends).toISOString() })}}`);
      res.writeHead(200, { ...SAFE, "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "content-length": body.length - 1 + rest.length }); if (req.method !== "HEAD") res.write(body.subarray(0, -1)); res.end(req.method === "HEAD" ? undefined : rest); return;
    }
    const zip = /\bgzip\b/.test(String(req.headers["accept-encoding"])), tag = `W/"${version}-${view}-${html ? "h" : "j"}"`;
    const headers = { ...SAFE, etag: tag, vary: "accept-encoding, authorization", "cache-control": who ? "private, no-cache" : "public, no-cache" };
    if (req.headers["if-none-match"]?.split(",").some(t => t.trim() === tag)) { res.writeHead(304, headers).end(); return; }
    const page = await pageOf(id, version, view, html);
    const out = zip ? page.zipped : page.body;
    res.writeHead(200, { ...headers, "content-type": page.type, "content-length": out.length, ...(zip ? { "content-encoding": "gzip" } : {}) }).end(req.method === "HEAD" ? undefined : out);
  }

  async function upload<T>(who: string, mine: number, work: () => Promise<T>): Promise<T> {
    uploads++; uploading.set(who, mine + 1);
    try { return await work(); } finally { uploads--; const left = uploading.get(who)! - 1; if (left) uploading.set(who, left); else uploading.delete(who); }
  }

  /** The visitor's door. Results are always private, and the engine tells nobody whether somebody else's result exists. */
  async function guest(req: IncomingMessage, res: ServerResponse, path: string, method: string, door: GuestDoor) {
    const from = placeOf(req, door), slow = asks.take(from, now());
    if (slow) throw new HttpError(429, "Too many requests. Wait a moment and try again.", { "retry-after": String(slow) });
    // A request is over when its answer has arrived, so somebody who reads very slowly keeps a place too.
    const leave = answering.enter(from); if (!leave) throw new HttpError(429, "Too many requests at the same time. Wait a moment and try again.", { "retry-after": "2" });
    res.once("close", leave);
    return visit(req, res, path, method, door, from);
  }
  async function visit(req: IncomingMessage, res: ServerResponse, path: string, method: string, door: GuestDoor, from: From) {
    if (path === "/api/ready" && method === "GET") return json(res, 200, { ready: true, sandbox: hasBox, ai: aiReady(), aiLines: GUEST.aiLines, days: GUEST.days, kept: GUEST.kept, keptWallet: GUEST.keptWallet, perHour: GUEST.perHour, projects: true, orders: orders?.offer() ?? null });
    if (path === "/api/key" && method === "GET") return json(res, 200, store.publicKey());
    // The list for the website and the Telegram sender. It is the same for everybody, so it is worked out at most every ten seconds.
    if (path === "/api/library" && method === "GET") {
      if (!kept || now() - kept.at > 10_000) { const mine = kept = { at: now(), list: library(store.db, now()) }; mine.list.catch(() => { if (kept === mine) kept = null; }); }
      return json(res, 200, await kept.list, { "cache-control": "public, max-age=10" });
    }
    // What GitHub counts for our own public repositories. The server asks once an hour, so no visitor's browser talks to GitHub for it. If GitHub is silent, the last answer stays.
    if (path === "/api/numbers" && method === "GET") {
      if (!counted || now() - counted.at > (counted.last ? 3_600_000 : 300_000)) { const last = counted?.last ?? null, mine = counted = { at: now(), last, now: gitNumbers(git).catch(() => last) }; mine.now.then(n => { mine.last = n; }); }
      return json(res, 200, { github: await counted.now }, { "cache-control": "public, max-age=300" });
    }
    const logo = method === "GET" && /^\/api\/library\/([a-z0-9][a-z0-9-]{0,59})\.png$/.exec(path); // Its address ends with ?v= and the picture's own mark, so a new logo has a new address
    if (logo) { const png = await logoOf(store.db, logo[1]!); if (!png) throw new HttpError(404, "There is no logo here."); res.writeHead(200, { ...SAFE, "content-type": "image/png", "content-length": png.length, "cache-control": "public, max-age=3600" }).end(png); return; }
    if (method !== "GET" && !fromOurApp(req, door)) throw new HttpError(403, "This request did not come from the OpenMark app.");
    const secret = secretOf(req), known = secret ? await store.caller(secret) : null, who = known?.app ? known : null;
    if (path === "/api/me" && method === "GET") return json(res, 200, { wallet: who?.wallet ? spelled(who.wallet) : null, audits: who ? await store.kept(who.accountId) : 0 });
    if (path === "/api/me" && method === "DELETE") { if (who) await store.forgetAll(who.accountId); res.writeHead(204, { ...SAFE, "set-cookie": noCookie(door) }).end(); return; }
    if (path === "/api/wallet/leave" && method === "POST") { if (secret) await store.signOut(secret); res.writeHead(204, { ...SAFE, ...(who && !who.wallet ? {} : { "set-cookie": noCookie(door) }) }).end(); return; }
    if ((path === "/api/wallet/start" || path === "/api/wallet/finish") && method === "POST") {
      const wait = signs.take(from, now()), b = await readJson(req, 10_000);
      if (wait) throw new HttpError(429, "Too many sign-ins. Wait a few minutes and try again.", { "retry-after": String(wait) });
      if (!isObject(b)) throw new HttpError(422, "Send one JSON object.");
      if (path.endsWith("start")) {
        if (typeof b.address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(b.address)) throw new HttpError(422, "This is not a wallet address.");
        return json(res, 200, signIns.start(b.address, req.headers.origin!, now(), from.one));
      }
      if (typeof b.nonce !== "string" || typeof b.signature !== "string") throw new HttpError(422, "The signature is missing.");
      if (b.signature.length > 132) throw new HttpError(422, "This is a smart wallet, and OpenMark cannot check its signature yet. Use a wallet with its own key.");
      const wallet = signIns.finish(b.nonce, b.signature, now());
      if (!wallet) throw new HttpError(401, "The signature does not fit this wallet, or it took longer than five minutes. Try again.");
      const fresh = newSecret(); await store.signIn(wallet, fresh, who ? secret : null);
      return json(res, 200, { wallet: spelled(wallet) }, { "set-cookie": cookieFor(fresh, door) });
    }
    if (path === "/api/audits" && method === "POST") {
      if (uploads >= MAX_UPLOADS) throw new HttpError(503, "Too many uploads right now. Try again in a few seconds.", { "retry-after": "5" });
      const wait = sends.take(from, now()), left = wait ? null : sending.enter(from);
      if (wait) throw new HttpError(429, `You can send ${GUEST.perHour} audits an hour. Try again in ${Math.ceil(wait / 60)} minutes.`, { "retry-after": String(wait) });
      if (!left) throw new HttpError(429, "Your other uploads are still coming in. Wait until one is done.", { "retry-after": "5" });
      uploads++;
      try {
        const sent = await readJson(req, MAX_BODY), at = isObject(sent) && sent.repo !== undefined ? repoRef(sent.repo) : null;
        // The name and the parts of a public project come from us. A visitor must not write words onto somebody else's report.
        if (at) { delete (sent as any).repo; delete (sent as any).components; delete (sent as any).previous; }
        const { name, files, components, ai, previous } = submission(sent);
        if (ai && tooLongForFreeAi(files)) throw new HttpError(422, `The free AI review takes up to ${GUEST.aiLines} lines of code. Start the audit without it.`);
        let project: Project | undefined;
        if (at) {
          const slow = projects.take(from, now());
          if (slow) throw new HttpError(429, `You can check ${GUEST.projects} public projects an hour. Try again in ${Math.ceil(slow / 60)} minutes.`, { "retry-after": String(slow) });
          project = await verify(at, files, git);
        }
        const fresh = who ? null : newSecret(), owner = who ?? await store.addGuest(fresh!);
        const a = await store.submit(owner.accountId, { name: project ? `${project.repo}${project.path && `/${project.path}`}` : name, files, components, ai, project, previous, from });
        options.onSubmit?.();
        return json(res, 202, { id: a.id, status: a.status }, fresh ? { "set-cookie": cookieFor(fresh, door) } : {});
      } finally { uploads--; left(); }
    }
    if (path === "/api/audits" && method === "GET") return json(res, 200, { items: who ? (await store.forApp(who.accountId)).map(({ at, ...a }) => ({ ...a, createdAt: new Date(at).toISOString() })) : [] });
    const one = ORDER_ONE.exec(path);
    if (orders && (path === "/api/orders" || one)) {
      if (!who?.wallet) throw new HttpError(401, "Connect a wallet first, so an audit you paid for is kept in your account.");
      if (one?.[2]) { const x = method === "POST" ? await orders.quote(who, one[1]!) : null; if (x) return json(res, 200, x); throw new HttpError(404, "There is no such order in this account."); }
      if (one && method === "GET") { const x = await orders.one(who, one[1]!); if (x) return json(res, 200, x); }
      if (one && method === "DELETE" && await orders.cancel(who, one[1]!)) { res.writeHead(204, SAFE).end(); return; }
      if (!one && method === "GET") return json(res, 200, { items: await orders.list(who) });
      if (!one && method === "POST") {
        if (uploads >= MAX_UPLOADS) throw new HttpError(503, "Too many uploads right now. Try again in a few seconds.", { "retry-after": "5" });
        const wait = ordering.take(from, now()), left = wait ? null : sending.enter(from);
        if (wait) throw new HttpError(429, `You can make ${GUEST.orders} orders an hour. Try again in ${Math.ceil(wait / 60)} minutes.`, { "retry-after": String(wait) });
        if (!left) throw new HttpError(429, "Your other uploads are still coming in. Wait until one is done.", { "retry-after": "5" });
        uploads++;
        try {
          const b = await readJson(req, MAX_BODY), no = isObject(b) && ["ai", "previous", "visibility", "authorized"].find(k => k in b); if (no) throw new HttpError(422, `Unknown field: "${no}".`);
          const { name, files, components } = submission(b); return json(res, 201, await orders.create(who, name, files, components ?? null));
        } finally { uploads--; left(); }
      }
      throw new HttpError(404, "There is no such order in this account.");
    }
    const o = OPEN_REPORT.exec(path);
    if (o && !o[2] && method === "GET") return sendReport(req, res, o[1]!, who, false, "public");
    if (o?.[2] && method === "POST") {
      const b = await readJson(req, 1000);
      if (o[2] === "/open") { if (!who || !(await store.openNow(o[1]!, who))) throw new HttpError(403, "Only the owner can open the details early."); return json(res, 200, { opened: true }); }
      const project = await store.projectOf(o[1]!);
      if (!project) throw new HttpError(404, "There is no report of a public project here.");
      const wait = proofs.take(from, now());
      if (wait) throw new HttpError(429, `Too many tries. Try again in ${Math.ceil(wait / 60)} minutes.`, { "retry-after": String(wait) });
      const fresh = who ? null : newSecret(), account = who ?? await store.addGuest(fresh!), claim = await store.claimLine(account.accountId, project.repoId);
      let proven = claim.proven;
      if (!proven && isObject(b) && b.check === true && await hasProofFile(project.repo, project.repoId, claim.line, git)) { await store.proven(account.accountId, project.repoId); proven = true; }
      return json(res, 200, { repo: project.repo, file: PROOF_FILE, line: claim.line, proven }, fresh ? { "set-cookie": cookieFor(fresh, door) } : {});
    }
    const m = GUEST_AUDIT.exec(path);
    if (m && who) {
      if (m[2] === "/report" && method === "GET") return sendReport(req, res, m[1]!, who, false, "own");
      if (m[2] === "/share" && method === "POST") {
        const b = await readJson(req, 1000);
        if (!isObject(b) || typeof b.public !== "boolean") throw new HttpError(422, `"public" must be true or false.`);
        if (await store.share(m[1]!, who, b.public)) return json(res, 200, { public: b.public });
      }
      if (!m[2] && method === "GET") { const a = await store.status(m[1]!, who); if (a) return json(res, 200, { id: a.id, name: a.name, status: a.status, step: a.step, ai: a.ai, repo: a.repo, visibility: a.visibility, ahead: a.ahead, error: a.status === "failed" ? a.error : null, scopeHash: a.scopeHash, createdAt: a.createdAt, finishedAt: a.finishedAt }); }
      if (!m[2] && method === "DELETE" && await store.remove(m[1]!, who)) { res.writeHead(204, SAFE).end(); return; }
    }
    throw new HttpError(404, "There is no such audit in this browser. It may be deleted, or it was made in another browser.");
  }

  async function route(req: IncomingMessage, res: ServerResponse) {
    if (!URL.canParse(req.url ?? "/", "http://local")) throw new HttpError(404, "There is nothing at this address.");
    const url = new URL(req.url ?? "/", "http://local"), path = url.pathname;
    // An address such as /api/../v1 must not reach a part of the engine that the web server keeps closed.
    if ((req.url ?? "/").split("?")[0] !== path) throw new HttpError(404, "There is nothing at this address.");
    const method = req.method === "HEAD" ? "GET" : req.method;
    if (path === "/health" && method === "GET") { await store.db.query("select 1"); return json(res, 200, { ok: true }); }
    if (door && path.startsWith("/api/")) return guest(req, res, path, method!, door);
    let m = PUBLIC.exec(path);
    if (m && method === "GET") return sendReport(req, res, m[1]!, null, !m[2]);
    if (!path.startsWith("/v1/")) throw new HttpError(404, "There is nothing at this address.");
    const who = await signedIn(req);
    count(who.accountId);

    if (path === "/v1/audits" && method === "POST") {
      const key = req.headers["idempotency-key"];
      if (key !== undefined && (typeof key !== "string" || !/^[\x21-\x7e]{1,200}$/.test(key))) throw new HttpError(422, "Idempotency-Key must be 1 to 200 plain characters.");
      if (uploads >= MAX_UPLOADS) throw new HttpError(503, "Too many uploads right now. Try again in a few seconds.");
      const mine = uploading.get(who.accountId) ?? 0;
      if (mine >= MAX_UPLOADS_EACH) throw new HttpError(429, "Your other uploads are still coming in. Wait until one is done.", { "retry-after": "5" });
      return upload(who.accountId, mine, async () => {
        const a = await store.submit(who.accountId, { ...submission(await readJson(req, MAX_BODY)), idempotencyKey: key ?? null });
        if (!a.repeated) options.onSubmit?.();
        return json(res, a.repeated ? 200 : 202, { id: a.id, status: a.status }, { location: `/v1/audits/${a.id}` });
      });
    }
    if (path === "/v1/audits" && method === "GET") {
      const limit = Number(url.searchParams.get("limit") ?? 20), cursor = url.searchParams.get("cursor");
      if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new HttpError(422, `"limit" must be a whole number from 1 to 100.`);
      let after = null;
      if (cursor) { const c = new RegExp(`^(\\d{4}-\\d\\d-\\d\\d[ \\d:.+-]{8,30})\\|${ID}$`).exec(Buffer.from(cursor, "base64url").toString()); if (!c || Number.isNaN(Date.parse(c[1]!))) throw new HttpError(422, `"cursor" is not valid.`); after = { at: c[1]!, id: c[2]! }; }
      // A date can look right and still not exist, like 30 February. The database knows (its error codes for bad values start with 22).
      const { items, next } = await store.list(who, limit, after).catch(e => { throw /^22/.test(e?.code) ? new HttpError(422, `"cursor" is not valid.`) : e; });
      return json(res, 200, { items: items.map(({ at, ...i }) => ({ ...i, createdAt: new Date(at).toISOString() })), next: next && Buffer.from(`${next.at}|${next.id}`).toString("base64url") });
    }
    if ((m = AUDIT.exec(path))) {
      if (m[2] && method === "GET") return sendReport(req, res, m[1]!, who, url.searchParams.get("format") === "html");
      if (!m[2] && method === "GET") { const a = await store.status(m[1]!, who); if (!a) throw new HttpError(404, "There is no such audit."); return json(res, 200, a); }
      if (!m[2] && method === "DELETE") { if (!(await store.remove(m[1]!, who))) throw new HttpError(404, "There is no such audit."); res.writeHead(204, SAFE).end(); return; }
    }
    if ((m = MOVE.exec(path)) && method === "POST") {
      const b = await readJson(req, 16 * 1024);
      if (!isObject(b) || !STATES.includes(b.to as State)) throw new HttpError(422, `"to" must be one of: ${STATES.join(", ")}.`);
      const done = await store.move(m[1]!, b.to as State, text(b.reason, "reason", 2000), who);
      if (!done) throw new HttpError(404, "There is no such finding.");
      return json(res, 200, done);
    }
    throw new HttpError(404, "There is nothing at this address.");
  }

  const server = createServer({ requestTimeout: 60_000, headersTimeout: 10_000, maxHeaderSize: 16 * 1024 }, (req, res) => {
    // An answer that nobody takes is cut off, or slow readers could hold connections and memory for ever.
    const cut = setTimeout(() => res.destroy(), MAX_ANSWER_MS).unref(); res.once("close", () => clearTimeout(cut));
    route(req, res).catch(err => {
      const status = err instanceof HttpError ? err.status : err instanceof InputError ? 422 : err instanceof Conflict ? 409 : err instanceof Busy ? 429 : err instanceof Gone ? 404 : noConnection(err) ? 503 : 500;
      if (req.destroyed && !req.complete) return; // The caller hung up, so there is nobody to answer.
      if (status === 500 || (status === 503 && !(err instanceof HttpError))) console.error("request failed:", describeError(err));
      if (res.headersSent) return void res.destroy();
      // A body we did not read must not be taken for the next request.
      json(res, status, { error: status === 500 ? "Something went wrong on our side." : status === 503 && !(err instanceof HttpError) ? "Too much is going on right now. Try again in a moment." : err.message }, { ...(err instanceof HttpError ? err.headers : status === 503 ? { "retry-after": "5" } : {}), ...(req.complete ? {} : { connection: "close" }) });
    });
  });
  return Object.assign(server, { pages, shelf: { clear: () => { kept = null; } } });
}
