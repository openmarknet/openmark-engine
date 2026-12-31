import type { KeyObject } from "node:crypto";
import type { Db, Row, Tx } from "./db.ts";
import { canonical, InputError, publicKey, sha256, signManifest, signReport, type ComponentSpec, type Manifest, type SourceFile } from "./manifest.ts";
import type { Origin, Result, ToolCache } from "./pipeline.ts";
import { canMove, isOpen, isSerious, mayMove, needsProof, projectScore, score, type Scored, type State } from "./score.ts";
import { GUEST, Line, Meter, type From } from "./guest.ts";
import { randomBytes } from "node:crypto";
import type { Project } from "./repo.ts";
import { STRESS_RULES } from "./rules.ts";
import type { Saved } from "./sandbox.ts";
import { readManifest, type LeftOut } from "./worker.ts";

export type Caller = { accountId: string; name: string; role: "customer" | "reviewer"; app?: boolean; wallet?: string | null };
export type Submission = { name: string; files: SourceFile[]; components?: ComponentSpec[] | null; visibility?: "private" | "public"; authorized?: boolean; origin?: Origin; ai?: boolean; idempotencyKey?: string | null; project?: Project; previous?: string | null; from?: From; paid?: boolean };
export type Job = { id: string; lease: string; origin: Origin; manifest: Manifest; files: SourceFile[]; ai: boolean; attacks: Saved[] };
export class Conflict extends Error {}
export class Busy extends Error {}
export class Gone extends Error {}

/** How many audits with an AI review everybody together can start in 24 hours. Each one costs money. One address gets GUEST.ai of them. */
const AI_A_DAY = Math.max(0, Number(process.env.OPENMARK_AI_PER_DAY ?? 10) || 0);
const j = JSON.stringify, MAX_WAITING = 20, MAX_ATTEMPTS = 3, MAX_KEPT = 500, MAX_PACKAGES = 10_000, MAX_DETAIL = 2000;
export const HOLD_DAYS = 90, PROOF_DAYS = 90, OPEN_ACCOUNT = "public projects";
/** So long may one worker hold an audit. It has to be longer than auditTime (worker.ts). */
export const LEASE_MINUTES = 35;
export const NOTICE = "This report says what was checked and what was found on one date. It is not a guarantee that the code is safe, and it is not legal or financial advice.";

export class Store {
  db: Db; key: KeyObject; readMs = 10_000; // How long reading one submission may take.
  line = new Line(); aiHere = new Meter(GUEST.ai, 86_400_000); // Both know addresses, so both stay in memory
  constructor(db: Db, key: KeyObject) { this.db = db; this.key = key; }

  async account(name: string): Promise<string> {
    return (await this.db.query("insert into account (name) values ($1) on conflict (name) do update set name = excluded.name returning id", [name]))[0]!.id;
  }
  async addKey(name: string, secret: string, role: Caller["role"]): Promise<void> {
    await this.db.query("insert into api_key (hash, account_id, role) values ($1, $2, $3)", [sha256(secret), await this.account(name), role]);
  }
  /** The keys of API customers and reviewers. Each has a number, the start of its hash, which opens nothing. Sign-ins of visitors are left out. */
  keys(): Promise<Row[]> {
    return this.db.query("select left(k.hash, 12) as number, a.name, k.role, k.created_at as made, k.revoked_at as cancelled from api_key k join account a on a.id = k.account_id where not a.app order by a.name, k.created_at, k.hash");
  }
  /** Cancels one key at once: every request looks the key up again. The row stays, so it can be seen later when it ended. */
  cancelKey(number: string): Promise<{ name: string; before: boolean } | null> {
    return this.db.tx(async tx => {
      const found = /^[0-9a-f]{12}$/.test(number) ? await tx.query("select k.hash, a.name, k.revoked_at is not null as before from api_key k join account a on a.id = k.account_id where left(k.hash, 12) = $1 and not a.app for update of k", [number]) : [];
      if (found.length !== 1) return null;
      await tx.query("update api_key set revoked_at = coalesce(revoked_at, now()) where hash = $1", [found[0]!.hash]);
      return { name: found[0]!.name, before: found[0]!.before };
    });
  }
  async caller(secret: string): Promise<Caller | null> {
    const [r] = await this.db.query("select a.id, a.name, a.app, a.wallet, k.role from api_key k join account a on a.id = k.account_id where k.hash = $1 and k.revoked_at is null and (k.expires_at is null or k.expires_at > now())", [sha256(secret)]);
    return r ? { accountId: r.id, name: r.name, role: r.role, app: r.app, wallet: r.wallet } : null;
  }
  /** A visitor without an account. The name is random and says nothing about the person. */
  addGuest(secret: string): Promise<Caller> {
    return this.db.tx(async tx => {
      const name = `guest ${sha256(secret).slice(0, 24)}`, [a] = await tx.query("insert into account (name, guest) values ($1, true) returning id", [name]);
      await tx.query("insert into api_key (hash, account_id, role) values ($1, $2, 'customer')", [sha256(secret), a!.id]);
      return { accountId: a!.id, name, role: "customer" as const, app: true, wallet: null };
    });
  }
  /** Signs a wallet in under a new secret. What the visitor did before in this browser moves into the account. */
  signIn(wallet: string, secret: string, before: string | null): Promise<void> {
    return this.db.tx(async tx => {
      await tx.query("insert into account (name, wallet) values ($1, $2) on conflict (wallet) do nothing", [`wallet ${wallet}`, wallet]);
      const [a] = await tx.query("select id from account where wallet = $1", [wallet]);
      await tx.query("insert into api_key (hash, account_id, role, expires_at) values ($1, $2, 'customer', now() + make_interval(days => $3))", [sha256(secret), a!.id, GUEST.days]);
      if (!before) return;
      const [g] = await tx.query("select g.id from api_key k join account g on g.id = k.account_id where k.hash = $1 and g.guest for update of g", [sha256(before)]);
      if (g) { await tx.query("update audit set account_id = $1, idempotency_key = null where account_id = $2", [a!.id, g.id]); await tx.query("insert into repo_owner (account_id, repo_id, code, proven_at) select $1, repo_id, code, proven_at from repo_owner where account_id = $2 on conflict do nothing", [a!.id, g.id]); await tx.query("delete from account where id = $1", [g.id]); }
      else await tx.query("delete from api_key where hash = $1", [sha256(before)]);
    });
  }
  async signOut(secret: string): Promise<void> { await this.db.query("delete from api_key k using account a where k.hash = $1 and a.id = k.account_id and a.wallet is not null", [sha256(secret)]); }
  /** Deletes the visitor or the account of the wallet, with every result. */
  async forgetAll(accountId: string): Promise<void> { await this.release("a.account_id = $2 and g.app", [accountId]); await this.db.query("delete from account where id = $1 and app", [accountId]); }
  /** A finished report about a public project belongs to everybody. It loses the link to the visitor who started it, and stays. */
  private async release(which: string, params: unknown[]): Promise<number> {
    return (await this.db.query(`update audit a set account_id = $1, idempotency_key = null from account g where g.id = a.account_id and a.repo_id is not null and a.status = 'done' and ${which} returning a.id`, [await this.account(OPEN_ACCOUNT), ...params])).length;
  }
  /** The list in the app: every result of one visitor or wallet, with the number of open findings by severity. */
  forApp(accountId: string): Promise<Row[]> {
    return this.db.query(`select a.id, a.name, a.status, a.visibility, a.repo, a.created_at as at, manifest->>'scopeHash' as "scopeHash",
      count(f.id) filter (where f.severity in ('critical', 'high'))::int as high, count(f.id) filter (where f.severity = 'medium')::int as medium, count(f.id) filter (where f.severity = 'low')::int as low,
      a.status = 'done' and not exists (select 1 from tool_run t where t.audit_id = a.id and t.tool = 'slither' and t.status = 'done') as unchecked
      from audit a left join finding f on f.audit_id = a.id and f.state not in ('fixed', 'invalid') where a.account_id = $1 group by a.id order by a.created_at desc, a.id desc limit $2`, [accountId, GUEST.keptWallet + GUEST.kept]);
  }
  async kept(accountId: string): Promise<number> { return (await this.db.query("select count(*)::int as n from audit where account_id = $1", [accountId]))[0]!.n; }
  /** Deletes results of visitors after the promised days, and visitors with nothing left. */
  async sweep(): Promise<void> {
    await this.release("g.guest and a.created_at < now() - make_interval(days => $2)", [GUEST.days]);
    await this.db.query("delete from audit a using account g where g.id = a.account_id and g.guest and a.created_at < now() - make_interval(days => $1)", [GUEST.days]);
    await this.db.query("delete from account g where g.guest and g.created_at < now() - interval '1 day' and not exists (select 1 from audit a where a.account_id = g.id)");
    await this.db.query("delete from api_key where expires_at < now()"); await this.db.query("delete from ai_use where at < now() - interval '2 days'");
    // Saved tool answers name files and functions of the code that was sent. They only help with a second try, so they must not outlive a deleted result.
    await this.db.query("delete from tool_cache where created_at < now() - interval '1 day'");
  }

  /** Throws what an audit of these files would throw. */
  async fits(files: SourceFile[], components?: ComponentSpec[] | null): Promise<void> { if ((await readManifest(files, components, this.readMs)).dependencies.length > MAX_PACKAGES) throw new InputError(`These files list more than ${MAX_PACKAGES} packages. Send the project in smaller parts.`); }

  async submit(accountId: string, s: Submission): Promise<{ id: string; status: string; repeated: boolean }> {
    const visibility = s.project ? "public" : s.visibility ?? "private", origin = s.origin ?? "submission";
    if (visibility === "public" && !s.authorized && !s.project) throw new InputError("A public report needs your confirmation that you may have this code audited in public.");
    const manifest = await readManifest(s.files, s.components, this.readMs);
    // Each package repeats the path of its list, so a few MB sent could become hundreds of MB stored.
    if (manifest.dependencies.length > MAX_PACKAGES) throw new InputError(`These files list more than ${MAX_PACKAGES} packages. Send the project in smaller parts.`);
    const requestHash = sha256(canonical([s.name, manifest.scopeHash, manifest.components, visibility, origin, ...(s.ai ? ["ai"] : []), ...(s.previous ? [s.previous] : [])]));
    const place = s.from ? await this.room(s.from) : null;
    try { const a = await this.enter(accountId, s, manifest, requestHash, visibility, origin); if (!a.repeated) place?.keep(a.id); return a; } finally { place?.drop(); }
  }
  /** Forgets audits that no longer wait. */
  private async tidy(): Promise<void> {
    const ids = [...this.line.waiting.keys()].filter(id => !id.startsWith("place")); if (!ids.length) return;
    const still = new Set((await this.db.query("select id from audit where id = any($1::uuid[]) and status in ('queued', 'running')", [ids])).map(r => r.id)); for (const id of ids) if (!still.has(id)) this.line.waiting.delete(id);
  }
  /** A place in the line for one address. The fuller the line, the fewer places one address gets. */
  private async room(from: From) {
    await this.tidy(); const { one, block } = this.line.of(from), most = this.line.waiting.size * 2 >= GUEST.line ? 2 : GUEST.waitingHere;
    if (one.length >= most || block.length >= most * 2) throw new Busy("Too many audits from your internet connection are waiting. Send the next one when one of them is done.");
    return this.line.hold(from);
  }
  private enter(accountId: string, s: Submission, manifest: Manifest, requestHash: string, visibility: string, origin: Origin): Promise<{ id: string; status: string; repeated: boolean }> {
    return this.db.tx(async tx => {
      // One submission at a time per account, so two quick requests cannot both slip under the limit.
      const [owner] = await tx.query("select app, wallet from account where id = $1 for update", [accountId]), guest = Boolean(owner?.app), most = guest ? GUEST.waiting : MAX_WAITING, keep = !guest ? MAX_KEPT : owner!.wallet ? GUEST.keptWallet : GUEST.kept;
      if (s.idempotencyKey) {
        const [old] = await tx.query("select id, status, request_hash from audit where account_id = $1 and idempotency_key = $2", [accountId, s.idempotencyKey]);
        if (old && old.request_hash !== requestHash) throw new Conflict("This Idempotency-Key was already used for a different request.");
        if (old) return { id: old.id, status: old.status, repeated: true };
      }
      const [waiting] = await tx.query("select count(*) filter (where status in ('queued', 'running'))::int as n, count(*)::int as kept from audit where account_id = $1", [accountId]);
      if (!s.paid && waiting!.n >= most) throw new Busy(`You already have ${most} audits waiting. Send the next one when one of them is done.`);
      if (!s.paid && waiting!.kept >= keep) throw new Busy(`You have ${keep} audits stored, which is the most ${guest && !owner!.wallet ? "a browser without an account" : "an account"} can keep. Delete old ones first.`);
      // One shared line for all visitors, so a crowd cannot fill the disk or keep customers waiting for hours.
      if (guest && !s.paid && (await tx.query("select count(*)::int as n from audit a join account g on g.id = a.account_id where g.app and a.status in ('queued', 'running')"))[0]!.n >= GUEST.line) throw new Busy("Many audits are waiting right now. Try again in a few minutes.");
      // Only your own code: a stranger must not learn from a repeated attack what is still private about somebody else's project.
      if (s.previous && (s.project || !(await tx.query("select 1 from audit where id = $1 and account_id = $2 and status <> 'failed' and repo_id is null", [s.previous, accountId])).length)) throw new InputError("The earlier audit is not here any more. Start this audit without it.");
      if (s.ai && !s.paid) {
        await tx.query("select pg_advisory_xact_lock(4180)");
        // The uses are counted apart from the audits, so deleting an audit gives nothing back.
        const [used] = await tx.query("select greatest((select count(*) from ai_use where at > now() - interval '1 day'), (select count(*) from audit where ai and not paid and created_at > now() - interval '1 day'))::int as n");
        if (used!.n >= AI_A_DAY) throw new Busy("The AI review is used up for today. Start the audit without it, or try again tomorrow.");
        if (s.from && this.aiHere.take(Line.key(s.from), Date.now())) throw new Busy(`The AI review can be used ${GUEST.ai} times a day from one internet connection. Start the audit without it, or try again tomorrow.`);
        await tx.query("insert into ai_use default values");
      }
      const [a] = await tx.query("insert into audit (account_id, name, origin, visibility, authorized, idempotency_key, request_hash, manifest, signature, ai, repo, repo_id, repo_commit, repo_path, previous_id, paid) values ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, $12, $13, $14, $15, $16) returning id",
        [accountId, s.name, origin, visibility, s.authorized ?? false, s.idempotencyKey ?? null, requestHash, j(manifest), signManifest(manifest, this.key), s.ai ?? false, s.project?.repo ?? null, s.project?.repoId ?? null, s.project?.commit ?? null, s.project?.path ?? null, s.previous ?? null, s.paid ?? false]);
      await tx.query("insert into audit_file select $1::uuid, path, content from jsonb_to_recordset($2::jsonb) as x(path text, content text)", [a!.id, j(s.files)]);
      return { id: a!.id, status: "queued", repeated: false };
    });
  }

  /** Takes the oldest waiting audit of the address or account that has waited longest for its turn, so nobody can block the rest, also not with a new cookie for every audit. Several workers can ask at once, and a job whose worker died comes back after LEASE_MINUTES. `quick` leaves out the audits with an AI review, which can take half an hour. */
  async claim(quick = false): Promise<Job | null> {
    await this.db.query("update audit set status = 'failed', error = 'The audit stopped several times.', finished_at = now(), lease = null where status = 'running' and lease_until < now() and attempts >= $1", [MAX_ATTEMPTS]);
    await this.db.query("delete from audit_file f using audit a, account g where a.id = f.audit_id and g.id = a.account_id and g.app and a.status = 'failed'");
    // Only the time of the last turn goes along to the database, never the address behind it.
    await this.tidy(); const known = [...this.line.waiting].filter(([id]) => !id.startsWith("place"));
    const [a] = await this.db.query(`update audit set status = 'running', attempts = attempts + 1, lease = gen_random_uuid(), lease_until = now() + interval '${LEASE_MINUTES} minutes'
      where id = (select q.id from audit q left join unnest($2::uuid[], $3::float8[]) as t(id, at) on t.id = q.id where (status = 'queued' or (status = 'running' and lease_until < now())) and attempts < $1 and not ($4::boolean and ai)
        and not exists (select 1 from audit p where p.id = q.previous_id and p.status in ('queued', 'running'))
        order by q.paid desc, case when t.id is not null then to_timestamp(t.at / 1000) else (select max(coalesce(o.finished_at, o.lease_until)) from audit o where o.account_id = q.account_id and o.status <> 'queued') end nulls first, created_at limit 1 for update of q skip locked)
      returning id, lease, origin, manifest, ai, paid, attempts, previous_id, repo_id, repo_path`, [MAX_ATTEMPTS, known.map(([id]) => id), known.map(([, from]) => this.line.turns.get(Line.key(from)) ?? null), quick]);
    if (!a) return null;
    this.line.serve(a.id);
    if (a.ai && !a.paid && a.attempts > 1) await this.db.query("insert into ai_use default values"); // Another try asks the AI again
    const files = await this.db.query("select path, content from audit_file where audit_id = $1 order by path", [a.id]);
    return { id: a.id, lease: a.lease, origin: a.origin, manifest: a.manifest, files: files as SourceFile[], ai: a.ai, attacks: await this.earlier(a) };
  }
  /** The attacks that worked on the version before this one. One that a reviewer has called invalid is no attack. One from before attacks were saved still counts, without its steps. */
  private async earlier(a: Row): Promise<Saved[]> {
    const id = a.previous_id ?? (a.repo_id && (await this.db.query("select id from audit where repo_id = $1 and repo_path is not distinct from $2 and status = 'done' and id <> $3 order by finished_at desc, id desc limit 1", [a.repo_id, a.repo_path, a.id]))[0]?.id); if (!id) return [];
    const saved = (await this.db.query("select body from attack where audit_id = $1 order by n", [id])).map(r => r.body as Saved), found = await this.db.query("select rule, path, proof, state from finding where audit_id = $1 and proof->>'environment' = 'stress test' and proof->>'result' = 'exploit works'", [id]);
    const fits = (f: Row, s: Saved) => f.proof.rule === STRESS_RULES[s.rule].rule && f.path === s.path && f.proof.name === s.contract, kept = saved.filter(s => !found.some(f => f.state === "invalid" && fits(f, s)));
    for (const f of found) if (f.state !== "invalid" && !saved.some(s => fits(f, s))) { const rule = (Object.keys(STRESS_RULES).map(Number) as Saved["rule"][]).find(n => STRESS_RULES[n].rule === f.proof.rule); if (rule) kept.push({ rule, path: f.path, contract: f.proof.name, play: null }); }
    return kept;
  }

  /** Writes everything at once, and only while this worker still holds the job. */
  finish(job: Job, r: Result & { leftOut?: LeftOut[] }): Promise<boolean> {
    return this.db.tx(async tx => {
      if (!(await tx.query("update audit set status = 'done', error = null, finished_at = now(), lease = null, lease_until = null, step = null, tokens = $3::jsonb, left_out = $4::jsonb where id = $1 and lease = $2 returning id", [job.id, job.lease, j(r.tokens ?? []), j(r.leftOut ?? [])])).length) return false;
      await forget(tx, job.id);
      await tx.query("insert into component (audit_id, name, type, files, assessed, level, withheld) select $1::uuid, name, type, files, assessed, level, withheld from jsonb_to_recordset($2::jsonb) as x(name text, type text, files int, assessed boolean, level text, withheld text)", [job.id, j(r.components)]);
      await tx.query("insert into tool_run select $1::uuid, tool, status, detail, ms from jsonb_to_recordset($2::jsonb) as x(tool text, status text, detail text, ms int)", [job.id, j(r.tools.map(t => ({ ...t, detail: short(t.detail) })))]);
      await tx.query(`with added as (insert into finding (audit_id, component, rule, title, severity, basis, state, path, line, evidence, fix, proof, review)
        select $1::uuid, component, rule, title, severity, basis, state, path, line, evidence, fix, nullif(proof, 'null'::jsonb), nullif(review, 'null'::jsonb) from jsonb_to_recordset($2::jsonb)
        as x(component text, rule text, title text, severity text, basis text, state text, path text, line int, evidence text, fix text, proof jsonb, review jsonb) returning id, state, basis)
        insert into finding_transition (finding_id, to_state, actor, reason) select id, state, 'engine', case basis when 'reproduced' then 'Found by a tool and proven by a working exploit' when 'model_only' then 'Found by the AI reviewer' when 'tool_and_model' then 'Found by a tool, and the AI reviewer agrees' else 'Found by a tool' end from added`, [job.id, j(r.findings)]);
      if (r.attacks.length) await tx.query("insert into attack (audit_id, n, body) select $1::uuid, n - 1, body from jsonb_array_elements($2::jsonb) with ordinality as x(body, n)", [job.id, j(r.attacks)]);
      await rescore(tx, job.id);
      return true;
    });
  }

  /** Puts the job back for another try, or ends it when it is final or out of tries. */
  async fail(job: Job, message: string, final = false): Promise<void> {
    await this.db.tx(async tx => {
      const [a] = await tx.query("update audit set status = case when $5::boolean or attempts >= $3 then 'failed' else 'queued' end, finished_at = case when $5::boolean or attempts >= $3 then now() end, error = $4, lease = null, lease_until = null, step = null where id = $1 and lease = $2 returning status", [job.id, job.lease, MAX_ATTEMPTS, message, final]);
      if (a?.status === "failed") await forget(tx, job.id);
    });
  }
  /** What the worker is doing right now, for the person who waits. */
  async step(job: Job, name: string): Promise<void> { await this.db.query("update audit set step = $3 where id = $1 and lease = $2", [job.id, job.lease, name]); }

  async status(id: string, who: Caller): Promise<Row | null> {
    return (await this.db.query("select id, name, status, visibility, repo, error, step, ai, case when status = 'queued' then (select count(*)::int from audit q where q.status in ('queued', 'running') and q.created_at < audit.created_at) end as ahead, manifest->>'scopeHash' as \"scopeHash\", created_at as \"createdAt\", finished_at as \"finishedAt\" from audit where id = $1 and ($2::boolean or account_id = $3)", [id, who.role === "reviewer", who.accountId]))[0] ?? null;
  }
  async list(who: Caller, limit: number, after?: { at: string; id: string } | null): Promise<{ items: Row[]; next: { at: string; id: string } | null }> {
    const rows = await this.db.query(`select id, name, status, visibility, created_at::text as at from audit where account_id = $1 ${after ? "and (created_at, id) < ($3::timestamptz, $4::uuid)" : ""} order by created_at desc, id desc limit $2`, [who.accountId, limit + 1, ...(after ? [after.at, after.id] : [])]);
    const items = rows.slice(0, limit), last = items.at(-1);
    return { items, next: rows.length > limit && last ? { at: last.at, id: last.id } : null };
  }
  /** A cheap look at which version of a report exists and how much of it this reader may see. The large body is loaded separately.
   *  Whoever starts an audit of a public project is a stranger to it, so they see what everybody sees until they prove that it is theirs. */
  async access(id: string, who: Caller | null, open = who === null): Promise<{ etag: string; full: boolean; opened: boolean; shared: boolean; owner: boolean; mine: boolean } | null> {
    const [r] = await this.db.query(`select r.etag, a.visibility = 'public' as shared, a.repo_id is not null as project, a.opened_at is not null as opened, a.account_id = $2::uuid as mine,
      exists (select 1 from repo_owner o where o.account_id = $2::uuid and o.repo_id = a.repo_id and o.proven_at > now() - make_interval(days => $3)) as owner
      from report r join audit a on a.id = r.audit_id where a.id = $1`, [id, who?.accountId ?? null, PROOF_DAYS]);
    if (!r) return null;
    const mine = r.mine === true, reviewer = who?.role === "reviewer", owner = r.owner === true;
    if (!(reviewer || mine || (open && r.shared))) return null;
    return { etag: r.etag, full: reviewer || owner || (mine && !r.project), opened: r.opened, shared: r.shared, owner, mine: mine && !r.project };
  }
  /** Shares a report of your own code with everybody, or takes it back. A public project is always public. */
  async share(id: string, who: Caller, on: boolean): Promise<boolean> {
    const [a] = await this.db.query("select repo_id, status from audit where id = $1 and account_id = $2", [id, who.accountId]);
    if (!a) return false;
    if (a.repo_id) throw new Conflict("The report of a public project is always public.");
    if (a.status !== "done") throw new Conflict("Wait until the audit is done.");
    await this.db.query("update audit set visibility = $3, authorized = authorized or $4::boolean, opened_at = case when $4::boolean then opened_at end where id = $1 and account_id = $2", [id, who.accountId, on ? "public" : "private", on]);
    return true;
  }
  /** The owner has fixed it, or does not want to wait: every detail becomes public now. */
  async openNow(id: string, who: Caller): Promise<boolean> {
    const a = await this.access(id, who, true);
    if (!a?.shared || !(a.owner || a.mine)) return false;
    await this.db.query("update audit set opened_at = coalesce(opened_at, now()) where id = $1", [id]);
    return true;
  }
  async projectOf(id: string): Promise<{ repo: string; repoId: number } | null> {
    const [a] = await this.db.query("select repo, repo_id from audit where id = $1 and repo_id is not null and status = 'done'", [id]);
    return a ? { repo: a.repo, repoId: Number(a.repo_id) } : null;
  }
  /** The line an owner puts into the project. It is made for one account, so a stranger who copies it proves nothing. */
  async claimLine(accountId: string, repoId: number): Promise<{ line: string; proven: boolean }> {
    const [r] = await this.db.query("insert into repo_owner (account_id, repo_id, code) values ($1, $2, $3) on conflict (account_id, repo_id) do update set code = repo_owner.code returning code, proven_at > now() - make_interval(days => $4) as proven", [accountId, repoId, `openmark-owner=${randomBytes(18).toString("base64url")}`, PROOF_DAYS]);
    return { line: r!.code, proven: r!.proven === true };
  }
  async proven(accountId: string, repoId: number): Promise<void> { await this.db.query("update repo_owner set proven_at = now() where account_id = $1 and repo_id = $2", [accountId, repoId]); }
  async report(id: string): Promise<Row> {
    const [r] = await this.db.query("select body from report where audit_id = $1", [id]);
    if (!r) throw new Gone("There is no report here.");
    return r.body;
  }

  /** Every view of a report gets its own signature, so a public report with private findings can be checked as well. "view" says which one it is: full, open or held. */
  sign(report: Row, view: "full" | "open" | "held"): Row { return signReport({ ...report, view }, this.key); }
  publicKey() { return publicKey(this.key); }

  async remove(id: string, who: Caller): Promise<boolean> {
    if (who.app && await this.release("a.account_id = $2 and a.id = $3", [who.accountId, id])) return true;
    return (await this.db.query("delete from audit where id = $1 and account_id = $2 returning id", [id, who.accountId])).length > 0;
  }

  move(findingId: string, to: State, reason: string, who: Caller): Promise<{ from: State; to: State } | null> {
    return this.db.tx(async tx => {
      const [f] = await tx.query("select f.audit_id, f.state, f.proof from finding f join audit a on a.id = f.audit_id where f.id = $1 and ($2::boolean or a.account_id = $3)", [findingId, who.role === "reviewer", who.accountId]);
      if (!f) return null;
      // The audit is locked first, so two decisions at once cannot leave a report with an old score.
      await tx.query("select 1 from audit where id = $1 for update", [f.audit_id]);
      const from: State = (await tx.query("select state from finding where id = $1", [findingId]))[0]!.state;
      if (!mayMove(who.role, to)) throw new Conflict("Only a reviewer can make this decision. You can accept or dispute a finding.");
      if (!canMove(from, to)) throw new Conflict(`A finding cannot go from ${from} to ${to}.`);
      if (to === "reproduced" && !f.proof) throw new Conflict("This finding has no working proof yet.");
      await tx.query("update finding set state = $2 where id = $1", [findingId, to]);
      await tx.query("insert into finding_transition (finding_id, from_state, to_state, actor, reason) values ($1, $2, $3, $4, $5)", [findingId, from, to, `${who.role}: ${who.name}`, reason]);
      await rescore(tx, f.audit_id);
      return { from, to };
    });
  }

  toolCache: ToolCache = {
    get: async key => (await this.db.query("select result from tool_cache where key = $1", [key]))[0]?.result,
    put: async (key, value) => { await this.db.query("insert into tool_cache (key, result) values ($1, $2::jsonb) on conflict do nothing", [key, j(value)]); },
  };
}

/** Code sent through the app is deleted as soon as the audit ends. The report keeps only the lines around a finding. */
const forget = (tx: Tx, id: string) => tx.query("delete from audit_file f using audit a, account g where f.audit_id = $1 and a.id = f.audit_id and g.id = a.account_id and g.app", [id]);

/** The state that counts for proof and score. An owner may answer after a reviewer confirmed, but only a reviewer can take that back. */
export function settled(f: Row, history: Row[]): Row {
  const last = history.filter(h => String(h.actor).startsWith("reviewer:") && ["confirmed", "disputed", "invalid"].includes(h.to)).at(-1);
  return isOpen(f as any) && last?.to === "confirmed" ? { ...f, state: "confirmed" } : f;
}

/** Works the scores out again and stores the finished report, in the same transaction as the change that caused it. */
async function rescore(tx: Tx, id: string): Promise<void> {
  const [a] = await tx.query("select id, name, origin, manifest, tokens, left_out, repo, repo_commit, repo_path, created_at, finished_at from audit where id = $1", [id]), left = a!.left_out as LeftOut[];
  const parts = await tx.query("select name, type, files, assessed, level, withheld from component where audit_id = $1 order by name", [id]);
  const findings = await tx.query("select id, component, rule, title, severity, basis, state, path, line, evidence, fix, proof, review from finding where audit_id = $1 order by array_position(array['critical', 'high', 'medium', 'low'], severity), path, line, rule", [id]);
  const history = await tx.query("select t.finding_id, t.from_state as \"from\", t.to_state as \"to\", t.actor, t.reason, t.at from finding_transition t join finding f on f.id = t.finding_id where f.audit_id = $1 order by t.id", [id]);
  const tools = await tx.query("select tool, status, detail, ms from tool_run where audit_id = $1 order by tool", [id]);
  const log = new Map<string, Row[]>(), deltas: Record<string, number> = {};
  for (const { finding_id, ...t } of history) { const l = log.get(finding_id); if (l) l.push(t); else log.set(finding_id, [t]); }
  const components = parts.map((p): Row => {
    // Without a level the part was read by the tools, but nothing yet stands behind a number.
    if (!p.assessed || !p.level || p.withheld?.startsWith("no score yet")) return { ...p, score: null };
    // What did not fit into the list counts like everything else.
    const more = left.filter(l => l.component === p.name).flatMap(l => Array.from({ length: l.n }, (): Scored => ({ id: "", severity: l.severity, basis: l.basis, state: l.basis === "reproduced" ? "reproduced" : "candidate" })));
    const s = score([...findings.filter(f => f.component === p.name).map(f => settled(f, log.get(f.id) ?? [])) as unknown as Scored[], ...more]);
    Object.assign(deltas, s.deltas);
    return { ...p, score: s.score, withheld: s.withheld };
  });
  await tx.query("update component c set score = x.score, withheld = x.withheld from jsonb_to_recordset($2::jsonb) as x(name text, score numeric, withheld text) where c.audit_id = $1 and c.name = x.name", [id, j(components)]);
  const m = a!.manifest as Manifest, checked = components.reduce((n, c) => n + (c.assessed ? c.files : 0), 0);
  const body = j({
    version: 2, id, name: a!.name, ...(a!.repo && { project: { repo: a!.repo, commit: a!.repo_commit, path: a!.repo_path } }), sample: a!.origin === "benchmark", createdAt: a!.created_at, finishedAt: a!.finished_at,
    // The last decision about a finding. It shows when somebody passes on an older copy of the report.
    updatedAt: new Date(history.reduce((last, t) => Math.max(last, new Date(t.at).getTime()), new Date(a!.finished_at).getTime())), scopeHash: m.scopeHash,
    score: projectScore(components as any), coverage: { files: m.files.filter(f => f.language).length, analysed: checked, unassigned: m.unassigned }, languages: m.languages,
    components, findings: findings.map(f => ({ ...f, delta: deltas[f.id] ?? null, history: log.get(f.id) ?? [] })), ...missing(left, findings.length), tools, tokens: a!.tokens,
  });
  await tx.query("insert into report (audit_id, etag, body) values ($1, $2, $3::jsonb) on conflict (audit_id) do update set etag = excluded.etag, body = excluded.body", [id, sha256(body).slice(0, 32), body]);
}

/** Says in the report itself how much its list leaves out. Without a gap nothing is added. */
function missing(left: LeftOut[], listed: number): Row {
  if (!left.length) return { notice: NOTICE };
  const of = (s: string) => left.reduce((n, l) => n + (l.severity === s ? l.n : 0), 0), n = { critical: of("critical"), high: of("high"), medium: of("medium"), low: of("low") }, total = n.critical + n.high + n.medium + n.low, say = (x: number) => x.toLocaleString("en-GB");
  return { leftOut: { total, ...n }, notice: `${NOTICE} The list shows the ${say(listed)} most serious findings. ${say(total)} more did not fit into one report: ${Object.entries(n).filter(([, x]) => x).map(([k, x]) => `${say(x)} ${k}`).join(", ")}. They count in the score.` };
}
/** Names in the code can be as long as their author likes. What is cut off must not hide that something was left out. */
const short = (detail: string) => (detail.length <= MAX_DETAIL ? detail : `${detail.slice(0, MAX_DETAIL).toWellFormed()}...${/[Ll]eft out[ :]/.test(detail.slice(MAX_DETAIL - 10)) ? " Left out: more than fits here" : ""}`);

const N = "[\\d,]+";
/** The sentences about a tool that hold only a status and numbers. The order counts, and everything else is not shown. */
const PLAIN = [`${N} files? read, ${N} rules, version \\d+`, `version [\\d.]+, ${N} of ${N} files? checked in the sandbox(?:, saved result)?`, `${N} contracts? followed (?:from deposit to shares|function by function, ${N} rules)`, `None of the ${N} files? could be checked`,
  `${N} passed, ${N} failed`, `${N} contracts? attacked in ${N} random runs`, `${N} tokens? bought and sold, ${N} owner powers? seen`, `${N} files? read, ${N} claims? made, ${N} refuted by the AI skeptic`, `${N} serious leads? attacked, ${N} attacks? tried, ${N} worked`, `${N} of ${N} deliberate mistakes? (?:was|were) noticed by the project's own tests`, "(?:exploit works|exploit fails)(?=,|$)",
  "The tool stopped before it finished, so its part was not checked\\.", "The AI review stopped before it finished, so its part was not checked\\.", "The tests of the project did not build or did not finish in 20 seconds\\.",
  "(?:Still works|No longer works): (?:the attack|an attack|all|[\\d,]+ of)[\\w\\s,]*", "Could not be repeated(?:: [\\w\\s]+)?",
  "Not run\\. (?:There is no Solidity code in this project(?: apart from tests)?|There is no token in this project|There is no contract to deploy|The code did not compile|The project came without Foundry tests|No AI model is connected yet|It was not chosen for this audit|There is no code apart from tests, or the files are too large|Nobody has written an attack for this code yet|Compiling or running submitted code needs the sandbox, which is not set up yet)\\.?"].map(p => new RegExp(`^${p}`));
/** A tool in a held report: status and counts. Its full words name files and functions, and those point at a finding that is still private. "Left out: " stays, because a check with gaps must not read as a complete one. */
const REAL_CHAIN = "A contract can behave differently on a real chain than in a test"; // Says nothing about this project, so it may stay
function closedTool(t: Row): Row {
  const said = PLAIN.map(p => p.exec(t.detail)?.[0]).find(Boolean) ?? (t.status === "done" ? "Done" : t.status === "failed" ? "The tool stopped before it finished, so its part was not checked." : "Not run.");
  const parts = [said.replace(/\.$/, ""), ...(t.detail.includes(REAL_CHAIN) ? [REAL_CHAIN] : []), ...(/[Ll]eft out[ :]/.test(t.detail) ? ["Left out: a part of the code, named when the details are public"] : [])];
  return { ...t, detail: parts.length > 1 ? parts.join(". ") : said };
}

/** The clock starts when the owner could first read the report, not when the code was sent. */
export const holdEnds = (report: Row) => new Date(report.finishedAt).getTime() + HOLD_DAYS * 86_400_000;
/** What strangers may read. Serious and medium findings keep their place but lose every detail until the hold ends.
 *  A Critical or High without a proof or a reviewer's yes stays closed after that too. It is marked "unproven" from the first day, so nobody reads a suspicion as a fact. */
export function publicReport(report: Row, now: number): Row {
  const until = holdEnds(report), role = (h: Row) => ({ ...h, actor: String(h.actor).split(":")[0] });
  // An attack of our own test worked. It is said without the place, so nobody reads "not proven" next to it.
  const attacked = (f: Row) => f.proof?.result === "exploit works";
  const closed = (f: Row) => ({ id: f.id, component: f.component, severity: f.severity, state: f.state, open: isOpen(f as any) });
  if (now >= until) return { ...report, findings: report.findings.map((f: Row) => needsProof(settled(f, f.history) as any) ? { ...closed(f), unproven: true, ...(attacked(f) && { attacked: true }) } : { ...f, history: f.history.map(role) }) };
  const grave = (f: Row) => isSerious(f as any) || f.severity === "medium", hot = new Set(report.findings.filter(grave).map((f: Row) => `${f.path}\0${f.line}`));
  // A small finding on the same line as a serious one would point at it, so it is held too. Others show their own line only.
  const held = (f: Row) => grave(f) || hot.has(`${f.path}\0${f.line}`), ownLine = (f: Row) => f.evidence.split("\n").find((l: string) => l.startsWith(`${f.line}  `)) ?? "";
  // The owner powers name the same functions as the findings, so they wait as long.
  return { ...report, tokens: [], tools: (report.tools ?? []).map(closedTool), findings: report.findings.map((f: Row) => held(f) ? needsProof(settled(f, f.history) as any) ? { ...closed(f), unproven: true, ...(attacked(f) && { attacked: true }) } : { ...closed(f), heldUntil: new Date(until).toISOString() } : { ...f, evidence: ownLine(f), history: f.history.map((h: Row) => ({ ...role(h), reason: null })) }) };
}
