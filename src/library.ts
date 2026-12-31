import type { Db, Row } from "./db.ts";
import { InputError } from "./manifest.ts";
import { cleanLogo } from "./logo.ts";
import { needsProof } from "./score.ts";
import { Conflict, publicReport, settled } from "./store.ts";

// Which finished reports are shown on the website and in the Telegram channel. Everybody reads this one list, so no place can show another score.
// A report gets in only through a person with access to the server (cli.ts publish). There is no way in over the internet.
export type Entry = { slug: string; project: string; about: string; kind: "contract" | "code"; category: string; language: string | null; network: string | null; origin: "pick" | "holder" | "paid" | "sponsor" | "own"; sponsor?: string; notes?: [string, string][]; places?: [string, string][] };
export const CATEGORIES = ["Savings", "Lending", "Exchange", "Payments", "Treasury", "Wallet", "Bridge", "Token", "Game", "AI agent", "App", "API", "Library", "Other"];
const MOST = 500;

export function entryOf(b: Record<string, unknown>): Entry {
  const words = (key: string, max: number, need = true) => { const v = String(b[key] ?? "").trim(); if ((need && !v) || v.length > max || !v.isWellFormed() || /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(v)) throw new InputError(`"${key}" must be plain text of ${need ? 1 : 0} to ${max} characters.`); return v; };
  const one = <T extends string>(key: string, list: readonly T[]) => { if (!list.includes(b[key] as T)) throw new InputError(`"${key}" must be one of: ${list.join(", ")}.`); return b[key] as T; };
  const slug = words("slug", 60); if (!/^[a-z0-9][a-z0-9-]*$/.test(slug)) throw new InputError(`"slug" may only hold small letters, digits and hyphens.`);
  if (["app", "api", "brand", "docs", "project", "report", "reports", "styles", "website"].includes(slug)) throw new InputError("This slug is already an address on reports.openmark.net.");
  const origin = one("origin", ["pick", "holder", "paid", "sponsor", "own"] as const), sponsor = words("sponsor", 80, origin === "sponsor");
  if (sponsor && origin !== "sponsor") throw new InputError("Only a sponsored report names a sponsor.");
  // notes: what a reader has to know about this code, in our own words. places: where exactly this code runs, as [name, address]. Both only for our own code, because for others we could not know it.
  const pairs = (key: string, most: number, long: number) => { const v = b[key]; if (v === undefined) return undefined; if (origin !== "own" || !Array.isArray(v) || !v.length || v.length > most || !v.every(x => Array.isArray(x) && x.length === 2)) throw new InputError(`"${key}" does not fit.`); return v.map((x, i) => { const one = { [`${key} ${i + 1}, name`]: x[0], [`${key} ${i + 1}, text`]: x[1] }, [n, t] = Object.entries(one).map(([k, y], j) => { const s = String(y ?? "").trim(); if (!s || s.length > (j ? long : 80) || !s.isWellFormed() || /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(s)) throw new InputError(`"${k}" must be plain text.`); return s; }); return [n, t] as [string, string]; }); };
  const notes = pairs("notes", 8, 400), places = pairs("places", 8, 42); if (places?.some(([, at]) => !/^0x[0-9a-fA-F]{40}$/.test(at))) throw new InputError("A place needs the address of a contract.");
  return { slug, project: words("project", 60), about: words("about", 200, false), kind: one("kind", ["contract", "code"] as const), category: one("category", CATEGORIES), language: words("language", 30, false) || null, network: words("network", 30, false) || null, origin, ...(sponsor && { sponsor }), ...(notes && { notes }), ...(places && { places }) };
}

/** Lets a report into the library. It refuses whatever our own rules do not allow in public. */
export async function publish(db: Db, id: string, entry: Entry, by: string, logo?: Buffer): Promise<void> {
  if (!by.trim()) throw new InputError("Say who has read this report."); const pic = logo && cleanLogo(logo);
  await db.tx(async tx => {
    const [a] = await tx.query("select a.status, a.origin, a.visibility, a.repo_id, g.guest, r.body from audit a join account g on g.id = a.account_id left join report r on r.audit_id = a.id where a.id = $1 for update of a", [id]);
    if (!a) throw new InputError("There is no audit with this number.");
    if (a.status !== "done" || !a.body) throw new Conflict("This audit is not finished.");
    if (a.origin === "benchmark") throw new Conflict("Our own test contracts are part of the website already.");
    if (a.visibility !== "public") throw new Conflict("This report is private. Only its owner can open it.");
    if (a.guest && !a.repo_id) throw new Conflict("This report belongs to a visitor and is deleted after some days, so it cannot be kept in the library.");
    if (a.body.findings.some((f: Row) => needsProof(settled(f, f.history) as any))) throw new Conflict("A serious finding has neither a proof nor a reviewer's decision. Confirm it or mark it as invalid first.");
    const [other] = await tx.query("select a.repo_id from publication p join audit a on a.id = p.audit_id where p.slug = $1 and p.audit_id <> $2 limit 1", [entry.slug, id]);
    if (other && String(other.repo_id) !== String(a.repo_id)) throw new Conflict("This slug already belongs to another project.");
    await tx.query("insert into publication (audit_id, slug, entry, approved_by) values ($1, $2, $3::jsonb, $4) on conflict (audit_id) do update set slug = excluded.slug, entry = excluded.entry, approved_by = excluded.approved_by", [id, entry.slug, JSON.stringify(entry), by.trim()]);
    if (pic) await tx.query("insert into project_logo (slug, png, tag) values ($1, $2, $3) on conflict (slug) do update set png = excluded.png, tag = excluded.tag, at = now()", [entry.slug, pic.png.toString("base64"), pic.tag]);
  });
}
export const withdraw = async (db: Db, id: string): Promise<boolean> => { const gone = (await db.query("delete from publication where audit_id = $1 returning audit_id", [id])).length > 0; await db.query("delete from project_logo where slug not in (select slug from publication)"); return gone; };
/** The logo of a project that is in the library right now, or nothing. */
export const logoOf = async (db: Db, slug: string): Promise<Buffer | null> => { const [l] = await db.query("select l.png from project_logo l where l.slug = $1 and exists (select 1 from publication p join audit a on a.id = p.audit_id where p.slug = l.slug and a.visibility = 'public')", [slug]); return l ? Buffer.from(l.png, "base64") : null; };

const works = (f: Row) => f.basis === "reproduced" || (f.proof?.result === "exploit works" && f.proof.environment === "stress test");
/** The same attack was run again on this version and failed. The random attacks of the stress test do not count, they may never have tried it. */
const retried = (r: Row) => r.tools.some((t: Row) => t.status === "done" && ((t.tool === "repeated attack" && /^No longer works/.test(t.detail ?? "")) || (t.tool === "exploit proof" && /^exploit fails/.test(t.detail ?? ""))));

/** What the website and the Telegram sender read. Only facts for a card: no code, no file names, no words about a finding that is still held back. */
export async function library(db: Db, now: number): Promise<Row[]> {
  const rows = await db.query(`select p.audit_id as id, p.slug, p.entry, l.tag, a.opened_at is not null as opened, r.body from publication p join audit a on a.id = p.audit_id join report r on r.audit_id = a.id left join project_logo l on l.slug = p.slug
    where a.visibility = 'public' and p.slug in (select slug from publication group by slug order by max(at) desc limit $1) order by a.finished_at, a.id`, [MOST]);
  const projects = new Map<string, Row>(), early = new Map<string, Set<Row>>(); // early: attacks on older versions that are still private
  for (const { id, slug, entry, tag, opened, body } of rows) {
    const real = new Map<string, Row>(body.findings.map((f: Row) => [f.id, settled(f, f.history)])), shown = publicReport(body, opened ? Infinity : now), kept = shown.findings.filter((f: Row) => !f.heldUntil && !f.unproven), held = shown.findings.filter((f: Row) => (f.heldUntil || f.unproven) && f.open).length;
    const p = projects.get(slug) ?? { versions: [], reports: [] };
    // Such an attack is not over because a new version came in. It counts as private until the same attack was run again.
    const wait = early.get(slug) ?? new Set<Row>(), again = retried(body); if (again) { for (const r of wait) r.attacked = true; wait.clear(); }
    Object.assign(p, entry, { private: held + wait.size, live: true, ...(tag && { logo: `/api/library/${slug}.png?v=${tag}` }) }); p.versions.push(id); // The newest version comes last and decides the words.
    const line: Row = { id, ...(held && { held }), ...(again && { retried: true }), name: shown.name, sample: false, score: shown.score, scopeHash: shown.scopeHash, finishedAt: shown.finishedAt, tools: shown.tools.map((t: Row) => ({ tool: t.tool, status: t.status, ...(/Left out: /.test(t.detail ?? "") && { partial: true }) })), findings: kept.map((f: Row) => ({ severity: f.severity, basis: f.basis, state: real.get(f.id)!.state, title: f.title, rule: f.rule, works: works(f) })) };
    if (shown.findings.some((s: Row) => (s.heldUntil || s.unproven) && s.open && works(body.findings.find((f: Row) => f.id === s.id)))) wait.add(line);
    early.set(slug, wait); p.reports.push(line);
    projects.set(slug, p);
  }
  return [...projects.values()].reverse();
}
