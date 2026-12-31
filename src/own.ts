// The report on our own code. It goes the same way as every other report: the same checks, the same rules for the library, the same signature.
// The file holds the entry for the library and one written answer for each point that is not simply open. Only a person with access to the server can use it.
import type { Db } from "./db.ts";
import { InputError } from "./manifest.ts";
import { entryOf, publish } from "./library.ts";
import { STATES, type State } from "./score.ts";
import { Conflict, type Store } from "./store.ts";

type Answer = { rule: string; path: string; line: number; state: State; reason: string };
const key = (f: { rule: string; path: string; line: number }) => `${f.rule} ${f.path} ${f.line}`;

/** Every finding needs exactly one answer, and every answer its finding. So a point that is new after a change of the code can never pass by unseen. */
export async function publishOwn(db: Db, store: Store, id: string, file: { entry: Record<string, unknown>; answers: Answer[] }, by: string, logo?: Buffer): Promise<void> {
  if (!by.trim()) throw new InputError("Say who answers for these points."); const entry = entryOf({ ...file.entry, origin: "own" });
  const [a] = await db.query("select account_id, status, repo_id, origin from audit where id = $1", [id]); if (!a) throw new InputError("There is no audit with this number.");
  if (a.status !== "done") throw new Conflict("This audit is not finished."); if (a.repo_id || a.origin === "benchmark") throw new Conflict("This is not an audit of our own code.");
  const found = (await store.report(id)).findings as { id: string; rule: string; path: string; line: number; state: State }[], answers = new Map(file.answers.map(x => [key(x), x]));
  if (answers.size !== file.answers.length) throw new InputError("Two answers name the same point.");
  const open = found.filter(f => !answers.has(key(f))), lost = [...answers.keys()].filter(k => !found.some(f => key(f) === k));
  if (open.length || lost.length || found.length !== answers.size) throw new Conflict(`Answers and findings do not match.${open.length ? ` Without an answer: ${open.map(key).join(", ")}.` : ""}${lost.length ? ` Without a finding: ${lost.join(", ")}.` : ""}`);
  for (const x of file.answers) if (!["invalid", "accepted"].includes(x.state) || !STATES.includes(x.state) || !(x.reason?.trim().length > 20)) throw new InputError(`The answer to ${key(x)} needs a decision, invalid or accepted, and a reason.`);
  const reviewer = { accountId: a.account_id, name: by.trim(), role: "reviewer" as const }, owner = { accountId: a.account_id, name: by.trim(), role: "customer" as const };
  for (const f of found) { const x = answers.get(key(f))!; if (f.state !== x.state) await store.move(f.id, x.state, x.reason.trim(), reviewer); }
  await store.share(id, owner, true); await store.openNow(id, owner); await publish(db, id, entry, by, logo);
}
