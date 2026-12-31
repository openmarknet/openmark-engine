import type { Played, Saved, Stress, StressHit } from "./sandbox.ts";

// What a repeated attack means. "fails" lets a report say that the attack no longer works, so it needs every reason to believe that, and one doubt is enough against it.
export type Verdict = { state: "works"; hit: StressHit; known: boolean; same: boolean } | { state: "fails" } | { state: "unclear"; why: string };

/** known: the attack test found it on this version as well. same: the saved steps themselves got through, and not only an attack of the same kind.
 *  played: what happened when the saved steps ran on this version, or why they could not run. stress: the ordinary attack test of the same version. */
export function verdict(a: Saved, played: Played | string, stress: Stress | null): Verdict {
  const no = (why: string): Verdict => ({ state: "unclear", why });
  // The old steps may fail only because a number changed. When the attack test finds the same kind of way into the same contract, the hole is still open.
  const near = stress?.hits.find(h => h.contract === a.contract && h.rule === a.rule); if (near) return { state: "works", hit: near, known: true, same: typeof played !== "string" && Boolean(played.hit) };
  if (typeof played !== "string" && played.hit) return { state: "works", hit: played.hit, known: false, same: true };
  if (!a.play) return no("its exact steps were not saved");
  if (typeof played === "string") return no(played);
  const tried = stress?.tried.find(t => t.path === played.path && t.name === a.contract); if (!tried) return no("the attack test did not run on this contract");
  if (a.play.eth && !played.money) return no("the contract could not be given money first");
  if ((a.rule === 2 && !played.owner) || ((a.rule === 3 || a.rule === 6) && !played.token) || ((a.rule === 4 || a.rule === 7) && !played.asks)) return no("the contract no longer shows what the attack changed");
  // A contract that refuses everybody would stop every attack, and that is no repair. Somebody has to be able to use what the attack used.
  const used = a.play.steps.filter(s => s.data !== "0x").every(s => played.usable[s.fn] || tried.worked.includes(a.play!.fns[s.fn]!.name));
  // A setup function may close for good after the start. That is the usual repair of a takeover, so there it is enough that the contract does something at all.
  return used || (a.rule === 2 && (played.usable.some(Boolean) || tried.worked.length > 0)) ? { state: "fails" } : no("nobody can use a function it needs any more");
}

/** One line for the report. It names no contract and no function, because everybody can read it while the finding itself is still private. */
export function sentence(all: Verdict[]): { status: "done" | "skipped"; detail: string } {
  const n = all.length, works = all.filter(v => v.state === "works").length, fails = all.filter(v => v.state === "fails").length, why = [...new Set(all.flatMap(v => v.state === "unclear" ? [v.why] : []))];
  if (works && !all.some(v => v.state === "works" && v.same)) return { status: "done", detail: `Still works: an attack of the same kind as ${n === 1 ? "the one" : "one"} found on an earlier version got through` };
  if (works) return { status: "done", detail: n === 1 ? "Still works: the attack found on an earlier version was run again and got through" : `Still works: ${works} of ${n} attacks found on an earlier version got through again, or one of the same kind did` };
  if (fails === n) return { status: "done", detail: n === 1 ? "No longer works: the attack found on an earlier version was run again and failed" : `No longer works: all ${n} attacks found on an earlier version were run again and failed` };
  return { status: "skipped", detail: `Could not be repeated${n > 1 ? `: ${n - fails} of ${n} attacks found on an earlier version` : ""}, because ${why.join(", and because ")}` };
}
