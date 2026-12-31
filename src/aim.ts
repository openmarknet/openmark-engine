// Where an attack on one lead should aim: the functions that anybody can call and that reach the marked line, and the ones that change what those functions read.
// It works on the text, so it is the same for every compiler. A wrong guess costs some tries and can never make a finding: only a working attack does.
import type { SourceFile } from "./manifest.ts";
import { blankComments } from "./rules.ts";

export type Lead = { path: string; line: number };
/** fns: functions that reach the line, mates: functions that touch the same stored values. */
export type Aim = { path: string; contract: string; fns: string[]; mates: string[] };
type Fn = { name: string; open: boolean; body: string; from: number; to: number };
type Unit = { path: string; name: string; kind: string; bases: string[]; from: number; to: number; stored: string[]; fns: Fn[] };

const words = (s: string) => new Set(s.match(/[A-Za-z_$][\w$]*/g) ?? []);
/** Reads the contracts of one file in one walk through the text. A head is what stands before a bracket and is looked at once, so a strange file cannot hold this up. */
function units(f: SourceFile): Unit[] {
  const code = blankComments(f.content), out: Unit[] = []; let deep = 0, from = 0, unit: Unit | null = null, fn: Fn | null = null, open = 0;
  const value = (s: string) => { const t = s.split(/=(?!>)/, 1)[0]!.trimEnd(); if (!/^\s*(?:using|event|error|import|function|modifier)\b/.test(t) && !/\b(?:constant|immutable)\b/.test(t)) { const name = /[A-Za-z_$][\w$]*$/.exec(t.slice(-200))?.[0]; if (name) unit!.stored.push(name); } };
  for (const m of code.matchAll(/[{};]/g)) {
    const at = m.index, head = deep < 2 ? code.slice(from, at) : "";
    if (m[0] === "{") {
      if (deep === 0) {
        const c = /\b(contract|library)\s+([A-Za-z_$][\w$]*)/.exec(head);
        if (c) { const is = /\bis\b/.exec(head); out.push(unit = { path: f.path, name: c[2]!, kind: c[1]!, bases: is ? [...words(head.slice(is.index + 2))] : [], from: from + c.index, to: code.length, stored: [], fns: [] }); }
      } else if (deep === 1 && unit) {
        const h = /\b(function|modifier)\s+([A-Za-z_$][\w$]*)/.exec(head); open = at;
        if (h) unit.fns.push(fn = { name: h[2]!, open: h[1] === "function" && /\b(?:external|public)\b/.test(head) && !/\b(?:view|pure)\b/.test(head), body: head.slice(h.index + h[0].length), from: from + h.index, to: code.length });
      }
      deep++;
    } else if (m[0] === "}") {
      deep = Math.max(0, deep - 1);
      if (deep === 1 && fn) { fn.body += code.slice(open, at); fn.to = at + 1; fn = null; }
      if (deep === 0 && unit) { unit.to = at + 1; unit = null; }
    } else if (deep === 1 && unit) value(head);
    if (deep < 2) from = at + 1;
  }
  return out;
}

/** For each lead the contracts to attack, out of those that the stress test could start. An empty list means that nobody can reach the line from outside. */
export function aim(files: SourceFile[], leads: Lead[], ready: { path: string; name: string }[]): Aim[][] {
  const all = files.filter(f => f.path.endsWith(".sol")).flatMap(units), named = new Map(all.map(u => [u.name, u]));
  const family = (u: Unit, seen = new Set<Unit>()): Unit[] => { if (!seen.has(u)) { seen.add(u); for (const b of u.bases) if (named.has(b)) family(named.get(b)!, seen); } return [...seen]; };
  return leads.map(lead => {
    const text = files.find(f => f.path === lead.path)?.content; if (text === undefined) return [];
    let from = 0; for (let n = 1; n < lead.line && from >= 0; n++) from = text.indexOf("\n", from) + 1 || -1; if (from < 0) return [];
    const end = (text.indexOf("\n", from) + 1 || text.length + 1) - 1, home = all.find(u => u.path === lead.path && u.from <= end && u.to >= from), marked = home?.fns.filter(f => f.from <= end && f.to > from) ?? [];
    if (!home) return [];
    return ready.flatMap(({ path, name }): Aim[] => {
      const me = all.find(u => u.path === path && u.name === name); if (!me) return [];
      const kin = family(me), fns = [...kin, ...all.filter(u => u.kind === "library")].flatMap(u => u.fns); if (!kin.includes(home) && home.kind !== "library") return [];
      // From the marked function to everybody who calls it, until nothing new turns up. A lead outside of a function stands for the whole contract.
      const reach = new Set(marked.map(f => f.name)); for (let size = -1; size !== reach.size;) { size = reach.size; for (const f of fns) if (!reach.has(f.name)) for (const w of words(f.body)) if (reach.has(w)) { reach.add(f.name); break; } }
      const own = kin.flatMap(u => u.fns).filter(f => f.open), hits = own.filter(f => !marked.length || reach.has(f.name)); if (!hits.length) return [];
      const stored = new Set(kin.flatMap(u => u.stored)), touched = new Set(fns.filter(f => reach.has(f.name)).flatMap(f => [...words(f.body)]).filter(w => stored.has(w)));
      const names = (list: Fn[]) => [...new Set(list.map(f => f.name))].slice(0, 40), chosen = names(hits);
      return [{ path, contract: name, fns: chosen, mates: names(own.filter(f => !chosen.includes(f.name) && [...words(f.body)].some(w => touched.has(w)))) }];
    });
  });
}
