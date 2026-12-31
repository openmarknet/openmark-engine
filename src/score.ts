// The scoring formula from the project brief. Pure functions, no input or output.
export type Severity = "critical" | "high" | "medium" | "low";
export type Basis = "reproduced" | "tool_and_model" | "tool_only" | "model_only";
export type State = "candidate" | "reproduced" | "confirmed" | "disputed" | "fixed" | "accepted" | "invalid";
export type Scored = { id: string; severity: Severity; basis: Basis; state: State };
export type Score = { score: number | null; withheld: string | null; deltas: Record<string, number> };

export const POINTS: Record<Severity, number> = { critical: 40, high: 15, medium: 5, low: 1 };
export const CAPS: Partial<Record<Severity, number>> = { critical: 39, high: 69 };
// Decided on 27 December 2026: a finding that only one tool reported counts a quarter, like one that only the AI reported.
export const WEIGHTS: Record<Basis, number> = { reproduced: 1, tool_and_model: 0.6, model_only: 0.25, tool_only: 0.25 };

// "Accepted" means the owner lives with the risk. The risk is still there, so it still counts.
export const isOpen = (f: Pick<Scored, "state">) => f.state !== "fixed" && f.state !== "invalid";
export const isSerious = (f: Pick<Scored, "severity">) => f.severity === "critical" || f.severity === "high";
export const needsProof = (f: Scored) => isOpen(f) && isSerious(f) && f.basis !== "reproduced" && f.state !== "confirmed";
const cents = (n: number) => Math.round(n * 100) / 100;

function value(findings: Scored[]): number {
  let total = 100, cap = 100;
  for (const f of findings) {
    total -= POINTS[f.severity] * WEIGHTS[f.basis];
    cap = Math.min(cap, CAPS[f.severity] ?? 100);
  }
  return cents(Math.max(0, Math.min(total, cap)));
}

export function score(findings: Scored[]): Score {
  const open = findings.filter(isOpen), leads = open.filter(needsProof).length;
  if (leads) return { score: null, withheld: `${leads} serious ${leads === 1 ? "lead needs" : "leads need"} proof or a human reviewer first`, deltas: {} };
  const now = value(open), deltas: Record<string, number> = {}, known = new Map<string, number>();
  // Findings of the same severity and basis change the score equally, so each kind is worked out once.
  for (const f of open) {
    const kind = `${f.severity} ${f.basis}`;
    if (!known.has(kind)) known.set(kind, cents(value(open.filter(o => o !== f)) - now));
    deltas[f.id] = known.get(kind)!;
  }
  return { score: now, withheld: null, deltas };
}

/** The project shows its weakest component. If an assessed part has no score, the project has none either. */
export function projectScore(parts: { assessed: boolean; score: number | null }[]): number | null {
  const assessed = parts.filter(p => p.assessed);
  return !assessed.length || assessed.some(p => p.score === null) ? null : Math.min(...assessed.map(p => p.score!));
}

const NEXT: Record<State, State[]> = {
  candidate: ["reproduced", "confirmed", "disputed", "invalid", "accepted", "fixed"],
  reproduced: ["confirmed", "disputed", "fixed", "accepted"],
  confirmed: ["disputed", "fixed", "accepted"],
  disputed: ["reproduced", "confirmed", "invalid"],
  accepted: ["fixed", "disputed"], fixed: ["disputed"], invalid: ["disputed"],
};
export const STATES = Object.keys(NEXT) as State[];
export const canMove = (from: State, to: State) => NEXT[from].includes(to);
/** An owner may answer a finding, never clear it: otherwise anyone could raise their own score. */
export const mayMove = (role: "customer" | "reviewer", to: State) => role === "reviewer" || to === "disputed" || to === "accepted";
