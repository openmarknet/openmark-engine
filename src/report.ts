import type { Row } from "./db.ts";
const ESC: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const e = (v: unknown) => String(v ?? "").replace(/[&<>"']/g, c => ESC[c]!);
const day = (v: string) => new Date(v).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const cap = (s: string) => s[0]!.toUpperCase() + s.slice(1);
const BASIS: Record<string, string> = { reproduced: "Proven by a working exploit", tool_and_model: "Found by a tool and an AI model", tool_only: "Found by a tool, not proven yet", model_only: "Found by an AI model only" };

const CSS = `:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#040506;color:#f5f9fe;font:16px/1.55 system-ui,sans-serif}main{max-width:860px;margin:0 auto;padding:56px 24px 80px}h1{font-size:clamp(30px,6vw,46px);line-height:1.08;letter-spacing:-.03em;margin:0 0 10px;overflow-wrap:anywhere}h2{font-size:21px;margin:48px 0 12px}h3{font-size:17px;margin:0;overflow-wrap:anywhere}p{margin:6px 0;max-width:68ch}ul{padding-left:20px;max-width:68ch}.q{color:#929cb0}.score{font-size:64px;font-weight:650;line-height:1;margin:30px 0 8px}.sample{background:#bfd5fe;color:#0a1020;padding:10px 16px;border-radius:10px;font-weight:600;margin-bottom:32px}.box{border:1px solid #1f2532;background:#0c0f16;border-radius:14px;padding:18px 20px;margin:12px 0}pre{overflow:auto;background:#040506;border:1px solid #1f2532;border-radius:8px;padding:12px;font:13px/1.6 ui-monospace,monospace}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px 12px 10px 0;border-top:1px solid #1f2532;vertical-align:top}code{overflow-wrap:anywhere;font-size:13px}@media(max-width:560px){table,tbody,tr,td{display:block}thead{display:none}td{border:0;padding:2px 0}tr{border-top:1px solid #1f2532;padding:10px 0;display:block}}`;

/** What the two models said, in words. An opinion is never called a proof. */
function opinion(o: Row): string {
  const said = !o.reviewer ? "The AI reviewer does not think this can be used." : { stands: "The AI skeptic tried to refute this and could not.", refuted: "The AI reviewer agrees, the AI skeptic does not.", unsure: "The AI skeptic could not decide." }[o.skeptic as string] ?? "";
  const judged = o.judge ? ` ${{ stands: "The AI judge followed it to the end and it works.", refuted: "The AI judge does not think it works.", unsure: "The AI judge could not decide." }[o.judge as string] ?? ""}` : "";
  return `${said}${judged}${o.reason ? ` ${o.reason}` : ""} This is the opinion of an AI model, not a proof.`;
}

function finding(f: Row): string {
  if (f.heldUntil) return `<section class="box"><h3>${cap(e(f.severity))} finding in ${e(f.component)}</h3><p class="q">Status: ${e(f.state)}. The details stay private until ${day(f.heldUntil)}, so the owner has time to fix it.</p></section>`;
  if (f.unproven) return `<section class="box"><h3>${cap(e(f.severity))} finding in ${e(f.component)}</h3><p class="q">Status: ${e(f.state)}. The details are not public, because ${f.attacked ? "an attack worked in our test and only the owner may read how" : "this finding has no proof and no reviewer has confirmed it"}.</p></section>`;
  const gain = f.delta > 0 ? ` Fixing it would raise this part's score by ${e(f.delta)}.` : "";
  return `<section class="box"><h3>${e(f.title)}</h3><p class="q">${cap(e(f.severity))}. ${e(BASIS[f.basis])}. Status: ${e(f.state)}. ${e(f.path)}, line ${e(f.line)}.</p>${f.evidence ? `<pre tabindex="0">${e(f.evidence)}</pre>` : ""}<p>${e(f.fix)}${gain}</p>${f.review?.steps?.length ? `<ol>${f.review.steps.map((s: string) => `<li>${e(s)}</li>`).join("")}</ol><p>${e(f.review.gain)}</p>` : ""}${f.review ? `<p class="q">${e(opinion(f.review))}</p>` : ""}${f.proof ? `<p class="q">Proof: <code>${e(f.proof.name)}</code></p>` : ""}</section>`;
}

const many = (n: unknown) => Number(n).toLocaleString("en-GB");
/** Stands beside the number, because a score only speaks for the parts that were checked. */
const partsChecked = (c: Row[]) => `${c.filter(p => p.level).length} of ${c.length} ${c.length === 1 ? "part" : "parts"} checked`;

/** Everything that was left out, in one list, so a good score can never be read as "all of it was checked". */
function notChecked(r: Row): string {
  const parts = r.components.filter((c: Row) => !c.level).map((c: Row) => `<li>${e(c.name)}: ${e(c.withheld ?? "not assessed")}.</li>`);
  const tools = r.tools.filter((t: Row) => t.status !== "done").map((t: Row) => `<li>${cap(e(t.tool))}: ${e(t.detail)}</li>`);
  const n = r.coverage.unassigned ?? 0, loose = n ? [`<li>${e(n)} source ${n === 1 ? "file belongs" : "files belong"} to no part.</li>`] : [];
  const list = [...parts, ...loose, ...tools];
  return `<h2>What was not checked</h2>${list.length ? `<ul>${list.join("")}</ul>` : "<p>Every check in this version ran on every part. Other kinds of problems can still exist.</p>"}`;
}

export function reportHtml(r: Row): string {
  const parts = r.components.map((c: Row) => `<tr><td>${e(c.name)}<br><span class="q">${cap(e(c.type))}</span></td><td>${c.score === null ? "No score" : e(c.score)}</td><td>${c.level ? `Level ${e(c.level)}` : "Not assessed"}${c.withheld ? `<br><span class="q">${cap(e(c.withheld))}.</span>` : ""}</td></tr>`).join("");
  const left = r.leftOut;
  const tools = r.tools.map((t: Row) => `<tr><td>${cap(e(t.tool))}</td><td>${{ done: "Done", failed: "Failed", skipped: "Not run" }[t.status as "done"]}</td><td class="q">${e(t.detail)}</td></tr>`).join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${e(r.name)}, OpenMark report</title><style>${CSS}</style></head><body><main>
${r.sample ? `<p class="sample">Test run on OpenMark's own sample contract. This is not an audit of a real project.</p>` : ""}<h1>${e(r.name)}</h1><p class="q">Checked on ${day(r.finishedAt)}. ${e(r.coverage.analysed)} of ${e(r.coverage.files)} source files analysed.</p>
<div class="score">${r.score === null ? "No score" : `${e(r.score)} <span class="q" style="font-size:.4em">of 100</span>`}</div><p class="q"><strong>${partsChecked(r.components)}.</strong> ${r.score === null ? "OpenMark gives a score only when it can stand behind it. The table says what is missing." : "The project gets the score of its weakest part."}</p>
${notChecked(r)}
<h2>Parts</h2><table><thead><tr><th>Part</th><th>Score</th><th>Assurance</th></tr></thead><tbody>${parts}</tbody></table>
<h2>Findings (${many(r.findings.length)}${left ? ` of ${many(r.findings.length + left.total)}` : ""})</h2>${left ? `<p class="q">${many(left.total)} more are not listed: ${many(left.critical)} critical, ${many(left.high)} high, ${many(left.medium)} medium, ${many(left.low)} low. They count in the score.</p>` : ""}${r.findings.length ? r.findings.map(finding).join("") : `<p>Nothing was found by the checks that ran. The next table shows which ones did not.</p>`}
<h2>What ran</h2><table><thead><tr><th>Check</th><th>Result</th><th>Details</th></tr></thead><tbody>${tools}</tbody></table>
<h2>About this report</h2><p>${e(r.notice)}</p><p class="q">Fingerprint of the checked code: <code>${e(r.scopeHash)}</code></p></main></body></html>`;
}
