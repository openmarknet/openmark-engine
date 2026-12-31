// The only file that talks to an AI model. Without all settings, or without the switch, there is no model and the report says "Not run".
//   OPENMARK_AI=on              the switch, turned on only after `node src/cli.ts ai-check` gave good numbers
//   OPENMARK_AI_URL             address of an OpenAI-style API, up to and including /v1
//   OPENMARK_AI_KEY_FILE        a file that only its owner can read, with the key and nothing else
//   OPENMARK_AI_REVIEWER, OPENMARK_AI_SKEPTIC   names of the two models
//   OPENMARK_AI_JUDGE           name of the model that decides at the end, the one of the skeptic when left out
//   OPENMARK_AI_PROMPTS         folder with reviewer.md, look-*.md, skeptic.md and judge.md, the folder private when left out
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/** "again" marks trouble that a second try can solve. A refused key or an empty balance stays the same. */
export class ModelError extends Error { again: boolean; constructor(message: string, again = false) { super(message); this.again = again; } }
export type Role = "reviewer" | "skeptic" | "judge";
/** The reviewer reads the code four times, each time with another question. */
export const LOOKS = ["money", "control", "prices", "stuck"] as const;
export type Look = typeof LOOKS[number];
export type Ask = (role: Role, content: string, schema: object, signal?: AbortSignal, look?: Look) => Promise<unknown>;
type Settings = { url: string; key: string; model: Record<Role, string>; orders: Record<Role | Look, string> };
const MAX_ANSWER = 512 * 1024, MAX_STREAM = 16 * 1024 * 1024, TRIES = 3;
/** The thinking counts too. The reviewer looks at everything at once and needs the most room, the other two get a few claims at a time. */
const MAX_TOKENS: Record<Role, number> = { reviewer: 64_000, skeptic: 16_000, judge: 16_000 };

/** Reads the settings. The reason never holds a value, so it can be logged. */
export function settings(env: NodeJS.ProcessEnv = process.env): Settings | { missing: string } {
  const need = ["OPENMARK_AI_URL", "OPENMARK_AI_KEY_FILE", "OPENMARK_AI_REVIEWER", "OPENMARK_AI_SKEPTIC"].filter(k => !env[k]);
  if (need.length) return { missing: `${need.join(", ")} not set` };
  let url: URL; try { url = new URL(env.OPENMARK_AI_URL!); } catch { return { missing: "OPENMARK_AI_URL is not an address" }; }
  if (url.protocol !== "https:" && url.hostname !== "127.0.0.1") return { missing: "OPENMARK_AI_URL must start with https" };
  let key: string;
  try {
    if (statSync(env.OPENMARK_AI_KEY_FILE!).mode & 0o077) return { missing: "the key file can be read by other users, so it is not used (chmod 600)" };
    key = readFileSync(env.OPENMARK_AI_KEY_FILE!, "utf8").trim();
  } catch { return { missing: "the key file cannot be read" }; }
  if (!/^[\x21-\x7e]{12,500}$/.test(key)) return { missing: "the key file does not hold one key" };
  const folder = env.OPENMARK_AI_PROMPTS ?? fileURLToPath(new URL("../private/", import.meta.url));
  try { return { url: url.href.replace(/\/+$/, ""), key, model: { reviewer: env.OPENMARK_AI_REVIEWER!, skeptic: env.OPENMARK_AI_SKEPTIC!, judge: env.OPENMARK_AI_JUDGE || env.OPENMARK_AI_SKEPTIC! }, orders: Object.fromEntries([...["reviewer", "skeptic", "judge"].map(n => [n, n]), ...LOOKS.map(n => [n, `look-${n}`])].map(([n, file]) => [n, readFileSync(join(folder, `${file}.md`), "utf8")])) as Record<Role | Look, string> }; }
  catch { return { missing: "the instructions for the models cannot be read" }; }
}
export const aiReady = (env: NodeJS.ProcessEnv = process.env) => env.OPENMARK_AI === "on" && !("missing" in settings(env));

const flowing = (res: Response) => /^text\/event-stream/i.test(res.headers.get("content-type") ?? "");
async function limited(res: Response): Promise<string> {
  const parts: Uint8Array[] = [], most = flowing(res) ? MAX_STREAM : MAX_ANSWER; let size = 0;
  for await (const part of res.body ?? []) { if ((size += part.length) > most) throw new ModelError("the model answered with too much text"); parts.push(part); }
  return Buffer.concat(parts).toString("utf8");
}
const wait = (ms: number, signal?: AbortSignal) => new Promise<void>((done, bad) => {
  const stop = () => { clearTimeout(t); bad(new ModelError("the review ran out of time")); }, t = setTimeout(() => { signal?.removeEventListener("abort", stop); done(); }, ms);
  if (signal?.aborted) stop(); else signal?.addEventListener("abort", stop, { once: true });
});

type Answer = { choices?: { finish_reason?: string | null; message?: { content?: unknown } }[]; usage?: { prompt_tokens?: number; completion_tokens?: number } };
/** Puts an answer that came piece by piece together, in the form of an answer that came at once. A stream without its end counts as broken off. */
export function whole(text: string): Answer {
  let content = "", got = false, finish: string | null = null, usage: Answer["usage"], end = false;
  for (const line of text.split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue; const data = line.slice(5).trim(); if (data === "[DONE]") { end = true; break; }
    const d = JSON.parse(data), one = d.choices?.[0]; if (d.error) throw new ModelError("the answer of the model broke off", true);
    if (typeof one?.delta?.content === "string") { got = true; if ((content += one.delta.content).length > MAX_ANSWER) throw new ModelError("the model answered with too much text"); }
    finish = one?.finish_reason ?? finish; usage = d.usage ?? usage;
  }
  if (!end && !finish) throw new ModelError("the answer of the model broke off", true);
  return { choices: [{ finish_reason: finish, message: { content: got ? content : null } }], usage };
}

/** A connection to the models. Errors name the kind of trouble only: never the key, the code or the answer. */
export function connect(s: Settings, used: { in: number; out: number } = { in: 0, out: 0 }): Ask {
  return async (role, content, schema, signal, look) => {
    const body = JSON.stringify({
      model: s.model[role], max_tokens: MAX_TOKENS[role], messages: [{ role: "system", content: look ? `${s.orders[role].trimEnd()}\n\n${s.orders[look]}` : s.orders[role] }, { role: "user", content }],
      // A long answer comes piece by piece. A connection on which nothing moves for a while can be cut on the way, and then the answer is lost.
      stream: true, stream_options: { include_usage: true },
      response_format: { type: "json_schema", json_schema: { name: role, strict: true, schema } },
    });
    for (let n = 1; ; n++) {
      const limit = AbortSignal.timeout(400_000); let res: Response, text = "";
      try {
        // A redirect could carry the code to another address, so none is followed.
        res = await fetch(`${s.url}/chat/completions`, { method: "POST", redirect: "error", signal: signal ? AbortSignal.any([signal, limit]) : limit, headers: { "content-type": "application/json", authorization: `Bearer ${s.key}` }, body });
        text = await limited(res);
      } catch (e) {
        if (e instanceof ModelError) throw e; if (signal?.aborted || limit.aborted) throw new ModelError("the review ran out of time", !signal?.aborted);
        if (n < TRIES) { await wait(n * 1000, signal); continue; } throw new ModelError("the model could not be reached");
      }
      if ([429, 500, 502, 503, 504, 529].includes(res.status) && n < TRIES) { const after = Number(res.headers.get("retry-after")); await wait(after > 0 ? Math.min(after, 30) * 1000 : n * 2000, signal); continue; }
      if (!res.ok) throw new ModelError(res.status === 401 || res.status === 403 ? "the model refused the key" : res.status === 402 ? "the balance or the limit of the key is used up" : `the model answered with error ${res.status}`);
      try {
        const a: Answer = flowing(res) ? whole(text) : JSON.parse(text), one = a.choices?.[0]; used.in += Number(a.usage?.prompt_tokens) || 0; used.out += Number(a.usage?.completion_tokens) || 0;
        if (one?.finish_reason === "length") throw new ModelError("the answer of the model was cut off");
        if (typeof one?.message?.content !== "string") throw new ModelError("the model gave no answer", true);
        return JSON.parse(one.message.content.trim().replace(/^```(?:json)?\s*|\s*```$/g, ""));
      } catch (e) { throw e instanceof ModelError ? e : new ModelError("the answer of the model cannot be read", true); }
    }
  };
}
