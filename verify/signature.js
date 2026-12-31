// Checks the signature of a report in the reader's own browser. The website, the app and anybody else can use this one file.
// The engine signs the whole report (src/manifest.ts, signReport): score, findings, dates, checks and gaps. One changed character breaks it.

/** Our public keys. samples: this key may only vouch for reports on our own test contracts, never for a real project. */
export const KEYS = [
  { id: "24d87783eff873c9", key: "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEFK6i9lTRNC+CEaQpfmi2tLe+iQS5Me2auRgq0imaFtaNiWEEXhjohgG7aMtdGS2i7NOfc3pAPzgztzxxx0G/eWP4AgHIvth1e0cITes1ZEgI+M6icGmQhsbXUMBQXDDK" },
  { id: "6e759053e5c91e88", key: "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEh1396VHo/dJzEhJrGwFt7icQdL05BJMkaNUTZdMVkcS8Y4XH+RP+hhm6c2q1H76Luc+ILl96rnxrXDVwcWXl3zM4X42S/PYSEdb1O3qvZ9bLTc/n/vGP1xX+Q7w4suft", samples: true },
];

/** One text for one report, whatever order its fields have. The same function as in the engine. JSON writes a number that is not finite as null, so 1e999 could stand where nothing was signed. Such a number is refused. */
export function canonical(value) {
  if (typeof value === "number" && !Number.isFinite(value)) throw new RangeError("A number is not finite.");
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
  return JSON.stringify(value);
}
/** Says "valid", "changed", "unknown" (a key or a format this page does not know) or "none" (never signed, such as a check inside the browser). Only "valid" is good news.
 *  "access" stands outside the signature: it says what this reader may do and is no part of the result. */
export async function checkReport(report, keys = KEYS) {
  if (!report || typeof report !== "object" || Array.isArray(report)) return "unknown";
  const { signature, access: _, ...body } = report; if (signature === null || signature === undefined) return "none";
  const [, id, raw] = /^ecdsa-p384-sha384:([0-9a-f]{16}):([A-Za-z0-9+/]{128})$/.exec(signature) ?? [], known = keys.find(k => k.id === id);
  if (!known || body.version !== 2) return "unknown";
  if (known.samples && body.sample !== true) return "changed";
  let text; try { text = `openmark-report-v2\n${canonical(body)}`; } catch { return "changed"; } // The engine never signs what cannot be written down
  const bytes = text => Uint8Array.from(atob(text), c => c.charCodeAt(0)), way = { name: "ECDSA", namedCurve: "P-384" };
  try {
    const key = await crypto.subtle.importKey("spki", bytes(known.key), way, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-384" }, key, bytes(raw), new TextEncoder().encode(text)) ? "valid" : "changed";
  } catch { return "unknown"; }
}
