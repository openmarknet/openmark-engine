import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export const COMPONENT_TYPES = ["smart contract", "token", "bridge/cross-chain", "chain client/consensus", "off-chain service", "web app/API", "cryptography", "governance/operations", "supply chain"] as const;
export type ComponentType = (typeof COMPONENT_TYPES)[number];
export type SourceFile = { path: string; content: string };
export type ComponentSpec = { name: string; type: ComponentType; paths: string[] };
export type Manifest = {
  version: 1; scopeHash: string;
  files: { path: string; sha256: string; bytes: number; language: string | null }[];
  languages: Record<string, number>; buildSystems: string[];
  dependencies: { source: string; name: string; version: string }[];
  components: ComponentSpec[]; unassigned: number;
};
export class InputError extends Error {}

const LANGUAGE: Record<string, string> = { sol: "Solidity", vy: "Vyper", yul: "Yul", huff: "Huff", eas: "EVM assembly", py: "Python", go: "Go", rs: "Rust", ts: "TypeScript", tsx: "TypeScript", js: "JavaScript", jsx: "JavaScript", mjs: "JavaScript", cjs: "JavaScript", move: "Move", cairo: "Cairo", java: "Java", kt: "Kotlin", swift: "Swift", c: "C", h: "C", cpp: "C++", hpp: "C++", cs: "C#", php: "PHP", rb: "Ruby" };
const BUILD: Record<string, string> = { "foundry.toml": "Foundry", "hardhat.config.js": "Hardhat", "hardhat.config.ts": "Hardhat", "package.json": "npm", "pyproject.toml": "Python", "requirements.txt": "pip", "go.mod": "Go modules", "Cargo.toml": "Cargo" };
export const LIMITS = { files: 2000, bytes: 16 * 1024 * 1024 };

export const sha256 = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");
const baseName = (path: string) => path.slice(path.lastIndexOf("/") + 1);
const byPath = (a: { path: string }, b: { path: string }) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
const languageOf = (path: string) => { const name = baseName(path), dot = name.lastIndexOf("."); return dot < 0 ? null : (LANGUAGE[name.slice(dot + 1)] ?? null); };

export function checkFiles(files: SourceFile[]): void {
  if (!files.length) throw new InputError("Send at least one file.");
  if (files.length > LIMITS.files) throw new InputError(`Send at most ${LIMITS.files} files.`);
  const seen = new Set<string>();
  let bytes = 0;
  for (const { path, content } of files) {
    if (!path || path.length > 400 || /[\\\x00-\x1f\x7f]/.test(path) || path.split("/").some(p => p === "" || p === "." || p === "..")) throw new InputError(`This file path is not allowed: ${JSON.stringify(path.slice(0, 80))}`);
    const key = path.normalize("NFC").toLowerCase();
    if (seen.has(key)) throw new InputError(`Two files share the path ${path}.`);
    seen.add(key);
    if (content.includes("\0") || !content.isWellFormed() || !path.isWellFormed()) throw new InputError(`${path} is not a text file.`);
    if ((bytes += Buffer.byteLength(content)) > LIMITS.bytes) throw new InputError(`The files are larger than ${LIMITS.bytes / 1024 / 1024} MB together.`);
  }
}

/** Hashes sorted paths and contents, so a changed, renamed, added or removed file changes the result. */
export function scopeHash(files: { path: string; sha256: string }[]): string {
  const hash = createHash("sha256").update("openmark-scope-v1\n");
  for (const f of [...files].sort(byPath)) hash.update(`${f.sha256} ${Buffer.byteLength(f.path)}:${f.path}\n`);
  return hash.digest("hex");
}

/** Counts the brackets and commas outside of quotes. A few MB of them would become hundreds of MB in memory, and nothing we accept needs that many. */
export function crowded(b: Buffer): boolean {
  let n = 0, quoted = false;
  for (let i = 0; i < b.length; i++) {
    const c = b[i]!;
    if (quoted) { if (c === 0x5c) i++; else if (c === 0x22) quoted = false; }
    else if (c === 0x22) quoted = true;
    else if ((c === 0x2c || c === 0x5b || c === 0x7b) && ++n > 50_000) return true;
  }
  return false;
}
/** Two letters in a package list become an entry with the whole path of its file, so a list of 2 MB took more than 1 GB. */
const MAX_PACKAGES = 5000;
function dependenciesOf({ path, content }: SourceFile) {
  const list: [string, string][] = [], add = (name: string, version: string) => { if (list.push([name, version]) > MAX_PACKAGES) throw new InputError(`${baseName(path)} lists too many packages. The limit is ${MAX_PACKAGES.toLocaleString("en-US")}.`); };
  switch (baseName(path)) {
    case "package.json":
      if (crowded(Buffer.from(content))) throw new InputError(`${baseName(path)} has too many parts.`);
      try {
        const json = JSON.parse(content);
        for (const group of [json?.dependencies, json?.devDependencies]) if (group && typeof group === "object") for (const [k, v] of Object.entries(group)) add(k, String(v));
      } catch (e) { if (e instanceof InputError) throw e; /* A broken package file lists no dependencies. */ }
      break;
    case "requirements.txt":
      for (const line of content.split("\n")) { const m = /^([A-Za-z0-9._-]+)\s*((?:[=<>~!]=|[<>])\s*[^\s;#]+)?/.exec(line); if (m) add(m[1]!, m[2] ?? ""); }
      break;
    case "go.mod":
      for (const line of content.split("\n")) {
        const words = line.trim().split(/\s+/), [name = "", version = ""] = words[0] === "require" ? words.slice(1) : words, host = name.slice(0, Math.max(0, name.indexOf("/")));
        if (host.includes(".") && /^[\w.-]+$/.test(host) && name.length > host.length + 1 && /^v\S/.test(version)) add(name, version);
      }
  }
  return list.map(([name, version]) => ({ source: path, name, version }));
}

function defaultComponents(files: SourceFile[]): ComponentSpec[] {
  const contracts: string[] = [], low: string[] = [], services: string[] = [];
  for (const { path } of files) { const l = languageOf(path); if (l === "Solidity" || l === "Vyper" || l === "Move" || l === "Cairo") contracts.push(path); else if (l === "Yul" || l === "Huff" || l === "EVM assembly") low.push(path); else if (l) services.push(path); }
  const out: ComponentSpec[] = [];
  if (contracts.length) out.push({ name: "Contracts", type: "smart contract", paths: contracts });
  if (low.length) out.push({ name: "Yul and assembly", type: "smart contract", paths: low });
  if (services.length) out.push({ name: "Services", type: "off-chain service", paths: services });
  return out;
}

export function buildManifest(input: SourceFile[], wanted?: ComponentSpec[] | null): Manifest {
  checkFiles(input);
  const sorted = [...input].sort(byPath), known = new Set(sorted.map(f => f.path)), used = new Set<string>();
  const components = wanted?.length ? wanted : defaultComponents(sorted);
  if (!components.length) throw new InputError("No source code was found in these files.");
  if (new Set(components.map(c => c.name)).size !== components.length) throw new InputError("Two components share a name.");
  for (const c of components) for (const path of c.paths) {
    if (!known.has(path)) throw new InputError(`${c.name} names a file that was not sent: ${path}`);
    if (used.has(path)) throw new InputError(`${path} belongs to two components.`);
    used.add(path);
  }
  const files = sorted.map(f => ({ path: f.path, sha256: sha256(f.content), bytes: Buffer.byteLength(f.content), language: languageOf(f.path) }));
  const languages: Record<string, number> = {};
  for (const f of files) if (f.language) languages[f.language] = (languages[f.language] ?? 0) + 1;
  return {
    version: 1, scopeHash: scopeHash(files), files, languages,
    buildSystems: [...new Set(files.flatMap(f => BUILD[baseName(f.path)] ?? []))].sort(),
    dependencies: sorted.flatMap(dependenciesOf), components,
    unassigned: files.filter(f => f.language && !used.has(f.path)).length,
  };
}

/** One text for one manifest, whatever order its fields come back in from the database. JSON writes a number that is not finite as null, so 1e999 could stand where nothing was signed. Such a number is refused. */
export function canonical(value: unknown): string {
  if (typeof value === "number" && !Number.isFinite(value)) throw new RangeError("A number is not finite.");
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
  return JSON.stringify(value);
}
export function signingKey(file: string): KeyObject {
  if (!existsSync(file)) {
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
    writeFileSync(file, generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600, flag: "wx" });
  }
  return createPrivateKey(readFileSync(file));
}
// The method is written in front of the signature, so a post-quantum one (ML-DSA-87) can follow without breaking old reports.
const METHOD = "ecdsa-p384-sha384:";
/** Proves in our own database which code came in. Readers get the signature of the whole report below. */
export const signManifest = (m: Manifest, key: KeyObject) => METHOD + sign("sha384", Buffer.from(canonical(m)), key).toString("base64");
export function verifyManifest(m: Manifest, signature: string, key: KeyObject): boolean {
  let text: string; try { text = canonical(m); } catch { return false; }
  return signature.startsWith(METHOD) && verify("sha384", Buffer.from(text), createPublicKey(key), Buffer.from(signature.slice(METHOD.length), "base64"));
}

/** The public half of the key, as a browser reads it, and the short number that names it in every signature. */
export function publicKey(key: KeyObject): { id: string; key: string } {
  const der = createPublicKey(key).export({ type: "spki", format: "der" });
  return { id: sha256(der).slice(0, 16), key: der.toString("base64") };
}
/** Signs everything a reader gets: score, findings, dates, checks and gaps. Only "signature" itself and "access", which says what this reader may do, stay outside.
 *  verify/signature.js checks it in the browser. Both have to build the same text. */
export function signReport<T extends object>(report: T, key: KeyObject): T & { signature: string } {
  const { signature: _, access: __, ...body } = JSON.parse(JSON.stringify(report, (_, v) => { if (typeof v === "number" && !Number.isFinite(v)) throw new RangeError("A number is not finite."); return v; }));
  return { ...body, signature: `${METHOD}${publicKey(key).id}:${sign("sha384", Buffer.from(`openmark-report-v2\n${canonical(body)}`), { key, dsaEncoding: "ieee-p1363" }).toString("base64")}` };
}
