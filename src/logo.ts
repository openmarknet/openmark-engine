import { createHash } from "node:crypto";
import { crc32, inflateSync } from "node:zlib";
import { InputError } from "./manifest.ts";

const HEAD = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), KEEP = new Set(["IHDR", "PLTE", "tRNS", "IDAT", "IEND"]), CHANNELS: Record<number, number> = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
export const LOGO = { least: 128, most: 1024, bytes: 400 * 1024 };

/** Reads a logo and writes it again with nothing but the picture. Hidden text, a second file behind the end and broken pictures do not get through. */
export function cleanLogo(file: Buffer): { png: Buffer; tag: string } {
  const no = (why: string): never => { throw new InputError(`The logo does not fit: ${why}. It must be a square PNG of ${LOGO.least} to ${LOGO.most} pixels and at most ${LOGO.bytes / 1024} KB.`); };
  if (file.length > LOGO.bytes) no("the file is too large");
  if (!file.subarray(0, 8).equals(HEAD)) no("it is not a PNG");
  const out: Buffer[] = [HEAD], data: Buffer[] = [];
  let at = 8, head: Buffer | null = null, end = false, colours = 0;
  while (!end) {
    if (at + 12 > file.length) no("the file is cut off");
    const size = file.readUInt32BE(at), next = at + 12 + size;
    if (next > file.length) no("the file is cut off");
    const name = file.toString("latin1", at + 4, at + 8), body = file.subarray(at + 8, at + 8 + size);
    if (crc32(file.subarray(at + 4, at + 8 + size)) !== file.readUInt32BE(next - 4)) no("the file is damaged");
    if (!head !== (name === "IHDR")) no("the file is damaged");
    if (name === "IHDR") { if (size !== 13) no("the file is damaged"); head = body; }
    if (name === "PLTE") colours = size;
    if (name === "IDAT") data.push(body);
    if (name === "IEND") end = true;
    if (KEEP.has(name)) out.push(file.subarray(at, next));
    at = next;
  }
  const w = head!.readUInt32BE(0), tall = head!.readUInt32BE(4), depth = head![8]!, kind = head![9]!, parts = CHANNELS[kind];
  if (w !== tall) no("it is not square");
  if (w < LOGO.least || w > LOGO.most) no(`it is ${w} pixels wide`);
  if (!parts || depth !== 8 || head![12] !== 0) no("this kind of PNG is not supported, save it again with 8 bits and without interlacing");
  if (kind === 3 && !colours) no("the file is damaged");
  const want = (w * parts! + 1) * tall;
  let real = -1; try { real = inflateSync(Buffer.concat(data), { maxOutputLength: want + 1 }).length; } catch { /* said below */ }
  if (real !== want) no("the picture inside is damaged");
  const png = Buffer.concat(out);
  return { png, tag: createHash("sha256").update(png).digest("hex").slice(0, 8) };
}
