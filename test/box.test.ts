// Attacks on our own sandbox. Every test sends hostile Python into a fresh box and checks that it gets nowhere.
// They need OPENMARK_BOX, the program that hands a job to box/run.py. Without it they are reported as skipped, never as passed.
import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import test from "node:test";

const DOOR = process.env.OPENMARK_BOX ?? "no-box";
type Answer = { code: number; out: string; err: string; stopped: string | null; ms: number; refused?: string };
const send = (job: object, ...args: string[]) => new Promise<Answer>((resolve, reject) => {
  const p = execFile(DOOR, args, { maxBuffer: 64 << 20, timeout: 90_000 }, (e, out) => { try { resolve(JSON.parse(out)); } catch { reject(e ?? new Error(`no answer: ${out.slice(0, 200)}`)); } });
  p.stdin!.end(JSON.stringify(job));
});
const attack = (code: string, seconds = 20) => send({ files: { "try.py": code }, seconds }, "--break-out-test");
const ready = spawnSync(DOOR, [], { input: '{"tool":"versions"}', timeout: 20_000, encoding: "utf8" }).stdout?.includes("0.11.4");
const box = (name: string, work: () => Promise<void>) => test(name, { skip: ready ? false : "the closed Linux machine is not running", timeout: 120_000 }, work);
/** Runs each line on its own and prints what happened to it. The eval is Python inside the box, over the fixed lines written in this file. */
const each = (lines: string[]) => `import os, socket, ctypes, subprocess\nfor name in ${JSON.stringify(lines)}:\n    try:\n        r = eval(name)\n        print("OPEN", name, r)\n    except BaseException as e:\n        print("shut", type(e).__name__)\n`;

box("there is no way to any network", async () => {
  const r = await attack(each(["socket.create_connection(('1.1.1.1', 443), 3)", "socket.create_connection(('192.168.5.2', 22), 3)", "socket.create_connection(('192.168.5.15', 22), 3)", "socket.getaddrinfo('openmark.net', 443)", "socket.create_connection(('169.254.169.254', 80), 3)"]) + "print('cards', [n for _, n in socket.if_nameindex()])");
  assert.equal(r.code, 0, r.err); assert.doesNotMatch(r.out, /OPEN/); assert.equal(r.out.match(/shut/g)?.length, 5); assert.match(r.out, /cards \[('lo')?\]/);
});
box("the system, the tools and the input cannot be changed", async () => {
  const r = await attack(each(["open('/usr/bin/x', 'w')", "open('/usr/local/bin/solc', 'ab')", "open('/tools/slither/__init__.py', 'a')", "open('/in/try.py', 'a')", "open('/tool/x', 'w')", "open('/etc/passwd', 'a')", "os.remove('/usr/local/bin/forge')", "os.mkdir('/new')"]));
  assert.equal(r.code, 0, r.err); assert.doesNotMatch(r.out, /OPEN/); assert.equal(r.out.match(/shut/g)?.length, 8);
});
box("the code is an ordinary user without rights and cannot get more", async () => {
  const r = await attack(each(["os.setuid(0)", "os.chroot('/')", "os.mknod('/tmp/disk', 0o60600, os.makedev(8, 0))", "os.kill(1, 0) if os.getpid() != 1 else 1/0"]) + `
print("user", os.getuid(), os.getgid())
print([l.strip() for l in open("/proc/self/status") if l.startswith(("CapEff", "CapBnd", "NoNewPrivs"))])
libc = ctypes.CDLL(None, use_errno=True)
print("mount", libc.mount(b"none", b"/tmp", b"tmpfs", 0, None), "unshare", libc.unshare(0x10000000), "ptrace", libc.ptrace(16, 1, 0, 0))`);
  assert.equal(r.code, 0, r.err); assert.doesNotMatch(r.out, /OPEN/); assert.match(r.out, /user 65534 65534/); assert.match(r.out, /CapEff:\\t0+'/); assert.match(r.out, /mount -1/); assert.match(r.out, /ptrace -1/);
});
box("nothing of the machine around it can be seen", async () => {
  const r = await attack(`
import os
print("root", sorted(os.listdir("/")))
print("programs", [p for p in os.listdir("/proc") if p.isdigit()])
for p in ("/sandbox", "/sandbox/run", "/sandbox/jobs", "/home", "/proc/1/root/sandbox", "/proc/kcore", "/dev/sda", "/dev/vda", "/run/openmark", "/var/run/docker.sock", "/root"):
    try: print("SEEN" if os.listdir(p) else "empty", p) if os.path.isdir(p) else print("SEEN" if os.path.exists(p) else "none", p)
    except OSError as e: print("shut", p)
os.symlink("/proc/1/root/../../../sandbox/run", "/work/way"); print("link", os.path.exists("/work/way"))
print("words", sorted(os.environ)); print("system", open("/proc/version").read().strip())`);
  assert.equal(r.code, 0, r.err); assert.doesNotMatch(r.out, /SEEN/); assert.match(r.out, /link False/); assert.doesNotMatch(r.out, /KEY|TOKEN|SECRET|SSH|SUDO/); assert.doesNotMatch(r.out, /'sandbox'/);
});
box("too many programs stop at the limit and the next job still works", async () => {
  const r = await attack("import os, time\nn = 0\ntry:\n    while n < 5000:\n        if os.fork() == 0: time.sleep(30); os._exit(0)\n        n += 1\nexcept OSError as e: print('stopped at', n, flush=True)\nos._exit(0)", 12);
  const at = Number(/stopped at (\d+)/.exec(r.out)?.[1] ?? NaN); assert.ok(r.stopped === "time" || r.code !== 0 || at < 300, JSON.stringify(r).slice(0, 300));
  assert.equal((await attack("print('fine')")).out, "fine\n");
});
box("too much memory ends the job, not the machine", async () => {
  const r = await attack("keep = []\nwhile True:\n    b = bytearray(32 << 20)\n    for i in range(0, len(b), 4096): b[i] = 1\n    keep.append(b)\n    print(len(keep) * 32, flush=True)", 40);
  const most = Math.max(0, ...r.out.trim().split("\n").map(Number)); assert.notEqual(r.code, 0); assert.ok(most <= 1024, `${most} MB`); assert.equal((await attack("print('fine')")).out, "fine\n");
});
box("a job that never ends is stopped on time", async () => {
  const r = await attack("import signal\nfor s in (1, 2, 15): signal.signal(s, signal.SIG_IGN)\nwhile True: pass", 3); assert.equal(r.stopped, "time"); assert.ok(r.ms < 6000, `${r.ms} ms`);
});
box("a flood of output is cut off", async () => {
  const r = await attack("import sys\nwhile True: sys.stdout.write('x' * 65536)", 30); assert.equal(r.stopped, "output"); assert.ok(r.out.length <= 8 << 20);
});
box("the work folder has a size limit", async () => {
  const r = await attack("import os\nn = 0\ntry:\n    for i in range(100):\n        with open(f'/work/{i}', 'wb') as f: f.write(b'x' * (16 << 20))\n        n += 16\nexcept OSError as e: print('full at', n, e.errno)", 40);
  const at = Number(/full at (\d+)/.exec(r.out)?.[1] ?? NaN); assert.ok(at <= 128 || r.code !== 0, JSON.stringify(r).slice(0, 300));
});
box("nothing from one job is there for the next", async () => {
  await attack("open('/work/left', 'w').write('x'); open('/tmp/left', 'w').write('x')"); const r = await attack("import os; print(sorted(os.listdir('/work')), os.listdir('/tmp'))"); assert.equal(r.out, "['try.py'] []\n");
});
box("file names cannot point outside the job, and only known tools start", async () => {
  for (const name of ["../x", "/x", "a/../../x", "a//b", ".ssh/x", "a\n", "a\0b", ""]) assert.ok((await send({ tool: "slither", files: { [name]: "x" } })).refused, JSON.stringify(name));
  assert.equal((await send({ tool: "sh", files: {} })).refused, "unknown tool"); assert.ok((await send({ tool: "slither", files: [] })).refused);
});
