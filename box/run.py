#!/usr/bin/python3 -I
"""The door of the sandbox. Lives inside the closed Linux machine as /sandbox/run and starts one job in a fresh gVisor box.

A job comes in as JSON: {"tool": "slither" | "shares" | "project" | "forge", "files": {"Target.sol": "..."}, "script": "..."}. An answer goes out as JSON.
A job cannot choose a command, only one of the names below. Every box has: no network, a read-only system, an ordinary user without rights,
memory for its files that disappears with it, and limits for time, memory, processes and output. Nothing from one job is there for the next.
"""
import fcntl, json, os, re, shutil, signal, subprocess, sys, tempfile, threading, time, uuid

ROOT, JOBS = "/sandbox/root", "/sandbox/jobs"
SECONDS, MEMORY, PIDS, OUTPUT, INPUT, FILES, SLOTS = 60, 1 << 30, 256, 8 << 20, 9 << 20, 2000, 2
# Python in its strict mode reads nothing from the work folder. Slither lives in /tools, which is part of the read-only system.
PY = ["/usr/bin/python3", "-I", "-W", "ignore", "-c", "import runpy, sys; sys.path.append('/tools'); sys.argv = sys.argv[1:]; (runpy.run_path if sys.argv[0].endswith('.py') else runpy.run_module)(sys.argv[0], run_name='__main__')"]
# The work folder starts as a copy of the files, because the compilers want to write next to them.
START = ["/bin/sh", "-c", 'cp -r /in/. /work/ && exec "$@"', "sh"]
TOOLS = {
    "slither": [*PY, "slither", "Target.sol", "--solc", "/usr/local/bin/solc", "--json", "-"],
    "shares": [*PY, "/tool/script.py", "Target.sol"],
    "project": [*PY, "/tool/script.py"],
    "forge": ["/usr/local/bin/forge", "test", "--json", "--offline", "--use", "/usr/local/bin/solc"],
    "versions": [*PY, "slither", "--version"],
}
NAME = re.compile(r"(?!\.)[A-Za-z0-9_@.+\- ]{1,120}")


class Refused(Exception):
    pass


def write(folder, files):
    """Only plain new files with harmless names, so a job can never point outside its folder."""
    if not isinstance(files, dict) or len(files) > FILES:
        raise Refused("too many files")
    for path, text in files.items():
        parts = path.split("/")
        if len(parts) > 20 or not all(NAME.fullmatch(p) for p in parts) or not isinstance(text, str):
            raise Refused("a file name is not allowed")
        at = os.path.join(folder, *parts)
        os.makedirs(os.path.dirname(at), mode=0o755, exist_ok=True)
        with open(os.open(at, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644), "w", encoding="utf-8") as f:
            f.write(text)


def config(args, bundle):
    limits = [("RLIMIT_NOFILE", 1024), ("RLIMIT_CORE", 0), ("RLIMIT_FSIZE", 64 << 20)]
    readonly = ["ro", "nosuid", "nodev", "noexec"]
    return {
        "ociVersion": "1.0.2", "hostname": "box", "root": {"path": ROOT, "readonly": True},
        "process": {"user": {"uid": 65534, "gid": 65534}, "cwd": "/work", "args": args, "noNewPrivileges": True,
                    "env": ["PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/work", "TMPDIR=/tmp", "LANG=C.UTF-8", "FOUNDRY_FFI=false", "NO_COLOR=1"],
                    "capabilities": {k: [] for k in ("bounding", "effective", "inheritable", "permitted")},
                    "rlimits": [{"type": t, "hard": n, "soft": n} for t, n in limits]},
        "mounts": [{"destination": "/proc", "type": "proc", "source": "proc"},
                   {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "size=64k"]},
                   {"destination": "/work", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "mode=1777", "size=128m"]},
                   {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "mode=1777", "size=32m"]},
                   {"destination": "/in", "type": "bind", "source": f"{bundle}/in", "options": ["bind", *readonly]},
                   {"destination": "/tool", "type": "bind", "source": f"{bundle}/tool", "options": ["bind", *readonly]}],
        "linux": {"namespaces": [{"type": t} for t in ("pid", "network", "ipc", "uts", "mount")],
                  "resources": {"memory": {"limit": MEMORY, "swap": MEMORY}, "pids": {"limit": PIDS}, "cpu": {"quota": 200000, "period": 100000}}},
    }


def slot():
    """At most SLOTS boxes at a time, so many jobs together cannot use up the machine."""
    while True:
        for i in range(SLOTS):
            f = open(f"{JOBS}/.slot{i}", "w")
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return f
            except BlockingIOError:
                f.close()
        time.sleep(0.05)


def run(args, files, script, seconds=SECONDS):
    held = slot()
    bundle, name = tempfile.mkdtemp(dir=JOBS), f"job-{uuid.uuid4().hex}"
    runsc = ["/usr/local/bin/runsc", "--root=/run/openmark", "--network=none", "--platform=systrap", "--overlay2=none", "--host-uds=none"]
    quiet = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    try:
        os.chmod(bundle, 0o755)
        for sub in ("in", "tool"):
            os.mkdir(f"{bundle}/{sub}", 0o755)
        write(f"{bundle}/in", files)
        if script:
            write(f"{bundle}/tool", {"script.py": script})
        with open(f"{bundle}/config.json", "w") as f:
            json.dump(config([*START, *args], bundle), f)
        start, stopped, parts = time.monotonic(), [], {"out": [], "err": []}
        p = subprocess.Popen([*runsc, "run", f"--bundle={bundle}", name], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)

        def stop(why):
            if not stopped:
                stopped.append(why)
                subprocess.run([*runsc, "kill", name, "KILL"], timeout=10, **quiet)
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

        def read(pipe, key):
            size = 0
            while chunk := pipe.read1(65536):
                size += len(chunk)
                if size > OUTPUT:
                    return stop("output")
                parts[key].append(chunk)

        readers = [threading.Thread(target=read, args=(pipe, key), daemon=True) for pipe, key in ((p.stdout, "out"), (p.stderr, "err"))]
        for r in readers:
            r.start()
        clock = threading.Timer(seconds, stop, ("time",))
        clock.start()
        code = p.wait()
        clock.cancel()
        for r in readers:
            r.join(5)
        out, err = (b"".join(parts[k]).decode("utf-8", "replace") for k in ("out", "err"))
        return {"code": code, "out": out, "err": err, "stopped": stopped[0] if stopped else None, "ms": round((time.monotonic() - start) * 1000)}
    finally:
        subprocess.run([*runsc, "delete", "--force", name], timeout=20, **quiet)
        shutil.rmtree(bundle, ignore_errors=True)
        held.close()


def main():
    try:
        text = sys.stdin.buffer.read(INPUT + 1)
        if len(text) > INPUT:
            raise Refused("the job is too large")
        job = json.loads(text)
        tool, files, script = job.get("tool"), job.get("files", {}), job.get("script", "")
        # Only our own break-out tests start the door with this word. The engine never does.
        if sys.argv[1:] == ["--break-out-test"]:
            args, seconds = [*PY, "/in/try.py"], min(int(job.get("seconds", 10)), SECONDS)
        elif tool in TOOLS:
            args, seconds = TOOLS[tool], SECONDS
        else:
            raise Refused("unknown tool")
        answer = run(args, files, script, seconds)
    except Refused as e:
        answer = {"refused": str(e)}
    except Exception as e:
        print(repr(e), file=sys.stderr)
        answer = {"refused": "the box did not start"}
    json.dump(answer, sys.stdout)


if __name__ == "__main__":
    main()
