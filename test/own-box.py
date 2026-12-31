#!/usr/bin/env python3
"""A stand-in for the closed machine, only for the contracts in our own tests: OPENMARK_BOX=test/own-box.py node --test --test-name-pattern "planted|sound" test/stress.test.ts
It closes nothing in. Never send it code that somebody else wrote.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

job = json.load(sys.stdin)
if job["tool"] == "versions":
    print(json.dumps({"code": 0, "out": "0.11.4", "err": ""}))
    sys.exit()
if job["tool"] != "project":
    print(json.dumps({"refused": "only the stress test runs here"}))
    sys.exit()
with tempfile.TemporaryDirectory() as work:
    os.makedirs(f"{work}/in")
    for path, text in job["files"].items():
        os.makedirs(os.path.dirname(f"{work}/in/{path}"), exist_ok=True)
        with open(f"{work}/in/{path}", "w", encoding="utf-8") as f:
            f.write(text)
    script = job["script"].replace("/tmp/run", f"{work}/run").replace("/tmp/own", f"{work}/own").replace("/usr/local/bin/solc", shutil.which("solc")).replace("/usr/local/bin/forge", shutil.which("forge"))
    with open(f"{work}/job.py", "w", encoding="utf-8") as f:
        f.write(script)
    p = subprocess.run([sys.executable, "-W", "ignore", f"{work}/job.py"], cwd=f"{work}/in", capture_output=True, text=True, timeout=170)
    print(json.dumps({"code": p.returncode, "out": p.stdout, "err": p.stderr}))
