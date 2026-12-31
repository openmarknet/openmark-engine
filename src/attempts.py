"""Attacks single leads, each with five different plans. Runs only inside the box, after compile.py and stress.py, with DRIVER set to the text of stress.sol and AIMS to a list of {"lead", "aim", "path", "name", "fns": [names], "mates": [names]}.

Answer: {"tried": [one entry for each plan that ran, as in stress.py, with "lead", "aim" and "aims", the numbers of the functions it aimed at], "left": {number in AIMS: reason}}.
An attack that fails proves nothing. Only a working one does.
"""
PLANS = 5


def attempts():
    every, tried, left, ready, text, planned = dict(judged(rounds(solidity()))), [], {}, [], DRIVER, max(TRIES // (len(AIMS) * PLANS), 300)
    for n, a in enumerate(AIMS):
        c = every.get(f"{a['path']}:{a['name']}")
        inputs = next((f["inputs"] for f in c["abi"] if f["type"] == "constructor"), []) if c else []
        guesses = starts(inputs) if inputs else [b""]
        if not c or not guesses or "__$" in c["bin"]:
            left[n] = "could not be started"
            continue
        one, fns, skipped, table = harness(0, c, guesses, planned)
        to, mates = [[i for i, f in enumerate(fns) if f in a[k]] for k in ("fns", "mates")]
        if not to:
            left[n] = "has arguments the test cannot make"
            continue
        for look in range(PLANS):
            own = f'function aimed() internal pure override returns (bytes memory, bytes memory, uint256) {{ return (hex"{bytes(to).hex()}", hex"{bytes(mates).hex()}", {look}); }}'
            text += one.replace("contract Run0 is Stress {", f"contract Run{n * PLANS + look} is Stress {{ {own}", 1)
        ready.append((n, a, fns, skipped, table, to))
    out = drive(text) if ready else {}
    for n, a, fns, skipped, table, to in ready:
        for look in range(PLANS):
            result = next((r for suite, s in out.items() if suite.endswith(f":Run{n * PLANS + look}") for r in s["test_results"].values()), {})
            parts = str(result.get("reason") or "").split("|")
            if parts[:2] == ["OM", "done"] and len(parts) >= 5 and enough(parts, planned):
                tried.append({"lead": a["lead"], "aim": a["aim"], "aims": to, "path": a["path"], "name": a["name"], "tries": int(parts[2]), "short": int(parts[2]) < planned, "calls": dict(zip(fns, map(int, parts[4].split(",")))), "skipped": skipped, "fns": fns, **table, "found": parts[5:]})
            else:
                left[n] = "could not be started" if parts[:2] == ["OM", "none"] else "looks for signs of a test" if parts[:2] == ["OM", "touched"] else "could not be tested in time"
                print(a["name"], json.dumps(result)[:300], file=sys.stderr)
    print(json.dumps({"tried": tried, "left": left}))


attempts()
