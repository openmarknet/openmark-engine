"""Plays attacks that worked on an earlier version against this one. Runs only inside the box, after compile.py and stress.py, with DRIVER set to the text of stress.sol and ATTACKS to the saved attacks.

Answer: {"played": [one entry per attack, in the same order]}. An entry is a text with the reason why the attack could not be played, or
{"path", "name", "fns": [names], "flags": "0101", "usable": "01...", "found": text}. "found" is empty when the attack failed.
"""


# The addresses of owner, token, stranger and saver in attacks that were saved before every run got its own.
FIXED = ["0xa11ce00000000000000000000000000000000001", "0xc01000000000000000000000000000000000c017", "0x5615deb798bb3e4dfa0139dfa1b3d433cc23b72f", "0x2e234dae75c793f67a35089c9d99245e1c58470b"]


def aim(n, c, guesses, a):
    """The Solidity text that points the driver at one contract and hands it one saved attack."""
    lines = [f'fns.push(Fn({f["id"]}, {"true" if f["pays"] else "false"}, hex"{f["kinds"]}", {f["deep"]}));' for f in a["fns"]] + [f"asks.push({i});" for i in a["asks"]] + [f"totals.push({i});" for i in a["totals"]]
    lines += [f"starts = new bytes[]({len(guesses)});"] + [f'starts[{i}] = hex"{g.hex()}";' for i, g in enumerate(guesses)]
    shots = [f'shots[{i}] = Shot({s["kind"]}, {s["fn"]}, {s["r"]}, {s["value"]}, hex"{s["data"][2:]}", hex"{s["more"][2:]}");' for i, s in enumerate(a["steps"])]
    was = ", ".join(f"address(uint160({int(x, 16)}))" for x in [a["target"], *(a.get("people") or FIXED)])
    return f'''contract Run{n} is Stress {{
function plan() internal override returns (bytes memory code, bytes[] memory starts, uint256 tries) {{ {" ".join(lines)} code = hex"{c["bin"]}"; tries = 0; }}
function saved() internal pure override returns (address[5] memory was, bool fund, Shot[] memory shots) {{ was = [{was}]; fund = {"true" if a["fund"] else "false"}; shots = new Shot[]({len(shots)}); {" ".join(shots)} }}
}}
'''


def find(every, a):
    """The same contract in this version: at the same place, or the only one with this name."""
    same = [(k, c) for k, c in every if k.rsplit(":", 1)[1] == a["contract"]]
    return next((x for x in same if x[0] == f"{a['path']}:{a['contract']}"), same[0] if len(same) == 1 else None)


def repeat():
    every, out, ready, text = built(rounds(solidity())), [None] * len(ATTACKS), [], DRIVER
    for n, a in enumerate(ATTACKS):
        hit = find(every, a)
        if not hit:
            out[n] = "the contract is gone"
            continue
        (key, c), used = hit, {s["fn"] for s in a["steps"] if s["data"] != "0x"}
        pays = {f"0x{c['hashes'][f['name'] + '(' + ','.join(whole(i) for i in f['inputs']) + ')']}": f["stateMutability"] == "payable" for f in c["abi"] if f["type"] == "function"}
        inputs = next((f["inputs"] for f in c["abi"] if f["type"] == "constructor"), [])
        guesses = starts(inputs) if inputs else [b""]
        if any(a["fns"][i]["id"] not in pays for i in used):
            out[n] = "a function it used is gone"
        elif any(pays[a["fns"][i]["id"]] != a["fns"][i]["pays"] for i in used):
            out[n] = "a function it used takes payments differently now"
        elif "__$" in c["bin"] or not guesses:
            out[n] = "the contract did not start in our test copy"
        else:
            ready.append((n, *key.rsplit(":", 1)))
            text += aim(n, c, guesses, a)
    ran = drive(text) if ready else {}
    for n, path, name in ready:
        result = next((r for suite, s in ran.items() if suite.endswith(f":Run{n}") for r in s["test_results"].values()), {})
        parts = str(result.get("reason") or "").split("|")
        if parts[:2] == ["OM", "played"] and len(parts) == 5:
            out[n] = {"path": path, "name": name, "flags": parts[2], "usable": parts[3], "found": parts[4]}
        else:
            out[n] = "the contract did not start in our test copy" if parts[:2] == ["OM", "none"] else "the contract looks for signs of a test" if parts[:2] == ["OM", "touched"] else "it did not finish in time"
            print(name, json.dumps(result)[:300], file=sys.stderr)
    print(json.dumps({"played": out}))


repeat()
