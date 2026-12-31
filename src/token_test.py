"""Finds the tokens in a sent project and runs the token test (token.sol) on them. Runs only inside the box, after compile.py and stress.py without its last line, with DRIVER set to the text of token.sol.

Answer: {"tokens": [{"path", "name", "parts": [text], "fns": [function], "skipped": [function], "swap": [function]}], "left": {"path:Name": reason}, "wary": ["path:Name"]}.
"""
EXCHANGE, MOST_TOKENS = PEOPLE["EXCHANGE"], 4
NEEDS = {"transfer(address,uint256)", "transferFrom(address,address,uint256)", "approve(address,uint256)", "balanceOf(address)", "totalSupply()"}
# What everybody does with their own tokens is no power of the owner.
USUAL = {"transfer(address,uint256)", "transferFrom(address,address,uint256)", "approve(address,uint256)", "increaseAllowance(address,uint256)", "decreaseAllowance(address,uint256)", "burn(uint256)"}


def shape(t):
    """Like kind(), and also lists of addresses or numbers, which owners use to block many wallets at once."""
    return b"A\x20" if t == "address[]" else b"U\x20" if t == "uint256[]" else kind(t)


def guesses_for(inputs):
    """The usual guesses. An address named after an exchange gets our pretend one."""
    # The places below count one word for each value. Structs and lists of fixed length take more.
    if any(x["type"].startswith("tuple") or re.search(r"\[\d+\]$", x["type"]) for x in inputs):
        return []
    out = starts(inputs)
    at = [i for i, x in enumerate(inputs) if x["type"] == "address" and re.search(r"router|factory|pair|dex|swap", x["name"], re.I)]
    for n, g in enumerate(out):
        for i in at:
            g = g[:i * 32] + bytes.fromhex(EXCHANGE).rjust(32, b"\0") + g[i * 32 + 32:]
        out[n] = g
    return out


def tokens(all_rounds):
    found, left, ready, looks, text = [], {}, [], [], DRIVER
    for key, c in judged(all_rounds):
        path, name = key.rsplit(":", 1)
        if not NEEDS <= set(c["hashes"]):
            continue
        inputs = next((f["inputs"] for f in c["abi"] if f["type"] == "constructor"), [])
        guesses = guesses_for(inputs) if inputs else [b""]
        if "__$" in c["bin"]:
            left[key] = "needs a library that is deployed first"
        elif not guesses:
            left[key] = "needs start values the test cannot guess"
        elif len(ready) == MOST_TOKENS:
            left[key] = f"was over the limit of {MOST_TOKENS} tokens"
        else:
            fns, skipped, swap = [], [], []
            for f in c["abi"]:
                if f["type"] != "function" or f["stateMutability"] in ("view", "pure"):
                    continue
                full = f"{f['name']}({','.join(whole(i) for i in f['inputs'])})"
                kinds = [shape(i["type"]) for i in f["inputs"]]
                if f["name"] in ("upgradeTo", "upgradeToAndCall", "setImplementation"):
                    swap.append(f["name"])
                elif full not in USUAL:
                    if None in kinds or len(fns) == 60:
                        skipped.append(f["name"])
                    else:
                        fns.append((f["name"], c["hashes"][full], f["stateMutability"] == "payable", b"".join(kinds)))
            n = len(ready)
            lines = [f'fns.push(Fn(0x{id}, {"true" if pays else "false"}, hex"{k.hex()}"));' for _, id, pays, k in fns]
            lines += [f"starts = new bytes[]({len(guesses)});"] + [f'starts[{i}] = hex"{g.hex()}";' for i, g in enumerate(guesses)]
            text += f'contract Run{n} is Token {{ function plan() internal override returns (bytes memory code, bytes[] memory starts) {{ {" ".join(lines)} code = hex"{c["bin"]}"; }} }}\n'
            ready.append((key, path, name, [f[0] for f in fns], skipped, swap))
            looks.append((key, c, guesses))
    if not ready:
        return found, left, []
    wary = looking(looks)
    if wary is None:
        return found, {**left, **{r[0]: "could not be tested in time" for r in ready}}, []
    out = drive(text)
    why_not = {"none": "did not accept any of our start values", "empty": "gave nobody tokens at its start", "nobuy": "did not let our test wallet buy"}
    for n, (key, path, name, fns, skipped, swap) in enumerate(ready):
        result = next((r for suite, s in out.items() if suite.endswith(f":Run{n}") for r in s["test_results"].values()), {})
        parts = str(result.get("reason") or "").split("|")
        if parts[0] == "TK" and len(parts) == 2 and parts[1] in why_not:
            left[key] = why_not[parts[1]]
        elif parts == ["TK", "touched"]:
            wary.add(key)
        elif parts[:2] != ["TK", "done"] or len(parts) < 7:
            left[key] = "could not be tested in time"
            print(name, json.dumps(result)[:300], file=sys.stderr)
        else:
            found.append({"path": path, "name": name, "parts": parts[2:], "fns": fns, "skipped": skipped, "swap": swap})
    left.update({key: "looks for signs of a test, so its result does not count" for key in wary})
    return found, left, sorted(wary)


def token_main():
    found, left, wary = tokens(rounds(solidity()))
    print(json.dumps({"tokens": found, "left": left, "wary": wary}))


token_main()
