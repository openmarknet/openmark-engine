"""Builds a sent project, runs its own tests and then the stress test (stress.sol). Runs only inside the box, after compile.py and with DRIVER set to the text of stress.sol.

The tested code must not be able to tell a test from the real chain. So every run gets new addresses, a time of today and a block like one on Arbitrum. Code that asks the test tools anyway is named in "wary".
Answer: {"own": null or {"passed": n, "failed": n, "names": [...], "broke": true or false}, "tried": [{"path", "name", "tries", "short": true when the time ended before all runs were done, "deposits", "calls": {function: n}, "skipped": [function], "found": [text]}], "left": {"path:Name": reason}, "wary": ["path:Name"]}.
Nothing is left out silently: every contract that can be deployed is either tried or named with a reason.
"""
import random
import shutil

DRIVERS = "/usr/local/bin/solc"  # stress.sol itself always uses our own tested compiler

FORGE, MOST, END = "/usr/local/bin/forge", 12, 50
KIND = re.compile(r"(uint|int|bytes)(\d+)$")
DICE = random.SystemRandom()
PEOPLE = {}


def disguise(text):
    """Gives every address in the driver a new value for this run, and the gas of a call too."""
    def new(m):
        PEOPLE[m[2]] = f"{DICE.randrange(1 << 152, 1 << 160):040x}"
        return f"{m[1]}0x00{PEOPLE[m[2]]}))"
    text = re.sub(r"(address constant (\w+) = address\(uint160\()0x00[0-9a-f]{40}\)\)", new, text)
    return re.sub(r"(uint256 constant GAS = )(\d+)", lambda m: m[1] + str(int(m[2]) + DICE.randrange(400_000)), text)


DRIVER = disguise(DRIVER)
OWNER, COIN = PEOPLE["OWNER"], PEOPLE["COIN"]


def rest():
    return max(1, END - (time.monotonic() - START))


def forge(folder, *more, seconds, solc=DRIVERS):
    try:
        p = subprocess.run([FORGE, "test", "--json", "--offline", "--use", solc, "--root", folder, *more], capture_output=True, text=True, timeout=min(seconds, rest()))
    except subprocess.TimeoutExpired:
        return None
    line = next((x for x in p.stdout.splitlines() if x.startswith("{")), None)
    if not line:
        print("forge:", (p.stderr or p.stdout)[-900:], file=sys.stderr)
    try:
        return json.loads(line) if line else None
    except ValueError:
        return None


def settings(folder, more="", table=()):
    with open(f"{folder}/foundry.toml", "w", encoding="utf-8") as f:
        f.write(f'[profile.default]\nffi = false\nfs_permissions = []\nno_storage_caching = true\nremappings = {json.dumps(list(table))}\nallow_paths = ["{STORE}"]\n{more}')


def surroundings():
    """The settings for our own runs: a block as it could stand on Arbitrum today. Of the large chains only this one has a gas limit that leaves room for thousands of attacks in one block."""
    now, who = int(time.time()) - DICE.randrange(20 * 86400), lambda: f"0x{DICE.randrange(1 << 152, 1 << 160):040x}"
    return f'''src = "test"
test = "test"
gas_limit = 1125899906842624
block_gas_limit = 1125899906842624
memory_limit = 268435456
sender = "{who()}"
tx_origin = "{who()}"
chain_id = 42161
block_timestamp = {now}
block_number = {15537394 + (now - 1663224179) * 100 // 1205}
block_coinbase = "0xa4b000000000000000000073657175656e636572"
block_base_fee_per_gas = {DICE.randrange(10**7, 3 * 10**7)}
gas_price = {DICE.randrange(3 * 10**7, 5 * 10**7)}
block_prevrandao = "0x{1:064x}"
'''


# The address of the test tools. On a real chain nothing is there, so a contract that knows it wants to know whether this is a test.
TOOLS = "7109709ecfa91a80626ff3989d68f67f5b1dd12d"
LOOK = """// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;
address constant TOOLS = address(uint160(uint256(keccak256("hevm cheat code"))));
abstract contract Look {
    function plan() internal virtual returns (bytes memory code, bytes[] memory starts, bytes[] memory calls);
    function cheat(bytes memory d) private { (bool ok, ) = TOOLS.call(d); ok; }
    function test_look() external {
        (bytes memory code, bytes[] memory starts, bytes[] memory calls) = plan();
        cheat(abi.encodeWithSignature("fee(uint256)", 1e7 + uint256(keccak256(abi.encode(block.timestamp))) % 2e7));
        cheat(abi.encodeWithSignature("etch(address,bytes)", address(this), ""));
        address owner = address(uint160(uint256(keccak256(abi.encode(tx.origin)))));
        address[2] memory who = [owner, address(uint160(owner) ^ 77)];
        address target;
        for (uint256 i; i < starts.length && target == address(0); i++) {
            bytes memory all = bytes.concat(code, starts[i]);
            cheat(abi.encodeWithSignature("prank(address,address)", owner, owner));
            assembly { target := create(0, add(all, 32), mload(all)) }
            if (target.code.length == 0) target = address(0);
        }
        for (uint256 i; i < calls.length; i++) for (uint256 k; k < 4; k++) {
            uint256 value = k < 2 ? 0 : 1 ether;
            cheat(abi.encodeWithSignature("deal(address,uint256)", who[k % 2], 10 ether));
            cheat(abi.encodeWithSignature("prank(address,address)", who[k % 2], who[k % 2]));
            (bool ok, ) = target.call{value: value, gas: 1000000}(calls[i]);
            ok;
        }
    }
}
"""


def looking(ready):
    """The contracts that ask the test tools for something, out of [(key, contract, guesses)]. None means that this look did not finish.
    First the machine code is searched for the address. Then every function is called a few times, and a record of all calls shows who called that address, also when it was put together only at run time."""
    out, text = {key for key, c, _ in ready if TOOLS in c["bin"].lower()}, LOOK
    for n, (key, c, guesses) in enumerate(ready):
        calls = []
        for f in c["abi"]:
            if f["type"] == "function":
                id = c["hashes"][f"{f['name']}({','.join(whole(i) for i in f['inputs'])})"]
                calls += [id + g.hex() for g in (starts(f["inputs"])[:2] if f["inputs"] else [b""])] or [id + "00" * 320]
        calls = calls[:120] + [""]
        lines = [f"starts = new bytes[]({len(guesses)});"] + [f'starts[{i}] = hex"{g.hex()}";' for i, g in enumerate(guesses)] + [f"calls = new bytes[]({len(calls)});"] + [f'calls[{i}] = hex"{x}";' for i, x in enumerate(calls)]
        text += f'contract Look{n} is Look {{ function plan() internal override returns (bytes memory code, bytes[] memory starts, bytes[] memory calls) {{ {" ".join(lines)} code = hex"{c["bin"]}"; }} }}\n'
    ran = drive(text, "-vvvv", folder="/tmp/run/look", seconds=15)
    for n, (key, _, _) in enumerate(ready):
        result = next((r for suite, s in ran.items() if suite.endswith(f":Look{n}") for r in s["test_results"].values()), None)
        if result is None:
            return None
        for _, tree in result.get("traces") or []:
            nodes = [x["trace"] for x in tree["arena"]]
            if any(x["address"].lower() == "0x" + TOOLS and x["caller"].lower() != nodes[0]["address"].lower() for x in nodes):
                out.add(key)
    return out


def own_tests(all_rounds, keep=False):
    """The project's own Foundry tests, with our settings and never with its own. With keep, the folder stays and a way to run them again comes along, always with the same dice."""
    nothing = lambda x: (x, None) if keep else x
    CASE = re.compile(r"\bfunction\s+(test|invariant)\w*\s*\(")
    known = {p for p in solidity() if not re.search(r"(^|/)(lib|node_modules)/", p) and (p.endswith(".t.sol") or re.search(r"(^|/)tests?/", p) and CASE.search(open(p, encoding="utf-8", errors="replace").read()))}
    is_test, every = known.__contains__, sorted(known)
    if not every:
        return nothing(None)
    r = max(all_rounds, key=lambda r: sum(map(is_test, r.paths)), default=None)
    # Tests that need another compiler, or that did not compile, would be missing in the count. Then the count says nothing.
    if r is None or not set(every) <= set(r.paths):
        return nothing({"passed": 0, "failed": 0, "names": [], "broke": True})
    for p in sorted(set().union(*(closure(p, r.table)[0] for p in r.paths))):
        if not p.startswith("/"):
            os.makedirs(os.path.dirname(f"/tmp/own/{p}"), exist_ok=True)
            shutil.copyfile(p, f"/tmp/own/{p}")
    # Forge follows "../lib/..." by itself and knows nothing of our shortcuts, so a library of ours that is named this way is put where it looks.
    here = []
    for way in r.ways:
        a, b = way.split("=", 1)
        if a.startswith("lib/") and b.startswith(f"{STORE}/forge-std/"):
            os.makedirs(os.path.dirname(f"/tmp/own/{a.rstrip('/')}"), exist_ok=True)
            shutil.copytree(b, f"/tmp/own/{a}", dirs_exist_ok=True)
            here.append(way)
    # Newer versions of Forge refuse tests that expect an internal call to fail. Older projects are full of them, and that is no fault of theirs.
    settings("/tmp/own", table=[w for w in r.ways if w not in here], more='allow_internal_expect_revert = true\nsrc = "src"\ntest = "."\nlibs = ["lib", "node_modules"]\n[fuzz]\nruns = 128\n' + ('seed = "0x77"\n' if keep else '') + '[invariant]\nruns = 16\ndepth = 32\n')
    def once():
        out = forge("/tmp/own", seconds=20, solc=r.solc)
        if out is None:
            return {"passed": 0, "failed": 0, "names": [], "broke": True}
        results = [(n.split("(")[0], r["status"]) for suite in out.values() for n, r in suite["test_results"].items()]
        bad = [n for n, s in results if s == "Failure"]
        return {"passed": sum(s == "Success" for _, s in results), "failed": len(bad), "names": bad[:5], "broke": False}
    answer = once()
    if keep:
        return answer, once
    shutil.rmtree("/tmp/own", ignore_errors=True)
    return answer


def kind(t):
    """One argument as two bytes for the driver, or None when the test cannot make such a value."""
    if t == "address":
        return b"a\x14"
    if t == "bool":
        return b"b\x01"
    if t in ("string", "bytes"):
        return b"s\x00"
    if m := KIND.match(t):
        n = int(m[2])
        return b"h" + bytes([n]) if m[1] == "bytes" else (b"u" if m[1] == "uint" else b"i") + bytes([n // 8])
    return None


def form(i, depth=0):
    """An argument with everything in it, for the driver: a list is "l", a list of fixed length "f" and its length, a struct "t" and the number of its parts. None when it is too large or too deep to fill in."""
    t = i["type"]
    if m := re.search(r"\[(\d*)\]$", t):
        inside = form({**i, "type": t[: m.start()]}, depth + 1)
        n = int(m[1] or 0)
        out = None if inside is None or depth > 2 or n > 8 or (m[1] and not n) else (b"f" + bytes([n]) if m[1] else b"l\0") + inside
    elif t == "tuple":
        parts = [form(x, depth + 1) for x in i["components"]]
        out = None if None in parts or depth > 2 or not 0 < len(parts) <= 16 else b"t" + bytes([len(parts)]) + b"".join(parts)
    else:
        out = kind(t)
    return out if out is None or len(out) <= 80 else None


def scalar(i, usual, small, inside):
    """One plain start value: (its word, its tail or None)."""
    t, name = i["type"], i["name"].lower()
    if t == "address":
        coin = i.get("internalType", "").startswith("contract") or re.search(r"token|asset|coin|currency|currencies|underlying|weth|usd", name)
        return bytes.fromhex(COIN if bool(coin) != bool(usual) else OWNER).rjust(32, b"\0"), None
    if t in ("string", "bytes"):
        return None, (4).to_bytes(32, "big") + b"Test".ljust(32, b"\0")
    if t == "bool":
        return (1 - small).to_bytes(32, "big"), None
    if t.startswith("bytes"):
        return b"\0" * 32, None
    n = 18 if "decimal" in name else 100 if re.search(r"fee|bps|percent|rate|tax", name) else 86400 if re.search(r"time|delay|period|duration", name) else 10**24 if re.search(r"supply|cap|max|limit", name) else 10**18
    # Shares in a list with one entry have to be the whole: 100% is written as 10,000 or as 100.
    if inside and re.search(r"share|weight|bps|percent|part|portion", name):
        n = 100 if small else 10_000
    elif small:
        n = 1
    return min(n, 2 ** (int(KIND.match(t)[2]) - 1) - 1).to_bytes(32, "big"), None


def pack(parts):
    """Several values one after the other, each as (word or words, None) or (None, tail), as the chain wants them."""
    size, head, tail = sum(32 if w is None else len(w) for w, _ in parts), b"", b""
    for w, more in parts:
        head += (size + len(tail)).to_bytes(32, "big") if w is None else w
        tail += more or b""
    return head + tail


def one_start(i, usual, small, filled, inside=False):
    """A start value of any type. Lists get one entry, or none when filled is false."""
    t = i["type"]
    if m := re.search(r"\[(\d*)\]$", t):
        entry = {**i, "type": t[: m.start()]}
        if not m[1]:
            return None, (1).to_bytes(32, "big") + pack([one_start(entry, usual, small, filled, True)]) if filled else (0).to_bytes(32, "big")
        parts = [one_start(entry, usual, small, filled, True) for _ in range(int(m[1]))]
    elif t == "tuple":
        parts = [one_start(x, usual, small, filled, inside) for x in i["components"]]
    else:
        return scalar(i, usual, small, inside)
    return (None, pack(parts)) if any(w is None for w, _ in parts) else (pack(parts), None)


def starts(inputs):
    """Guesses for the values a contract wants at its start. The first one it accepts is used."""
    if any(form(i) is None for i in inputs):
        return []
    lists = [n for n, i in enumerate(inputs) if i["type"].endswith("[]")]
    # With lists: one entry in each, then only in the first one, then none at all.
    ways = [set(lists), set(lists[:1]), set()] if lists else [set()]
    out = []
    for way in ways:
        for usual, small in ((0, 0), (1, 0), (0, 1), (1, 1)):
            guess = pack([one_start(i, usual, small, n in way) for n, i in enumerate(inputs)])
            if guess not in out:
                out.append(guess)
    return out


def harness(n, c, guesses, tries):
    """The Solidity text that points the driver at one contract."""
    fns, skipped, asks, totals = [], [], [], []
    for f, id in ((f, c["hashes"][f"{f['name']}({','.join(whole(i) for i in f['inputs'])})"]) for f in c["abi"] if f["type"] == "function"):
        kinds, sees = [form(i) for i in f["inputs"]], f["stateMutability"] in ("view", "pure")
        number = len(f["outputs"]) == 1 and f["outputs"][0]["type"].startswith("uint")
        if sees:
            if number and kinds == [b"a\x14"]:
                asks.append(id)
            elif number and not kinds:
                totals.append(id)
        elif None in kinds:
            skipped.append(f["name"])
        else:
            deep = len(kinds) if any(k[:1] in b"lft" for k in kinds) else 0
            fns.append((f["name"], id, f["stateMutability"] == "payable", b"".join(kinds), deep))
    fns = fns[:60]
    lines = [f'fns.push(Fn(0x{id}, {"true" if pays else "false"}, hex"{k.hex()}", {deep}));' for _, id, pays, k, deep in fns] + [f"asks.push(0x{i});" for i in asks[:20]] + [f"totals.push(0x{i});" for i in totals[:20]]
    lines += [f"starts = new bytes[]({len(guesses)});"] + [f'starts[{i}] = hex"{g.hex()}";' for i, g in enumerate(guesses)]
    text = f'contract Run{n} is Stress {{ function plan() internal override returns (bytes memory code, bytes[] memory starts, uint256 tries) {{ {" ".join(lines)} code = hex"{c["bin"]}"; tries = {tries}; }} }}\n'
    return text, [f[0] for f in fns], skipped, {"table": [[f"0x{i}", p, k.hex(), d] for _, i, p, k, d in fns], "asks": [f"0x{i}" for i in asks[:20]], "totals": [f"0x{i}" for i in totals[:20]]}


def whole(i):
    """The type of an argument as it stands in the signature. Structs are written out."""
    t = i["type"]
    return f"({','.join(whole(x) for x in i['components'])}){t[5:]}" if t.startswith("tuple") else t


def built(all_rounds):
    """Every contract of the project with its machine code, each one once."""
    out = {}
    for r in all_rounds:
        mine = set(r.paths)
        out.update({k: c for k, c in r.json("abi,bin,hashes", rest()).items() if k.rsplit(":", 1)[0] in mine and c["bin"]})
    return sorted(out.items())


def judged(all_rounds):
    """The contracts that get tested. Libraries and helpers stay out, unless the project has nothing else."""
    every = built(all_rounds)
    return [(k, c) for k, c in every if not ASIDE.search(k.rsplit(":", 1)[0])] if any(not ASIDE.search(p) for p in solidity()) else every


def drive(text, *more, folder="/tmp/run/main", seconds=40):
    """Runs a driver with its contracts and gives back what Forge says."""
    os.makedirs(f"{folder}/test")
    settings(folder, surroundings())
    # The attacker looks at the clock itself, five seconds before we would stop everything and lose what it found. More contracts than processors take turns, so each one gets its part.
    left = min(seconds, rest()) - 5
    turns = -(-text.count(" is Stress {") // (os.cpu_count() or 1)) or 1
    for name, n in (("LAST = 2 ** 255", time.time() + left), ("SHARE = 2 ** 254", max(1, left - 5) / turns)):
        text = text.replace(f"uint256 constant {name};", f"uint256 constant {name.split()[0]} = {int(n * 1000)};")
    with open(f"{folder}/test/Run.t.sol", "w", encoding="utf-8") as f:
        f.write(text)
    return forge(folder, *more, seconds=seconds) or {}


def enough(parts, planned):
    """False when so few runs were made that a quiet result would say nothing. An attack that worked always counts."""
    return len(parts) > 5 or int(parts[2]) * 5 >= planned


def stress(all_rounds):
    tried, left, ready = [], {}, []
    for key, c in judged(all_rounds):
        path, name = key.rsplit(":", 1)
        inputs = next((f["inputs"] for f in c["abi"] if f["type"] == "constructor"), [])
        guesses = starts(inputs) if inputs else [b""]
        if "__$" in c["bin"]:
            left[key] = "needs a library that is deployed first"
        elif not guesses:
            left[key] = "needs start values the test cannot guess"
        elif not any(f["type"] == "function" and f["stateMutability"] in ("payable", "nonpayable") for f in c["abi"]):
            left[key] = "has no function that changes anything"
        elif not any(f["type"] == "function" and f["stateMutability"] in ("payable", "nonpayable") and None not in [form(i) for i in f["inputs"]] for f in c["abi"]):
            left[key] = "has only functions whose arguments the test cannot make"
        elif len(ready) == MOST:
            left[key] = f"was over the limit of {MOST} contracts"
        else:
            ready.append((key, path, name, c, guesses))
    if not ready:
        return tried, left, []
    wary = looking([(key, c, guesses) for key, _, _, c, guesses in ready])
    if wary is None:
        return tried, {**left, **{r[0]: "could not be tested in time" for r in ready}}, []
    text, tables, planned = DRIVER, [], max(TRIES // len(ready), 200)
    for n, (key, path, name, c, guesses) in enumerate(ready):
        one, fns, skipped, table = harness(n, c, guesses, planned)
        text += one
        tables.append((fns, skipped, table))
    out = drive(text)
    for n, (key, path, name, c, guesses) in enumerate(ready):
        result = next((r for suite, s in out.items() if suite.endswith(f":Run{n}") for r in s["test_results"].values()), {})
        parts, (fns, skipped, table) = str(result.get("reason") or "").split("|"), tables[n]
        if parts[:2] == ["OM", "none"]:
            left[key] = "did not accept any of our start values"
        elif parts[:2] == ["OM", "touched"]:
            wary.add(key)
        elif parts[:2] != ["OM", "done"] or len(parts) < 5 or not enough(parts, planned):
            left[key] = "could not be tested in time"
            print(name, json.dumps(result)[:300], file=sys.stderr)
        else:
            tried.append({"path": path, "name": name, "tries": int(parts[2]), "short": int(parts[2]) < planned, "deposits": int(parts[3]), "calls": dict(zip(fns, map(int, parts[4].split(",")))) if fns else {}, "skipped": skipped, "fns": fns, **table, "found": parts[5:]})
    # Findings stay, because a working attack is a fact. Only a quiet result says nothing here.
    left.update({key: "looks for signs of a test, so its result does not count" for key in wary})
    return tried, left, sorted(wary)


def main():
    all_rounds = rounds(solidity())
    own = own_tests(all_rounds)
    tried, left, wary = stress(all_rounds)
    print(json.dumps({"own": own, "tried": tried, "left": left, "wary": wary}))


main()
