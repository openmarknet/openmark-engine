"""Compiles as many files of a sent project as possible and says for every other file why not. Runs only inside the box, before project.py, stress.py or token_test.py.

A project can need several compilers. So the files are split into rounds: each round has one compiler, one set of libraries and the files that compile with them.
The compilers stand in /solc/<version> and the libraries in /libs/<name>/<version>, both part of the read-only system. Where they are missing, only the one built-in compiler is used.
"""
import json
import os
import re
import subprocess
import sys
import time

SOLC, OWN, START, BUDGET, ROUNDS = "/usr/local/bin/solc", (0, 8, 35), time.monotonic(), 26, 4
SHELF, STORE = "/solc", "/libs"
KINDS = "abi,ast,bin,bin-runtime,srcmap,srcmap-runtime,userdoc,devdoc,hashes"
# Name in the store: how people call its folder, and which folder of the original project is the top of the package.
LIBRARIES = {
    "@openzeppelin/contracts-upgradeable": ("openzeppelin-contracts-upgradeable", "contracts/"),
    "@openzeppelin/contracts": ("openzeppelin-contracts", "contracts/"),
    "@chainlink/contracts": ("chainlink-brownie-contracts", "contracts/"),
    "@uniswap/v2-core": ("v2-core", ""), "@uniswap/v2-periphery": ("v2-periphery", ""), "@uniswap/v3-core": ("v3-core", ""), "@uniswap/v3-periphery": ("v3-periphery", ""),
    "solady": ("solady", ""), "solmate": ("solmate", ""), "forge-std": ("forge-std", ""),
}


def number(text):
    return tuple(int(x) for x in text.split("."))


def shelf(folder):
    try:
        return sorted((number(v) for v in os.listdir(folder) if re.fullmatch(r"\d+\.\d+\.\d+", v)), reverse=True)
    except OSError:
        return []


SOLCS = shelf(SHELF) or [OWN]
STOCK = {name: shelf(f"{STORE}/{name}") for name in LIBRARIES}


def compiler(v):
    return f"{SHELF}/{'.'.join(map(str, v))}" if os.path.isdir(SHELF) else SOLC


def allows(rule):
    """The compilers that one version rule accepts, such as ^0.8.0, >=0.6.2 <0.9.0 or 0.7.6 || ^0.8.1."""
    out = set()
    for part in rule.split("||"):
        part = re.sub(r"(\d+(?:\.\d+)*)\s+-\s+(\d+(?:\.\d+)*)", r">=\1 <=\2", part.replace('"', "").replace("'", ""))
        fits = set(SOLCS)
        for op, text in re.findall(r"(>=|<=|>|<|=|\^|~)?\s*v?(\d+(?:\.\d+){0,2}|\*)", part):
            if text == "*":
                continue
            given = number(text)
            low = (given + (0, 0))[:3]
            # What a short number leaves open is open: 0.8 means every 0.8.x.
            wide = given[:-1] + (given[-1] + 1,) + (0,) * (3 - len(given)) if len(given) < 3 else low[:2] + (low[2] + 1,)
            if op == "^":
                high = (low[0] + 1, 0, 0) if low[0] else (0, low[1] + 1, 0)
            elif op == "~":
                high = (low[0], low[1] + 1, 0) if len(given) > 1 else (low[0] + 1, 0, 0)
            else:
                high = wide
            keep = {">=": lambda v: v >= low, "<=": lambda v: v < wide, ">": lambda v: v >= wide, "<": lambda v: v < low}.get(op, lambda v: low <= v < high)
            fits = {v for v in fits if keep(v)}
        out |= fits
    return out


def solidity():
    return sorted(os.path.relpath(os.path.join(d, f), ".") for d, _, files in os.walk(".") for f in files if f.endswith(".sol") and os.path.relpath(os.path.join(d, f), ".") not in made)


def sent_ways():
    """Where imports are looked for in the project itself: its own list, then the usual folders of Foundry and npm."""
    found = {}
    if os.path.isfile("remappings.txt"):
        for line in open("remappings.txt", encoding="utf-8"):
            if m := re.fullmatch(r"(@?[\w][\w@./-]*)=([\w][\w@./-]*)", line.strip()):
                found[m[1]] = m[2]
    if os.path.isdir("lib"):
        for name in sorted(os.listdir("lib")):
            inner = next((d for d in ("src", "contracts") if os.path.isdir(f"lib/{name}/{d}")), "")
            found.setdefault(f"{name}/", f"lib/{name}/{inner}/" if inner else f"lib/{name}/")
    if os.path.isdir("node_modules"):
        for name in sorted(os.listdir("node_modules")):
            found.setdefault(f"{name}/", f"node_modules/{name}/")
    return found


SENT = sent_ways()


def wanted():
    """The library versions the project itself names in package.json."""
    try:
        data = json.load(open("package.json", encoding="utf-8"))
        both = {**(data.get("devDependencies") or {}), **(data.get("dependencies") or {})}
        return {k: number(m[1]) for k, v in both.items() if k in LIBRARIES and (m := re.search(r"(\d+\.\d+\.\d+)", str(v)))}
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        return {}


WANTED = wanted()


def sets():
    """The sets of libraries to try, best guess first. Only OpenZeppelin comes in several versions, and its two packages always go together."""
    zeppelin = STOCK["@openzeppelin/contracts"]
    if not zeppelin:
        return [{}]
    want = WANTED.get("@openzeppelin/contracts") or WANTED.get("@openzeppelin/contracts-upgradeable")
    # The same major version first, and in there the closest one that is not older. Then everything else, newest first.
    order = sorted(zeppelin, key=lambda v: (v[0] != want[0], v < want, abs(v[1] - want[1]))) if want and any(v[0] == want[0] for v in zeppelin) else zeppelin
    out = []
    for v in order:
        chosen = {name: have[0] for name, have in STOCK.items() if have}
        chosen["@openzeppelin/contracts"] = v
        if v in STOCK["@openzeppelin/contracts-upgradeable"]:
            chosen["@openzeppelin/contracts-upgradeable"] = v
        else:
            chosen.pop("@openzeppelin/contracts-upgradeable", None)
        out.append(chosen)
    return out


def ways(chosen):
    """All shortcuts for imports. What the project sent always wins, and a library of ours only fills a gap."""
    found = {a: b for a, b in SENT.items() if os.path.exists(b.rstrip("/"))}
    gaps = {a: b for a, b in SENT.items() if a not in found}
    for name, v in chosen.items():
        folder, top = LIBRARIES[name]
        home = f"{STORE}/{name}/{'.'.join(map(str, v))}/"
        inner = "src/" if os.path.isdir(home + "src") else ""
        for a, b in list(gaps.items()):
            if m := re.search(rf"(?:^|/){re.escape(folder)}/(?!lib/)(.*)$", b if b.endswith("/") else b + "/"):
                rest = m[1]
                if top and rest.startswith(top):
                    found[a] = home + rest[len(top):]
                elif top and not rest:
                    found[a + top] = home
                else:
                    found[a] = home + rest
                del gaps[a]
        scope, _, inside = name.partition("/")
        if name + "/" not in found and not (inside and os.path.isdir(os.path.join(found.get(scope + "/", "?"), inside))):
            found[name + "/"] = home
        if not os.path.isdir(f"lib/{folder}"):  # The full way to a library, such as "../lib/forge-std/src/Test.sol"
            found.setdefault(f"lib/{folder}/{'src/' if inner else top}", home + inner)
        if f"{folder}/" not in found and not os.path.isdir(f"lib/{folder}"):
            if top:
                found.setdefault(f"{folder}/{top}", home)
            elif inner:
                found.setdefault(f"{folder}/", home + inner)
                found.setdefault(f"{folder}/src/", home + inner)
        elif inner and found.get(f"{folder}/") == home:
            found[f"{folder}/"] = home + inner
            found.setdefault(f"{folder}/src/", home + inner)
    return {**gaps, **found}


IMPORT = re.compile(r"""\bimport\b[^;"']*["']([^"'\n]+)["']""")
PRAGMA = re.compile(r"\bpragma\s+solidity\s+([^;]+);")
NOTES = re.compile(r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|//[^\n]*|/\*.*?\*/""", re.S)
heads = {}


def head(path):
    """What one file asks for: its version rules and its imports."""
    if path not in heads:
        try:
            text = NOTES.sub(lambda m: m[1] or " ", open(path, encoding="utf-8", errors="replace").read())
        except OSError:
            text = ""
        heads[path] = ([m.strip() for m in PRAGMA.findall(text)], IMPORT.findall(text))
    return heads[path]


def target(path, name, table):
    """The file behind an import, or None when nobody sent it."""
    if name.startswith("."):
        name = os.path.normpath(os.path.join(os.path.dirname(path), name))
    # A shortcut also counts for a way that starts with a dot, because the compiler works out the full name first.
    best = max((a for a in table if name.startswith(a)), key=len, default=None)
    at = os.path.normpath(table[best] + name[len(best):] if best is not None else name)
    # Only the project and our own store are read, whatever a shortcut says.
    return at if (at.startswith(STORE + "/") or not at.startswith(("/", ".."))) and os.path.isfile(at) else None


def closure(path, table):
    """The file with everything it brings in, and whether something is missing."""
    seen, todo, lost = {path}, [path], False
    while todo:
        here = todo.pop()
        for name in head(here)[1]:
            at = target(here, name, table)
            if at is None:
                lost = True
            elif at not in seen:
                seen.add(at)
                todo.append(at)
    return seen, lost


ASIDE = re.compile(r"(^|/)(lib|tests?|scripts?|node_modules|mocks?|certora|harness(es)?|echidna|halmos|medusa|fuzz(ing)?)/|\.(t|s)\.sol$")


def aside(paths, table):
    """Tests, scripts and helpers that no contract of the project uses. They are compiled but not judged, and the report says how many.
    A file that the real code brings in always counts as real, whatever its folder is called. When a project has nothing else, all of it counts."""
    real = [p for p in paths if not ASIDE.search(p)]
    return set(paths) - set().union(*(closure(p, table)[0] for p in real)) if real else set()


class Round:
    """One compiler, one set of libraries, and the files that compile with them."""

    def __init__(self, version, chosen, table):
        self.version, self.solc, self.chosen, self.table, self.paths = version, compiler(version), chosen, table, []
        self.ways = [f"{a}={b}" for a, b in table.items()]
        # No base folder: before 0.8.8 it makes the compiler lose files when it writes the syntax tree, and later it hides /libs. ways() already names every folder.
        self.folders = ["--allow-paths", f".,{STORE}"] if os.path.isdir(STORE) else []

    def compiles(self, paths):
        p = subprocess.run([self.solc, *self.ways, entry(paths), "--combined-json", KINDS, *self.folders], capture_output=True, text=True, timeout=max(1, BUDGET - (time.monotonic() - START)))
        return p.returncode == 0, p.stderr

    def json(self, kinds, seconds):
        """The contracts of this round, in one form for every compiler version."""
        p = subprocess.run([self.solc, *self.ways, entry(self.paths), "--combined-json", kinds, "--optimize", *self.folders], capture_output=True, text=True, timeout=seconds)
        every = json.loads(p.stdout)["contracts"] if p.returncode == 0 else {}
        for c in every.values():
            if isinstance(c.get("abi"), str):
                c["abi"] = json.loads(c["abi"])
            for f in c.get("abi", []):
                f.setdefault("type", "function")
                f.setdefault("inputs", [])
                f.setdefault("outputs", [])
                f.setdefault("stateMutability", "view" if f.get("constant") else "payable" if f.get("payable") else "nonpayable")
        return every

    def added(self):
        """The libraries of ours that the files of this round really use."""
        used = set().union(*(closure(p, self.table)[0] for p in self.paths)) if self.paths else set()
        return sorted({f"{name} {'.'.join(map(str, v))}" for name, v in self.chosen.items() if any(u.startswith(f"{STORE}/{name}/") for u in used)})


def entry(paths, name="openmark-all.sol"):
    """One file that brings in all others, each under its own name, so two contracts may share one."""
    while os.path.exists(name) and name not in made:
        name = "x" + name
    made.add(name)
    with open(name, "w", encoding="utf-8") as f:
        f.write("pragma solidity *;\n" + "".join(f'import "./{p}" as F{i};\n' for i, p in enumerate(paths)))
    return name


made, reasons = set(), {}


def why(text):
    if "different compiler version" in text:
        return "needs another version of the Solidity compiler"
    if re.search(r"Source \"[^\"]*\" not found|File not found|File outside of allowed directories", text):
        return "imports a file that was not sent"
    return "does not compile"


def sort(paths, r):
    """Halves a group until only the files that really fail are left out."""
    if not paths:
        return []
    try:
        good, text = r.compiles(paths)
    except subprocess.TimeoutExpired:
        reasons.update({p: "could not be compiled in time" for p in paths})
        return []
    if good:
        return paths
    if len(paths) == 1:
        reasons[paths[0]] = why(text)
        return []
    half = len(paths) // 2
    return sort(paths[:half], r) + sort(paths[half:], r)


def rounds(paths):
    """Always takes the pair of compiler and libraries that fits most of the files that are left. What fails there gets another chance with the next pair."""
    options = []
    for i, chosen in enumerate(sets()):
        table = ways(chosen)
        fits = {}
        for p in paths:
            files, lost = closure(p, table)
            rules = [allows(x) for f in files for x in head(f)[0]]
            able = set(SOLCS).intersection(*rules) if rules else set(SOLCS)
            fits[p] = (set() if lost else able, "imports a file that was not sent" if lost else "needs another version of the Solidity compiler")
        options.append((i, chosen, table, fits))
    out, left, tried = [], list(paths), set()
    for p in paths:
        reasons[p] = options[0][3][p][1]
    while left and len(tried) < ROUNDS * 2 and len(out) < ROUNDS:
        count = {}
        for i, _, _, fits in options:
            for p in left:
                for v in fits[p][0]:
                    if (i, v, p) not in tried_files:
                        count[(i, v)] = count.get((i, v), 0) + 1
        if not count:
            break
        # Most files first, then our own tested compiler, then the better guess for the libraries, then the newest compiler.
        i, v = max(count, key=lambda k: (count[k], k[1] == OWN, -k[0], k[1]))
        _, chosen, table, fits = options[i]
        some = [p for p in left if v in fits[p][0] and (i, v, p) not in tried_files]
        r = Round(v, chosen, table)
        r.paths = sort(some, r)
        tried.add((i, v))
        # A file that failed for another reason than its version fails with the neighbours of this compiler as well.
        tried_files.update((i, x, p) for p in some for x in SOLCS if x[:2] == v[:2])
        done = set(r.paths)
        left = [p for p in left if p not in done]
        if r.paths:
            out.append(r)
            for p in r.paths:
                reasons.pop(p, None)
        if time.monotonic() - START > BUDGET:
            break
    return out


tried_files = set()
