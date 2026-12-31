"""Breaks the project's own code on purpose, one small mistake at a time, and runs the project's own tests again. Tests that still pass did not notice.
Runs only inside the box, after compile.py and stress.py.

Answer: {"done": [{"path", "at", "kind", "noticed": true or false}], "places": n, "why": null or a reason why nothing could be tried}.
A change that does not compile says nothing about the tests, so it does not count. A mistake that goes unnoticed can also be one that changes nothing, so this is a fact for the reader and never a finding.
"""
import hashlib

MOST_BREAKS, LAST = 16, 44
# What stands in the code, what we put there instead, and the name of the kind.
CHANGES = [
    ("check", re.compile(r"\brequire\s*\("), None),
    ("guard", re.compile(r"\bif\s*\(([^(){};]|\([^(){};]*\))*\)\s*(\{\s*)?revert\b"), None),
    ("access", re.compile(r"\bonly[A-Z]\w*(\s*\([^(){};]*\))?(?=[^;{}()]*\{)"), ""),
    ("sum", re.compile(r"(?<![+\-*/%&|^<>=!])[+-]=(?!=)"), {"+=": "-=", "-=": "+="}),
    ("compare", re.compile(r"(?<![<>=!])(<=|>=|<|>)(?![<>=])"), {"<=": "<", ">=": ">", "<": "<=", ">": ">="}),
    ("payment", re.compile(r"\b(safeTransferFrom|safeTransfer|transferFrom|transfer|_mint|_burn)\s*\([^;{}]*\)\s*;"), None),
]


def bare(text):
    """The code with every comment and every text blanked out. Each character keeps its place."""
    blank = lambda m: re.sub(r"[^\n]", " ", m[0])
    return re.sub(r"//[^\n]*|/\*.*?\*/|\"(\\.|[^\"\\\n])*\"|'(\\.|[^'\\\n])*'", blank, text, flags=re.S)


def closing(code, at):
    """The place of the bracket that closes the one at this place."""
    deep = 0
    for i in range(at, len(code)):
        deep += (code[i] in "([{") - (code[i] in ")]}")
        if not deep:
            return i
    return -1


def bodies(code):
    """From where to where each function goes, with its head. Only there a mistake means something."""
    for m in re.finditer(r"\bfunction\s+\w+\s*\(|\bconstructor\s*\(|\b(receive|fallback)\s*\(", code):
        opens, ends = code.find("{", m.end()), code.find(";", m.end())
        if opens >= 0 and not 0 <= ends < opens and (last := closing(code, opens)) > 0:
            yield m.start(), last


def changes(path, text):
    """Every small mistake we could make in this file: (path, function, place, end, new text, kind)."""
    code, out = bare(text), []
    for a, b in bodies(code):
        for kind, pattern, new in CHANGES:
            for m in pattern.finditer(code, a, b):
                start, end = m.span()
                if kind == "check":
                    # The condition is still worked out, so nothing else is lost with it.
                    out.append((path, a, start, end, text[start:end] + "true || ", kind))
                elif kind == "guard":
                    at = code.index("(", start)
                    ends = closing(code, at)
                    out.append((path, a, start, ends + 1, f"{text[start : at + 1]}false && ({text[at + 1 : ends]}))", kind))
                elif kind == "payment":
                    # Only a call that stands alone. One whose answer is used cannot simply go.
                    before = code[a:start].rstrip()
                    first = re.search(r"[;{}][^;{}]*$", code[a:start])
                    begin = a + first.start() + 1 if first else start
                    if re.fullmatch(r"\s*([\w.\[\]]+(\([\w.,\s\[\]]*\))?\.)?", code[begin:start]) and before:
                        out.append((path, a, begin, end, " ", kind))
                elif kind == "access":
                    out.append((path, a, start, end, new, kind))
                else:
                    out.append((path, a, start, end, new[m[1] if kind == "compare" else m[0]], kind))
    return out


def chosen(every):
    """A mix: from each function in turn and from each kind in turn. The order depends only on the code, so a second run does the same."""
    order = sorted(every, key=lambda x: hashlib.sha256(repr(x).encode()).digest())
    out, functions, kinds = [], {}, {}
    while order:
        x = min(order, key=lambda x: (functions.get(x[:2], 0), kinds.get(x[5], 0)))
        order.remove(x)
        out.append(x)
        functions[x[:2]] = functions.get(x[:2], 0) + 1
        kinds[x[5]] = kinds.get(x[5], 0) + 1
        if len(out) >= MOST_BREAKS * 3:
            break
    return out


def breaking():
    all_rounds = rounds(solidity())
    base, again = own_tests(all_rounds, keep=True)
    if not base or base["broke"] or base["failed"] or not base["passed"]:
        return {"done": [], "places": 0, "why": "the tests of the project do not all pass" if base else "the project came without tests"}
    helpers = aside(solidity(), all_rounds[0].table)
    mine = [p for p in solidity() if p not in helpers and not re.search(r"(^|/)(lib|node_modules)/", p) and os.path.exists(f"/tmp/own/{p}")]
    every = [x for p in mine for x in changes(p, open(p, encoding="utf-8", newline="").read())]
    done, slowest = [], 0
    for path, _, start, end, new, kind in chosen(every):
        # One that starts too late would only be cut off.
        if len(done) >= MOST_BREAKS or time.monotonic() - START + slowest > LAST:
            break
        with open(path, encoding="utf-8", newline="") as f:
            text = f.read()
        began = time.monotonic()
        with open(f"/tmp/own/{path}", "w", encoding="utf-8", newline="") as f:
            f.write(text[:start] + new + text[end:])
        result = again()
        shutil.copyfile(path, f"/tmp/own/{path}")
        slowest = max(slowest, time.monotonic() - began)
        if result and not result["broke"] and result["passed"] + result["failed"] == base["passed"]:
            done.append({"path": path, "at": len(text[:start].encode()), "kind": kind, "noticed": result["failed"] > 0})
        elif result and result["failed"]:
            # Tests that cannot even start any more have noticed it too.
            done.append({"path": path, "at": len(text[:start].encode()), "kind": kind, "noticed": True})
    return {"done": done, "places": len(every), "why": None if done else "there was no time or no place for it"}


print(json.dumps(breaking()))
