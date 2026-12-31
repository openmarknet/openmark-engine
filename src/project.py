"""Checks a whole project that was sent to us. Runs only inside the box, after share_price.py, which gives it check(), logic.py as the module "logic", and compile.py, which gives it rounds().

It compiles as many files as it can and says for every other file why not. A file is never left out silently.
Answer: {"checked": [paths], "left": {path: reason}, "hits": [...] or null, "contracts": n, "shares": [...] or null, "logic": [...] or null, "versions": {compiler: files}, "added": ["library version"], "aside": [paths of tests and helpers, compiled but not judged]}. null means that check broke off.
"""
from slither.detectors import all_detectors
from slither.detectors.abstract_detector import AbstractDetector

LATE = 38
# A time cut to 32 bits or more, as in "block.timestamp % 2**32", is a clock and no random number.
CLOCK = re.compile(r"(block\.timestamp|\bnow)\s*%\s*2\s*\*\*\s*(3[2-9]|[4-9]\d|1\d\d)\b")


def spot(contract, at):
    """The file a place belongs to. A place alone is only a number."""
    for functions in (contract.functions, (f for unit in contract.compilation_unit.core.compilation_units for f in unit.functions)):
        for f in functions:
            for n in f.nodes:
                if n.source_mapping.start == at:
                    return n.source_mapping.filename.relative
    raise LookupError("a place without a file")


def main():
    answer = {"checked": [], "left": reasons, "hits": [], "contracts": 0, "shares": [], "logic": [], "versions": {}, "added": [], "aside": []}
    shares, seen, clear = set(), set(), set()
    all_rounds = rounds(solidity())
    helpers = aside(solidity(), all_rounds[0].table) if all_rounds else set()
    for r in all_rounds:
        real = [p for p in r.paths if p not in helpers]
        # A round that starts too late would end the whole box and lose what the earlier ones found.
        if time.monotonic() - START > LATE:
            reasons.update({p: "could not be compiled in time" for p in r.paths})
            continue
        version = ".".join(map(str, r.version))
        if not real:
            answer["checked"] += r.paths
            answer["aside"] += sorted(r.paths)
            answer["versions"][version] = answer["versions"].get(version, 0) + len(r.paths)
            continue
        try:
            # Helpers compiled in the round already. Leaving them out here keeps a large set of tests from filling the memory.
            slither = Slither(entry(real), solc=r.solc, solc_args=" ".join(r.folders), solc_remaps=r.ways)
        except Exception as e:
            print("slither did not start:", ".".join(map(str, r.version)), repr(e)[:300], file=sys.stderr)
            reasons.update({p: "does not work with our checks" for p in r.paths})
            continue
        mine = set(real)
        answer["checked"] += r.paths
        answer["versions"][version] = answer["versions"].get(version, 0) + len(r.paths)
        answer["aside"] += sorted(helpers & set(r.paths))
        answer["added"] = sorted({*answer["added"], *r.added()})
        try:
            contracts = [c for c in slither.contracts_derived if not c.is_interface and not c.is_library and c.source_mapping.filename.relative in mine]
            for c in contracts:
                shares |= {(p, at) for at in check(c) for p in [spot(c, at)] if p in mine}
            answer["contracts"] += len(contracts)
        except Exception as e:
            answer["shares"] = None
            print("shares:", repr(e)[:300], file=sys.stderr)
        try:
            # Two rounds may read the same file, so a lead is kept once. A cleared alarm counts only when this check finished.
            leads, fine = logic.judge(contracts)
            if answer["logic"] is not None:
                for rule, severity, n in leads:
                    hit = {"rule": rule, "severity": severity, "path": n.source_mapping.filename.relative, "at": n.source_mapping.start}
                    if hit["path"] in mine and hit not in answer["logic"]:
                        answer["logic"].append(hit)
            clear = fine
        except Exception as e:
            answer["logic"], clear = None, set()
            print("logic:", repr(e)[:300], file=sys.stderr)
        try:
            for d in vars(all_detectors).values():
                if isinstance(d, type) and issubclass(d, AbstractDetector) and d is not AbstractDetector:
                    slither.register_detector(d)
            for result in slither.run_detectors():
                for x in result:
                    if x["impact"] in ("High", "Medium", "Low") and answer["hits"] is not None:
                        # Only places in the code that was sent. A library that we added is not the project's work.
                        parts = [e for e in x["elements"] if e["source_mapping"]["filename_relative"] in mine]
                        nodes = [e for e in parts if e["type"] == "node"]
                        e = next((n for n in nodes if n.get("additional_fields", {}).get("underlying_type") == "external_calls"), next(iter(nodes or parts), None))
                        if e and not (x["check"] == "weak-prng" and CLOCK.search(open(e["source_mapping"]["filename_relative"], "rb").read()[e["source_mapping"]["start"]:][:e["source_mapping"]["length"]].decode("utf-8", "replace"))):
                            hit = {"rule": x["check"], "severity": x["impact"].lower(), "path": e["source_mapping"]["filename_relative"], "at": e["source_mapping"]["start"]}
                            if (key := tuple(hit.values())) not in seen and (hit["rule"], hit["path"], hit["at"]) not in clear:
                                seen.add(key)
                                answer["hits"].append(hit)
        except Exception as e:
            answer["hits"] = None
            print("slither:", repr(e)[:300], file=sys.stderr)
    if answer["shares"] is not None:
        answer["shares"] = [{"path": p, "at": at} for p, at in sorted(shares)]
    answer["checked"].sort()
    print(json.dumps(answer))


main()
