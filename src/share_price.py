"""Finds the first-deposit bug by following values through Slither's data. Reads code, never runs it.

The bug: new shares = deposit x supply / balance, where the balance is the contract's LIVE balance. Anyone can raise that by
simply sending money, so the first saver can make a share so expensive that the next deposit is rounded down.

What is reported: a public function adds M to a stored number S and gives M to somebody, where M depends on S and on a division
by something that depends on the live balance, or on a stored copy of it. Names in the audited code play no role, except the
standard token calls balanceOf, totalSupply and mint on other contracts.
What clears it: a constant added to S inside the sum (virtual shares), or a first deposit that adds at least LOCK to S for good.
A check such as "shares > 0" does not clear it: rounding down to one share still loses money.

Prints JSON: a list of byte positions in the file. Run: python3 share_price.py Target.sol
"""
import json
import sys

from slither import Slither
from slither.core.declarations import Function, SolidityVariable
from slither.core.variables.state_variable import StateVariable
from slither.slithir.operations import (Assignment, Binary, BinaryType, HighLevelCall, Index, InternalCall, LibraryCall, Member, NewStructure,
                                        Return, SolidityCall, TypeConversion, Unpack)
from slither.slithir.variables import Constant
from slither.visitors.expression.constants_folding import ConstantFolding

LOCK = 1000
MAX_CALLS = 20_000  # Beyond this the check stops with an error, and the report says "not checked".
OTHER = ("other",)

# A value is a set of labels: ("live",) the contract's own balance, ("copy",) exactly that balance, ("this",) its address, ("number", n), ("state", S) depends on S,
# ("raw", S) is S itself, ("cushion", S) S plus a constant, ("lock", S) S plus a constant of at least LOCK, ("sum", S) S plus something, ("priced", position) came out of a
# division by the live balance, ("other",) anything else.


def of_kind(labels, kind):
    return {l[1] for l in labels if l[0] == kind}


def numbers(labels):
    """The possible values when every one of them is a known number, otherwise nothing."""
    return of_kind(labels, "number") if labels and all(l[0] == "number" for l in labels) else set()


def mixed(*sides):
    """After arithmetic a value still depends on the same things, but it is no longer S itself, a sum with S, or a known number."""
    return {l for side in sides for l in side if l[0] not in ("raw", "sum", "number", "this", "copy", "lock")} | {OTHER}


def constant(variable):
    try:
        return {("number", int(ConstantFolding(variable.expression, str(variable.type)).result().value))}
    except Exception:  # An unknown constant is never taken as protection.
        return {OTHER}


class Entry:
    """Everything one public function can do, with the calls inside it followed."""

    def __init__(self, function, copies=frozenset()):
        self.copies = copies  # stored numbers that some function sets to the live balance
        self.copied = set()
        self.given = set()    # places per person that receive a number priced with the live balance
        self.added = {}       # S -> labels of what was added to it, and whether that sum was stored
        self.stored = set()
        self.locked = set()   # S that receives a constant of at least LOCK
        self.memo, self.busy, self.calls = {}, set(), 0
        self.call(function, [{OTHER} for _ in function.parameters], [None for _ in function.parameters])

    def call(self, function, args, places):
        key = (function, tuple(map(frozenset, args)), tuple(places))
        if key in self.memo:
            return self.memo[key]
        if key in self.busy:
            return [{OTHER}]
        self.calls += 1
        if self.calls > MAX_CALLS:
            raise RuntimeError("too many calls to follow")
        self.busy.add(key)
        env, place, returns = {}, {}, []
        for p, labels, at in zip(function.parameters, args, places):
            env[p] = set(labels)
            if at:
                place[p] = at
        # Branches are merged and the order of nodes is not relied on, so repeat until nothing new is learned.
        while True:
            before = (sum(map(len, env.values())), sum(map(len, returns)), len(place))
            for node in function.nodes:
                for ir in node.irs:
                    self.step(ir, node, env, place, returns)
            if before == (sum(map(len, env.values())), sum(map(len, returns)), len(place)):
                break
        self.busy.discard(key)
        self.memo[key] = returns or [set()]
        return self.memo[key]

    def read(self, v, env, place):
        if isinstance(v, Constant):
            return {("number", v.value)} if isinstance(v.value, int) and not isinstance(v.value, bool) else {OTHER}
        if isinstance(v, StateVariable) and v.is_constant:
            return constant(v)
        if isinstance(v, SolidityVariable):
            return {("this",)} if v.name == "this" else {OTHER}
        at = self.where(v, place)
        if at:
            return {("state", at), ("raw", at)} | ({("live",)} if at in self.copies else set())
        return env.get(v, set())

    @staticmethod
    def where(v, place):
        """The name of the storage slot behind a variable, a struct field or a mapping entry."""
        return v.canonical_name if isinstance(v, StateVariable) else place.get(v)

    def write(self, target, labels, env, place):
        at = self.where(target, place)
        if at:
            if at in of_kind(labels, "sum"):
                self.stored.add(at)
            if ("copy",) in labels:
                self.copied.add(at)
            if "[]" in at and of_kind(labels, "priced"):
                self.given.add(at)
            if any(n >= LOCK for n in numbers(labels)) or at in of_kind(labels, "lock"):
                self.locked.add(at)
        else:
            known = env.setdefault(target, set())
            known.update(labels)
            if len(of_kind(known, "number")) > 8:  # A counter in a loop has no single value.
                known.add(OTHER)

    def step(self, ir, node, env, place, returns):
        def get(v):
            return self.read(v, env, place)

        if isinstance(ir, Binary):
            left, right, out = get(ir.variable_left), get(ir.variable_right), None
            if ir.type == BinaryType.ADDITION:
                out = mixed(left, right)
                for own, extra in ((left, right), (right, left)):
                    for s in of_kind(own, "raw"):
                        known = numbers(extra)
                        if known:
                            if min(known) >= 1:
                                out.add(("cushion", s))
                            if min(known) >= LOCK:  # The sum may pass through a helper such as SafeMath before it is stored.
                                out.add(("lock", s))
                        else:
                            self.added.setdefault(s, set()).update(extra)
                            out.add(("sum", s))
            elif ir.type in (BinaryType.DIVISION, BinaryType.MULTIPLICATION, BinaryType.POWER) and numbers(left) and numbers(right):
                a, b = max(numbers(left)), max(numbers(right))
                small = ir.type != BinaryType.POWER or (0 <= b <= 256 and abs(a) <= 256)
                out = {("number", a * b if ir.type == BinaryType.MULTIPLICATION else a ** b if ir.type == BinaryType.POWER else a // b)} if small and (b or ir.type != BinaryType.DIVISION) else {OTHER}
            else:
                out = mixed(left, right)
                if ir.type == BinaryType.DIVISION and ("live",) in right:
                    out.add(("priced", node.source_mapping.start))
            self.write(ir.lvalue, out, env, place)
        elif isinstance(ir, (Assignment, TypeConversion)):
            source = ir.rvalue if isinstance(ir, Assignment) else ir.variable
            at = self.where(source, place)
            # "Pool storage p = pools[id]" makes p another name for the same place.
            if at and getattr(ir.lvalue, "is_storage", False):
                place[ir.lvalue] = at
            self.write(ir.lvalue, get(source), env, place)
        elif isinstance(ir, (Index, Member)):
            base = self.where(ir.variable_left, place)
            if base:
                place[ir.lvalue] = base + ("[]" if isinstance(ir, Index) else f".{ir.variable_right}")
            else:
                self.write(ir.lvalue, mixed(get(ir.variable_left)), env, place)
        elif isinstance(ir, SolidityCall) and ir.function.name == "balance(address)" or isinstance(ir, HighLevelCall) and not isinstance(ir, LibraryCall) and str(ir.function_name) == "balanceOf":
            own = any(("this",) in get(a) for a in ir.arguments)
            self.write(ir.lvalue, {("live",), ("copy",)} if own else {OTHER}, env, place)
        elif isinstance(ir, HighLevelCall) and not isinstance(ir, LibraryCall) and str(ir.function_name) in ("totalSupply", "mint"):
            supply = f"{self.where(ir.destination, place) or ir.destination}.totalSupply()"
            if ir.function_name == "totalSupply":
                place[ir.lvalue] = supply
            for labels in map(get, ir.arguments):
                if of_kind(labels, "priced"):
                    self.added.setdefault(supply, set()).update(labels)
                    self.stored.add(supply)
                    self.given.add("another token")
                if any(n >= LOCK for n in numbers(labels)):
                    self.locked.add(supply)
        elif isinstance(ir, NewStructure):
            self.write(ir.lvalue, mixed(*map(get, ir.arguments)), env, place)
        elif isinstance(ir, (InternalCall, LibraryCall)) and isinstance(ir.function, Function) and ir.function.nodes:
            results = self.call(ir.function, [get(a) for a in ir.arguments], [self.where(a, place) if getattr(p, "is_storage", False) else None for a, p in zip(ir.arguments, ir.function.parameters)])
            if ir.function.pure:  # A shared maths helper is not where the mistake is: point at the line that uses it.
                results = [{("priced", node.source_mapping.start) if l[0] == "priced" else l for l in r} for r in results]
            if ir.lvalue:
                env.setdefault(ir.lvalue, set()).update(*results)
        elif isinstance(ir, Unpack):
            self.write(ir.lvalue, get(ir.tuple), env, place)
        elif isinstance(ir, Return):
            values = [set(get(v)) for v in ir.values if v is not None and not isinstance(v, list)]
            if len(values) > 1:
                values = [set().union(*values)]
            for v in values:
                if v not in returns:
                    returns.append(v)
        elif getattr(ir, "lvalue", None) is not None:
            self.write(ir.lvalue, {OTHER}, env, place)


def check(contract):
    functions = [f for f in contract.functions_entry_points if not (f.view or f.pure or f.is_constructor)]
    setup = [Entry(f) for f in contract.functions if f.is_constructor or f.is_constructor_variables]
    always = set().union(*(e.locked for e in setup)) if setup else set()
    entries = [Entry(f) for f in functions]
    copies = frozenset().union(*(e.copied for e in entries)) if entries else frozenset()
    entries = [Entry(f, copies) for f in functions] if copies else entries
    # A fee for the team is often minted by a helper that every function shares. If a deposit that uses the same place locks its first shares, the place is safe.
    safe = {(s, at) for e in entries for s in e.stored & e.locked for at in of_kind(e.added[s], "priced")}
    for e in entries:
        for s in e.stored:
            new = e.added[s]
            # In a swap people's own balances are added to, and there is no total beside them: no shares, so not this bug.
            if e.given - {s} and of_kind(new, "priced") and s in of_kind(new, "state") and s not in of_kind(new, "cushion") | e.locked | always:
                yield from sorted(at for at in of_kind(new, "priced") if (s, at) not in safe)[:1]


if __name__ == "__main__":
    contracts = [c for c in Slither(sys.argv[1]).contracts_derived if not c.is_interface and not c.is_library]
    print(json.dumps({"contracts": len(contracts), "found": sorted({at for c in contracts for at in check(c)})}))
