"""Follows money, permission, prices and signatures through whole functions with Slither's data. Reads code, never runs it.

Every public function is walked once with its modifiers and helpers opened up. What a value was made of is kept as a small tree, so a rule can ask
"was this rounded down?" or "does this check know the caller?". Names in the audited code play no role, except standard calls such as transferFrom and
the word for a time in the answer of a price feed. A hit is a lead and never a proof.

look(contract) gives (rule, severity, node) for every lead, and cleared(contract) gives (slither rule, file, position) where the code shows that Slither's alarm is wrong.
"""
import json
import re
import sys

from slither import Slither
from slither.core.cfg.node import NodeType
from slither.core.declarations import Contract, Enum, Function, FunctionContract, SolidityVariable
from slither.core.variables.state_variable import StateVariable
from slither.slithir.operations import (Assignment, Binary, BinaryType, Condition, HighLevelCall, Index, InternalCall, Length, LibraryCall, LowLevelCall, Member,
                                        NewStructure, Return, Send, SolidityCall, Transfer, TypeConversion, Unary, Unpack)
from slither.slithir.variables import Constant

STEPS = 20_000   # Beyond this the check stops with an error, and the report says "not checked".
DEEP = 24
LARGE = 160
SENDER, VALUE, THIS, NOW, CHAIN = ("sender",), ("value",), ("this",), ("now",), ("chain",)
PLAIN = {"msg.sender": SENDER, "msg.value": VALUE, "this": THIS, "block.timestamp": NOW, "now": NOW, "block.chainid": CHAIN, "chain.id": CHAIN}
MATHS = {BinaryType.ADDITION: "+", BinaryType.SUBTRACTION: "-", BinaryType.MULTIPLICATION: "*", BinaryType.DIVISION: "/", BinaryType.EQUAL: "==", BinaryType.NOT_EQUAL: "!=",
         BinaryType.LESS: "<", BinaryType.GREATER: ">", BinaryType.LESS_EQUAL: "<=", BinaryType.GREATER_EQUAL: ">=", BinaryType.ANDAND: "&&", BinaryType.OROR: "||", BinaryType.MODULO: "%"}
COMPARE = {"==", "!=", "<", ">", "<=", ">="}
TIME = re.compile(r"updated|time|stamp|published", re.I)
PAY = {"transfer", "safeTransfer"}
TAKE = {"transferFrom", "safeTransferFrom"}
ZERO = ("number", 0)


# A value is a tree. Leaves: sender, value, this, now, chain, ("number", n), ("param", place, name), ("live", token or None, id), ("answer", call name, id, part, says a time),
# ("state", place, keys, id), ("signer", hash tree). Inside: (operator, left, right), ("not", x), ("either", a, b), ("hash", ...), ("mix", ...).
def parts(t):
    """The tree itself and everything inside it."""
    todo = [t]
    while todo:
        x = todo.pop()
        if x and isinstance(x[0], str):
            yield x
        todo.extend(y for y in x if isinstance(y, tuple))


def kinds(t, kind):
    return [x for x in parts(t) if x[0] == kind]


def places(t):
    return {x[1] for x in kinds(t, "state")}


def top(t):
    """The possible values without the choices around them."""
    return [y for x in t[1:] for y in top(x)] if t and t[0] == "either" else [t]


def join(*xs):
    """Too large trees are kept as a flat list of their leaves, so nothing that went in is forgotten."""
    if sum(sum(1 for _ in parts(x)) for x in xs) > LARGE:
        leaves = {x for t in xs for x in parts(t) if x[0] in ("sender", "value", "this", "now", "chain", "param", "live", "answer", "signer")} | {("state", p, (), 0) for t in xs for p in places(t)}
        return (("mix", *sorted(leaves, key=repr)[:LARGE]),)
    return xs


def op(kind, a, b):
    j = join(a, b)
    return j[0] if len(j) == 1 else (kind, a, b)


def same(a, b):
    """The same value, read at any moment."""
    def bare(t):
        return tuple(bare(y) if isinstance(y, tuple) else y for y in (t[:3] if t and t[0] == "state" else t[:2] if t and t[0] == "live" else t))
    return bare(a) == bare(b)


class Event:
    def __init__(self, kind, node, **more):
        self.kind, self.node = kind, node
        self.__dict__.update(more)


class Walk:
    """One public function from its first line to its last, with everything it calls inside the contract."""

    def __init__(self, function):
        self.function, self.events, self.steps, self.ids, self.stack = function, [], 0, 0, []
        self.anchor, self.made = None, {}  # anchor: the line that called a shared helper, made: where a division happens
        env = {p: ("param", "arg", p.name) for p in function.parameters}
        self.open(function, env, {}, False)

    def fresh(self):
        self.ids += 1
        return self.ids

    def add(self, kind, node, **more):
        self.events.append(Event(kind, self.anchor or node, at=len(self.events), id=more.pop("id", None) or self.fresh(), **more))

    def open(self, function, env, place, loop):
        """Walks one function body. env: values of locals, place: storage pointers. Gives back what it returns."""
        if function in self.stack or len(self.stack) > DEEP:
            return [("answer", function.name, self.fresh(), i, False) for i, _ in enumerate(function.returns or [0])]
        self.stack.append(function)
        given = []
        calls = [ir for n in function.nodes for ir in n.irs if isinstance(ir, InternalCall) and ir.is_modifier_call and isinstance(ir.function, Function) and ir.function.nodes]

        def around(left):
            """Slither lists the modifiers at the end. They run around the function, each at its own underscore."""
            if not left:
                return self.body(function, env, place, loop, given)
            m, seen = left[0].function, []
            inner = {p: self.read(a, env, place) for p, a in zip(m.parameters, left[0].arguments) if not isinstance(a, list)}
            self.body(m, inner, {}, loop, [], lambda: seen.append(1) or (around(left[1:]) if len(seen) == 1 else None))
            if not seen:
                around(left[1:])
        around(calls)
        self.stack.pop()
        names = [env.get(r) for r in function.returns]
        if not given:
            return [n or ZERO for n in names]
        out = given[0]
        for g in given[1:]:
            out = [a if a == b else op("either", a, b) for a, b in zip(out, g)]
        return out

    def body(self, function, env, place, loop, given, inner=None):
        ends = [n for n in function.nodes if not n.sons and n.type != NodeType.THROW and not any(isinstance(i, SolidityCall) and i.function.name.startswith("revert") for i in n.irs)]
        always = set.intersection(*(set(n.dominators) | {n} for n in ends)) if ends else set()
        rounds = {n for n in function.nodes if any(n in d.dominators and d is not n and n in d.sons or (n in d.sons and n in d.dominators) for d in function.nodes)}
        for node in function.nodes:
            inside = loop or any(r in node.dominators or r is node for r in rounds)
            if inner and node.type == NodeType.PLACEHOLDER:
                inner()
            for ir in node.irs:
                self.steps += 1
                if self.steps > STEPS:
                    raise RuntimeError("too much code to follow")
                self.step(ir, node, env, place, inside, node in always, given)

    def where(self, v, place):
        if isinstance(v, StateVariable):
            return (v.canonical_name, ())
        return place.get(v)

    def read(self, v, env, place):
        if isinstance(v, Constant):
            return ("number", int(v.value)) if isinstance(v.value, (int, bool)) else ("text", str(v.value))
        if isinstance(v, StateVariable) and v.is_constant and v.expression is not None:
            try:
                return ("number", int(str(v.expression), 0))
            except ValueError:
                return ("fixed", v.canonical_name)
        if isinstance(v, SolidityVariable):
            return PLAIN.get(v.name, ("other", v.name))
        at = self.where(v, place)
        if at:
            return ("state", at[0], at[1], self.fresh())
        return env.get(v, ZERO if getattr(v, "name", "").startswith("TMP") is False else ("other", str(v)))

    def write(self, target, value, node, env, place, always, loop, plain=True):
        at = self.where(target, place)
        if at:
            self.add("write", node, place=at[0], keys=at[1], value=value, always=always, loop=loop, type=getattr(target, "type", None))
            return
        old = env.get(target)
        env[target] = value if always or old is None or old == value or not plain else op("either", old, value)

    def step(self, ir, node, env, place, loop, always, given):
        def get(v):
            return self.read(v, env, place)

        def put(v, value):
            self.write(v, value, node, env, place, always, loop)

        if isinstance(ir, Binary):
            value = op(MATHS.get(ir.type, "mixed"), get(ir.variable_left), get(ir.variable_right))
            if value[0] in ("/", "%"):
                self.made.setdefault(value, self.anchor or node)
            put(ir.lvalue, value)
        elif isinstance(ir, Unary):
            put(ir.lvalue, ("not", get(ir.rvalue)))
        elif isinstance(ir, (Assignment, TypeConversion)):
            source = ir.rvalue if isinstance(ir, Assignment) else ir.variable
            if isinstance(source, Function):
                return put(ir.lvalue, ("code", source.canonical_name))
            at = self.where(source, place)
            if at and getattr(ir.lvalue, "is_storage", False):
                place[ir.lvalue] = at
                return
            put(ir.lvalue, get(source))
        elif isinstance(ir, Length):
            at = self.where(ir.value, place)
            if at:
                place[ir.lvalue] = (at[0] + ".length", at[1])
            else:
                env[ir.lvalue] = ("mix", get(ir.value))
        elif isinstance(ir, Index):
            at = self.where(ir.variable_left, place)
            if at:
                place[ir.lvalue] = (at[0] + "[]", at[1] + (get(ir.variable_right),))
            else:
                env[ir.lvalue] = op("mix", get(ir.variable_left), get(ir.variable_right))
        elif isinstance(ir, Member):
            at = self.where(ir.variable_left, place)
            if at:
                place[ir.lvalue] = (f"{at[0]}.{ir.variable_right}", at[1])
            elif isinstance(ir.variable_left, (Contract, Enum)):
                env[ir.lvalue] = ("code", f"{ir.variable_left.name}.{ir.variable_right}")
            else:
                env[ir.lvalue] = ("mix", get(ir.variable_left), ("text", str(ir.variable_right)))
        elif isinstance(ir, NewStructure):
            put(ir.lvalue, ("mix", *join(*map(get, ir.arguments))))
        elif isinstance(ir, SolidityCall):
            name, args = ir.function.name, [get(a) if not isinstance(a, list) else ("mix", *map(get, a)) for a in ir.arguments]
            if name.startswith(("require", "assert")):
                self.add("check", node, value=args[0], always=always, loop=loop)
            elif name == "balance(address)":
                put(ir.lvalue, ("live", None if args[0] == THIS else args[0], self.fresh()))
            elif name.startswith("blockhash"):
                put(ir.lvalue, ("other", "blockhash"))
            elif name.startswith("ecrecover"):
                signer = ("signer", args[0], self.fresh())
                self.add("signer", node, value=signer, always=always)
                put(ir.lvalue, signer)
            elif ir.lvalue is not None:
                put(ir.lvalue, ("hash" if name.startswith(("keccak", "sha256")) else "mix", *join(*args)))
        elif isinstance(ir, InternalCall) and ir.is_modifier_call:
            return
        elif isinstance(ir, (InternalCall, LibraryCall)) and isinstance(ir.function, Function) and ir.function.nodes:
            f = ir.function
            inner, near = {}, {}
            for p, a in zip(f.parameters, ir.arguments):
                at = self.where(a, place) if not isinstance(a, list) else None
                if at and getattr(p, "is_storage", False):
                    near[p] = at
                else:
                    inner[p] = get(a) if not isinstance(a, list) else ("mix", *map(get, a))
            if f.name in ("recover", "tryRecover") and f.parameters:
                # OpenZeppelin's helper refuses the zero address by itself.
                out = [("signer", inner.get(f.parameters[0], ("other", "hash")), self.fresh())]
                self.add("signer", node, value=out[0], always=always, clean=True)
            else:
                here, before = len(self.events), self.anchor
                if f.pure or not isinstance(f, FunctionContract) or f.contract_declarer.is_library:  # A shared helper is not where the mistake is.
                    self.anchor = before or node
                out = self.open(f, inner, near, loop)
                self.anchor = before
                for e in self.events[here:]:  # What a helper does happens only when the caller gets there.
                    if hasattr(e, "always"):
                        e.always = e.always and always
            if ir.lvalue is not None:
                env[ir.lvalue] = out[0] if len(out) == 1 else ("several", *out)
        elif isinstance(ir, Unpack):
            whole = get(ir.tuple)
            if whole[0] == "several" and ir.index + 1 < len(whole):
                return put(ir.lvalue, whole[ir.index + 1])
            if whole[0] == "answer":
                says = whole[4]
                timed = bool(says and ir.index < len(says) and says[ir.index])
                return put(ir.lvalue, ("answer", whole[1], whole[2], ir.index, timed))
            put(ir.lvalue, ("mix", whole))
        elif isinstance(ir, (LowLevelCall, HighLevelCall, Transfer, Send)):
            name = "send" if isinstance(ir, Send) else "transfer()" if isinstance(ir, Transfer) else str(ir.function_name)
            to, args = get(ir.destination), [get(a) for a in getattr(ir, "arguments", []) if not isinstance(a, list)]
            library = isinstance(ir, LibraryCall)
            if library and args:  # token.safeTransfer(...) is a library call whose first argument is the token.
                to, args = args[0], args[1:]
            pays = getattr(ir, "call_value", None)
            money = get(pays) if pays is not None else None
            number = self.fresh()
            says = tuple(bool(TIME.search(r.name or "")) for r in ir.function.returns) if isinstance(ir, HighLevelCall) and isinstance(ir.function, Function) else ()
            if name == "latestRoundData":
                says = (False, False, False, True, False)
            self.add("call", node, name=name, to=to, args=args, money=money, id=number, low=isinstance(ir, LowLevelCall), says=says, loop=loop, always=always, ir=ir,
                     looks=isinstance(ir, HighLevelCall) and isinstance(ir.function, Function) and (ir.function.view or ir.function.pure) or name == "staticcall",
                     hard=isinstance(ir, Transfer))
            if getattr(ir, "lvalue", None) is not None:
                if name == "balanceOf" and args:
                    env[ir.lvalue] = ("live", ("of", to) if args[0] == THIS else ("of", to, args[0]), number)
                else:
                    env[ir.lvalue] = ("answer", name, number, 0, says)
        elif isinstance(ir, Condition):
            self.add("check", node, value=get(ir.value), always=always, loop=loop, branch=True)
        elif isinstance(ir, Return):
            values = [get(v) if not isinstance(v, list) else ("mix", *map(get, v)) for v in ir.values if v is not None]
            if len(values) == 1 and values[0][0] == "several":
                values = list(values[0][1:])
            if values:
                given.append(values)
        elif getattr(ir, "lvalue", None) is not None and self.where(ir.lvalue, place) is None:
            read = [get(v) for v in ir.read if not isinstance(v, (list, Function, Contract))] if hasattr(ir, "read") else []
            env[ir.lvalue] = ("mix", *join(*read)) if read else ("other", str(ir.lvalue))

    def all(self, *kinds):
        return [e for e in self.events if e.kind in kinds]


# ---------------------------------------------------------------- questions about one walk
def terms(t):
    """a && b && c as a list. Only what must hold in every case."""
    return terms(t[1]) + terms(t[2]) if t[0] == "&&" else [t]


def checks(w):
    return [t for e in w.all("check") for t in terms(e.value)]


def is_caller(t):
    return t == SENDER or t == ("other", "tx.origin")


def names_caller(w):
    """Checks that let only certain people through: the caller is compared with a stored or fixed address, or looked up in a list of yes and no."""
    out = []
    for t in checks(w):
        for x in parts(t):
            if x[0] in ("==", "!=") and any(is_caller(y) for y in x[1:]) and any(y[0] in ("state", "fixed", "answer", "number") and y != ZERO for y in x[1:]):
                out.append(x)
            if x[0] in ("hasRole", "answer") and x[1] in ("hasRole", "canCall", "isOwner"):
                out.append(x)
        for x in ([t] + ([t[1]] if t[0] == "not" else [])):
            if x[0] == "state" and any(is_caller(k) for k in x[2]):
                out.append(x)
    return out


def owned(w):
    """Only one stored address may call this."""
    return any(x[0] in ("==", "!=") for x in names_caller(w))


def outside(w):
    """Calls that give somebody else control."""
    return [e for e in w.all("call") if not e.looks and e.name not in ("balanceOf",)]


def paid(w):
    """Money that leaves: (to whom, how much, event, token or None)."""
    out = []
    for e in w.all("call"):
        if e.money is not None and e.money != ZERO:
            out.append((e.to, e.money, e, None))
        elif e.name in PAY and len(e.args) >= 2:
            out.append((e.args[0], e.args[1], e, e.to))
        elif e.name in ("mint", "_mint") and len(e.args) >= 2:
            out.append((e.args[0], e.args[1], e, e.to))
        elif e.name in TAKE and len(e.args) >= 3 and e.args[0] == THIS:
            out.append((e.args[1], e.args[2], e, e.to))
    return out


def taken(w):
    """Tokens that come in: (from whom, how much, event, token)."""
    return [(e.args[0], e.args[2], e, e.to) for e in w.all("call") if e.name in TAKE and len(e.args) >= 3 and e.args[1] == THIS]


def change(e):
    """What a write adds to its own place, or takes away: ("+", x), ("-", x) or None."""
    v = e.value
    if v[0] in ("+", "-"):
        if v[1][0] == "state" and v[1][1] == e.place and same(("mix", *v[1][2]), ("mix", *e.keys)):
            return v[0], v[2]
        if v[0] == "+" and v[2][0] == "state" and v[2][1] == e.place and same(("mix", *v[2][2]), ("mix", *e.keys)):
            return "+", v[1]
    return None


def floor(t):
    """Values that are a product divided by something, rounded down, without the usual way of rounding up."""
    return [x for x in top(t) if x[0] == "/" and x[1][0] == "*"]


def locks(w, before=None):
    """Stored switches that this function first checks and then sets: { place: position of the write }."""
    asked, out = {}, {}
    for e in w.events:
        if before is not None and e.at >= before:
            break
        if e.kind == "check" and e.always:
            for t in terms(e.value):
                for x in kinds(t, "state"):
                    if not x[2]:
                        asked.setdefault(x[1], e.at)
        if e.kind == "write" and not e.keys and e.place in asked:
            out.setdefault(e.place, e.at)
    return out


def asks(w, place):
    return any(place in places(t) for e in w.all("check") if e.always for t in terms(e.value))


# ---------------------------------------------------------------- the rules
def rounds_for_caller(w, c):
    """The caller owes a share of something, and the share is rounded down while the caller gets the full amount."""
    got = [(m, e) for to, m, e, _ in paid(w)] + [(x[1], e) for e in w.all("write") if e.keys and SENDER in e.keys for x in [change(e)] if x and x[0] == "+"]
    owes = [(x[1], e) for e in w.all("write") if e.keys and SENDER in e.keys for x in [change(e)] if x and x[0] == "-"] + [(m, e) for who, m, e, _ in taken(w) if who == SENDER]
    for t, e in [(t, e) for e in w.all("check") for t in terms(e.value)]:
        if t[0] in (">=", "==") and t[1] == VALUE:
            owes.append((t[2], e))
        elif t[0] in ("<=", "==") and t[2] == VALUE:
            owes.append((t[1], e))
    for debt, e in owes:
        for q in floor(debt) + [y for x in top(debt) if x[0] == "*" for y in x[1:] if y[0] == "/"]:
            early = q not in floor(debt)
            if not (places(q[2]) or kinds(q[2], "live") or q[2][0] in ("number", "fixed")):
                continue
            for amount, g in got:
                if g is not e and amount[0] == "param" and any(x == amount for x in parts(q[1])):
                    # A price in whole units per unit is exact when the divisor is only a fee share, so a fee is left alone.
                    if not early and q[2][0] == "number" and q[2][1] <= 10_000:
                        continue
                    yield "rounds-for-caller", "medium", w.made.get(q, e.node)
                    return


def marker_not_checked(w, c):
    """Something is marked as done, but the function never looks at the mark, so it can be done again."""
    if owned(w):
        return
    counted = {p for x in c.walks for t in checks(x) for p in places(t)}
    for e in w.all("write"):
        if e.value == ("number", 1) and e.keys and str(e.type) == "bool" and any(k == SENDER or kinds(k, "param") for k in e.keys):
            if e.place in {p for t in checks(w) for p in places(t)} or any(e.place in places(o.value) for o in w.all("write")):
                continue
            again = [o for o in w.all("write") if o is not e and (change(o) or ("",))[0] == "+" and o.place in counted]
            if again or [1 for to, *_ in paid(w)]:
                yield "marker-not-checked", "high", e.node


def old_price(w, c):
    """A price feed says how old its price is, and nobody looks."""
    for e in w.all("call"):
        if not e.says or not any(e.says) or all(e.says):
            continue
        used = any(x[2] == e.id and not x[4] for o in w.events for t in [getattr(o, "value", None), getattr(o, "money", None), *getattr(o, "args", [])] if t for x in kinds(t, "answer")) or w.function.view
        fresh = any(any(x[2] == e.id and x[4] is True for x in kinds(t, "answer")) and kinds(t, "now") for t in checks(w))
        if used and not fresh:
            yield "old-price", "medium", e.node


def counts_deposits(w, c):
    """New money is shared out among a total, but the money that makes up this total is counted as new money too."""
    for e in w.all("write"):
        got = change(e)
        if not got or got[0] != "+" or e.keys:
            continue
        for q in floor(got[1]):
            for live in kinds(q[1], "live"):
                if live[1] is not None and len(live[1]) != 2:
                    continue
                for total in kinds(q[2], "state"):
                    if total[2] or total[1] in places(q[1]):
                        continue
                    for o in c.walks:
                        for a in o.all("write"):
                            x = change(a) if a.place == total[1] else None
                            if x and x[0] == "+" and (live[1] is None and x[1] == VALUE or live[1] is not None and any(same(m, x[1]) and same(("of", token), live[1]) for who, m, _, token in taken(o))):
                                first = next((n for n in e.node.function.nodes for i in n.irs if isinstance(i, (HighLevelCall, SolidityCall)) and ("balanceOf" == str(getattr(i, "function_name", "")) or getattr(getattr(i, "function", None), "name", "") == "balance(address)")), e.node)
                                yield "counts-deposits", "high", first
                                return


def loan_as_deposit(w, c):
    """A loan is checked by the contract's balance, while a deposit during the loan raises that balance too and is credited to the borrower."""
    for e in w.all("check"):
        for t in terms(e.value):
            if t[0] not in COMPARE:
                continue
            lives = kinds(t, "live")
            for call in outside(w):
                if call.at > e.at or not (call.to == SENDER or kinds(call.to, "param")):
                    continue
                before = [x for x in lives if x[2] < call.id]
                after = [x for x in lives if x[2] > call.id and any(same(x, y) for y in before)]
                if not before or not after:
                    continue
                shut = {p for p, at in locks(w, call.at).items()}
                for o in c.walks:
                    if o is w or owned(o) or any(asks(o, p) for p in shut):
                        continue
                    for a in o.all("write"):
                        x = change(a) if a.keys and SENDER in a.keys else None
                        token = after[0][1]
                        if x and x[0] == "+" and (token is None and x[1] == VALUE or token is not None and any(same(m, x[1]) and same(("of", k), token) for _, m, _, k in taken(o))):
                            yield "loan-as-deposit", "high", e.node
                            return


def one_blocks_all(w, c):
    """Everybody is paid in one go, or the last person has to be paid first. One receiver who refuses stops the others."""
    for to, _, e, token in paid(w):
        if token is not None or to == SENDER or not places(to):
            continue
        hard = e.hard or any(x[2] == e.id for t in checks(w) for x in kinds(t, "answer"))
        if not hard:
            continue
        if e.loop:
            yield "one-blocks-all", "medium", e.node
        elif to[0] == "state" and any(o.place == to[1] and o.value == SENDER for o in w.all("write")) and not owned(w):
            yield "one-blocks-all", "medium", e.node


def endless_list(w, c):
    """A loop runs over a list that anybody can make longer, until the function no longer fits into a block."""
    if w.function.view:
        return
    for e in w.all("check"):
        if not getattr(e, "branch", False) or not e.loop or e.value[0] not in COMPARE:
            continue
        for x in kinds(e.value, "state"):
            if not x[1].endswith(".length") or any(is_caller(k) for k in x[2]):
                continue
            for o in c.walks:
                grows = [a for a in o.all("write") if a.place == x[1] and (change(a) or ("",))[0] == "+"]
                if grows and not names_caller(o) and not any(x[1] in places(t) and t[0] in COMPARE for t in checks(o)):
                    yield "endless-list", "medium", e.node
                    return


def empty_signer(w, c):
    """A broken signature gives the address zero, and an empty place in storage holds the address zero too."""
    for s in w.all("signer"):
        if getattr(s, "clean", False):
            continue
        number, bad, good = s.value[2], None, False
        for e in w.events:
            for t in ([x for y in terms(e.value) for x in parts(y)] if e.kind == "check" else []):
                if t[0] in COMPARE and any(x[0] == "signer" and x[2] == number for x in top(t[1]) + top(t[2])):
                    other = t[2] if any(x[0] == "signer" and x[2] == number for x in top(t[1])) else t[1]
                    if other == ZERO:
                        good = True
                    elif other[0] == "state" and other[2]:
                        bad = other
                    elif other[0] == "param":
                        bad = other
                if bad and t[0] in COMPARE and ZERO in t[1:] and any(same(x, bad) for x in t[1:]):
                    good = True
        if bad and not good:
            yield "empty-signer", "high", s.node


def signature_again(w, c):
    """A signature lets anybody act, and nothing makes it work only once, or only here."""
    if owned(w):
        return
    for s in w.all("signer"):
        used = any(x[2] == s.value[2] for t in checks(w) for x in kinds(t, "signer")) or any(kinds(("mix", *e.keys), "signer") for e in w.all("write"))
        acts = [e for e in w.all("write")] or paid(w)
        if not used or not acts:
            continue
        inside, wrote = places(s.value[1]), {e.place for e in w.all("write")}
        asked = {x[1] for t in checks(w) for x in kinds(t, "state")}
        once = inside & wrote or any(p in wrote for p in asked if any(e.place == p and (e.value == ("number", 1) or change(e) or kinds(e.value, "param")) for e in w.all("write")) and p not in {e.place for e in w.all("write") if e.keys and SENDER in e.keys and (change(e) or ("",))[0] == "+"})
        # Setting a value to what was signed gives the same result however often it is done. Money and sums do not.
        grows = paid(w) or [e for e in w.all("write") if change(e)]
        if not once and grows:
            yield "signature-again", "high", s.node
            continue
        # A stored number of 32 bytes is the usual fingerprint of contract and chain together. An answer from outside may hold it too.
        both = any(c.kind_of(p) == "bytes32" and "[]" not in p for p in inside) or kinds(s.value[1], "fixed")
        here = both or kinds(s.value[1], "this") or any(c.kind_of(p) == "address" and "[]" not in p for p in inside)
        chain = both or CHAIN in parts(s.value[1]) or kinds(s.value[1], "answer")
        if not here or not chain:
            yield "signature-elsewhere", "medium", s.node


def open_power(w, c):
    """Anybody can change what the contract relies on: who is in charge, or which code it runs."""
    if names_caller(w) or w.all("signer"):
        return
    asked = {p for t in checks(w) for p in places(t)}
    wrote = {e.place for e in w.all("write")}
    for e in w.all("write"):
        # Setting it once, behind a mark that this function itself changes, is a setup and not a hole.
        if asked & wrote:
            continue
        if e.keys and not (e.value[0] == "number" and e.value[1] and any(k[0] == "param" for k in e.keys)):
            continue
        if (change(e) or not e.keys and not (kinds(e.value, "param") or kinds(e.value, "sender"))):
            continue
        if e.place in c.powers - {None}:
            yield ("open-power" if not e.keys else "open-list"), "high", e.node


def guarded(w):
    """The function asks in some way who is calling: a check, a signature, or a question to another contract about the caller."""
    asked = {x[2] for t in checks(w) for x in kinds(t, "answer")}
    return bool(names_caller(w) or w.all("signer") or any(SENDER in parts(t) and ZERO not in t for t in checks(w)) or any(e.id in asked and SENDER in e.args for e in w.all("call")))


def chosen(t):
    """The caller made this up: an input, a field of it, or bytes that begin with it. A call built around a fixed function is not."""
    return t[0] == "param" or t[0] == "mix" and len(t) > 1 and chosen(t[1]) or t[0] == "either" and any(map(chosen, t[1:]))


def chosen_target(w, c):
    """The caller picks the contract and the function that this contract calls, so its rights and its tokens can be used by anybody."""
    if guarded(w):
        return
    for e in w.all("call"):
        if not (e.low and e.name == "call" and chosen(e.to) and e.args and chosen(e.args[0])):
            continue
        named = set(kinds(e.to, "param"))

        def listed(t):
            """Looked up in storage by the target, or compared with something the contract knows. "Not zero" and "not myself" say nothing about it."""
            if t[0] == "state":
                return any(named & set(parts(k)) for k in t[2])
            return t[0] in COMPARE and any(named & set(parts(a)) and any(x[0] in ("state", "fixed", "answer") for x in parts(b)) for a, b in (t[1:], t[:0:-1]))
        if not any(listed(x) for t in checks(w) for x in parts(t)):
            yield "untrusted-call-target", "medium", e.node


def open_settings(w, c):
    """Anybody can change a number or a switch that decides about the money of others, or send away all tokens of the contract."""
    if guarded(w) or taken(w) or any(VALUE in parts(t) for t in checks(w)):
        return
    writes = w.all("write")
    if any(SENDER in parts(("mix", e.value, *e.keys)) for e in writes) or {p for t in checks(w) for p in places(t)} & {e.place for e in writes}:
        return  # What belongs to the caller, or what this function itself closes.
    for e in writes:
        switch = e.value[0] == "number" and str(e.type) == "bool" and not checks(w)
        if e.place in c.powers or change(e) or not (kinds(e.value, "param") or switch):
            continue
        for o in c.walks:
            money = [m for _, m, *_ in paid(o)] + [m for _, m, *_ in taken(o)]
            if o is not w and money and (any(e.place in places(m) for m in money) or str(e.type) == "bool" and asks(o, e.place)):
                yield "missing-access-control", "medium", e.node
                break
    if outside(w)[1:]:
        return  # Something came back from another contract first, and the rest is given back.
    for to, much, e, token in paid(w):
        if token is not None and (to == SENDER or to[0] == "param") and much[0] == "live" and much[1] and len(much[1]) == 2 and same(much[1][1], token):
            yield "missing-access-control", "medium", e.node


QUOTES = {"get_dy", "get_p", "slot0", "getAmountOut", "getAmountsOut"}


def moment_price(w, c):
    """The same mistake as thin-price in other clothes: the pool is asked for its price, or its ether is divided by what it says about itself."""
    calls = {e.id: e for e in w.all("call")}
    money = [(m, e) for _, m, e, _ in paid(w)] + [(x[1], e) for e in w.all("write") for x in [change(e)] if x and x[0] == "+"]
    for t in checks(w):  # A debt that is compared with a worth.
        if t[0] in COMPARE and places(t):
            money += [(side, None) for side in t[1:]]

    def second(number):
        """The price is compared with another source, or with a limit the caller gave."""
        for t in checks(w):
            for a, b in ((t[1:], t[:0:-1]) if t[0] in COMPARE else ()):
                if any(x[2] == number for x in kinds(a, "answer")) and (any(x[2] != number for x in kinds(b, "answer")) or b[0] == "param" and not any(b in parts(m) for m, e in money if e)):
                    return True
        return False
    for amount, _ in money:
        for x in kinds(amount, "answer"):
            e = calls.get(x[2])
            if e and x[1] in QUOTES and x[3] == 0 and not second(x[2]) and not any(same(o.to, e.to) for o in outside(w)):
                yield "thin-price", "medium", e.node
                return
        for q in kinds(amount, "/"):
            for a, b in (q[1:], q[:0:-1]):
                for live in kinds(a, "live"):
                    whose = live[1]
                    if whose is None or whose[0] == "of":
                        continue
                    for x in kinds(b, "answer"):
                        e = calls.get(x[2])
                        if e and any(same(y, whose) for y in [e.to, *e.args]):
                            yield "thin-price", "medium", w.made.get(q, e.node)
                            return


def thin_price(w, c):
    """The price is worked out from what a trading pool holds this very moment, and anybody can change that with one large trade."""
    def pool(t):
        return [x for x in parts(t) if x[0] == "live" and x[1] is not None and (len(x[1]) == 3 or x[1][0] != "of") or x[0] == "answer" and x[1] in ("getReserves", "slot0")]
    for e in w.events:
        for t in [getattr(e, "value", None), getattr(e, "money", None), *getattr(e, "args", [])]:
            for q in (parts(t) if t else []):
                if q[0] == "/" and pool(q[1]) and pool(q[2]):
                    yield "thin-price", "high", w.made.get(q, e.node)
                    return


def rewards_new_money(w, c):
    """The deposit is added first and the reward for the past is worked out afterwards, so new money earns for a time when it was not there."""
    for a in w.all("write"):
        x = change(a) if a.keys else None
        if not x or x[0] != "+":
            continue
        for b in w.all("write"):
            y = change(b) if b.at > a.at and b.place != a.place and b.keys else None
            if not y or y[0] != "+":
                continue
            for q in kinds(y[1], "*"):
                now = [s for s in kinds(q, "state") if s[1] == a.place and s[3] > a.id and same(("mix", *s[2]), ("mix", *a.keys))]
                since = [d for d in kinds(q, "-") if d[1][0] == "state" and d[2][0] == "state" and d[2][2] and not d[1][2]]
                if now and since:
                    yield "rewards-new-money", "high", a.node
                    return


def forgotten_marker(w, c):
    """One function pays a sum and marks it as paid. Another pays the same sum and never looks at the mark."""
    for to, much, e, _ in paid(w):
        for v in top(much):
            if v[0] != "state" or not v[2]:
                continue
            for o in c.walks:
                if o is w or not any(y[0] == "state" and y[1] == v[1] for _, m, *_ in paid(o) for y in top(m)) or any(a.place == v[1] for a in o.all("write")):
                    continue
                for a in o.all("write"):
                    if a.value == ("number", 1) and str(a.type) == "bool" and a.keys and asks(o, a.place) and a.place not in {p for t in checks(w) for p in places(t)}:
                        yield "forgotten-marker", "high", e.node
                        return


def loose_marker(w, c):
    """A proof or a signature may be used once, but the number that is marked as used is not part of what was proven, so a new number opens it again."""
    if owned(w) or not (paid(w) or [e for e in w.all("write") if (change(e) or ("",))[0] == "+"]):
        return
    proven = [s.value[1] for s in w.all("signer")] + [x for t in checks(w) for y in parts(t) if y[0] == "==" and any(z[0] in ("state", "fixed") for z in y[1:]) for x in y[1:] if kinds(x, "hash")]
    if not proven:
        return
    for e in w.all("write"):
        if e.value == ("number", 1) and str(e.type) == "bool" and e.keys and asks(w, e.place):
            named = {x for k in e.keys for x in parts(k) if x[0] in ("param", "sender")}
            if named and not any(named & set(parts(p)) or kinds(("mix", *e.keys), "hash") for p in proven):
                yield "loose-marker", "high", e.node


def guessable(w, c):
    """Chance is made from values of the block, which everybody can read in the same moment and a block maker can choose."""
    if not paid(w) and not w.all("write"):
        return
    for e in w.events:
        for t in [getattr(e, "value", None), getattr(e, "to", None), getattr(e, "money", None), *getattr(e, "args", []), *getattr(e, "keys", ())]:
            for q in (kinds(t, "%") if t else []):
                if any(kinds(h, "now") or any(o[1] in ("block.prevrandao", "block.difficulty", "blockhash", "block.number") for o in kinds(h, "other")) for h in kinds(q[1], "hash")) or any(o[1] in ("block.prevrandao", "block.difficulty", "blockhash") for o in kinds(q[1], "other")):
                    yield "guessable-chance", "medium", w.made.get(q, e.node)
                    return


def trusts_amount(w, c):
    """Any token may be paid in, and the contract writes down the amount that was asked for, not the amount that arrived."""
    for who, m, e, token in taken(w):
        any_token = token[0] == "param" or token[0] == "state" and token[2]
        if any_token and not names_caller(w) and not kinds(("mix", *[x.value for x in w.all("write")]), "live"):
            if any((x := change(a)) and x[0] == "+" and same(x[1], m) for a in w.all("write")):
                yield "trusts-amount", "low", e.node


RULES = [rounds_for_caller, marker_not_checked, old_price, counts_deposits, loan_as_deposit, one_blocks_all, endless_list, empty_signer, signature_again, open_power, chosen_target, open_settings, thin_price, moment_price, rewards_new_money, forgotten_marker, loose_marker, guessable, trusts_amount]


# ---------------------------------------------------------------- foreign code on own storage
def slots(contract):
    """Where each value lies, counted here: Slither keeps its table by name, so two contracts of one name in different files would share it."""
    out, slot, used = {}, contract.custom_storage_layout or 0 if hasattr(contract, "custom_storage_layout") else 0, 0
    for v in contract.storage_variables_ordered:
        size, own = v.type.storage_size
        if used and (own or used + size > 32):
            slot, used = slot + 1, 0
        out[(slot, used)] = v
        if own:
            slot += -(-size // 32)
        else:
            used += size
    return out


def bare_name(v):
    return v.name.strip("_").lower()


def target_of(w, e):
    """The function that a delegatecall runs, when the code names it."""
    for t in e.args:
        for x in parts(t):
            if x[0] == "code" and "." in x[1]:
                return x[1].split("(")[0]
            if x[0] == "text" and re.fullmatch(r"\w+\([\w,\[\]]*\)", x[1]):
                return x[1].split("(")[0]
    return None


def foreign_code(w, c):
    """(event, names a target, true when both sides agree about the storage)"""
    unit = c.contract.compilation_unit
    for e in w.all("call"):
        if e.name != "delegatecall":
            continue
        name = target_of(w, e)
        found = [(o, f) for o in unit.contracts if name for f in o.functions if o is not c.contract and not o.is_interface and f.name == name.split(".")[-1] and ("." not in name or o.name == name.split(".")[0])]
        if len(found) != 1:
            yield e, None
            continue
        other, f = found[0]
        mine, theirs, fine = slots(c.contract), slots(other), True
        for at, v in theirs.items():
            if v in f.all_state_variables_written() + f.all_state_variables_read():
                own = mine.get(at)
                if own is None or str(own.type) != str(v.type) or bare_name(own) != bare_name(v):
                    fine = False
        yield e, fine


def versions_differ(contracts):
    """Two versions of one upgradeable contract in the same project: the newer one must begin with the storage of the older one."""
    named = {}
    for k in contracts:
        if (m := re.fullmatch(r"(.*?)_?[vV]?(\d+)", k.name)) and m[1]:
            named.setdefault(m[1], []).append((int(m[2]), k))
        else:
            named.setdefault(k.name, []).append((1, k))
    for group in named.values():
        group.sort(key=lambda x: x[0])
        for (m, a), (n, b) in zip(group, group[1:]):
            if a in b.inheritance or a is b:
                continue
            old, new = slots(a), slots(b)
            # The same name in two files is a version only when most of the values are the same. Two different vaults may both be called Vault.
            names = {bare_name(v) for v in old.values()}
            if m == n and 2 * len(names & {bare_name(v) for v in new.values()}) <= len(names):
                continue
            for at, v in old.items():
                own = new.get(at)
                if own is None or str(own.type) != str(v.type) or bare_name(own) != bare_name(v) and any(bare_name(x) == bare_name(v) for x in new.values()):
                    if own is not None:
                        yield b, own
                    break


# ---------------------------------------------------------------- one contract
class Look:
    def __init__(self, contract):
        self.contract = contract
        self.walks = [Walk(f) for f in contract.functions_entry_points if not f.is_constructor]
        self.types = {v.canonical_name: str(v.type) for v in contract.state_variables}
        fixed = {v for v in contract.state_variables if v.is_constant or v.is_immutable}
        self.fixed, writers = {v.canonical_name for v in fixed}, {}
        for f in contract.functions:
            if not (f.is_constructor or f.is_constructor_variables):
                for v in f.state_variables_written:
                    writers.setdefault(v, set()).add(f)
        self.settled = {v.canonical_name for v in contract.state_variables if v in fixed or v not in writers}
        # What decides who may act, and which code runs: places compared with the caller, lists the caller is looked up in, targets of delegatecall.
        self.powers = set()
        for w in self.walks:
            for x in names_caller(w):
                self.powers |= {x[1]} if x[0] == "state" else {y[1] for y in x[1:] if isinstance(y, tuple) and y and y[0] == "state"}
            for e in w.all("call"):
                if e.name == "delegatecall" and e.to[0] == "state":
                    self.powers.add(e.to[1])

    def kind_of(self, place):
        return self.types.get(place, "")

    def leads(self):
        out = {}
        for w in self.walks:
            if w.function.view and any(not x.function.view for x in self.walks):
                continue
            for rule in RULES:
                for name, severity, node in rule(w, self):
                    out.setdefault((name, node.source_mapping.start), (name, severity, node))
            for e, fine in foreign_code(w, self):
                if fine is False:
                    out.setdefault(("storage-mixed-up", e.node.source_mapping.start), ("storage-mixed-up", "high", e.node))
        return list(out.values())

    def cleared(self, w):
        """Alarms of Slither about one walk that the code itself answers."""
        for e, fine in foreign_code(w, self):
            # Code we can name, at an address nobody can change. Whether it fits the storage is a question of its own.
            if e.to[0] == "state" and e.to[1] in self.settled and (fine is not None or e.to[1] in self.fixed):
                yield "controlled-delegatecall", e.node
        for call in outside(w):
            if not call.always:
                continue
            after = [e for e in w.all("write") if e.at > call.at]
            shut = locks(w, call.at)
            early = {e.place: e.value for e in w.all("write") if e.at < call.at and e.value[0] == "number"}
            # A real lock: checked, set to one fixed value before the call and to another one after it.
            switches = {p for p in shut if p in early and any(e.place == p and e.value[0] == "number" and e.value != early[p] for e in after)}

            def harmless(e):
                """The switch itself, a sum that only grows and is read again after the call, or a place that every open function reaches only through the lock."""
                if e.place in switches or (change(e) or ("",))[0] == "+" and not any(x[3] < call.id for x in kinds(e.value, "state")):
                    return True
                return all(any(asks(o, p) for p in switches) or owned(o) for o in self.walks if any(e.place == a.place for a in o.all("write")) or any(e.place in places(t) for a in o.events for t in [getattr(a, "value", None), getattr(a, "money", None), *getattr(a, "args", [])] if t))
            # A loan: the balance is checked against the one from before the call.
            for e in w.all("check"):
                if e.at > call.at and e.always:
                    for t in terms(e.value):
                        lives = kinds(t, "live") if t[0] in (">=", "<=") else []
                        if any(x[2] < call.id for x in lives) and any(x[2] > call.id for x in lives) and call.to == SENDER:
                            yield "arbitrary-send-eth", call.node
            if switches and all(map(harmless, after)):
                for rule in ("reentrancy-eth", "reentrancy-no-eth", "reentrancy-benign"):
                    yield rule, call.node
        # A minute more or less does not matter when the code waits for a quarter of an hour or longer.
        for e in w.all("check"):
            times = [t for t in parts(e.value) if t[0] in COMPARE and kinds(t, "now")]
            if times and all(t[0] not in ("==", "!=") and any(n[1] >= 900 for n in kinds(t, "number")) for t in times):
                yield "timestamp", e.node


CLEARS = ("controlled-delegatecall", "arbitrary-send-eth", "reentrancy-eth", "reentrancy-no-eth", "reentrancy-benign", "timestamp")


def spot_of(node):
    return node.source_mapping.filename.relative, node.source_mapping.start


def judge(contracts):
    """Everything about the contracts of one compilation: leads and cleared alarms, as (rule, severity, node) and (rule, file, position)."""
    leads, clear, stays = [], set(), set()
    for k in contracts:
        look = Look(k)
        leads += look.leads()
        for w in look.walks:
            fine = {(rule, *spot_of(n)) for rule, n in look.cleared(w)}
            clear |= fine
            # The same line can be reached in several ways. It is cleared only when every way clears it.
            stays |= {(rule, *spot_of(e.node)) for rule in CLEARS for e in w.events} - fine
    for k, v in versions_differ(contracts):
        leads.append(("storage-moved", "high", v))
    return leads, clear - stays


if __name__ == "__main__":
    found = [c for c in Slither(sys.argv[1]).contracts_derived if not c.is_interface and not c.is_library]
    leads, clear = judge(found)
    print(json.dumps({"contracts": len(found), "found": [{"rule": r, "severity": s, "at": n.source_mapping.start} for r, s, n in leads], "cleared": [{"rule": r, "at": at} for r, _, at in sorted(clear)]}))
