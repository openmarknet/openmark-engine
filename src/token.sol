// SPDX-License-Identifier: Apache-2.0
// The token test. Two buyers get a token from a pretend exchange. Then the owner tries every function with many values, and after each one we see
// whether the buyers can still sell, what a sale costs, and whether tokens were created or taken away.
// As in stress.sol, the token cannot tell from its surroundings that this is a test, and changes to our own stored values are noticed.
// token_test.py adds one contract per token below this text. Each of them ends with revert(result), so the answer always arrives the same way.
pragma solidity ^0.8.20;

interface Vm {
    function deal(address who, uint256 amount) external;
    function etch(address who, bytes calldata code) external;
    function prank(address who, address origin) external;
    function warp(uint256 time) external;
    function roll(uint256 number) external;
    function fee(uint256 price) external;
    function clearMockedCalls() external;
    function snapshotState() external returns (uint256);
    function revertToState(uint256 id) external returns (bool);
    function revertToStateAndDelete(uint256 id) external returns (bool);
    function toString(uint256 n) external pure returns (string memory);
}
// The cheats that give no answer go through here, because the compiler refuses to call an address without code, and nobody may see code there.
address constant CHEATS = address(uint160(uint256(keccak256("hevm cheat code"))));
Vm constant vm = Vm(CHEATS);
function cheat(bytes4 id, uint256 a, uint256 b) {
    address to = CHEATS;
    bool ok;
    assembly { let p := mload(0x40) mstore(p, id) mstore(add(p, 4), a) mstore(add(p, 36), b) ok := call(gas(), to, 0, p, 68, 0, 0) }
    if (!ok) revert("TK|touched");
}
function deal(address who, uint256 n) { cheat(Vm.deal.selector, uint160(who), n); }
/// Newer versions of forge forget the price of gas from the settings, and no real block has the price zero. So a contract would see that this is a test.
function price() { (bool ok, ) = CHEATS.call(abi.encodeCall(Vm.fee, (1e7 + uint256(keccak256(abi.encode(block.timestamp))) % 2e7))); if (!ok) revert("TK|touched"); }
function etch(address who, bytes memory what) { (bool ok, ) = CHEATS.call(abi.encodeCall(Vm.etch, (who, what))); if (!ok) revert("TK|touched"); }
/// Goes back to an earlier moment. A contract that threw this moment away would otherwise change every later run.
function back(uint256 id) { if (!vm.revertToState(id)) revert("TK|touched"); }
function away(uint256 id) { if (!vm.revertToStateAndDelete(id)) revert("TK|touched"); }
/// Time and chain in one number.
function moment() view returns (uint256 n) { assembly { n := xor(xor(shl(128, timestamp()), shl(64, chainid())), number()) } }
address constant OWNER = address(uint160(0x00a11ce00000000000000000000000000000000001));
address constant COIN = address(uint160(0x00c01000000000000000000000000000000000c017));
address constant EXCHANGE = address(uint160(0x00e8c4a00000000000000000000000000000000e8c));
address constant PAIR = address(uint160(0x00ba1200000000000000000000000000000000ba12));
address constant BUYER = address(uint160(0x00b0b100000000000000000000000000000000b0b1));
address constant SECOND = address(uint160(0x00b0b200000000000000000000000000000000b0b2));
address constant OTHER = address(uint160(0x00d0d000000000000000000000000000000000d0d0));
uint256 constant GAS = 5000000;

/// Stands in for the router, the factory and the wrapped ether of an exchange. It accepts every call and names one trading pair.
contract Exchange {
    fallback() external payable {
        bytes4 id = msg.sig;
        uint256 out;
        if (id == 0xc9c65396 || id == 0xe6a43905) out = uint160(PAIR); // createPair, getPair
        else if (id == 0xc45a0155) out = uint160(EXCHANGE); // factory
        else if (id == 0xad5c4648) out = uint160(COIN); // WETH
        assembly { let p := mload(0x40) calldatacopy(p, calldatasize(), 96) mstore(p, out) return(p, 96) }
    }
    receive() external payable {}
}

abstract contract Token {
    struct Fn { bytes4 id; bool pays; bytes kinds; }
    /// What one look at the token shows. Costs are in hundredths of a percent.
    struct Look { bool sells; uint256 cost; bool second; bool boss; bool buys; bool moves; }
    struct Try { uint256 a; uint256 b; uint256 u; }

    // The powers. The numbers are the same in sandbox.ts.
    uint8 constant STOP = 1;
    uint8 constant BLOCK = 2;
    uint8 constant FEE = 3;
    uint8 constant TAKE = 4;
    uint8 constant MINT = 5;
    uint8 constant NO_BUY = 6;
    uint8 constant NO_MOVE = 7;
    uint8 constant OPEN = 8;
    uint8 constant HAND = 9;
    uint8 constant LEAVE = 10;
    uint8 constant POOL = 11;
    uint8 constant KINDS = 12;

    Fn[] fns;
    address target;
    // Up to here nothing changes during a run, see sum_
    uint256 lot;

    function plan() internal virtual returns (bytes memory code, bytes[] memory starts);

    /// A sum over the list of functions and the token's address. It lies in memory at a fixed place, where the token cannot reach it.
    function sum_() private view returns (bytes32 h) {
        assembly {
            let p := mload(0x40)
            let q := p
            let n := sload(0)
            mstore(q, n) mstore(add(q, 32), sload(1)) q := add(q, 64)
            mstore(0, 0)
            let at := keccak256(0, 32)
            for { let k := 0 } lt(k, mul(n, 2)) { k := add(k, 1) } {
                let v := sload(add(at, k))
                mstore(q, v) q := add(q, 32)
                if and(mod(k, 2), and(v, 1)) {
                    mstore(0, add(at, k))
                    let far := keccak256(0, 32)
                    for { let w := 0 } lt(w, div(add(div(v, 2), 31), 32)) { w := add(w, 1) } { mstore(q, sload(add(far, w))) q := add(q, 32) }
                }
            }
            h := keccak256(p, sub(q, p))
        }
    }
    function keep() private view { bytes32 h = sum_(); assembly { mstore(0x80, h) } }
    function still(uint256 was) private view { bytes32 h; assembly { h := mload(0x80) } if (moment() != was || sum_() != h) revert("TK|touched"); }

    function test_token() external {
        bytes32[1] memory place; // of the sum
        assembly { if iszero(eq(place, 0x80)) { revert(0, 0) } }
        (bytes memory made_, bytes[] memory starts) = plan();
        bytes memory ex = type(Exchange).runtimeCode;
        etch(COIN, ex); etch(EXCHANGE, ex); etch(PAIR, ex);
        // The usual exchanges on Ethereum and Base, because many tokens have their addresses written into the code.
        etch(0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D, ex); etch(0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f, ex); etch(0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24, ex); etch(0x8909Dc15e40173Ff4699343b6eB8132c65e18eC6, ex);
        price(); etch(address(this), ""); etch(CHEATS, ""); deal(address(this), 0);
        keep();
        address found;
        for (uint256 i; i < starts.length && found == address(0); i++) {
            bytes memory all = bytes.concat(made_, starts[i]);
            address made;
            uint256 then = moment();
            deal(OWNER, 1000 ether);
            cheat(Vm.prank.selector, uint160(OWNER), uint160(OWNER));
            assembly { made := create(0, add(all, 32), mload(all)) }
            still(then);
            if (made.code.length > 0) found = made;
        }
        if (found == address(0)) revert("TK|none");
        target = found;
        keep();
        deal(target, 10 ether); deal(OTHER, 10 ether);
        string memory out = "";
        uint256 made2 = supply();
        if (!stock()) { (bool ok, string memory how) = search(true); if (!ok) revert("TK|empty"); out = how; made2 = supply(); }
        pass();
        if (!buyBoth()) { (bool ok, string memory how) = search(false); if (!ok) revert("TK|nobuy"); out = string.concat(out, how); buyBoth(); }
        made2 = supply();
        pass();
        Look memory first = look();
        uint256 base = vm.snapshotState();
        cheat(Vm.warp.selector, block.timestamp + 30 days, 0); cheat(Vm.roll.selector, block.number + 1_296_000, 0);
        (bool later, ) = sale(BUYER);
        back(base);
        out = string.concat("TK|done|", flag(first.sells), "|", vm.toString(first.cost), "|", flag(first.boss), "|", flag(later), "|", flag(first.moves), out);
        revert(string.concat(out, powers(first, base)));
    }

    function flag(bool x) private pure returns (string memory) { return x ? "1" : "0"; }
    function pass() private { cheat(Vm.warp.selector, block.timestamp + 1 hours, 0); cheat(Vm.roll.selector, block.number + 300, 0); }

    /// The pretend exchange gets half of what the owner holds, or of what the token holds itself.
    function stock() private returns (bool) {
        if (lot > 0) return true;
        address[2] memory from = [OWNER, target];
        for (uint256 i; i < 2; i++) {
            uint256 has = held(from[i]);
            for (uint256 part = 2; part <= 2000 && has / part > 1e6; part *= 10) {
                call(from[i], abi.encodeWithSignature("transfer(address,uint256)", PAIR, has / part));
                if (held(PAIR) > 1e6) { lot = held(PAIR) / 2000; return true; }
            }
        }
        return false;
    }

    function buyBoth() private returns (bool) { return buy(BUYER) && buy(SECOND); }
    function buy(address who) private returns (bool) {
        uint256 had = held(who);
        call(PAIR, who, abi.encodeWithSignature("transfer(address,uint256)", who, lot));
        return held(who) > had;
    }

    /// Before trading: which function gives the owner tokens, or opens the market? What works stays switched on.
    function search(bool first) private returns (bool, string memory) {
        uint256 base = vm.snapshotState();
        uint256 amount = lot;
        uint256 all = sum();
        for (uint256 f; f < fns.length; f++) {
            uint256 many = tries(f);
            for (uint256 n; n < many; n++) {
                if (call(OWNER, data(f, n))) {
                    if (first ? stock() : buyBoth()) {
                        uint256 good = lot;
                        back(base);
                        call(OWNER, data(f, n));
                        if (first) stock(); else lot = good;
                        return (true, first && sum() != all ? "" : line(f, n, OPEN, 0, false, false));
                    }
                }
                back(base);
                lot = amount;
            }
        }
        return (false, "");
    }

    /// Every function of the owner, with many values. Memory survives going back, storage does not, so all results stay in memory.
    function powers(Look memory first, uint256 base) private returns (string memory out) {
        uint256[KINDS][] memory best = new uint256[KINDS][](fns.length);
        uint256[KINDS][] memory cost = new uint256[KINDS][](fns.length);
        uint256 leave;
        for (uint256 f; f < fns.length; f++) {
            uint256 many = tries(f);
            for (uint256 n; n < many; n++) {
                (uint256 seen, uint256 fee) = effect(first, OWNER, f, n);
                back(base);
                for (uint256 k = 1; k < KINDS; k++) {
                    if (seen & (1 << k) == 0) continue;
                    // The first value that works is kept. For the fee it is the value that costs the seller most.
                    if (best[f][k] == 0 || (k == FEE && fee > cost[f][k])) { best[f][k] = n + 1; cost[f][k] = k == FEE ? fee : 0; }
                    if (k == LEAVE && leave == 0) leave = f * 1000 + n + 1;
                }
            }
        }
        out = "";
        for (uint256 f; f < fns.length; f++) for (uint256 k = 1; k < KINDS; k++) {
            uint256 n = best[f][k];
            if (n == 0) continue;
            n--;
            (uint256 seen, ) = k == HAND || k == LEAVE ? (uint256(0), uint256(0)) : effect(first, OTHER, f, n);
            back(base);
            bool any = seen & (1 << k) > 0;
            bool still;
            if (leave > 0 && !any && k != HAND && k != LEAVE) {
                call(OWNER, data(leave / 1000, leave % 1000 - 1));
                (seen, ) = effect(first, OWNER, f, n);
                still = seen & (1 << k) > 0;
                back(base);
            }
            out = string.concat(out, line(f, n, uint8(k), cost[f][k], any, still));
        }
    }

    function line(uint256 f, uint256 n, uint8 kind, uint256 cost, bool any, bool still) private view returns (string memory) {
        Try memory t = values(f, n);
        return string.concat("|", vm.toString(f), ";", vm.toString(uint256(kind)), ";", vm.toString(cost), ";", string.concat(vm.toString(t.a), ";", vm.toString(t.b), ";", vm.toString(t.u), ";", flag(any), ";", flag(still)));
    }

    /// One call, then a look at what it changed. The answer has one bit per power.
    function effect(Look memory first, address who, uint256 f, uint256 n) private returns (uint256 seen, uint256 cost) {
        uint256 had = held(BUYER);
        uint256 pool = held(PAIR);
        uint256 whole = supply();
        uint256 all = sum();
        (bool known, address boss) = owner();
        if (!call(who, data(f, n))) return (0, 0);
        if (held(BUYER) < had) seen |= 1 << TAKE;
        if (held(PAIR) < pool) seen |= 1 << POOL;
        if (supply() > whole || sum() > all) seen |= 1 << MINT;
        (, address next) = owner();
        if (known && next != boss) seen |= next == address(0) ? 1 << LEAVE : 1 << HAND;
        Look memory l = look();
        // A wallet that was emptied cannot sell either. That is the taking, not a second power.
        if (first.sells && !l.sells && seen & (1 << TAKE) == 0) seen |= first.second && !l.second ? 1 << STOP : 1 << BLOCK;
        if (first.sells && l.sells && l.cost > first.cost + 99) { seen |= 1 << FEE; cost = l.cost; }
        if (first.buys && !l.buys && seen & (1 << POOL) == 0) seen |= 1 << NO_BUY;
        if (first.moves && !l.moves && l.sells) seen |= 1 << NO_MOVE;
    }

    function look() private returns (Look memory l) {
        cheat(Vm.clearMockedCalls.selector, 0, 0);
        uint256 base = vm.snapshotState();
        pass();
        uint256 here = vm.snapshotState();
        (l.sells, l.cost) = sale(BUYER); away(here); here = vm.snapshotState();
        (l.second, ) = sale(SECOND); away(here); here = vm.snapshotState();
        if (held(OWNER) <= lot) l.boss = false; else (l.boss, ) = sale(OWNER);
        away(here); here = vm.snapshotState();
        l.buys = buy(OTHER); away(here); here = vm.snapshotState();
        uint256 had = held(OTHER);
        call(BUYER, abi.encodeWithSignature("transfer(address,uint256)", OTHER, held(BUYER) / 2));
        l.moves = held(OTHER) > had;
        away(base);
    }

    /// A sale as an exchange does it: the seller allows the exchange to take the tokens, and it moves them into the pool.
    function sale(address who) private returns (bool ok, uint256 cost) {
        uint256 n = who == OWNER ? lot / 2 : held(who) / 2;
        if (n == 0) return (false, 0);
        uint256 pool = held(PAIR);
        uint256 had = held(who);
        call(who, abi.encodeWithSignature("approve(address,uint256)", EXCHANGE, type(uint256).max));
        ok = call(EXCHANGE, who, abi.encodeWithSignature("transferFrom(address,address,uint256)", who, PAIR, n));
        uint256 gone = had > held(who) ? had - held(who) : 0;
        uint256 got = held(PAIR) > pool ? held(PAIR) - pool : 0;
        ok = ok && gone > 0;
        cost = gone == 0 || got >= gone ? 0 : 10_000 - got * 10_000 / gone;
    }

    function call(address who, bytes memory d) private returns (bool) { return call(who, who, d); }
    function call(address who, address origin, bytes memory d) private returns (bool ok) {
        address to = target;
        uint256 was = moment();
        uint256 most = GAS;
        cheat(Vm.prank.selector, uint160(who), uint160(origin));
        // Some tokens answer "false" instead of refusing the call.
        assembly { ok := call(most, to, 0, add(d, 32), mload(d), 0, 32) if and(ok, eq(returndatasize(), 32)) { ok := gt(mload(0), 0) } }
        still(was);
    }

    function held(address who) private view returns (uint256 n) { (, n) = ask(abi.encodeWithSignature("balanceOf(address)", who)); }
    function supply() private view returns (uint256 n) { (, n) = ask(abi.encodeWithSignature("totalSupply()")); }
    function owner() private view returns (bool ok, address who) { uint256 n; (ok, n) = ask(abi.encodeWithSignature("owner()")); who = address(uint160(n)); }
    function sum() private view returns (uint256 n) { unchecked { n = held(OWNER) + held(target) + held(PAIR) + held(BUYER) + held(SECOND) + held(OTHER) + held(address(0)); } }
    function ask(bytes memory q) private view returns (bool ok, uint256 n) {
        address to = target;
        uint256 was = moment();
        assembly { ok := staticcall(1000000, to, add(q, 32), mload(q), 0, 32) if ok { ok := gt(returndatasize(), 31) } if ok { n := mload(0) } }
        if (moment() != was) revert("TK|touched");
    }

    function has(uint256 f, bytes1 x, bytes1 y) private view returns (bool) {
        bytes memory k = fns[f].kinds;
        for (uint256 i; i < k.length; i += 2) if (k[i] == x || k[i] == y) return true;
        return false;
    }
    function tries(uint256 f) private view returns (uint256) { return (has(f, "a", "A") ? 5 : 1) * (has(f, "b", "b") ? 2 : 1) * (has(f, "u", "U") || has(f, "i", "i") ? 18 : 1); }

    /// Which values belong to try number n. Kinds the function does not have stay at zero.
    function values(uint256 f, uint256 n) private view returns (Try memory t) {
        if (has(f, "a", "A")) { t.a = n % 5; n /= 5; }
        if (has(f, "b", "b")) { t.b = n % 2; n /= 2; }
        if (has(f, "u", "U") || has(f, "i", "i")) t.u = [uint256(0), 1, 5, 10, 25, 30, 50, 90, 99, 100, 250, 900, 1000, 2500, 5000, 10_000, 1 ether, type(uint128).max][n];
    }

    function data(uint256 f, uint256 n) private view returns (bytes memory d) {
        Try memory t = values(f, n);
        bytes memory kinds = fns[f].kinds;
        uint256 count = kinds.length / 2;
        uint256 tails;
        for (uint256 i; i < count; i++) if (kinds[i * 2] == "s" || kinds[i * 2] == "A" || kinds[i * 2] == "U") tails++;
        d = new bytes(4 + count * 32 + tails * 64);
        bytes4 id = fns[f].id;
        assembly { mstore(add(d, 32), id) }
        uint256 tail = count * 32;
        bool named;
        for (uint256 i; i < count; i++) {
            bytes1 kind = kinds[i * 2];
            uint256 word;
            if (kind == "a" || kind == "A") {
                // The first address is the one the owner acts on. A second one is where tokens would go.
                word = uint160(named ? OWNER : [BUYER, PAIR, OWNER, EXCHANGE, address(0)][t.a]);
                named = true;
            } else if (kind == "b") word = 1 - t.b;
            else if (kind == "s") word = uint256(0x78) << 248;
            else if (kind != "h") {
                word = t.u;
                uint256 bits = uint256(uint8(kinds[i * 2 + 1])) * 8 - (kind == "i" ? 1 : 0);
                if (bits < 256 && word >> bits > 0) word = (1 << bits) - 1;
            }
            if (kind == "s" || kind == "A" || kind == "U") {
                assembly { mstore(add(add(d, 36), mul(i, 32)), tail) mstore(add(add(d, 36), tail), 1) mstore(add(add(d, 68), tail), word) }
                tail += 64;
            } else assembly { mstore(add(add(d, 36), mul(i, 32)), word) }
        }
    }
}
