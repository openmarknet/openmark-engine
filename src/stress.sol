// SPDX-License-Identifier: Apache-2.0
// The stress test. A stranger, an honest saver and an owner use one contract in a private test chain, thousands of times in random ways.
// After every move we look at the stranger: did it end with more money than it brought, get tokens for nothing, or become the owner?
// Some rules have to hold for everybody: a saver gets the deposit back, all balances together are no more than the total, and nobody earns for a time before they came.
// The tested contract must not be able to tell that this is a test, or to change it. So stress.py gives every address, the time and the gas new random values for each run,
// this contract has no code and no money that others can see, and after every move it compares its own stored values with a sum in memory, which nobody else can reach.
// stress.py adds one contract per target below this text. Each of them ends with revert(result), so the answer always arrives the same way.
pragma solidity ^0.8.20;

interface Vm {
    function deal(address who, uint256 amount) external;
    function etch(address who, bytes calldata code) external;
    function prank(address who) external;
    function clearMockedCalls() external;
    function warp(uint256 time) external;
    function roll(uint256 number) external;
    function fee(uint256 price) external;
    function unixTime() external view returns (uint256);
    function snapshotState() external returns (uint256);
    function revertToState(uint256 id) external returns (bool);
    function toString(uint256 n) external pure returns (string memory);
    function toString(address a) external pure returns (string memory);
    function toString(bytes calldata b) external pure returns (string memory);
}
// The cheats that give no answer go through here, because the compiler refuses to call an address without code, and nobody may see code there.
address constant CHEATS = address(uint160(uint256(keccak256("hevm cheat code"))));
Vm constant vm = Vm(CHEATS);
// The real time in milliseconds at which every run ends, and how long one contract may take. stress.py fills them in. On a slow machine the attacker then makes fewer runs, and what it found is kept.
uint256 constant LAST = 2 ** 255;
uint256 constant SHARE = 2 ** 254;
/// The real time, zero when the tool has no clock. Only this contract sees it.
function clock() view returns (uint256 n) { (bool ok, bytes memory a) = CHEATS.staticcall(abi.encodeCall(Vm.unixTime, ())); if (ok && a.length == 32) n = abi.decode(a, (uint256)); }
function ending() view returns (uint256 n) { n = clock() + SHARE; if (n > LAST) n = LAST; }
function cheat(bytes4 id, uint256 a, uint256 b) {
    address to = CHEATS;
    bool ok;
    assembly { let p := mload(0x40) mstore(p, id) mstore(add(p, 4), a) mstore(add(p, 36), b) ok := call(gas(), to, 0, p, 68, 0, 0) }
    if (!ok) revert("OM|touched");
}
function deal(address who, uint256 n) { cheat(Vm.deal.selector, uint160(who), n); }
/// Newer versions of forge forget the price of gas from the settings, and no real block has the price zero. So a contract would see that this is a test.
function price() { (bool ok, ) = CHEATS.call(abi.encodeCall(Vm.fee, (1e7 + uint256(keccak256(abi.encode(block.timestamp))) % 2e7))); if (!ok) revert("OM|touched"); }
function etch(address who, bytes memory what) { (bool ok, ) = CHEATS.call(abi.encodeCall(Vm.etch, (who, what))); if (!ok) revert("OM|touched"); }
/// Goes back to an earlier moment. A contract that threw this moment away would otherwise change every later run.
function back(uint256 id) { if (!vm.revertToState(id)) revert("OM|touched"); }
/// Time and chain in one number.
function moment() view returns (uint256 n) { assembly { n := xor(xor(shl(128, timestamp()), shl(64, chainid())), number()) } }
address constant OWNER = address(uint160(0x00a11ce00000000000000000000000000000000001));
address constant COIN = address(uint160(0x00c01000000000000000000000000000000000c017));
address constant STRANGER_AT = address(uint160(0x005615deb798bb3e4dfa0139dfa1b3d433cc23b72f));
address constant SAVER_AT = address(uint160(0x002e234dae75c793f67a35089c9d99245e1c58470b));
uint256 constant GAS = 3000000;

/// A plain token. Everybody has allowed the tested contract to take tokens, as people do before they deposit.
contract Coin {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    address target;
    bytes32 maker; // only the sum of the address, so nobody can read where the test lives
    function decimals() external pure returns (uint8) { return 18; }
    function start(address t) external { bytes32 who = keccak256(abi.encode(msg.sender)); require(maker == 0 || maker == who); maker = who; target = t; }
    function give(address to, uint256 n) external { require(maker == keccak256(abi.encode(msg.sender))); balanceOf[to] += n; totalSupply += n; }
    function allowance(address, address spender) external view returns (uint256) { return spender == target ? type(uint256).max : 0; }
    function approve(address, uint256) external pure returns (bool) { return true; }
    function transfer(address to, uint256 n) external returns (bool) { return move(msg.sender, to, n); }
    function transferFrom(address from, address to, uint256 n) external returns (bool) { require(msg.sender == target || msg.sender == from, "not allowed"); return move(from, to, n); }
    function move(address from, address to, uint256 n) private returns (bool) { require(balanceOf[from] >= n, "too little"); balanceOf[from] -= n; balanceOf[to] += n; return true; }
}

/// A person. The stranger can answer a payment with another call, which is how reentrancy works.
contract Person {
    bytes32 boss;
    address target;
    bytes again;
    uint256 left;
    bool pays;
    function start() external { require(boss == 0); boss = keccak256(abi.encode(msg.sender)); }
    function act(address to, uint256 value, bytes calldata data, bytes calldata more, uint256 times, bool pays_) external returns (bool ok) {
        require(boss == keccak256(abi.encode(msg.sender)));
        (target, again, left, pays) = (to, more, times, pays_);
        uint256 most = GAS;
        assembly { let p := mload(0x40) calldatacopy(p, data.offset, data.length) ok := call(most, to, value, p, data.length, 0, 0) }
        left = 0;
    }
    receive() external payable {
        if (left == 0) return;
        left--;
        bytes memory data = again;
        address to = target;
        assembly { pop(call(gas(), to, 0, add(data, 32), mload(data), 0, 0)) }
    }
    /// A loan or a hook calls back in the middle of the work. The stranger uses the moment, with the money it was just given and a little more for a fee.
    fallback(bytes calldata d) external payable returns (bytes memory) {
        if (left > 0) {
            left--;
            bytes memory data = again;
            address to = target;
            uint256 value = pays ? msg.value + 0.01 ether : 0;
            assembly { pop(call(gas(), to, value, add(data, 32), mload(data), 0, 0)) }
        }
        bytes4 id = d.length < 4 ? bytes4(0) : bytes4(d[:4]);
        // The answers that lenders and collections ask for.
        return id == 0x23e30c8b ? abi.encode(keccak256("ERC3156FlashBorrower.onFlashLoan")) : id == 0x150b7a02 || id == 0xf23a6e61 || id == 0xbc197c81 ? abi.encode(id) : abi.encode(uint256(1));
    }
}

abstract contract Stress {
    /// deep: the number of arguments when at least one is a list or a struct, otherwise 0
    struct Fn { bytes4 id; bool pays; bytes kinds; uint8 deep; }
    struct Make { address who; bool ordinary; bool same; uint256 many; }
    struct Step { uint8 kind; uint8 fn; uint256 r; }
    /// A step as it really happened, so it can be played again on another version: the exact call, and r for the same step with fitting numbers.
    struct Shot { uint8 kind; uint8 fn; uint256 r; uint256 value; bytes data; bytes more; }
    uint8 constant STRANGER = 0;
    uint8 constant AGAIN = 1;
    uint8 constant SEND = 2;
    uint8 constant SEND_COIN = 3;
    uint8 constant SAVER = 4;
    uint8 constant WAIT = 5; // time passes
    uint8 constant GIFT = 6; // the owner adds money, straight or through a function
    uint8 constant LEAVE = 7; // the saver takes the deposit out again
    /// What happened in a run so far.
    struct Track { uint256 eth; uint256 coins; bool joined; bool before; bool later; bool saved; uint256 lost; }
    /// A way for the saver to get a deposit back: after this deposit, with this function. how: which view gives the amount, where it stands, whether 30 days have to pass, and (16) whether tokens come back and no ether. fair: what comes back when nobody disturbs.
    struct Exit { uint8 dep; uint8 fn; uint8 how; uint256 fair; }

    Fn[] fns;
    bytes4[] asks;
    bytes4[] totals;
    uint8[] deposits;
    address target;
    Person stranger;
    Person saver;
    bool hasOwner;
    bool isToken;
    bool exact; // the steps already name the function of the saver
    bool filled; // the owner could put ether in
    bool balanced; // at the start all balances together are no more than the total
    // Up to here nothing changes during a run, see sum_. The same holds for the ways out below.
    uint256 seed;
    // What a step did the last time it ran: function, amount sent, arguments
    string[] told;
    bool tell;
    Shot[] kept;
    Exit[] exits;

    /// Only for the repeated attack: the address of the old contract, whether the owner put money in first, and the saved steps.
    function saved() internal virtual returns (address[5] memory was, bool fund, Shot[] memory shots) {}
    /// Only for attacks on one lead: the functions that reach it, those that change what it reads, and which of the five plans to follow.
    function aimed() internal pure virtual returns (bytes memory fns_, bytes memory mates, uint256 look) {}
    function plan() internal virtual returns (bytes memory code, bytes[] memory starts, uint256 tries);

    /// A sum over everything this contract keeps in storage during a run. It lies in memory at a fixed place, so a contract that writes into our storage is noticed.
    function sum_() private view returns (bytes32 h) {
        assembly {
            let p := mload(0x40)
            let q := p
            // The four lists with their entries. An entry of the first list takes three places, and long kinds lie further back.
            for { let i := 0 } lt(i, 4) { i := add(i, 1) } {
                let n := sload(i)
                mstore(q, n) q := add(q, 32)
                mstore(0, i)
                let at := keccak256(0, 32)
                let many := n
                switch i case 0 { many := mul(n, 3) } case 3 { many := div(add(n, 31), 32) } default { many := div(add(n, 7), 8) }
                for { let k := 0 } lt(k, many) { k := add(k, 1) } {
                    let v := sload(add(at, k))
                    mstore(q, v) q := add(q, 32)
                    if and(and(iszero(i), eq(mod(k, 3), 1)), and(v, 1)) {
                        mstore(0, add(at, k))
                        let far := keccak256(0, 32)
                        for { let w := 0 } lt(w, div(add(div(v, 2), 31), 32)) { w := add(w, 1) } { mstore(q, sload(add(far, w))) q := add(q, 32) }
                    }
                }
            }
            for { let i := 4 } lt(i, 7) { i := add(i, 1) } { mstore(q, sload(i)) q := add(q, 32) }
            // The ways out: two places each.
            let ends := sload(exits.slot)
            mstore(q, ends) q := add(q, 32)
            mstore(0, exits.slot)
            for { let k := 0 let at := keccak256(0, 32) } lt(k, mul(ends, 2)) { k := add(k, 1) } { mstore(q, sload(add(at, k))) q := add(q, 32) }
            h := keccak256(p, sub(q, p))
        }
    }
    function keep() private view { bytes32 h = sum_(); assembly { mstore(0x80, h) } }
    /// After every move: the same time as before, the same list of functions, the same people.
    function still(uint256 was) private view { bytes32 h; assembly { h := mload(0x80) } if (moment() != was || sum_() != h) revert("OM|touched"); }
    function send(address who, uint256 value, bytes memory d) private returns (bool ok) {
        uint256 was = moment();
        cheat(Vm.prank.selector, uint160(who), 0);
        (ok, ) = target.call{value: value, gas: GAS}(d);
        still(was);
    }
    /// Whether the second call goes to a function that takes money.
    function paying(bytes memory d) private view returns (bool) {
        if (d.length < 4) return false;
        bytes4 id;
        assembly { id := mload(add(d, 32)) }
        for (uint256 i; i < fns.length; i++) if (fns[i].id == id) return fns[i].pays;
        return false;
    }
    function act(Person who, address to, uint256 value, bytes memory d, bytes memory more, uint256 times) private returns (bool ok) {
        uint256 was = moment();
        ok = who.act(to, value, d, more, times, paying(more));
        still(was);
    }

    function test_stress() external {
        bytes32[1] memory first; // the place of the sum
        assembly { if iszero(eq(first, 0x80)) { revert(0, 0) } }
        (bytes memory made_, bytes[] memory starts, uint256 tries) = plan();
        Coin coin = Coin(COIN);
        etch(COIN, type(Coin).runtimeCode); etch(STRANGER_AT, type(Person).runtimeCode); etch(SAVER_AT, type(Person).runtimeCode);
        (stranger, saver) = (Person(payable(STRANGER_AT)), Person(payable(SAVER_AT)));
        stranger.start(); saver.start(); coin.start(address(0));
        price(); etch(address(this), ""); etch(CHEATS, ""); deal(address(this), 0);
        keep();
        address found_;
        for (uint256 i; i < starts.length && found_ == address(0); i++) {
            bytes memory all = bytes.concat(made_, starts[i]);
            address made;
            uint256 then = moment();
            deal(OWNER, 1000 ether);
            cheat(Vm.prank.selector, uint160(OWNER), 0);
            assembly { made := create(0, add(all, 32), mload(all)) }
            still(then);
            if (made.code.length > 0) found_ = made;
        }
        if (found_ == address(0)) revert("OM|none");
        target = found_;
        keep();
        coin.start(target);
        deal(address(stranger), 100 ether); deal(address(saver), 100 ether);
        coin.give(address(stranger), 100 ether); coin.give(address(saver), 100 ether); coin.give(OWNER, 1000 ether);
        (hasOwner, ) = ask(abi.encodeWithSignature("owner()"));
        (bool a, ) = ask(abi.encodeWithSignature("balanceOf(address)", SAVER_AT));
        (bool b, ) = ask(abi.encodeWithSignature("totalSupply()"));
        isToken = a && b;
        balanced = isToken && !over();
        (address[5] memory was, bool fund, Shot[] memory shots) = saved();
        keep();
        if (shots.length == 0) learn();
        // Without a way to save, the owner's own money is what a stranger could take.
        if (shots.length == 0 ? deposits.length == 0 : fund) { bool sent = send(OWNER, 5 ether, "");
            // A contract that takes no plain payment gets the money through its own functions. Without this, a bank that shows nobody a balance stayed empty and looked sound.
            if (!sent) for (uint8 i; i < fns.length; i++) if (fns[i].pays) sent = send(OWNER, 5 ether, data(i, OWNER, 0, true));
            coin.give(target, 5 ether);
            filled = sent;
        }
        keep();
        if (shots.length > 0) replay(was, shots);

        uint256 base = vm.snapshotState();
        uint256[] memory good = new uint256[](fns.length);
        uint256[8] memory seen; // the seven rules that were broken, and at the end the time to stop
        string memory found = "";
        seen[7] = ending();
        uint256 free;
        assembly { free := mload(0x40) }
        for (uint256 t; t < tries; t++) {
            if (t % 32 == 31 && clock() > seen[7]) { tries = t; break; }
            assembly { mstore(0x40, free) }
            // A pretend answer that the contract asked the test tools for would outlive the way back.
            if (t % 16 == 0) cheat(Vm.clearMockedCalls.selector, 0, 0);
            Step[] memory s = invent(t);
            uint256 rule = run(s, good);
            back(base);
            if (rule > 0 && seen[rule - 1] == 0) {
                seen[rule - 1] = 1;
                string memory one = shorten(s, rule, base);
                found = string.concat(found, "|", one);
                assembly { free := mload(0x40) }
            } else assembly { mstore(0x40, free) }
        }
        string memory counts = "";
        for (uint256 i; i < good.length; i++) counts = string.concat(counts, i == 0 ? "" : ",", vm.toString(good[i]));
        revert(string.concat("OM|done|", vm.toString(tries), "|", vm.toString(deposits.length), "|", counts, found));
    }

    function next() private returns (uint256) { return seed = uint256(keccak256(abi.encode(seed))); }

    /// Which functions take money and give the payer something for it. Only those are used by the honest saver.
    function learn() private {
        uint256 base = vm.snapshotState();
        bool[] memory yes = new bool[](fns.length);
        for (uint8 i; i < fns.length; i++) {
            uint256[] memory before = holdings(address(saver));
            uint256 money = address(saver).balance + Coin(COIN).balanceOf(address(saver));
            bool ok = act(saver, target, fns[i].pays ? 1 ether : 0, data(i, address(saver), 0, true), "", 0);
            bool paid = address(saver).balance + Coin(COIN).balanceOf(address(saver)) + 0.1 ether < money;
            uint256[] memory later = holdings(address(saver));
            bool more;
            for (uint256 k; k < later.length; k++) if (later[k] > before[k]) more = true;
            back(base);
            yes[i] = ok && paid && more;
        }
        Exit[] memory ways = new Exit[](2);
        uint256 tried;
        for (uint8 i; i < fns.length && tried < ways.length; i++) if (yes[i]) ways[tried++] = wayOut(i, base);
        // Written down at the end, because going back also takes back what was written.
        for (uint8 i; i < fns.length; i++) if (yes[i]) deposits.push(i);
        for (uint256 n; n < ways.length; n++) if (ways[n].fair > 0) exits.push(ways[n]);
        keep();
    }

    function money(address who) private view returns (uint256) { return who.balance + Coin(COIN).balanceOf(who); }

    /// Tries every function after a deposit and keeps the first one that gives nearly all of it back.
    function wayOut(uint8 dep, uint256 base) private returns (Exit memory best) {
        uint256[] memory before = holdings(SAVER_AT);
        for (uint8 wait; wait < 2; wait++) for (uint8 i; i < fns.length; i++) for (uint8 k; k < 8; k++) {
            uint8 view_ = k / 2;
            if (view_ >= asks.length) break;
            uint256 had = money(SAVER_AT);
            act(saver, target, fns[dep].pays ? 1 ether : 0, data(dep, SAVER_AT, 0, true), "", 0);
            uint256 paid = had - money(SAVER_AT);
            uint256 got;
            if (holdings(SAVER_AT)[view_] > before[view_]) {
                had = money(SAVER_AT);
                uint256 eth = SAVER_AT.balance;
                uint8 how = k * 2 + wait;
                if (wait > 0) pass(30 days);
                if (act(saver, target, 0, leaving(i, how), "", 0) && money(SAVER_AT) > had) got = money(SAVER_AT) - had;
                eth = SAVER_AT.balance > eth ? SAVER_AT.balance - eth : 0;
                // Who gets both, as in a pool, gets more of one and less of the other when the price moves. That is no loss, so we say nothing there.
                if (got * 10 > paid * 9 && (eth == 0 || eth == got)) best = Exit(dep, i, eth == 0 ? how | 16 : how, got > paid ? paid : got);
            }
            back(base);
            if (best.fair > 0) return best;
        }
    }

    /// The saver's call to get everything back: the first number, or every number, is what one of the views says about the saver.
    function leaving(uint8 f, uint8 how) private view returns (bytes memory d) {
        d = data(f, SAVER_AT, 0, true);
        if (fns[f].deep > 0) return d;
        (, uint256 mine) = ask(abi.encodeWithSelector(asks[how % 16 / 4], SAVER_AT));
        bool every = how / 2 % 2 == 1;
        bool first;
        for (uint256 i; i * 2 < fns[f].kinds.length; i++) if (fns[f].kinds[i * 2] == "u") {
            uint256 word = every || !first ? mine : 0;
            first = true;
            assembly { mstore(add(add(d, 36), mul(i, 32)), word) }
        }
    }

    function pass(uint256 time) private { cheat(Vm.warp.selector, block.timestamp + time, 0); cheat(Vm.roll.selector, block.number + time / 12, 0); }

    /// True when the people we know hold more than there should be. A little is left for rounding.
    function over() private view returns (bool) {
        uint256 all;
        address[5] memory who = people();
        for (uint256 i; i < 5; i++) { (, uint256 n) = ask(abi.encodeWithSignature("balanceOf(address)", who[i])); unchecked { all += n % 2 ** 200; } }
        (, uint256 total) = ask(abi.encodeWithSignature("totalSupply()"));
        return total < 2 ** 200 && all > total + total / 1e6;
    }

    function holdings(address who) private view returns (uint256[] memory out) {
        out = new uint256[](asks.length);
        for (uint256 i; i < asks.length; i++) (, out[i]) = ask(abi.encodeWithSelector(asks[i], who));
    }

    function ask(bytes memory q) private view returns (bool ok, uint256 n) {
        address to = target;
        uint256 was = moment();
        assembly { ok := staticcall(300000, to, add(q, 32), mload(q), 0, 32) if ok { ok := gt(returndatasize(), 31) } if ok { n := mload(0) } }
        if (moment() != was) revert("OM|touched");
    }

    /// Three known kinds of attack as a start, and free play.
    /// One attack on a lead. Every plan ends with the suspected function, or with a call after it that takes the harvest.
    function attempt(bytes memory to, bytes memory mates, uint256 look, uint8 dep, uint256 t) private returns (Step[] memory s) {
        uint256 r = next();
        uint8 fn = uint8(to[r % to.length]);
        bool saves = deposits.length > 0;
        uint8 near = mates.length > 0 ? uint8(mates[(r >> 8) % mates.length]) : fn;
        s = new Step[](7);
        uint256 n;
        if (saves && look != 2) s[n++] = Step(SAVER, 0, next());
        if (look == 0) {
            // Straight: get ready with functions that change the same values, then strike.
            if (saves && r >> 16 & 1 == 0) s[n++] = Step(STRANGER, dep, 2);
            for (uint256 i; i < (r >> 17) % 4; i++) s[n++] = Step(STRANGER, uint8(mates.length > 0 ? mates[next() % mates.length] : to[0]), next());
            s[n++] = Step(STRANGER, fn, next());
        } else if (look == 1) {
            // Call back in the middle.
            if (saves) s[n++] = Step(STRANGER, dep, 2);
            for (uint256 i; i < (r >> 17) % 3; i++) s[n++] = Step(STRANGER, uint8(mates.length > 0 ? mates[next() % mates.length] : to[0]), next());
            s[n++] = Step(AGAIN, fn, next());
            if (r >> 20 & 1 == 0) s[n++] = Step(STRANGER, near, next());
        } else if (look == 2) {
            // Come first with next to nothing, send money past the records, let a saver follow.
            s[n++] = Step(STRANGER, saves ? dep : near, 1);
            s[n++] = Step(r >> 16 & 1 == 0 ? SEND : SEND_COIN, 0, next());
            s[n++] = Step(SAVER, 0, next());
            if (r >> 17 & 1 == 0) s[n++] = Step(STRANGER, near, next());
            s[n++] = Step(STRANGER, fn, r >> 18 & 1 == 0 ? 1 : next());
        } else if (look == 3) {
            // Money and time come in before the stranger does.
            s[n++] = Step(GIFT, near, next());
            s[n++] = Step(WAIT, 0, next());
            if (saves) s[n++] = Step(STRANGER, dep, 2);
            if (r >> 17 & 1 == 0) s[n++] = Step(STRANGER, near, next());
            s[n++] = Step(STRANGER, fn, next());
        } else n = inOrder(s, n, to, mates, r, t);
        assembly { mstore(s, n) }
    }
    /// In the order in which the functions stand in the code, the way they are meant to be used, with the saver leaving at the end.
    function inOrder(Step[] memory s, uint256 n, bytes memory to, bytes memory mates, uint256 r, uint256 t) private returns (uint256) {
        uint256 many = mates.length + to.length;
        uint256 at = many > 4 ? (r >> 17) % (many - 3) : 0;
        for (uint256 i = at; i < many && i < at + 4; i++) s[n++] = Step(STRANGER, ordered(to, mates, i), next());
        if (exits.length > 0) {
            Exit memory e = exits[t % exits.length];
            s[0] = Step(SAVER, 0, uint256(e.dep) | 1 << 255);
            s[n++] = Step(LEAVE, e.fn, e.fair << 8 | e.how);
        }
        return n;
    }
    /// The i-th smallest number out of both lists.
    function ordered(bytes memory a, bytes memory b, uint256 i) private pure returns (uint8) {
        for (uint8 f; f < 60; f++) { bool in_; for (uint256 k; k < a.length; k++) if (uint8(a[k]) == f) in_ = true; for (uint256 k; k < b.length; k++) if (uint8(b[k]) == f) in_ = true; if (in_) { if (i == 0) return f; i--; } }
        return 0;
    }

    function invent(uint256 t) private returns (Step[] memory s) {
        seed = uint256(keccak256(abi.encode("OpenMark", t)));
        uint256 r = next();
        uint8 any = uint8(fns.length);
        uint8 dep = deposits.length > 0 ? deposits[r % deposits.length] : any;
        {
            (bytes memory to, bytes memory mates, uint256 look) = aimed();
            if (to.length > 0) return attempt(to, mates, look, dep, t);
        }
        uint256 way = deposits.length > 0 ? t % 9 : 0;
        if (way > 5 && exits.length == 0) way -= 6;
        if (way == 0) {
            s = new Step[](1 + r % 7);
            for (uint256 i; i < s.length; i++) { r = next(); uint256 k = r % 10; r >>= 8; s[i] = Step(k < 5 ? STRANGER : k < 7 ? AGAIN : k == 7 ? SEND : k == 8 ? SEND_COIN : SAVER, uint8(r % any), r >> 8); }
        } else if (way == 1) {
            s = new Step[](5);
            s[0] = Step(STRANGER, dep, 1); s[1] = Step(r % 2 == 0 ? SEND : SEND_COIN, 0, next()); s[2] = Step(SAVER, 0, next()); s[3] = Step(STRANGER, uint8(next() % any), next()); s[4] = Step(STRANGER, uint8(next() % any), next());
        } else if (way == 2) {
            s = new Step[](4);
            s[0] = Step(SAVER, 0, next()); s[1] = Step(STRANGER, dep, 2); s[2] = Step(AGAIN, uint8(next() % any), next()); s[3] = Step(STRANGER, uint8(next() % any), next());
        } else if (way == 3) {
            s = new Step[](4);
            s[0] = Step(SAVER, 0, next());
            for (uint256 i = 1; i < 4; i++) s[i] = Step(i == 3 ? AGAIN : STRANGER, uint8(next() % any), next());
        } else if (way == 4) {
            // Money and time come in while only the saver is there. Then the stranger joins and leaves in one moment.
            s = new Step[](6);
            s[0] = Step(SAVER, 0, next()); s[1] = Step(GIFT, uint8(next() % any), next()); s[2] = Step(WAIT, 0, r >> 9); s[3] = Step(STRANGER, dep, 2);
            for (uint256 i = 4; i < 6; i++) s[i] = Step(STRANGER, uint8(next() % any), next());
        } else if (way == 5) {
            // A call back in the middle of a loan, then the harvest.
            s = new Step[](3);
            s[0] = Step(SAVER, 0, next()); s[1] = Step(AGAIN, uint8(next() % any), next()); s[2] = Step(STRANGER, uint8(next() % any), next());
        } else {
            // The saver comes, strangers do what they like, the saver leaves.
            Exit memory e = exits[(r >> 9) % exits.length];
            uint256 some = 1 + (r >> 20) % 3;
            s = new Step[](some + 2);
            s[0] = Step(SAVER, 0, uint256(e.dep) | 1 << 255);
            for (uint256 i = 1; i <= some; i++) { r = next(); s[i] = Step(r % 5 == 0 ? AGAIN : STRANGER, uint8((r >> 8) % any), next()); }
            s[some + 1] = Step(LEAVE, e.fn, e.fair << 8 | e.how);
        }
    }

    function begin() private view returns (Track memory k) { k.eth = STRANGER_AT.balance; k.coins = Coin(COIN).balanceOf(STRANGER_AT); }

    /// Plays the steps. 0: nothing, 1: more money than before, 2: became the owner, 3: tokens for nothing, 4: the saver paid and got nothing,
    /// 5: took what was earned before it came, 6: the balances are more than the total, 7: the saver gets too little back.
    function run(Step[] memory s, uint256[] memory good) private returns (uint256) {
        Track memory k = begin();
        for (uint256 i; i < s.length; i++) {
            (bool fits, Shot memory x) = shot(s[i]);
            if (!fits) continue;
            (uint256 rule, bool ok) = go(x, k, i);
            if (ok && x.data.length > 0) good[x.fn]++;
            if (tell) kept.push(x);
            if (rule > 0) return rule;
        }
        return balanced && over() ? 6 : k.lost;
    }

    /// Turns a step into the exact call. false: the step makes no sense for this contract.
    function shot(Step memory s) private view returns (bool, Shot memory x) {
        (x.kind, x.fn, x.r) = (s.kind, s.fn, s.r);
        uint256 r = s.r;
        if (s.kind == WAIT) { (x.fn, x.value) = (0, [uint256(1 hours), 1 days, 30 days][r % 3]); return (true, x); }
        if (s.kind == SEND || s.kind == SEND_COIN) { (x.fn, x.value) = (0, [uint256(0.6 ether), 1 ether, 2 ether, 5 ether, 10 ether][r % 5]); return (true, x); }
        if (s.kind == GIFT) {
            x.value = 5 ether;
            if (r % 4 == 0) { x.fn = 0; return (true, x); }
            if (!fns[x.fn].pays) x.value = 0;
            x.data = data(x.fn, OWNER, 0, true);
            return (true, x);
        }
        bool honest = s.kind == SAVER;
        if (honest && !exact) {
            if (deposits.length == 0) return (false, x);
            // The highest bit says that the function is named.
            x.fn = r >> 255 == 1 && r << 1 >> 9 == 0 ? uint8(r) : deposits[r % deposits.length];
        }
        if (x.fn >= fns.length) return (false, x);
        if (s.kind == LEAVE) { x.data = leaving(x.fn, uint8(r)); return (true, x); }
        x.data = data(x.fn, honest ? SAVER_AT : STRANGER_AT, r, honest || r < 3);
        if (fns[x.fn].pays) x.value = honest ? 1 ether : r == 1 ? 1 : r == 2 ? 1 ether : [uint256(0), 0, 1, 1 ether, 5 ether][(r >> 200) % 5];
        if (r == 1 && !fns[x.fn].pays) x.data = tiny(x.fn, STRANGER_AT);
        if (s.kind != AGAIN) return (true, x);
        uint256 what = (r >> 210) % 3;
        if (what == 0) x.more = data(uint8((r >> 220) % fns.length), STRANGER_AT, r >> 8, false);
        else if (what == 1 && deposits.length > 0) x.more = data(deposits[(r >> 220) % deposits.length], STRANGER_AT, r >> 200 & 1 == 0 ? r : 0, r >> 200 & 1 == 1);
        else x.more = x.data;
        return (true, x);
    }

    /// Does one step and looks at what it changed.
    function go(Shot memory x, Track memory k, uint256 i) private returns (uint256 rule, bool ok) {
        if (x.kind == WAIT) { pass(x.value); ok = true; mark(k); }
        else if (x.kind == GIFT) {
            if (x.data.length == 0) { ok = send(OWNER, x.value, ""); if (!ok) { Coin(COIN).give(target, x.value); ok = true; } }
            else ok = send(OWNER, x.value, x.data);
            mark(k);
        } else if (x.kind == LEAVE) (rule, ok) = leave(x, k);
        else if (x.kind == SEND) ok = act(stranger, target, x.value, "", "", 0);
        else if (x.kind == SEND_COIN) ok = act(stranger, COIN, 0, abi.encodeCall(Coin.transfer, (target, x.value)), "", 0);
        else {
            bool honest = x.kind == SAVER;
            uint256 had = honest ? sum() : 0;
            ok = act(honest ? saver : stranger, target, x.value, x.data, x.more, x.kind == AGAIN ? 12 : 0);
            if (ok && honest) { k.saved = true; if (i > 0 && sum() <= had) k.lost = 4; }
        }
        if (tell) told.push(string.concat(vm.toString(x.kind), ":", ok ? "1" : "0", ":", vm.toString(x.value), ":", x.data.length > 0 ? write(x.fn, x.data) : ""));
        if (x.kind >= SAVER) return (rule, ok);
        if (ok) k.joined = true;
        rule = won(STRANGER_AT, k.eth, k.coins);
        // Whoever stays while time passes may earn something. What came in before is not theirs.
        if (rule != 2 && k.later) rule = 0;
        else if (k.before) rule = rule == 1 ? 5 : rule == 3 ? 0 : rule;
    }
    function mark(Track memory k) private pure { if (k.joined) k.later = true; else k.before = true; }

    /// The saver takes the deposit out. It counts only when a stranger did something, and when the contract still holds enough.
    function leave(Shot memory x, Track memory k) private returns (uint256 rule, bool ok) {
        uint256 fair = x.r >> 8;
        if (x.r & 1 == 1) pass(30 days);
        // Money that is lent out is not lost. It has to lie there in the same currency.
        bool enough = (x.r & 16 > 0 ? Coin(COIN).balanceOf(target) : target.balance) >= fair;
        uint256 had = money(SAVER_AT);
        ok = act(saver, target, 0, x.data, "", 0);
        uint256 got = money(SAVER_AT) > had ? money(SAVER_AT) - had : 0;
        if (k.saved && k.joined && enough && got + fair / 50 < fair) rule = 7;
    }

    function won(address me, uint256 eth, uint256 coins) private view returns (uint256) {
        uint256 e = me.balance;
        uint256 c = Coin(COIN).balanceOf(me);
        if ((e >= eth && c > coins + 0.001 ether) || (c >= coins && e > eth + 0.001 ether)) return 1;
        if (hasOwner) { (bool a, uint256 o) = ask(abi.encodeWithSignature("owner()")); if (a && o == uint256(uint160(me))) return 2; }
        if (isToken && e >= eth && c >= coins) { (, uint256 n) = ask(abi.encodeWithSignature("balanceOf(address)", me)); if (n > 1000) return 3; }
        return 0;
    }

    /// The contract and the people of this run, in the order of a saved attack.
    function people() private view returns (address[5] memory) { return [target, OWNER, COIN, address(stranger), address(saver)]; }

    /// Plays saved calls word for word. Only the addresses are new. The answers mean the same as in run.
    function play(Shot[] memory s, address[5] memory was) private returns (uint256) {
        Track memory k = begin();
        for (uint256 i; i < s.length; i++) {
            swap(s[i].data, was);
            swap(s[i].more, was);
            (uint256 rule, ) = go(s[i], k, i);
            if (rule > 0) return rule;
        }
        return balanced && over() ? 6 : k.lost;
    }

    function swap(bytes memory d, address[5] memory was) private view {
        address[5] memory to = people();
        for (uint256 p = 36; p <= d.length; p += 32) assembly {
            let v := mload(add(d, p))
            for { let i := 0 } lt(i, 160) { i := add(i, 32) } { if eq(v, mload(add(was, i))) { mstore(add(d, p), mload(add(to, i))) break } }
        }
    }

    /// The same attack on another version: first the exact calls, then the same steps with numbers that fit this version.
    function replay(address[5] memory was, Shot[] memory shots) private {
        (tell, exact) = (true, true);
        keep();
        uint256 base = vm.snapshotState();
        string memory usable = "";
        for (uint8 i; i < fns.length; i++) {
            uint256 value = fns[i].pays ? 1 ether : 0;
            bool ok = act(saver, target, value, data(i, address(saver), 0, true), "", 0);
            back(base);
            if (!ok) { ok = send(OWNER, value, data(i, OWNER, 0, true)); back(base); }
            usable = string.concat(usable, ok ? "1" : "0");
        }
        bool all = true;
        for (uint256 i; i < asks.length; i++) { (bool ok, ) = ask(abi.encodeWithSelector(asks[i], address(saver))); if (!ok) all = false; }
        Step[] memory s = new Step[](shots.length);
        for (uint256 i; i < s.length; i++) s[i] = Step(shots[i].kind, shots[i].fn, shots[i].r);
        string memory flags = string.concat(hasOwner ? "1" : "0", isToken ? "1" : "0", all ? "1" : "0", filled ? "1" : "0");
        string memory found = "";
        for (uint256 way; way < 2 && bytes(found).length == 0; way++) {
            uint256 held = address(stranger).balance;
            uint256 heldCoins = Coin(COIN).balanceOf(address(stranger));
            uint256 rule = way == 0 ? play(shots, was) : run(s, new uint256[](fns.length));
            if (rule > 0) found = tale(rule, held, heldCoins);
            back(base);
        }
        revert(string.concat("OM|played|", flags, "|", usable, "|", found));
    }

    /// The attack in words: what it won, then every step.
    function tale(uint256 rule, uint256 held, uint256 heldCoins) private view returns (string memory out) {
        uint256 e = address(stranger).balance;
        uint256 c = Coin(COIN).balanceOf(address(stranger));
        out = string.concat(vm.toString(rule), ";", vm.toString(e > held ? e - held : 0), ";", vm.toString(c > heldCoins ? c - heldCoins : 0));
        for (uint256 i; i < told.length; i++) out = string.concat(out, ";", told[i]);
    }

    function sum() private view returns (uint256 n) {
        uint256[] memory all = holdings(address(saver));
        unchecked { for (uint256 i; i < all.length; i++) n += all[i] % 2 ** 200; }
    }

    /// Leaves out every step the attack does not need, then plays it once more and writes it down.
    function shorten(Step[] memory s, uint256 rule, uint256 base) private returns (string memory out) {
        uint256[] memory skip = new uint256[](fns.length);
        for (uint256 i = s.length; i > 0; i--) {
            Step[] memory t = new Step[](s.length - 1);
            for (uint256 k; k < t.length; k++) t[k] = s[k < i - 1 ? k : k + 1];
            uint256 again = t.length == 0 ? 0 : run(t, skip);
            back(base);
            if (again == rule) s = t;
        }
        // An attack that also works without calling again inside the payment is told without it.
        for (uint256 i; i < s.length; i++) if (s[i].kind == 1) {
            s[i].kind = 0;
            uint256 plain = run(s, skip);
            back(base);
            if (plain != rule) s[i].kind = 1;
        }
        tell = true;
        uint256 held = address(stranger).balance;
        uint256 heldCoins = Coin(COIN).balanceOf(address(stranger));
        run(s, skip);
        out = tale(rule, held, heldCoins);
        Shot[] memory shots = kept;
        back(base);
        tell = false;
        // The record is worth something only when the attack works from the record alone.
        if (play(shots, people()) == rule) {
            out = string.concat(out, "#", vm.toString(target));
            address[5] memory all = people();
            for (uint256 i = 1; i < 5; i++) out = string.concat(out, ",", vm.toString(all[i]));
            out = string.concat(out, ";", deposits.length > 0 ? "0" : filled ? "2" : "1");
            for (uint256 i; i < shots.length; i++) out = string.concat(out, ";", vm.toString(shots[i].kind), ":", vm.toString(shots[i].fn), ":", vm.toString(shots[i].r), string.concat(":", vm.toString(shots[i].value), ":", vm.toString(shots[i].data), ":", vm.toString(shots[i].more)));
        }
        back(base);
    }

    /// The call as numbers: function, then every plain argument.
    function write(uint8 f, bytes memory d) private view returns (string memory out) {
        out = vm.toString(uint256(f));
        if (fns[f].deep > 0) return string.concat(out, writeDeep(fns[f].kinds, fns[f].deep, d));
        for (uint256 i; i * 2 < fns[f].kinds.length; i++) {
            uint256 word;
            assembly { word := mload(add(add(d, 36), mul(i, 32))) }
            out = string.concat(out, ",", fns[f].kinds[i * 2] == "a" ? person(word) : fns[f].kinds[i * 2] == "s" ? "text" : vm.toString(word));
        }
    }

    function tiny(uint8 f, address who) private view returns (bytes memory d) {
        d = data(f, who, 0, true);
        if (fns[f].deep > 0) return d;
        for (uint256 i; i * 2 < fns[f].kinds.length; i++) if (fns[f].kinds[i * 2] == "u") assembly { mstore(add(add(d, 36), mul(i, 32)), 1) }
    }

    /// Makes the arguments. plain: what an ordinary user would write. Otherwise a value that often leads somewhere.
    function data(uint8 f, address who, uint256 r, bool ordinary) private view returns (bytes memory d) {
        bytes memory kinds = fns[f].kinds;
        if (fns[f].deep > 0) return dataDeep(f, who, r, ordinary);
        uint256 n = kinds.length / 2;
        uint256 texts;
        for (uint256 i; i < n; i++) if (kinds[i * 2] == "s") texts++;
        d = new bytes(4 + n * 32 + texts * 64);
        bytes4 id = fns[f].id;
        assembly { mstore(add(d, 32), id) }
        uint256 tail = n * 32;
        for (uint256 i; i < n; i++) {
            bytes1 kind = kinds[i * 2];
            if (kind == "s") {
                assembly { mstore(add(add(d, 36), mul(i, 32)), tail) mstore(add(add(d, 36), tail), 1) mstore(add(add(d, 68), tail), shl(248, 0x78)) }
                tail += 64;
                continue;
            }
            uint256 word = single(kind, uint8(kinds[i * 2 + 1]), uint256(keccak256(abi.encode(r, i))), who, ordinary);
            assembly { mstore(add(add(d, 36), mul(i, 32)), word) }
        }
    }

    function single(bytes1 kind, uint256 size, uint256 x, address who, bool ordinary) private view returns (uint256 word) {
        if (kind == "a") return uint160(ordinary ? who : [who, who, who, target, COIN, OWNER, address(saver), address(0)][x % 8]);
        if (kind == "b") return ordinary ? 1 : x % 2;
        if (kind == "h") return x % 3 == 0 ? 0 : uint256(bytes32(x)) >> (256 - size * 8) << (256 - size * 8);
        word = ordinary ? 1 ether : number(x, who);
        uint256 top = kind == "i" ? 2 ** (size * 8 - 1) - 1 : size == 32 ? type(uint256).max : 2 ** (size * 8) - 1;
        if (word > top) word = x % 4 == 0 ? top : word % (top + 1);
    }

    /// Arguments with lists and structs. All lists of one call are equally long, because functions compare their lengths, and often every entry is the same: paying twice for one entry is a common bug.
    function dataDeep(uint8 f, address who, uint256 r, bool ordinary) private view returns (bytes memory d) {
        uint256 x = uint256(keccak256(abi.encode(r, "lists")));
        Make memory m = Make(who, ordinary, x % 2 == 0, ordinary ? 1 : [uint256(1), 2, 2, 3, 0][(x >> 8) % 5]);
        (d, , ) = group(fns[f].kinds, 0, fns[f].deep, r, false, m);
        d = bytes.concat(fns[f].id, d);
    }

    /// Several values one after the other, as in a struct. again: the same kind n times, as in a list.
    function group(bytes memory k, uint256 at, uint256 n, uint256 r, bool again, Make memory m) private view returns (bytes memory out, bool moves, uint256 end) {
        bytes[] memory parts = new bytes[](n);
        bool[] memory apart = new bool[](n);
        uint256 head;
        end = at;
        for (uint256 i; i < n; i++) {
            (parts[i], apart[i], end) = value(k, again ? at : end, uint256(keccak256(abi.encode(r, again && m.same ? 0 : i))), m);
            head += apart[i] ? 32 : parts[i].length;
            if (apart[i]) moves = true;
        }
        if (n == 0) end = past(k, at);
        bytes memory tail;
        for (uint256 i; i < n; i++) {
            if (apart[i]) { out = bytes.concat(out, bytes32(head + tail.length)); tail = bytes.concat(tail, parts[i]); }
            else out = bytes.concat(out, parts[i]);
        }
        out = bytes.concat(out, tail);
    }

    function value(bytes memory k, uint256 at, uint256 x, Make memory m) private view returns (bytes memory out, bool moves, uint256 end) {
        bytes1 kind = k[at];
        uint256 size = uint8(k[at + 1]);
        if (kind == "s") return (abi.encodePacked(uint256(1), bytes32("x")), true, at + 2);
        if (kind == "l") { (out, , end) = group(k, at + 2, m.many, x, true, m); return (bytes.concat(bytes32(m.many), out), true, end); }
        if (kind == "f") return group(k, at + 2, size, x, true, m);
        if (kind == "t") return group(k, at + 2, size, x, false, m);
        return (abi.encode(single(kind, size, x, m.who, m.ordinary)), false, at + 2);
    }

    /// Where the next kind starts.
    function past(bytes memory k, uint256 at) private pure returns (uint256) {
        bytes1 kind = k[at];
        uint256 n = kind == "l" || kind == "f" ? 1 : kind == "t" ? uint8(k[at + 1]) : 0;
        at += 2;
        for (; n > 0; n--) at = past(k, at);
        return at;
    }

    /// How many words a value takes up in the first part of a call, and whether it lies further back.
    function words(bytes memory k, uint256 at) private pure returns (uint256 n, bool moves) {
        bytes1 kind = k[at];
        if (kind == "s" || kind == "l") return (1, true);
        if (kind != "f" && kind != "t") return (1, false);
        uint256 next_ = at + 2;
        for (uint256 i; i < uint8(k[at + 1]); i++) {
            (uint256 one, bool far) = words(k, next_);
            if (far) return (1, true);
            n += one;
            if (kind == "t") next_ = past(k, next_);
        }
    }

    function writeDeep(bytes memory k, uint8 n, bytes memory d) private view returns (string memory out) {
        uint256 at;
        uint256 place;
        for (uint256 i; i < n; i++) {
            bytes1 kind = k[at];
            uint256 word;
            assembly { word := mload(add(add(d, 36), mul(place, 32))) }
            out = string.concat(out, ",", kind == "l" || kind == "f" ? "list" : kind == "t" ? "struct" : kind == "s" ? "text" : kind == "a" ? person(word) : vm.toString(word));
            (uint256 size, ) = words(k, at);
            place += size;
            at = past(k, at);
        }
    }

    function person(uint256 word) private view returns (string memory) {
        return word == uint160(address(stranger)) ? "me" : word == uint160(target) ? "target" : word == uint160(COIN) ? "coin" : word == uint160(OWNER) ? "owner" : word == uint160(address(saver)) ? "saver" : "other";
    }

    function number(uint256 x, address who) private view returns (uint256 n) {
        uint256 k = x % 12;
        x >>= 8;
        if (k < 5 && asks.length > 0) { (, n) = ask(abi.encodeWithSelector(asks[x % asks.length], who)); return n; }
        if (k == 5 && totals.length > 0) { (, n) = ask(abi.encodeWithSelector(totals[x % totals.length])); return n; }
        if (k == 6) return target.balance;
        if (k == 7) return Coin(COIN).balanceOf(target);
        if (k == 8) return 1;
        if (k == 9) return x % 8 == 0 ? type(uint256).max : 0;
        if (k == 10) return x % 5;
        return 1 ether;
    }
}
