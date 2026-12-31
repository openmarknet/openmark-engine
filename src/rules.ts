// Text checks that read code and never run it. Every repeat in a pattern follows a fixed word, so hostile input cannot stall them. Each file also has a time limit of its own.
import type { Severity } from "./score.ts";
import type { SourceFile } from "./manifest.ts";

export type Hit = { rule: string; line: number };
type Rule = { rule: string; title: string; severity: Severity; fix: string; pattern: RegExp; anyFile?: true };
export const RULES_VERSION = "5";

/** What a tool found, in plain words: problem, then fix. */
const PLAIN: Record<string, [title: string, fix: string]> = {
  "storage-mixed-up": ["Foreign code runs on storage with another order", "Declare the same stored values in the same order in both contracts, and let a test compare them."],
  "storage-moved": ["A newer version moves values in storage", "Keep every old value where it is and add new ones at the end."],
  "rounds-for-caller": ["An amount is rounded down in favour of the caller", "Round up whatever a person owes, and round down whatever a person gets."],
  "marker-not-checked": ["Something is marked as done, but the mark is never checked", "Check the mark at the start of the function, so it works only once."],
  "forgotten-marker": ["A sum that was already paid can be paid a second time", "Check the same mark in every function that pays this sum."],
  "loose-marker": ["The number that is marked as used is not part of the proof", "Put this number into the hash that is proven or signed."],
  "old-price": ["Nobody checks how old a price is", "Refuse a price that is older than the feed should ever be."],
  "thin-price": ["The price comes from what a trading pool holds at this moment", "Use an average over time or an outside price feed, because one large trade can move this price."],
  "counts-deposits": ["Deposits are counted as rewards", "Subtract the deposits from the balance before sharing out what is new."],
  "rewards-new-money": ["New money earns rewards for a time when it was not there", "Work out the reward first, then add the deposit."],
  "loan-as-deposit": ["A borrower can pay a loan back as a deposit of their own", "Refuse deposits while a loan is running, with one lock for both functions."],
  "one-blocks-all": ["One person who refuses a payment can block everybody", "Write down what each person is owed and let them collect it themselves."],
  "endless-list": ["Anyone can make a list longer until the loop over it no longer works", "Set an upper limit for the list, or work through it in parts."],
  "empty-signer": ["A broken signature can pass as a real one", "Refuse the address zero, which is what a broken signature gives."],
  "signature-again": ["One signature can be used many times", "Put a counter into the signed message, and raise it with every use."],
  "signature-elsewhere": ["A signature for one contract or chain also works in another", "Put the address of the contract and the number of the chain into the signed message."],
  "open-power": ["Anyone can change who is in charge or which code runs", "Let only the present owner call this function, and let a setup run only once."],
  "open-list": ["Anyone can give rights to any address", "Let only the owner add people to this list."],
  "untrusted-call-target": ["The caller decides which contract gets called and with what", "Allow only contracts and functions from a list that the owner keeps. If this contract never holds money or approvals, this may be what you want."],
  "missing-access-control": ["Anyone can change a setting that decides about money, or send tokens away", "Let only the owner call this function. If the contract never keeps tokens between two calls, this may be what you want."],
  "guessable-chance": ["A random number is made from values that everybody can see", "Use a source of randomness that block makers cannot influence."],
  "trusts-amount": ["The contract trusts the amount that was asked for, not the amount that arrived", "Compare the balance before and after the payment, because some tokens keep a fee."],
  "first-deposit": ["The first saver can take part of the next deposit", "Add virtual shares, lock at least 1,000 shares at the first deposit, or count deposits in a variable instead of reading the live balance."],
  "test-aware": ["The contract can find out that it runs in a test", "Remove the calls to the address of the test tools. On a real chain nothing is there, so code that asks can act differently from what a test shows."],
  "abiencoderv2-array": ["A compiler bug can store this list wrongly", "Use a newer compiler version."],
  "arbitrary-send-erc20": ["Anyone can move tokens that belong to somebody else", "Take tokens from msg.sender only."],
  "arbitrary-send-erc20-permit": ["Anyone can move tokens of a person who signed a permit", "Take tokens only from the person who sends the transaction."],
  "arbitrary-send-eth": ["Anyone can choose where the contract's money goes", "Let only the owner choose where the money goes."],
  "array-by-reference": ["A function changes a copy of a list, not the list itself", "Pass the list as storage."],
  "encode-packed-collision": ["Two different inputs can give the same hash", "Use abi.encode instead of abi.encodePacked."],
  "incorrect-shift": ["The two values of a bit shift are swapped", "Put the value and the shift amount in the right order."],
  "multiple-constructors": ["The contract has two constructors", "Keep one constructor."],
  "name-reused": ["Two contracts share one name, so one may be ignored", "Give each contract its own name."],
  "protected-vars": ["A protected value can be changed without its check", "Add the missing access check to this function."],
  "public-mappings-nested": ["A public getter returns wrong data in this compiler version", "Use a newer compiler version."],
  "rtlo": ["A hidden character makes the code read differently from what it does", "Remove the hidden character."],
  "shadowing-state": ["Two stored values share one name", "Rename one of them, or remove it."],
  "suicidal": ["Anyone can destroy the contract", "Remove selfdestruct, or allow only the owner to use it."],
  "uninitialized-state": ["A stored value is used but never set", "Set the value before it is used."],
  "uninitialized-storage": ["A storage pointer is used before it points anywhere", "Point it at the right place before using it."],
  "unprotected-upgrade": ["Anyone can take over the upgradeable contract", "Block the setup function on the logic contract itself."],
  "controlled-array-length": ["A caller can set the length of a stored list", "Change the list with push and pop only."],
  "controlled-delegatecall": ["A caller can choose which code runs with this contract's storage", "Allow only fixed, reviewed targets for delegatecall."],
  "delegatecall-loop": ["One payment can be counted several times in a loop of delegatecalls", "Do not use delegatecall in a loop inside a payable function."],
  "incorrect-exp": ["A bit operation is used where a power was meant", "Use ** for powers. ^ means something else."],
  "incorrect-return": ["An assembly return ends the whole call too early", "Use leave if only this function should end."],
  "msg-value-loop": ["One payment is counted again on every turn of a loop", "Read msg.value once, before the loop, and share it out."],
  "reentrancy-eth": ["The contract pays before it updates the balance", "Change the balance before sending the money."],
  "return-leave": ["An assembly block ends the function where a return was meant", "Use return if the whole call should end."],
  "storage-array": ["A compiler bug can store negative numbers wrongly", "Use a newer compiler version."],
  "unchecked-transfer": ["The contract does not check whether a token payment worked", "Check the result, or use a safe transfer helper."],
  "weak-prng": ["A random number can be predicted or steered", "Use a source of randomness that block makers cannot influence."],
  "domain-separator-collision": ["A token function clashes with the one used for signed permits", "Rename the function."],
  "enum-conversion": ["A number can become a choice that does not exist", "Check the number before converting it."],
  "erc20-interface": ["The token does not follow the ERC-20 standard", "Use the exact return types from the standard."],
  "erc721-interface": ["The token does not follow the ERC-721 standard", "Use the exact return types from the standard."],
  "incorrect-equality": ["A check needs an exact value that others may be able to change", "Use a range (at least, at most) instead of an exact match."],
  "locked-ether": ["Money can come in but never leave", "Add a way to take money out, or do not accept it."],
  "mapping-deletion": ["Deleting this record leaves part of it behind", "Clear the inner mapping separately."],
  "pyth-deprecated-functions": ["The contract uses price functions that are out of date", "Use the current price functions."],
  "pyth-unchecked-confidence": ["A price is used without checking how certain it is", "Reject prices with a wide confidence range."],
  "pyth-unchecked-publishtime": ["A price is used without checking how old it is", "Reject prices that are too old."],
  "shadowing-abstract": ["A stored value hides one with the same name in a base contract", "Rename one of them, or remove it."],
  "tautological-compare": ["A value is compared with itself", "Compare it with the value that was meant."],
  "tautology": ["A check always gives the same answer", "Correct the check, or remove it."],
  "write-after-write": ["A value is overwritten before anyone uses it", "Remove the first write, or use its value."],
  "boolean-cst": ["A fixed true or false is used as a condition", "Replace it with the check that was meant."],
  "chronicle-unchecked-price": ["A price is used without checking that it is valid", "Check the price before using it."],
  "constant-function-asm": ["A function marked as read-only contains assembly that may write", "Remove the mark, or the write."],
  "constant-function-state": ["A function marked as read-only changes stored values", "Remove the mark, or the change."],
  "divide-before-multiply": ["Dividing before multiplying loses part of the amount", "Multiply first, then divide."],
  "gelato-unprotected-randomness": ["Anyone can ask for the random number", "Allow only trusted callers to request it."],
  "out-of-order-retryable": ["Messages to the other chain can arrive in the wrong order", "Make each message work whatever the order."],
  "reentrancy-no-eth": ["The contract calls out before it updates its records", "Update the records before calling another contract."],
  "reused-constructor": ["A base contract is set up twice with different values", "Set it up in one place."],
  "tx-origin": ["Access is decided by tx.origin", "Compare msg.sender with the owner instead of tx.origin."],
  "unchecked-lowlevel": ["The contract does not check whether a call worked", "Check the result of the call."],
  "unchecked-send": ["The contract does not check whether a payment worked", "Check the result of the payment."],
  "uninitialized-local": ["A local value is used before it is set", "Set the value first."],
  "unused-return": ["The answer of another contract is ignored", "Use the answer, or say in the code why it does not matter."],
  "chainlink-feed-registry": ["The contract uses a price registry that exists on Ethereum mainnet only", "Check that the contract runs on that chain only."],
  "incorrect-modifier": ["A failed check returns empty data instead of stopping", "Revert when the check fails."],
  "optimism-deprecation": ["The contract uses an Optimism function that is out of date", "Use the current function."],
  "shadowing-builtin": ["A name hides one that belongs to Solidity", "Choose another name."],
  "shadowing-local": ["A local name hides a stored value or function", "Choose another name."],
  "uninitialized-fptr-cst": ["The constructor calls a function pointer that is not set", "Set the pointer first."],
  "variable-scope": ["A value is used before the line that declares it", "Declare it first."],
  "void-cst": ["The constructor calls a base constructor that does not exist", "Remove the call."],
  "calls-loop": ["One failing call can block the whole loop", "Let each person collect their own payment."],
  "events-access": ["A change of who is in charge is not announced", "Emit an event when this value changes."],
  "events-maths": ["A change of an important number is not announced", "Emit an event when this value changes."],
  "incorrect-unary": ["A sign is glued to the wrong side of an equals sign", "Write += or -= if that was meant."],
  "missing-zero-check": ["An address can be left empty by mistake", "Refuse the zero address."],
  "reentrancy-benign": ["The contract calls out before it updates a less important record", "Update the records before calling another contract."],
  "reentrancy-events": ["An event is sent after calling another contract, so events can be out of order", "Emit the event before the call."],
  "return-bomb": ["A called contract can use up all the gas with a huge answer", "Limit how much of the answer is read."],
  "timestamp": ["A decision depends on the block time, which block makers can shift a little", "Do not rely on exact seconds."],
};
/** The rules of our own logic check, and which weaker words of other tools they replace on the same line. */
export const LOGIC_RULES: Record<string, string[]> = {
  "storage-mixed-up": ["controlled-delegatecall", "delegatecall"], "storage-moved": [], "rounds-for-caller": ["divide-before-multiply"], "marker-not-checked": [], "forgotten-marker": [], "loose-marker": [], "old-price": ["unused-return"], "thin-price": [], "counts-deposits": [], "rewards-new-money": [],
  "loan-as-deposit": [], "one-blocks-all": ["calls-loop"], "endless-list": [], "empty-signer": [], "signature-again": [], "signature-elsewhere": [], "open-power": [], "open-list": [], "untrusted-call-target": [], "missing-access-control": [], "guessable-chance": [], "trusts-amount": [],
};
/** What the stress test can see. It shows that something happened in a test copy, not whether the owner wanted it. */
export const STRESS_RULES = {
  1: { rule: "stranger-profit", severity: "high", title: "A stranger can take out more than they put in", fix: "Find the step where the contract pays too much, and fix that function. If the contract is meant to give money away, this may be what you want." },
  2: { rule: "takeover", severity: "high", title: "A stranger can become the owner", fix: "Let only the current owner call this function, and let the setup run only once." },
  3: { rule: "free-tokens", severity: "medium", title: "A stranger gets tokens without paying", fix: "Allow only the right callers. If anyone may claim these tokens, this may be what you want." },
  4: { rule: "saver-gets-nothing", severity: "high", title: "A saver can pay and get nothing for it", fix: "Refuse a deposit that would give the saver zero shares, and do not let direct payments change the share price." },
  5: { rule: "late-reward", severity: "medium", title: "Someone who comes late can take what others have earned", fix: "Work out what everybody has earned before new money comes in. If this payment is a thank-you for calling the function, it may be what you want." },
  6: { rule: "sum-mismatch", severity: "medium", title: "All balances together are more than the total supply", fix: "Change the balance and the total in the same step, and read a balance again after the other one was written." },
  7: { rule: "saver-loses", severity: "medium", title: "A stranger can make a saver lose a deposit", fix: "Let nobody but the saver change their share, and let no stranger close the way out." },
} as const;
/** What the token test can see. A power is a fact about the code and no proof of bad intent, so the words name the power and never the person. */
export const TOKEN_RULES = {
  blocked: { rule: "token-cannot-sell", severity: "high", title: "A buyer cannot sell this token", fix: "Remove the rule that refuses the sale. Our exchange is a simple copy, so first check whether the token needs something it does not have." },
  later: { rule: "token-sale-ends", severity: "high", title: "Selling stops by itself after some time", fix: "Remove the condition that refuses sales after a certain time." },
  costly: { rule: "token-costly-sale", severity: "medium", title: "A sale costs the seller a large part of the tokens", fix: "Lower the fee and write a fixed upper limit into the code." },
  after: { rule: "token-power-stays", severity: "high", title: "The owner keeps power after giving up ownership", fix: "Let every special function check the same owner, so that giving up ownership ends all of them." },
  1: { rule: "token-stop-selling", severity: "medium", title: "The owner can stop everyone from selling", fix: "Remove this switch, or make sure that it can only ever open trading." },
  2: { rule: "token-block-wallet", severity: "medium", title: "The owner can stop a single wallet from selling", fix: "Remove the block list, or give its control to several people with a waiting time." },
  3: { rule: "token-raise-fee", severity: "medium", title: "The owner can make selling very expensive", fix: "Write a fixed upper limit for the fee into the code." },
  4: { rule: "token-take", severity: "medium", title: "The owner can take tokens out of a buyer's wallet", fix: "Remove this function. Only the holder should be able to move tokens." },
  11: { rule: "token-take-pool", severity: "medium", title: "The owner can take tokens out of the trading pool", fix: "Remove this function. Only the pool should be able to move its tokens." },
} as const;
/** A tool may learn a new check before we do. Then we say what we know, never the tool's own name for it. */
export function plain(rule: string): { title: string; fix: string } {
  const [title, fix] = PLAIN[rule] ?? ["A tool marked this line, and nobody has explained it yet", "Ask a reviewer to look at this line."];
  return { title, fix };
}
export const isExplained = (rule: string) => Object.hasOwn(PLAIN, rule);

const RULES: Rule[] = [
  { rule: "tx-origin", title: "Access is decided by tx.origin", severity: "medium", fix: "Compare msg.sender with the owner instead of tx.origin.", pattern: /\btx\s*\.\s*origin\b/g },
  { rule: "selfdestruct", title: "The contract can destroy itself", severity: "medium", fix: "Remove selfdestruct, or prove that only a trusted role can reach it.", pattern: /\bselfdestruct\s*\(/g },
  { rule: "delegatecall", title: "Code from another address runs with this contract's storage", severity: "medium", fix: "Allow only fixed, reviewed targets for delegatecall.", pattern: /\.\s*delegatecall\s*[({]/g },
  { rule: "floating-pragma", title: "The compiler version is not fixed", severity: "low", fix: "Pin one exact compiler version.", pattern: /\bpragma\s+solidity\s*[\^>~]/g },
  { rule: "secret-private-key", title: "A private key is stored in the code", severity: "high", fix: "Treat the key as leaked: replace it, then load it from a secret store.", anyFile: true, pattern: /-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----|\bprivate_?key["']?\s{0,4}(?::=|=>|:[&\w<>\[\] ]{1,24}=|[:=])\s{0,4}["'`]?(?:0x)?[0-9a-f]{64}\b/gi },
  { rule: "secret-access-key", title: "An AWS access key is stored in the code", severity: "high", fix: "Treat the key as leaked: replace it, then load it from a secret store.", anyFile: true, pattern: /\bAKIA[0-9A-Z]{16}\b/g },
];
export const ruleInfo = new Map(RULES.map(r => [r.rule, r]));

const LINE_END = /[\n-\r\x85\u2028\u2029]/g;
/** Blanks comments and strings but keeps every line break, so line numbers stay right. With keepText the strings stay and only comments go. */
export function blankComments(code: string, keepText = false): string {
  const out: string[] = [];
  let i = 0, from = 0;
  const blank = (end: number) => { out.push(code.slice(from, i), code.slice(i, end).replace(/[^\n]/g, " ")); i = from = end; };
  while (i < code.length) {
    const c = code.charCodeAt(i), next = code.charCodeAt(i + 1);
    // The compiler ends a // comment at any of these, so code after an odd line break must not hide here.
    if (c === 47 && next === 47) { LINE_END.lastIndex = i; blank(LINE_END.exec(code)?.index ?? code.length); }
    else if (c === 47 && next === 42) { const e = code.indexOf("*/", i + 2); blank(e < 0 ? code.length : e + 2); }
    else if (c === 34 || c === 39) {
      let e = i + 1;
      while (e < code.length && code.charCodeAt(e) !== c && code.charCodeAt(e) !== 10) e += code.charCodeAt(e) === 92 ? 2 : 1;
      const end = Math.min(code.charCodeAt(e) === c ? e + 1 : e, code.length);
      if (keepText) i = end; else blank(end);
    } else i++;
  }
  out.push(code.slice(from));
  return out.join("");
}

// "tx.origin == msg.sender" asks whether a wallet calls directly. It gives nobody any rights, so it is no finding. A comparison with an owner still is one.
const SENDER_AFTER = /^\s{0,20}[=!]=\s{0,20}msg\s{0,5}\.\s{0,5}sender\b(?!\s{0,5}[.[(])/, SENDER_BEFORE = /(?:^|[^\w.\s]\s{0,20}|\breturn\s{1,20})msg\s{0,5}\.\s{0,5}sender\s{0,20}[=!]=\s{0,20}$/;
const onlyAsks = (text: string, at: number, end: number): boolean => SENDER_AFTER.test(text.slice(end, end + 80)) || SENDER_BEFORE.test(text.slice(Math.max(0, at - 80), at));
/** The time for one file. */
export const FILE_LIMIT = { ms: 2000 };
/** A file that is not finished in time throws an error that carries what was found so far as "hits", so nobody can take a part for the whole. */
export function scan({ path, content }: SourceFile): Hit[] {
  const solidity = path.endsWith(".sol"), hits: Hit[] = [], end = performance.now() + FILE_LIMIT.ms, inTime = () => { if (performance.now() > end) throw Object.assign(new Error("this file takes too long to read"), { hits }); };
  const clean = solidity ? blankComments(content) : "";
  for (const r of RULES) {
    if (!r.anyFile && !solidity) continue;
    const text = r.anyFile ? content : clean;
    // The place of the next line break is kept, so a long line is searched once and not again for every match.
    let line = 1, last = 0, next = text.indexOf("\n"), seen = 0;
    inTime();
    for (const m of text.matchAll(r.pattern)) {
      if (++seen % 256 === 0) inTime();
      if (r.rule === "tx-origin" && onlyAsks(text, m.index, m.index + m[0].length)) continue;
      while (next >= 0 && next < m.index) { line++; next = text.indexOf("\n", next + 1); }
      if (line !== last) hits.push({ rule: r.rule, line: (last = line) });
    }
  }
  return hits;
}

const KEY_BLOCK = /-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,20}PRIVATE KEY-----|$)/g;
const SECRET = /\b(?:0x)?[0-9a-fA-F]{64}\b|\bAKIA[0-9A-Z]{16}\b/g;
/** Takes keys out but keeps line breaks, so a whole key block vanishes and line numbers stay right. */
export const redact = (text: string) => text.replace(KEY_BLOCK, m => "[redacted]" + m.replace(/[^\n]/g, "")).replace(SECRET, "[redacted]");

/** Takes the lines, not the text, so a file with many findings is cut up only once. */
export function evidence(lines: string[], line: number): string {
  const from = Math.max(0, line - 3);
  return lines.slice(from, line + 2).map((l, i) => `${from + i + 1}  ${l.slice(0, 200)}`).join("\n");
}
