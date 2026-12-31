# OpenMark engine

The engine behind [OpenMark](https://openmark.net) reads a software project, attacks it in a closed sandbox and writes a signed report. The report states what was checked, what was proven and what was left out. Smart contracts written in Solidity are supported first.

No outside expert has audited this engine yet. A report is a record of the checks that ran on one version of the code, and it does not guarantee that the code has no other weakness.

## What it checks

| Check | What it does | Runs your code |
|---|---|---|
| Text checks | Reads every file for known mistakes and for keys left in the code | No |
| Slither | Runs the static analyser [Slither](https://github.com/crytic/slither) | Compiles it |
| First deposit check | Follows how a vault turns deposits into shares | Compiles it |
| Logic check | Looks for mistakes that follow from the rules of a contract, such as an old price, a signature that works twice or a payment without a lasting record | Compiles it |
| Own tests | Runs the tests that come with the project | Yes |
| Deliberate mistakes | Breaks the code in small ways and reports whether the project's own tests notice | Yes |
| Stress test | Lets an attacker play random moves against every contract | Yes |
| Attack attempts | Aims the attacker at the functions around every serious lead | Yes |
| Repeated attack | Plays an attack that worked on an earlier version against the new one | Yes |
| Token test | Buys, sells and moves a token, and looks for special powers of its owner | Yes |
| Attack test | Runs an attack we wrote for one of our own test contracts | Only our own code |
| AI review | Four separate readings claim weaknesses, a second model tries to refute each claim, and a judge decides | No |

A check that did not run is listed as not run, together with the reason. It is never shown as a clean result.

## Try it

You need Node 22.18 or newer. The text checks work without any other tool.

```
npm ci
node src/cli.ts audit path/to/project
```

The report is saved in the folder `reports`, as a page and as a JSON file. The first run creates a signing key in `data/signing.pem`. Keep this file private.

Without the sandbox described below, only the text checks run on your project. The report then lists the other checks as not run and contains no score.

The six pairs of test contracts need Slither 0.11.4, solc 0.8.35 and forge 1.11.0 on your computer:

```
node src/cli.ts bench
```

## The sandbox

Compiling an unknown project means running an unknown program. The engine therefore refuses to compile submitted code until it has a sandbox. This is a Linux machine of its own on which every job gets a fresh [gVisor](https://gvisor.dev) box without a network.

1. Take an empty x86-64 server with Ubuntu, because the scripts change the system.
2. Run `box/install.sh` as root, and then `box/versions.sh box`.
3. Copy `box/run.py` to `/sandbox/run` and make it executable.
4. Write a small program on your own computer that passes a job on, for example `exec ssh sandbox /sandbox/run "$@"`.
5. Put the full path of this program into `OPENMARK_BOX`.

`box/install.sh` compares gVisor, Foundry and solc with fixed checksums. gVisor is taken from its newest release, so the script stops when a newer one is out. Check the new release and enter its checksum before you go on.

## The AI review

Our instructions for the models are private and are not part of this repository. Everything else about the review is here: what the models receive, how their answers are checked and how much an answer may count. A claim has to quote a line that exists, it never counts for more than Medium, and no model can remove the result of a tool.

To use the review, write your own `reviewer.md`, `skeptic.md`, `judge.md` and the four files `look-money.md`, `look-control.md`, `look-prices.md` and `look-stuck.md`, and set the values listed at the top of `src/model.ts`. The code is then sent to the AI service you choose.

## Tests

```
npm test
npm run test:box
```

The first command needs no sandbox. The second one runs the test contracts and the break-out tests, and needs `OPENMARK_BOX`. Tests that cannot run are reported as skipped.

## Where to find things

| Place | Content |
|---|---|
| `src/rules.ts` | Text checks |
| `src/sandbox.ts`, `src/*.py`, `src/*.sol` | Everything that runs in the sandbox |
| `src/review.ts`, `src/model.ts` | AI review |
| `src/score.ts` | Score |
| `src/manifest.ts`, `verify/signature.js` | Fingerprint, signature and its check |
| `src/api.ts`, `src/store.ts`, `migrations` | Server and database |
| `box` | The sandbox |
| `benchmark` | Our test contracts. They contain bugs on purpose, so never deploy them |

The method is explained in the [documentation](https://docs.openmark.net).

## What stays private

We keep the instructions for the AI models, the code of our customers, our signing keys and the setup of our servers private. Details of a serious weakness that is still open are held back for up to 90 days.

## Licence

The engine is published under the GNU Affero General Public License, version 3. Files with their own licence line, such as the test contracts, follow that line.
