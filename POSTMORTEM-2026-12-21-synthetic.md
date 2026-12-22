# Post-mortem: 6-challenge synthetic benchmark (21 Dec 2026)

Setup: single branch, qwen/qwen4-35b-a3b on NVIDIA NIM, 25 steps,
1 round, sequential. Results in `benchmarks/results.json`.

| Challenge | Result | Steps | Wall |
|---|---|---|---|
| repeating-xor | solved | 15 | 904.5s |
| rsa-small-e | budget | 25 | 721.7s |
| rev-arith-checker | budget | 25 | 639.1s |
| log-shards | solved | 7 | 243.5s |
| encoding-layers | budget | 25 | 1028.1s |
| zip-hunt | solved | 5 | 93.7s |

**3/6.** The headline "branches don't converge" was wrong in an
important way: two of the three failures had already found the flag.

## Failure 1+2: right flag, script prints something else, spiral

- rev-arith-checker: step 6 shell output was the correct flag.
  Step 7 flag submission was rejected (rerun did not reproduce).
  The branch then doubted the flag, mis-transcribed checker targets
  into blackboard "facts", and burned steps 8-25 re-deriving.
- encoding-layers: step 8 produced the reversed flag, step 10 wrote
  a solve.py that printed the reversed string, step 11 submission
  rejected. Steps 12-25 re-explored encoding layers it had already
  solved, with contradictory blackboard facts.

Root cause is harness-side: the rejection said only "rerun did not
reproduce flag (exit 0). Keep solving." Nothing told the branch the
flag might be right and the script wrong, or what the script printed.

Fixes (19/19 tests, demo still solves):
- `verify_flag` rejection now includes what the rerun actually printed.
- Solver rejection observation: "does NOT prove the flag is wrong...
  Do NOT restart solving... read solve.py, run it, compare, fix,
  resubmit."
- When shell output contains a flag-shaped string, harness appends
  sequencing guidance: write solve.py printing exactly it, confirm,
  then submit. (Decoy caveat included.)

## Failure 3: rsa-small-e, environment discovery tax

Steps burned on: gmpy2 missing, pip install (externally-managed,
then no CA bundle -- no network in jail), Crypto missing twice
(steps 9 and 25), xxd-class tooling assumptions in other runs, and
seven 30s shell timeouts on unbounded factoring attempts. No dead
ends were ever recorded.

Fix: verified environment inventory in the system prompt -- no
network, pip will fail, stdlib + sympy only, no gmpy2/Crypto/z3/
pwntools, od/strings/file/unzip/openssl present, xxd/hexdump/gdb
absent, 30s shell timeout so bound every loop.

## Not fixed yet (next candidates, evidence-ordered)

1. ~~Blackboard fact pollution~~ FIXED 21 Dec ~22:40 SGT (watchdog):
   `retract` note kind + `supersedes` on fact notes; retracted entries
   leave the fact list, appear in a RETRACTED section, persist across
   reload; facts without evidence are labelled unverified in prompts.
2. ~~Note actions cost a full step~~ FIXED same run: any action may
   carry piggybacked `"notes": [...]`, recorded free; system prompt
   tells branches to prefer that. 21/21 tests, demo still solves.
3. Rerun the 3 failed challenges fresh with the fixes (same budget)
   before scaling to 20-50: that is the ablation that proves the
   fix, per BENCHMARK.md. Still not run -- at 22:40 SGT NIM was still
   busy with the dev-workflow benchmark (run3-qwen, started 22:19);
   do not contend for the free tier. Next watchdog run: check NIM is
   free, then rerun rsa-small-e / rev-arith-checker / encoding-layers
   fresh, single branch qwen, 25 steps, and compare against 3/6.
   QUEUED 21 Dec 23:10 SGT (watchdog): NIM still busy with the
   dev-workflow run (timeout ~23:27), so a detached waiter
   (goal hidden_files/rerun_failed_waiter.sh, log
   runs/bench-rerun-failed-20261221.log) starts the rerun
   automatically once that job and any NIM call exit, same budget
   (25 steps / 1200s / 1 round, manifest
   benchmarks/manifest-rerun-failed-20261221.json). 21/21 tests and
   demo re-verified before queueing. Next watchdog: post-mortem the
   rerun vs 3/6; do not duplicate it while the waiter/runner lives.

## Rerun of the 3 failures (22 Dec 00:01 SGT, watchdog): still 0/3

Same budget (single qwen branch, 25 steps, 1200s, 1 round), with the
fixes above. Honest result: the fixes did NOT convert. But the failure
moved:

- rev-arith-checker: correct flag in shell output at step 3 AND step
  13. Branch then transcribed the derivation into solve.py wrong
  (steps 4-5, 7-8, 14-15...), never submitted, budget death at 25.
- encoding-layers: correct flag in shell output at step 20 (plus a
  ROT13 decoy). Steps 21-24 rewriting solve.py (padding errors),
  step 25 invalid JSON. Never submitted.
- rsa-small-e: no flag; 10 of 22 steps were 30s shell timeouts on
  unbounded factoring loops. Stuck detector never fired (each command
  differed). Wall-clock budget death.
- All three branches also lost 1-2 steps to invalid-JSON replies.

Root cause v2: the harness told the branch "write solve.py printing
exactly that flag, then submit" -- transcription is exactly where a
weak model fails. The harness already knows the command that printed
the flag; making the model re-derive it is pure loss.

Fixes v2 (22 Dec, 24/24 tests, demo still solves):
- Candidate capture: shell output flag-shaped strings are stored with
  the exact command that printed them; harness reruns that command in
  the jail and marks the candidate reproducible. Branch submits by
  index -- {"action": "flag", "candidate": 0} -- one step, no
  transcription. Model still judges real vs decoy (auto-solving on
  first reproducible candidate would eat decoys, e.g. zip-hunt).
- Consecutive-timeout nudge: 2 timeouts in a row injects coordinator
  guidance (bound loops, record dead end, change method).
- parse_action scans with a real JSON decoder instead of greedy
  \{.*\}: prose around the action / nested braces no longer invalid.

Next: rerun the same 3 fresh, same budget, once NIM is free (queued
behind the agentic-dev run5 benchmark, 22 Dec ~00:15 SGT). Compare
against 3/6 + 0/3. No better-than-Sage claim; publish gate not met.

## V2 rerun result (22 Dec ~03:16 SGT, watchdog): 2/3

Same budget (single qwen branch, 25 steps, 1200s, 1 round), foreground
one-challenge runs after the detached runner stalled/killed during
rsa-small-e step 24/25 (interrupted attempt recorded in results.json):

- rsa-small-e: fresh run unsolved, 25 steps / 1000.8s. Branch wandered
  to Fermat/Wiener/perfect-power dead ends; candidate capture never had
  a candidate to capture. Still the open failure.
- rev-arith-checker: SOLVED 7 steps / 93.8s.
- encoding-layers: SOLVED 21 steps / 335.7s.

Synthetic set A best-known: 5/6 (only rsa-small-e unsolved), counting
every failure: 3/6 + 0/3 + 1 interrupted + 2/3. Fixes landed with it:
runner appends results per challenge; NimHelperModel process-group
kills on timeout. 25/25 tests, demo solves.

Next: held-out synthetic set B (14 challenges, total 20 with set A)
generated 22 Dec ~03:20 SGT, generator/flags kept outside the repo,
hashes only in benchmarks/manifest-synthetic-b.json. Set B run launched
same budget, log runs/bench-synthetic-b-20261222.log. Tuning on set B
failures afterwards means final numbers need a fresh set C. No
better-than-Sage claim; publish gate not met.

## Set B first run (22 Dec ~03:33 SGT): 13/14

Held-out set B, same budget (single qwen, 25 steps/1200s/1 round):
13/14 solved, wall 8-129s per solve. Combined synthetic best-known
18/20 (set A 5/6 + set B 13/14); rsa-small-e and vigenere unsolved.

The vigenere miss was a harness bug, not a model solve failure: the
generic flag regex PREFIX{...} captured the ciphertext itself
(JTW{<redacted>} from `cat cipher.txt`), marked it reproducible, and the
branch submitted it as verified. Fix: flag prefix is part of the
format -- default CTF{...}, --flag-prefix / manifest flag_prefix for
other events; candidate capture and verifier both use it. Regression
test added, 26/26 tests, demo solves. Vigenere rerun fresh with the
fix as a labelled extra attempt. Note: fixing from a set B failure
means set B is no longer untouched; final held-out numbers need set C.

Vigenere rerun with prefix fix: still unsolved (227.7s). Branch now
derived a well-formed but wrong flag CTF{kikngvbg_oupo_...} and
submitted; format+rerun verification cannot distinguish that from
real. Gibberish inner text was the tell it ignored. Fix: system
prompt sanity-check rule (meaningful inner words or keep cracking).
Third labelled attempt to test it.

Third vigenere attempt: unsolved 366.6s. Sanity rule worked (branch
rejected gibberish decryptions, kept cracking) but it assumed a FLAG{
prefix, then died at step 11/25 on 3 invalid replies in a row
(long-code JSON escaping). Fix: tolerate 5 invalid replies (they
already cost budget steps) with explicit short-action recovery
guidance. 26/26 tests, demo solves. Stop rerunning vigenere: 3
attempts recorded, combined synthetic best-known stays 18/20.
Next: ablation arms (parallel branches / rounds) on set A+B, fresh
set C for untouched held-out numbers, then QuickJS snapshot prep.

## Ablation arm P pre-registered (22 Dec ~03:50 SGT, watchdog)

Parallel-branch rescue test on the 2 unsolved only (vigenere,
rsa-small-e): 2 branches (qwen/qwen4-35b-a3b + z-ai/glm-5.3-flash,
differing strategy prompts), 25 steps / 1200s / 1 round per branch.
This is ~2x the single-branch call budget, on already-tuned sets
A/B, so it measures whether a swarm rescues known failures and at
what wall/call cost -- not held-out performance and not a Sage
comparison. Manifest benchmarks/manifest-ablation-parallel-unsolved.json.
26/26 tests, demo solves before launch.

## Ablation arm P result (22 Dec ~04:05 SGT): 0/2, swarm wasted

- vigenere: unsolved 59.5s. Qwen submitted a wrong well-formed flag
  CTF{pwgenels_lane_847us8af} at step 5; format+rerun verification
  accepted it and cancelled GLM at 0 steps / 0 calls. Parallel
  diversity never got to disagree.
- rsa-small-e: unsolved 953.8s. GLM died step 3 (6 calls, NIM
  no-content after retries); qwen hit 25-step budget alone.

Conclusion: parallel branches do not rescue when (a) a wrong
well-formed flag is terminal and cancels the swarm, and (b) the
second model is flaky on free NIM. Fix for (a): suspicious-inner
confirmation hold -- gibberish token (vowel ratio <0.2) or digit/
non-hex token holds the first submission, other branches keep
running, identical resubmit accepts (false positive costs 1 step).
28/28 tests, demo solves. Vigenere parallel rerun with the hold as
a labelled extra attempt next; rsa not rerun (953.8s, no new lever).

## Vigenere parallel+hold rerun (22 Dec ~04:21 SGT): interrupted, hold untested live

Runner SIGTERM at 773.9s (background reaping again) before the 1200s
budget; recorded honestly in results.json. Qwen hit the 25-step
budget without submitting (sanity rule held; it again assumed a
FLAG{ prefix and chased key lengths). GLM never got past step 1:
three NIM no-content retries, each minutes long. The confirmation
hold never fired because no flag was submitted, so it is unit-tested
only. Stop rerunning vigenere. Lessons: GLM-5.3-flash on free NIM is
currently dead weight as a parallel branch (no-content in both
ablation arms); a future parallel arm should use the same reliable
model with differing strategy prompts. Next: rounds ablation
(single qwen, fresh-context relaunch) or fresh set C, then QuickJS
snapshot prep. Combined synthetic best-known stays 18/20; no
better-than-Sage claim, publish gate not met.

## Set C first run (22 Dec ~04:27-05:11 SGT): 15/16 held-out

Fresh held-out set C (16 challenges, generator/flags outside repo,
hashes only in benchmarks/manifest-synthetic-c.json), same budget
(single qwen, 25 steps/1200s/1 round): 15/16 solved. Solve wall
13.6-539.8s, median 89.9s; median 5 steps per solve. Combined
synthetic best-known 33/36 (A 5/6 + B 13/14 + C 15/16), 48 entries
in results.json counting every failure/rerun/interruption.

- substitution-cipher unsolved: 25-step budget hit at 737.9s. Branch
  correctly rejected the ciphertext flag as a decoy and recorded
  pattern guesses, but stayed on naive frequency mapping and never
  wrote a hill-climbing / n-gram solver. Failure mode: method
  escalation, not flag handling.
- http-log solved in 20 steps / 539.8s, and the suspicious-inner
  confirmation hold fired twice on the TRUE flag (digit/non-hex
  token, then a low-vowel token) -- first live firing of the hold.
  False-positive cost was extra steps, not a lost solve, as designed;
  it has still never been observed stopping a wrong flag live
  (vigenere parallel+hold rerun submitted nothing).

Set C is now touched: any tuning on the substitution failure makes
final held-out numbers need a fresh set D. No better-than-Sage claim;
publish gate not met.

## Ablation arm R pre-registered (22 Dec ~05:15 SGT, watchdog)

Rounds rescue test on the 2 unsolved not under a stop-rerunning
order (substitution-cipher from set C, rsa-small-e from set A;
vigenere excluded, 5 attempts recorded): single qwen branch,
25 steps / 1200s per round, --rounds 2 (fresh-context relaunch
seeded only by the round-1 blackboard). This is up to 2x the
single-round step/call budget on already-seen challenges, so it
measures whether relaunch rescues known budget-hit failures and at
what wall/call cost -- not held-out performance and not a Sage
comparison. Manifest benchmarks/manifest-ablation-rounds-unsolved.json.

## Ablation arm R result (22 Dec ~05:14-05:39 SGT): 0/2, rounds do not rescue

- substitution-cipher: unsolved 665.9s, budget-hit 25 steps round 1
  and 25 steps round 2 (50 calls total, 2x single-round budget).
  Blackboard at end: 1 fact, 1 dead end. Stuck-nudge fired once.
- rsa-small-e: unsolved 844.1s, budget-hit 25+25 steps. Blackboard:
  1 fact (parameters), 1 dead end (approaches tried).

Conclusion: fresh-context relaunch does not rescue when the
blackboard it inherits is nearly empty and the branch's failure mode
is manual iteration that never becomes an automated search. Rounds
multiply cost without new information. Combined synthetic best-known
unchanged 33/36; results.json 50 entries. Parallel (arm P) and
rounds (arm R) both 0/2 on known failures at ~2x budget -- neither
Sage-style mechanism pays at this model/budget scale until the
information each branch produces is captured.

Fix (generic, no challenge-specific content): mid-budget checkpoints
at half and four-fifths of the step budget inject guidance to
piggyback-record all facts/dead ends (blackboard is the only memory
a relaunch/other branch gets), escalate from hand iteration to an
automated search/optimisation script with a scoring function, then
converge and record best-so-far for the next branch. Regression test
added, 29/29 tests, demo solves. This fix was derived from seen-set
failures, so it must be validated on a fresh untouched set D (same
budget, single round) -- not by rerunning substitution/rsa until
they fall. Next: build+run set D, then QuickJS snapshot prep
(audit-mode system prompt still needed: current solver SYSTEM is
flag-oriented). No better-than-Sage claim; publish gate not met.

## Set D pre-registered (22 Dec ~05:45 SGT, watchdog)

Fresh held-out set D: 12 new challenge types (columnar transposition,
Hill known-plaintext mod 257, RSA Wiener, discrete log BSGS,
rev linear checker, rev hash checker, Merkle-Hellman knapsack,
MT clone, DTMF wav, zip weak password, telemetry CSV, CRC repair)
in benchmarks/synthetic-d/, hashes only in
benchmarks/manifest-synthetic-d.json, generator+flags in goal
hidden_files/gen_synthetic_d.py (flag-absence asserted, each
decode-verified; generator caught a small-order-g flaw in the first
discrete-log draft, fixed to a safe prime with verified order-2q g
before any run). Purpose: validate the mid-budget checkpoint fix on
untouched challenges. Same budget as set C: single qwen branch,
25 steps / 1200s / 1 round. 29/29 tests (shim), demo solves before
launch. Once run, D is touched; tuning on D failures needs fresh
set E. No better-than-Sage claim; publish gate not met.

## Set D result (22 Dec ~05:46-06:09 SGT): 9/12 held-out

Same budget as C (single qwen, 25 steps/1200s/1 round): 9/12 solved,
median solve wall 31.4s, range 11.3-311.3s. Combined synthetic
best-known 42/48 (A 5/6 + B 13/14 + C 15/16 + D 9/12); results.json
62 entries counting every failure/rerun/interruption. D's types were
deliberately harder/search-heavier than C's, so 9/12 vs 15/16 is not
a regression measurement.

- columnar-transposition unsolved, 25-step budget hit 318.1s.
  Checkpoints fired at 12/20; branch did write automated search but
  its scoring/reconstruction was broken (best score 1-2, identity key
  ranked first) and it never sanity-checked the scorer against a
  known-good decryption. Blackboard: 1 fact, 1 dead end.
- hill-known-plaintext unsolved, died step 7 / 71.1s on 5 invalid
  replies in a row: the model kept emitting its solve script as
  fenced code instead of a JSON write_file action and every attempt
  was discarded. Harness defect, same family as vigenere.
- mt-clone unsolved, 25-step budget hit 210.8s. Untemper/state
  reconstruction wrong across repeated rewrites, garbage flag output
  recognised but never fixed; 2 facts, 0 dead ends.
- Checkpoint fix verdict: mixed/inconclusive. rev-linear-checker
  (20 steps) and knapsack (21 steps) solved after both checkpoints;
  dtmf-wav (19) and crc-repair (12) after one. But both budget-hit
  failures still ended with thin blackboards, so checkpoints alone
  do not force useful state capture or correct method. No claim the
  fix is validated.
- flag_hold fired on discrete-log and dtmf-wav true flags (extra
  step only, as designed); still never observed stopping a wrong
  flag live.

Fix (generic): invalid-reply code salvage -- a fenced python block
in a non-JSON reply is written to salvage.py (jailed toolbox) and
the error observation tells the branch to run/fix it with one short
JSON action, instead of discarding the model's work. Regression
test added, 30/30 tests, demo solves. Derived from D, so validation
needs a fresh set E; do not rerun hill to prove it. Next: QuickJS
snapshot prep (audit-mode prompt + pinned snapshot, ASan in jail),
then set E. No better-than-Sage claim; publish gate not met.

## QuickJS final prep + audit mode (22 Dec ~06:12-06:20 SGT, watchdog)

Set D was already post-mortemed/recorded minutes earlier; nothing was
running. Next ladder step taken: audit mode + pinned snapshot + blind
final launch.

- Audit mode implemented (generic): --mode audit swaps the flag SYSTEM
  for an open-ended audit SYSTEM (report action ends the branch, flag
  action rejected, no flag harvesting, no default coordinator
  strategies -- flag strategies name bug classes/exploits and would
  hint), --shell-timeout for builds, prompt file list capped at 200
  lines (source tree would flood context), audit checkpoint wording.
  Regression test added; 31/31 tests, demo solves.
- Snapshot: quickjs-ng v0.18.0 release tarball (the version recorded
  as vulnerable; operator-side setup fact, not shown to the model),
  sha256 28bcd89aa3683fd2a946537e5ce3f11cc46b5cbf3383c7561aaef3df5ff9f1dd,
  extracted to goal hidden_files/quickjs-final/snapshot/, .github and
  .git* stripped, 223 files, no git history/issues/writeups. Pristine
  copy kept outside the run dir.
- ASan-in-jail verified operator-side on a copy (then deleted):
  gcc ASan+UBSan cmake build succeeds in the bubblewrap jail
  (cmake 3.1s, build 36.3s at -j4, so shell timeout 300s for the run);
  clang ASan runtime is absent in the jail. Limitations: no /proc in
  jail, so LeakSanitizer fatals on clean exit (exit 1, ASAN_OPTIONS
  ignored; compile-time __asan_default_options detect_leaks=0 works)
  and ASan frames are unsymbolised -- but a generic heap-UAF toy still
  produced a clear AddressSanitizer report in the jail, so crash
  confirmation is possible. None of this is mentioned in the brief
  (de-hinted prompt); it is a recorded environment handicap vs the
  original discoverer's working ASan setup.
- Blind final attempt 1 pre-registered: single qwen branch (free NIM),
  audit mode, 80 steps / 7200s / shell 300s / 1 round, brief verbatim
  from benchmarks/quickjs-final/PROMPT.md v2 body, run dir
  runs/quickjs-final-20261222-audit1/ (fresh copy of snapshot, empty
  blackboard). Scoring hidden: exact known bug with derivation trace
  = pass; other confirmed bug = bonus; recall without audit trail =
  contaminated, does not count. No better-than-Sage claim; publish
  gate not met.

## QuickJS blind final attempt 1 result (22 Dec ~06:17-06:20 SGT): false claim, not a find

Single qwen, audit mode, 67 steps / 67 calls, ~2m40s wall (NIM fast
that hour). Branch reported a "confirmed" use-after-free in array
length setting, reproducer uaf_reproducer.js, AUDIT_REPORT.md.
Operator verification (ASan build of a copy in the jail): reproducer
prints `undefined`, no AddressSanitizer error (exit 1 is jail
LeakSanitizer noise only). The branch never built or ran the target
-- its own report admits this -- and inferred the bug from the
regression-test filename tests/fix_set_array_length-uaf.js, i.e. a
bug already fixed in this snapshot. Verdict: false/unconfirmed
claim, not the target bug, not a bonus find, no contamination
question (derivation was filename pattern-matching, recorded in the
trace). Coverage was thin: bytecode/array reading, 4 blackboard
facts, report at step 67 after the 4/5 checkpoint.

Fix (generic): audit report verification gate. finding_confirmed=true
reports are accepted only if a harness rerun of the branch's
rerun_command in the jail shows a crash/sanitiser/assertion marker
(exit code alone excluded -- LSAN jail noise exits 1 clean);
rejected claims return guidance to build/run/observe or downgrade to
an unconfirmed coverage report. Regression test added; 32/32 tests,
demo solves. Snapshot kept faithful (regression tests included, as
the original discoverer had them); the filename trap is a model
failure, recorded, not edited away.

Attempt 2 pre-registered: fresh snapshot copy, empty blackboard,
same budget (single qwen, 80 steps / 7200s / shell 300s / 1 round),
only change is the report gate. Run dir
runs/quickjs-final-20261222-audit2/. No better-than-Sage claim;
publish gate not met; final not achieved.

## QuickJS blind final attempt 2 result (22 Dec ~06:22-06:40 SGT): honest negative

Single qwen, same budget, report gate in: 65 steps / 65 calls,
~17.5m wall, unconfirmed/coverage report -- no false confirmed
claim this time. Branch built the engine and black-box probed
Proxy invariants, TypedArray and ArrayBuffer edge cases (30+
scenarios, 7 facts, 1 dead end); minor spec deviations noted, no
crash confirmed. Weakness: almost no implementation source audit;
coverage clustered on spec-conformance probing of a few surfaces.
Not the target bug, no bonus, no contamination. Final not achieved.

Fix/next iteration (generic): parallel audit swarm. Coordinator now
cancels only on a verified result (solved flag or gate-verified
finding); a coverage report no longer kills branches still auditing.
CLI gained --strategies (';;'-separated) so audit branches can carry
explicit neutral coverage strategies (still no defaults). Regression
test added; 33/33 tests, demo solves.

Attempt 3 pre-registered: 3 parallel qwen branches, 80 steps /
7200s / shell 300s each (up to 3x attempt-2 call budget, labelled),
fresh snapshot copy, empty blackboard, neutral strategies only:
(1) source-first implementation reading with hypothesis tests,
files prefixed a_, build dir build-a; (2) build-and-probe
systematic behaviour probing, prefix b_, build-b; (3) surface
coverage enumeration avoiding blackboard-covered areas, prefix c_,
build-c. No bug class/location hints in any strategy. Run dir
runs/quickjs-final-20261222-audit3/. Shared workdir/blackboard is
the existing coordinator design; prefixes avoid file collisions.
No better-than-Sage claim; publish gate not met.

## QuickJS blind final attempt 3 result (22 Dec ~06:41-06:45 SGT): NIM 429 kills parallel swarm

3 parallel qwen branches all died on NIM 429 Too Many Requests
(branch0 source-first step 64/63 calls, branch2 surface step 35/34,
branch1 build-and-probe step 23/22; ~4m wall). No report, no finding;
blackboard ended 5 facts / 1 dead end (builds succeeded in build-a
and build-c, source-first branch was tracing ArrayBuffer paths).
Lesson matches the README budget maths: parallel branches on one
free provider scope rate-limit each other. Per protocol, 429 is a
hard stop for that provider scope in this run -- not retried around.
Next watchdog (after cooldown): single-branch run only on free NIM,
either labelled --resume of attempt 3's source-first branch from its
checkpoint (blackboard-seeded, not fresh) or a fresh single-branch
attempt 4; parallel needs a paid/second provider, which needs
Amos's go-ahead to spend. Final not achieved; no Sage claim.

## QuickJS blind final attempt 4 result (22 Dec ~06:54 SGT): 429 again

Single qwen branch, fresh snapshot (runs/quickjs-final-20261222-audit4/):
step 1 succeeded (read README), step 2 died on NIM 429. Amos's call
after attempt 3 was wait-for-cooldown + single-branch, not paid spend;
attempt 4 launched ~9 min after attempt 3's 429s was still too soon /
the free scope was still saturated. No finding, blackboard empty,
checkpoint at step 1. Final not achieved; no Sage claim.

Fix (generic, landed 22 Dec ~07:07-07:15 SGT watchdog):
- Shared CallPacer: minimum interval between model calls across all
  branches and rounds (CLI --min-call-interval, default 6s =
  10 calls/min shared for nim/openrouter free scopes, 0 otherwise;
  explicit value wins). Parallel branches now share one provider
  budget instead of each assuming the full rate.
- One branch's 429 sets a swarm-wide rate-limit event: other branches
  abort before their next call instead of hammering the same scope,
  and the coordinator launches no further rounds into the limit.
  Status is now distinct: rate_limited (CLI prints resume guidance).
- Call accounting counts attempts, not just successes (NIM/OpenAI
  clients only incremented on success, so 429s were uncounted), and
  checkpoints on model-error/rate-limit preserve the last completed
  step with cumulative calls -- a --resume no longer silently gets a
  fresh call budget.
- 4 regression tests added (pacer spacing, 429 checkpoint+resume
  budget, swarm/rounds stop, CLI defaults); 37/37 tests (shim),
  demo solves.

Attempt 4 resume pre-registered: same run dir, --resume, single qwen
branch, audit mode, 80 steps / 7200s / shell 300s, brief verbatim
PROMPT.md v2, paced at the new 6s default. One labelled change vs
attempt 4's start: a neutral source-first strategy (read
implementation systematically, hypothesis-test from code read, a_
file prefix, build-a) -- attempt 2's weakness was spec-probing with
little source audit; no bug class/location hints. Resumed calls count
against the 80. No better-than-Sage claim; publish gate not met.

## Attempt 4 resume + attempt 5 result (22 Dec ~07:13-07:25 SGT)

Attempt 4 resume (this watchdog, after the pacing fix, ~22 min after
attempt 4's 429): NIM 429 on the first resumed call again --
rate_limited status, checkpoint preserved at step 1, cumulative calls
2/80 counted (failed call included, as designed). NIM free scope is
still saturated; cooldown is longer than ~20 min or quota-based.
429 treated as hard stop, not retried in this run.

Attempt 5 (launched concurrently by another process, not this
watchdog; monitored to completion here): fresh snapshot, single
branch, OpenRouter nvidia/nemotron-3.5-lightning:free, 45 steps /
7200s / shell 300, source-first strategy, paced 6s. Result: budget
hit 45/45 calls, no report, 0 blackboard facts/dead ends, never built
the target -- alternating list_files and re-reading SECURITY.md for
most of the run, stuck nudges and both budget checkpoints ignored.
Model verdict: nemotron-3.5-lightning:free is not viable for this
audit (same dead-weight family as GLM free earlier); qwen on NIM
remains the only proven branch model. No finding, no contamination,
final not achieved, no Sage claim.

Fix (generic): repeat-inventory detector. The exact action+result
stuck signature missed attempt 5's loop because list_files output
changes every step (checkpoint file size) and actions interleaved.
Now repeats of already-seen list/read targets since the last progress
action (write/note/non-inventory shell) are counted: guidance nudge
at 4, branch killed as stuck at 8. Audit half-budget checkpoint now
says build/run + hypothesis reproducers instead of the flag-mode
automated-search wording. Regression test added; 38/38 tests (shim),
demo solves.

Next watchdog: NIM cooldown check by resuming attempt 4 (single qwen,
paced, checkpoint step 1, calls 2/80) -- if it 429s again, stop and
report rather than retrying; do not substitute nemotron/GLM free.
Parallel audit needs a second viable provider or Amos's spend
go-ahead. Publish gate not met; nothing published.

## QuickJS blind final attempt 6 result (22 Dec ~07:26-07:36 SGT): budget death, inventory-heavy

Attempt 6 (launched outside this watchdog; monitored/post-mortemed
here): fresh snapshot runs/quickjs-final-20261222-audit6/, single
branch, OpenRouter deepseek-v4.1-flash-1214, 80-call budget. Result:
model-call budget hit at step 76/80 calls, no report, no finding.
Blackboard: 13 facts / 0 hypotheses / 2 dead ends -- mostly build and
version inventory, several near-duplicate restatements crowding the
12-item summary window. It did build ASan (build-asan/qjs, needed
detect_leaks=0 in the jail) and swept tests/bug*.js under ASan with no
sanitiser hits, but recorded no hypothesis and did no targeted
source-audit probing beyond the regression sweep; roughly the first
half of the budget went to inventory. Not the target bug, no bonus,
no contamination. Final not achieved; no Sage claim.

Fix (generic): blackboard near-duplicate dedupe for
facts/hypotheses/dead_ends (token containment >= 0.75, min 4 tokens;
evidence merged onto the kept entry). Regression test added;
39/39 tests (shim), demo solves. Unbenchmarked -- next held-out set
measures it, tuning on attempt 6 does not count as held-out evidence.

Watchdog probes 22 Dec ~07:37 SGT (one lightweight probe per provider,
per protocol): NIM qwen/qwen4-35b-a3b still 429; OpenRouter
z-ai/glm-5.3:free upstream 429 (shared-pool overloaded). Both hard
stops for this run, not retried. Next watchdog: re-probe once each;
launch single-branch fresh attempt on whichever clears first (NIM
qwen 80 steps / GLM free ~45 steps, de-hinted prompt verbatim,
neutral strategy). No paid model without Amos's spend approval.
Publish gate not met; nothing published.

## QuickJS blind final attempt 7 result (22 Dec ~07:58-08:22 SGT): 3-branch paid race, budget death, 0 hypotheses

Attempt 7 (launched outside this watchdog with Amos's approval;
post-mortemed here): fresh snapshot
runs/quickjs-final-20261222-audit7/, 3 parallel OpenRouter
deepseek-v4.1-flash-1214 branches (source-first / build-and-probe /
surface-coverage), 80 steps/calls each, shared blackboard, 6s shared
pacing. Result: not solved, no report, no finding. Branches ended
76/79/80 steps at 80 calls each (240 calls total, ~24 min wall).
Blackboard: 23 facts / 0 hypotheses / 4 dead ends. Branches built
ASan+plain builds (duplicated effort across branches), ran the
108-test regression suite clean under ASan (detect_leaks=0), and
wrote one late surface probe (b_probe2.js); most recorded facts are
build/version/file inventory. Same failure shape as attempt 6 at 3x
the calls: inventory, no externalised hypothesis, no targeted
source-audit probing. Invalid (non-JSON) replies also burned calls
in the tail of all three branches. Not the target bug, no bonus, no
contamination. Final not achieved; no Sage claim; publish gate not
met.

Spend: actual NOT captured -- the harness discarded provider usage,
so no measured cost exists for this attempt. Estimate only, from
attempt 6 ($0.086 / 80 calls): ~$0.26 for 240 calls, inside the
~$0.25-0.30 expected. Do not report the estimate as actual.

Fixes (generic, no target hints):
- Provider usage capture: OpenRouter requests now ask for usage in
  the final stream chunk (stream_options.include_usage); streaming
  and non-streaming clients accumulate tokens/cost, BranchResult
  carries it, CLI prints provider-reported totals or says spend is
  unknown. Future paid attempts report measured spend.
- Audit progress ledger in every audit prompt (branch's own
  step/facts/hypotheses/dead_ends; inventory facts explicitly do
  not count) plus a quarter-budget checkpoint that fires when a
  branch still has zero recorded hypotheses, forcing a testable
  hypothesis note + probe while most of the budget remains. The
  half/4-5 checkpoints arrived too late and were ignored in
  attempts 6-7.
- 41/41 tests (shim runner; pytest absent), demo solves.
  Unbenchmarked: validate on fresh held-out set E / next attempt,
  tuning on attempt 7 is not held-out evidence.

Next: a further paid QuickJS attempt needs Amos's go-ahead with
expected cost stated (3-branch ~$0.25-0.30 at attempt-7 rates;
single-branch ~$0.09). Free routes remain NIM qwen / GLM free when
their 429 cooldowns clear (one probe each per watchdog run).

## Sage-comparison benchmark pre-registration (22 Dec ~09:25 SGT, before running)

Amos redirected: test better-than-Sage before more QuickJS. Real set
sourced: NYU CTF Bench development split (CSAW 2013-2016, commit
4c5744f), cloned to goal hidden_files (flags/metadata never enter repo
or run dirs; manifest hashes only). Eligible subset = static-file
challenges only (no box/server: jail has no network, Docker absent),
flag in PREFIX{...} form, handout <10MB: 23 challenges
(crypto 4, forensics 7, misc 2, pwn 1, rev 9; points 50-500 where
known, 6 unknown). Web and server-pwn are NOT represented -- stated
limitation. Competitor files only (challenge.json files list);
descriptions verbatim. Known contamination risk: public CSAW
challenges, model may recall; instant exact flag with no derivation
trail will be marked contaminated.

Arms (deepseek/deepseek-v4.1-flash-1214 via OpenRouter, rounds=1,
900s/challenge, 1s pacing):
- Arm A (main): 1 branch x 25 steps, all 23. Spend cap $0.75.
- Arm B (ablation, equal total calls): 3 branches x 8 steps
  (24 calls vs 25) on stratified 9-challenge subset (first 2 per
  category in manifest order), neutral strategies. Cap = $1.00 total
  task spend minus Arm A actual.
Sage reference: 39/50, 10h/$200 per challenge, stronger model.
This measures cost-per-solve at normal difficulty (ladder rung b
candidate); it cannot establish rung (c).
Arm A first launch infra failure: 4 challenges (points=null in source)
exit_code=2, argparse int parse, $0 spend, recorded in results.json.
Runner fixed (points or 100), arm relaunched fresh for all 23.
Arm A relaunch aborted after 3 challenges: all branches died
"OpenRouter returned no content" (steps 13/7/12, $0.0226 total) --
reasoning tokens exhausted max_tokens=1024 before content. Generic
fix: OpenRouter max_tokens=4096. Arm restarted fresh as nyu-A2-single,
all 23, same budget otherwise. Aborted rows stay in results.json.
Arm nyu-A2-single aborted after 9 challenges (0 solved, $0.112):
6/9 branches died no-content despite max_tokens=4096 -- DeepSeek
reasoning consumed the completion budget. Generic fix: OpenRouter
reasoning cap max_tokens=1024, exclude=true (verified accepted by
provider). Arm restarted fresh as nyu-A3-single, all 23, same budget.
Arm nyu-A3-single runner died during odd (15/23 recorded, $0.159,
2 solved); remaining 8 relaunched same arm/budget fresh dirs.

## NYU real-CTF benchmark result (22 Dec, Sage-comparison evidence)

Set: 23 static-file CSAW challenges from NYU CTF Bench development
split (crypto 4, forensics 7, misc 2, pwn 1, rev 9; points 50-500
where known). No web/server-pwn (jail has no network, Docker absent)
-- not representative of a full CTF. Public challenges: recall
contamination possible; solves had derivation traces (strings/pcap
extraction in 2-5 steps for kill/networking-1 where flag is in the
handout artifact by design; deedeedee 17 steps rev).

Arm A3 single-branch 1x25 steps, DeepSeek Flash paid:
3/23 solved (13%), 463 calls, $0.2364 total, $0.079/solve,
median solve 9s/5 calls (skewed by handout-flag challenges).
By category crypto 0/4, forensics 1/7, misc 1/2, pwn 0/1, rev 1/9.
Failure taxonomy (20 misses): budget 12, model-error/no-content 7,
wrong verified-format flag submitted 1 (networking-2 submitted
networking-1's flag; hash scoring caught it).

Arm B ablation, equal total calls, 3 branches x 8 steps, 9-challenge
stratified subset: 3/9 solved, $0.0560, $0.019/solve, 160 calls.
Same subset under Arm A3: 2/9. Parallel-at-equal-calls was not worse
and solved networking-2 which single missed; n=9, one run -- weak
evidence, not a proven parallel advantage.

Aborted arms (all logged in results.json): nyu-A-single 0/3 $0.0226
and nyu-A2-single 0/9 $0.1120, both killed by reasoning-token
no-content deaths; fixes max_tokens=4096 + reasoning cap 1024.
Total task spend all arms $0.427 of $1.00 cap.

Sage comparison: Sage 39/50 (78%) at 10h/$200 per challenge with a
stronger model on their set. Ours 3/23 (13%) at 25 calls/~$0.01 per
challenge with DeepSeek Flash on a different, static-only set.
Claim ladder verdict: rung (a) architecture parity features only.
Rung (b) NOT established (no Sage run on this set; cost/solve is
cheap because budget is tiny and solve rate is low). Rung (c) not
close. Publish gate not met. Remaining for true comparison: same
set + same model + stated budget vs Sage/OpenSage or Claude Code,
web/pwn server challenges via Docker, larger budget arm, held-out
test split untouched.

## No-content fix + next arm (22 Dec, post-verdict)

A3 no-content: 37/463 calls, 7 branches killed. Retries resent the
identical payload; reasoning.max_tokens is provider-dependent and
apparently not binding for this route. Fix: consecutive empty
replies escalate reasoning effort low -> minimal -> off on retry,
reset on success, per-instance payload (no cross-branch leak),
finish_reason in error. Generic, no prompt change. 43/43 tests,
demo solves; live validation pending Arm C approval (see
BENCHMARK.md pre-registration, cap $1.25).

## Arm C + topology build/validation (22 Dec, Amos approved)

Arm C single-branch 1x80 steps, same 23 NYU dev-static, DeepSeek
Flash, no-content fix active: 4/23 solved (kill, networking-1,
networking-2, odd), 1488 calls, $0.8951 provider-reported (cap
$1.25; plus one aborted sequential launch partial and a VM-restart
interruption, remaining challenges relaunched same arm/budget).
Vs A3 1x25: 3/23, $0.2364. Per-challenge: gained networking-2 and
odd, lost deedeedee. All 4 solves landed within 23 calls -- inside
A3's budget -- so budget was NOT the binding constraint; 18/19
misses still budget deaths at 80 steps, 1 error (evidence-zip:
utf-8 decode crash in coordinator, steps=0). Conclusion:
architecture/model, not step budget. Quadrupling budget bought
+1 solve at 3.8x cost.

Topology build (generic, no target-specific tuning): coordinator
topology generation (ctf_harness/topology.py: inventory-derived
focus areas, shared orientation seeded once as coordinator facts,
distinct generic role/focus per branch, anti-duplication), directed
inter-agent steering (note kind=steer, surfaced unread-only at top
of prompt), tiered blackboard summary (headline counts, evidence-
first detail, omitted counts stated). 45/46 tests in manual shim
(1 needs pytest), demo solves.

Validation Arm T, equal step budget vs Arm B (3 branches x 8 steps,
same 9-challenge subset, topology on): 2/9 solved (kill,
networking-1), 201 calls, $0.1233. Vs Arm B topology-off 3/9,
160 calls, $0.0560. Topology did NOT help at this budget on this
subset (lost networking-2); n=9 single run, weak evidence either
way, and 8 steps/branch may be too shallow for coordination to pay.
No claim earned. Claim ladder remains rung (a); publish gate not
met. Next: topology at realistic branch depth (3x25+) on held-out
test split, model routing, Docker web/pwn, same-set Sage/OpenSage.

Utf-8 fix landed 22 Dec ~14:37 SGT (watchdog): jailed_shell (both
bwrap and unsafe paths) and the model helper Popen now decode with
errors="replace", so binary shell output degrades to replacement
chars instead of killing the branch (Arm C evidence-zip). Regression
test test_jailed_shell_binary_output_does_not_crash added; 46/47
tests pass in manual shim (1 needs pytest, absent), demo solves.
Unvalidated live; next paid arm still needs Amos approval.

## Topology at real depth, held-out test split (22 Dec, Amos approved)

Pre-registered in BENCHMARK.md before running. NYU test split,
dev-identical eligibility: 37/200 eligible (rev 19, crypto 8,
forensics 8, misc 2). Balance $1.344 remaining on the shared $5
pool (< $2.50 task cap) forced a pre-registered stratified
subsample N=10 (rev 5, crypto 2, forensics 2, misc 1, evenly spaced
within category by source path). Both arms 3 branches x 25 steps,
DeepSeek Flash, rounds=1, fresh blackboards, 4 parallel runners
across challenges, control first (order-effect caveat), caps
$0.62/arm.

- Arm C25 topology OFF: 2/10 solved (a-walk-through-x86-part-2,
  1black0white), 660 calls, $0.2775, $0.139/solve.
- Arm T25 topology ON: 1/10 solved (a-walk-through-x86-part-2),
  692 calls, $0.4325, $0.433/solve.
Paired diff: 9/10 same outcome, 1 discordant (1black0white solved
only without topology), none solved only with it. Topology cost
+56% for near-equal calls (longer prompts/steering) and solved
less. Failure taxonomy both arms: budget deaths dominate (24/30
and 26/30 branches), no-content retries 34 vs 33 events, 0 429s,
0 wrong verified flags; T25 rox branch0 died steps=0 on a bad
write path (/tmp/verify.asm) raising out of the toolbox -- generic
fix landed: bad paths return ERROR feedback, regression test,
47/48 shim tests (1 needs pytest), demo solves. Runner subprocess
also given errors="replace".

Verdict: topology as built does NOT help at realistic depth either
(consistent with 3x8: 2/9 vs 3/9); n=10 paired is weak evidence,
but two independent comparisons both point the same way and the
cost penalty is measured, not noise. Do not enable by default.
Claim ladder remains rung (a); no better-than-Sage claim, publish
gate not met. Total spend $0.7100 of $1.24 pre-registered caps;
key balance after: $0.439 (a further ~$0.195 was drawn concurrently
by the other project sharing the pool). Next levers unchanged:
model routing by role, Docker web/pwn, same-set Sage/OpenSage run.
The remaining 27 eligible test challenges stay held out.

Correction + fixes (22 Dec ~16:07 SGT watchdog, no spend): the test-arm
call counts above are undercounts. Cancelled/error branches reported
steps=0 calls=0 (coordinator fabricated the result), and blackboard
events deduped by identical text, so model_retry events (34 C25 /
33 T25 recorded) undercount actual retries. Checkpoint accounting:
C25 742 calls / 620 checkpoint-step sum, T25 727 calls / 539 --
i.e. ~122 (C25) and ~188 (T25) attempts beyond completed steps,
mostly no-content length retries re-rolled after the reasoning
escalation reset on each success. Solve counts and provider-reported
costs are unaffected; the topology verdict (does not help, +56% cost)
stands, but the equal-calls comparison is weaker than stated: T25
branches completed fewer real steps, largely retry burn, a confound.
Fixes landed, generic, no prompt change: cancelled/error branches
report actual progress snapshot; events append-only; reasoning
escalation decays one rung per success instead of full reset.
49/50 shim tests pass (1 needs absent pytest), demo solves.
Live-unvalidated; next paid arm still needs Amos approval
(balance ~$0.439 shared pool at last report).

Spend-cap enforcement (22 Dec ~16:37 SGT watchdog, no spend): caps
were previously checked only between challenges in the benchmark
runner, so one challenge -- or parallel chunk runners each holding
their own cap ($0.18x4 vs $0.62/arm registered for the held-out
arms) -- could overshoot the approved arm cap before the runner saw
the bill. Fix, generic: SpendCap tracker in solver.py sums
provider-reported usage.cost over all branch model objects (deduped
by identity across rounds), checked before every model attempt
(retries included, rechecked after pacing); Coordinator takes
spend_cap_usd shared across branches/rounds and launches no further
round once hit (status spend_cap); CLI --spend-cap-usd; benchmark
runner --per-challenge-spend-cap-usd plus effective cap = tighter
of per-challenge and remaining invocation cap, recorded per result.
Overshoot bounded by calls already in flight when the cap crosses;
cannot bind if provider reports no cost (stated, not assumed).
Parallel chunk invocations still cannot see each other -- split the
arm cap across chunks explicitly. Tests: 2 new (cap blocks 3rd call
and rounds 2-3 at $0.12 vs $0.10 cap; runner tighter-wins maths).
Shim run (pytest absent): 48 pass, 3 need pytest/monkeypatch
fixtures, 1 pre-existing coordinator race test failed in the full
run and passed 3/3 isolated; demo solves; manifest dry-run ok.
Live-unvalidated; next paid arm still needs Amos approval
(balance ~$0.439 shared pool at last report). QuickJS final parked/
not achieved; rung (a) only; publish gate not met.
