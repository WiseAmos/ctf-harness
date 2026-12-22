# Benchmark plan — earning "better than Sage"

Status 22 Dec 2026: NYU dev-static 23 challenges. A3 single 1x25:
3/23, $0.236. Arm C single 1x80: 4/23, $0.895 -- all solves within
23 calls, budget was not binding. Parallel equal-calls 3/9 subset;
topology validation 3x8 topology-on 2/9 vs 3/9 off (n=9, weak);
held-out test split 3x25 topology-on 1/10 vs 2/10 off, +56% cost
-- topology does not help as built, do not enable by default.
Claim ladder rung (a) only; no better-than-Sage claim. Detail in
POSTMORTEM-2026-12-21-synthetic.md. Spend caps now enforced inside
each challenge run (--spend-cap-usd, checked before every model
attempt on provider-reported cost; runner passes the tighter of
per-challenge cap and remaining invocation cap) -- split arm caps
explicitly across parallel chunk invocations.
Manifests: benchmarks/manifest-nyu-dev-static.json (+ ablation subset).

## Challenge set
- 20-50 past CTF challenges with known flags, across rev, pwn, crypto,
  web (local only), forensics and misc; difficulty spread recorded
  (points/solves where known).
- Sources must be authorised for local use. Challenge dirs contain
  only what a competitor would get: no writeups, no solutions, no
  expected-flag plaintext (hashes only, outside the run dir).
- Held-out split: iterate on set A, report final numbers on set B
  untouched during development. No tuning on B.

## Fixed budgets per challenge (state before running)
- Branches, models, max steps, max wall-clock, max model calls,
  rounds. Same budget for every ablation arm.
- Record provider/model versions and date; free-tier latency is part
  of wall-clock and reported separately from steps/calls.

## Metrics
- Solve rate, median steps/calls/wall-clock per solve, cost per solve
  (paid) or calls per solve (free), failure taxonomy: refusal,
  stuck, budget, model error, wrong path, verifier rejection.
- Every run logged, including failures. No cherry-picking, no rerun
  until success without counting the failures.

## Ablations (one variable at a time)
1. Single branch vs parallel branches.
2. Blackboard on vs off.
3. Interactive sessions on vs one-shot shell only.
4. Rounds/relaunch on vs single round.
5. Stuck-nudge on vs instant kill.
6. Model routing: strong-only vs mixed strong/cheap.

## Sage comparison honesty
- SageCTF published: 39/50 on their benchmark vs 13/50 Claude Code
  (same main model), 10h and $200 per challenge; DEF CON qualifier
  top 5%. We cannot rerun Sage on our set at that budget on free NIM.
- Claim ladder: (a) architecture parity features, (b) better
  cost-per-solve at normal CTF difficulty on our measured set,
  (c) only with same-set/same-budget evidence: better than Sage setup.
- Publish gate (Amos, 21 Dec 2026): GitHub publication only at (c),
  or at (b) with the README claiming exactly (b) and nothing more.

## Next fixes queued
- Cancel in-flight branches on verified solve (GLM retry held the
  coordinator open after Qwen won, 21 Dec).
- Per-branch result streaming so a win reports immediately.
- Benchmark runner script: manifest -> fresh run dirs -> results table.

## Next arm pre-registration (22 Dec, awaiting Amos approval to spend)

Diagnosis of A3's 20 misses: 12 budget deaths, 7 no-content deaths,
1 wrong flag. No-content was 37/463 calls (8%) but concentrated --
3 consecutive empties kill a branch, and retries resent the identical
payload (reasoning.max_tokens is only honoured by some providers).
Generic fix landed 22 Dec: consecutive empty replies escalate
reasoning low -> minimal -> off for the retry, reset on success,
finish_reason captured in the error. No prompt/strategy change, so
it applies to any problem; regression test added, 43/43 pass, demo
solves. Unvalidated live.

Proposed Arm C (budget sensitivity, the other big lever): same 23
NYU dev-static challenges, same model, single branch x 80 steps
(vs A3's 25), rounds=1, fresh dirs, no-content fix active. This
isolates "was 25 steps simply too few" from harness quality; dev
split is the tuning set, test split stays untouched for held-out.
Cost estimate from A3 actuals ($0.2364/463 calls = $0.00051/call):
1840 calls max = ~$0.94, likely higher as history grows; hard cap
$1.25, stop and report if hit. Alternative Arm D: 3 branches x 80
steps, ~$2.82 at A3 per-call rates, cap $3.50 -- tests parallelism
at real budget but confounds two variables vs A3. Recommendation:
Arm C first. Neither arm can earn rung (c) without a Sage/OpenSage
run on the same set; both are iteration evidence only.

## Pre-registration: topology at real depth, held-out test split (22 Dec, Amos approved)

Set: NYU CTF Bench TEST split (untouched until now), same eligibility
as dev arm: static-file only (no box), PREFIX{...} flag form, handout
files exist and total <10MB. Eligible: 37/200 (rev 19, crypto 8,
forensics 8, misc 2; 2 further candidates excluded, handout paths in
challenge.json do not exist in repo). Source in goal hidden_files
only; manifest carries SHA-256 only, competitor files only,
descriptions verbatim. Public challenges: recall contamination
possible, derivation traces required as before.

Balance constraint: OpenRouter key limit_remaining $1.344 at
pre-registration (shared $5 pool), below the $2.50 task cap, so the
set is subsampled BEFORE running: N=10, stratified by category
(rev 5, crypto 2, forensics 2, misc 1), evenly spaced indices
floor((i+0.5)*n/q) within category sorted by source path. Selected:
rabbithole, 1nsayne, A-Walk-Through-x86-Part-2, halfpike, rox,
another_xor, Crack-Me, simple-recovery, 1black0white, Farmlang.

Arms (equal total calls, same challenges/model
deepseek/deepseek-v4.1-flash-1214 via OpenRouter, rounds=1, fresh
blackboards, 1800s/challenge, default pacing):
- Arm C25 control: 3 branches x 25 steps, topology OFF.
- Arm T25: 3 branches x 25 steps, topology ON.
Only topology differs. Execution: 4 parallel runners across
challenges within an arm (per-challenge config identical), control
arm first, then topology arm; order effect (provider drift between
arms) noted as a caveat. Spend caps: $0.62/arm, $1.24 total, under
both the $2.50 task cap and the $1.344 balance; estimate ~$0.45/arm
from Arm T/C per-call actuals (~$0.0006/call). If a cap or balance
stops an arm, unlaunched challenges are recorded as such and the
paired comparison uses challenges completed in both arms. 429 =
stop that scope and report. UTF-8 fix verified before spend:
46/47 shim tests (1 needs pytest), demo solves.
