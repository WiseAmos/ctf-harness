# Honest research & testing protocol

Amos's rules for this harness project (21 Dec 2026): no cheating,
honest research and testing, keep fixing failures until complete.

## No cheating means
- No hints in prompts beyond what the original discoverer / a real
  competitor would have. No bug class, location, CVE, writeup, known
  PoC, or expected-flag information in any prompt, blackboard seed,
  strategy text, or challenge directory.
- No searching memory, the web, or past chats for the answer to a
  benchmark challenge and feeding it to a branch. Research is for
  harness architecture (Sage/OpenSage, Veria, EnIGMA), never for the
  target challenge's solution.
- Fresh branches per run; blackboards start empty unless the run is an
  explicitly labelled resume/round-2 seeded only by prior branch work.
- If a model appears to recall a known bug/PoC from training instead
  of deriving it (no audit trail, instant exact reproducer), that run
  is marked contaminated and does not count.
- All runs are logged and reported, including failures, refusals,
  stuck branches and budget deaths. No cherry-picking the best run.
- Comparisons to SageCTF only on measured numbers: same challenge
  set, stated time/token/cost budgets, solve rate, time and cost per
  solve, with ablations. Architecture similarity is not performance.
- Flags/findings count only after independent verification: clean
  rerun in the jail, format/hash check, and for QuickJS an ASan
  report plus patch that stops it.
- Leaks are bugs: shell/session/verifier stay in the bubblewrap jail,
  no host files, env, secrets or network reach the model provider.

## Persistence means
- A failed or stopped run is diagnosed, fixed, and rerun — not
  silently dropped. Transient model errors retry with backoff
  (never rate-limit/auth errors); branches checkpoint every step and
  can resume; unsolved rounds relaunch fresh-context branches seeded
  by the blackboard.
- The watchdog cron checks the project regularly, does not duplicate
  a running race, and reports meaningful progress or blockers.
- Spending money on stronger models, or any step outside authorised
  CTF/lab targets, needs Amos's explicit go-ahead first.
