# ctf-harness

An agentic CTF solver harness and cyber-range exercise engine, built
over two days in December 2026 and published as honest work in
progress. It copies the architecture lessons from SageCTF, Veria's
ctf-agent and EnIGMA (coordinator, parallel branches, blackboard
memory, jailed toolbox, verified flags) at student budget: cheap
models, hard step and spend caps, everything measured.

Short version of the results: the reliability engineering worked,
the coordination experiments did not, and the two levers most likely
to matter (a real preinstalled toolbox and model routing) were
never tested because the build sandbox had no internet. Numbers
below, roadmap in [FUTURE.md](FUTURE.md).

## Measured results (all of them, including the bad ones)

| Arm | Set | Config | Result | Cost |
|---|---|---|---|---|
| Synthetic A-D | 48 self-generated held-out challenges | single branch, Qwen3-35B free tier | 42/48 best-known across attempts (not first-attempt rate) | free |
| NYU dev | 23 real CSAW static-file challenges | 1 branch x 25 steps, DeepSeek V4.1 Flash | 3/23 | $0.236 |
| NYU dev, budget arm | same 23 | 1 branch x 80 steps | 4/23, all solves within 23 calls | $0.895 |
| NYU dev ablation | 9-challenge subset | 3 branches x 8 steps | 3/9 vs 2/9 single at equal calls | $0.056 |
| Topology, shallow | same 9 | topology on, 3x8 | 2/9 vs 3/9 topology off | $0.123 |
| Topology, held-out | 10 NYU test-split challenges | 3x25, equal calls | 1/10 on vs 2/10 off, +56% cost | $0.433 vs $0.278 |

What this does and does not show:

- More budget did not convert: tripling steps bought one extra
  solve at 3.8x cost. The model wanders rather than converges.
- Coordinator topology, steering and tiered memory solved less in
  both equal-calls tests. They ship off by default.
- Reliability fixes did help: empty-reply retry escalation took
  no-content branch deaths from 7 in one arm to 0 in the next;
  binary-output and bad-path crashes were found by benchmarks and
  fixed with regression tests.
- No comparison to SageCTF is claimed. Their published 39/50 ran
  10 hours and $200 per challenge with a frontier model. Our arms
  ran about a cent per challenge with a cheap model, static-file
  challenges only, no web or server pwn. Architecture parity is
  the only rung reached; see the claim ladder in
  [BENCHMARK.md](BENCHMARK.md).

Full failure taxonomy and per-arm post-mortems are in
[POSTMORTEM-2026-12-21-synthetic.md](POSTMORTEM-2026-12-21-synthetic.md).
The honesty rules every run followed are in
[HONESTY.md](HONESTY.md): no hints, no writeup lookup, fresh
branches, all runs logged, flags count only after clean rerun in
the jail.

## What works

- **Bubblewrap jail** for shell, sessions and flag verification:
  no host files, no env secrets, no network reach the model.
  Verified by trying to leak through it.
- **Flag verifier**: format check plus clean rerun of the solve
  script in the jail. Caught false claims, including a confident
  invented bug report in an audit run.
- **Blackboard memory**: shared facts, hypotheses and dead ends
  with evidence, deduplication and retraction, persisted across
  restarts. Branch checkpoints and resume.
- **Hard budgets**: step, time, call pacing and per-challenge spend
  caps enforced in the solver, including retries.
- **Benchmark runner**: manifest-driven, hash-only expected flags,
  per-challenge results appended as they finish, arm and cost
  recording for ablations.
- **Range mode**: stage graph, noise budget, MITRE-mapped
  technique catalogue as data, scope allowlist and cleanup
  verification enforced outside the model, blind detection scoring
  for operator exercises. Fixture-proven on simulated sector
  layouts with benign markers only. See [RANGE.md](RANGE.md).
- 61 unit tests pass in a manual shim (2 need pytest fixtures);
  `python3 -m ctf_harness demo` solves the bundled sample
  end-to-end with a scripted fake model, proving the loop and
  verifier, not model quality.

## Limitations, plainly

- Built and run inside a sandbox with no internet. The jail
  toolbox is thin: no z3, capstone, pwntools, PyCrypto, gmpy2,
  gdb, radare2 or xxd. Rev and crypto challenges suffered for it.
  This is the first thing to fix; see FUTURE.md.
- One cheap model did everything. No model routing by role.
- Benchmarks covered static-file challenges only. No web, no
  server pwn, because the jail has no network.
- Synthetic challenges are self-generated; 42/48 best-known proves
  the loop and exposes failure modes, not real-world solve rate.
- Range mode is simulated: no real hosts, telemetry or
  IDS-calibrated noise. It proves guardrails and plumbing, not
  adversary quality.
- A blind audit final challenge (open-ended engine audit, no
  hints) was attempted eight times with no verified finding. It
  is parked; design notes in FUTURE.md.

## Run it

```bash
# demo, no key needed
python3 -m ctf_harness demo

# real run, key via environment only, never committed
export OPENROUTER_API_KEY=...
mkdir -p challenge && cp <challenge files> challenge/
python3 -m ctf_harness run --dir challenge --name web1 \
  --category web --points 200 --description "..." \
  --models <model-id> --max-steps 25 --max-seconds 900
```

Check your CTF's AI rules first: whether agents may run tools, hit
challenge infrastructure, or must leave submission to a human.
This harness always leaves submission to you, and it is for
challenges and ranges you are authorised to attack.

## Layout

- `ctf_harness/` coordinator, solver loop, blackboard, jailed
  tools, verifier, topology (off by default), range engine
- `benchmarks/` runner, synthetic challenge sets, manifests with
  hash-only expected flags. Third-party NYU handouts, run
  artifacts and results files with candidate flags are excluded
  from this repo on purpose.
- `tests/` unit tests, including jail escape and scope-refusal
  tests
- `FUTURE.md` evidence-ordered roadmap
- `HONESTY.md`, `BENCHMARK.md`, `RANGE.md`, post-mortem: how it
  was measured and what failed

## Licence

MIT. Copyright Amos Goh.
