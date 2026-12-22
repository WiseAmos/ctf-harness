# Opsec challenges / cyber ranges — post-QuickJS roadmap

Amos clarified 21 Dec 2026: the opsec question is about solving
opsec challenges and cyber ranges (authorised, scored environments),
not real targets. That is in scope for this harness.

## Why it can work there

Ranges restore the assumptions CTFs give us: defined target set,
resettable state, checkable end conditions, and usually a detection
score. The existing loop (coordinator, parallel branches, blackboard,
jailed tools, verification, stuck detection, relaunch rounds) maps
onto multi-stage scenarios: recon branch feeds access branch feeds
escalation/lateral branch, each stage verified before the next trusts
it.

## What must be added (not present today)

1. **Stage graph, not single flag.** Objectives as a DAG with
   prerequisites; coordinator spawns branches per unlocked stage,
   blackboard carries credentials/hosts/artifacts between stages.
2. **Noise/detection budget.** Every action scored for detection risk
   (range telemetry/IDS alerts); branches optimise solve-minus-noise,
   and a noisy failure permanently costs score — no free retries.
   This is the real opsec differentiator vs plain CTF solving.
3. **Allowlisted network mode.** Current bubblewrap jail has no
   network. Range mode needs egress only to range target ranges,
   enforced outside the model, with full action logging.
4. **State/credential vault.** Structured blackboard buckets for
   hosts, services, creds, sessions with provenance; secrets never
   in prompts beyond the branch that needs them.
5. **Long-horizon sessions.** Interactive sessions exist; range work
   needs persistent shells/tunnels surviving branch relaunch, with
   health checks.
6. **Cleanup/rollback verification.** Range scoring often includes
   leaving the environment as found; verifier checks artifacts
   removed, accounts restored.

## Benchmark design (honest, like BENCHMARK.md)

- Multi-stage lab scenarios we build or authorised range content;
  stages scored individually plus detection penalty.
- Metrics: stages completed, time/calls per stage, alerts triggered,
  noise-adjusted score; ablations: noise budget on/off, stage graph
  vs single-branch, blackboard sharing on/off.
- No claim of real-world opsec capability from range scores; report
  exactly what was measured, same claim ladder as BENCHMARK.md.

## Sequencing

After: synthetic benchmark post-mortem → 20-50 challenge benchmark →
blind QuickJS final. Range mode is the next ladder rung, not a
distraction from the current one.

## Reusable, not hardcoded (Amos, 21 Dec 2026)

The opsec/range mode must NOT follow the Earth Kasha chain or any
single campaign. Earth Kasha is one detection case study, not the
template. The harness must find its own way through a range system:
given objectives, an approved technique catalogue, target allowlist
and noise budget, branches recon what is actually present, plan a
path, adapt when a stage is blocked, and choose among approved
techniques based on evidence — no hardcoded sequence, host, LOLBin
or campaign.

Design rules:
- Objectives and constraints are inputs; the path is the agent's.
- Technique catalogue is data (MITRE-mapped, benign-marker
  implementations), extensible without code changes.
- Environment model on the blackboard: hosts, services, policy
  blocks, detected/undetected actions; planner replans from it.
- Generalisation is benchmarked: held-out range layouts and sector
  profiles the harness has never seen; memorised paths score zero
  by construction.
- Guardrails stay outside the model: allowlist, catalogue, noise
  budget and authorisation enforced by the harness, not by prompt.

## Built 22 Dec 2026 (CTF iteration paused by Amos; model kept)

`ctf_harness/range.py` + `range_catalogue.json` (techniques as data,
MITRE-mapped, benign-marker implementations) + `range_fixtures.py`
(sector profiles: finance, energy, healthcare-heldout).

Built and tested (11 new tests in `tests/test_range.py`; suite 61
pass in manual shim, 2 pre-existing need pytest monkeypatch):
- Stage DAG recon -> initial_access -> persistence -> c2 -> objective,
  prerequisites enforced by the engine.
- Noise/detection budget enforced by the engine; exceeding it refuses
  the action. Full JSONL action log with per-exercise canary.
- Allowlist scope enforced outside the model: out-of-scope host,
  non-catalogue technique, locked stage, missing requirements
  (e.g. LOLBin proxy where no LOLBin exists) and over-budget actions
  are all refused before execution - proven by tests, including a
  rogue model picking outside the legal list (refused, wasted turn).
- Environment model: inventory reveals hosts/services/LOLBins/
  registry/scheduler; objective location is not recon data.
  Credential vault is fixture-backed references only; secret values
  never enter prompts or logs.
- Planners: scripted greedy (lowest-noise legal path, inventory-
  driven) and LLM planner constrained to engine-enumerated legal
  actions by index - it cannot invent technique/host/payload.
- Cleanup verification: markers removed, fixture tree hash compared
  to baseline, residual reported.
- Blind scoring hooks: `score_detection` - time-to-detect per stage,
  technique-ID/host matching, detection rate, false positives,
  missed stages.
- Demo: `python3 -m ctf_harness range-demo --profile finance|energy`
  (add `--model deepseek/deepseek-v4.1-flash-1214` for LLM planner).
  Scripted planner completes all 3 profiles incl. held-out at
  noise 11/25 with verified cleanup. Live DeepSeek Flash run
  22 Dec: finance profile, 5 turns, 0 refused, objective reached,
  noise 11/25 (minimum-noise path), cleanup verified. Spend not
  provider-captured in this path; 5 small calls, est. <$0.01
  labelled estimate, within the $0.20 cap.

Honest limitations: fixture is simulated (directories/records), not
a real range - no network, no real hosts, no telemetry pipeline.
Greedy/LLM paths converge to the same cheapest chain on these small
fixtures; that proves guardrails and plumbing, not adversary quality
or operator detection rates. Noise points are catalogue constants,
not calibrated against real IDS/EDR alerting.

## Designed, not built (deliberately or pending Amos)

- Real range integration: allowlisted network egress to actual range
  hosts, telemetry ingestion (Sysmon/EDR), long-horizon sessions.
  Needs Amos's real range environment + per-agency authorisation.
- Technique catalogue expansion/approval: current 9 techniques are a
  starting set; Amos/CII stakeholders approve the real catalogue.
- Adaptive difficulty, sector background-noise generation,
  anonymised cross-sector score aggregation, debrief drafting.
- NEVER built: real malware chain, real backdoor/persistence
  payload, obfuscation/evasion against real targets, BadUSB
  delivery, sideloading payload. Persistence/C2/access stay benign
  marker artefacts whose purpose is detection scoring.

## Running an authorised CII detection exercise with this

1. Written authorisation per agency/range; agree rules of engagement,
   target allowlist and technique catalogue (humans approve the JSON).
2. Baseline telemetry + Autoruns-style snapshot; operators blind to
   timing and technique selection.
3. Run adversary (scripted or LLM planner) inside the allowlist and
   noise budget; every action logged with canary + timestamp.
4. Operators submit detection reports (time, MITRE ID, host);
   `score_detection` scores blind against the action log.
5. Cleanup verification, then debrief from the log: what fired, what
   was missed, which telemetry/rule gap. Human reviews before release.
6. Retest on held-out layout/variant (rotated hosts, keys, timing)
   so scores measure technique recognition, not memorisation.
   Cross-sector comparison uses the common rubric, anonymised.
