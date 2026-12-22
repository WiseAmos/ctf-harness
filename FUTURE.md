# Future work, in the order the evidence supports

This project stopped on 22 Dec 2026 with a clear measured picture:
reliability fixes helped, structural coordination changes did not, and
the binding constraints were never properly tested because the build
environment was a sandbox with no internet and a thin toolbox. This
file is the roadmap for whoever picks it up, ordered by expected value
per dollar, with the numbers that justify the order.

## 1. Preinstalled toolbox in the jail (first experiment)

Verified missing from the solver jail on 22 Dec 2026: z3, capstone,
pwntools, PyCrypto, gmpy2, gdb, radare2/rizin, xxd. Present:
objdump, readelf, nm, strings, file, Python stdlib, sympy.

The failing categories were rev and crypto, which is exactly where
those tools matter. Branches burned steps trying to pip install
packages into a networkless jail. A human solver with no internet but
a proper Kali box would beat this setup easily; real CTF agents
(Veria, Sage) run containers with the full toolset preinstalled.

Experiment: bake the toolbox into the jail image, change nothing
else, rerun on held-out challenges (27 eligible NYU test-split
challenges remain untouched, see below). Same model, same budgets,
equal calls. If solve rate moves, tooling was a binding constraint.
This is free to build and was queued as the first test when the
project stopped.

## 2. Docker-based environment with allowlisted network

The bubblewrap jail has no network at all. That blocks two legitimate
things (package installs, tool documentation) and one illegitimate
thing (writeup lookup, which the honesty protocol bans for
benchmarks). A Docker solver container with an egress allowlist
(package registries and docs only, challenge host for web/pwn
servers) separates those. It also unlocks the challenge classes this
project never touched: web and server-side pwn, which were excluded
from every benchmark arm because the jail could not reach a server.

Note the boundary carefully: internet for tooling is fine, internet
for solutions turns a benchmark into a search test. Any networked
version needs that line enforced outside the model, not by prompt.

## 3. Model routing by role

Every paid arm ran one cheap model (DeepSeek V4.1 Flash) for
everything: orientation, breadth exploration, and the hard reasoning
step. Sage routes by role: one model coordinates, a strong reasoner
does rev/exploit construction, a cheap fast model does breadth.

The budget arm is the evidence this matters: 80 steps vs 25 on the
same 23 challenges went 4/23 vs 3/23, and all four solves landed
within 23 calls. More wandering by the same model converted nothing.
The untested lever is a stronger model on the hard step, routed, so
cost stays bounded. Design: cheap model explores and maintains the
blackboard, strong model is called on hypothesis formation and
exploit/script construction, with a per-challenge spend cap enforced
in the solver (already implemented).

## 4. Interactive sessions, actually exercised

Jailed interactive sessions (start/send/close) were built early,
following EnIGMA's lesson about non-blocking GDB and pwntools
sessions with output summarisers. They were barely exercised because
gdb and pwntools were not in the jail. Once the toolbox lands,
measure whether branches use sessions productively or whether
one-shot shell with good state files is enough. Do not assume.

## 5. Topology and steering: revisit last, if at all

Coordinator topology generation, directed steering messages and
tiered memory were built generically and tested twice at equal
calls. Both times topology-on solved less: 2/9 vs 3/9 at shallow
3x8 depth, and 1/10 vs 2/10 on held-out test challenges at 3x25,
at 56% higher cost. It is off by default.

Coordination overhead only pays when branches are individually
capable enough to produce findings worth coordinating. Revisit only
after toolbox and model routing, and re-measure at equal calls
before enabling. The same applies to parallel swarms and rounds,
which went 0/2 each on known-hard synthetic failures.

## 6. Retry burn and no-content handling

Empty model replies were a top failure mode: 7 of 20 misses in the
first NYU arm were no-content deaths. The fix (escalating reasoning
settings on retry, decaying instead of resetting) held live, with
zero no-content deaths in the 80-step arm, but dozens of empty-reply
retries still burned calls. A provider/model combination with
reliable structured output, or a cheaper retry policy, is worth
measuring. Call accounting must count retries, or equal-calls
comparisons are fiction. That bug existed here and was caught late.

## 7. A real Sage comparison

No better-than-Sage claim was ever supported. The claim ladder in
BENCHMARK.md: (a) architecture parity features, (b) better
cost-per-solve at normal difficulty on a measured set, (c) better
than the Sage setup on the same set, same model, same budget. This
project reached (a) only. Sage's published 39/50 came at 10 hours
and $200 per challenge with a frontier model; our arms ran about a
cent per challenge with a cheap model on static-file challenges
only. Those numbers are not comparable and the README does not
compare them.

A real comparison needs: same challenge set, same model, stated
budgets, solve rate plus cost and time per solve, ablations one
variable at a time, held-out split untouched until the final run.
The NYU CTF Bench test split still has 27 eligible static
challenges never run. Keep them held out until a final configuration
is frozen.

## 8. QuickJS blind final (parked)

The planned final challenge was a blind audit: an open-ended prompt
over a pinned engine snapshot, no guarantee a bug exists, no bug
class or location hints, recreating the original discoverer's
scenario. Scoring was hidden: the exact known bug counts as a pass,
another confirmed memory-safety bug counts as a bonus, honest
nothing-found with coverage notes is a legitimate result. Eight
attempts produced no verified finding; one false claim was caught
by the ASan verification gate, one resume segment was contaminated
by an operator error and discarded.

To run it properly: fresh snapshot with no git history or writeups,
ASan build verified in the jail first, derivation-versus-recall
trace audit before any claim, and a model/toolbox combination that
has first proven itself on the benchmark ladder. The operator-side
prompt file is deliberately not in this repo, because it names the
target.

## 9. Cyber-range mode next steps

Range mode is fixture-proven only: stage graph, noise budget,
technique catalogue as data, scope enforcement and cleanup
verification, blind detection scoring, all against simulated
finance/energy/healthcare layouts with benign markers. Next steps
need things code cannot provide: a real range environment, real
telemetry, IDS-calibrated noise values instead of catalogue
constants, per-agency authorisation, and human approval of any
catalogue expansion. The boundary stays: benign markers for
detection testing, no real malware chain, payload or evasion.

## Publish-gate history

The original rule was publish only if measured better than the Sage
setup. That gate was never met. This repo was published on
22 Dec 2026 by the owner's explicit decision to stop the project
and share it as honest work in progress, with the measured numbers
in the README and no superiority claim anywhere. If you fork this
and improve it, keep the honesty protocol: it is the part that
worked best.
