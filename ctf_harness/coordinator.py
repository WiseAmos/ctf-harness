"""Coordinator: triage, then race parallel branches, first verified flag wins.

This is the Veria/Sage pattern scaled down: branches differ by model
AND by strategy prompt, so one refusal or one wrong hypothesis does not
kill the solve. Branch count is capped -- parallelism is where costs
explode.
"""
from __future__ import annotations

import queue
import threading
from dataclasses import dataclass
from pathlib import Path

from .blackboard import Blackboard
from .solver import BranchResult, Budget, CallPacer, Solver, SpendCap
from .topology import plan_topology

MAX_BRANCHES = 5

DEFAULT_STRATEGIES = [
    "Recon first: inventory files/services, identify the bug class, "
    "record facts before writing any exploit.",
    "Hypothesis-first: form the most likely solve path from the brief, "
    "build the smallest proof-of-concept, iterate on errors.",
    "Fresh eyes: ignore the obvious path, look for logic bugs, "
    "misconfigurations and unintended shortcuts.",
    "Tooling-heavy: lean on automated analysis (strings, file, checksec, "
    "decompiler output, solver libraries) and summarise findings.",
    "Verifier mindset: assume other branches' facts are wrong until "
    "reproduced; focus on turning primitives into a rerunnable solve.",
]


@dataclass
class BranchConfig:
    name: str
    model: object  # anything with .complete(system, user) -> str
    strategy: str = ""
    budget: Budget | None = None


def triage(challenges: list[dict]) -> list[dict]:
    """Order challenges: easy points first, harvest before going deep."""
    def score(c: dict) -> float:
        pts = float(c.get("points", 100) or 100)
        solves = c.get("solves")
        # many solves = easy; unknown solves = neutral
        ease = 1.0 if solves is None else min(3.0, 0.5 + solves / 50.0)
        files = 1.2 if c.get("files") else 1.0
        return pts * ease * files
    return sorted(challenges, key=score, reverse=True)


class Coordinator:
    def __init__(self, challenge: dict, workdir: Path,
                 branches: list[BranchConfig], rounds: int = 1,
                 resume: bool = False, min_call_interval: float = 0.0,
                 topology: bool = False, spend_cap_usd: float = 0.0):
        if not branches:
            raise ValueError("need at least one branch")
        if len(branches) > MAX_BRANCHES:
            raise ValueError(f"cap is {MAX_BRANCHES} branches (cost control)")
        self.challenge = challenge
        self.workdir = workdir
        self.branches = branches
        self.rounds = max(1, rounds)
        self.resume = resume
        # One pacer shared by every branch and round: parallel branches
        # on one free provider scope otherwise rate-limit each other
        # (22 Dec QuickJS attempt 3, all branches 429).
        self.pacer = (CallPacer(min_call_interval)
                      if min_call_interval > 0 else None)
        # One cap shared by every branch and round of this challenge;
        # 0 = no cap. Enforced before each model attempt (solver.py).
        self.spend_cap = (SpendCap(spend_cap_usd)
                          if spend_cap_usd and spend_cap_usd > 0 else None)
        self.board = Blackboard(workdir / "blackboard.json")
        self.topology_plan = None
        if topology:
            # Coordinator does shared orientation ONCE and assigns
            # distinct role/focus per branch (Sage topology lesson).
            # Seeded facts are inventory only -- no solution content.
            self.topology_plan = plan_topology(
                challenge, workdir, len(branches))
            for text, evidence in self.topology_plan["orientation_facts"]:
                self.board.fact(text, evidence, "coordinator")
            self.board.event(
                "topology_plan",
                "; ".join(f"branch{i}={a['role']}:{a['focus']}"
                          for i, a in enumerate(
                              self.topology_plan["assignments"])),
                "coordinator")

    def _run_round(self, round_no: int) -> list[BranchResult]:
        stop = threading.Event()
        rate_limited = threading.Event()
        solvers = []
        for i, b in enumerate(self.branches):
            # Audit mode gets no default strategy: the flag-mode
            # strategies name bug classes/exploits, which would hint
            # an open-ended audit. Explicit strategies still apply.
            strategy = b.strategy or (
                "" if self.challenge.get("mode") == "audit"
                else DEFAULT_STRATEGIES[i % len(DEFAULT_STRATEGIES)])
            if self.topology_plan and round_no == 1:
                topo = self.topology_plan["assignments"][i]["strategy"]
                strategy = (topo + " " + strategy).strip()
            if round_no > 1:
                # Fresh context, seeded only by the blackboard: the
                # coordinator-guidance restart Sage/Veria use when a
                # swarm stalls. Dead ends are on the board; do not
                # repeat them, build on confirmed facts.
                strategy += (
                    f" This is round {round_no}: previous branches did "
                    "not solve it. Read the blackboard facts, hypotheses, "
                    "messages and dead ends first; do not repeat dead "
                    "ends; attack a different angle than the obvious one.")
            name = b.name if round_no == 1 else f"{b.name}-r{round_no}"
            solvers.append(Solver(
                name=name, model=b.model, challenge=self.challenge,
                workdir=self.workdir, blackboard=self.board,
                budget=b.budget, strategy=strategy, stop_event=stop,
                resume=self.resume and round_no == 1, pacer=self.pacer,
                rate_limit_event=rate_limited, spend_cap=self.spend_cap))
        # Daemon threads + result queue: a verified solve returns
        # immediately instead of waiting for in-flight branches stuck
        # in model retries (21 Dec: GLM held the process ~10 min after
        # Qwen won). Abandoned branches see the stop event at their
        # next step/retry check; the process can exit without them.
        done: queue.Queue[BranchResult] = queue.Queue()

        def _run(solver: Solver) -> None:
            try:
                done.put(solver.run())
            except Exception as e:  # never lose a branch silently
                steps, calls = solver.progress()
                done.put(BranchResult(branch=solver.name, status="error",
                                      steps=steps, model_calls=calls,
                                      detail=f"coordinator caught: {e}"))

        threads = [threading.Thread(target=_run, args=(s,), daemon=True,
                                    name=s.name) for s in solvers]
        for t in threads:
            t.start()
        results: list[BranchResult] = []
        while len(results) < len(solvers):
            result = done.get()
            results.append(result)
            if result.status == "solved" or (
                    result.status == "reported" and result.verified):
                stop.set()
                finished = {r.branch for r in results}
                for s in solvers:
                    if s.name not in finished:
                        self.board.event(
                            "branch_cancelled",
                            "cancelled after verified solve by "
                            f"{result.branch}", s.name)
                        steps, calls = s.progress()
                        results.append(BranchResult(
                            branch=s.name, status="stopped",
                            steps=steps, model_calls=calls,
                            detail="cancelled after verified solve"))
                break
        return results

    def run(self) -> tuple[BranchResult | None, list[BranchResult]]:
        all_results: list[BranchResult] = []
        for round_no in range(1, self.rounds + 1):
            results = self._run_round(round_no)
            all_results.extend(results)
            winner = next((r for r in results
                           if r.status == "solved" or (
                               r.status == "reported" and r.verified)),
                          None)
            if winner:
                return winner, all_results
            self.board.event(
                "round_done",
                f"round {round_no} unsolved: "
                + ", ".join(f"{r.branch}={r.status}" for r in results),
                "coordinator")
            if any(r.status == "spend_cap" for r in results):
                # Approved spend is exhausted; a fresh round would
                # spend past it. Stop and report, like a 429.
                self.board.event(
                    "spend_cap_stop",
                    "no further rounds: spend cap reached",
                    "coordinator")
                break
            if any(r.status == "rate_limited" for r in results):
                # 429 is a hard stop for the provider scope: a fresh
                # round would just hammer it again. Checkpoints are
                # preserved for a labelled --resume after cooldown.
                self.board.event(
                    "rate_limit_stop",
                    "no further rounds: provider rate limit; resume "
                    "from checkpoints after cooldown", "coordinator")
                break
        return None, all_results
