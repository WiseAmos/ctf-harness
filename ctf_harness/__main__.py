"""CLI.

Demo (no API key, scripted model solves the sample challenge):
    python3 -m ctf_harness demo

Real run (key in env, never on the command line):
    OPENROUTER_API_KEY=... python3 -m ctf_harness run \
        --dir challenges/web1 --name web1 --category web --points 200 \
        --description "..." --target http://challenge-host:8080 \
        --models z-ai/glm-5.3:free,deepseek/deepseek-v4.1-flash-1214 \
        --max-steps 40 --max-seconds 900

Only run this against CTF/lab targets you are authorised to attack,
ideally inside the Docker setup in this repo. Flag submission is manual.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from .coordinator import BranchConfig, Coordinator
from .model import (NimHelperModel, OpenAICompatibleModel,
                    OpenRouterHelperModel, ScriptedModel)
from .solver import Budget

DEMO_SCRIPT = [
    json.dumps({"action": "list_files"}),
    json.dumps({"action": "read_file", "path": "cipher.txt"}),
    json.dumps({"action": "note", "kind": "fact",
                "text": "cipher.txt is hex; brief says single-byte XOR",
                "evidence": "cipher.txt contents"}),
    json.dumps({"action": "write_file", "path": "solve.py", "content":
                "data = bytes.fromhex(open('cipher.txt').read().strip())\n"
                "for k in range(256):\n"
                "    out = bytes(b ^ k for b in data)\n"
                "    if b'CTF{' in out:\n"
                "        print(out.decode())\n"}),
    json.dumps({"action": "shell", "command": "python3 solve.py"}),
    json.dumps({"action": "flag", "flag": "CTF{xor_is_not_encryption}",
                "rerun_command": "python3 solve.py"}),
]


def cmd_demo(_args) -> int:
    root = Path(__file__).resolve().parent.parent
    src = root / "examples" / "sample_challenge"
    workdir = root / "runs" / "demo"
    if workdir.exists():
        shutil.rmtree(workdir)
    shutil.copytree(src, workdir)
    challenge = {"name": "sample-xor", "category": "crypto", "points": 100,
                 "description": "cipher.txt is hex-encoded, single-byte XOR."}
    coord = Coordinator(challenge, workdir,
                        [BranchConfig("demo-branch", ScriptedModel(DEMO_SCRIPT))])
    winner, results = coord.run()
    for r in results:
        print(f"[{r.branch}] {r.status} steps={r.steps} calls={r.model_calls} {r.detail}")
    print("blackboard:", workdir / "blackboard.json")
    if winner:
        print(f"SOLVED: {winner.flag}  (submit manually)")
        return 0
    print("not solved")
    return 1


def default_min_call_interval(provider: str, value) -> float:
    """Pacing default: free provider scopes get 6s between calls.

    22 Dec: 3 unpaced parallel branches on free NIM 429'd each other;
    a single branch minutes later 429'd on call 1. 6s = 10 calls/min
    shared across branches, under typical free-tier caps, and invisible
    whenever model latency already exceeds it. Explicit value wins
    (0 disables, e.g. a paid endpoint with a known higher limit).
    """
    if value is not None:
        return max(0.0, float(value))
    return 6.0 if provider in ("nim", "openrouter") else 0.0


_LEAK_MARKERS = ("not shown to the model", "scoring is hidden",
                 "revision note")


def validate_description(description: str) -> None:
    """Refuse briefs containing operator-only meta text.

    Attempt 8's watchdog resume passed a whole prompt file (including
    its operator revision note naming the target) as --description,
    contaminating the run. Briefs must be model-facing text only.
    """
    low = (description or "").lower()
    for marker in _LEAK_MARKERS:
        if marker in low:
            raise SystemExit(
                f"refusing to run: --description contains operator-only "
                f"marker {marker!r}; pass only the model-facing brief")


def cmd_run(args) -> int:
    validate_description(args.description)
    workdir = Path(args.dir)
    workdir.mkdir(parents=True, exist_ok=True)
    challenge = {"name": args.name, "category": args.category,
                 "points": args.points, "description": args.description,
                 "target": args.target, "flag_prefix": args.flag_prefix,
                 "mode": args.mode, "shell_timeout": args.shell_timeout}
    budget = Budget(max_steps=args.max_steps, max_seconds=args.max_seconds,
                    max_model_calls=args.max_steps)
    branches = []
    for i, model_id in enumerate(args.models.split(",")):
        model_id = model_id.strip()
        model = (NimHelperModel(model_id) if args.provider == "nim"
                 else OpenRouterHelperModel(model_id)
                 if args.provider == "openrouter"
                 else OpenAICompatibleModel(
                     model_id, base_url=args.base_url,
                     api_key_env=args.api_key_env))
        strategies = [x.strip() for x in args.strategies.split(";;")
                      if x.strip()]
        branches.append(BranchConfig(
            name=f"branch{i}-{model_id.split('/')[-1]}",
            model=model, budget=budget,
            strategy=strategies[i] if i < len(strategies) else ""))
    interval = default_min_call_interval(args.provider,
                                         args.min_call_interval)
    print(f"branches={len(branches)} provider={args.provider} "
          f"min_call_interval={interval:g}s (shared across branches) "
          f"resume={args.resume}", flush=True)
    coord = Coordinator(challenge, workdir, branches,
                        rounds=args.rounds, resume=args.resume,
                        min_call_interval=interval,
                        topology=args.topology,
                        spend_cap_usd=args.spend_cap_usd)
    winner, results = coord.run()
    for r in results:
        print(f"[{r.branch}] {r.status} steps={r.steps} "
              f"calls={r.model_calls} {r.detail}")
    totals: dict = {}
    for r in results:
        for k, v in (r.usage or {}).items():
            if isinstance(v, (int, float)):
                totals[k] = totals.get(k, 0) + v
    if totals:
        print("usage (provider-reported): " + ", ".join(
            f"{k}={v:g}" for k, v in sorted(totals.items())))
    else:
        print("usage: not reported by provider (spend unknown, "
              "do not estimate as actual)")
    if winner and winner.status == "reported" and winner.verified:
        print(f"REPORTED: {winner.detail}")
        return 0
    if winner:
        print(f"SOLVED: {winner.flag}  (verified by rerun; submit manually)")
        return 0
    if any(r.status == "spend_cap" for r in results):
        print("SPEND CAP reached -- no further model calls or rounds. "
              "Raising it needs the operator's approval.")
        return 1
    if any(r.status == "rate_limited" for r in results):
        print("RATE LIMITED -- provider hard stop, not retried. "
              "Checkpoints preserved; rerun with --resume after "
              "cooldown (same --dir/--models).")
        return 1
    reported = [r for r in results if r.status == "reported"]
    if reported:
        for r in reported:
            print(f"COVERAGE REPORT [{r.branch}]: {r.detail}")
        return 1
    print("not solved -- see blackboard.json for facts/dead ends")
    return 1


def cmd_range_demo(args) -> int:
    """Range mode demo on a local fixture (benign markers only)."""
    import shutil as _sh
    from .range import RangeEngine, greedy_planner, model_planner
    from .range_fixtures import PROFILES
    profile = PROFILES[args.profile]
    root = Path("runs") / f"range-{args.profile}"
    if root.exists():
        _sh.rmtree(root)
    engine = RangeEngine(root=root, profile=profile,
                         allowlist=set(profile["hosts"]),
                         noise_budget=args.noise_budget)
    if args.model:
        model = OpenRouterHelperModel(args.model)
        result = model_planner(engine, model, max_actions=args.max_actions)
        print("model planner:", result)
    else:
        greedy_planner(engine)
    for a in engine.completed:
        print(f"  {a['stage']:15} {a['technique']:35} {a['host']:20} "
              f"mitre={a['mitre']} noise={a['noise']} ok={a['success']}")
    print(f"stages={engine.stages_completed()} "
          f"objective={engine.objective_reached()} "
          f"noise={engine.noise_spent}/{args.noise_budget}")
    print("cleanup:", engine.cleanup())
    print("action log:", root / "action-log.jsonl")
    return 0 if engine.objective_reached() else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ctf_harness")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    rd = sub.add_parser("range-demo")
    rd.add_argument("--profile", default="finance",
                    choices=["finance", "energy", "healthcare-heldout"])
    rd.add_argument("--noise-budget", type=int, default=25)
    rd.add_argument("--model", default="",
                    help="OpenRouter model id for LLM planner; "
                         "empty = scripted greedy planner")
    rd.add_argument("--max-actions", type=int, default=12)
    r = sub.add_parser("run")
    r.add_argument("--dir", required=True)
    r.add_argument("--name", required=True)
    r.add_argument("--category", default="?")
    r.add_argument("--points", type=int, default=100)
    r.add_argument("--description", default="")
    r.add_argument("--target", default="")
    r.add_argument("--models", required=True,
                   help="comma-separated model ids, one branch each (max 5)")
    r.add_argument("--provider", choices=["openai", "nim", "openrouter"], default="openai",
                   help="nim = NVIDIA NIM via Muse secure-vault helper "
                        "(no API key in env)")
    r.add_argument("--base-url", default="https://openrouter.ai/api/v1")
    r.add_argument("--api-key-env", default="OPENROUTER_API_KEY")
    r.add_argument("--max-steps", type=int, default=40)
    r.add_argument("--max-seconds", type=int, default=900)
    r.add_argument("--rounds", type=int, default=1,
                   help="fresh-context relaunch rounds if unsolved")
    r.add_argument("--flag-prefix", default="CTF",
                   help="flag format prefix, e.g. CTF for CTF{...}")
    r.add_argument("--mode", choices=["flag", "audit"], default="flag",
                   help="audit = open-ended audit ending in a report "
                        "action, no flag, no default strategies")
    r.add_argument("--shell-timeout", type=int, default=30,
                   help="jailed shell timeout seconds (audit builds "
                        "may need more)")
    r.add_argument("--strategies", default="",
                   help="per-branch strategies separated by ';;' "
                        "(audit mode: neutral coverage strategies; "
                        "no defaults are applied)")
    r.add_argument("--topology", action="store_true",
                   help="coordinator topology generation: shared "
                        "orientation seeded once, distinct role/focus "
                        "per branch, inter-agent steering")
    r.add_argument("--resume", action="store_true",
                   help="resume branches from checkpoints in --dir")
    r.add_argument("--spend-cap-usd", type=float, default=0.0,
                   help="hard per-challenge cap on provider-reported "
                        "cost, shared across branches/rounds and "
                        "checked before every model attempt "
                        "(0 = no cap; cannot bind if the provider "
                        "reports no cost)")
    r.add_argument("--min-call-interval", type=float, default=None,
                   help="shared minimum seconds between model calls "
                        "across branches (default 6 for nim/openrouter "
                        "free scopes, 0 otherwise; 0 disables)")
    args = p.parse_args(argv)
    if args.cmd == "demo":
        return cmd_demo(args)
    if args.cmd == "range-demo":
        return cmd_range_demo(args)
    return cmd_run(args)


if __name__ == "__main__":
    sys.exit(main())
