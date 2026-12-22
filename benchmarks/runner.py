#!/usr/bin/env python3
"""Benchmark runner: manifest -> fresh run dirs -> honest results table.

Manifest format (JSON list):
[{"name": "vault-vm", "category": "rev", "points": 400,
  "description": "...", "challenge_dir": "benchmarks/complex-vm-vault/challenge",
  "expected_sha256": "<hex of flag>"}]

Every run is recorded, including failures. A solve counts only when a
verified flag candidate's SHA-256 matches expected_sha256. No reruns
are hidden: run ids are timestamped and results append to results.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_manifest(path: Path) -> list[dict]:
    items = json.loads(path.read_text())
    for i, item in enumerate(items):
        for key in ("name", "description", "challenge_dir", "expected_sha256"):
            if key not in item:
                raise ValueError(f"manifest[{i}] missing {key}")
        if len(item["expected_sha256"]) != 64:
            raise ValueError(f"manifest[{i}] expected_sha256 must be 64 hex")
    return items


def score_run(run_dir: Path, expected_sha256: str) -> dict:
    board_path = run_dir / "blackboard.json"
    result = {"solved": False, "verified_candidates": 0, "facts": 0,
              "dead_ends": 0, "events": []}
    if not board_path.exists():
        result["events"].append("no blackboard produced")
        return result
    board = json.loads(board_path.read_text())
    result["facts"] = len(board.get("facts", []))
    result["dead_ends"] = len(board.get("dead_ends", []))
    for cand in board.get("flag_candidates", []):
        if cand.get("verified"):
            result["verified_candidates"] += 1
            digest = hashlib.sha256(cand["flag"].encode()).hexdigest()
            if digest == expected_sha256:
                result["solved"] = True
    result["events"] = [e.get("text", "")[:200]
                        for e in board.get("events", [])]
    return result


def effective_spend_cap(args, spent: float) -> float:
    """Per-challenge cap for the next launch.

    The tighter of the explicit per-challenge cap and what remains
    of the invocation cap, so one challenge cannot blow the whole
    arm budget before the between-challenge check runs (22 Dec
    held-out arms: per-chunk caps multiplied past the registered
    per-arm cap). Parallel chunk invocations still cannot see each
    other -- split the arm cap across chunks explicitly.
    """
    caps = []
    per = getattr(args, "per_challenge_spend_cap_usd", 0.0) or 0.0
    if per > 0:
        caps.append(per)
    total = getattr(args, "spend_cap_usd", 0.0) or 0.0
    if total > 0:
        caps.append(max(0.0, total - spent))
    return min(caps) if caps else 0.0


def run_one(item: dict, args) -> dict:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    run_dir = ROOT / "runs" / f"bench-{item['name']}-{stamp}"
    src = (ROOT / item["challenge_dir"]).resolve()
    if not src.is_dir():
        raise ValueError(f"challenge_dir not found: {src}")
    run_dir.mkdir(parents=True, exist_ok=False)
    for f in src.rglob("*"):
        if f.is_file():
            dest = run_dir / f.relative_to(src)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, dest)
    cmd = [sys.executable, "-m", "ctf_harness", "run",
           "--provider", args.provider, "--dir", str(run_dir),
           "--name", item["name"], "--category", item.get("category", "misc"),
           "--points", str(item.get("points") or 100),
           "--description", item["description"],
           "--models", args.models,
           "--max-steps", str(args.max_steps),
           "--max-seconds", str(args.max_seconds),
           "--rounds", str(args.rounds),
           "--flag-prefix", str(item.get("flag_prefix", "CTF"))]
    if getattr(args, "strategies", ""):
        cmd += ["--strategies", args.strategies]
    if getattr(args, "topology", False):
        cmd += ["--topology"]
    if getattr(args, "min_call_interval", None) is not None:
        cmd += ["--min-call-interval", str(args.min_call_interval)]
    cap = getattr(args, "effective_spend_cap_usd", 0.0) or 0.0
    if cap > 0:
        cmd += ["--spend-cap-usd", f"{cap:.6f}"]
    start = time.time()
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                          errors="replace",
                          timeout=args.max_seconds * args.rounds + 600)
    wall = time.time() - start
    scored = score_run(run_dir, item["expected_sha256"])
    usage = {}
    m = re.search(r"usage \(provider-reported\): (.+)", proc.stdout)
    if m:
        for kv in m.group(1).split(", "):
            if "=" in kv:
                k, v = kv.split("=", 1)
                try:
                    usage[k] = float(v) if "." in v else int(v)
                except ValueError:
                    usage[k] = v
    branches = [{"branch": b, "status": st, "steps": int(sp),
                 "calls": int(cl)}
                for b, st, sp, cl in re.findall(
                    r"\[(branch\d+-[^\]]+)\] (\w+) steps=(\d+) calls=(\d+)",
                    proc.stdout)]
    return {"name": item["name"], "category": item.get("category", "misc"),
            "points": item.get("points"),
            "arm": getattr(args, "arm", ""),
            "provider": args.provider, "models": args.models,
            "budget": {"max_steps_per_branch": args.max_steps,
                       "max_seconds": args.max_seconds,
                       "rounds": args.rounds,
                       "branches": len(args.models.split(",")), "topology": bool(getattr(args, "topology", False)),
                       "spend_cap_usd": cap or None},
            "usage": usage, "cost_usd": usage.get("cost"),
            "branches": branches,
            "run_dir": str(run_dir.relative_to(ROOT)),
            "wall_seconds": round(wall, 1), "exit_code": proc.returncode,
            "stdout_tail": proc.stdout[-2000:], **scored}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--provider", default="nim")
    ap.add_argument("--models", default="qwen/qwen4-35b-a3b,z-ai/glm-5.3-flash")
    ap.add_argument("--max-steps", type=int, default=35)
    ap.add_argument("--max-seconds", type=int, default=1800)
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--arm", default="", help="label recorded per result")
    ap.add_argument("--strategies", default="")
    ap.add_argument("--topology", action="store_true")
    ap.add_argument("--min-call-interval", type=float, default=None)
    ap.add_argument("--per-challenge-spend-cap-usd", type=float,
                    default=0.0,
                    help="hard cap passed into each challenge run, "
                         "enforced before every model attempt "
                         "(0 = none; combined with --spend-cap-usd "
                         "remaining, tighter wins)")
    ap.add_argument("--spend-cap-usd", type=float, default=0.0,
                    help="stop launching new challenges once cumulative "
                         "provider-reported cost in this invocation "
                         "reaches this cap (0 = no cap)")
    ap.add_argument("--results", default="benchmarks/results.json", help="results file to append to (parallel chunks use separate files)")
    ap.add_argument("--dry-run", action="store_true",
                    help="validate manifest only, run nothing")
    args = ap.parse_args()

    items = load_manifest(Path(args.manifest))
    print(f"manifest ok: {len(items)} challenges")
    if args.dry_run:
        for item in items:
            print(f"- {item['name']} [{item.get('category', 'misc')}] "
                  f"{item['challenge_dir']}")
        return 0

    results = []
    spent = 0.0
    for item in items:
        if args.spend_cap_usd and spent >= args.spend_cap_usd:
            print(f"spend cap ${args.spend_cap_usd} reached "
                  f"(spent ${spent:.4f}); not launching {item['name']}")
            r = {"name": item["name"], "solved": False,
                 "arm": args.arm, "error": "not launched: spend cap"}
            out = ROOT / args.results
            prior = json.loads(out.read_text()) if out.exists() else []
            out.write_text(json.dumps(prior + [r], indent=2))
            results.append(r)
            continue
        print(f"== {item['name']} ==")
        args.effective_spend_cap_usd = effective_spend_cap(args, spent)
        try:
            r = run_one(item, args)
        except Exception as e:  # record, never hide a failure
            r = {"name": item["name"], "solved": False, "error": str(e)}
        print(json.dumps({k: r[k] for k in
                          ("name", "solved", "wall_seconds", "exit_code")
                          if k in r}), flush=True)
        results.append(r)
        if isinstance(r.get("cost_usd"), (int, float)):
            spent += r["cost_usd"]
            print(f"cumulative spend this invocation: ${spent:.4f}",
                  flush=True)
        # Append per item, not at manifest end: a killed runner must
        # not lose scoring for challenges already finished (22 Dec).
        out = ROOT / args.results
        prior = json.loads(out.read_text()) if out.exists() else []
        out.write_text(json.dumps(prior + [r], indent=2))
    solved = sum(1 for r in results if r.get("solved"))
    print(f"solved {solved}/{len(results)}; appended to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
