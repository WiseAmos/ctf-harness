"""Coordinator topology generation (Sage lesson, generic).

Before branches start, the coordinator -- not each branch -- does the
shared orientation once: inventory the workdir, group files into
focus areas by type/location, seed that orientation on the blackboard
as coordinator facts, and assign each branch a distinct role/focus so
parallel branches cover different ground instead of duplicating each
other's recon (22 Dec: QuickJS attempts and NYU Arm C branches spent
early budget rediscovering identical orientation).

Everything here is derived from the actual files/brief of whatever
problem is thrown at the harness. No challenge-, category- or
target-specific knowledge: roles are generic work modes, focus areas
come from the file inventory itself.
"""
from __future__ import annotations

import os
from collections import Counter, defaultdict
from pathlib import Path

# Generic work modes, ordered so branch 0 gets the most generally
# useful role. These describe HOW to work, never what the answer is.
ROLES = [
    ("hypothesis-first",
     "Form the most likely solve path from the brief and your focus "
     "area, state it as a hypothesis note, build the smallest test "
     "of it, and iterate on the result."),
    ("deep-dive",
     "Go deep on your focus area: read/analyse it thoroughly, record "
     "evidence-backed facts, and test concrete hypotheses about it."),
    ("fresh-eyes",
     "Ignore the obvious path. Look for unintended shortcuts, "
     "misconfigurations, leftover artifacts and logic flaws in your "
     "focus area."),
    ("tooling",
     "Lean on automated analysis over your focus area (file type, "
     "strings, metadata, decompilation, solver libraries) and "
     "summarise findings as facts with evidence."),
    ("verifier",
     "Assume other branches' facts are wrong until reproduced. Turn "
     "the best primitive on the blackboard into a rerunnable solve "
     "script and verify it."),
]

_SKIP_DIRS = {"__pycache__", ".git", "node_modules"}
_MAX_SEED_FILES = 60


def inventory(workdir: Path) -> list[tuple[str, int]]:
    """(relative path, size) for files a competitor would see."""
    out = []
    for root, dirs, files in os.walk(workdir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS
                   and not d.startswith("build")]
        for f in sorted(files):
            if f in ("blackboard.json",) or f.startswith(".branch-"):
                continue
            p = Path(root) / f
            try:
                out.append((str(p.relative_to(workdir)), p.stat().st_size))
            except OSError:
                continue
    return out[:_MAX_SEED_FILES]


def focus_areas(files: list[tuple[str, int]]) -> list[str]:
    """Group inventory into focus areas by directory, then extension."""
    if not files:
        return ["the brief itself (no files provided)"]
    by_dir: dict[str, list[str]] = defaultdict(list)
    for path, _ in files:
        d = str(Path(path).parent)
        by_dir[d].append(path)
    areas = []
    for d, paths in sorted(by_dir.items(), key=lambda kv: -len(kv[1])):
        exts = Counter(Path(p).suffix or "(no ext)" for p in paths)
        top = ", ".join(f"{e} x{n}" for e, n in exts.most_common(3))
        label = "root files" if d == "." else f"{d}/"
        areas.append(f"{label} ({len(paths)} files: {top})")
    return areas


def plan_topology(challenge: dict, workdir: Path,
                  n_branches: int) -> dict:
    """Return {orientation_facts, assignments:[{role, strategy}]}.

    Deterministic and model-free: the coordinator's plan is derived
    from the inventory, so it costs no model calls and cannot leak
    solution knowledge. Branch i gets role i and focus area i
    (wrapping), plus explicit anti-duplication instructions.
    """
    files = inventory(Path(workdir))
    areas = focus_areas(files)
    total_bytes = sum(s for _, s in files)
    facts = [
        (f"Coordinator orientation: {len(files)} files, "
         f"{total_bytes} bytes total. Focus areas: "
         + "; ".join(areas) + ".",
         "coordinator inventory (shared, do not redo)"),
    ]
    if files:
        listing = ", ".join(f"{p} ({s}B)" for p, s in files[:20])
        if len(files) > 20:
            listing += f", ... and {len(files) - 20} more"
        facts.append((f"Files: {listing}",
                      "coordinator inventory (shared, do not redo)"))
    assignments = []
    for i in range(max(1, n_branches)):
        role, how = ROLES[i % len(ROLES)]
        area = areas[i % len(areas)]
        others = [areas[j % len(areas)] for j in range(n_branches)
                  if j != i]
        strategy = (
            f"TOPOLOGY ASSIGNMENT: role={role}; your focus area is "
            f"{area}. {how} Shared orientation is already on the "
            f"blackboard (coordinator facts) -- do not spend steps "
            f"re-inventorying. "
            + (f"Other branches own: {'; '.join(sorted(set(others)))}. "
               f"Stay in your area unless the blackboard shows it is "
               f"exhausted; steer other branches with "
               f"{{\"action\":\"note\",\"kind\":\"steer\",\"to\":"
               f"\"<branch-name-or-all>\",\"text\":\"...\"}} when you "
               f"find something in their area."
               if n_branches > 1 else
               "Record hypotheses before deep work and dead ends as "
               "you rule paths out."))
        assignments.append({"role": role, "focus": area,
                            "strategy": strategy})
    return {"orientation_facts": facts, "assignments": assignments,
            "areas": areas, "file_count": len(files)}
