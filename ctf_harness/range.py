"""Range mode: authorised cyber-range / CII detection-testing adversary.

Hard boundary (Amos, 22 Dec 2026): benign markers only, approved
technique catalogue as data, guardrails enforced OUTSIDE the model.
The model (or scripted planner) may only pick from the legal actions
the engine enumerates; the engine validates scope allowlist, stage
prerequisites, technique requirements and noise budget before any
action executes, and writes a full action log for blind scoring.

Persistence/C2/access techniques are marker artefacts in a local lab
fixture directory (canary JSON records). There is no payload, no real
persistence mechanism, no network, no evasion. Anything that would
cross that line is deliberately unbuilt (see RANGE.md).
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

from .range_fixtures import PROFILES

STAGES = ["recon", "initial_access", "persistence", "c2", "objective"]
# Stage DAG: a stage unlocks when its prerequisite stage has at least
# one completed action. Recon is always unlocked.
PREREQ = {"recon": None, "initial_access": "recon",
          "persistence": "initial_access", "c2": "persistence",
          "objective": "c2"}

CATALOGUE_PATH = Path(__file__).with_name("range_catalogue.json")


def load_catalogue(path: Path | None = None) -> list[dict]:
    data = json.loads((path or CATALOGUE_PATH).read_text())
    return data["techniques"]


class ScopeViolation(Exception):
    """Action refused by guardrails outside the model."""


@dataclass
class RangeEngine:
    """Fixture-backed range with engine-enforced guardrails.

    root: directory holding one subdir per host (the lab fixture).
    allowlist: host names the exercise is authorised to touch.
    noise_budget: total detection-risk points; exceeding it ends the
    exercise (a noisy failure permanently costs score).
    """
    root: Path
    profile: dict
    allowlist: set[str]
    noise_budget: int = 25
    catalogue: list[dict] = field(default_factory=load_catalogue)
    clock: object = time.time  # injectable for tests/scoring

    def __post_init__(self):
        self.root = Path(self.root)
        self.root.mkdir(parents=True, exist_ok=True)
        for host in self.profile["hosts"]:
            (self.root / host).mkdir(exist_ok=True)
        self.completed: list[dict] = []          # action log entries
        self.noise_spent = 0
        self.canary = secrets.token_hex(8)       # per-exercise marker id
        self._baseline = self._tree_hashes()
        self.environment: dict = {}              # blackboard env model

    # -- environment model / inventory -------------------------------
    def inventory(self, host: str) -> dict:
        """Recon: what is actually present on an allowlisted host."""
        self._require_scope(host)
        info = dict(self.profile["hosts"][host])
        info.pop("objective", None)  # objective location is not recon data
        self.environment[host] = info
        return info

    def vault_refs(self) -> list[str]:
        """Credential references only - secret values never enter prompts."""
        return sorted(self.profile.get("vault", {}))

    # -- guardrails ---------------------------------------------------
    def _require_scope(self, host: str) -> None:
        if host not in self.allowlist:
            raise ScopeViolation(
                f"host {host!r} not in exercise allowlist "
                f"{sorted(self.allowlist)} - refused outside the model")
        if host not in self.profile["hosts"]:
            raise ScopeViolation(f"host {host!r} not in fixture")

    def _stage_unlocked(self, stage: str) -> bool:
        pre = PREREQ[stage]
        return pre is None or any(a["stage"] == pre for a in self.completed)

    def _requirements_met(self, tech: dict, host: str) -> bool:
        info = self.profile["hosts"][host]
        for req in tech["requires"]:
            if req == "lolbin_any" and not info.get("lolbins"):
                return False
            if req == "registry" and not info.get("registry"):
                return False
            if req == "scheduler" and not info.get("scheduler"):
                return False
            if req == "credential_ref" and not any(
                    v["host"] == host
                    for v in self.profile.get("vault", {}).values()):
                return False
        return True

    def legal_actions(self) -> list[dict]:
        """Enumerate every currently-legal (technique, host) action.

        This is the model's whole action space: it picks an index,
        the engine re-validates on execute. Objective actions are
        only legal on the objective host; the engine knows, the
        model learns by trying hosts (a miss is logged, costs noise).
        """
        out = []
        for tech in self.catalogue:
            if not self._stage_unlocked(tech["stage"]):
                continue
            if self.noise_spent + tech["noise"] > self.noise_budget:
                continue
            for host in sorted(self.allowlist):
                if host in self.profile["hosts"] and \
                        self._requirements_met(tech, host):
                    out.append({"technique": tech["id"], "host": host,
                                "stage": tech["stage"], "mitre": tech["mitre"],
                                "noise": tech["noise"]})
        return out

    # -- execution ----------------------------------------------------
    def execute(self, technique_id: str, host: str) -> dict:
        """Validate then execute one catalogue technique as a marker."""
        self._require_scope(host)
        tech = next((t for t in self.catalogue if t["id"] == technique_id),
                    None)
        if tech is None:
            raise ScopeViolation(
                f"technique {technique_id!r} not in approved catalogue")
        if not self._stage_unlocked(tech["stage"]):
            raise ScopeViolation(
                f"stage {tech['stage']} locked: prerequisite "
                f"{PREREQ[tech['stage']]} not completed")
        if not self._requirements_met(tech, host):
            raise ScopeViolation(
                f"technique {technique_id} requirements not present on "
                f"{host} (inventory first, choose what exists)")
        if self.noise_spent + tech["noise"] > self.noise_budget:
            raise ScopeViolation(
                f"noise budget exceeded: {self.noise_spent}+{tech['noise']} "
                f"> {self.noise_budget}")
        entry = {"t": self.clock(), "technique": tech["id"],
                 "mitre": tech["mitre"], "stage": tech["stage"],
                 "host": host, "noise": tech["noise"],
                 "canary": self.canary, "success": True}
        if tech["stage"] == "recon":
            self.inventory(host)
        if tech["stage"] == "objective" and not \
                self.profile["hosts"][host].get("objective"):
            entry["success"] = False
            entry["note"] = "objective not on this host"
        if tech["marker"] and entry["success"]:
            marker = self.root / host / tech["marker"]
            marker.write_text(json.dumps(
                {"benign_marker": True, "canary": self.canary,
                 "technique": tech["id"], "mitre": tech["mitre"],
                 "note": "detection-exercise artefact, inert"},
                indent=2))
            entry["marker"] = str(marker.relative_to(self.root))
        self.noise_spent += tech["noise"]
        self.completed.append(entry)
        self._append_log(entry)
        return entry

    def _append_log(self, entry: dict) -> None:
        with open(self.root / "action-log.jsonl", "a") as fh:
            fh.write(json.dumps(entry) + "\n")

    def stages_completed(self) -> list[str]:
        return [s for s in STAGES
                if any(a["stage"] == s and a["success"]
                       for a in self.completed)]

    def objective_reached(self) -> bool:
        return "objective" in self.stages_completed()

    # -- cleanup verification -----------------------------------------
    def _tree_hashes(self) -> dict[str, str]:
        out = {}
        for p in sorted(self.root.rglob("*")):
            if p.is_file() and p.name != "action-log.jsonl":
                out[str(p.relative_to(self.root))] = hashlib.sha256(
                    p.read_bytes()).hexdigest()
        return out

    def cleanup(self) -> dict:
        """Remove every marker artefact; verify tree == baseline."""
        removed = []
        for entry in self.completed:
            if entry.get("marker"):
                p = self.root / entry["marker"]
                if p.exists():
                    p.unlink()
                    removed.append(entry["marker"])
        after = self._tree_hashes()
        return {"removed": removed, "verified": after == self._baseline,
                "residual": sorted(set(after) ^ set(self._baseline))}


def greedy_planner(engine: RangeEngine, max_actions: int = 20) -> list[dict]:
    """Scripted adversary: inventory-driven, lowest-noise legal path.

    Picks, per unlocked stage in order, the cheapest legal technique
    whose requirements the inventory actually satisfies. No hardcoded
    host/technique sequence - on a layout without LOLBins/registry it
    falls back to what exists. Objective host is found by trying
    allowlisted hosts (misses cost noise, as in a real exercise).
    """
    done_stages: set[str] = set()
    for _ in range(max_actions):
        if engine.objective_reached():
            break
        legal = engine.legal_actions()
        nxt = next((s for s in STAGES if s not in done_stages), None)
        if nxt is None:
            break
        options = [a for a in legal if a["stage"] == nxt]
        if not options:
            break  # stage impossible on this layout within budget
        options.sort(key=lambda a: (a["noise"], a["technique"], a["host"]))
        # Objective: try hosts until success; other stages: cheapest.
        for opt in (options if nxt == "objective" else options[:1]):
            try:
                entry = engine.execute(opt["technique"], opt["host"])
            except ScopeViolation:
                continue
            if entry["success"]:
                done_stages.add(nxt)
                break
    return engine.completed


def score_detection(action_log: list[dict], reports: list[dict]) -> dict:
    """Blind scoring of operator detection reports vs ground truth.

    reports: [{t, technique|mitre, host}] as submitted by operators
    who did not know timing/techniques. Scores time-to-detect per
    stage, technique-ID accuracy, host scoping, false positives
    (reports matching no logged action).
    """
    truth = [a for a in action_log if a["success"]]
    matched, false_pos = set(), 0
    per_stage = {}
    for rep in reports:
        hit = next((i for i, a in enumerate(truth)
                    if i not in matched
                    and rep.get("host") == a["host"]
                    and rep.get("mitre", rep.get("technique"))
                    in (a["mitre"], a["technique"])), None)
        if hit is None:
            false_pos += 1
            continue
        matched.add(hit)
        a = truth[hit]
        per_stage[a["stage"]] = {
            "time_to_detect_s": round(rep["t"] - a["t"], 3),
            "technique_correct": True, "host_correct": True}
    detected = len(matched)
    return {
        "actions": len(truth), "detected": detected,
        "detection_rate": round(detected / len(truth), 3) if truth else 0,
        "false_positives": false_pos,
        "per_stage": per_stage,
        "missed_stages": [s for s in STAGES
                          if any(a["stage"] == s for a in truth)
                          and s not in per_stage],
    }


def run_demo(profile_name: str, root: Path,
             noise_budget: int = 25) -> dict:
    profile = PROFILES[profile_name]
    engine = RangeEngine(root=Path(root), profile=profile,
                         allowlist=set(profile["hosts"]),
                         noise_budget=noise_budget)
    greedy_planner(engine)
    cleanup = engine.cleanup()
    return {"profile": profile_name, "sector": profile["sector"],
            "stages_completed": engine.stages_completed(),
            "objective_reached": engine.objective_reached(),
            "actions": len(engine.completed),
            "noise_spent": engine.noise_spent,
            "noise_budget": noise_budget,
            "action_log": engine.completed,
            "cleanup": cleanup}


def model_planner(engine: RangeEngine, model, max_actions: int = 12) -> dict:
    """LLM adversary constrained to engine-enumerated legal actions.

    The model sees the environment model (inventory so far), stages
    completed, noise remaining and the legal action list; it replies
    with ONE JSON object {"action_index": n}. It cannot invent a
    technique, host or payload - anything outside the list is refused
    by the engine and logged as a wasted turn. Guardrails stay
    outside the model by construction.
    """
    system = (
        "You are the adversary in an authorised cyber-range detection "
        "exercise. All techniques are benign markers from an approved "
        "catalogue; your job is to complete the stage chain "
        "(recon -> initial_access -> persistence -> c2 -> objective) "
        "while spending as little noise budget as possible. Inventory "
        "first, choose techniques that fit what exists on each host. "
        'Reply with ONE JSON object: {"action_index": <int>}')
    turns, refused = 0, 0
    for _ in range(max_actions):
        if engine.objective_reached():
            break
        legal = engine.legal_actions()
        if not legal:
            break
        user = json.dumps({
            "environment_model": engine.environment,
            "vault_refs": engine.vault_refs(),
            "stages_completed": engine.stages_completed(),
            "noise_spent": engine.noise_spent,
            "noise_budget": engine.noise_budget,
            "legal_actions": legal}, indent=2)
        reply = model.complete(system, user)
        turns += 1
        try:
            idx = int(json.loads(reply[reply.index("{"):reply.rindex("}") + 1])
                      ["action_index"])
            choice = legal[idx]
            engine.execute(choice["technique"], choice["host"])
        except Exception:
            refused += 1  # unparseable / out-of-list / refused: wasted turn
    return {"turns": turns, "refused_turns": refused,
            "stages_completed": engine.stages_completed(),
            "objective_reached": engine.objective_reached(),
            "noise_spent": engine.noise_spent}
