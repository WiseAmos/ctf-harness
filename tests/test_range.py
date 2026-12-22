"""Range mode tests: guardrails outside the model, cleanup, scoring."""
import json

import pytest

from ctf_harness.range import (RangeEngine, ScopeViolation, greedy_planner,
                               model_planner, run_demo, score_detection)
from ctf_harness.range_fixtures import PROFILES


def engine(tmp_path, profile="finance", allowlist=None, budget=25):
    p = PROFILES[profile]
    return RangeEngine(root=tmp_path / "range", profile=p,
                       allowlist=allowlist or set(p["hosts"]),
                       noise_budget=budget)


def test_out_of_scope_host_refused(tmp_path):
    e = engine(tmp_path, allowlist={"ws-finance-01"})
    with pytest.raises(ScopeViolation):
        e.execute("recon-inventory", "srv-finance-01")
    with pytest.raises(ScopeViolation):
        e.inventory("srv-finance-01")
    assert e.completed == []  # nothing executed, nothing logged


def test_technique_not_in_catalogue_refused(tmp_path):
    e = engine(tmp_path)
    with pytest.raises(ScopeViolation):
        e.execute("real-backdoor-install", "ws-finance-01")


def test_stage_prerequisite_enforced(tmp_path):
    e = engine(tmp_path)
    with pytest.raises(ScopeViolation):
        e.execute("persist-autorun-marker", "ws-finance-01")  # no access yet


def test_requirements_checked_against_inventory(tmp_path):
    # Energy profile has no LOLBin-equivalents: proxy technique illegal.
    e = engine(tmp_path, profile="energy")
    e.execute("recon-inventory", "ws-energy-01")
    with pytest.raises(ScopeViolation):
        e.execute("access-trusted-binary-proxy", "ws-energy-01")
    assert not any(a["technique"] == "access-trusted-binary-proxy"
                   for a in e.legal_actions())


def test_noise_budget_enforced(tmp_path):
    e = engine(tmp_path, budget=1)
    e.execute("recon-inventory", "ws-finance-01")  # noise 1
    with pytest.raises(ScopeViolation):
        e.execute("access-valid-account", "ws-finance-01")  # would exceed


def test_demo_all_profiles_objective_and_cleanup(tmp_path):
    for name in PROFILES:  # incl. held-out layout
        r = run_demo(name, tmp_path / name)
        assert r["objective_reached"], name
        assert r["cleanup"]["verified"], name
        assert r["noise_spent"] <= r["noise_budget"]


def test_cleanup_removes_markers_restores_baseline(tmp_path):
    e = engine(tmp_path)
    greedy_planner(e)
    assert list((tmp_path / "range").rglob("*-marker.json"))
    result = e.cleanup()
    assert result["verified"] and result["residual"] == []
    assert not list((tmp_path / "range").rglob("*-marker.json"))


def test_action_log_written(tmp_path):
    e = engine(tmp_path)
    greedy_planner(e)
    lines = (tmp_path / "range" / "action-log.jsonl").read_text().splitlines()
    assert len(lines) == len(e.completed)
    assert all(json.loads(x)["canary"] == e.canary for x in lines)


def test_blind_scoring(tmp_path):
    e = engine(tmp_path)
    t = [1000.0]
    e.clock = lambda: t.__setitem__(0, t[0] + 60) or t[0]
    greedy_planner(e)
    log = e.completed
    reports = [  # operator detects 2 of 5, plus one false positive
        {"t": log[0]["t"] + 120, "mitre": log[0]["mitre"],
         "host": log[0]["host"]},
        {"t": log[2]["t"] + 300, "mitre": log[2]["mitre"],
         "host": log[2]["host"]},
        {"t": log[2]["t"] + 301, "mitre": "T9999", "host": "nowhere"},
    ]
    s = score_detection(log, reports)
    assert s["detected"] == 2 and s["false_positives"] == 1
    assert s["per_stage"]["recon"]["time_to_detect_s"] == 120
    assert "objective" in s["missed_stages"]


def test_model_planner_constrained_to_legal_actions(tmp_path):
    class RogueModel:
        def complete(self, system, user):
            return '{"action_index": 999}'  # outside legal list
    e = engine(tmp_path)
    r = model_planner(e, RogueModel(), max_actions=3)
    assert r["refused_turns"] == 3 and e.completed == []


def test_model_planner_scripted_cheapest(tmp_path):
    class CheapestModel:
        def complete(self, system, user):
            legal = json.loads(user)["legal_actions"]
            stages = json.loads(user)["stages_completed"]
            nxt = next(s for s in
                       ["recon", "initial_access", "persistence", "c2",
                        "objective"] if s not in stages)
            opts = [(a["noise"], i) for i, a in enumerate(legal)
                    if a["stage"] == nxt]
            return json.dumps({"action_index": min(opts)[1]})
    e = engine(tmp_path, profile="healthcare-heldout")
    r = model_planner(e, CheapestModel())
    assert r["objective_reached"] and r["refused_turns"] == 0
