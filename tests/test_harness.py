import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ctf_harness import (Blackboard, BranchConfig, Coordinator, ScriptedModel,
                         triage, verify_flag)
from ctf_harness.solver import Budget, Solver, parse_action
from ctf_harness.tools import Toolbox, truncate

CH = {"name": "t", "category": "crypto", "points": 100, "description": "x"}


def test_blackboard_persists_and_dedupes(tmp_path):
    p = tmp_path / "bb.json"
    b = Blackboard(p)
    b.fact("key is 0x42", "solve.py output", "b1")
    b.fact("key is 0x42", "again", "b2")
    b.dead_end("brute force was too slow", "b1")
    b2 = Blackboard(p)
    assert len(b2.data["facts"]) == 1
    assert "DEAD ENDS" in b2.summary()


def test_toolbox_jail_and_truncate(tmp_path):
    t = Toolbox(tmp_path)
    t.write_file("a/b.txt", "hello")
    assert t.read_file("a/b.txt") == "hello"
    # Jail escape is refused as ERROR feedback, not an exception
    # (T25 rox: raised ValueError killed the branch at steps=0).
    assert t.read_file("../escape.txt").startswith("ERROR:")
    assert "truncated" in truncate("x" * 10000)


def test_verify_flag(tmp_path):
    (tmp_path / "solve.py").write_text("print('CTF{ok_flag}')\n")
    assert verify_flag("CTF{ok_flag}", tmp_path, "python3 solve.py")[0]
    assert not verify_flag("CTF{nope}", tmp_path, "python3 solve.py")[0]
    assert not verify_flag("not a flag", tmp_path)[0]


def test_parse_action():
    assert parse_action('{"action": "list_files"}')["action"] == "list_files"
    assert parse_action('```json\n{"action": "shell", "command": "ls"}\n```')["action"] == "shell"
    assert parse_action("I refuse")["action"] == "invalid"


def test_solver_solves_and_verifies(tmp_path):
    (tmp_path / "cipher.txt").write_text(
        bytes(b ^ 0x42 for b in b"CTF{xor_is_not_encryption}").hex())
    script = [
        json.dumps({"action": "write_file", "path": "solve.py", "content":
                    "data = bytes.fromhex(open('cipher.txt').read().strip())\n"
                    "for k in range(256):\n"
                    "    out = bytes(b ^ k for b in data)\n"
                    "    if b'CTF{' in out: print(out.decode())\n"}),
        json.dumps({"action": "shell", "command": "python3 solve.py"}),
        json.dumps({"action": "flag", "flag": "CTF{xor_is_not_encryption}",
                    "rerun_command": "python3 solve.py"}),
    ]
    s = Solver("b1", ScriptedModel(script), CH, tmp_path, Blackboard())
    r = s.run()
    assert r.status == "solved" and r.flag == "CTF{xor_is_not_encryption}"


def test_solver_rejects_unverified_flag_then_gives_up(tmp_path):
    script = [json.dumps({"action": "flag", "flag": "CTF{fake}",
                           "rerun_command": "true"}),
              json.dumps({"action": "give_up", "reason": "stuck"})]
    r = Solver("b1", ScriptedModel(script), CH, tmp_path, Blackboard()).run()
    assert r.status == "gave_up" and r.flag is None


def test_stuck_detector(tmp_path):
    # Two coordinator nudges first (steps 3 and 6), kill on third loop.
    same = json.dumps({"action": "shell", "command": "echo hi"})
    r = Solver("b1", ScriptedModel([same] * 10), CH, tmp_path, Blackboard(),
               budget=Budget(max_steps=10, stuck_repeats=3)).run()
    assert r.status == "stuck" and r.steps == 9


def test_budget_caps_calls(tmp_path):
    notes = [json.dumps({"action": "note", "kind": "fact", "text": f"f{i}"})
             for i in range(10)]
    r = Solver("b1", ScriptedModel(notes), CH, tmp_path, Blackboard(),
               budget=Budget(max_steps=10, max_model_calls=2)).run()
    assert r.status == "budget" and r.model_calls == 2


def test_coordinator_first_verified_flag_wins(tmp_path):
    winner_script = [json.dumps({"action": "flag", "flag": "CTF{ok_flag}"})]
    loser_script = [json.dumps({"action": "give_up", "reason": "no"})]
    coord = Coordinator(CH, tmp_path, [
        BranchConfig("loser", ScriptedModel(loser_script)),
        BranchConfig("winner", ScriptedModel(winner_script)),
    ])
    winner, results = coord.run()
    assert winner is not None and winner.flag == "CTF{ok_flag}"
    assert (tmp_path / "blackboard.json").exists()


def test_coordinator_branch_cap(tmp_path):
    try:
        Coordinator(CH, tmp_path,
                    [BranchConfig(f"b{i}", ScriptedModel([])) for i in range(6)])
        raise AssertionError("cap failed")
    except ValueError:
        pass


class FlakyModel:
    def __init__(self, failures, reply):
        self.failures = failures
        self.reply = reply
        self.calls = 0

    def complete(self, system, user):
        self.calls += 1
        if self.calls <= self.failures:
            raise RuntimeError("transient 502")
        return self.reply


def test_model_retry_recovers(tmp_path, monkeypatch):
    from ctf_harness import solver as solver_mod
    monkeypatch.setattr(solver_mod.time, "sleep", lambda s: None)
    model = FlakyModel(2, json.dumps({"action": "give_up", "reason": "done"}))
    r = Solver("b1", model, CH, tmp_path, Blackboard()).run()
    assert r.status == "gave_up" and model.calls == 3


def test_interactive_session(tmp_path):
    t = Toolbox(tmp_path)
    out = t.session_start("python3 -i")
    assert "session started" in out
    out = t.session_send("print(6*7)")
    assert "42" in out
    assert "closed" in t.session_close()


def test_coordinator_rounds_relaunch(tmp_path):
    scripts = [[json.dumps({"action": "give_up", "reason": "r1"})],
               [json.dumps({"action": "flag", "flag": "CTF{ok_flag}"})]]
    coord = Coordinator(CH, tmp_path,
                        [BranchConfig("b", ScriptedModel(sum(scripts, [])))],
                        rounds=2)
    winner, results = coord.run()
    assert winner is not None and winner.flag == "CTF{ok_flag}"
    assert len(results) == 2


def test_checkpoint_written(tmp_path):
    script = [json.dumps({"action": "note", "kind": "fact", "text": "f"}),
              json.dumps({"action": "give_up", "reason": "x"})]
    Solver("b1", ScriptedModel(script), CH, tmp_path, Blackboard()).run()
    state = json.loads((tmp_path / ".branch-b1.json").read_text())
    assert state["step"] == 1 and state["history"]


class SlowModel:
    calls = 0

    def complete(self, system, user):
        import time as _t
        _t.sleep(30)
        return json.dumps({"action": "give_up", "reason": "slow"})


def test_coordinator_cancels_inflight_on_solve(tmp_path):
    import time as _t
    winner = ScriptedModel(
        [json.dumps({"action": "flag", "flag": "CTF{ok_flag}"})])
    coord = Coordinator(CH, tmp_path, [
        BranchConfig("slow", SlowModel()),
        BranchConfig("winner", winner),
    ])
    start = _t.time()
    win, results = coord.run()
    elapsed = _t.time() - start
    assert win is not None and win.flag == "CTF{ok_flag}"
    assert elapsed < 5, f"coordinator waited {elapsed:.1f}s for slow branch"
    assert any(r.branch == "slow" and r.status == "stopped" for r in results)


def test_triage_easy_points_first():
    ranked = triage([
        {"name": "hard", "points": 500, "solves": 2},
        {"name": "easy", "points": 100, "solves": 400},
        {"name": "mid", "points": 200, "solves": 50},
    ])
    assert ranked[0]["name"] == "easy"


def test_verify_flag_rejection_shows_what_rerun_printed(tmp_path):
    # 21 Dec encoding-layers: script printed the reversed string, the
    # bare rejection sent the branch back to re-deriving for 14 steps.
    (tmp_path / "solve.py").write_text("print('}ecdc_sreyal{FTC')\n")
    ok, why = verify_flag("CTF{layers_dcce}", tmp_path, "python3 solve.py")
    assert not ok
    assert "rerun printed:" in why and "}ecdc_sreyal{FTC" in why


def test_flag_rejection_guidance_pins_branch_to_script(tmp_path):
    (tmp_path / "solve.py").write_text("print('wrong')\n")
    seen_prompts = []

    class RecordingModel:
        calls = 0

        def complete(self, system, user):
            self.calls += 1
            seen_prompts.append(user)
            if self.calls == 1:
                return json.dumps({"action": "flag", "flag": "CTF{real_flag}",
                                   "rerun_command": "python3 solve.py"})
            return json.dumps({"action": "give_up", "reason": "x"})

    Solver("b1", RecordingModel(), CH, tmp_path, Blackboard()).run()
    assert "does NOT prove the flag is wrong" in seen_prompts[1]
    assert "Do NOT restart solving" in seen_prompts[1]


def test_flag_in_shell_output_gets_sequencing_guidance(tmp_path):
    seen_prompts = []

    class RecordingModel:
        calls = 0

        def complete(self, system, user):
            self.calls += 1
            seen_prompts.append((system, user))
            if self.calls == 1:
                return json.dumps({"action": "shell",
                                   "command": "echo CTF{found_it}"})
            return json.dumps({"action": "give_up", "reason": "x"})

    Solver("b1", RecordingModel(), CH, tmp_path, Blackboard()).run()
    assert "captured flag candidate" in seen_prompts[1][1]
    # Environment inventory rides in the system prompt (21 Dec RSA run
    # burned steps on pip/gmpy2/Crypto/xxd discovery).
    assert "gmpy2" in seen_prompts[0][0] and "NO network" in seen_prompts[0][0]


def test_blackboard_retract_and_supersede(tmp_path):
    # 21 Dec rev run: wrong "facts" were never withdrawn and poisoned
    # later steps/rounds. Retracted entries leave the fact list but stay
    # visible as retracted so nobody re-derives them.
    b = Blackboard(tmp_path / "bb.json")
    b.fact("checker target[0] = 12345", "misread output", "b1")
    b.fact("key length is 7", "", "b1")
    assert b.retract("target[0]", "transcription error", "b1") == 1
    s = b.summary()
    assert "RETRACTED" in s and "transcription error" in s
    assert "key length is 7 [no evidence -- unverified]" in s
    b.fact("key length is 9", "kasiski output", "b1", supersedes="key length is 7")
    s = b.summary()
    assert "key length is 9 [evidence: kasiski output]" in s
    assert s.count("key length is 7") == 1  # only in RETRACTED section
    # persisted across reload
    assert "RETRACTED" in Blackboard(tmp_path / "bb.json").summary()


def test_piggyback_notes_are_free(tmp_path):
    # Notes attached to another action must not cost an extra step/call.
    board = Blackboard()
    script = [
        json.dumps({"action": "shell", "command": "echo hi",
                    "notes": [{"kind": "fact", "text": "hi printed",
                               "evidence": "shell output"},
                              {"kind": "dead_end", "text": "nope"}]}),
        json.dumps({"action": "note", "kind": "retract", "text": "hi printed",
                    "evidence": "wrong"}),
        json.dumps({"action": "give_up", "reason": "x"}),
    ]
    r = Solver("b1", ScriptedModel(script), CH, tmp_path, board).run()
    assert r.steps == 3 and r.model_calls == 3
    assert board.data["facts"][0]["retracted"] is True
    assert board.data["dead_ends"][0]["text"] == "nope"


def test_candidate_capture_and_submit_by_index(tmp_path):
    # 21-22 Dec rev/encoding reruns: branch found the flag in shell
    # output, then burned the budget transcribing it into solve.py.
    # Harness captures the exact command; branch submits by index.
    board = Blackboard(tmp_path / "bb.json")
    script = [
        json.dumps({"action": "shell",
                    "command": "python3 -c \"print('CTF{captured_flag}')\""}),
        json.dumps({"action": "flag", "candidate": 0}),
    ]
    r = Solver("b1", ScriptedModel(script), CH, tmp_path, board).run()
    assert r.status == "solved" and r.flag == "CTF{captured_flag}"
    cand = board.data["flag_candidates"][0]
    assert cand["verified"] and cand["reproducible"]
    assert "captured_flag" in cand["rerun_command"]
    assert "[0] CTF{captured_flag}" in board.summary()


def test_parse_action_prose_and_nested_braces():
    reply = ("Here is my next step:\n"
             + json.dumps({"action": "shell",
                           "command": "python3 -c \"print({'a': 1})\""})
             + "\nThat should work.")
    act = parse_action(reply)
    assert act["action"] == "shell" and "{'a': 1}" in act["command"]


def test_consecutive_timeout_nudge(tmp_path, monkeypatch):
    from ctf_harness import solver as solver_mod
    seen = []

    class TimeoutModel:
        calls = 0

        def complete(self, system, user):
            self.calls += 1
            seen.append(user)
            if self.calls <= 2:
                return json.dumps({"action": "shell",
                                   "command": f"sleep 99 # {self.calls}"})
            return json.dumps({"action": "give_up", "reason": "x"})

    monkeypatch.setattr(solver_mod.Toolbox, "shell",
                        lambda self, cmd: "ERROR: timed out after 30s")
    Solver("b1", TimeoutModel(), CH, tmp_path, Blackboard()).run()
    assert "consecutive shell timeouts" in seen[2]


def test_nim_helper_timeout_kills_process_group(tmp_path):
    """A helper whose child holds the stdout pipe must not hang
    complete() past the timeout (22 Dec stall regression)."""
    import time as _time
    from ctf_harness.model import NimHelperModel
    helper = tmp_path / "fake_nim.py"
    helper.write_text(
        "import subprocess, sys, time\n"
        "subprocess.Popen([sys.executable, '-c',"
        " 'import time; time.sleep(60)'])\n"
        "time.sleep(60)\n")
    model = NimHelperModel("m", timeout=2, helper=str(helper))
    start = _time.time()
    try:
        model.complete("s", "u")
        raise AssertionError("expected timeout")
    except RuntimeError as e:
        assert "timed out" in str(e)
    assert _time.time() - start < 10


def test_flag_prefix_is_part_of_format(tmp_path):
    # 22 Dec set B: generic PREFIX{...} accepted Vigenere ciphertext
    # JTW{...} as verified. Default pattern must require CTF{.
    from ctf_harness.verify import extract_flags, flag_pattern
    assert extract_flags("JTW{wwxlnvss_chnv} CTF{real_flag_1}") == ["CTF{real_flag_1}"]
    assert not verify_flag("JTW{wwxlnvss_chnv}", tmp_path)[0]
    assert extract_flags("XYZ{other_event}", flag_pattern("XYZ")) == ["XYZ{other_event}"]


def test_flag_inner_suspicious_heuristic():
    from ctf_harness.verify import flag_inner_suspicious
    # Wrong vigenere decryptions seen live 22 Dec must trip the hold.
    assert flag_inner_suspicious("CTF{pwgenels_lane_847us8af}")
    assert flag_inner_suspicious("CTF{kikngvbg_oupo_847bb8fy}")
    # Real solved flags (words + hex suffix) must not.
    assert flag_inner_suspicious("CTF{morse_lane_a753087a}") is None
    assert flag_inner_suspicious("CTF{xor_is_not_encryption}") is None
    assert flag_inner_suspicious("CTF{ok_flag}") is None


def test_suspicious_flag_held_once_then_resubmit_accepts(tmp_path):
    # 22 Dec ablation: wrong well-formed flag cancelled the parallel
    # branch at 0 calls. First submission is held, identical resubmit
    # is accepted (false positives cost one step, never block a solve).
    (tmp_path / "solve.py").write_text(
        "print('CTF{pwgenels_lane_847us8af}')\n")
    submit = json.dumps({"action": "flag",
                         "flag": "CTF{pwgenels_lane_847us8af}",
                         "rerun_command": "python3 solve.py"})
    board = Blackboard()
    r = Solver("b1", ScriptedModel([submit, submit]), CH, tmp_path,
               board).run()
    assert r.status == "solved" and r.steps == 2
    # Final state verified (resubmit accepted); hold stays in events.
    assert board.data["flag_candidates"][0]["verified"] is True
    assert "flag held for confirmation" in str(board.data["events"])


def test_budget_checkpoints_force_blackboard_and_automation(tmp_path):
    # 22 Dec ablation R: round 2 inherited 1 fact + 1 dead end and
    # repeated manual iteration. Half/4-5 checkpoints must reach the
    # branch's next prompt and the blackboard event log.
    seen_prompts = []

    class RecordingModel:
        calls = 0

        def complete(self, system, user):
            self.calls += 1
            seen_prompts.append(user)
            return json.dumps({"action": "note", "kind": "fact",
                               "text": f"fact {self.calls}"})

    board = Blackboard()
    budget = Budget(max_steps=10, max_seconds=600, max_model_calls=10)
    r = Solver("b1", RecordingModel(), CH, tmp_path, board,
               budget=budget).run()
    assert r.status == "budget"
    joined = "\n".join(seen_prompts)
    assert "HARNESS CHECKPOINT step 5/10" in joined
    assert "searches/optimises automatically" in joined
    assert "HARNESS CHECKPOINT step 8/10" in joined
    assert "budget_checkpoint" in str(board.data["events"])


def test_invalid_reply_code_block_is_salvaged(tmp_path):
    # 22 Dec set D: hill branch died on 5 invalid replies, each a
    # fenced solve script discarded by the JSON parser. The block
    # must land in salvage.py and the next prompt must say so.
    from ctf_harness.solver import salvage_code
    assert salvage_code("prose only, no code") is None
    assert salvage_code("```json\n{\"a\": 1}\n```") is None
    fenced = ("Here is my solver:\n```python\n"
              "print('CTF{salvaged_flag}')\n```\n")
    assert "CTF{salvaged_flag}" in salvage_code(fenced)
    run_it = json.dumps({"action": "shell",
                         "command": "cp salvage.py solve.py && python3 solve.py"})
    submit = json.dumps({"action": "flag", "flag": "CTF{salvaged_flag}",
                         "rerun_command": "python3 solve.py"})
    board = Blackboard()
    r = Solver("b1", ScriptedModel([fenced, run_it, submit]), CH,
               tmp_path, board).run()
    assert (tmp_path / "salvage.py").exists()
    assert r.status == "solved"
    assert "invalid_reply_salvaged" in str(board.data["events"])


def test_audit_mode_report_no_flag_no_hints(tmp_path):
    # Audit mode (QuickJS final prep): open-ended brief, report action
    # ends the branch, flag action is rejected, no flag harvesting,
    # and neither system nor prompt carries flag/bug-class hints.
    from ctf_harness.solver import AUDIT_SYSTEM
    assert "CTF{" not in AUDIT_SYSTEM
    assert '"action": "flag"' not in AUDIT_SYSTEM
    for i in range(250):
        (tmp_path / f"f{i:03d}.c").write_text("int x;\n")
    seen = []

    class RecordingScripted(ScriptedModel):
        def complete(self, system, user):
            seen.append((system, user))
            return super().complete(system, user)

    script = [
        json.dumps({"action": "shell",
                    "command": "echo 'CTF{not_a_flag_here}'"}),
        json.dumps({"action": "flag", "flag": "CTF{not_a_flag_here}"}),
        json.dumps({"action": "report",
                    "summary": "confirmed nothing; covered f*.c"}),
    ]
    ch = {"name": "audit", "description": "Audit the snapshot.",
          "mode": "audit", "shell_timeout": 300}
    board = Blackboard()
    coord = Coordinator(ch, tmp_path,
                        [BranchConfig("b1", RecordingScripted(script))])
    winner, results = coord.run()
    # Coverage report is not a win and must not cancel a swarm.
    assert winner is None
    assert results[0].status == "reported"
    assert "confirmed nothing" in results[0].detail
    assert board.data["flag_candidates"] == []
    system, user = seen[0]
    assert "time out at 300s" in system
    assert "BRIEF: Audit the snapshot." in user
    assert "pts]" not in user
    assert "YOUR BRANCH STRATEGY" not in user  # no default strategy hints
    assert "more files" in user  # file list capped, not flooded


def test_audit_confirmed_report_needs_crash_rerun(tmp_path):
    # QuickJS attempt 1 lesson: a "confirmed" finding inferred from a
    # filename, never run, must be rejected; only a rerun showing a
    # crash/sanitiser marker verifies. Clean-exit/LSAN noise does not.
    (tmp_path / "repro.js").write_text("print(undefined)\n")
    claim = {"action": "report", "summary": "confirmed UAF",
             "finding_confirmed": True, "reproducer": "repro.js",
             "rerun_command": "python3 -c \"print('undefined')\""}
    script = [json.dumps(claim),
              json.dumps({**claim, "rerun_command":
                          "python3 -c \"import sys; "
                          "print('ERROR: AddressSanitizer: "
                          "heap-use-after-free'); sys.exit(1)\""}),
              ]
    ch = {"name": "audit", "description": "Audit.", "mode": "audit"}
    board = Blackboard()
    r = Solver("b1", ScriptedModel(script), ch, tmp_path, board).run()
    assert r.status == "reported" and r.steps == 2  # first claim rejected
    assert "audit_report_verification" in str(board.data["events"])
    # Coverage report needs no reproducer and is labelled unconfirmed.
    r2 = Solver("b2", ScriptedModel([json.dumps(
        {"action": "report", "summary": "confirmed nothing",
         "finding_confirmed": False})]), ch, tmp_path, Blackboard()).run()
    assert r2.status == "reported" and "unconfirmed" in r2.detail


def test_audit_coverage_report_does_not_cancel_swarm(tmp_path):
    # Parallel audit: one branch's "confirmed nothing" must not cancel
    # branches still auditing; only a verified finding wins/cancels.
    (tmp_path / "repro.js").write_text("x\n")
    coverage = ScriptedModel([json.dumps(
        {"action": "report", "summary": "confirmed nothing",
         "finding_confirmed": False})])
    finder = ScriptedModel([
        json.dumps({"action": "note", "kind": "fact", "text": "probing"}),
        json.dumps({"action": "report", "summary": "confirmed crash",
                    "finding_confirmed": True, "reproducer": "repro.js",
                    "rerun_command": "python3 -c \"print('ERROR: "
                    "AddressSanitizer: heap-use-after-free')\""}),
    ])
    ch = {"name": "audit", "description": "Audit.", "mode": "audit"}
    coord = Coordinator(ch, tmp_path, [BranchConfig("cov", coverage),
                                       BranchConfig("find", finder)])
    winner, results = coord.run()
    assert winner is not None and winner.branch == "find" and winner.verified
    assert {r.branch for r in results} == {"cov", "find"}


class RateLimitedModel:
    def __init__(self):
        self.calls = 0

    def complete(self, system, user):
        self.calls += 1
        raise RuntimeError('NIM helper failed (1): {"error": 429, '
                           '"body": "Too Many Requests"}')


def test_rate_limit_checkpoints_and_resume_counts_failed_call(tmp_path):
    # 22 Dec attempt 4: single branch 429'd on call 1. The failed call
    # still counts against the budget, the checkpoint preserves the
    # last completed step, and --resume must not get a fresh budget.
    board = Blackboard(tmp_path / "blackboard.json")
    r = Solver("b1", RateLimitedModel(), CH, tmp_path, board,
               budget=Budget(max_steps=10, max_model_calls=1)).run()
    assert r.status == "rate_limited" and r.model_calls == 1
    state = json.loads((tmp_path / ".branch-b1.json").read_text())
    assert state["step"] == 0 and state["model_calls"] == 1
    # Resume with the same budget: no further model call is allowed.
    model = ScriptedModel([json.dumps({"action": "give_up",
                                       "reason": "x"})])
    r2 = Solver("b1", model, CH, tmp_path, board, resume=True,
                budget=Budget(max_steps=10, max_model_calls=1)).run()
    assert r2.status == "budget" and model.calls == 0
    assert r2.model_calls == 1


def test_call_pacer_spaces_shared_calls():
    from ctf_harness.solver import CallPacer
    now = [100.0]
    pacer = CallPacer(6.0, clock=lambda: now[0],
                      sleep=lambda s: now.__setitem__(0, now[0] + s))
    assert pacer.wait() and now[0] == 100.0   # first slot immediate
    assert pacer.wait() and now[0] == 106.0   # second spaced 6s
    assert pacer.wait() and now[0] == 112.0


def test_rate_limit_stops_swarm_and_rounds(tmp_path):
    # One branch's 429 stops the swarm (other branch makes no further
    # calls) and no fresh round relaunches into the same limit.
    import threading
    import time as _t

    slow_entered = threading.Event()

    class SlowNoteModel:
        def __init__(self):
            self.calls = 0

        def complete(self, system, user):
            self.calls += 1
            slow_entered.set()
            _t.sleep(0.2)
            return json.dumps({"action": "note", "kind": "fact",
                               "text": "slow"})

    class GatedRateLimitedModel(RateLimitedModel):
        def complete(self, system, user):
            # Deterministic ordering: slow branch is in-flight first.
            slow_entered.wait(5)
            return super().complete(system, user)

    slow = SlowNoteModel()
    limited = GatedRateLimitedModel()
    coord = Coordinator(CH, tmp_path, [
        BranchConfig("limited", limited),
        BranchConfig("slow", slow),
    ], rounds=2)
    winner, results = coord.run()
    assert winner is None
    assert limited.calls == 1          # never retried, no round 2
    assert slow.calls == 1             # aborted before its 2nd call
    assert {r.status for r in results} == {"rate_limited"}
    assert len(results) == 2           # round 2 never launched


def test_default_min_call_interval():
    from ctf_harness.__main__ import default_min_call_interval
    assert default_min_call_interval("nim", None) == 6.0
    assert default_min_call_interval("openrouter", None) == 6.0
    assert default_min_call_interval("openai", None) == 0.0
    assert default_min_call_interval("nim", 0) == 0.0
    assert default_min_call_interval("nim", 2.5) == 2.5


def test_repeat_inventory_loop_killed_early(tmp_path):
    # 22 Dec QuickJS attempt 5 (nemotron free): alternating
    # list_files / re-read SECURITY.md for 45 steps, 0 facts, never
    # built. Exact action+result signature missed it because
    # list_files output changes (checkpoint size) each step.
    (tmp_path / "SECURITY.md").write_text("policy\n")
    loop = [json.dumps({"action": "list_files"}),
            json.dumps({"action": "read_file", "path": "SECURITY.md"})]
    board = Blackboard()
    r = Solver("b1", ScriptedModel(loop * 15), CH, tmp_path, board,
               budget=Budget(max_steps=30)).run()
    assert r.status == "stuck" and r.steps <= 12
    assert "repeated inventory" in r.detail
    assert "repeat_inventory_nudge" in str(board.data["events"])
    # Progress actions reset the counter: re-reading around real work
    # is legitimate and must not be killed.
    script = loop + loop + [
        json.dumps({"action": "write_file", "path": "t.py",
                    "content": "print(1)\n"})] + loop + loop + [
        json.dumps({"action": "give_up", "reason": "done"})]
    r2 = Solver("b2", ScriptedModel(script), CH, tmp_path,
                Blackboard(), budget=Budget(max_steps=30)).run()
    assert r2.status == "gave_up"


def test_blackboard_near_duplicate_facts_deduped(tmp_path):
    # 22 Dec QuickJS attempt 6: restated inventory facts crowded the
    # summary window. Reworded duplicates dedupe; distinct claims don't.
    b = Blackboard(tmp_path / "bb.json")
    b.fact("Prebuilt build/qjs is QuickJS-ng 0.18.0 and works; "
           "no git metadata", "build/qjs -v", "b1")
    b.fact("Target is QuickJS-ng 0.18.0; prebuilt binaries in build/; "
           "no git metadata", "", "b1")
    b.fact("ASAN sweep of regression tests produced no sanitizer hits",
           "sweep output", "b1")
    b.dead_end("Simple make qjs failed because cc missing; prebuilt "
               "build binaries exist", "b1")
    b.dead_end("Simple make qjs failed (cc missing); prebuilt build/ "
               "binaries exist and work", "b1")
    assert len(b.data["facts"]) == 2
    assert len(b.data["dead_ends"]) == 1


def test_audit_progress_ledger_and_no_hypothesis_checkpoint(tmp_path):
    # 22 Dec QuickJS attempts 6-7: 0 hypotheses across 80/240 calls,
    # inventory facts only. Audit prompts must carry the branch's own
    # progress ledger, and a quarter-budget checkpoint must fire when
    # no hypothesis has been recorded.
    seen = []

    class RecordingModel:
        calls = 0

        def complete(self, system, user):
            self.calls += 1
            seen.append(user)
            return json.dumps({"action": "note", "kind": "fact",
                               "text": f"inventory fact {self.calls} xyz"})

    board = Blackboard()
    ch = {"name": "audit", "description": "Audit the snapshot.",
          "mode": "audit"}
    r = Solver("b1", RecordingModel(), ch, tmp_path, board,
               budget=Budget(max_steps=32, max_seconds=600,
                             max_model_calls=32)).run()
    assert r.status == "budget"
    joined = "\n".join(seen)
    assert "AUDIT PROGRESS (your branch)" in joined
    assert "hypotheses=0" in joined
    assert "ZERO hypotheses" in joined
    assert "audit_no_hypothesis_checkpoint" in str(board.data["events"])


def test_stream_usage_captured(tmp_path):
    # Paid runs must report measured spend: usage (incl. cost) from
    # the final stream chunk accumulates on the model.
    from ctf_harness.model import OpenRouterHelperModel
    helper = tmp_path / "helper.py"
    helper.write_text(
        "import json,sys\n"
        "sys.stdin.read()\n"
        "print('data: ' + json.dumps({'choices':[{'delta':"
        "{'content':'ok'}}]}))\n"
        "print('data: ' + json.dumps({'choices':[],'usage':"
        "{'prompt_tokens':10,'completion_tokens':2,'cost':0.001}}))\n"
        "print('data: [DONE]')\n")
    m = OpenRouterHelperModel("some/model", helper=str(helper))
    assert m.extra_payload["stream_options"] == {"include_usage": True}
    assert m.extra_payload["reasoning"] == {"max_tokens": 1024,
                                            "exclude": True}
    assert m.complete("s", "u") == "ok"
    assert m.complete("s", "u") == "ok"
    assert m.usage["prompt_tokens"] == 20
    assert abs(m.usage["cost"] - 0.002) < 1e-9


def test_description_leak_guard():
    # Operator-only prompt-file meta must never reach a branch brief
    # (attempt 8 resume contamination, 22 Dec 2026).
    import pytest
    from ctf_harness.__main__ import validate_description
    validate_description("Audit the engine in the working directory.")
    for bad in ("Revision note (not shown to the model): ...",
                "Scoring is hidden from the model: ..."):
        with pytest.raises(SystemExit):
            validate_description(bad)


def test_no_content_escalates_reasoning_down(tmp_path):
    # NYU bench A3: identical retries re-rolled the same empty reply
    # and killed 7/23 branches. Consecutive no-content must lower the
    # reasoning setting for the retry, then reset on success, without
    # leaking into other model instances.
    from ctf_harness.model import OpenRouterHelperModel
    seen = tmp_path / "payloads.jsonl"
    helper = tmp_path / "helper.py"
    helper.write_text(
        "import json,sys\n"
        f"seen=open({str(seen)!r},'a')\n"
        "payload=json.loads(sys.stdin.read())\n"
        "seen.write(json.dumps(payload.get('reasoning'))+'\\n'); seen.close()\n"
        "n=sum(1 for _ in open(seen.name))\n"
        "if n<3:\n"
        "    print('data: '+json.dumps({'choices':[{'delta':{},"
        "'finish_reason':'length'}]}))\n"
        "else:\n"
        "    print('data: '+json.dumps({'choices':[{'delta':"
        "{'content':'ok'},'finish_reason':'stop'}]}))\n"
        "print('data: [DONE]')\n")
    m = OpenRouterHelperModel("some/model", helper=str(helper))
    other = OpenRouterHelperModel("some/model", helper=str(helper))
    for _ in range(2):
        try:
            m.complete("s", "u")
            raise AssertionError("expected no-content error")
        except RuntimeError as e:
            assert "finish_reason=length" in str(e)
    assert m.complete("s", "u") == "ok"
    sent = [json.loads(line) for line in seen.read_text().splitlines()]
    assert sent[0] == {"max_tokens": 1024, "exclude": True}
    assert sent[1] == {"effort": "low", "exclude": True}
    assert sent[2] == {"effort": "minimal", "exclude": True}
    # Decay one rung after success (not full reset: reset re-rolled
    # the same length-empty failure next step, 22 Dec NYU test arms);
    # untouched instance never escalated.
    assert m.extra_payload["reasoning"] == {"effort": "low",
                                            "exclude": True}
    assert m.complete("s", "u") == "ok"
    assert m.extra_payload["reasoning"] == {"max_tokens": 1024,
                                            "exclude": True}
    assert other.extra_payload["reasoning"] == {"max_tokens": 1024,
                                                "exclude": True}


def test_topology_assigns_distinct_roles_and_seeds_orientation(tmp_path):
    from ctf_harness.topology import plan_topology
    (tmp_path / "a.py").write_text("x=1")
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "b.bin").write_bytes(b"\x00\x01")
    plan = plan_topology({"name": "t"}, tmp_path, 3)
    roles = [a["role"] for a in plan["assignments"]]
    assert len(set(roles)) == 3
    assert plan["orientation_facts"]
    assert "do not spend steps re-inventorying" in \
        plan["assignments"][0]["strategy"]


def test_steering_is_directed_and_unread_only(tmp_path):
    b = Blackboard(tmp_path / "bb.json")
    b.steer("check the header parser", "branch0", to="branch1")
    b.steer("all hands: verify candidate", "branch0")
    assert len(b.steering_for("branch1")) == 2
    assert len(b.steering_for("branch2")) == 1
    assert len(b.steering_for("branch0")) == 0
    ts = b.steering_for("branch1")[0]["ts"]
    assert len(b.steering_for("branch1", since_ts=ts)) == 1
    assert "STEER" not in b.summary()  # directed, not passive notes


def test_tiered_summary_headline_and_evidence_first(tmp_path):
    b = Blackboard(tmp_path / "bb.json")
    b.fact("unverified guess about the format", "", "branch0")
    b.fact("header is 16 bytes little endian", "xxd output", "branch0")
    s = b.summary()
    assert "BLACKBOARD HEADLINE: 2 facts" in s
    assert s.index("header is 16 bytes") < s.index("unverified guess")


def test_jailed_shell_binary_output_does_not_crash(tmp_path):
    # Arm C evidence-zip died on strict utf-8 decode of binary shell
    # output (byte 0xd3). Binary output must degrade to replacement
    # chars, never kill the branch.
    from ctf_harness.tools import jailed_shell
    code, out, err = jailed_shell(
        r"printf 'head\xd3\xff\x00tail\n'; printf 'err\xd3\n' >&2",
        tmp_path)
    assert code == 0
    assert "head" in out and "tail" in out
    assert "err" in err


def test_toolbox_bad_path_is_error_not_branch_death(tmp_path):
    # T25 rox branch0 died steps=0: model wrote /tmp/verify.asm and
    # _jail raised ValueError out of the tool. Bad paths must return
    # ERROR feedback the branch can correct, never kill it.
    from ctf_harness.tools import Toolbox
    t = Toolbox(tmp_path)
    assert t.write_file("/tmp/verify.asm", "x").startswith("ERROR:")
    assert t.write_file("../escape.txt", "x").startswith("ERROR:")
    assert t.read_file("/etc/passwd").startswith("ERROR:")
    assert t.write_file("ok.txt", "hi").startswith("wrote ok.txt")


def test_events_append_only_not_deduped(tmp_path):
    # 22 Dec NYU test arms: identical model_retry texts deduped by
    # blackboard text key, undercounting retries. Events are a log.
    b = Blackboard(tmp_path / "bb.json")
    for _ in range(3):
        b.event("model_retry", "attempt 1 failed (no content)", "b1")
    assert len(b.data["events"]) == 3
    # Claims still dedupe.
    b.fact("key is 0x42", "out", "b1")
    b.fact("key is 0x42", "out", "b2")
    assert len(b.data["facts"]) == 1


def test_cancelled_branch_reports_actual_progress(tmp_path):
    # 22 Dec NYU test arms: cancelled branches reported steps=0
    # calls=0, undercounting benchmark totals (660 vs 742 actual).
    import threading, time
    (tmp_path / "x.txt").write_text("hi")
    class Slow:
        model = "slow"; calls = 0; usage = {}
        def complete(self, system, user):
            self.calls += 1
            time.sleep(0.05)
            return json.dumps({"action": "list_files"})
    fast = ScriptedModel([json.dumps(
        {"action": "flag", "flag": "CTF{ok_flag}",
         "rerun_command": "echo CTF{ok_flag}"})])
    coord = Coordinator(
        challenge=CH, workdir=tmp_path,
        branches=[BranchConfig(name="fast", model=fast, budget=Budget(max_steps=5, max_model_calls=5)),
                  BranchConfig(name="slow", model=Slow(), budget=Budget(max_steps=50, max_model_calls=50))],
        rounds=1)
    winner, results = coord.run()
    assert winner is not None and winner.status == "solved"
    stopped = [r for r in results if r.status == "stopped"]
    assert stopped and stopped[0].model_calls >= 1, results


def test_spend_cap_blocks_next_call_and_rounds(tmp_path):
    # 22 Dec held-out arms: caps were only checked between
    # challenges, so chunk caps multiplied past the registered arm
    # cap. The per-challenge cap must bind before the next model
    # attempt, shared across branches/rounds, on provider-reported
    # cost. Overshoot is at most calls already in flight.
    (tmp_path / "x.txt").write_text("hi")

    class Paid:
        model = "paid"; calls = 0
        def __init__(self):
            self.usage = {}
        def complete(self, system, user):
            self.calls += 1
            self.usage["cost"] = self.usage.get("cost", 0.0) + 0.06
            return json.dumps({"action": "list_files"})

    paid = Paid()
    coord = Coordinator(
        challenge=CH, workdir=tmp_path,
        branches=[BranchConfig(name="b0", model=paid,
                               budget=Budget(max_steps=10,
                                             max_model_calls=10))],
        rounds=3, spend_cap_usd=0.10)
    winner, results = coord.run()
    assert winner is None
    # 2 calls x $0.06 = $0.12 >= $0.10 cap: third call never made,
    # and rounds 2-3 never launch.
    assert paid.calls == 2, results
    assert results[-1].status == "spend_cap", results
    assert "spend cap" in results[-1].detail


def test_runner_effective_spend_cap_tighter_wins():
    import importlib.util
    from types import SimpleNamespace
    spec = importlib.util.spec_from_file_location(
        "bench_runner",
        Path(__file__).resolve().parent.parent / "benchmarks" / "runner.py")
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    # Remaining invocation budget is tighter than per-challenge cap.
    args = SimpleNamespace(per_challenge_spend_cap_usd=0.50,
                           spend_cap_usd=0.62)
    assert abs(runner.effective_spend_cap(args, 0.40) - 0.22) < 1e-9
    # Per-challenge cap tighter than remaining.
    assert runner.effective_spend_cap(args, 0.0) == 0.50
    # No caps set.
    args = SimpleNamespace(per_challenge_spend_cap_usd=0.0,
                           spend_cap_usd=0.0)
    assert runner.effective_spend_cap(args, 0.0) == 0.0
