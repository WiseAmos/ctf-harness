"""Shared, structured memory for one challenge.

SageCTF's lesson: agents should share confirmed facts, hypotheses and
dead ends -- not one giant chat transcript. Raw tool output stays in
files; the blackboard holds short, evidence-backed summaries.
"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", (text or "").lower()))


def _near_duplicate(a: str, b: str) -> bool:
    """Same claim reworded (22 Dec QuickJS attempt 6: 13 facts, several
    restating build/version inventory, crowding the 12-item summary
    window). Containment-based so a short restatement of a longer fact
    dedupes, while genuinely different claims sharing vocabulary do not."""
    ta, tb = _tokens(a), _tokens(b)
    if len(ta) < 4 or len(tb) < 4:
        return False
    return len(ta & tb) / min(len(ta), len(tb)) >= 0.75


class Blackboard:
    def __init__(self, path: Path | None = None):
        self.path = path
        self._lock = threading.Lock()
        self.data = {
            "facts": [],          # {text, evidence, branch, ts}
            "hypotheses": [],     # {text, status, branch, ts}
            "dead_ends": [],      # {text, branch, ts}
            "flag_candidates": [],  # {flag, evidence, branch, verified, ts}
            "messages": [],       # {text, branch, ts} inter-branch bus
            "events": [],         # {kind, text, branch, ts}
        }
        if path and path.exists():
            try:
                loaded = json.loads(path.read_text())
                for k in self.data:
                    if isinstance(loaded.get(k), list):
                        self.data[k] = loaded[k]
            except (ValueError, OSError):
                pass

    def _add(self, bucket: str, entry: dict, dedupe: bool = True) -> dict:
        entry = {**entry, "ts": time.time()}
        with self._lock:
            # de-dupe identical text/flag in the same bucket (claims
            # only; events are an append-only log -- deduping them by
            # text silently undercounted model_retry events in the
            # 22 Dec NYU test arms, 34/33 recorded vs ~122/188 extra
            # attempts by checkpoint accounting)
            key = "flag" if bucket == "flag_candidates" else "text"
            for e in self.data[bucket] if dedupe else []:
                if e.get(key) == entry.get(key) or (
                        bucket in ("facts", "hypotheses", "dead_ends")
                        and not e.get("retracted")
                        and _near_duplicate(e.get("text", ""),
                                            entry.get("text", ""))):
                    if bucket == "facts" and entry.get("evidence") \
                            and not e.get("evidence"):
                        e["evidence"] = entry["evidence"]
                        self._save_locked()
                    if bucket == "flag_candidates":
                        changed = False
                        if entry.get("verified") and not e.get("verified"):
                            e["verified"] = True
                            e["evidence"] = entry.get(
                                "evidence", e.get("evidence", ""))
                            changed = True
                        # A later sighting may carry the exact command
                        # that printed the flag; keep it so the branch
                        # can submit by index instead of transcribing.
                        for f in ("rerun_command", "reproducible"):
                            if entry.get(f) and not e.get(f):
                                e[f] = entry[f]
                                changed = True
                        if changed:
                            self._save_locked()
                    return e
            self.data[bucket].append(entry)
            self._save_locked()
        return entry

    def _save_locked(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2))
        tmp.replace(self.path)

    def fact(self, text: str, evidence: str = "", branch: str = "",
             supersedes: str = "") -> dict:
        # A corrected fact retracts the wrong one it replaces, so later
        # branches/rounds never trust both (21 Dec rev run: mis-transcribed
        # checker targets stayed "facts" and poisoned the rest of the run).
        if supersedes:
            self.retract(supersedes, f"superseded by: {text}", branch)
        return self._add("facts", {"text": text, "evidence": evidence, "branch": branch})

    def retract(self, match: str, reason: str = "", branch: str = "") -> int:
        """Mark facts/hypotheses whose text contains `match` as retracted.

        Retracted entries stay in the log (honest record) but leave the
        prompt summary's fact list; a short RETRACTED section warns
        branches not to re-derive or re-trust them. Returns count hit.
        """
        match = (match or "").strip().lower()
        if not match:
            return 0
        hit = 0
        with self._lock:
            for bucket in ("facts", "hypotheses"):
                for e in self.data[bucket]:
                    if not e.get("retracted") and match in e.get("text", "").lower():
                        e["retracted"] = True
                        e["retract_reason"] = reason
                        e["retracted_by"] = branch
                        hit += 1
            if hit:
                self._save_locked()
        return hit

    def hypothesis(self, text: str, branch: str = "", status: str = "open") -> dict:
        return self._add("hypotheses", {"text": text, "status": status, "branch": branch})

    def dead_end(self, text: str, branch: str = "") -> dict:
        return self._add("dead_ends", {"text": text, "branch": branch})

    def flag_candidate(self, flag: str, evidence: str = "", branch: str = "",
                       verified: bool = False, rerun_command: str = "",
                       reproducible: bool = False) -> dict:
        return self._add("flag_candidates", {
            "flag": flag, "evidence": evidence, "branch": branch,
            "verified": verified, "rerun_command": rerun_command,
            "reproducible": reproducible})

    def candidate(self, index: int) -> dict | None:
        """Flag candidate by the index shown in summary(), or None."""
        with self._lock:
            cands = self.data["flag_candidates"]
            if 0 <= index < len(cands):
                return dict(cands[index])
        return None

    def message(self, text: str, branch: str = "") -> dict:
        return self._add("messages", {"text": text, "branch": branch})

    def steer(self, text: str, branch: str = "", to: str = "all") -> dict:
        """Inter-agent steering: a directed instruction other branches
        must act on next turn (Sage inter-agent communication), not a
        passive note. Stored on the message bus with kind=steer."""
        return self._add("messages", {"text": text, "branch": branch,
                                      "kind": "steer", "to": to or "all"})

    def steering_for(self, branch: str, since_ts: float = 0.0) -> list:
        with self._lock:
            return [dict(m) for m in self.data["messages"]
                    if m.get("kind") == "steer"
                    and m.get("branch") != branch
                    and m.get("to", "all") in ("all", branch)
                    and m.get("ts", 0) > since_ts]

    def event(self, kind: str, text: str, branch: str = "") -> dict:
        return self._add("events", {"kind": kind, "text": text, "branch": branch},
                         dedupe=False)

    def summary(self, max_items: int = 12) -> str:
        """Compact prompt-ready view. This is what branches read each step."""
        with self._lock:
            d = {k: list(v) for k, v in self.data.items()}
        lines = []
        # Tier 1 (headline): counts, so a branch sees the shape of
        # shared knowledge without reading every entry. Tier 2 below
        # is detail, evidence-backed facts first, capped per bucket;
        # omitted counts are stated, never silently dropped.
        counts = {b: sum(1 for i in d[b] if not i.get("retracted"))
                  for b in ("facts", "hypotheses", "dead_ends")}
        lines.append(
            f"BLACKBOARD HEADLINE: {counts['facts']} facts, "
            f"{counts['hypotheses']} hypotheses, "
            f"{counts['dead_ends']} dead ends, "
            f"{len(d['flag_candidates'])} flag candidates.")
        # Evidence-backed first, newest first within each tier; the
        # slice below then keeps the most trustworthy detail.
        d["facts"] = sorted(
            d["facts"],
            key=lambda i: (bool(i.get("evidence")), i.get("ts", 0)),
            reverse=True)
        for label, bucket in (("CONFIRMED FACTS", "facts"),
                              ("OPEN HYPOTHESES", "hypotheses"),
                              ("DEAD ENDS (do not retry)", "dead_ends")):
            all_items = [i for i in d[bucket] if not i.get("retracted")]
            items = (all_items[:max_items] if bucket == "facts"
                     else all_items[-max_items:])
            if items:
                omitted = len(all_items) - len(items)
                lines.append(label + (f" (latest {len(items)} of "
                                      f"{len(all_items)})" if omitted
                                      else "") + ":")
                lines += [f"- {i['text']}" + (f" [evidence: {i['evidence']}]"
                                              if i.get("evidence")
                                              else " [no evidence -- unverified]"
                                              if bucket == "facts" else "")
                          for i in items]
        retracted = [i for b in ("facts", "hypotheses") for i in d[b]
                     if i.get("retracted")][-max_items:]
        if retracted:
            lines.append("RETRACTED (wrong, do not trust or re-derive):")
            lines += [f"- {i['text']}" + (f" [{i['retract_reason']}]"
                                          if i.get("retract_reason") else "")
                      for i in retracted]
        plain = [m for m in d.get("messages", [])
                 if m.get("kind") != "steer"]
        if plain:
            lines.append("MESSAGES FROM OTHER BRANCHES:")
            lines += [f"- [{m.get('branch', '?')}] {m['text']}"
                      for m in plain[-max_items:]]
        if d["flag_candidates"]:
            lines.append("FLAG CANDIDATES (submit one with "
                         '{"action": "flag", "candidate": <index>}):')
            lines += [f"- [{i}] {c['flag']} verified={c['verified']} "
                      f"reproducible={bool(c.get('reproducible'))}"
                      for i, c in enumerate(d["flag_candidates"])]
        return "\n".join(lines) if lines else "(blackboard empty)"
