"""Flag verification gate: format check + clean rerun.

No flag is real until a script reproduces it from a clean state.
Submission stays manual -- many events ban automated flag submission.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .tools import jailed_shell

# The prefix is part of the format: a generic PREFIX{...} pattern
# accepted Vigenere ciphertext JTW{...} as a verified flag on 22 Dec
# (set B, 13/14 -- the one miss). Default CTF; events with another
# prefix pass --flag-prefix / manifest flag_prefix.
def flag_pattern(prefix: str = "CTF") -> str:
    return re.escape(prefix) + r"\{[A-Za-z0-9_!.\-]{4,200}\}"


DEFAULT_FLAG_RE = flag_pattern()


def extract_flags(text: str, pattern: str = DEFAULT_FLAG_RE) -> list[str]:
    return list(dict.fromkeys(re.findall(pattern, text or "")))


def flag_inner_suspicious(flag: str) -> str | None:
    """Heuristic gibberish check on flag inner text; reason or None.

    Format+rerun verification cannot distinguish a wrong-but-well-formed
    flag from the real one (vigenere, 22 Dec: CTF{pwgenels_lane_847us8af}
    submitted at step 5, cancelling the parallel branch at 0 calls).
    A prompt sanity rule alone did not stop it. This only ever triggers
    a one-time confirmation hold in the solver -- resubmitting the same
    flag accepts it -- so a false positive on a real flag costs one
    step, while a wrong decryption gets a chance to be caught.
    """
    m = re.search(r"\{(.+)\}$", flag or "")
    if not m:
        return None
    for token in re.split(r"[_\-.]", m.group(1).lower()):
        if len(token) >= 6 and any(c.isdigit() for c in token) \
                and not re.fullmatch(r"[0-9a-f]+", token):
            return (f"token '{token}' mixes digits with non-hex letters, "
                    "unlike a hex suffix")
        if len(token) >= 4 and token.isalpha():
            vowels = sum(c in "aeiou" for c in token)
            if vowels / len(token) < 0.2:
                return (f"token '{token}' looks like gibberish "
                        f"({vowels} vowel(s) in {len(token)} letters)")
    return None


def verify_flag(flag: str, workdir: Path, rerun_command: str | None = None,
                pattern: str = DEFAULT_FLAG_RE, timeout: int = 60) -> tuple[bool, str]:
    if not re.fullmatch(pattern, flag or ""):
        return False, "flag does not match expected format"
    if not rerun_command:
        return True, "format ok (no rerun command supplied -- rerun before submitting)"
    try:
        code, stdout, stderr = jailed_shell(rerun_command, Path(workdir),
                                            timeout)
    except subprocess.TimeoutExpired:
        return False, "rerun timed out"
    except RuntimeError as e:
        return False, f"rerun blocked: {e}"
    if flag in (stdout + stderr):
        return True, "format ok and clean rerun reproduced the flag"
    # Diagnostic, not just rejection: in the 21 Dec synthetic benchmark
    # two branches had the right flag, a solve script that printed
    # something else, and a bare "rerun did not reproduce" sent them
    # back to re-deriving the challenge for 14-18 steps. Show what the
    # rerun actually printed so the branch fixes the script instead.
    printed = (stdout + stderr).strip().replace("\n", " | ")[:300]
    return False, (f"rerun did not reproduce flag (exit {code}); "
                   f"rerun printed: {printed or '(nothing)'}")
