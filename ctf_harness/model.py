"""Model clients. OpenAI-compatible, so OpenRouter / DeepSeek / GLM /
a local endpoint all work by changing base_url + model id.

The API key is read from the environment at call time and never logged,
never written to the blackboard, never sent anywhere except the
configured endpoint.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path


class OpenAICompatibleModel:
    def __init__(self, model: str, base_url: str = "https://openrouter.ai/api/v1",
                 api_key_env: str = "OPENROUTER_API_KEY", temperature: float = 0.2,
                 timeout: int = 120):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.temperature = temperature
        self.timeout = timeout
        self.calls = 0
        self.usage: dict = {}

    def complete(self, system: str, user: str) -> str:
        key = os.environ.get(self.api_key_env, "")
        if not key:
            raise RuntimeError(f"set {self.api_key_env} in your environment first")
        body = json.dumps({
            "model": self.model, "temperature": self.temperature,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }).encode()
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions", data=body, method="POST",
            headers={"Authorization": f"Bearer {key}",
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read())
        self.calls += 1
        usage = data.get("usage")
        if isinstance(usage, dict):
            for k, v in usage.items():
                if isinstance(v, (int, float)):
                    self.usage[k] = self.usage.get(k, 0) + v
        return data["choices"][0]["message"]["content"]


class NimHelperModel:
    """NVIDIA NIM via the Muse custom-connector helper.

    The key stays in secure storage: the helper sends an ``hsurr:``
    surrogate that Muse swaps for the real credential only on an
    approved request to integrate.api.nvidia.com. No key ever enters
    this process, its environment, or its logs.
    """

    helper_env = "NIM_HELPER"
    helper_default = ("workspace/custom-connectors/"
                      "custom.nvidia-nim/bin/nim.py")
    label = "NIM"
    max_tokens = 1024
    extra_payload: dict = {"chat_template_kwargs":
                           {"enable_thinking": False}}

    def __init__(self, model: str, temperature: float = 0.2,
                 timeout: int = 240, helper: str | None = None):
        self.model = model
        self.temperature = temperature
        self.timeout = timeout
        self.calls = 0
        # Provider-reported usage accumulated across calls (tokens and,
        # where the provider reports it, cost). 22 Dec QuickJS attempt 7
        # spent paid credit with no usage captured anywhere, so actual
        # spend could only be estimated after the fact.
        self.usage: dict = {}
        self.helper = helper or os.environ.get(
            self.helper_env,
            str(Path.home() / self.helper_default))
        # Per-instance copy: no-content escalation mutates the payload
        # for retry calls, and that must never leak into other branches
        # sharing the class-level dict.
        self.extra_payload = json.loads(json.dumps(type(self).extra_payload))
        self._no_content_streak = 0
        self.last_finish_reason: str | None = None

    def _on_no_content(self) -> None:
        """Hook: adjust the next (retry) call after an empty reply."""

    def _on_content(self) -> None:
        self._no_content_streak = 0

    def complete(self, system: str, user: str) -> str:
        payload = {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "stream": True,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            **self.extra_payload,
        }
        # Own process group + group kill on timeout: subprocess.run's
        # timeout kills only the helper, and a grandchild holding the
        # stdout pipe can then block communicate() indefinitely (the
        # suspected 22 Dec stall: checkpoint stale 13+ min, no retry
        # event, past budget).
        proc_handle = subprocess.Popen(
            [sys.executable, self.helper, "chat-stream"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, errors="replace",
            start_new_session=True)
        try:
            stdout, stderr = proc_handle.communicate(
                input=json.dumps(payload), timeout=self.timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc_handle.pid, 9)
            except (ProcessLookupError, PermissionError):
                proc_handle.kill()
            proc_handle.wait()
            raise RuntimeError(
                f"{self.label} helper timed out after {self.timeout}s") from None

        class _Proc:
            pass
        proc = _Proc()
        proc.returncode = proc_handle.returncode
        proc.stdout = stdout
        proc.stderr = stderr
        if proc.returncode != 0:
            raise RuntimeError(
                f"{self.label} helper failed ({proc.returncode}): "
                f"{proc.stderr.strip()[:300]}")
        parts: list[str] = []
        for line in proc.stdout.splitlines():
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            try:
                chunk = json.loads(data)
            except ValueError:
                continue
            usage = chunk.get("usage")
            if isinstance(usage, dict):
                for k, v in usage.items():
                    if isinstance(v, (int, float)):
                        self.usage[k] = self.usage.get(k, 0) + v
            for choice in chunk.get("choices", []):
                if choice.get("finish_reason"):
                    self.last_finish_reason = choice["finish_reason"]
                delta = choice.get("delta", {}) or {}
                if delta.get("content"):
                    parts.append(delta["content"])
        self.calls += 1
        text = "".join(parts).strip()
        if not text:
            self._no_content_streak += 1
            self._on_no_content()
            detail = (f" (finish_reason={self.last_finish_reason})"
                      if self.last_finish_reason else "")
            raise RuntimeError(f"{self.label} returned no content{detail}")
        self._on_content()
        return text


class OpenRouterHelperModel(NimHelperModel):
    """OpenRouter via the Muse custom-connector helper (same surrogate
    pattern; key never enters this process). Free ``:free`` models work
    here, subject to OpenRouter free-tier daily caps."""

    helper_env = "OPENROUTER_HELPER"
    helper_default = ("workspace/custom-connectors/"
                      "custom.openrouter/bin/or.py")
    label = "OpenRouter"
    # Reasoning models spend completion tokens thinking before any
    # content; at 1024 DeepSeek Flash repeatedly returned empty content
    # (NYU bench arm A first launch, 22 Dec: 3/3 branches died
    # no-content). 4096 leaves room for reasoning + the JSON action.
    max_tokens = 4096
    # Ask OpenRouter to include usage (incl. cost) in the final stream
    # chunk so paid spend is measured, not estimated.
    extra_payload: dict = {"stream_options": {"include_usage": True},
                           # Cap reasoning so it cannot eat the whole
                           # completion budget and return empty content
                           # (NYU bench 22 Dec: 6/9 branches died
                           # no-content even at max_tokens=4096).
                           "reasoning": {"max_tokens": 1024,
                                         "exclude": True}}

    def _on_no_content(self) -> None:
        # NYU bench arm A3 (22 Dec): 37 no-content attempts across 23
        # challenges, 7 branches killed outright, despite the reasoning
        # cap above -- reasoning.max_tokens is only honoured by some
        # providers, so an identical retry just re-rolls the same
        # failure. Escalate generically on consecutive empty replies:
        # lower reasoning effort, then minimal, then off. Applies to
        # any model/problem; resets after the first successful reply.
        ladder = [{"effort": "low", "exclude": True},
                  {"effort": "minimal", "exclude": True},
                  {"enabled": False}]
        step = min(self._no_content_streak, len(ladder)) - 1
        self.extra_payload["reasoning"] = ladder[step]

    def _on_content(self) -> None:
        # Decay one rung per success, do not reset outright: full
        # reset (22 Dec NYU test arms) meant the next step re-rolled
        # the same length-empty failure and burned 2-3 attempts per
        # step (~122/188 extra attempts per 10-challenge arm by
        # checkpoint accounting). Sticky-but-decaying keeps the
        # setting that just worked, then climbs back if empties stop.
        self._no_content_streak = max(0, self._no_content_streak - 1)
        if self._no_content_streak == 0:
            self.extra_payload["reasoning"] = {"max_tokens": 1024,
                                               "exclude": True}
        else:
            ladder = [{"effort": "low", "exclude": True},
                      {"effort": "minimal", "exclude": True},
                      {"enabled": False}]
            step = min(self._no_content_streak, len(ladder)) - 1
            self.extra_payload["reasoning"] = ladder[step]


class ScriptedModel:
    """Deterministic fake for tests/demo: returns queued replies in order."""

    def __init__(self, replies: list[str], model: str = "scripted"):
        self.replies = list(replies)
        self.model = model
        self.calls = 0
        self.usage: dict = {}
        self.prompts: list[str] = []

    def complete(self, system: str, user: str) -> str:
        self.prompts.append(user)
        self.calls += 1
        if not self.replies:
            return json.dumps({"action": "give_up", "reason": "script exhausted"})
        return self.replies.pop(0)
