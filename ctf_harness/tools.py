"""Solver tools: jailed files + a sandboxed shell.

Leak model: anything a shell command prints is sent to the model
provider in the next prompt, so the shell must not be able to read
outside the challenge dir, see host environment/secrets, or reach the
network (unless a future allowlisted-target mode is added).

Shell commands therefore run under bubblewrap when available:
challenge dir bind-mounted read-write at /challenge, system dirs
read-only, fresh /tmp, no home directory, scrubbed environment, all
namespaces unshared including network. If bubblewrap is missing the
shell refuses to run unless CTF_HARNESS_ALLOW_UNSAFE_SHELL=1 is set
explicitly (e.g. inside the Docker sandbox in this repo, where the
container is the jail). Only use this on challenges you are
authorised to attack (CTF / lab / your own systems).
"""
from __future__ import annotations

import os
import select
import shutil
import subprocess
import time
from pathlib import Path

MAX_OUTPUT = 6000  # chars returned to the model; full output stays on disk

_SAFE_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
    "TERM": "dumb",
    "PYTHONDONTWRITEBYTECODE": "1",
}


def _bwrap_argv(command: str, workdir: Path) -> list[str] | None:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return None
    argv = [bwrap, "--die-with-parent", "--new-session",
            "--unshare-all", "--clearenv"]
    for k, v in _SAFE_ENV.items():
        argv += ["--setenv", k, v]
    for path in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
        if Path(path).exists():
            argv += ["--ro-bind", path, path]
    # No --proc: mounting proc is not permitted in every VM, and
    # challenge tooling here does not need it.
    argv += ["--dev", "/dev",
             "--tmpfs", "/tmp",
             "--bind", str(Path(workdir).resolve()), "/challenge",
             "--chdir", "/challenge",
             "/bin/sh", "-c", command]
    return argv


def jailed_shell(command: str, workdir: Path,
                 timeout: int = 30) -> tuple[int, str, str]:
    """Run `command` jailed to `workdir`. Returns (exit, stdout, stderr).

    Raises subprocess.TimeoutExpired on timeout, RuntimeError if no
    sandbox is available and unsafe shell was not explicitly allowed.
    """
    workdir = Path(workdir).resolve()
    argv = _bwrap_argv(command, workdir)
    if argv:
        r = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                           timeout=timeout, env={})
        return r.returncode, r.stdout or "", r.stderr or ""
    if os.environ.get("CTF_HARNESS_ALLOW_UNSAFE_SHELL") == "1":
        # Only for use inside the Docker sandbox, where the container
        # itself is the jail and no host secrets are mounted.
        r = subprocess.run(command, shell=True, cwd=workdir,
                           env=dict(_SAFE_ENV), capture_output=True,
                           text=True, errors="replace", timeout=timeout)
        return r.returncode, r.stdout or "", r.stderr or ""
    raise RuntimeError(
        "no sandbox available: install bubblewrap, run in the Docker "
        "setup, or set CTF_HARNESS_ALLOW_UNSAFE_SHELL=1 if you accept "
        "that shell output (sent to the model provider) could read "
        "outside the challenge dir")


def truncate(text: str, limit: int = MAX_OUTPUT) -> str:
    if len(text) <= limit:
        return text
    head, tail = text[: limit // 2], text[-limit // 2:]
    return f"{head}\n...[truncated {len(text) - limit} chars]...\n{tail}"


class InteractiveSession:
    """A long-lived jailed process (EnIGMA's interactive-tool lesson).

    Debuggers, REPLs and server connections are stateful; a one-shot
    shell cannot drive them. The session runs under the same bubblewrap
    jail as jailed_shell, with pipes the solver can write to and drain.
    """

    def __init__(self, command: str, workdir: Path):
        argv = _bwrap_argv(command, workdir)
        if argv is None:
            if os.environ.get("CTF_HARNESS_ALLOW_UNSAFE_SHELL") != "1":
                raise RuntimeError("no sandbox available for session")
            argv = ["/bin/sh", "-c", command]
        self.proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, env={}, cwd=workdir)
        self.command = command

    def _drain(self, wait: float = 2.0) -> str:
        out = b""
        deadline = time.time() + wait
        fd = self.proc.stdout.fileno()
        while time.time() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.2)
            if ready:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                out += chunk
                deadline = time.time() + 0.5  # keep reading while it flows
            elif out:
                break
        return out.decode(errors="replace")

    def send(self, text: str, wait: float = 2.0) -> str:
        if self.proc.poll() is not None:
            return f"[session exited {self.proc.returncode}]\n{self._drain(0.5)}"
        self.proc.stdin.write((text + "\n").encode())
        self.proc.stdin.flush()
        return truncate(self._drain(wait) or "(no output yet)")

    def close(self) -> str:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        return f"session closed (exit {self.proc.returncode})"


class Toolbox:
    def __init__(self, workdir: Path, shell_timeout: int = 30):
        self.workdir = workdir.resolve()
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shell_timeout = shell_timeout
        self.session: InteractiveSession | None = None

    def _jail(self, rel: str) -> Path:
        p = (self.workdir / rel).resolve()
        if self.workdir not in p.parents and p != self.workdir:
            raise ValueError(f"path escapes challenge dir: {rel}")
        return p

    def list_files(self) -> str:
        out = []
        for p in sorted(self.workdir.rglob("*")):
            if p.is_file():
                out.append(f"{p.relative_to(self.workdir)} ({p.stat().st_size} bytes)")
        return "\n".join(out) or "(empty)"

    def read_file(self, rel: str) -> str:
        try:
            p = self._jail(rel)
        except ValueError as e:
            return f"ERROR: {e}; use a path inside the challenge dir"
        if not p.is_file():
            return f"ERROR: no such file: {rel}"
        try:
            return truncate(p.read_text(errors="replace"))
        except OSError as e:
            return f"ERROR: {e}"

    def write_file(self, rel: str, content: str) -> str:
        try:
            p = self._jail(rel)
        except ValueError as e:
            return f"ERROR: {e}; use a path inside the challenge dir"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        return f"wrote {rel} ({len(content)} chars)"

    def shell(self, command: str, timeout: int | None = None) -> str:
        limit = timeout or self.shell_timeout
        try:
            code, stdout, stderr = jailed_shell(command, self.workdir, limit)
        except subprocess.TimeoutExpired:
            return f"ERROR: timed out after {limit}s"
        except RuntimeError as e:
            return f"ERROR: {e}"
        out = stdout + (("\n[stderr]\n" + stderr) if stderr else "")
        return truncate(f"[exit {code}]\n{out}".strip())

    def session_start(self, command: str) -> str:
        if self.session is not None:
            self.session.close()
        try:
            self.session = InteractiveSession(command, self.workdir)
        except RuntimeError as e:
            return f"ERROR: {e}"
        return truncate(f"session started: {command}\n"
                        + self.session._drain(2.0))

    def session_send(self, text: str) -> str:
        if self.session is None:
            return "ERROR: no session; use session_start first"
        return self.session.send(text)

    def session_close(self) -> str:
        if self.session is None:
            return "no session open"
        out = self.session.close()
        self.session = None
        return out
