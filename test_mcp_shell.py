#!/usr/bin/env python3
"""End-to-end smoke test for mcp-shell.

Spawns the daemon over a real PTY (login_tty gives it a genuine controlling
terminal, like a human launch) and drives it over real streamable-HTTP MCP
connections:

  per-command approval, command refusal (with optional reason), prompt
  fidelity against control characters, flushed type-ahead, terminal-chosen
  output validation (release, refusal with optional reason, control-character
  fidelity, capped output, `y` skips review), credential-less HTTP
  reachability, Ctrl+C shutdown with a live call (pending prompt or running
  command), no-tty fail-closed,
  no-shell literal metacharacters, missing executable, bad cwd, cwd,
  environment inheritance and stripping, MCP_SHELL_ENV restriction, serialized
  execution, timeout kill, usage error on an unknown run mode.

Run:  .venv/bin/python test_mcp_shell.py
"""

from __future__ import annotations

import asyncio
import os
import shlex
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SERVER = ROOT / "mcp_shell.py"
TOOL_TIMEOUT = 10  # client read timeout per tool call
PROMPT_TIMEOUT = 5  # how long a terminal prompt may take to appear


def _free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


passed: list[str] = []
failed: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    (passed if ok else failed).append(name)
    mark = "PASS" if ok else "FAIL"
    print(f"[{mark}] {name}" + (f" — {detail[:160]}" if detail else ""), flush=True)


async def call_tool_daemon_raw(
    port: int,
    argv: list[str],
    *,
    cwd: str | None = None,
) -> tuple[bool, str]:
    """Call run_command over HTTP against a daemon with no controlling terminal.

    A plain-pipe daemon has no /dev/tty, so confirmations must fail closed
    with a clear error instead of hanging.
    """
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    url = f"http://127.0.0.1:{port}/mcp"

    async def call() -> tuple[bool, str]:
        import httpx2 as httpx

        http_client = httpx.AsyncClient(timeout=TOOL_TIMEOUT)
        async with streamable_http_client(url, http_client=http_client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool(
                    "run_command",
                    {"argv": argv, **({"cwd": cwd} if cwd else {})},
                    read_timeout_seconds=TOOL_TIMEOUT,
                )
                text = "\n".join(
                    c.model_dump().get("text", "") for c in result.content if c.model_dump().get("type") == "text"
                )
                return not result.is_error, text

    return await asyncio.wait_for(call(), timeout=TOOL_TIMEOUT)


# ---------------------------------------------------------------------------
# daemon harness (PTY + HTTP)
# ---------------------------------------------------------------------------


class Daemon:
    """The daemon under test: process on a PTY, HTTP endpoint.

    ONE reader thread buffers all PTY output into a shared buffer; wait_for
    scans the buffer instead of reading the fd, so cancelled waiters can
    never steal another test's prompt bytes (fd reads race; buffer scans
    don't).
    """

    def __init__(self, port: int, env_extra: dict[str, str] | None = None):
        import pty

        self.port = port
        self.env_extra = dict(env_extra or {})
        self.master, self.slave = pty.openpty()
        self.proc: asyncio.subprocess.Process | None = None
        self.log: list[str] = []
        self._buf: bytes = b""
        self._stop = threading.Event()
        self._reader: threading.Thread | None = None

    def _read_pty(self) -> None:
        while not self._stop.is_set():
            try:
                chunk = os.read(self.master, 4096)
            except OSError:
                return
            if not chunk:
                return
            self._buf += chunk
            self.log.append(chunk.decode("utf-8", errors="replace"))

    async def start(self) -> None:
        # Inherit the test runner's environment (like a user launching from
        # their shell), then apply server config and per-test overrides.
        env = {
            **os.environ,
            "MCP_SHELL_PORT": str(self.port),
            **self.env_extra,
        }
        # login_tty wrapper: gives the daemon its own session with the PTY as
        # controlling terminal, so /dev/tty works (like a real interactive launch).
        # The slave must arrive as fd 0 (stdin) — close_fds closes everything else.
        wrapper = (
            "import os,sys;"
            "os.login_tty(0);"
            f"os.execve(sys.executable, [sys.executable, {str(SERVER)!r}, 'daemon'], dict(os.environ))"
        )
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            wrapper,
            stdin=self.slave,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            env=env,
        )
        self._reader = threading.Thread(target=self._read_pty, daemon=True)
        self._reader.start()

    def buffer_len(self) -> int:
        """Current length of the PTY output buffer; a scan start offset."""
        return len(self._buf)

    def wait_for(self, marker: str, timeout: float = PROMPT_TIMEOUT, start: int = 0) -> bool:
        """Block until `marker` appears in PTY output appended after `start`."""
        marker_b = marker.encode()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if marker_b in self._buf[start:]:
                return True
            time.sleep(0.05)
        return marker_b in self._buf[start:]

    def feed_answer(self, answer: str) -> None:
        """Write a confirmation answer into the PTY master."""
        os.write(self.master, (answer + "\n").encode())

    async def stop(self) -> None:
        self._stop.set()
        if self.proc and self.proc.returncode is None:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                self.proc.kill()
                await self.proc.wait()
        if self._reader and self._reader.is_alive():
            self._reader.join(timeout=1)
        os.close(self.master)
        os.close(self.slave)


async def daemon_start_and_wait(daemon: Daemon, timeout: float = 10.0) -> None:
    """Start the daemon and wait until its port accepts TCP connections."""
    await daemon.start()
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", daemon.port)
        except OSError:
            await asyncio.sleep(0.15)
            continue
        writer.close()
        await writer.wait_closed()
        return
    raise TimeoutError(f"daemon did not accept connections; log:\n{''.join(daemon.log)}")


def _task_result(task: "asyncio.Task[tuple[bool, str]]", label: str) -> tuple[bool, str]:
    """Extract a completed task's result; failures become test messages."""
    try:
        return task.result()
    except Exception as e:  # noqa: BLE001 — harness must not crash the suite
        return False, f"{label}: {type(e).__name__}: {str(e)[:120]}"


async def _wait_prompt_or_task(daemon: Daemon, task: asyncio.Task, marker: str, pos: int) -> str:
    """Race a prompt wait against the call: 'prompt', 'call', or 'none'."""
    prompt_wait = asyncio.create_task(asyncio.to_thread(daemon.wait_for, marker, PROMPT_TIMEOUT, pos))
    done, _ = await asyncio.wait({prompt_wait, task}, return_when=asyncio.FIRST_COMPLETED)
    if task in done:
        prompt_wait.cancel()
        return "call"
    return "prompt" if prompt_wait.result() else "none"


async def daemon_tool_call(
    port: int,
    argv: list[str],
    *,
    cwd: str | None = None,
) -> tuple[bool, str]:
    """One run_command call over HTTP, returning (ok, text)."""
    import httpx2 as httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    url = f"http://127.0.0.1:{port}/mcp"
    http_client = httpx.AsyncClient(timeout=TOOL_TIMEOUT)
    async with streamable_http_client(url, http_client=http_client) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(
                "run_command",
                {"argv": argv, **({"cwd": cwd} if cwd else {})},
                read_timeout_seconds=TOOL_TIMEOUT,
            )
            text = "\n".join(
                c.model_dump().get("text", "") for c in result.content if c.model_dump().get("type") == "text"
            )
            return not result.is_error, text


async def daemon_call_tool(
    daemon: Daemon,
    argv: list[str],
    *,
    cwd: str | None = None,
    answer: str | None = "y",
    output_answer: str | None = None,
    command_prompt_marker: str = "Approve?",
    output_prompt_marker: str = "Release this output to the client?",
    label: str = "",
) -> tuple[bool, str]:
    """Call run_command over HTTP against a running daemon.

    Waits for the command prompt, then feeds the answer only after its prompt
    appeared — like a human reading then typing. Prompt detection scans the
    daemon's PTY buffer from this call's start offset, so prompts from earlier
    tests are never re-matched. command_prompt_marker overrides the wait
    marker when the displayed command itself contains "Approve?" (the
    prompt-fidelity check). Answer `v` at the command prompt to choose output
    validation; output_answer then feeds the release prompt. answer=None
    leaves the command prompt pending (the ctrl-c check).
    """
    task = asyncio.create_task(daemon_tool_call(daemon.port, argv, cwd=cwd))
    pos = daemon.buffer_len()

    outcome = await _wait_prompt_or_task(daemon, task, command_prompt_marker, pos)
    if outcome == "call":
        # Call finished before any prompt: a fast failure (missing terminal).
        return _task_result(task, label)
    if outcome == "none":
        task.cancel()
        return False, f"{label}: command prompt never appeared"
    if answer is None:
        task.cancel()
        # Let the client's HTTP/SSE cleanup finish before the caller acts on
        # the still-pending prompt (the ctrl-c check sends SIGINT next).
        await asyncio.gather(task, return_exceptions=True)
        return False, f"{label}: command prompt left pending"
    daemon.feed_answer(answer)
    if output_answer is not None:
        outcome = await _wait_prompt_or_task(daemon, task, output_prompt_marker, pos)
        if outcome == "call":
            return _task_result(task, label)
        if outcome == "none":
            task.cancel()
            return False, f"{label}: output release prompt never appeared"
        daemon.feed_answer(output_answer)
    try:
        return await task
    except Exception as e:  # noqa: BLE001 — harness must not crash the suite
        return False, f"{label}: {type(e).__name__}: {str(e)[:120]}"


async def daemon_raw_http(daemon: Daemon) -> tuple[int, str]:
    """Probe the endpoint without the MCP client (transport-level check)."""
    import httpx2 as httpx

    async with httpx.AsyncClient(timeout=TOOL_TIMEOUT) as client:
        resp = await client.post(
            f"http://127.0.0.1:{daemon.port}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        return resp.status_code, resp.text


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------


async def main() -> None:
    # --- usage error on a bad run mode --------------------------------------
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        str(SERVER),
        "stdio",
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env={**os.environ, "MCP_SHELL_PORT": str(_free_port())},
    )
    assert proc.stdout is not None
    out = (await proc.stdout.read()).decode("utf-8", errors="replace")
    await proc.wait()
    check(
        "bad-run-mode: usage error for an unknown run mode",
        proc.returncode == 2 and "usage:" in out,
        out.strip()[:160],
    )

    # --- daemon over HTTP with tty confirmation -----------------------------
    port = _free_port()
    daemon = Daemon(port)
    await daemon_start_and_wait(daemon)
    try:
        pos = daemon.buffer_len()
        ok, text = await daemon_call_tool(daemon, ["echo", "via-http"], label="first")
        prompt = daemon._buf[pos:]
        check(
            "daemon/tty-approve: command runs with no session prompt",
            ok and "via-http" in text and b"Authorize this session" not in prompt,
            text[:200],
        )

        ok, text = await daemon_call_tool(daemon, ["echo", "second"], label="second")
        check(
            "daemon/tty-second: a fresh MCP session needs no authorization",
            ok and "second" in text,
            text[:200],
        )

        ok, text = await daemon_call_tool(daemon, ["echo", "should-not-run"], answer="n", label="refuse")
        check(
            "daemon/tty-refuse: command refused at terminal",
            (not ok) and "not run" in text.lower(),
            text[:200],
        )

        pos = daemon.buffer_len()
        ok, text = await daemon_call_tool(
            daemon,
            ["echo", "refuse-reason"],
            answer="n wrong working directory",
            label="refuse-reason",
        )
        prompt = daemon._buf[pos:]
        check(
            "daemon/tty-refuse-reason: optional reason shown and returned",
            (not ok)
            and "wrong working directory" in text
            and b"refused" in prompt
            and b"wrong working directory" in prompt,
            text[:200],
        )

        pos = daemon.buffer_len()
        ok, text = await daemon_call_tool(
            daemon,
            ["echo", "safe\x1b[2K\x1b[1A", "fake\nApprove? [y/N] y\r"],
            command_prompt_marker="command approval requested",
            label="prompt-fidelity",
        )
        prompt = daemon._buf[pos:]
        check(
            "daemon/prompt-fidelity: control characters shown as escapes, never raw",
            ok
            and b"\\x1b[2K\\x1b[1A" in prompt
            and b"\x1b[2K" not in prompt
            and b"\\x0a" in prompt
            and b"fake\nApprove?" not in prompt,
            repr(prompt[:200]),
        )

        # A stray 'y' typed while no prompt is active must be flushed when
        # the next prompt opens, not consumed as that prompt's answer.
        pos = daemon.buffer_len()
        daemon.feed_answer("y")
        ok, text = await daemon_call_tool(daemon, ["echo", "type-ahead"], answer="n", label="type-ahead")
        prompt = daemon._buf[pos:]
        check(
            "daemon/type-ahead: pending keystrokes flushed, not reused as approval",
            (not ok) and "did not approve" in text.lower() and b"refused" in prompt,
            text[:200],
        )
    finally:
        await daemon.stop()

    # --- daemon: terminal validation of command output ------------------------
    port = _free_port()
    daemon = Daemon(port)
    await daemon_start_and_wait(daemon)
    try:
        pos = daemon.buffer_len()
        ok, text = await daemon_call_tool(
            daemon,
            ["echo", "release-me"],
            answer="v",
            output_answer="y",
            label="validate-output",
        )
        prompt = daemon._buf[pos:]
        check(
            "daemon/validate-output: v approves, released output reaches the client",
            ok
            and "release-me" in text
            and b"[y/N/v]" in prompt
            and b"output review pending" in prompt
            and b"output released" in prompt,
            text[:200],
        )

        # The normal `y` approval must not add an output-review prompt.
        pos = daemon.buffer_len()
        ok, text = await daemon_call_tool(daemon, ["echo", "no-review"], label="no-review")
        prompt = daemon._buf[pos:]
        check(
            "daemon/no-output-review: y approves and returns output directly",
            ok and "no-review" in text and b"Release this output" not in prompt,
            text[:200],
        )

        pos = daemon.buffer_len()
        ok, text = await daemon_call_tool(
            daemon,
            ["echo", "withheld-secret"],
            answer="v",
            output_answer="n",
            label="validate-output-refuse",
        )
        prompt = daemon._buf[pos:]
        check(
            "daemon/validate-output-refuse: refusal withholds output as an error",
            (not ok)
            and "not transmitted" in text.lower()
            and "withheld-secret" not in text
            and b"output withheld" in prompt,
            text[:200],
        )

        pos = daemon.buffer_len()
        ok, text = await daemon_call_tool(
            daemon,
            ["echo", "withheld-reason-secret"],
            answer="v",
            output_answer="n contains credentials",
            label="validate-output-refuse-reason",
        )
        prompt = daemon._buf[pos:]
        check(
            "daemon/validate-output-refuse-reason: optional reason shown and returned",
            (not ok)
            and "not transmitted" in text.lower()
            and "contains credentials" in text
            and "withheld-reason-secret" not in text
            and b"output withheld" in prompt
            and b"contains credentials" in prompt,
            text[:200],
        )

        pos = daemon.buffer_len()
        ok, text = await daemon_call_tool(
            daemon,
            ["echo", "-e", "safe\\x1b[2Ksecret"],
            answer="v",
            output_answer="y",
            label="validate-output-fidelity",
        )
        prompt = daemon._buf[pos:]
        check(
            "daemon/validate-output-fidelity: control characters in output shown as escapes",
            ok and b"\\x1b[2Ksecret" in prompt and b"\x1b[2Ksecret" not in prompt,
            text[:200],
        )
    finally:
        await daemon.stop()

    # --- daemon: validation shows exactly the capped output -----------------
    port = _free_port()
    daemon = Daemon(port, env_extra={"MCP_SHELL_OUTPUT_CAP": "64"})
    await daemon_start_and_wait(daemon)
    try:
        pos = daemon.buffer_len()
        ok, text = await daemon_call_tool(
            daemon,
            ["bash", "-c", "printf 'START%sEND' \"$(head -c 300 /dev/zero | tr '\\0' x)\""],
            answer="v",
            output_answer="y",
            label="validate-output-cap",
        )
        prompt = daemon._buf[pos:]
        check(
            "daemon/validate-output-cap: capped output validated before release",
            ok
            and '"truncated": true' in text
            and b"output capped at 64 bytes per stream" in prompt
            and b"stdout truncated at 64 bytes" in prompt,
            text[:200],
        )
    finally:
        await daemon.stop()

    # --- daemon: Ctrl+C exits with a live client and pending prompt ----------
    port = _free_port()
    daemon = Daemon(port)
    await daemon_start_and_wait(daemon)
    try:
        pos = daemon.buffer_len()
        task = asyncio.create_task(daemon_tool_call(daemon.port, ["echo", "pending"]))
        try:
            await asyncio.to_thread(daemon.wait_for, "Approve?", PROMPT_TIMEOUT, pos)
            os.write(daemon.master, b"\x03")  # Ctrl+C at the daemon's terminal
            assert daemon.proc is not None
            try:
                await asyncio.wait_for(daemon.proc.wait(), timeout=PROMPT_TIMEOUT)
                exited = True
            except asyncio.TimeoutError:
                exited = False
            check(
                "daemon/ctrl-c: live pending prompt does not block shutdown",
                exited,
                "daemon still running" if not exited else "",
            )
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    finally:
        await daemon.stop()

    # --- daemon: Ctrl+C exits while a command is running ---------------------
    port = _free_port()
    daemon = Daemon(port)
    await daemon_start_and_wait(daemon)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = Path(tmp) / "child.pid"
            tmppidfile = Path(tmp) / "child.pid.tmp"
            pos = daemon.buffer_len()
            task = asyncio.create_task(
                daemon_tool_call(
                    daemon.port,
                    [
                        "bash",
                        "-c",
                        f"echo $$ > {shlex.quote(str(tmppidfile))} && "
                        f"mv {shlex.quote(str(tmppidfile))} {shlex.quote(str(pidfile))}; exec sleep 30",
                    ],
                )
            )
            try:
                await asyncio.to_thread(daemon.wait_for, "Approve?", PROMPT_TIMEOUT, pos)
                daemon.feed_answer("y")
                deadline = time.monotonic() + PROMPT_TIMEOUT
                while time.monotonic() < deadline and not pidfile.exists():
                    await asyncio.sleep(0.05)
                child_pid = int(pidfile.read_text().strip()) if pidfile.exists() else None
                os.write(daemon.master, b"\x03")
                assert daemon.proc is not None
                try:
                    await asyncio.wait_for(daemon.proc.wait(), timeout=PROMPT_TIMEOUT)
                    exited = True
                except asyncio.TimeoutError:
                    exited = False
                child_running = False
                if child_pid is not None:
                    deadline = time.monotonic() + PROMPT_TIMEOUT
                    while True:
                        try:
                            state = Path(f"/proc/{child_pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
                            child_running = state != "Z"
                        except (FileNotFoundError, ProcessLookupError, IndexError):
                            child_running = False
                        if not child_running or time.monotonic() >= deadline:
                            break
                        await asyncio.sleep(0.05)
                    if child_running:
                        try:
                            os.killpg(child_pid, 9)
                        except OSError:
                            pass
                check(
                    "daemon/ctrl-c: running command and child are stopped on shutdown",
                    exited and child_pid is not None and not child_running,
                    "daemon still running" if not exited else f"child_pid={child_pid} running={child_running}",
                )
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
    finally:
        await daemon.stop()

    # --- daemon: a plain HTTP probe still reaches the endpoint ---------------
    # (The terminal is the only gate; transport-level reachability is expected.)
    port = _free_port()
    daemon = Daemon(port)
    await daemon_start_and_wait(daemon)
    try:
        status, _ = await daemon_raw_http(daemon)
        check(
            "daemon/raw-http: endpoint reachable without credentials",
            status in (200, 406),
            f"status={status}",
        )
    finally:
        await daemon.stop()

    # --- daemon without a controlling terminal: fail closed ------------------
    port = _free_port()
    env = {
        "MCP_SHELL_PORT": str(port),
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
    }
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        str(SERVER),
        "daemon",
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env=env,
    )
    try:
        deadline = asyncio.get_event_loop().time() + 10
        while asyncio.get_event_loop().time() < deadline:
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
            except OSError:
                await asyncio.sleep(0.15)
                continue
            writer.close()
            await writer.wait_closed()
            break
        else:
            raise TimeoutError("no-tty daemon never listened")

        ok, text = await call_tool_daemon_raw(port, ["echo", "no-tty"])
        check(
            "daemon/no-tty: per-command confirmation fails closed with clear error",
            (not ok) and "terminal" in text.lower(),
            text[:200],
        )
    finally:
        proc.terminate()
        await proc.wait()

    # --- daemon: execution checks -------------------------------------------
    port = _free_port()
    daemon = Daemon(port)
    await daemon_start_and_wait(daemon)
    try:
        ok, text = await daemon_call_tool(daemon, ["echo", "a;rm -rf /"], label="no-shell")
        check(
            "daemon/no-shell: metacharacters are literal",
            ok and "a;rm -rf /" in text,
            text[:200],
        )

        ok, text = await daemon_call_tool(daemon, ["this-executable-does-not-exist-xyz"], label="missing")
        check(
            "daemon/missing-executable: clear error after approval",
            (not ok) and "not found" in text,
            text[:200],
        )

        ok, text = await daemon_call_tool(daemon, ["pwd"], cwd="/definitely/not/a/dir", label="bad-cwd")
        check(
            "daemon/bad-cwd: clear cwd error, not a misleading executable error",
            (not ok) and "cwd" in text.lower() and "not found" not in text,
            text[:200],
        )

        ok, text = await daemon_call_tool(daemon, ["pwd"], cwd="/tmp", label="cwd")
        check(
            "daemon/cwd: working directory is honored",
            ok and "/tmp" in text,
            text[:200],
        )
    finally:
        await daemon.stop()

    # --- daemon: environment inheritance -----------------------------------
    port = _free_port()
    marker = f"marker-{os.getpid()}-{_free_port()}"
    daemon = Daemon(port, env_extra={"MCS_TEST_MARKER": marker})
    await daemon_start_and_wait(daemon)
    try:
        # Default: full inherited env, but MCP_SHELL_* stripped.
        ok, text = await daemon_call_tool(
            daemon,
            ["bash", "-c", "echo $MCS_TEST_MARKER; echo PORT=[$MCP_SHELL_PORT]"],
            label="env",
        )
        check(
            "daemon/env: inherits user env, strips MCP_SHELL_*",
            ok and marker in text and "PORT=[]" in text,
            text[:200],
        )

        # Restriction: MCP_SHELL_ENV allowlist passes only the named vars.
        daemon2 = Daemon(
            _free_port(),
            env_extra={"MCP_SHELL_ENV": "PATH,MCS_TEST_MARKER", "MCS_TEST_MARKER": marker},
        )
        await daemon_start_and_wait(daemon2)
        try:
            ok, text = await daemon_call_tool(
                daemon2,
                ["bash", "-c", "echo HOME=[$HOME]; echo MARKER=$MCS_TEST_MARKER"],
                label="env-restrict",
            )
            check(
                "daemon/env-restrict: MCP_SHELL_ENV allowlist passes only named vars",
                ok and "HOME=[]" in text and marker in text,
                text[:200],
            )
        finally:
            await daemon2.stop()
    finally:
        await daemon.stop()

    # --- daemon: optional serialization waits for the current command -------
    port = _free_port()
    daemon = Daemon(port, env_extra={"MCP_SHELL_SERIALIZE": "1"})
    await daemon_start_and_wait(daemon)
    serialize_marker = Path(tempfile.gettempdir()) / f"mcp-shell-serialize-{os.getpid()}-{_free_port()}"
    try:
        first_task = asyncio.create_task(
            daemon_call_tool(
                daemon,
                ["bash", "-c", f"touch {shlex.quote(str(serialize_marker))} && sleep 1.5"],
                label="serialize-first",
            )
        )
        deadline = time.monotonic() + PROMPT_TIMEOUT
        while not serialize_marker.exists() and time.monotonic() < deadline and not first_task.done():
            await asyncio.sleep(0.05)
        started = serialize_marker.exists()
        second_pos = daemon.buffer_len()
        second_task = asyncio.create_task(
            daemon_call_tool(daemon, ["echo", "serialized-second"], label="serialize-second")
        )
        await asyncio.sleep(0.5)
        blocked = b"Approve?" not in daemon._buf[second_pos:]
        first_ok, first_text = await first_task
        second_ok, second_text = await second_task
        check(
            "daemon/serialize: next prompt waits until current command finishes",
            started and blocked and first_ok and second_ok and "serialized-second" in second_text,
            f"started={started} blocked={blocked} first={first_text[:80]} second={second_text[:80]}",
        )
    finally:
        serialize_marker.unlink(missing_ok=True)
        await daemon.stop()

    # --- daemon: timeout kill with a short MCP_SHELL_TIMEOUT ----------------
    port = _free_port()
    daemon = Daemon(port, env_extra={"MCP_SHELL_TIMEOUT": "2"})
    await daemon_start_and_wait(daemon)
    try:
        ok, text = await daemon_call_tool(daemon, ["sleep", "10"], label="timeout")
        check(
            "daemon/timeout: exceeded MCP_SHELL_TIMEOUT, killed with -9",
            ok and '"timed_out": true' in text and '"exit_code": -9' in text,
            text[:200],
        )
    finally:
        await daemon.stop()

    print()
    print(f"passed: {len(passed)}  failed: {len(failed)}")
    if failed:
        print("FAILED:", ", ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
