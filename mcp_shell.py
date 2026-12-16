#!/usr/bin/env python3
"""mcp-shell: run commands on the host, confirmed at the terminal.

A streamable HTTP MCP daemon on 127.0.0.1. Start it OUTSIDE any sandbox, in
your own terminal; the sandboxed client (e.g. OpenCode) connects over HTTP
as a remote MCP server and commands execute with the daemon's (unsandboxed)
authority — this is the sandbox-evasion point.

There is exactly one run mode (this daemon) and one confirmation mode: the
terminal.

  Every command must be approved by the human at this server's controlling
  terminal (/dev/tty) with an explicit y or v. Fail-closed: EOF, a missing
  terminal, or any other answer refuses the command. The confirmation never
  passes through the MCP client, so a compromised client cannot approve.

Commands are argv lists run without a shell: no string interpolation, no
pipes, no shell syntax, so metacharacters in arguments are literal text.

Security notes:

  - The terminal confirmation is the only gate. There is no client
    authentication: the endpoint binds to 127.0.0.1 only, with
    DNS-rebinding protection, and a process that finds it still cannot run
    anything without your 'y'.
  - Debug logging (MCP_SHELL_DEBUG=1) prints each decision to the terminal:
    calls received, approvals, executions.
  - A daemon started by a sandboxed client is just as sandboxed as the
    client: the point is that YOU start it outside the sandbox.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import select
import shlex
import signal
import subprocess
import sys
import threading
import time
from types import FrameType
from typing import Annotated, NamedTuple

import anyio
from anyio import open_process
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import ToolAnnotations
from pydantic import Field

__version__ = "0.2.0"

# ---------------------------------------------------------------------------
# Configuration (operator-controlled environment variables only)
# ---------------------------------------------------------------------------


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "")
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "")
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


EXEC_TIMEOUT_S: float = _env_float("MCP_SHELL_TIMEOUT", 120.0)
OUTPUT_CAP_BYTES: int = _env_int("MCP_SHELL_OUTPUT_CAP", 1024 * 1024)
DAEMON_PORT: int = _env_int("MCP_SHELL_PORT", 7801)
# Debug logging to stderr (the daemon terminal). Enabled with MCP_SHELL_DEBUG=1.
DEBUG: bool = _env_bool("MCP_SHELL_DEBUG", False)
# Serialize whole calls: when enabled, the next call's terminal prompt waits
# until the current command (and output review, if any) has finished.
SERIALIZE: bool = _env_bool("MCP_SHELL_SERIALIZE", False)


def _debug(msg: str) -> None:
    """Timestamped debug line to stderr; helps diagnose 'nothing happened'."""
    if DEBUG:
        print(f"[mcp-shell {time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


# Environment passed to commands:
#  - MCP_SHELL_ENV unset (default): inherit this server's full environment —
#    the user account's exports, since you start the server from your shell.
#    Server-internal MCP_SHELL_* configuration is never passed to commands.
#  - MCP_SHELL_ENV=NAME,NAME,...: pass ONLY the named variables (minimal env).
_raw_env_list = os.environ.get("MCP_SHELL_ENV", "").strip()
ENV_RESTRICT: frozenset[str] | None = (
    frozenset(name.strip() for name in re.split(r"[,\s]+", _raw_env_list) if name.strip())
    if _raw_env_list
    else None
)

def _visible(text: str) -> str:
    """Render control characters as literal escapes, never as terminal bytes.

    The client controls argv and HTTP headers, and those reach the approval
    prompt on /dev/tty. Raw ESC/CR/newline sequences there could erase,
    overwrite, or fake prompt lines, so everything shown must be printable.
    """
    out = []
    for ch in text:
        if ch.isprintable():
            out.append(ch)
        elif ord(ch) <= 0xFF:
            out.append(f"\\x{ord(ch):02x}")
        elif ord(ch) <= 0xFFFF:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(f"\\U{ord(ch):08x}")
    return "".join(out)


def _argv_to_string(argv: list[str]) -> str:
    """Render argv as a shell-quoted, terminal-safe string for display."""
    return _visible(" ".join(shlex.quote(a) for a in argv))


def _build_env() -> dict[str, str]:
    """The environment commands run with.

    Default: this server's full inherited environment (the user account's
    exports). MCP_SHELL_ENV restricts it to an allowlist. Server-internal
    MCP_SHELL_* configuration is always stripped so settings never leak
    into commands.
    """
    if ENV_RESTRICT is not None:
        env = {
            name: value
            for name in ENV_RESTRICT
            if (value := os.environ.get(name)) is not None
        }
    else:
        env = dict(os.environ)
    for name in list(env):
        if name.startswith("MCP_SHELL_"):
            del env[name]
    return env


# ---------------------------------------------------------------------------
# Terminal confirmation (the only confirmation channel)
# ---------------------------------------------------------------------------

# ANSI styles for the prompts. _styled disables them automatically when the
# terminal doesn't support color or NO_COLOR is set (https://no-color.org).
_DIM = "2"
_BOLD = "1"
_YELLOW = "33"
_RED = "31"
_GREEN = "32"
_RESET = "\033[0m"


def _styled(fd: int, style: str, text: str) -> str:
    """`text` wrapped in an ANSI style when the terminal supports it."""
    if os.environ.get("NO_COLOR") or os.environ.get("TERM", "") == "dumb":
        return text
    if not os.isatty(fd):
        return text
    return f"\033[{style}m{text}{_RESET}"


def _term_width(fd: int) -> int:
    """Terminal column count; 80 when it cannot be determined."""
    try:
        import fcntl
        import struct
        import termios

        packed = fcntl.ioctl(fd, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
        cols = struct.unpack("HHHH", packed)[1]
        if cols >= 20:
            return cols
    except OSError:
        pass
    return 80


def _wrap(text: str, indent: str, width: int) -> str:
    """Wrap long text (a command to approve) so it stays fully visible.

    Never truncates: everything you are about to approve must be on screen,
    even if it takes many lines.
    """
    import textwrap

    return "\n".join(
        textwrap.wrap(
            text,
            width=max(20, width - len(indent)),
            initial_indent=indent,
            subsequent_indent=indent,
            break_long_words=True,
            break_on_hyphens=False,
        )
    )


def _tty_note(msg: str) -> None:
    """Print a short dim status line to the terminal. Best effort, never fatal."""
    try:
        fd = os.open("/dev/tty", os.O_WRONLY)
    except OSError:
        return
    try:
        os.write(fd, (_styled(fd, _DIM, msg) + "\n").encode("utf-8"))
    except OSError:
        pass
    finally:
        os.close(fd)


class _TerminalReply(NamedTuple):
    """Outcome of a terminal prompt: normalized answer and refusal reason."""

    answer: str  # "y", an alt_approved key (e.g. "v"), or "n" for any refusal
    reason: str  # optional refusal reason, empty when none was given


def _refusal_reason(raw: str) -> str:
    """Extract the optional reason from a refusal reply.

    `n` / `no` alone refuse without a reason; `n <reason>` or `no: <reason>`
    keep the rest as the reason. Any other non-approved text is treated as
    the reason itself, so both `n too risky` and `too risky` work.
    """
    text = raw.strip()
    match = re.match(r"(?i)^no?(?=$|[\s,;:-])(?:[\s,;:-]+(.*))?$", text)
    if not match:
        return text
    return (match.group(1) or "").strip()


def _refusal_error(prefix: str, reason: str) -> str:
    """Tool error text for a refusal, including the human's reason if any."""
    if reason:
        return f"{prefix} user refused at the terminal: {_visible(reason)}."
    return f"{prefix} user did not approve at the terminal."


class _ShutdownRequested(Exception):
    """Raised in a prompt thread when the daemon is shutting down."""


# Set from the signal handler so a pending prompt wakes up and aborts instead
# of keeping an active request alive while uvicorn waits for graceful exit.
_shutdown_requested = threading.Event()

# Process group ids of commands currently executing (each runs in its own
# session), killed on shutdown so no detached child outlives the daemon.
_active_command_pids: set[int] = set()


def _kill_running_commands() -> None:
    """Kill every command currently executing (whole process group)."""
    for pid in list(_active_command_pids):
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def _tty_confirm(
    header: str,
    body: list[tuple[str, str]],
    question: str,
    approved_note: str,
    refused_note: str,
    hint: str = "[y/N]",
    alt_approved: dict[str, str] | None = None,
) -> _TerminalReply:
    """Render a clear approval prompt at the terminal and read the answer.

    Fail-closed: any error, EOF, or a missing terminal raises OSError, which
    callers translate into a refusal. Reads from /dev/tty (the terminal the
    daemon was started in), never from stdin/stdout.
    """
    # Raw fd I/O: buffered text wrappers ("r+"/"rb+") on a tty can raise
    # UnsupportedOperation (not seekable) — and /dev/tty always pairs reads
    # and writes on the same fd, so one O_RDWR fd is all we need.
    if _shutdown_requested.is_set():
        raise _ShutdownRequested()
    tty_fd = os.open("/dev/tty", os.O_RDWR)
    try:
        # Drop type-ahead: keystrokes entered while no prompt was active stay
        # in the tty input queue and would otherwise answer this prompt
        # before the human has read it. An error here refuses (fail-closed).
        import termios

        termios.tcflush(tty_fd, termios.TCIFLUSH)
        width = _term_width(tty_fd)
        sep = _styled(tty_fd, _DIM, "─" * min(width, 72))
        head = _styled(tty_fd, f"{_BOLD};{_YELLOW}", f"⚠ mcp-shell — {header}")
        out = ["", sep, head, ""]
        for kind, text in body:
            # _visible is the terminal boundary: client-supplied text must
            # never write raw control sequences to the prompt.
            text = _visible(text)
            if kind == "code":
                # The thing you are approving: wrapped, indented, bold.
                for line in _wrap(text, "    ", width).split("\n"):
                    out.append(_styled(tty_fd, _BOLD, line))
            elif kind == "dim":
                out.append(_styled(tty_fd, _DIM, text))
            else:
                out.append(text)
        out.append("")
        out.append(_styled(tty_fd, _BOLD, question) + f" {hint} ")
        os.write(tty_fd, "\n".join(out).encode("utf-8"))
        # Read one line, byte by byte, until \n or EOF. select() with a short
        # timeout lets a shutdown request unblock the prompt thread: SIGINT is
        # consumed by the line discipline and never reaches the read.
        answer = b""
        while True:
            if _shutdown_requested.is_set():
                raise _ShutdownRequested()
            ready, _, _ = select.select([tty_fd], [], [], 0.1)
            if not ready:
                continue
            b = os.read(tty_fd, 1)
            if not b or b == b"\n":
                break
            answer += b
        raw = answer.strip().decode("utf-8", errors="replace")
        normalized = raw.lower()
        reason = ""
        if normalized in ("y", "yes"):
            reply = _TerminalReply("y", "")
            note = _styled(tty_fd, f"{_BOLD};{_GREEN}", f"✓ {approved_note}")
        elif alt_approved and normalized in alt_approved:
            reply = _TerminalReply(normalized, "")
            note = _styled(tty_fd, f"{_BOLD};{_GREEN}", f"✓ {alt_approved[normalized]}")
        else:
            reason = _refusal_reason(raw)
            reply = _TerminalReply("n", reason)
            refused_text = refused_note
            if reason:
                refused_text += f" — {_visible(reason)}"
            note = _styled(tty_fd, f"{_BOLD};{_RED}", f"✗ {refused_text}")
        os.write(tty_fd, (note + "\n").encode("utf-8"))
    finally:
        os.close(tty_fd)
    return reply


# Serializes terminal prompts AND moves the blocking read off the event
# loop: two concurrent calls must not interleave prompts on one terminal,
# and a blocked os.read must not freeze the whole server.
_prompt_lock = asyncio.Lock()

# Held across approval, execution, and output review when SERIALIZE is set,
# so the next command does not prompt until the current one has finished.
_command_lock = asyncio.Lock()


def _resolve_prompt(
    future: asyncio.Future[_TerminalReply], value: _TerminalReply, exc: BaseException | None
) -> None:
    """Hand a prompt thread's outcome back to the event loop."""
    if future.done() or future.get_loop().is_closed():
        return
    if exc is not None:
        future.set_exception(exc)
    else:
        future.set_result(value)


async def _prompt_at_terminal(
    header: str,
    body: list[tuple[str, str]],
    question: str,
    approved_note: str,
    refused_note: str,
    hint: str = "[y/N]",
    alt_approved: dict[str, str] | None = None,
) -> _TerminalReply:
    """Ask a question at the terminal without blocking the event loop.

    The prompt runs in a dedicated daemon thread, NOT the loop's default
    executor: a canonical-mode os.read on /dev/tty stays blocked after SIGINT
    (uvicorn handles it gracefully instead of raising), and asyncio's executor
    shutdown would otherwise wait minutes for that thread during exit.
    """
    async with _prompt_lock:
        loop = asyncio.get_running_loop()
        future: asyncio.Future[_TerminalReply] = loop.create_future()

        def report(value: _TerminalReply, exc: BaseException | None) -> None:
            try:
                loop.call_soon_threadsafe(_resolve_prompt, future, value, exc)
            except RuntimeError:
                pass  # loop already closed during shutdown

        def run_prompt() -> None:
            try:
                answer = _tty_confirm(header, body, question, approved_note, refused_note, hint, alt_approved)
            except Exception as e:  # the awaiting coroutine needs this failure
                report(_TerminalReply("n", ""), e)
            else:
                report(answer, None)

        threading.Thread(target=run_prompt, name="mcp-shell-prompt", daemon=True).start()
        return await future


async def _validate_output_at_terminal(result: dict[str, object]) -> None:
    """Show a command's output at the terminal and require an explicit y.

    Reached when the human answered `v` at the command approval prompt:
    nothing about the output reaches the MCP client until it is released.
    Fail-closed: any other answer, EOF, or a missing terminal raises ToolError.
    """
    display = str(result["command"])
    body: list[tuple[str, str]] = [("code", "$ " + display)]
    body.append(
        ("dim", f"exit {result['exit_code']}" + (" (timed out)" if result["timed_out"] else ""))
    )
    if result["truncated"]:
        body.append(("dim", f"output capped at {OUTPUT_CAP_BYTES} bytes per stream"))
    for label, data in (("stdout", str(result["stdout"])), ("stderr", str(result["stderr"]))):
        body.append(("plain", ""))
        body.append(("plain", f"  {label}:"))
        # Split only on \n; _visible (applied at the prompt boundary) shows
        # every other control character as an escape instead of a line break.
        lines = data.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        body.extend(("plain", f"    │ {line}") for line in lines or ["(empty)"])
    body.append(("dim", "y releases the output; n optionally followed by a reason withholds it."))
    body.append(("plain", ""))
    _debug(f"output validation requested for: {display}")
    try:
        reply = await _prompt_at_terminal(
            header="output release requested",
            body=body,
            question="Release this output to the client?",
            approved_note="output released",
            refused_note="output withheld",
        )
    except _ShutdownRequested as e:
        raise ToolError("Output not transmitted: server is shutting down.") from e
    except OSError as e:
        raise ToolError(
            f"Output not transmitted: cannot open the terminal for validation "
            f"({e.errno}: {e.strerror})."
        ) from e
    _debug(f"output release answer for {display}: {reply.answer!r} reason={reply.reason!r}")
    if reply.answer != "y":
        raise ToolError(_refusal_error("Output not transmitted:", reply.reason))


async def _confirm_tty(argv: list[str]) -> tuple[list[str], bool]:
    """Approve the command at the terminal and choose whether to review output.

    Returns (argv, validate_output). `y` runs the command and returns its
    output normally; `v` runs it and holds the output for a second terminal
    prompt before anything is sent to the client. Everything else refuses
    the command (fail-closed), so the choice is out of the client's hands.
    """
    display = _argv_to_string(argv)
    _debug(f"tty confirmation requested for: {display}")
    try:
        reply = await _prompt_at_terminal(
            header="command approval requested",
            body=[
                ("code", "$ " + display),
                ("dim", "v approves and reviews the output before it is sent to the client."),
                ("dim", "n optionally followed by a reason refuses the command."),
            ],
            question="Approve?",
            approved_note="approved — running",
            refused_note="refused — command not run",
            hint="[y/N/v]",
            alt_approved={"v": "approved — output review pending"},
        )
    except _ShutdownRequested as e:
        raise ToolError("Command not run: server is shutting down.") from e
    except OSError as e:
        raise ToolError(
            f"Command not run: cannot open the terminal for confirmation ({e.errno}: {e.strerror}). "
            "The server must be started from an interactive terminal."
        ) from e
    _debug(f"tty answer for {display!r}: {reply.answer!r} reason={reply.reason!r}")
    if reply.answer == "y":
        return argv, False
    if reply.answer == "v":
        return argv, True
    raise ToolError(_refusal_error("Command not run:", reply.reason))


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------


async def _run(argv: list[str], cwd: str | None = None) -> dict[str, object]:
    """Execute argv without a shell, with timeout and output capping."""
    display = _argv_to_string(argv)
    env = _build_env()

    # Validate cwd BEFORE spawning: a bad cwd otherwise surfaces as a
    # misleading "executable not found" (the exec fails after the chdir).
    if cwd is not None and not os.path.isdir(cwd):
        raise ToolError(f"Command not started: cwd {cwd!r} is not a directory.")

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    truncated = False
    timed_out = False

    # New session (process group) so a timeout can kill the whole tree.
    # anyio's open_process() is an async factory: await it to get the Process.
    try:
        proc = await open_process(
            argv,
            stdin=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
            cwd=cwd,
        )
    except FileNotFoundError as e:
        raise ToolError(f"Command not started: executable {argv[0]!r} not found.") from e
    _active_command_pids.add(proc.pid)
    try:
        async with proc:
            try:
                with anyio.move_on_after(EXEC_TIMEOUT_S):
                    # Drain stdout and stderr concurrently so a full pipe can't deadlock.
                    async with anyio.create_task_group() as tg:
                        tg.start_soon(_drain, proc.stdout, stdout_chunks)
                        tg.start_soon(_drain, proc.stderr, stderr_chunks)
                        await proc.wait()
            finally:
                if proc.returncode is None:
                    # Timeout (or cancellation): kill the whole process group.
                    timed_out = True
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                    with anyio.CancelScope(shield=True):
                        await proc.wait()
    finally:
        _active_command_pids.discard(proc.pid)

    stdout = b"".join(stdout_chunks)
    stderr = b"".join(stderr_chunks)

    def cap(data: bytes, label: str) -> tuple[bytes, bool]:
        nonlocal truncated
        if len(data) <= OUTPUT_CAP_BYTES:
            return data, False
        truncated = True
        half = OUTPUT_CAP_BYTES // 2
        marker = f"\n... [{label} truncated at {OUTPUT_CAP_BYTES} bytes] ...\n".encode()
        return data[:half] + marker + data[-half:], True

    stdout, _ = cap(stdout, "stdout")
    stderr, _ = cap(stderr, "stderr")

    return {
        "command": display,
        "exit_code": proc.returncode,
        "stdout": stdout.decode("utf-8", errors="replace"),
        "stderr": stderr.decode("utf-8", errors="replace"),
        "timed_out": timed_out,
        "truncated": truncated,
    }


async def _drain(stream: anyio.abc.ByteReceiveStream | None, chunks: list[bytes]) -> None:
    """Read a process stream to EOF, collecting chunks (raw bytes)."""
    if stream is None:
        return
    try:
        while True:
            chunk = await stream.receive()
            chunks.append(chunk)
    except anyio.EndOfStream:
        pass
    except anyio.ClosedResourceError:
        pass


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------

server = MCPServer(
    name="mcp-shell",
    title="Shell (terminal-confirmed)",
    version=__version__,
    description="Runs commands in the user's environment. Every command requires explicit user confirmation.",
    instructions=(
        "This server runs commands on the user's host, outside any sandbox. "
        "Commands are argv arrays run without a shell. "
        "Every invocation must be confirmed by the human at this server's terminal; "
        "the confirmation happens outside the MCP client and cannot be answered by it. "
        "A call that appears to hang is waiting for the human to approve at the terminal."
    ),
)


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@server.tool(
    name="run_command",
    title="Run a shell command (requires terminal confirmation)",
    description=(
        "Run a command in the user's environment (on the host, outside any sandbox). "
        "The command is an argv array executed without a shell: no pipes, redirection, "
        "or shell syntax are possible; use argv[0] as the executable and each argument "
        "as its own list element. Every call must be approved by the user at the "
        "server's terminal before it runs; a rejection, or a failure to obtain "
        "confirmation, means the command is not executed — the call blocks until the "
        "human answers. The working directory starts at the server process's directory. "
        "Output is capped; long-running commands are killed after a timeout. "
        "The human approving at the terminal may choose to review the output "
        "before it is returned to you. A refusal may include the human's "
        "reason in the tool error so you can adjust."
    ),
    annotations=ToolAnnotations(
        title="Run a shell command (requires terminal confirmation)",
        destructive_hint=True,
        idempotent_hint=False,
        open_world_hint=True,
        read_only_hint=False,
    ),
)
async def run_command(
    argv: Annotated[
        list[str],
        Field(
            description=(
                "The command to run as an argv array, e.g. ['git', 'status'] or "
                "['bash', '-c', 'echo hi']. argv[0] is resolved against PATH."
            ),
            min_length=1,
        ),
    ],
    cwd: Annotated[
        str | None,
        Field(description="Optional working directory (absolute path). Defaults to the server's cwd.", default=None),
    ],
) -> dict[str, object]:
    _debug(f"run_command called: argv={argv!r} cwd={cwd!r}")

    if not argv or not all(isinstance(a, str) and a for a in argv):
        raise ToolError("argv must be a non-empty list of non-empty strings.")

    async with contextlib.AsyncExitStack() as stack:
        if SERIALIZE:
            await stack.enter_async_context(_command_lock)
        argv_to_run, validate_output = await _confirm_tty(argv)

        _debug(f"executing: {_argv_to_string(argv_to_run)}")
        result = await _run(argv_to_run, cwd)
        _debug(f"execution finished: exit_code={result['exit_code']} timed_out={result['timed_out']}")
        if result["timed_out"]:
            note = f"↳ finished: exit {result['exit_code']} (timed out after {EXEC_TIMEOUT_S:g}s)"
        else:
            note = f"↳ finished: exit {result['exit_code']}"
        _tty_note(str(note))
        if validate_output:
            await _validate_output_at_terminal(result)
        return result


# ---------------------------------------------------------------------------
# Entrypoints
# ---------------------------------------------------------------------------


def main() -> None:
    # The daemon is the only run mode; an optional `daemon` argument is
    # accepted for explicitness. Anything else is a usage error.
    run_mode = sys.argv[1] if len(sys.argv) > 1 else "daemon"
    if run_mode != "daemon":
        print(f"usage: {sys.argv[0]} [daemon]", file=sys.stderr)
        sys.exit(2)

    import logging

    import uvicorn

    # Quiet by default so approval prompts stay readable: the SDK and
    # uvicorn both log HTTP chatter and tool-failure notices at
    # INFO on the root logger. WARNING keeps real errors (and exception
    # tracebacks) visible. MCP_SHELL_DEBUG=1 restores the chatter.
    if not DEBUG:
        logging.basicConfig(level=logging.WARNING)
        logging.getLogger().setLevel(logging.WARNING)
    else:
        logging.basicConfig(level=logging.DEBUG)

    app = server.streamable_http_app(
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"],
            allowed_origins=["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"],
        ),
    )

    class _Server(uvicorn.Server):
        def handle_exit(self, sig: int, frame: FrameType | None) -> None:
            super().handle_exit(sig, frame)
            _shutdown_requested.set()
            _kill_running_commands()

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=DAEMON_PORT,
        # Access logs are debug-only: they sandwich the approval prompts
        # and make them hard to read.
        log_level="debug" if DEBUG else "error",
        # Safety net: after unblocking prompts and killing commands, shutdown
        # should be immediate; never wait forever on a stuck request.
        timeout_graceful_shutdown=2,
    )
    uvicorn_server = _Server(config)
    debug_desc = "debug ON" if DEBUG else "debug off (MCP_SHELL_DEBUG=1 to enable)"
    print(
        f"mcp-shell daemon listening on http://127.0.0.1:{DAEMON_PORT}/mcp\n"
        f"  confirmation: every command prompts at this terminal\n"
        f"  {debug_desc}\n"
        f"  MCP_SHELL_PORT for the port.",
        file=sys.stderr,
    )
    try:
        uvicorn_server.run()
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
