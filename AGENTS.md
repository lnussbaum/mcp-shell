# AGENTS.md

Single-module MCP server (`mcp_shell.py`, packaged via `pyproject.toml` with
a `mcp-shell` console script) plus an end-to-end test suite
(`test_mcp_shell.py`). One tool (`run_command`): a streamable-HTTP daemon on
127.0.0.1 that runs commands without a shell (argv arrays), each approved by
the human at the daemon's terminal (`/dev/tty`), fail-closed. The daemon is
the only run mode — `mcp-shell stdio` is a usage error by design.

## Commands

- Setup: `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt`
  (that file is `-e .`; dev extras: `.venv/bin/pip install -e '.[dev]'`).
- Full verification: `.venv/bin/python test_mcp_shell.py` (~20s, exit 1 on
  any failure). This is the primary gate; run it after every change. No pytest
  — the suite is a standalone async script.
- Lint and types (from the `dev` extra, also run in CI): `.venv/bin/ruff check .`
  and `.venv/bin/mypy` (configured in `pyproject.toml`).
- CI: `.github/workflows/ci.yml` runs the suite, ruff, and mypy on pushes to
  `main` and pull requests. Its runner has no controlling terminal, as the
  no-tty check requires.
- Debian package: `dpkg-buildpackage -us -uc` builds a native `3.0` package
  (`../mcp-shell_*.deb`). dh-virtualenv bundles `mcp` and its dependencies
  from `debian/requirements.txt` into `/usr/lib/mcp-shell`;
  `debian/mcp-shell.links` exposes `mcp-shell` in `/usr/bin`.
- Manual daemon for poking (pick a non-default port so you don't collide
  with a real instance): `MCP_SHELL_DEBUG=1 MCP_SHELL_PORT=7901 .venv/bin/mcp-shell`

## Test-suite quirks (read before touching tests)

- The suite is end-to-end: checks spawn the real process (usually the daemon
  on a PTY via `os.login_tty`) and drive the daemon over real
  streamable-HTTP MCP. No mocks, no unit tests.
- The `daemon/no-tty` check requires the test runner to have **no
  controlling terminal**. Agent shells (pipes) work; from an interactive
  terminal the spawned daemon inherits that TTY, its prompt blocks, and the
  suite hangs at `daemon/no-tty`. If it hangs there, run it from a non-TTY
  context — don't "fix" the suite.
- Timeouts are deliberately tight (`PROMPT_TIMEOUT=5`, `TOOL_TIMEOUT=10`): a
  healthy step takes seconds. Never raise them to make a hang pass.
- PTY harness invariant: one reader thread buffers all PTY output and
  `wait_for(marker, start=pos)` scans that buffer by offset. Never read the
  PTY fd in waiters — concurrent fd reads steal prompt bytes (this bug
  already happened once). Feed answers only after the prompt appeared: the
  daemon flushes pending terminal input when a prompt opens, so earlier
  keystrokes are discarded.
- `daemon_call_tool(...)` opens a NEW MCP session per call and waits for the
  single command prompt. Use its `answer=` parameter; don't hand-roll the
  sequence. A refusal answer can carry a reason (`answer="n wrong dir"`,
  `output_answer="n secret"`). With `answer=None` it cancels and awaits the
  client task, leaving the daemon prompt pending (used by `daemon/ctrl-c`).
  `_wait_prompt_or_task(...)` is the shared prompt/task race.
- `command_prompt_marker=` overrides the command-prompt wait marker: a
  displayed command containing `Approve?` would otherwise satisfy the
  marker before the real prompt appears. `output_prompt_marker=` does the
  same for the output-release prompt, whose body contains command output.
- Answering `v` at the command prompt (pass `answer="v"`) adds a second,
  output-release prompt; `output_answer=` feeds it. Without it, no release
  prompt is expected and a `v` call would block at the terminal.
- Tests pick free ports; a daemon already listening on 7801 does not
  collide with the suite.

## MCP SDK gotchas (mcp 2.x; pinned `>=2.3,<3`, verified on 2.3.0)

- The high-level server is `MCPServer` (`mcp.server.mcpserver`), not `FastMCP`.
- `open_process()` is an async factory: `async with await open_process(...)`.
- `/dev/tty` needs raw fd I/O (`os.open` + byte-wise `os.read`);
  `open("/dev/tty", "r+")` raises `io.UnsupportedOperation` (ttys are not
  seekable).
- HTTP middleware must NEVER read request bodies — the transport downstream
  starves and the POST hangs forever (symptom: "request received, nothing
  happens").
- Terminal prompts run in a dedicated daemon thread bridged to the loop by
  `_resolve_prompt` (NOT `asyncio.to_thread`), serialized by `_prompt_lock`.
  A blocked `os.read` must not freeze the event loop, and with `to_thread`
  asyncio's executor shutdown waits minutes for that thread on Ctrl+C.
- `MCP_SHELL_SERIALIZE=1` makes `run_command` hold `_command_lock` from
  approval through execution and output review, so the next call does not
  prompt until the current one finishes. `_prompt_lock` remains the inner
  prompt-only lock (never reuse it for the whole call).

## Terminal prompt invariants

- Client-controlled text shown on `/dev/tty` goes through `_visible` (in
  `_argv_to_string` and again at `_tty_confirm`'s body boundary). Raw control
  bytes could erase, overwrite, or fake prompt lines.
- `_tty_confirm` flushes pending input (`termios.tcflush(TCIFLUSH)`) before
  writing a prompt, so type-ahead cannot approve an unseen command.
- `_tty_confirm` returns `_TerminalReply(answer, reason)`. A refusal may carry
  an optional reason after `n`/`no` (or as the whole refusal text); `_visible`
  escapes it before the terminal note and the tool error, and both command and
  output refusals include it. Without a reason, the error uses the
  "did not approve at the terminal" wording.
- `_validate_output_at_terminal` shows the exact capped result and splits
  output only on `\n`, so `_visible` escapes every other control character
  instead of letting output create prompt lines.
- The command approval prompt offers `y` (run, no review) and `v` (run, then
  review output); `_confirm_tty` returns `(argv, validate_output)`. The MCP
  client cannot choose or skip the review — the decision is out-of-band.
- Prompt reads use `select(..., 0.1)` around `os.read` and check
  `_shutdown_requested`: SIGINT is consumed by the line discipline, so a bare
  blocking read would never wake during shutdown. The server's signal handler
  sets the event and kills `_active_command_pids` process groups; active calls
  fail closed with "server is shutting down" instead of stalling uvicorn's
  graceful shutdown.

## Conventions

- Commit messages carry the pseudo-header `AI-assisted: yes, <agent> + <model>`.
- Docs, comments, and test names describe the current design only —
  no historical narratives ("previously we had X", "formerly", "no longer").
- POSIX-only (Linux tested): `/dev/tty`, `os.login_tty`, `TIOCGWINSZ`,
  process-group signals.
