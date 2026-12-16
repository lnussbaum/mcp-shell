# mcp-shell

A minimal MCP server that runs commands **in the user's environment** (on the
host, outside any sandbox). Every command must be approved by **the human at
the server's terminal** — the one channel a compromised MCP client cannot
touch.

> **Why a daemon, not a stdio server.** A stdio MCP server is a *child
> process* of the client: it inherits the client's environment, privileges,
> and **sandbox** — and it gets no controlling terminal, so terminal
> confirmation could never be shown. mcp-shell is therefore an HTTP daemon
> only: you run it yourself, outside the sandbox, and point OpenCode at it
> as a *remote* MCP server. Commands execute with the daemon's authority,
> and every confirmation appears on the terminal you launched it from.

## Why an MCP server instead of the harness's permission prompts?

Harnesses such as OpenCode already have native permission systems: you can
choose which commands need confirmation, or turn confirmation off (YOLO mode)
entirely. The general trajectory of agent harnesses has been per-command
human validation, then YOLO mode because validating everything is tedious,
then confining the **whole** harness in a sandbox and trusting the
confinement instead of validating individual commands — Docker Sandboxes
(sbx), bubblewrap, FireJail, and others; see
[the sandbox chapter of *Hands-on Harness*](https://ai-for-dev.github.io/hands-on-harness/act2-sandbox.html).

mcp-shell is not an alternative to that model; it is the escape hatch for
what confinement deliberately takes away: the user's real data and
credentials. A sandbox has no sensitive data and no credentials, so a
confined agent cannot, for example, SSH to a production machine with the
user's key. Start this daemon outside the sandbox and the agent can ask for
commands that run with the **user's real permissions and environment**,
while everything the harness does *inside* the sandbox keeps its normal,
unvalidated YOLO mode. Without confinement, asking a model to diagnose
"this server seems slow" on your real machine works too — but you get Russian
roulette on every command. Confinement plus this single gated channel keeps
the wow of watching the model investigate a real system without the roulette.

In practice this replaces a copy/paste loop: the agent proposes a command, you
copy it into a shell on the host, then copy the output back into the agent.
mcp-shell automates that loop; the human decision at the terminal stays.

Native in-client permission rules are not the gate here: the client — or a
prompt injection inside it — controls those rules, so they cannot be the
enforcement boundary for commands that run outside its sandbox with your
authority. That is why confirmation is a prompt on the daemon's controlling
terminal, as described below.

## Confirmation: one mode, the terminal

Every `run_command` call prompts on the server's controlling terminal
(`/dev/tty`) and blocks until you answer. An explicit `y` runs the command,
`v` runs it with an output review (see below), and anything else — `n`, Enter,
EOF, a missing terminal — refuses it (fail-closed). A refusal can carry an
optional reason: type `n <reason>` or `no <reason>` (for example
`n wrong working directory`). The reason is shown on the terminal and
returned to the MCP client in the tool error so the model can adjust. The
prompt and your answer never pass through the MCP client, so a compromised
client cannot approve on your behalf, cannot choose whether output is
reviewed, and cannot forge, hide, or auto-answer the confirmation.

There is one confirmation channel by design: the terminal. Alternatives
were ruled out on security and reliability grounds — an in-client form
(elicitation) depends on the client to display it faithfully and can hang
the call when it doesn't, and client-side permission rules are only as
trustworthy as the client itself. The terminal is out-of-band: it works
regardless of who the client is.

> When a call appears to hang in OpenCode, it is waiting for you at the
> daemon's terminal. The server instructions tell the model this too.

## No client authentication

There is no per-session authorization or credential check: the daemon binds
to `127.0.0.1` only (with DNS-rebinding protection), so reaching the
endpoint is not a privilege worth gating. The terminal approval is the sole
gate — a local process can ask for commands, but nothing runs without your
`y` or `v`. This keeps one out-of-band channel instead of a second, weaker
in-band one.

## Output validation (chosen at the terminal)

The command approval prompt offers three answers:

```text
Approve? [y/N/v]
```

- `y` runs the command and returns its output to the client as usual.
- `v` runs the command, then holds the output: the exact result that would be
  returned — both capped streams, the exit code, and timeout/truncation status —
  is shown at the daemon's terminal and must be released with an explicit `y`:

```text
────────────────────────────────────────────────────────────────────────
⚠ mcp-shell — output release requested

    $ echo secret
exit 0

  stdout:
    │ secret

  stderr:
    │ (empty)

y releases the output; n optionally followed by a reason withholds it.

Release this output to the client? [y/N]
```

- Anything else refuses the command altogether, optionally with a reason
  (`n wrong directory`).

So the choice is entirely out-of-band: the MCP client asks for a command, and
the human at the terminal decides whether to approve it with or without an
output review. There is no client-side flag or configuration for it. If the
release prompt gets anything other than `y` — `n`, Enter, EOF, a missing
terminal — a tool error is raised and no output is transmitted. A refusal
there can carry an optional reason too (`n contains credentials`), echoed at
the terminal and returned in the tool error. Control characters in the output
are shown as literal escapes, so output cannot repaint the prompt.

## What "validation" means (and what it doesn't)

mcp-shell does not decide whether a command is *acceptable*. There is no
command allowlist, no deny list, no in-client permission rules, and no
automated acceptability check. The prompt shows the exact argv — shell-quoted, wrapped
but never truncated, control characters shown as escapes — and the only
trigger is your keystroke: `y`, `v`, or a refusal. `v` also lets you inspect
the exact output before it goes back to the agent.

The hard case is the one the tool cannot answer for you: the agent proposes a
clever command slightly beyond what you usually know how to do, to unblock a
problem. Approving it is a human judgment and remains a human
responsibility, exactly as it would be if you copy/pasted that command into a
shell yourself. mcp-shell removes the copy/paste friction, not the judgment.
It does make the decision explicit and auditable: the full command is on
screen before anything runs, nothing runs without an explicit `y` or `v`, and
`v` shows the exact result before it is released to the agent. The easy case —
a command that grossly doesn't do what you wanted, often from a badly
formulated prompt — is just a cheap refusal: `n` gives the agent an error and
you iterate.

What the terminal gate does protect against is a client that hides, fakes,
forges, or auto-answers the confirmation (see Security model below). It does
not tell you whether a command is wise. This is experimental software for a
workflow you would otherwise do by hand; running host commands with your real
credentials is inherently risky.

## Installation

The project is a single-module package (`pyproject.toml`, setuptools). An
editable install supplies the `mcp-shell` console script; dependencies come
from `mcp>=2.3,<3`. Python 3.10+ is required.

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt   # -e .
```

Dev tooling and CI use `.venv/bin/pip install -e '.[dev]'` (ruff and mypy).

On Debian, build and install the native `3.0` package with:

```sh
dpkg-buildpackage -us -uc
sudo apt install ../mcp-shell_*.deb
```

The package uses `dh-virtualenv` to bundle `mcp` and its Python dependencies
in `/usr/lib/mcp-shell`, so the build fetches them from PyPI and the
installed package only depends on the system Python and base runtime
libraries.

## Quick start

```sh
.venv/bin/python test_mcp_shell.py   # 25 checks, ~20s, all must pass
```

## Daemon usage (the sandbox-evasion setup)

Start the daemon **outside the sandbox**, in your own terminal:

```sh
cd /path/to/mcp-shell
MCP_SHELL_DEBUG=1 .venv/bin/mcp-shell
```

`python -m mcp_shell` and `.venv/bin/python mcp_shell.py` work too. (The
`daemon` argument is optional — the daemon is the only mode.) Press Ctrl+C to
stop it; a pending prompt or running command does not block shutdown (running
commands are killed).

It prints its endpoint and setup once:

```text
mcp-shell daemon listening on http://127.0.0.1:7801/mcp
  confirmation: every command prompts at this terminal
  debug off (MCP_SHELL_DEBUG=1 to enable)
  MCP_SHELL_PORT for the port.
```

HTTP logging (access lines, session chatter) stays quiet by default so the
approval prompts are readable; `MCP_SHELL_DEBUG=1` enables both the debug
lines and the HTTP logs. A prompt looks like this on your terminal:

```text
────────────────────────────────────────────────────────────────────────
⚠ mcp-shell — command approval requested

    $ git status
v approves and reviews the output before it is sent to the client.
n optionally followed by a reason refuses the command.

Approve? [y/N/v]
```

with the command bolded, long commands wrapped (never truncated), and an
immediate `✓ approved — running`, `✓ approved — output review pending`, or
`✗ refused` verdict (with the reason, if you gave one) after your keystroke,
plus a dim `↳ finished: exit 0` line when the command completes. Control characters in the command are shown as
literal escapes, and keystrokes typed before a prompt opens are discarded —
nothing client-controlled can repaint or auto-answer the prompt. Answering `v`
adds an output prompt asking `Release this output to the client? [y/N]`.
Colors are used when the terminal supports them and disabled with `NO_COLOR`
or `TERM=dumb`.

Register it in OpenCode as a **remote** server. With the CLI:

```sh
opencode mcp add mcp-shell --url http://127.0.0.1:7801/mcp
```

Or by hand in `opencode.jsonc` (global: `~/.config/opencode/opencode.jsonc`);
**disabled by default** so OpenCode only connects when you explicitly opt in
(flip to `false`, remove the field, or toggle interactively with `/mcps`):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "mcp-shell": {
        "type": "remote",
        "url": "http://127.0.0.1:7801/mcp",
        "oauth": false,
        "disabled": true
      }
    }
  }
}
```

Check with `opencode mcp list` (should show `connected` once enabled). Every
`run_command` call prompts `Approve?` with the exact command at the daemon
terminal. Answer `y` to proceed, `v` to review the output before it is
released, or `n <reason>` to refuse with an optional reason for the model.

## Tool: `run_command`

| Parameter | Type | Description |
|-----------|------|-------------|
| `argv` | `list[str]` | Command as an argv array, e.g. `["git", "status"]`. No shell involved. |
| `cwd` | `str?` | Optional working directory (absolute path). Defaults to the server's cwd. |

Returns `command` (shell-quoted, control-character-escaped display),
`exit_code`, `stdout`, `stderr`, `timed_out`, `truncated`. Whether output is
reviewed first is decided at the terminal, not by a tool argument; a refusal
or missing terminal at that gate raises a tool error instead, and no output
is transmitted. Command and output refusals include the optional terminal
reason in the tool error.

## Security model

- **Terminal confirmation, fail-closed.** The command runs only on an
  explicit `y` (normal) or `v` (with output review) at the server's terminal.
  Every other outcome — decline, EOF, missing `/dev/tty`, client disconnect —
  refuses.
- **Out-of-band by construction.** Prompt and answer live on the terminal,
  not in MCP. A compromised client sees the call but cannot approve it,
  hide the prompt, or answer it.
- **Prompt fidelity.** Control characters in `argv` and in validated output
  are rendered as literal escapes, and the terminal's pending input is flushed
  before each prompt is shown. A client cannot erase, overwrite, or fake
  prompt lines, and type-ahead cannot answer a prompt you have not read.
- **Terminal-chosen output validation.** Answering `v` at the approval prompt
  shows the exact capped output at the terminal and requires a second explicit
  `y` before anything is returned to the client; anything else raises a tool
  error. The client cannot choose or skip this decision.
- **No client authentication.** Reaching the loopback endpoint grants
  nothing: the terminal prompt is the only gate.
- **No shell by construction.** Commands are argv arrays; no string
  interpolation, so `;`, `&&`, backticks, and `$()` are literal text.
  Test: `["echo", "a;rm -rf /"]` prints `a;rm -rf /`.
- **No executable deny list.** Every command is judged solely at the
  terminal, so the prompt is the full picture of what will run.
- **Human judgment, not automated acceptability.** No allow/deny list and no
  in-client rule decides what is acceptable to run; the prompt shows the full
  argv and the human answers. See "What 'validation' means" above.
- **Timeout with process-group kill.** Over-timeout commands are SIGKILLed
  as a group (`start_new_session=True`), so children cannot outlive the
  call. `exit_code` is `-9`, `timed_out` is `true`.
- **Output cap.** Each of stdout and stderr is capped (default 1 MiB per
  stream) with head+tail truncation, so long runs don't blow up model
  context.
- **Your environment by default.** Commands inherit the server's full
  environment — your user account's exports, since you start the server from
  your shell. Server-internal `MCP_SHELL_*` configuration is always stripped
  so it never leaks into commands. Set
  `MCP_SHELL_ENV=NAME,NAME,...` to restrict commands to an allowlist
  instead.
- **Escape hatch, not a sandbox replacement.** Only calls through this tool
  leave the agent's confinement; everything else keeps the harness's normal
  mode inside it. The daemon runs with the user's real permissions,
  environment, and credentials.
- **Loopback + rebinding protection.** The daemon binds to `127.0.0.1`
  only and validates Host/Origin against DNS-rebinding attacks.
- **Debug logging.** `MCP_SHELL_DEBUG=1` prints each decision (calls
  received, approvals, executions) and
  enables HTTP access logs; by default both stay quiet so prompts are
  readable — enough to diagnose any "nothing happened".

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `MCP_SHELL_PORT` | `7801` | Daemon HTTP port. |
| `MCP_SHELL_TIMEOUT` | `120` | Seconds before a command is killed (group SIGKILL). |
| `MCP_SHELL_OUTPUT_CAP` | `1048576` | Max bytes per stream (stdout / stderr separately) before truncation. |
| `MCP_SHELL_ENV` | unset (full inheritance) | Comma-separated env var names: restrict commands to this allowlist. Unset = inherit your full environment (with `MCP_SHELL_*` stripped). |
| `MCP_SHELL_SERIALIZE` | `0` | `1` serializes calls: the next command's terminal prompt waits until the current command (and output review, if any) finishes. |
| `MCP_SHELL_DEBUG` | `0` | `1` enables per-decision debug lines **and** HTTP logs; default keeps the terminal quiet for prompts. |

## Tests

`test_mcp_shell.py` (25 checks, ~20s) drives the daemon over real
streamable-HTTP MCP connections; daemon checks run it on a real PTY (via
`login_tty`, so the daemon genuinely owns a controlling terminal), except the
`daemon/no-tty` fail-closed check:

- usage error for an unknown run mode
- daemon: approval without any session prompt, command refusal with optional
  reason, prompt fidelity against control characters, flushed type-ahead,
  approval choices (`y` vs `v`), output validation (release, refusal with
  optional reason, output fidelity, capped output), credential-less HTTP
  reachability, Ctrl+C shutdown with a live call (pending prompt or running
  command), no-tty fail-closed, no-shell literal metacharacters, missing
  executable, bad cwd, cwd,
  environment inheritance + `MCP_SHELL_*` stripping, `MCP_SHELL_ENV`
  restriction, serialized execution, timeout kill

```sh
.venv/bin/python test_mcp_shell.py
```

GitHub Actions (`.github/workflows/ci.yml`) runs that suite plus `ruff check .`
and `mypy` from the `dev` extra on pushes to `main` and pull requests. CI
runners have no controlling terminal, which the `daemon/no-tty` check requires.

## Notes

- Official Python SDK (`mcp` 2.x): the high-level server class is
  `MCPServer`. This server uses no elicitation — the terminal is the only
  confirmation channel.
- POSIX only: `/dev/tty`, `os.login_tty`, `TIOCGWINSZ`, and process-group
  signals are Unix APIs; there is no Windows or macOS support and the test
  suite runs on Linux.
- For manual debugging of any MCP server, use the official
  **MCP Inspector**: `npx @modelcontextprotocol/inspector`.
- OpenCode's normalized tool name is `mcp-shell_run_command` for permission
  rules; `codemode: false` on the server entry exposes the tool directly.
- Running host commands is inherently risky; this server exists to make
  that *auditable and gated*, not safe. Read every prompt carefully —
  especially what a compromised client could do with your `y`.
