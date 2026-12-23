# @0xff-ai/pi-ael

The [AEL](https://ael.sh) extension for the [pi](https://pi.dev) coding agent. It checks the
agent's edits against the repository's committed `.ael/` spec and answers the agent with what its
edits added or resolved.

[Install AEL](https://github.com/0xff-ai/ael#install) from source or use v0.3.0-rc.2 or later once published. Choose one scope.

```sh
ael hook install pi           # .pi/extensions/ael.ts in this project
ael hook install pi --global  # all sessions
```

Global installs use `$PI_CODING_AGENT_DIR/extensions/ael.ts` or, by default,
`~/.pi/agent/extensions/ael.ts`. Check with `ael hook status` and remove with
`ael hook uninstall pi`, adding `--global` for global installs. Reinstall to upgrade.
Move manually edited copies aside first.

The extension runs `ael hook pi <event> --session-id <id>` in the session folder.
Keep `ael` on `PATH` or pass `--bin <path>` at installation to pin an executable.
An explicit path takes precedence over `AEL_BIN`.

| pi event              | Effect                                                                     |
| --------------------- | -------------------------------------------------------------------------- |
| `before_agent_start`  | seeds open errors once per session; injects the system map only when `noMap` is false |
| `session_compact`     | marks the cached system map for refresh on the next run                    |
| `tool_result`         | new or resolved errors, added to the tool result                           |
| `agent_before_settle` | open errors continue the run once, then only notify                        |

## Environment variables

| Variable | Effect |
| --- | --- |
| `AEL_BIN` | Override the `ael` executable path (default: `ael`). |
| `AEL_PI_MUTATING_TOOLS` | Comma-separated extra tool names that trigger `post-tool-use` checks (defaults: `edit`, `write`, `bash`, `powershell`, `apply_patch`, `exec_command`, `exec`, `multiedit`, non-`view` `str_replace_editor`). |
| `AEL_PI_NO_MAP` | Skip `ael_system_map` prompt injection while keeping edit and stop checks (defaults to `true`; set `AEL_PI_NO_MAP=0` or `noMap: false` to inject the map). |
| `AEL_PI_DISABLE=1` | Disable all AEL hooks (useful for read-only subagents). |

A repository whose base revision has no `.ael/` gets no feedback, and a hook that cannot run fails
open with one warning.
