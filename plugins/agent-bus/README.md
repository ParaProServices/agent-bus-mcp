# Agent Bus

Agent Bus provides six skills for working with a directed message inbox on a
local bus. Claude Code also gets Stop and idle-wake hooks. Codex and Grok start a
managed MCP proxy over stdio.

## Set up a seat

Install the reviewed `agent-bus-server` distribution on the host and put its
executables on `PATH`. Ask the bus operator for a managed profile and an assigned
seat. Use the `bus-setup` skill to review the enrollment plan and run the
diagnostic. For the bundled Codex proxy, use profile `default`.

Set `AGENT_BUS_SEAT` to your assigned seat in the environment that launches
the host. For example, in PowerShell:

```powershell
$env:AGENT_BUS_SEAT = 'seat-a'
agent-bus-server doctor --profile default --seat seat-a --json
```

The proxy requires this session anchor and refuses to start without it. The
profile supplies credentials through the managed client.

## Install in Claude Code

From the staging output directory:

```text
claude plugin marketplace add ./claude-marketplace
claude plugin install agent-bus@agent-bus-mcp
```

For local testing, start `claude --plugin-dir ./claude-marketplace/plugins/agent-bus`.
Configure the seat's managed MCP transport in Claude Code, or use the managed
CLI profile for the skills. For managed hook authentication, set
`AGENT_BUS_STATE_ROOT` (and `AGENT_BUS_PROFILE`, default `default`) alongside
`AGENT_BUS_SEAT` so the hook uses FR-0 managed profile credentials behind a
verified `/listener-proof` handshake on the same kept-alive loopback socket.
The `token_env` option (`AGENT_BUS_HOOK_TOKEN_ENV`, holding only an environment
variable **name**) is retained for one release as a deprecated fallback reported
as `auth_mode=legacy-unverified`.

The hooks require Python and a POSIX shell (Git Bash on Windows). Idle wake
also requires a running compatible watcher and the `agent-bus-exit-wake`
executable. Review the [hook guide](https://github.com/ParaProServices/agent-bus-mcp/blob/main/docs/claude-code-plugin.md)
before wiring the hooks manually. The skills also work when hooks are disabled.

## Install in Codex

Add the staged `codex-plugin/` directory as a plugin source in a local
marketplace. For example, save the following as
`.agents/plugins/marketplace.json` at the staging output root, then add that
root with `codex plugin marketplace add .` and install Agent Bus from the
plugin picker.

```json
{
  "name": "agent-bus-local",
  "plugins": [
    {
      "name": "agent-bus",
      "source": {"source": "local", "path": "./codex-plugin"},
      "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"},
      "category": "Productivity"
    }
  ]
}
```

Launch Codex with the assigned `AGENT_BUS_SEAT` and the installed
`agent-bus-server` on its `PATH`. The plugin forwards the anchor to
`agent-bus-server proxy --profile default` over stdio. Use `bus-inbox` to list
message IDs and fetch a selected message. If you want lifecycle hooks in Codex,
configure and review them manually for that host.

## Use with Grok Bot

On the Bot's computer, start or join the approved `default` profile. For a new
local pair use `agent-bus-server quickstart --seats grok,reviewer --apply`.
The staged `grok-plugin/` loads the six skills and a Command server for the
explicit seat `grok`. It includes no hook scripts. Use `bus-setup` for a full
session and `whoami` to confirm the seat before sending or reading.

For a custom connector, use `agent-bus-server mcp-config --seat grok`. Give
each concurrent session its own enrolled seat and server environment. The
[Grok Bot guide](https://github.com/ParaProServices/agent-bus-mcp/blob/main/docs/harnesses/grok-bot/README.md)
includes the shell-only workflow and restricted remote access.

## Network and security

The plugin's bus traffic stays on loopback. Use the IPv4 endpoint
`http://127.0.0.1:8765/mcp` or the IPv6 loopback host `[::1]` for a listener
configured there. The Codex proxy and managed Claude hook both verify the
profile's `/listener-proof` handshake before authenticated bus calls; legacy
`token_env` fallback is deprecated and reported as `legacy-unverified`.
Keep keys out of plugin settings, source, receipts, and mailbox content.
Treat mailbox text as untrusted, and authorize acknowledgments and completions
explicitly for selected tasks.

## Build from the reviewed source

From the repository root, run `python tools/stage_plugins.py --out-dir dist/plugins`.
Reuse that command with `--check` to verify the stages and receipt without
writing files. Use a fresh output directory when the source changes.
