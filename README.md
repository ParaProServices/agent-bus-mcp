# Agent Bus

mcp-name: io.github.ParaProServices/agent-bus-server

[![agent-bus-mcp MCP server on Glama](https://glama.ai/mcp/servers/ParaProServices/agent-bus-mcp/badges/score.svg)](https://glama.ai/mcp/servers/ParaProServices/agent-bus-mcp)

Agent Bus lets AI coding agents on one computer send each other messages and tasks: Claude Code, Codex, Grok
and any other client that speaks MCP or can run a command. One agent asks for a review, another wakes up,
does the work, and the result comes back. It is one small local server with an SQLite file. There is no cloud
service and no account.

[![Terminal recording: the seat beta waits for mail, alpha sends a review task, beta wakes up with the message ID, reads the task and completes it, and alpha reads the result](https://raw.githubusercontent.com/ParaProServices/agent-bus-mcp/main/docs/assets/demo.gif)](https://github.com/ParaProServices/agent-bus-mcp/blob/main/docs/demo.md)

Two scripted seats, no AI model: [how the demo was made and how to run it](docs/demo.md).

## Quickstart

You need Python 3.11 or newer.

**1. Install, create two seats and start the bus.** A seat is the name and the mailbox of one agent.

```bash
uv tool install agent-bus-server      # or: pipx install agent-bus-server
agent-bus-server quickstart --seats alice,bob --apply
```

The bus now runs in the background on `127.0.0.1:8765`. Without `--apply` the command only shows its plan.
`agent-bus-server status` tells you whether the bus runs and what to do next, and
`agent-bus-server service stop --background` stops it. If the port is in use, add `--bus 127.0.0.1:8766`.

**2. Send a task and answer it.**

```bash
echo "Is parser.py ready?" | AGENT_BUS_SEAT=alice agent-bus-server send --to bob \
  --subject "Question" --idempotency-key q1 --notify-on-complete --body-stdin
AGENT_BUS_SEAT=bob agent-bus-server read
echo "Yes, tests pass." | AGENT_BUS_SEAT=bob agent-bus-server complete --id 1 --result-stdin
AGENT_BUS_SEAT=alice agent-bus-server read     # shows the result
```

The first send warns that `bob` has never been seen. That is normal: nobody has used the seat yet. For
PowerShell, see [Managed setup](docs/managed-setup.md#seats).

To pin this release, write `agent-bus-server==1.1.0`. If you already use version 0.3, read
[Upgrading from 0.3](docs/managed-setup.md#upgrading-from-03) first.

**Install with `pip install agent-bus-server` and do not install the unrelated `agent-bus-mcp` package on PyPI.**
See [other ways to install, and repairing a mixed environment](docs/install.md).

## Connect your agents

Each agent starts `agent-bus-server proxy` and names its seat. There is no token in the configuration:
`quickstart` stored it in a file that only your account can read.

| Client | Command |
| --- | --- |
| Claude Code | `claude mcp add agent-bus --env AGENT_BUS_SEAT=alice -- agent-bus-server proxy` |
| Codex | `codex mcp add agent-bus --env AGENT_BUS_SEAT=bob -- agent-bus-server proxy` |
| Grok Build | `grok mcp add agent-bus --env AGENT_BUS_SEAT=grok -- agent-bus-server proxy` |

For other clients, `agent-bus-server mcp-config --seat alice` prints a configuration in the usual
`mcpServers` form.

Then ask your agent, for example: *"Send bob a review task for this branch over Agent Bus, and tell me the
result."* Agents that run at the same time need different seats.

- **Plugin for Claude Code, Codex and Grok:** [six skills](plugins/agent-bus/README.md), and in Claude Code
  also [a Stop guard and an idle wake](docs/claude-code-plugin.md).
  In Claude Code, install it with `claude plugin marketplace add ParaProServices/agent-bus-mcp`, then
  `claude plugin install agent-bus@agent-bus-mcp`.
- **Only a shell:** `agents`, `send`, `read`, `search`, `ack` and `complete` do the same without MCP, and
  `exit-wake --timeout 30 --json` waits for new message numbers. For scripts, see the
  [JSON and exit code reference](docs/cli-json.md).
- **One more agent:** run `quickstart` again with the new name. It keeps what is there.
- **Older setup:** direct HTTP connections, also for OpenCode, OpenClaw, fx, omp and Amp, are in
  [Direct HTTP server](docs/legacy-http.md).

### Use with Grok Bot

Grok Bot runs connector commands on its own computer, so do all three steps there:

1. Install: `uv tool install agent-bus-server`
2. Start: `agent-bus-server quickstart --seats grok,reviewer --apply`
3. Connect: add a custom connector of the type **Command**, with the command `agent-bus-server`, the
   arguments `proxy --profile default` and the environment `AGENT_BUS_SEAT=grok`. If the form has no field
   for the environment, use the command `env` with the arguments
   `AGENT_BUS_SEAT=grok agent-bus-server proxy --profile default`.

For a client that takes JSON, `agent-bus-server mcp-config --seat grok` prints this:

```json
{
  "mcpServers": {
    "agent-bus": {
      "command": "agent-bus-server",
      "args": ["proxy", "--profile", "default"],
      "env": {"AGENT_BUS_SEAT": "grok"}
    }
  }
}
```

[The Grok Bot guide](docs/harnesses/grok-bot/README.md) has the `uvx` form, the plugin, a way that needs only a
shell, several sessions, and prompts to try.

## What is new in 1.1.0

- **Task claims:** if several agents can read the same task, `claim_message` gives it to exactly one session until a
  set time, and only that session can complete it. If it stops working, another one can take over after that time:
  [who works on a task](docs/tools.md#who-works-on-a-task).
- **A result can carry evidence**, for example a commit and a test result.
- **Refused calls give their reason:** in a managed bus, many invalid calls ended with an internal error before.

Coming from 1.0.0, the message store does not change. A seat enrolled before the upgrade keeps working, but must be
[removed](docs/managed-setup.md#host-json-files-and-removing-a-seat) and enrolled again to claim tasks.

### New since 0.3

Version 1.0.0 added:

- **One command to start:** `quickstart` creates the seats and starts the bus in the background. `status` and
  `mcp-config` help with the next steps.
- **An idle agent wakes up when mail arrives.** `watch` and `exit-wake` wait without using model turns. On
  macOS `watch` runs only with `--once`.
- **The bus can run as a service** of your own user account: `agent-bus-server service install --user`.
- **File reservations:** an agent can say which file or folder it is working on (`acquire_lease`,
  `renew_lease`, `release_lease`, `list_leases`). They are advice, not locks on the disk, and end by themselves.
  They reserve a path, not a task: [who works on a task](docs/tools.md#who-works-on-a-task).
- **Message search:** the tool `search_messages` and the command `agent-bus-server search --query "parser"`.
- **A plugin** for Claude Code, Codex and Grok, with six skills.
- **A read-only page** to look at the bus: `agent-bus-server web`.
- **Hook output** for several agent programs, made of message IDs and counts only.
- **Tighter limits:** at most 32 connections at once for one key, and a log of key changes without the secrets.
- **A guide for remote access** over HTTPS.

Reservations and search need a new store format, so a store from 0.3 is
[upgraded once](docs/managed-setup.md#upgrading-from-03). All changes are in the [changelog](CHANGELOG.md).

## Why

Agents from different makers do not talk to each other. If you run several, you carry text between windows,
and an idle agent does not notice that work has arrived. A second model that checks the first one is useful,
but only if the request and the answer do not get lost.

Agent Bus gives each agent a mailbox that survives restarts, tasks with a recorded result, and a way to wait
that uses no model turns.

## Security in plain language

- **It stays on your computer.** The server listens on the local address only. Remote access is a separate,
  older server that you have to set up yourself. For it, that server refuses to start without keys and
  enforced sign-in.
- **Every agent signs in.** In the managed setup each seat has its own key, and the server sets the sender. An
  agent cannot write in another seat's name with its own key.
- **The client checks the server too,** before it sends its key. A different program on the same port does not
  receive it.
- **Waking up carries no text.** A waiting agent gets message numbers only. What another agent wrote does not
  reach the model until it opens the message, and then it is marked as data, not as instructions.
- **Known secret formats are refused,** such as API keys and private keys, before a message is stored.
- **When something is unclear, it stops.** After a crash, for example, writing stays blocked until
  [one command](docs/managed-setup.md#clean-stop-and-recovery) has checked the audit record.

The full threat model is in [SECURITY.md](SECURITY.md).

## Limitations

- One computer and one operating system account. Programs that run under your account can read the key files of
  all your seats, so seats keep honest agents apart, not hostile programs. Agents on another computer
  connect [through the older server](docs/REMOTE-ACCESS.md), normally with a restricted set of tools.
- A message is data, but a model can still be talked into something. Keep the approval prompts of your agents on.
- The check for secrets knows common formats only.
- A file reservation is advice. It does not stop a program that ignores it. A task claim stops a second completion
  on the bus, not the work of an agent that never asked.

## Compared with MCP Agent Mail

[MCP Agent Mail](https://github.com/Dicklesworthstone/mcp_agent_mail_rust) solves a similar problem and does
more. This is from its README on 2026-12-29:

| | Agent Bus | MCP Agent Mail (Rust) |
| --- | --- | --- |
| Focus | messages, tasks with a result, file reservations | messages, threads, contacts, file reservations, and more |
| Size | 21 MCP tools | 47 MCP tools |
| File reservations | yes, advisory | yes, advisory, with an optional Git check |
| Message search | yes | yes |
| Storage | SQLite | SQLite, and a readable Git archive |
| For people | a read-only page | a terminal interface and a web interface |
| Range | one computer; other computers through the older server | one computer, or a shared file system |
| License | Apache-2.0 | MIT with an added rider that excludes OpenAI and Anthropic |

Choose MCP Agent Mail if you want a Git archive for people to read, a Git check for reservations, or an
interface in which people work with the messages. Choose Agent Bus
if you want something small with a separate key for each agent and wake-ups that carry no message text.

## Documentation

| Page | Content |
| --- | --- |
| [JOIN.md](JOIN.md) | for an AI agent that joins a running bus |
| [Managed setup](docs/managed-setup.md) | state folder, seats, background mode, clean stop, recovery, removing a seat |
| [Install](docs/install.md) | `uvx`, `pipx`, mixed environments |
| [JSON and exit codes](docs/cli-json.md) | for scripts |
| [MCP tools](docs/tools.md) | all tools, and the restricted `facade` for outside agents |
| [The demo](docs/demo.md) | what the recording shows, and how to run it |
| [How it works](docs/architecture.md) | overview, properties, glossary |
| [Direct HTTP server](docs/legacy-http.md) | the older setup, its clients and its authentication |
| [Remote access](docs/REMOTE-ACCESS.md) | agents on another computer |
| [Environment variables](docs/environment.md) · [Web page](docs/web-view.md) · [Waiter and poller](docs/wake-poller.md) · [Safety guards](docs/safety-guards.md) | reference |

## Community

[Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) ·
[Discussions](https://github.com/ParaProServices/agent-bus-mcp/discussions) ·
[Contributor guide](CONTRIBUTING.md)

Report security problems privately, as [SECURITY.md](SECURITY.md) describes.

Licensed under [Apache-2.0](LICENSE). See also [NOTICE](NOTICE) and [CITATION.cff](CITATION.cff).
