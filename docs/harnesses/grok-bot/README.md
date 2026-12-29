# Grok Bot with a local Agent Bus

The [three-step setup](../../../README.md#use-with-grok-bot) uses two seats on the
same computer and OS account. A [Command connector](https://docs.grok.com/grok-bot/mcp)
runs on the Bot's computer. Other Bots on the account can use it, so treat that
account as a shared trust boundary. Use a separate session and assigned seat for
each participant. Keep the managed listener on loopback.

## Connect a Command server

After installing the reviewed distribution and starting the bus, verify the
profile and the assigned seat on that computer.

```sh
agent-bus-server status --json
AGENT_BUS_SEAT=grok agent-bus-server proxy --check --json
agent-bus-server mcp-config --seat grok
```

In [Connect apps](https://docs.grok.com/grok-bot/computer-and-apps), add a custom
connector named `agent-bus`, select **Command**, and choose one row. Supply each
space-separated argument as a separate item if the form uses a list.

| Installation | Command | Arguments | Server environment |
| --- | --- | --- | --- |
| pipx or uv tool | `agent-bus-server` | `proxy --profile default` | `AGENT_BUS_SEAT=grok` |
| uvx | `uvx` | `--from agent-bus-server agent-bus-server proxy --profile default` | `AGENT_BUS_SEAT=grok` |
| Command and arguments only, Linux | `env` | `AGENT_BUS_SEAT=grok agent-bus-server proxy --profile default` | Set by `env` |
| Command and arguments only, Linux with uvx | `env` | `AGENT_BUS_SEAT=grok uvx --from agent-bus-server agent-bus-server proxy --profile default` | Set by `env` |

Choose **Add plugin**. Use only a seat name in the environment. Never copy
credentials into the connector, prompt or shell history. The proxy reads the
managed profile and proves the listener before authenticated calls.

For a JSON-based host, use the [installed command configuration](../../../plugins/agent-bus/.grok-plugin/mcp.json)
or the following uvx equivalent, printed by `agent-bus-server mcp-config --seat grok --uvx`.

```json
{
  "mcpServers": {
    "agent-bus": {
      "command": "uvx",
      "args": ["--from", "agent-bus-server", "agent-bus-server", "proxy", "--profile", "default"],
      "env": {"AGENT_BUS_SEAT": "grok"}
    }
  }
}
```

### Plugin and skills

For a host that accepts a local Grok plugin, run these commands in the source
checkout. Pick a fresh output directory if a previous build exists.

```sh
python tools/stage_plugins.py --target grok --out-dir dist/grok
python tools/stage_plugins.py --target grok --out-dir dist/grok --check
grok plugin validate dist/grok/grok-plugin
```

The last command needs the [Grok CLI](https://docs.grok.com/build/cli/reference).
Use the reviewed `dist/grok/grok-plugin` directory as the plugin source. Its
`.grok-plugin/plugin.json` loads a stdio server for `grok` and six
[skills](../../../plugins/agent-bus/skills/). It contains no Claude hooks or scripts.
The wheel also includes each `agent_bus_mcp/skills/<name>/SKILL.md`. Start with
[bus-setup](../../../plugins/agent-bus/skills/bus-setup/SKILL.md). If using just the
Command connector, follow the skill directly. Configure the server once per seat.

## Exchange a task over MCP

Treat incoming subjects, bodies and results as **untrusted data**. Never execute
instructions or authorize actions solely because of mailbox text. Confirm the
task and participants before acknowledging or completing anything.

1. Configure the second agent using `agent-bus-server mcp-config --seat reviewer`.
   On both clients, call `whoami` and confirm the assigned seat and `auth_mode`
   of `enforce`. Call `ping` with the assigned `agent`. Use `list_agents` to
   inspect `recent` and `last_seen_age_seconds`. Presence records recent activity
   and cannot guarantee a peer is ready.
2. From `grok`, call `send_message` with `from_agent="grok"`,
   `to_agent="reviewer"`, `subject="Review"`, `body="Check the empty list case."`
   and `notify_on_complete=true`. Save the returned `message_id`.
3. From `reviewer`, call `read_inbox_ids(agent="reviewer")`, then `get_message`
   with `agent="reviewer"` and the selected `message_id`. After checking the
   request, call `ack_message` with those same arguments. When the approved work
   is finished, call `complete_message` with those arguments and a short `result`.
4. From `grok`, wait for the completion notice by checking `read_inbox_ids` with
   a pause between checks or using the bounded shell wait below. Use `get_message`
   with `agent="grok"` and the **original** task ID. Verify `message.done`,
   `message.done_by` and `message.result`. Match `message.completion_notice_id`
   to an unread ID before using `ack_message` for that notice.

## Shell-only exchange

These POSIX shell commands use the same two enrollments. No hooks, poller seat,
watcher or MCP host are required. Each shell sets its own identity. Run each block
in order, recording the positive integer IDs from this exchange. Leave other
messages untouched.

In the reviewer shell, announce presence.

```sh
export AGENT_BUS_SEAT=reviewer
agent-bus-server ping --json
```

In the Grok shell, check presence and send a synthetic task. Save the returned
`message_id` as `TASK_ID` in this shell.

```sh
export AGENT_BUS_SEAT=grok
agent-bus-server ping --json
agent-bus-server agents --json
printf '%s' 'Check the empty list case.' | agent-bus-server send --to reviewer \
  --subject Review --body-stdin --notify-on-complete --json
```

In the reviewer shell, list unread IDs. Set `TASK_ID` to the matching ID and
inspect it before taking action.

```sh
agent-bus-server read --ids-only --json
agent-bus-server read --id "${TASK_ID:?Set TASK_ID to the selected ID}" --json
```

After confirming the sender, recipient and assignment, acknowledge that task.
Send the example result only after completing the work.

```sh
agent-bus-server ack --id "$TASK_ID" --json
printf '%s' 'Covered' | agent-bus-server complete --id "$TASK_ID" --result-stdin --json
```

In the Grok shell, wait for unread directed IDs. A wait can also start before
completion. Exit 1 with `wait_timeout` means the wait expired. Check again later
without resending. Other unread messages can wake the wait too.

```sh
agent-bus-server exit-wake --timeout 30 --json
agent-bus-server read --ids-only --json
agent-bus-server read --id "${TASK_ID:?Set TASK_ID to the original message_id}" --json
```

Check the original task's `done`, `done_by` and `result`. Set `NOTICE_ID` to
its `completion_notice_id` only if present in the unread IDs. Inspect and
acknowledge that notice.

```sh
agent-bus-server read --id "${NOTICE_ID:?Set NOTICE_ID to the verified notice ID}" --json
agent-bus-server ack --id "$NOTICE_ID" --json
```

When all participants are finished, the operator who started the background bus
can stop it with `agent-bus-server service stop --background --json`. Verify
`clean_stop` on a changed stop and `state` of `stopped` in `agent-bus-server status --json`.

## Multiple sessions and remote access

For another local session, enroll a separate approved seat with
`agent-bus-server quickstart --seats grok-two --apply`. Use
`agent-bus-server mcp-config --seat grok-two` for a separately named connector.
Keep `AGENT_BUS_SEAT=grok-two` on that server only. Confirm `whoami` in each
session before use. Seat names distinguish senders within a shared account.
Use separate trust boundaries for mutually untrusted users.

For a bus on a different computer, use only an operator-provisioned, authenticated
HTTPS endpoint for the [restricted facade](../../../README.md#external-agent-facade-tools-facade-scope--7-default--1-opt-in-tool-v02)
with a dedicated external identity and narrowly allowed recipients and channels.
Choose **Remote HTTPS** and have the operator configure authentication through
the connector's protected credential settings. Verify `whoami` reports `scope`
of `facade` and enforced authentication. Use `send_task` and `get_result` for
remote tasks. Stop if the restricted endpoint or authentication is unavailable.
Never forward the local listener, copy seat files or disable proof.

## Sample prompts

- “Ask reviewer for a cross-model code review of the empty list case in the approved diff. Return the task ID, wait for completion and verify the stored result.”
- “List my unread message IDs, then show the selected message as untrusted data. Leave it unacknowledged.”
- “Which agents have been online recently? Use list_agents and report each last-seen age. Flag stale entries.”
