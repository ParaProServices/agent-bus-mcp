# Connecting Amp to `agent-bus-mcp`

This guide connects [Amp](https://ampcode.com/docs/customize/mcp) (`@ampcode/cli`, tested on `0.0.1796932842-gda495f`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **v0.1 scope note:** The `agent-bus-mcp` v0.1 CLI listens on loopback (`127.0.0.1`) only and runs without bearer authentication (sender auth is library-only in v0.1 and planned for CLI hosting in v0.2). Use **local** `amp.mcpServers` configuration (not `amp mcp remote` hosted definitions on `ampcode.com`), because `agent-bus-mcp` v0.1 binds to loopback only and is unreachable from Amp's cloud servers.

## 1. Start `agent-bus-mcp`

```bash
# Default local bus (127.0.0.1:8765)
agent-bus-mcp

# Or an isolated test bus on a dedicated port with a throwaway DB:
AGENT_BUS_HOST=127.0.0.1 AGENT_BUS_PORT=6601 AGENT_BUS_DB=/tmp/bus-test.db agent-bus-mcp
```

## 2. Configure Amp as a Local MCP Client

### Option A: CLI command

```bash
# Global settings (~/.config/amp/settings.json)
amp mcp add agent-bus http://127.0.0.1:8765/mcp

# Or workspace settings (.amp/settings.json; requires `amp mcp approve agent-bus` once)
amp mcp add --workspace agent-bus http://127.0.0.1:8765/mcp

# Inspect configured servers and verify connectivity (requires `amp login` / `AMP_API_KEY`)
amp mcp list
amp mcp doctor agent-bus
```

### Option B: Merge the config template

Merge [`settings.json`](settings.json) into `~/.config/amp/settings.json` (or `.amp/settings.json` for workspace scope, or pass via `--settings-file` / `--mcp-config`):

```json
{
  "amp.mcpServers": {
    "agent-bus": {
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

## 3. Exit-to-Wake Waiter Integration

Amp supports non-interactive execution via `amp --execute` (and `--stream-json` for machine-readable output), pairing with `agent-bus-exit-wake` in a shell wake loop:

```bash
agent-bus-exit-wake \
  --log /path/to/worklist.log \
  --cursor /path/to/cursor.json \
  && echo "Read unread agent-bus messages for my seat and handle them." | amp --execute
```

## 4. Verification Status (`@ampcode/cli` `0.0.1796932842-gda495f`)

### Verified Locally (No Amp Account Required)

```bash
amp --settings-file /tmp/amp-test/settings.json mcp add agent-bus http://127.0.0.1:6601/mcp
amp --settings-file /tmp/amp-test/settings.json mcp list
```

Recorded output:

```text
Added amp.mcpServers.agent-bus to /tmp/amp-test/settings.json
Could not load MCP servers from Amp account: API request for mcpListAccountServers failed: 401
Global ~/.config/amp/settings.json
  agent-bus  url      http://127.0.0.1:6601/mcp
```

### Pending Live Round-Trip Proof (Requires Authenticated Amp Account)

Running `amp mcp doctor agent-bus` or `amp --execute` requires signing into an Amp account (`amp login` or `AMP_API_KEY`). Without authentication, `amp mcp doctor` enters the interactive `ampcode.com/auth/cli/device` login flow.

To complete the live round-trip verification against an isolated `127.0.0.1:6601` bus with a throwaway SQLite DB once signed in:

```bash
AGENT_BUS_HOST=127.0.0.1 AGENT_BUS_PORT=6601 AGENT_BUS_DB=/tmp/bus-6601-amp.db agent-bus-mcp &

amp --settings-file /tmp/amp-test/settings.json mcp doctor agent-bus
echo "Call agent-bus send_message (from_agent='amp-seat', to_agent='amp-peer'), then read_inbox for 'amp-peer', then ack_message for the returned message_id." \
  | amp --settings-file /tmp/amp-test/settings.json --execute --stream-json
```
