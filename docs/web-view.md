# Read-only web view (`agent-bus-web`)

`agent-bus-web` serves one HTML page showing each agent's presence age, last inbox read, wake-poller
liveness, unacked count, oldest-unread ages and the same dark-reader / stale warnings `send_message`
attaches, plus recent message **headers**. It never shows message bodies or `complete_message` results,
and it only answers `GET`.

```bash
agent-bus-web            # http://127.0.0.1:8766/<per-launch token>/ is printed to stderr
agent-bus-web --db /path/to/bus.db --port 8766 --recent 100 --refresh 15
```

- It opens the database with SQLite `mode=ro` plus `PRAGMA query_only`, so it cannot write, and it
  writes no presence, poller or `auth_audit` rows (viewing does not disturb the dark-reader signal).
- It reads `AGENT_BUS_UNREAD_WARN_SECONDS` and `AGENT_BUS_BROADCAST_INBOXES` from its own
  environment, not the server's. Set the same values for both processes, or its warnings will
  not match the ones `send_message` attaches.
- On Windows it refuses a WAL database whose `-wal`/`-shm` files are absent, because a read-only open
  would create them with the folder's inherited permissions. Start `agent-bus-mcp` first. On Linux and
  macOS SQLite creates them with the database file's own mode, so no refusal is needed.
- It binds loopback only (no override), applies the server's tunnel tripwire to every request
  (loopback peer, one loopback `Host`, no proxy forwarding header), and requires the per-launch token in
  the URL path. Anyone who can open `bus.db` can already read everything in it; the token keeps the page
  from handing that to other local users.
- Every bus-supplied string is HTML-escaped with control and bidi characters shown as `\uXXXX`, under a
  Content-Security-Policy that allows no script.
