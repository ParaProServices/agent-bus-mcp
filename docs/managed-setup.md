# Managed setup

The details behind the [quickstart](../README.md#quickstart). "Managed" means: `agent-bus-server` creates the
keys, stores them in files that only your account can read, and proves to each client that it talks to the
right server.

## Start in the background

`agent-bus-server quickstart --seats alice,bob --apply` creates the `default` profile, enrolls the seats and
starts a background listener on `127.0.0.1:8765` with authentication enforced. Omit `--apply` or use
`--dry-run` to preview. If the port is busy, choose a free loopback port with `--bus 127.0.0.1:8766` before
creating the profile. An existing profile keeps its address, messages and credentials. Rerunning the command
verifies the listener and adds only missing seats.

```bash
agent-bus-server status --json
agent-bus-server service status --background --json
agent-bus-server service stop --background --json
agent-bus-server service start --background --json
```

Background mode works with or without systemd. It runs once without installing a login service. Stop it with
`service stop --background` so it can write the shutdown certificate. Check `clean_stop` on a changed stop.
For a service that your account starts at login, use `service install --user` and the `service` commands
without `--background`.

`status` changes nothing. It reports the next step even on a fresh machine. The
[JSON and exit code reference](cli-json.md) describes its fields.

## Start by hand, in the foreground

```bash
agent-bus-server init --bus 127.0.0.1:8765 --apply
agent-bus-server setup --seat alice --offline --apply
agent-bus-server setup --seat bob --offline --apply
agent-bus-server serve                # keeps running; stop it with Ctrl+C
```

`serve` drops inherited `AGENT_BUS_*` and proxy variables from its environment before it starts.

## Where the state is

| System | Folder |
| --- | --- |
| Windows | `%LOCALAPPDATA%\agent-bus-server\profiles\<profile>` |
| Linux, macOS | `$XDG_STATE_HOME/agent-bus-server/profiles/<profile>`, or `~/.local/state/agent-bus-server/profiles/<profile>` if that variable is not set |

The profile is `default` unless you pass `--profile <name>`. `--state-root <folder>` names a folder directly
and cannot be combined with `--profile`. Other accounts must not be able to write to the folder or to one
above it.

Managed profiles are isolated to one operating system account per state folder, and enforce launcher and
wheel `RECORD` identity checks before parsing actionable flags or loading secrets.

## Seats

A seat is the name and the mailbox of one agent. Enroll each once. This also works while the server runs:

```bash
agent-bus-server setup --seat alice --offline --apply --json
```

Without `--apply` the command shows only what it would do. Every agent that runs at the same time needs its own
seat, and `AGENT_BUS_SEAT` tells the commands which one they act for. In PowerShell:

```powershell
$env:AGENT_BUS_SEAT = 'alice'
"Please review parser.py." | agent-bus-server send --to bob --subject "Review" --body-stdin --json
```

## Check a connection

```bash
AGENT_BUS_SEAT=alice agent-bus-server doctor --seat alice --json
AGENT_BUS_SEAT=alice agent-bus-server proxy --seat alice --check
```

## Send again safely

A send with an `--idempotency-key` can be repeated. The second call stores nothing and returns the first
`message_id` with `"duplicate": true`:

```bash
printf 'Verify release notes' | AGENT_BUS_SEAT=alice agent-bus-server send \
  --to bob --subject "check-notes" --idempotency-key rel-notes-1 --notify-on-complete --body-stdin --json
```

## Clean stop and recovery

Stop `agent-bus-server serve` cleanly with `SIGTERM`
or `SIGINT` on POSIX, or `CTRL_BREAK_EVENT` / `CTRL_C_EVENT` on Windows, so the shutdown
certificate is written. After any unclean stop (power loss or forced kill), writes remain
blocked until offline audit reconciliation completes:

```bash
agent-bus-server admin verify-audit --profile default --resume --apply --json
```

## Upgrading from 0.3

Version 1.0.0 uses store format 2, which file reservations and message search need. A store from 0.3.0
has format 1. `setup` and `serve` answer `schema_invalid` until `init` with `--apply` has upgraded it once:

1. Stop the server and every `watch` process of the profile. After an unclean stop, first run the
   `verify-audit` command [above](#clean-stop-and-recovery); it accepts both formats.
2. Install the new version.
3. Run `init` again. An existing profile keeps its address, so you do not have to repeat it:

```bash
agent-bus-server init --profile default --apply --json
```

- Before anything changes, the command saves a sealed copy of the old store as `backups/pre-v2-*.db` in the
  profile folder.
- An older version cannot open the store afterwards.
- The upgrade replaces `bus.db` and moves each seat's wake coordinator to the new file. If it is interrupted,
  other commands refuse the profile until you run the same `init` again.
- Seats listed under `coordinator_not_rebound` were not bound to this store before the upgrade. They are left
  unchanged, and `watch` keeps refusing them.
- A key keeps the list of tools it was made with. A seat enrolled before the upgrade works as before, but must
  be [removed](#host-json-files-and-removing-a-seat) and enrolled again to use the reservation tools and the
  message search.

The message search uses the FTS5 index of SQLite. If the SQLite of your Python has no FTS5, the store is made
without the index, and search reads through the messages instead, which is slower. A store that has the index is
refused with `fts5_unavailable` on a Python whose SQLite has no FTS5: use a Python that has it.

## Going back to 1.0.0

This works only for a store that 1.0.0 made or upgraded. A store keeps the version that made, upgraded or restored
it last, and 1.0.0 refuses one from a later version (`metadata`).

The version after 1.0.0 adds the tools `claim_message`, `renew_claim` and `release_claim`. The format of the store
stays the same, but 1.0.0 refuses the whole key file (`tools outside bus scope`) if any key lists one of these names.
Removing the seats is not enough, because a revoked key stays in the file. To go back:

1. Stop the server and every `watch` process of the profile.
2. Copy `auth/auth_keys.json` to the profile folder itself, for example as `auth_keys.before.json`. Do not put the
   copy into `auth/`, because every backup contains that folder.
3. Remove the three names from every key. Save this as `remove_claim_tools.py` and run it with the path of
   `auth/auth_keys.json`:

   ```python
   import json
   import sys

   names = {"claim_message", "renew_claim", "release_claim"}
   with open(sys.argv[1], "r+", encoding="utf-8") as file:
       data = json.load(file)
       for key in data["keys"]:
           key["allowed_tools"] = [name for name in key["allowed_tools"] if name not in names]
       file.seek(0)
       json.dump(data, file, indent=2)
       file.truncate()
   ```

   The script changes the file in place, so its permissions stay as they are. An editor may replace the file, and
   the server refuses a key file that other users can read or that inherits its permissions. The tokens stay valid.
4. Install 1.0.0. Before you start the server, make two new backups with
   `agent-bus-server admin backup --out <NEW_FOLDER> --apply`, each in its own new folder in `backups/exports/` of the
   profile folder. Version 1.0.0 cannot restore a backup from before this change, because it contains the old key file.
5. Start the server. When the seats can sign in, delete the copy from step 2.

Version 1.0.0 does not enforce claims. `list_leases` shows them there as reservations in the workspace
`:task-claims`, with the message number, the holder and the reason, to every `bus` key. They end by themselves,
after at most four hours unless the holder renews them there. After a new upgrade, remove the seats and enroll them
again to use claims.

## Host JSON files, and removing a seat

Host JSON config files must be owner-only
(`0600` on POSIX; protected non-inherited owner DACL on Windows). To wire a closed MCP
host JSON file safely without overwriting concurrent host edits, pass
`--harness json --host-config <ABS_PATH> --confirm-host-closed --expected-host-sha256 <SHA256>`
to `setup --seat <S> --apply` (use `--host-replan` with a fresh expected digest if the
file changed). To revoke a seat offline and clean up its credentials and host entry, pass
the matching host options with `--remove`:

```bash
agent-bus-server setup --profile default --seat beta --remove \
  --harness json --host-config <ABS_PATH> --confirm-host-closed \
  --expected-host-sha256 <SHA256> --apply --json
```

## Security notes

- **Token-first risk:** never place bearer tokens on command lines, in shared shell
  history, or inside uncommitted host JSON files; managed `setup` writes owner-only token
  files under the profile root and `proxy` authenticates over loopback using verified
  listener proof.
- **Unauthenticated waiter checks:** optional health/readiness probes that omit bearer
  credentials are non-authoritative; treat `doctor` / `proxy --check` with a seat token
  and listener proof pin as the authoritative check.
