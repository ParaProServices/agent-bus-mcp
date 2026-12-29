# Changelog

User-visible changes to [agent-bus-server](https://pypi.org/project/agent-bus-server/).
See the [release process](ROADMAP.md#triage-and-releases) for timing and how to add notes.

## Unreleased

## [1.1.0](https://github.com/ParaProServices/agent-bus-mcp/releases/tag/v1.1.0) — 2026-12-29

### Upgrading from 1.0.0

- The message store does not change, so there is no `init` step.
- A seat enrolled before the upgrade works as before but cannot claim tasks. Remove the seat and enroll it again.
- **Going back to 1.0.0:** version 1.0.0 refuses the whole key file if any key in it, also a revoked one, lists the
  new tools. [Remove the three names from the key file](docs/managed-setup.md#going-back-to-100) first. Version 1.0.0
  opens the store only if 1.0.0 made or upgraded it. It does not enforce claims and lists them as file reservations.

### Added

- Task claims: `claim_message`, `renew_claim` and `release_claim`. Exactly one session gets a task, until a set time.
  It proves that with a token that only it knows. If it stops working, another session can take over after that time
  ([#102](https://github.com/ParaProServices/agent-bus-mcp/issues/102)).
- `complete_message` accepts `claim_token` and `claim_epoch`, and `evidence`, a few short texts such as a commit and a
  test result, which are stored as the last line of the result
  ([#102](https://github.com/ParaProServices/agent-bus-mcp/issues/102)).
- The commands `claim`, `renew-claim` and `release-claim`, and `--claim-epoch` and `--evidence` for `complete`. The
  token is read from `AGENT_BUS_CLAIM_TOKEN`
  ([#102](https://github.com/ParaProServices/agent-bus-mcp/issues/102)).

### Changed

- While a message is claimed, `complete_message` without the token is refused with `claim_required`. Messages that
  nobody has claimed are completed as before.
- The check for credentials also refuses claim tokens in messages and results.

### Fixed

- In a managed bus, a result that looks like a credential is now refused with that reason, and the refusal is in the
  audit log. Before, the call ended with an internal error.
- In a managed bus, a tool that refuses a call now always gives its own reason, and the refusal is in the audit log.
  Before, many invalid calls of `send_message`, `ack_message`, `complete_message`, `ping`, `get_message`, the inbox and
  broadcast tools, `publish`, `send_task` and `ack_items` ended with an internal error
  ([#118](https://github.com/ParaProServices/agent-bus-mcp/issues/118)).
- Opening a seat's local wake-up state no longer fails when another process finishes a write at the same moment.

## [1.0.0](https://github.com/ParaProServices/agent-bus-mcp/releases/tag/v1.0.0) — 2026-12-29

The versions 0.3.1 and 0.4.0 appear in the history but were never published. This section covers everything
since 0.3.0.

### Upgrading from 0.3.0

- The message store of a managed profile changes to schema 2. Stop the server cleanly, install 1.0.0, then
  run this once. Use the profile name and the address you already have:

  ```bash
  agent-bus-server init --profile <name> --bus <host:port> --apply --json
  ```

  `serve` refuses to start with `schema_invalid` until this is done. The command first saves a copy as
  `backups/pre-v2-*.db` in the state folder. Version 0.3.0 cannot open a schema 2 store. Backups made with
  schema 1 can still be restored; restoring upgrades them.
- A seat enrolled before the upgrade keeps its old list of tools, so it cannot use file reservations or
  message search yet. Running `setup` again answers `managed_conflict`. Remove the seat and enroll it again.
- Search needs SQLite with FTS5. A store that has the search index does not open on a Python without FTS5
  and reports `fts5_unavailable`.
- One key can hold at most 32 connections at the same time. More are answered with HTTP 429 and
  `connection_limit_exceeded` ([#79](https://github.com/ParaProServices/agent-bus-mcp/pull/79)).
- Sender names may contain ASCII characters only. Others are refused
  ([#79](https://github.com/ParaProServices/agent-bus-mcp/pull/79)).
- The direct HTTP server treats an allowed origin that is not a loopback address as exposure, with the same
  rules as an outside address: enforced sign-in and protected key files
  ([#79](https://github.com/ParaProServices/agent-bus-mcp/pull/79)).
- The plugin's `token_env` option is deprecated. Use a managed profile instead
  ([#76](https://github.com/ParaProServices/agent-bus-mcp/pull/76)).

### Added

- `quickstart` creates the seats and starts the bus in the background. `status` shows the state and the next
  step. `mcp-config --seat NAME` prints the configuration for an MCP client
  ([#106](https://github.com/ParaProServices/agent-bus-mcp/pull/106)).
- `service start`, `stop` and `status` accept `--background`, for a bus without a service manager.
  `exit-wake --timeout` waits for unread message IDs without a watcher. `proxy --check --json` tests a
  connection. The JSON output and exit codes are described in `docs/cli-json.md`
  ([#106](https://github.com/ParaProServices/agent-bus-mcp/pull/106)).
- Support for Grok Bot: a plugin without hooks, and a guide
  ([#106](https://github.com/ParaProServices/agent-bus-mcp/pull/106)).
- File reservations: `acquire_lease`, `renew_lease`, `release_lease` and `list_leases`. An agent can announce
  that it works on a file or folder. A reservation expires by itself, after 15 minutes unless you choose
  another time. It is advice only and does not lock the file
  ([#99](https://github.com/ParaProServices/agent-bus-mcp/pull/99)).
- Message search: the tool `search_messages` and the command `agent-bus-server search`. It searches subject
  and text and finds only messages that the seat may read
  ([#101](https://github.com/ParaProServices/agent-bus-mcp/pull/101)).
- `watch` follows a seat's inbox and writes a wake log of message IDs. `exit-wake --managed` waits on it and
  ends when mail arrives ([#78](https://github.com/ParaProServices/agent-bus-mcp/pull/78)).
- `service install --user` runs the bus as a service of your own account, through systemd, launchd or the
  Windows Task Scheduler ([#78](https://github.com/ParaProServices/agent-bus-mcp/pull/78)).
- `doctor` also checks the service and the new watcher. `admin restore` accepts a `--disposition` file
  ([#78](https://github.com/ParaProServices/agent-bus-mcp/pull/78)).
- One plugin for Claude Code, Codex and Grok, with six skills
  ([#76](https://github.com/ParaProServices/agent-bus-mcp/pull/76)).
- `hook` and `spool` give the hooks of several agent programs message IDs and counts, never message text
  ([#76](https://github.com/ParaProServices/agent-bus-mcp/pull/76)).
- `agent-bus-server web`, a read-only page on the local computer with a sign-in
  ([#76](https://github.com/ParaProServices/agent-bus-mcp/pull/76)).
- A log of key changes, `auth-admin-audit.jsonl`, without the secrets
  ([#79](https://github.com/ParaProServices/agent-bus-mcp/pull/79)).

### Changed

- `send_message` accepts replies to outside agents (`ext-*`) only for a task that agent sent. Others are
  refused with `forbidden_facade_reply` ([#79](https://github.com/ParaProServices/agent-bus-mcp/pull/79)).
- The package description and the install guides separate `pip install agent-bus-server` from the older
  `agent-bus-mcp` command, which stays available
  ([#105](https://github.com/ParaProServices/agent-bus-mcp/pull/105)).
- The authentication server is split into smaller modules
  ([#77](https://github.com/ParaProServices/agent-bus-mcp/pull/77)).

### Fixed

- The server and all commands work on Python 3.15, which no longer has a `pathlib` function they used
  ([#109](https://github.com/ParaProServices/agent-bus-mcp/pull/109)).
- The first start of `watch` has up to 5 seconds instead of 2, so a busy computer no longer ends it with
  `preflight_timeout` ([#107](https://github.com/ParaProServices/agent-bus-mcp/issues/107)).
- A reply to the poller that is not an inbox page is reported as such, not as an internal error. The poller
  keeps its position
  ([#105](https://github.com/ParaProServices/agent-bus-mcp/pull/105)).
- `serve` reports an invalid authentication configuration as such and no longer hides other start errors
  ([#105](https://github.com/ParaProServices/agent-bus-mcp/pull/105)).
- The plugin's hook connects only to loopback addresses. The web pages limit how long a slow request can take
  ([#79](https://github.com/ParaProServices/agent-bus-mcp/pull/79)).
- Installs with `pipx` pass the launcher check
  ([#106](https://github.com/ParaProServices/agent-bus-mcp/pull/106)).

- A damaged record of a background start no longer blocks `status`, `start` or `stop`
  ([#106](https://github.com/ParaProServices/agent-bus-mcp/pull/106)).
- `watch --once` no longer ends without a message when a busy computer is slow to write its output
  ([#107](https://github.com/ParaProServices/agent-bus-mcp/issues/107)).

### Documentation

- A guide for agents on another computer, over HTTPS, with an end-to-end test
  ([#98](https://github.com/ParaProServices/agent-bus-mcp/pull/98)).
- A recorded demo and the script that makes it
  ([#103](https://github.com/ParaProServices/agent-bus-mcp/pull/103)).
- The decision not to build an A2A adapter for now, with the reasons
  ([#100](https://github.com/ParaProServices/agent-bus-mcp/pull/100)).
- A changelog, a roadmap and forms for issues and pull requests
  ([#105](https://github.com/ParaProServices/agent-bus-mcp/pull/105)).

### For contributors

- CI checks types on Linux, macOS and Windows for Python 3.11 to 3.15, applies more Ruff rules, and requires
  77% test coverage ([#105](https://github.com/ParaProServices/agent-bus-mcp/pull/105)).
- A test for the default and the minimum size of a page of messages, contributed by @faizmd26
  ([#96](https://github.com/ParaProServices/agent-bus-mcp/pull/96)).
- Tests allow for slow CI machines ([#104](https://github.com/ParaProServices/agent-bus-mcp/pull/104)).
- Publishing a GitHub release builds the package, checks it, uploads it to PyPI and the MCP Registry, and
  then installs it from PyPI as a test ([#80](https://github.com/ParaProServices/agent-bus-mcp/issues/80)).

## [0.3.0](https://github.com/ParaProServices/agent-bus-mcp/releases/tag/v0.3.0) — 2026-12-21

- Introduced the managed `agent-bus-server` CLI, loopback listener, stdio proxy and
  `doctor` diagnostics.
- Added audit checkpoints, restore support and MCP Registry metadata.

## [0.2.2](https://github.com/ParaProServices/agent-bus-mcp/releases/tag/v0.2.2) — 2026-12-16

- Fixed wake cursor handling on Windows and Linux and retries after transient read errors.
- Restricted channel grants to bus keys and corrected the exit status of
  `agent-bus-exit-wake --help`.

## [0.2.1](https://github.com/ParaProServices/agent-bus-mcp/releases/tag/v0.2.1) — 2026-12-15

- Added per-principal facade storage quotas and `read_item_chunk` for recovering
  truncated poll results.

## [0.2.0](https://github.com/ParaProServices/agent-bus-mcp/releases/tag/v0.2.0) — 2026-12-14

- Published the first PyPI release as `agent-bus-server`, including the ID-only
  wake poller and guidance for handling broadcasts.
