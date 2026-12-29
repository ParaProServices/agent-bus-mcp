# Changelog

User-visible changes to [agent-bus-server](https://pypi.org/project/agent-bus-server/).
See the [release process](ROADMAP.md#triage-and-releases) for timing and how to add notes.

## Unreleased

- Added managed services and watcher diagnostics, a wake log and restore handoff
  ([#78](https://github.com/ParaProServices/agent-bus-mcp/pull/78)).
- Added Claude Code and Codex plugin support, skills and a local web console
  ([#76](https://github.com/ParaProServices/agent-bus-mcp/pull/76)).
- Clarified installation with `pip install agent-bus-server` and how to recover from a
  package collision. The legacy direct HTTP command remains available.
- Added public milestones, starter tasks and contribution templates.
- Fixed managed startup so it reports an invalid authentication configuration and
  preserves other startup errors.
- Fixed the poller to reject malformed inbox pages without advancing their cursors.
- Added mypy checks for Linux, macOS and Windows, expanded Ruff checks, and set
  a coverage floor for the Python package.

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
