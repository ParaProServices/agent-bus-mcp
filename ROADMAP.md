# Roadmap

The [open milestones](https://github.com/ParaProServices/agent-bus-mcp/milestones) track
work in progress. A milestone describes a goal. Check the [changelog](CHANGELOG.md)
for what has shipped.

## [Contributor onboarding](https://github.com/ParaProServices/agent-bus-mcp/milestone/1)

- Make the PyPI package and the legacy HTTP command easy to tell apart
  ([#82](https://github.com/ParaProServices/agent-bus-mcp/issues/82)).
- Give contributors a clear path from a question to a tested pull request, including
  issue forms, a review checklist and release notes
  ([#91](https://github.com/ParaProServices/agent-bus-mcp/issues/91)).
- **First task** — [walk through a relay reaching its hop limit](https://github.com/ParaProServices/agent-bus-mcp/issues/93).

## [Quality checks](https://github.com/ParaProServices/agent-bus-mcp/milestone/2)

- Run type checks across the package, check for common Python pitfalls and track
  test coverage and complexity in CI
  ([#88](https://github.com/ParaProServices/agent-bus-mcp/issues/88)).
- **First tests** — [optional doctor checks](https://github.com/ParaProServices/agent-bus-mcp/issues/94)
  and [read budget defaults](https://github.com/ParaProServices/agent-bus-mcp/issues/95).

## How to take part

Pick an [open starter issue](https://github.com/ParaProServices/agent-bus-mcp/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22),
check for work in progress and follow the [contributor guide](CONTRIBUTING.md).
Use [Discussions](https://github.com/ParaProServices/agent-bus-mcp/discussions) for
questions or design feedback. Report vulnerabilities privately via [SECURITY.md](SECURITY.md).

## Triage and releases

No fixed schedule is guaranteed; triage and releases happen on a best-effort basis.

- **Issue triage** — we aim to review new issues and discussions roughly weekly, ask for
  missing reproduction steps, label small tasks and update milestones. Security reports
  follow the private reporting process as a priority.
- **Release reviews** — we aim to review unreleased changes roughly monthly and publish
  when there are user-facing changes and all release checks pass. When a release is
  deferred, we aim to note the reason in Discussions. Urgent fixes can ship between
  reviews.
- **Each release** — move the unreleased notes into a dated version in
  [CHANGELOG.md](CHANGELOG.md), link the release, and use those notes for the annotated
  tag that supplies the GitHub release description. Include upgrade steps and compatibility
  changes. Start a fresh Unreleased section and update the milestones.
