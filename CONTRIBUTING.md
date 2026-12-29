# Contributing

Thank you for helping improve agent-bus-mcp. Bug reports, fixes and design feedback are welcome.

**Before your first pull request can merge**, sign the [CLA](CLA.md) once with the
[exact comment below](#contributor-license-agreement). Use a GitHub-linked email for commits.

## Before you start

- Find a [starter task](https://github.com/ParaProServices/agent-bus-mcp/issues?q=is%3Aopen%20is%3Aissue%20label%3A%22good%20first%20issue%22)
  or ask a question in [Discussions](https://github.com/ParaProServices/agent-bus-mcp/discussions).
- See the [roadmap and review schedule](ROADMAP.md) and record user-visible changes
  under [Unreleased](CHANGELOG.md#unreleased).
- **Security issues:** do not open a public issue. Follow [SECURITY.md](SECURITY.md).
- **Larger changes:** open an issue first for anything that changes the wire protocol, the auth
  model or the database schema. The v0.2 design in [docs/design/](docs/design/) is the reference.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Add a test that fails without your change, then make it pass.
3. Run the [local checks](#local-checks).
4. Start every new Python file with `# SPDX-License-Identifier: Apache-2.0`.
5. Keep secrets, personal data, local paths and host names out of code, tests and docs.

## Local checks

From a fresh Python 3.12 virtual environment in the repository root, install the locked
dependencies and the checkout. Use synthetic data for tests and diagnostic reports.

```bash
python -m pip install --require-hashes -r tools/requirements-uv0580.lock
python -m pip install --no-build-isolation --no-deps -e .
python -m pytest -q
```

Stage your intended changes first. The generator reads Git's index, so repeat these steps
after any further edits and include `SHA256SUMS` in the same commit.

```bash
python tools/gen_sha256sums.py --write
git add SHA256SUMS
python tools/gen_sha256sums.py --check --index
```

After committing, run the following from a clean checkout. CI also checks the commit range
and event data. Changes under `.github/`, `tools/` or `tests/contracts/` require code-owner
review and approval of the exact changed file digests through the protected gate.

```bash
python tools/verify_hygiene.py directives
python tools/verify_hygiene.py spdx
python tools/verify_hygiene.py action-pins
python tools/gen_sha256sums.py --check
python tools/privacy_guard.py tree --rev HEAD
python -m ruff check src tests plugins tools
python tools/quality.py --rev HEAD --mode public
```

## Contributor License Agreement

Before we can merge your first pull request, you need to sign the
[Contributor License Agreement](CLA.md). It is adapted from the Apache Software Foundation's
individual CLA. You keep the copyright in your work and grant ParaProServices, LLC a license to use
and distribute it.

To sign, post this exact comment on your pull request:

```text
I have read the CLA Document and I hereby sign the CLA
```

A bot checks every pull request and records your signature. You sign once, and it covers all your
later pull requests to this repository. To re-run the check, comment `recheck`.

## License

Contributions are licensed under the [Apache License 2.0](LICENSE), the same license as the project.
