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

Use Python 3.12 and Git. From the repository root, run `python -m venv .venv` and
activate it with `source .venv/bin/activate` on Linux or macOS, or
`.\.venv\Scripts\Activate.ps1` in PowerShell. Use synthetic data for tests and reports.

Install both hash-locked dependency sets and the checkout. The compatibility lock supplies
the runtime and build tools. The quality lock pins pytest, Ruff, Vulture, mypy and coverage.py.
`tools/quality.py` runs Ruff and Vulture with the active Python interpreter.

```bash
python -m pip install --require-hashes -r tools/requirements-uv0580.lock -r tools/requirements.lock
python -m pip install --no-build-isolation --no-deps -e .
python -m pip check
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
for version in 3.11 3.12 3.13 3.14 3.15; do
  for platform in linux win32 darwin; do
    echo "Checking Python $version on $platform"
    python -m mypy --python-version "$version" --platform "$platform" src/agent_bus_mcp
  done
done
python tools/quality.py --rev HEAD --mode public
python -m coverage run -m pytest -q
python -m coverage report
```

The coverage command runs the full suite. The report checks statement coverage of
`src/agent_bus_mcp` against a 77% floor on Ubuntu with Python 3.12. Platform-specific
tests can change the local total. Raise `fail_under` in `pyproject.toml` as coverage improves.

The quality gate limits new functions to a Ruff C901 score of 30. Five existing functions
have individual ceilings below the hard limit of 35. Lower the recorded ceiling in
`tools/quality.py` when refactoring one of them and remove it at 30 or below.

Three test files contain synthetic fixtures whose exact bytes have privacy approval.
The four Ruff style exceptions in `pyproject.toml` apply only to those file hashes.
Add new tests in separate files. When updating an approved fixture, arrange a privacy
review, fix the style findings and remove its entries from `pyproject.toml` and
`tools/verify_hygiene.py`.

Mypy checks all source modules, including bodies without type annotations. One
Python 3.12 environment can check all 12 targets. For the default check against
the minimum Python version on your current platform, run `python -m mypy`.

In PowerShell, replace the Bash loop above with this equivalent.

```powershell
foreach ($version in '3.11', '3.12', '3.13', '3.14', '3.15') {
    foreach ($platform in 'linux', 'win32', 'darwin') {
        python -m mypy --python-version $version --platform $platform src/agent_bus_mcp
        if ($LASTEXITCODE) { throw "mypy failed for $version on $platform" }
    }
}
```

The only temporary override is in `agent_bus_mcp.cli`. Remove it **by 2027-01-31**
when the CLI update resolves the import aliases in `_legacy_passthrough` (`no-redef`)
and types the deferred identity callback in `_dispatch` (`operator`).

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
