# Contributing

Thank you for helping improve agent-bus-mcp. Bug reports, fixes and design feedback are welcome.

## Before you start

- **Security issues:** do not open a public issue. Follow [SECURITY.md](SECURITY.md).
- **Larger changes:** open an issue first for anything that changes the wire protocol, the auth
  model or the database schema. The v0.2 design in [docs/design/](docs/design/) is the reference.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Add a test that fails without your change, then make it pass.
3. Run the suite:

   ```bash
   pip install -e ".[dev]"
   python -m pytest
   ```

4. Start every new Python file with `# SPDX-License-Identifier: Apache-2.0`.
5. Keep secrets, personal data, local paths and host names out of code, tests and docs.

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
