## Change

<!-- Link the issue and explain the user-visible effect and any compatibility impact. -->

## Verification

<!-- List the commands you ran, results, and any skips. Use only synthetic examples. -->

## Checklist

- [ ] I added or updated tests where applicable and ran the [local checks](https://github.com/ParaProServices/agent-bus-mcp/blob/main/CONTRIBUTING.md#local-checks).
- [ ] Each changed Python file has the exact `# SPDX-License-Identifier: Apache-2.0` header.
- [ ] I checked the diff, commit messages and attachments for private data and ran `python tools/privacy_guard.py tree --rev HEAD`.
- [ ] I regenerated `SHA256SUMS` from the staged changes with `python tools/gen_sha256sums.py --write`, staged it and verified `python tools/gen_sha256sums.py --check --index`.
- [ ] I updated the changelog for user-visible changes and reviewed the [CLA](https://github.com/ParaProServices/agent-bus-mcp/blob/main/CLA.md).
