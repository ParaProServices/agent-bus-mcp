# Install

The PyPI package and the managed command are both `agent-bus-server`. Do not install the unrelated
`agent-bus-mcp` package from PyPI. Python 3.11 or newer is needed.

| You want | Command |
| --- | --- |
| a tool for your user account | `uv tool install agent-bus-server` or `pipx install agent-bus-server` |
| it in a virtual environment | `python -m pip install agent-bus-server` |
| to run it without installing it | `uvx --from agent-bus-server agent-bus-server --version` or `pipx run --spec agent-bus-server agent-bus-server --version` |

For `uv tool` and `pipx`, the folder for their commands must be on your `PATH`: `uv tool update-shell` and
`pipx ensurepath` do that.

With `uvx`, put `uvx --from agent-bus-server` before every command. The profile persists independently of the
tool environment. Keep the uv cache intact until the listener stops:

```bash
uvx --from agent-bus-server agent-bus-server quickstart --seats alice,bob --apply
AGENT_BUS_SEAT=alice uvx --from agent-bus-server agent-bus-server agents --json
uvx --from agent-bus-server agent-bus-server service stop --background --json
```

`agent-bus-server mcp-config --seat alice --uvx` prints the client configuration for this form.

The Python module is `agent_bus_mcp`. The package also installs the older commands `agent-bus-mcp` (the
[direct HTTP server](legacy-http.md)), `agent-bus-admin` (also `agent-bus-auth-admin`), `agent-bus-exit-wake`,
`agent-bus-poller` and `agent-bus-web`.

## Repairing a mixed or pre-rename environment

If another distribution also provides `agent_bus_mcp` or a conflicting command, leave the shared environment
intact: never attempt an in-place uninstall and reinstall there. Create a fresh virtual environment, install
only `agent-bus-server`, and check that `agent-bus-server --version` matches
`python -m pip show agent-bus-server`. Point your harness at the new launcher.

```bash
python -m venv .venv
source .venv/bin/activate     # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install agent-bus-server
agent-bus-server --version
```
