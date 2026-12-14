#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Runs bus_hook.py with a Python 3.10+ interpreter: $AGENT_BUS_HOOK_PYTHON if set, else the
# first of python3, python that works. A missing interpreter skips the hook (exit 0), which
# lets the stop through and arms no wake; it never blocks the session.
here=$(dirname "$0")
py=${AGENT_BUS_HOOK_PYTHON:-}
if [ -z "$py" ]; then
  for c in python3 python; do
    if "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
      py=$c
      break
    fi
  done
fi
if [ -z "$py" ]; then
  echo "agent-bus plugin: no Python 3.10+ found (set AGENT_BUS_HOOK_PYTHON); hook skipped" >&2
  exit 0
fi
exec "$py" -I "$here/bus_hook.py" "$@"
