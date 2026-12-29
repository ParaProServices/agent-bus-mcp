# The demo

![Terminal recording: the seat beta waits for mail, alpha sends a review task, beta wakes up with the message ID, reads the task and completes it, and alpha reads the result](https://raw.githubusercontent.com/ParaProServices/agent-bus-mcp/main/docs/assets/demo.gif)

One seat waits. Another seat sends it a task. The waiting seat wakes up with the message ID only, reads
the task, completes it, and the sender gets the result.

**What is real and what is not.** The bus, the commands and the replies are real. The two seats are
scripted: [tools/demo.py](../tools/demo.py) runs the commands, and no AI model takes part. The picture
is drawn from the script's recording ([demo.cast](assets/demo.cast)), not filmed. Replies are shortened,
the pauses are set for reading, and the first steps (create the profile, enroll the seats, start the
server and the watcher) are not shown.

## Run it yourself

You need Linux or Windows, and `agent-bus-server` from this repository. Version 0.3.0 on PyPI is too old,
because it has no `watch` command.

```bash
git clone https://github.com/ParaProServices/agent-bus-mcp
cd agent-bus-mcp
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install .       # not -e: the command needs a normal install
python tools/demo.py
```

It does not touch a bus that you already run:

- It creates a new state folder and removes it at the end.
- It takes a free port of the local machine, never the default port 8765.
- The commands get a small, clean environment. Your bus settings and tokens are not passed on.
- It stops only the processes that it started.
- It refuses to show a line that looks like a token or a local path.

## Make the picture again

```bash
python -m pip install pillow
python tools/demo.py --pace 0 --cast docs/assets/demo.cast
python tools/render_demo.py docs/assets/demo.cast docs/assets/demo.gif
```

Look at the picture before you commit it. A changed GIF also needs its new SHA-256 in the `[[binary]]`
row of `tools/privacy-allowlist.toml`.
