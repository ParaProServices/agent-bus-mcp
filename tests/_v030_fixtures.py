# SPDX-License-Identifier: Apache-2.0
import asyncio
import hashlib
import time
from contextlib import contextmanager

from agent_bus_mcp import _bootstrap as boot
from agent_bus_mcp import _write_admission as wa
from agent_bus_mcp import auth_server as auth

# seed() leaves message 4 claimed with this token.
CLAIM_TOKEN = "abclaim_" + "t" * 43
ARGS = {
    "send_message": dict(to_agent="seat-b", subject="test", body="payload"),
    "ack_message": dict(message_id=1, agent="seat-a"),
    "complete_message": dict(message_id=1, result="done", agent="seat-a"),
    "ping": dict(agent="seat-a"),
    "read_inbox": dict(agent="seat-a"),
    "read_inbox_ids": dict(agent="seat-a"),
    "read_inbox_status": dict(agent="seat-a", ids=[1]),
    "read_broadcast_headers": dict(agent="fleet-primary"),
    "read_broadcast_wake_ids": dict(agent="fleet-primary"),
    "get_message": dict(message_id=1, agent="seat-a"),
    "publish": dict(channel="partner-updates", body="body"),
    "send_task": dict(to_agent="seat-b", task="task"),
    "ack_items": dict(message_ids=[2]),
    "acquire_lease": dict(agent="seat-a", path="src/new.py"),
    "renew_lease": dict(agent="seat-a", lease_id=1),
    "release_lease": dict(agent="seat-a", lease_id=1),
    "claim_message": dict(message_id=5),
    "renew_claim": dict(message_id=4, claim_token=CLAIM_TOKEN, claim_epoch=2),
    "release_claim": dict(message_id=4, claim_token=CLAIM_TOKEN, claim_epoch=2),
}
READS = {
    "whoami": {},
    "list_agents": {},
    "read_changelog": {},
    "list_leases": {},
    "search_messages": {"query": "task"},
    "poll": {},
    "read_item_chunk": {"message_id": 2},
    "get_result": {"task_id": 3},
}
BLOCKED = dict(ok=False, error="storage_blocked", evidence="storage_blocked")


@contextmanager
def serve(spec, **kwargs):
    policy = wa.WriteAdmission(
        checkpoint_dir=spec.audit_checkpoint_dir,
        dark_reader_notify=spec.dark_reader_notify,
        **kwargs,
    )
    with wa._managed_context(policy):
        bus = auth.AuthenticatedBusInstance(
            db_path=spec.root / "bus.db",
            log_dir=spec.root / "audit",
            mode="enforce",
            allow_missing_keys=True,
        )
    try:
        yield bus
    finally:
        bus.close()


def seed(bus):
    with bus._conn() as db:
        db.executemany(
            "INSERT INTO messages(ts,from_agent,to_agent,subject,body) VALUES(?,?,?,?,?)",
            [
                (
                    time.time() - auth.UNREAD_RECIPIENT_WARN_SECONDS - 200,
                    "seat-b",
                    "seat-a",
                    "task",
                    "body",
                ),
                (time.time(), "seat-b", "channel:partner-updates", "message", "channel body"),
            ],
        )
    call(bus, "send_task")
    call(bus, "acquire_lease", path="src/held.py")
    for _ in range(2):
        call(bus, caller="seat-b", to_agent="seat-a")
    assert call(bus, "claim_message", message_id=4)["claim_epoch"] == 2
    with bus._conn() as db:
        db.execute(
            "UPDATE file_leases SET holder_key_id=? WHERE id=2",
            (hashlib.sha256(CLAIM_TOKEN.encode()).hexdigest(),),
        )


def call(bus, name="send_message", *, caller="seat-a", **overrides):
    external = name in auth.FACADE_ONLY_TOOLS
    p = auth.Principal(
        principal_id="facade:ext-alpha" if external else "bus:" + caller,
        seat="ext-alpha" if external else caller,
        principal_kind="facade" if external else "seat",
        client_class="facade" if external else "interactive",
        machine="fleet-primary",
        key_id="test",
        issued_at=1.0,
        scope="facade" if external else "bus",
        allowed_tools=auth.FACADE_SCOPE_TOOLS if external else auth.ALL_SEAT_TOOLS,
        allowed_channels=frozenset(["partner-updates"]),
        allowed_recipients=frozenset(["seat-b"]),
    )
    ctx = auth.AuthContext(
        correlation_id="request-" + name,
        auth_mode="enforce",
        auth_status="ok",
        principal=p,
        client_instance_header=None,
        peer_ip="127.0.0.1",
        http_method="POST",
        http_path="/mcp",
    )
    token = auth._AUTH_CTX.set(ctx)
    try:
        if name == "tools/list":
            return asyncio.run(bus.mcp.list_tools())
        result = asyncio.run(bus.mcp.call_tool(name, {**(ARGS | READS)[name], **overrides}))
        if isinstance(result, tuple):
            result = result[1]
        return result if "ok" in result else result["result"]
    finally:
        auth._AUTH_CTX.reset(token)


def initialized(spec):
    boot.ensure_initialized(spec, True)
    return spec.root / "bus.db"
