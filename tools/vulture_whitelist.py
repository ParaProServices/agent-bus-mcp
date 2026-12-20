# SPDX-License-Identifier: Apache-2.0
"""Reviewed Vulture whitelist and structured disposition ledger for v0.3.0+.

Every approved dynamic callback or framework entry added after the v0.2.2 baseline
must register an exact disposition entry below (with its AST source-fragment SHA-256
and expiry date) AND expose a matching reference for Pass 2 of tools/quality.py.
"""

from __future__ import annotations

# (rel_path, kind, qualname, confidence, source_fragment_sha256)
BASELINE_LEDGER: tuple[tuple[str, str, str, int, str], ...] = (
    ("plugins/agent-bus/scripts/bus_hook.py", "method", "_NoRedirect.redirect_request", 60, "9275cf3cf64d115b47e60f4dfdf9916dcf6069055864af06e9dc544a1503ea7b"),
    ("plugins/agent-bus/scripts/bus_hook.py", "variable", "_NoRedirect.redirect_request.newurl", 100, "9275cf3cf64d115b47e60f4dfdf9916dcf6069055864af06e9dc544a1503ea7b"),
    ("plugins/agent-bus/scripts/bus_hook.py", "attribute", "_opener._DeadlineConnection.connect._create_connection", 60, "aca369fc0fd8537496de5352d4975383a5b6f8ed91340d29eaf5b2b7410b09b0"),
    ("plugins/agent-bus/scripts/bus_hook.py", "method", "_opener._DeadlineHandler.http_open", 60, "da9c4c8fa8713c9efc73d52ef3ded65dc36b4dd40d407528ba4061c8aef135d3"),
    ("src/agent_bus_mcp/auth_client.py", "variable", "RC_AUTH_CONFIG", 60, "976e6bf63027bef2432e35fa6931781cb359a0b5260ee86702ae0d5ad7d14826"),
    ("src/agent_bus_mcp/auth_client.py", "variable", "TOKEN_PREFIX", 60, "829e83331a195ca014cea656ebd83363424b8114e1285c35cc7e134d4fc40601"),
    ("src/agent_bus_mcp/auth_client.py", "function", "load_auth_credentials", 60, "7b7a444462c43441b6a5f58b786aec4a4ab8165547fec2c3f4ce185626e62164"),
    ("src/agent_bus_mcp/auth_client.py", "class", "ReloadableAuthSession", 60, "681f0b87d837c54dbab6c0d498421686b5c558ce4ec9dd9ef469e5f3dfd13e21"),
    ("src/agent_bus_mcp/auth_client.py", "method", "ReloadableAuthSession.ensure_ready", 60, "ae2e6ba77de3fcc323c5c90793d188ac78af985e6e9ce02dac6f73e8d4b52a20"),
    ("src/agent_bus_mcp/auth_server.py", "variable", "AuthContext.http_path", 60, "654e9843fa5069d86ec5d763dd5dc95a918a69d08a5595e4538921fce00dc748"),
    ("src/agent_bus_mcp/auth_server.py", "method", "_SanitizedAuditLogger.should_emit_bus_alert", 60, "8739b3f38c5f3dcc7ef4aa9cf2e57f08545fcabc3125d41035c2933544e84711"),
    ("src/agent_bus_mcp/auth_server.py", "property", "_AnonymousRejectionTracker.total_recorded", 60, "a717055860f8b1ee0be8473a1ff5f8282a2ee3044d04f477369fb0e2bfcb045f"),
    ("src/agent_bus_mcp/auth_server.py", "attribute", "BusAuthMiddleware.__init__.inner_call_count", 60, "c4e7edda69e7e79f921bfe16f1916b62532cd1150ad2b703c834fb861c52204d"),
    ("src/agent_bus_mcp/auth_server.py", "attribute", "BusAuthMiddleware.__call__.inner_call_count", 60, "3eb9e967aa3bd4c554c7572615f1e8f657daabaa656c4943f3650b7a3768f4c0"),
    ("src/agent_bus_mcp/auth_server.py", "method", "AuthenticatedBusInstance.lifespan", 60, "b075f7a7c3e86e3407abec0b63f4fb24116c07ab9106a7134dda3a8c1b34a260"),
    ("src/agent_bus_mcp/auth_server.py", "attribute", "AuthenticatedBusInstance._conn.row_factory", 60, "df8137b94d2d009f826e2f6d660712c96f15bbcd2872ee0dff032fe7976d2cdc"),
    ("src/agent_bus_mcp/auth_server.py", "function", "build_scratch_authenticated_app", 60, "6adcdf912b890db8f09d3385dfa8b14f4cacc56443e04afef0221f1a1039cd31"),
    ("src/agent_bus_mcp/exit_wake.py", "function", "wake_status", 60, "4e20cb4fa9fae9bf8b90948082b2cafa50150e73a21f5709e1bbb202a7043425"),
    ("src/agent_bus_mcp/exit_wake.py", "method", "_local_opener._NoRedirect.redirect_request", 60, "094ffe323bf27cdb2272c6981f5d714d9e7f1a05b72c8e8fdefed32c1c313660"),
    ("src/agent_bus_mcp/exit_wake.py", "variable", "_local_opener._NoRedirect.redirect_request.newurl", 100, "094ffe323bf27cdb2272c6981f5d714d9e7f1a05b72c8e8fdefed32c1c313660"),
    ("src/agent_bus_mcp/exit_wake.py", "attribute", "_local_opener._DeadlineConnection.connect._create_connection", 60, "19593a202774f4f7dd5d3761ebc1049add2b290d62d7bca3d8cd5cfebbb68e52"),
    ("src/agent_bus_mcp/exit_wake.py", "method", "_local_opener._DeadlineHandler.http_open", 60, "da9c4c8fa8713c9efc73d52ef3ded65dc36b4dd40d407528ba4061c8aef135d3"),
    ("src/agent_bus_mcp/server.py", "function", "_probe_has_active_keys", 60, "c79f7777e66ff137793df8c7a72a713151697843aa716d0831eecfc1800e7932"),
    ("src/agent_bus_mcp/server.py", "function", "__getattr__", 60, "1e0d5cf1cd9a094fdaa2420769262ab2f50944d65375b530cd4adf334a54821d"),
    ("src/agent_bus_mcp/server.py", "attribute", "_make_lazy_tool.__qualname__", 60, "c804b59e3f6fda371c227cd2e686b948e7de4accbc8b55bd32db57c49756eae1"),
    ("src/agent_bus_mcp/web_view.py", "attribute", "open_readonly.row_factory", 60, "4e53d7c1b18434c0e3ecd1d071ae95aaa2e87602d4e58a8aa85787114473ce42"),
    ("src/agent_bus_mcp/web_view.py", "variable", "_Handler.server_version", 60, "8a1a81cf74823d6bc661253929a5c5821b57989b6cacf9629b9e33e22d024988"),
    ("src/agent_bus_mcp/web_view.py", "variable", "_Handler.sys_version", 60, "126c3cf9cf53f6eb72ac75ef70b3c076b9af8f88ede90127b9fac6eb8eaec118"),
    ("src/agent_bus_mcp/web_view.py", "method", "_Handler.send_error", 60, "795c094f2648536ab03f6b9a0a9a139b9032e9a63dd03a291e235b896398ce61"),
    ("src/agent_bus_mcp/web_view.py", "variable", "_Handler.send_error.explain", 100, "795c094f2648536ab03f6b9a0a9a139b9032e9a63dd03a291e235b896398ce61"),
    ("src/agent_bus_mcp/web_view.py", "attribute", "_Handler.send_error.close_connection", 60, "795c094f2648536ab03f6b9a0a9a139b9032e9a63dd03a291e235b896398ce61"),
    ("src/agent_bus_mcp/web_view.py", "method", "_Handler.do_GET", 60, "9de6ef9e324d853cc7cf6f264d221c7cf4870ed9f8c9c91548387c0e649e008b"),
    ("src/agent_bus_mcp/web_view.py", "method", "_Handler.log_error", 60, "9439a8c0a629056ec0dee0eebce02837ba526542f8592c7ebced0a762d587dda"),
    ("src/agent_bus_mcp/web_view.py", "variable", "_Handler.log_error.format", 100, "9439a8c0a629056ec0dee0eebce02837ba526542f8592c7ebced0a762d587dda"),
    ("src/agent_bus_mcp/web_view.py", "method", "_Handler.log_message", 60, "a2417832044c11965e93d5e07af03646f72b5f00b105f8f2a4d1583674156afe"),
    ("src/agent_bus_mcp/web_view.py", "variable", "_Handler.log_message.format", 100, "a2417832044c11965e93d5e07af03646f72b5f00b105f8f2a4d1583674156afe"),
    ("src/agent_bus_mcp/web_view.py", "variable", "_WebServer.daemon_threads", 60, "716e7244b1290452093614771fc9c0be61622c072116b42efa520220b474166f"),
)

DISPOSITIONS: tuple[dict[str, str | int], ...] = ()
