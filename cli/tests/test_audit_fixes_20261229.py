"""Regression tests for 2026-12-29 ADH CLI audit fixes:
- `adh host restart-target` accepts `--device-id`, `--connection-id`, and `--serial`, forwards them
  to `analyze_app`, and releases the actual snapshotted resource (`device:<id>` vs `host`) on `--release`.
"""
from __future__ import annotations

import json

from adh import cli


def test_host_restart_target_forwards_device_selectors_and_releases_scoped_resource(monkeypatch, capsys):
    parser = cli.build_parser()
    dev_id = "ef50616d-4012-4091-b03e-22854020a793"
    ns = parser.parse_args([
        "host", "restart-target",
        "--package", "com.xunmeng.pinduoduo",
        "--device-id", dev_id,
        "--connection-id", "conn-7",
        "--serial", "a22fecdd",
        "--operator", "--release", "--json",
    ])
    assert ns.device_id == dev_id
    assert ns.connection_id == "conn-7"
    assert ns.serial == "a22fecdd"

    calls: list[dict] = []

    class _FakeClient:
        def __init__(self, endpoint, timeout=15.0, operator=False):
            self.endpoint = endpoint
            self.operator = operator

        def send(self, payload):
            calls.append(payload)
            params = payload.get("params") or {}
            name = params.get("name")
            args = params.get("arguments") or {}
            if name == "operations":
                action = args.get("action")
                if action == "snapshot":
                    return {
                        "result": {
                            "content": [{
                                "text": json.dumps({
                                    "ok": True,
                                    "resource": f"device:{dev_id}",
                                    "revision": 3,
                                    "epoch": 2,
                                    "hostEpoch": 1,
                                })
                            }]
                        }
                    }
                if action == "release":
                    return {
                        "result": {
                            "content": [{
                                "text": json.dumps({
                                    "ok": True,
                                    "resource": args.get("resource"),
                                    "owner": "ai",
                                })
                            }]
                        }
                    }
            if name == "analyze_app":
                return {
                    "result": {
                        "content": [{
                            "text": json.dumps({
                                "ok": True,
                                "package": args["package"],
                                "deviceId": args.get("deviceId"),
                                "session": "sess-new-1",
                                "pid": 9999,
                                "process": args["package"],
                                "phases": {"scope": {"ok": True}, "launch": {"ok": True}},
                            })
                        }]
                    }
                }
            raise AssertionError(f"unexpected tool call: {payload}")

    monkeypatch.setattr(cli, "_resolve_saved", lambda ep=None: "http://127.0.0.1:8088")
    monkeypatch.setattr(cli, "MCPHTTPClient", _FakeClient)

    rc = cli.main([
        "host", "restart-target",
        "--package", "com.xunmeng.pinduoduo",
        "--device-id", dev_id,
        "--connection-id", "conn-7",
        "--serial", "a22fecdd",
        "--operator", "--release", "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["steps"]["release"]["ok"] is True
    assert out["steps"]["release"]["resource"] == f"device:{dev_id}"

    # Verify analyze_app received deviceId / connectionId / serial
    analyze_call = next(c for c in calls if c["params"]["name"] == "analyze_app")
    a_args = analyze_call["params"]["arguments"]
    assert a_args["deviceId"] == dev_id
    assert a_args["connectionId"] == "conn-7"
    assert a_args["serial"] == "a22fecdd"

    # Verify release targeted device:<dev_id>, NOT hardcoded host
    release_call = next(
        c for c in calls
        if c["params"]["name"] == "operations" and c["params"]["arguments"].get("action") == "release"
    )
    assert release_call["params"]["arguments"]["resource"] == f"device:{dev_id}"


def test_host_restart_target_surfaces_stale_controller_warning_on_release(monkeypatch, capsys):
    dev_id = "ef50616d-4012-4091-b03e-22854020a793"

    class _FakeClient:
        def __init__(self, endpoint, timeout=15.0, operator=False):
            pass

        def send(self, payload):
            params = payload.get("params") or {}
            name = params.get("name")
            args = params.get("arguments") or {}
            if name == "operations":
                if args.get("action") == "snapshot":
                    return {"result": {"content": [{"text": json.dumps({"ok": True, "resource": f"device:{dev_id}", "revision": 1, "epoch": 1, "hostEpoch": 1})}]}}
                if args.get("action") == "release":
                    return {"result": {"content": [{"text": json.dumps({
                        "ok": True,
                        "resource": args.get("resource"),
                        "owner": "ai",
                        "staleControllers": [{"session": "sess-old", "package": "com.demo", "pid": 100}],
                        "hint": "1 active runtime session(s) retain a cached handle; call capture_controls(action='recover')",
                    })}]}}
            if name == "analyze_app":
                return {"result": {"content": [{"text": json.dumps({
                    "ok": True, "package": args["package"], "session": "sess-new", "pid": 200, "process": args["package"],
                    "phases": {"scope": {"ok": True}, "launch": {"ok": True}},
                })}]}}
            raise AssertionError(f"unexpected call: {payload}")

    monkeypatch.setattr(cli, "_resolve_saved", lambda ep=None: "http://127.0.0.1:8088")
    monkeypatch.setattr(cli, "MCPHTTPClient", _FakeClient)

    rc = cli.main(["host", "restart-target", "--package", "com.demo", "--device-id", dev_id, "--operator", "--release", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert any("retain a cached handle" in w for w in out.get("warnings", []))


def test_stop_host_without_port_stops_managed_custom_port_without_touching_8088(tmp_path, monkeypatch):
    from adh import host_manager

    cfg = tmp_path / "cfg" / "connections.json"
    monkeypatch.setenv("ADH_CONFIG_PATH", str(cfg))
    identity = {"startTicks": 12345, "cmdline": ["node", "daemon/src/index.ts"]}
    host_manager._write_state({"pid": 99999, "port": 54321, "identity": identity})

    terminated: list[int] = []
    probed_ports: list[int] = []

    monkeypatch.setattr(host_manager, "_process_identity", lambda pid: dict(identity) if pid == 99999 else {})
    monkeypatch.setattr(host_manager, "_pid_alive", lambda pid: pid == 99999)
    monkeypatch.setattr(host_manager, "_terminate_pid", lambda pid, **_kwargs: terminated.append(pid) or None)
    monkeypatch.setattr(
        host_manager,
        "probe_endpoint",
        lambda ep, timeout=1.5: probed_ports.append(ep.port) or ep,
    )

    # Explicit different --port 8088 must NOT stop managed host on :54321
    res_other = host_manager.stop_host(port=8088)
    assert res_other["stopped"] is False
    assert terminated == []
    assert probed_ports == [8088]

    # Omitted port (None) stops the managed host on :54321 cleanly without probing :8088
    probed_ports.clear()
    res_default = host_manager.stop_host()
    assert res_default["ok"] is True
    assert res_default["stopped"] is True
    assert res_default["pid"] == 99999
    assert res_default["port"] == 54321
    assert terminated == [99999]
    assert probed_ports == []


def test_focused_core_tools_parity_with_daemon_mcp_and_vmp_tools():
    from pathlib import Path
    import re
    from adh.stdio import TransparentProxy
    from decrypthub_vmp_core.mcp_tools import VMP_TOOL_NAMES

    mcp_ts = (Path(__file__).resolve().parents[2] / "daemon/src/mcp.ts").read_text(encoding="utf-8")
    daemon_tools = set(re.findall(r"name\s*:\s*'([a-z0-9_]+)'", mcp_ts))
    valid_universe = daemon_tools | set(VMP_TOOL_NAMES)

    focused = TransparentProxy.FOCUSED_CORE_TOOLS
    assert len(focused) == len(set(focused)), "FOCUSED_CORE_TOOLS must not contain duplicate tool names"
    missing = [name for name in focused if name not in valid_universe]
    assert not missing, f"FOCUSED_CORE_TOOLS contains unknown tools: {missing}"

    for essential in (
        "capture_controls",
        "runtime_diagnostics",
        "capture_detail",
        "native_backtrace",
        "java_call_result",
    ):
        assert essential in focused, f"essential workflow tool {essential!r} missing from FOCUSED_CORE_TOOLS"

