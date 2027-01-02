from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any

from adh import __version__, cli, host_manager, selfupdate
from adh.endpoint import HostEndpoint
from adh.stdio import TransparentProxy


class _FakeResp:
    def __init__(self, body: bytes) -> None:
        self._buf = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeResp":
        return self

    def __exit__(self, *_: Any) -> None:
        return None


def _make_host_zip(ver: str = "9.9.9", *, bad_entry: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if bad_entry:
            zf.writestr("../escape.txt", "boom")
        zf.writestr(f"adh-host-v{ver}/daemon/src/index.ts", "console.log('ok');\n")
        zf.writestr(f"adh-host-v{ver}/daemon/src/version.ts", f"export const HOST_VERSION = '{ver}';\n")
        zf.writestr(f"adh-host-v{ver}/runtime/node.exe", "fake-node")
        zf.writestr(f"adh-host-v{ver}/runtime/node", "fake-node")
    return buf.getvalue()


def test_adh_selfupdate_dual_commands_and_cli_update(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setenv("ADH_UPDATE_STATE_PATH", str(tmp_path / "update-state.json"))
    monkeypatch.setenv("ADH_INSTALL_METHOD", "uv")
    assert selfupdate.upgrade_commands("uv") == [
        ["uv", "tool", "upgrade", "android-decrypt-hub", "--reinstall-package", "decrypthub-vmp-core"]
    ]
    assert selfupdate.upgrade_commands("pipx") == [
        ["pipx", "upgrade", "android-decrypt-hub"],
        ["pipx", "runpip", "android-decrypt-hub", "install", "--upgrade", "decrypthub-vmp-core"],
    ]

    # Core-only update triggers `adh update --check-only --json`
    monkeypatch.setattr(selfupdate, "latest_pypi_version", lambda timeout=4.0: __version__)
    monkeypatch.setattr(selfupdate, "latest_vmp_core_version", lambda timeout=4.0: "9.9.9")
    rc = cli.main(["update", "--check-only", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["update_available"] is False
    assert out["core_update_available"] is True
    assert out["any_update_available"] is True

    # `--yes` invokes run_upgrade
    called: list[str] = []
    monkeypatch.setattr(cli, "run_upgrade", lambda method, *, capture=True: (called.append(method) or True, "ok"))
    rc2 = cli.main(["update", "--yes", "--json"])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["upgraded"] is True
    assert called == ["uv"]


def test_selfupdate_run_upgrade_delegates_to_vmp_core_pkg_updater_and_falls_back(monkeypatch, tmp_path) -> None:
    # 1. Delegation to decrypthub_vmp_core.pkg_updater.run_dual_upgrade (including uv_tool_dir)
    captured: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    class _FakeCoreUpdater:
        @staticmethod
        def run_dual_upgrade(*args: Any, **kwargs: Any) -> tuple[bool, str]:
            captured.append((args, kwargs))
            return True, "delegated-ok"

    monkeypatch.setattr(selfupdate, "_core_updater", _FakeCoreUpdater)
    ok, out = selfupdate.run_upgrade("uv", capture=True, uv_tool_dir=tmp_path)
    assert ok is True
    assert out == "delegated-ok"
    assert len(captured) == 1
    assert captured[0][0] == ("uv", "android-decrypt-hub")
    assert captured[0][1]["upgrade_core"] is True
    assert captured[0][1]["capture"] is True
    assert captured[0][1]["uv_tool_dir"] == tmp_path

    # 2. End-to-end check against real decrypthub_vmp_core.pkg_updater with pinned uv-receipt.toml
    import subprocess
    from decrypthub_vmp_core import pkg_updater

    receipt_dir = tmp_path / "android-decrypt-hub"
    receipt_dir.mkdir(parents=True)
    (receipt_dir / "uv-receipt.toml").write_text(
        '[tool]\nrequirements = [{ name = "android-decrypt-hub", specifier = "==3.8.2" }]\n',
        encoding="utf-8",
    )
    invoked_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], **kwargs: Any) -> Any:
        invoked_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="Upgraded android-decrypt-hub", stderr="")

    monkeypatch.setattr(selfupdate, "_core_updater", pkg_updater)
    monkeypatch.setattr(pkg_updater.subprocess, "run", _fake_run)
    ok_pin, out_pin = selfupdate.run_upgrade("uv", capture=True, uv_tool_dir=tmp_path)
    assert ok_pin is True
    assert "Upgraded android-decrypt-hub" in out_pin
    assert invoked_cmds == [[
        "uv", "tool", "install", "--upgrade", "--refresh",
        "--reinstall-package", "decrypthub-vmp-core", "android-decrypt-hub",
    ]]

    # 3. Fallback when _core_updater is absent (older install) still uses upgrade_commands()
    fallback_cmds: list[list[str]] = []

    def _fake_self_run(cmd: list[str], **kwargs: Any) -> Any:
        fallback_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="legacy-ok", stderr="")

    monkeypatch.setattr(selfupdate, "_core_updater", None)
    monkeypatch.setattr(selfupdate.subprocess, "run", _fake_self_run)
    ok_fb, out_fb = selfupdate.run_upgrade("uv", capture=True)
    assert ok_fb is True
    assert "legacy-ok" in out_fb
    assert fallback_cmds == [[
        "uv", "tool", "upgrade", "android-decrypt-hub", "--reinstall-package", "decrypthub-vmp-core",
    ]]


def test_host_update_verifies_sha256_stages_and_guards_active_sessions(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("ADH_CONFIG_PATH", str(tmp_path / "config.json"))
    monkeypatch.setenv("ADH_UPDATE_STATE_PATH", str(tmp_path / "update-state.json"))

    zip_bytes = _make_host_zip("9.9.9")
    good_sha = hashlib.sha256(zip_bytes).hexdigest()
    manifest_bytes = json.dumps({
        "version": "9.9.9",
        "versionCode": 90909,
        "zipUrl": "https://github.com/decrypthub/AndroidDecryptHub/releases/download/v9.9.9/adh-module-v9.9.9.zip",
    }).encode("utf-8")

    def _make_opener(sha_override: str | None = None, payload_override: bytes | None = None):
        def _open(req: Any, timeout: float = 10.0) -> _FakeResp:
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith("update.json"):
                return _FakeResp(manifest_bytes)
            if url.endswith(".sha256"):
                return _FakeResp(f"{sha_override or good_sha}  adh-host-v9.9.9-windows-x64.zip\n".encode("utf-8"))
            if url.endswith(".zip"):
                return _FakeResp(payload_override if payload_override is not None else zip_bytes)
            raise RuntimeError(f"unexpected url: {url}")
        return _open

    # 1. Fail closed on SHA256 mismatch
    monkeypatch.setattr(host_manager, "host_status", lambda port=None, timeout=2.0: {"online": False, "version": "3.8.0", "agents": 0, "managed": False})
    bad_res = host_manager.update_host(
        target_override="windows-x64",
        opener=_make_opener(sha_override="0" * 64),
    )
    assert bad_res["ok"] is False
    assert "SHA256 mismatch" in bad_res["error"]

    # 2. Fail closed on ZipSlip traversal
    bad_zip = _make_host_zip("9.9.9", bad_entry=True)
    bad_zip_res = host_manager.update_host(
        target_override="windows-x64",
        opener=_make_opener(sha_override=hashlib.sha256(bad_zip).hexdigest(), payload_override=bad_zip),
    )
    assert bad_zip_res["ok"] is False
    assert "Unsafe path" in bad_zip_res["error"]

    # 3. Happy path with active session running -> stages v9.9.9, updates host.json, REFUSES to kill active session!
    monkeypatch.setattr(
        host_manager,
        "host_status",
        lambda port=None, timeout=2.0: {"online": True, "version": "3.8.0", "agents": 1, "managed": True},
    )
    stop_called = [False]
    monkeypatch.setattr(host_manager, "stop_host", lambda **kw: stop_called.__setitem__(0, True) or {"ok": True})
    ok_res = host_manager.update_host(
        target_override="windows-x64",
        opener=_make_opener(),
    )
    assert ok_res["ok"] is True
    assert ok_res["updated"] is True
    assert ok_res["restarted"] is False
    assert stop_called[0] is False
    assert "active target session" in ok_res["restartDeferredReason"]
    assert (Path(ok_res["hostDir"]) / "daemon" / "src" / "index.ts").is_file()
    prefs = json.loads(host_manager.host_prefs_path().read_text(encoding="utf-8"))
    assert prefs["installedVersion"] == "9.9.9"


def test_stdio_proxy_injects_update_notice_into_initialize_and_quick_triage(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("ADH_UPDATE_STATE_PATH", str(tmp_path / "update-state.json"))
    selfupdate.update_state(last_update_version="9.9.9", last_vmp_core_version="9.8.0")

    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:8088"), auto_control=False, profile="full")

    def _fake_send(msg: dict[str, Any]) -> dict[str, Any]:
        if msg.get("method") == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "instructions": "Base instructions."},
            }
        if msg.get("method") == "tools/call" and msg["params"]["name"] == "quick_triage":
            payload = {
                "ok": True,
                "host": {"version": "3.7.0", "update": {"available": True, "current": "3.7.0", "latest": "3.8.0"}},
                "sessions": {"rows": [{"sessionId": "s1", "online": True, "agentVer": "3.8.0"}]},
            }
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"content": [{"type": "text", "text": json.dumps(payload)}]},
            }
        raise AssertionError(f"unexpected msg: {msg}")

    monkeypatch.setattr(proxy._client, "send", _fake_send)

    init_resp = proxy.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert "[UPDATE NOTICE]" in init_resp["result"]["instructions"]
    assert "adh update" in init_resp["result"]["instructions"]

    qt_resp = proxy.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "quick_triage", "arguments": {}}})
    qt_data = json.loads(qt_resp["result"]["content"][0]["text"])
    assert qt_data["cliVersions"]["cli"] == __version__
    assert qt_data["cliUpdateNotice"]["versionSkew"] == "host_behind_device"
    assert "adh host update" in qt_data["cliUpdateNotice"]["recommendedCommands"]
    assert "adh update" in qt_data["cliUpdateNotice"]["recommendedCommands"]
