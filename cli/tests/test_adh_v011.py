"""Regression tests for ADH CLI 0.11.0 (ADH-01 & ADH-18)."""
from __future__ import annotations

import base64
import json
from unittest.mock import MagicMock, patch

from adh import __version__
from adh.endpoint import HostEndpoint
from adh.stdio import TransparentProxy


class _FakeClient:
    def __init__(self, handler):
        self._handler = handler

    def send(self, req: dict) -> dict:
        return self._handler(req)


def test_version_and_focused_core_tools() -> None:
    assert __version__ == "0.11.0"
    for required in (
        "memory_maps",
        "trace_session",
        "jni_hook",
        "jni_env_hook",
        "dumps_list",
        "artifact_read",
    ):
        assert required in TransparentProxy.FOCUSED_CORE_TOOLS


def test_adh01_live_bridge_b64_read_mem_and_live_oracle() -> None:
    def fake_send(req: dict) -> dict:
        params = req.get("params", {})
        name = params.get("name")
        args = params.get("arguments", {})
        if name == "memory_read":
            raw = b"\xde\xad\xbe\xef" * 4
            return {
                "result": {
                    "content": [
                        {"type": "text", "text": json.dumps({"ok": True, "b64": base64.b64encode(raw).decode()})}
                    ]
                }
            }
        if name == "script_eval":
            assert args.get("allowCall") is True
            assert args.get("confirm") is True
            return {
                "result": {
                    "content": [
                        {"type": "text", "text": json.dumps({"ok": True, "result": {"outHex": "cafebabe"}})}
                    ]
                }
            }
        return {"result": {"content": [{"type": "text", "text": json.dumps({"ok": True})}]}}

    proxy = TransparentProxy(HostEndpoint("http://127.0.0.1:18088"))
    proxy._client = _FakeClient(fake_send)  # type: ignore[assignment]
    bridge = proxy._build_live_bridge(
        {
            "session": "sess-1",
            "use_live_oracle": True,
            "module": "libtest.so",
            "symbol": "sign_fn",
            "out_size": 4,
        }
    )
    assert bridge.read_mem is not None
    assert bridge.read_mem(0x70001000, 16) == b"\xde\xad\xbe\xef" * 4
    assert bridge.live_oracle is not None
    assert bridge.live_oracle(b"abc", 100, 200, "dev1") == bytes.fromhex("cafebabe")


def test_adh18_vmp_compact_json_over_4096() -> None:
    proxy = TransparentProxy(HostEndpoint("http://127.0.0.1:18088"))
    with patch("adh.stdio.dispatch_vmp_tool", return_value={"ok": True, "blob": "a" * 5000}):
        reply = proxy._handle_vmp_tool(
            {"id": 1, "params": {"arguments": {}}},
            "vmp_analyze_binary",
        )
    text = reply["result"]["content"][0]["text"]
    assert "\n" not in text
    assert json.loads(text)["ok"] is True


def test_vmp_tool_stdout_is_redirected_to_stderr(capsys) -> None:
    proxy = TransparentProxy(HostEndpoint("http://127.0.0.1:18088"))

    def noisy_dispatch(*_args, **_kwargs):
        print("candidate debug output")
        return {"ok": True}

    with patch("adh.stdio.dispatch_vmp_tool", side_effect=noisy_dispatch):
        reply = proxy._handle_vmp_tool(
            {"id": 2, "params": {"arguments": {}}},
            "vmp_analyze_binary",
        )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "candidate debug output" in captured.err
    assert reply["result"]["isError"] is False
    assert json.loads(reply["result"]["content"][0]["text"]) == {"ok": True}
