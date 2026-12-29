"""Regression tests for 2026-12-27 code review Batch 4 CLI findings (M45-M56)."""
from __future__ import annotations

import json
import struct
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from adh import cli
from adh.config import clear_endpoints, load_saved_endpoints
from adh.endpoint import HostEndpoint
from adh.http_mcp import MCPHTTPClient, MCPTransportError
from adh.stdio import TransparentProxy


def _make_elf(path: Path, *, e_type: int, base: int = 0x1000, code: bytes = b"\xc0\x03\x5f\xd6", symbol: str = "f") -> Path:
    """Build a tiny ELF64 ARM64 file with one PT_LOAD, .text, .symtab and .strtab."""
    code_off = 0x1000
    strtab = b"\x00" + symbol.encode() + b"\x00"
    name_off = 1
    symtab = b"\x00" * 24 + struct.pack(
        "<IBBHQQ", name_off, (1 << 4) | 2, 0, 1, base, len(code)
    )
    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    sh_name_text = 1
    sh_name_symtab = shstrtab.index(b".symtab")
    sh_name_strtab = shstrtab.index(b".strtab")
    sh_name_shstrtab = shstrtab.index(b".shstrtab")

    sym_off = (code_off + len(code) + 7) & ~7
    str_off = sym_off + len(symtab)
    shstr_off = str_off + len(strtab)
    shoff = (shstr_off + len(shstrtab) + 7) & ~7

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type, 183, 1, base, 64, shoff, 0, 64, 56, 1, 64, 5, 4,
    )
    phdr = struct.pack(
        "<IIQQQQQQ", 1, 5, code_off, base, base, len(code), len(code), 0x1000
    )

    def shdr(name: int, stype: int, flags: int, addr: int, off: int, size: int,
             link: int = 0, info: int = 0, align: int = 1, entsize: int = 0) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ", name, stype, flags, addr, off, size, link, info, align, entsize
        )

    shdrs = b"".join([
        b"\x00" * 64,
        shdr(sh_name_text, 1, 6, base, code_off, len(code), align=4),
        shdr(sh_name_symtab, 2, 0, 0, sym_off, len(symtab), link=3, info=1, align=8, entsize=24),
        shdr(sh_name_strtab, 3, 0, 0, str_off, len(strtab), align=1),
        shdr(sh_name_shstrtab, 3, 0, 0, shstr_off, len(shstrtab), align=1),
    ])
    data = bytearray(shoff + len(shdrs))
    data[0:len(ehdr)] = ehdr
    data[64:64 + len(phdr)] = phdr
    data[code_off:code_off + len(code)] = code
    data[sym_off:sym_off + len(symtab)] = symtab
    data[str_off:str_off + len(strtab)] = strtab
    data[shstr_off:shstr_off + len(shstrtab)] = shstrtab
    data[shoff:shoff + len(shdrs)] = shdrs
    path.write_bytes(bytes(data))
    return path


# ---------------------------------------------------------------------------
# M45: gateway isolates noisy/exiting candidate scripts from JSON-RPC stdout
# ---------------------------------------------------------------------------

def test_m45_gateway_jsonrpc_stays_valid_with_noisy_exiting_candidate(tmp_path: Path, capsys) -> None:
    elf = _make_elf(tmp_path / "tiny_pie.elf", e_type=3, base=0x1000, symbol="f")
    candidate = tmp_path / "candidate.py"
    candidate.write_text(
        "import sys\n"
        "print('IMPORT NOISE')\n"
        "def compute(payload, ts, nonce, device_id):\n"
        "    print('CALL NOISE')\n"
        "    sys.exit(1)\n",
        encoding="utf-8",
    )
    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:1"))
    message = {
        "jsonrpc": "2.0",
        "id": "original-id-m45",
        "method": "tools/call",
        "params": {
            "name": "vmp_verify_oracle",
            "arguments": {
                "binary": str(elf),
                "symbol": "f",
                "candidate_script": str(candidate),
                "candidate_func": "compute",
                "count": 1,
            },
        },
    }
    response = proxy.handle(message)
    assert response["id"] == "original-id-m45"
    assert response["result"]["isError"] is True
    assert "SystemExit" in response["result"]["content"][0]["text"]
    assert capsys.readouterr().out == ""


# ---------------------------------------------------------------------------
# M53: HTTP MCP client validates response id correlation
# ---------------------------------------------------------------------------

@pytest.fixture
def wrong_id_server():
    state = {"response": {"jsonrpc": "2.0", "id": 999, "result": {}}, "status": 200}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            raw = json.dumps(state["response"]).encode()
            self.send_response(state["status"])
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    th = Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        state["url"] = f"http://127.0.0.1:{srv.server_port}"
        yield state
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(3)


@pytest.mark.parametrize(
    "response_id",
    [999, "7", True, None],
)
def test_m53_wrong_or_mistyped_response_id_is_transport_error(wrong_id_server, response_id) -> None:
    wrong_id_server["response"] = {"jsonrpc": "2.0", "id": response_id, "result": {}}
    client = MCPHTTPClient(HostEndpoint.from_url(wrong_id_server["url"]))
    with pytest.raises(MCPTransportError, match="id mismatch"):
        client.send({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}})


def test_m53_missing_id_and_notification_response_rejected(wrong_id_server) -> None:
    wrong_id_server["response"] = {"jsonrpc": "2.0", "result": {}}
    client = MCPHTTPClient(HostEndpoint.from_url(wrong_id_server["url"]))
    with pytest.raises(MCPTransportError, match="missing id"):
        client.send({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}})

    wrong_id_server["response"] = {"jsonrpc": "2.0", "id": None, "result": {}}
    with pytest.raises(MCPTransportError, match="notification"):
        client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    wrong_id_server["response"] = None
    wrong_id_server["status"] = 202
    with pytest.raises(MCPTransportError):
        client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})


def test_m53_mismatched_id_through_proxy_preserves_original_id(wrong_id_server) -> None:
    wrong_id_server["response"] = {"jsonrpc": "2.0", "id": "someone-else", "result": {"ok": True}}
    proxy = TransparentProxy(HostEndpoint.from_url(wrong_id_server["url"]))
    resp = proxy.handle({"jsonrpc": "2.0", "id": "mine", "method": "_adh_mcp_fixture"})
    assert resp["id"] == "mine"
    assert resp["error"]["code"] == -32000
    assert "id mismatch" in resp["error"]["message"]


# ---------------------------------------------------------------------------
# M54: auto-control guard uses real Host snapshot fields
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "snapshot",
    [
        {"ok": True, "revision": 1, "epoch": 2, "hostEpoch": 3, "owner": "ai",
         "holders": [{"resource": "target:s1", "owner": "operator", "paused": False}],
         "uncertainResources": []},
        {"ok": True, "revision": 1, "epoch": 2, "hostEpoch": 3, "owner": "ai",
         "holders": [], "uncertainResources": [{"resource": "target:s1", "operationId": "op1"}]},
        {"ok": True, "revision": 1, "epoch": 2, "hostEpoch": 3, "owner": "operator",
         "holders": [], "uncertainResources": []},
        {"ok": True, "revision": 1, "epoch": 2, "hostEpoch": 3, "owner": "ai",
         "paused": True, "holders": [], "uncertainResources": []},
    ],
)
def test_m54_auto_control_guard_blocks_real_snapshot_fields(snapshot: dict) -> None:
    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:1"), auto_control=True)
    calls: list[dict] = []

    def fake_send(msg: dict) -> dict:
        calls.append(msg)
        if msg["params"]["name"] == "native_hook":
            return {
                "jsonrpc": "2.0", "id": msg["id"],
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": json.dumps(
                        {"ok": False, "code": "CONTROL_REQUIRED", "error": "need _operation"}
                    )}],
                },
            }
        return {
            "jsonrpc": "2.0", "id": msg["id"],
            "result": {"content": [{"type": "text", "text": json.dumps(snapshot)}]},
        }

    proxy._client.send = fake_send  # type: ignore[method-assign]
    res = proxy.handle({
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {"name": "native_hook", "arguments": {"session": "s1"}},
    })
    assert res["result"]["isError"] is True
    assert json.loads(res["result"]["content"][0]["text"])["code"] == "CONTROL_REQUIRED"
    assert [c["params"]["name"] for c in calls] == ["native_hook", "operations"]


# ---------------------------------------------------------------------------
# M55: corrupt connections.json handling
# ---------------------------------------------------------------------------

def test_m55_corrupt_config_clear_backs_up_and_cli_reports_error(tmp_path: Path, monkeypatch, capsys) -> None:
    cfg = tmp_path / "cfg" / "connections.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("{ definitely not json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_saved_endpoints(cfg)

    assert clear_endpoints(cfg) == 0
    assert json.loads(cfg.read_text(encoding="utf-8")) == {"version": 1, "endpoints": []}
    assert list(cfg.parent.glob("connections.json.corrupt*.bak"))

    cfg.write_text("[]", encoding="utf-8")  # valid JSON but unsupported shape
    monkeypatch.setenv("ADH_CONFIG_PATH", str(cfg))
    rc = cli.main(["devices"])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "connection config" in captured.err
    assert "Traceback" not in captured.err

    rc_all = cli.main(["disconnect", "--all"])
    assert rc_all == 0
    assert "removed 0" in capsys.readouterr().out
    assert json.loads(cfg.read_text(encoding="utf-8")) == {"version": 1, "endpoints": []}
