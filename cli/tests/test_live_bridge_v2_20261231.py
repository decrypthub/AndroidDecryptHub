"""Phase 3 tests for Android CLI LiveBridge v2, Mode-0 fallback, Sysroot auto-pull & Live RPC boundaries."""
from __future__ import annotations

import base64
import hashlib
import json
import struct
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

from adh import selfupdate
from adh.endpoint import HostEndpoint
from adh.stdio import TransparentProxy
from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench
from decrypthub_vmp_core.mcp_tools import VMP_TOOL_NAMES, vmp_tool_definitions
from decrypthub_vmp_core.os.android.linker import AndroidSysrootLinker


class _FakeClient:
    def __init__(self, handler) -> None:
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def send(self, req: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(req)
        return self._handler(req)


def _ok_tool(payload: dict[str, Any], req_id: Any = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {"content": [{"type": "text", "text": json.dumps(payload)}]},
    }


def _err_tool(payload: dict[str, Any], req_id: Any = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {"isError": True, "content": [{"type": "text", "text": json.dumps(payload)}]},
    }


def _make_proxy(handler) -> tuple[TransparentProxy, _FakeClient]:
    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:18088"), auto_control=False, profile="focused")
    fake = _FakeClient(handler)
    proxy._client = fake  # type: ignore[assignment]
    return proxy, fake


def test_read_mem_primary_and_mode0_oop_read_fallback() -> None:
    oop_mem = {
        0x70001000: b"MODE0_OOP_OK" + b"\xAB" * (4096 - 12),
        0x70020000: bytes((i % 251 for i in range(81920))),
    }
    fail_injected = [False]
    raise_injected = [False]

    def handler(req: dict[str, Any]) -> dict[str, Any]:
        params = req["params"]
        name = params["name"]
        args = params["arguments"]
        if name == "memory_read":
            if raise_injected[0]:
                raise RuntimeError("agent socket closed")
            if fail_injected[0]:
                return _err_tool({"ok": False, "error": "agent detached"}, req["id"])
            raw = b"\xDE\xAD\xBE\xEF" * 4
            return _ok_tool({"ok": True, "b64": base64.b64encode(raw).decode()}, req["id"])
        if name == "runtime_diagnostics" and args.get("action") == "oop_read":
            assert args.get("session") == "sess-m0"
            va = int(args["addr"], 0)
            sz = int(args["size"])
            assert sz <= 65536
            for base, blob in oop_mem.items():
                if base <= va < base + len(blob):
                    off = va - base
                    chunk = blob[off : off + sz]
                    return _ok_tool(
                        {
                            "session": "sess-m0",
                            "via": "device-oop",
                            "base64": base64.b64encode(chunk).decode(),
                            "hex": chunk.hex(),
                        },
                        req["id"],
                    )
            return _err_tool({"ok": False, "error": "oop unmapped"}, req["id"])
        raise AssertionError(f"unexpected tool call: {req}")

    proxy, fake = _make_proxy(handler)
    bridge = proxy._build_live_bridge({"session": "sess-m0"})
    assert bridge.read_mem is not None

    # 1. Fast injected memory_read primary path
    assert bridge.read_mem(0x70001000, 16) == b"\xDE\xAD\xBE\xEF" * 4
    assert [c["params"]["name"] for c in fake.calls] == ["memory_read"]

    # 2. Injected memory_read returns error -> automatic Mode-0 oop_read fallback
    fake.calls.clear()
    fail_injected[0] = True
    got = bridge.read_mem(0x70001000, 12)
    assert got == b"MODE0_OOP_OK"
    assert [c["params"]["name"] for c in fake.calls] == ["memory_read", "runtime_diagnostics"]
    assert fake.calls[1]["params"]["arguments"] == {
        "action": "oop_read",
        "addr": "0x70001000",
        "size": 12,
        "session": "sess-m0",
    }

    # 3. Transport exception on memory_read + >64 KiB read chunks cleanly via Mode-0 oop_read
    fake.calls.clear()
    raise_injected[0] = True
    big = bridge.read_mem(0x70020000, 81920)
    assert big == oop_mem[0x70020000]
    oop_calls = [c for c in fake.calls if c["params"]["name"] == "runtime_diagnostics"]
    assert len(oop_calls) == 2
    assert oop_calls[0]["params"]["arguments"]["size"] == 65536
    assert oop_calls[1]["params"]["arguments"]["size"] == 16384

    # 4. Both injected and Mode-0 fail -> returns None
    assert bridge.read_mem(0x99990000, 64) is None


def test_read_mem_batch_coalescing_and_partial_failure_fallback() -> None:
    # Build 20 contiguous 4 KiB pages at 0x70000000 + a distant page at 0x50000000
    # Leave page 0x70002000 unmapped in the partial-failure subtest
    base_pages: dict[int, bytes] = {}
    for i in range(20):
        va = 0x70000000 + i * 4096
        base_pages[va] = bytes([0x10 + i]) * 4096
    base_pages[0x50000000] = b"\xEE" * 4096
    unmapped_pages: set[int] = set()

    def handler(req: dict[str, Any]) -> dict[str, Any]:
        params = req["params"]
        if params["name"] == "memory_read":
            va = int(params["arguments"]["addr"], 0)
            sz = int(params["arguments"]["size"])
            out = bytearray()
            cur = va
            end = va + sz
            while cur < end:
                page = cur & ~0xFFF
                if page in unmapped_pages or page not in base_pages:
                    return _err_tool({"ok": False, "error": f"unmapped {hex(page)}"}, req["id"])
                off = cur - page
                take = min(4096 - off, end - cur)
                out.extend(base_pages[page][off : off + take])
                cur += take
            return _ok_tool({"ok": True, "b64": base64.b64encode(bytes(out)).decode()}, req["id"])
        return _err_tool({"ok": False, "error": "oop unavailable"}, req["id"])

    proxy, fake = _make_proxy(handler)
    bridge = proxy._build_live_bridge({"session": "s-batch"})
    assert bridge.read_mem_batch is not None

    # 1. 4 adjacent 4 KiB pages -> coalesced into EXACTLY 1 memory_read RPC!
    four_ranges = [(0x70000000 + i * 4096, 4096) for i in range(4)]
    res4 = bridge.read_mem_batch(four_ranges)
    assert len(res4) == 4
    for i in range(4):
        assert res4[i] == base_pages[0x70000000 + i * 4096]
    assert len(fake.calls) == 1
    assert fake.calls[0]["params"]["arguments"]["addr"] == "0x70000000"
    assert fake.calls[0]["params"]["arguments"]["size"] == 16384

    # 2. 17 adjacent 4 KiB pages -> coalesced into 2 RPCs (64 KiB + 4 KiB)!
    fake.calls.clear()
    seventeen = [(0x70000000 + i * 4096, 4096) for i in range(17)]
    res17 = bridge.read_mem_batch(seventeen)
    assert all(res17[i] == base_pages[0x70000000 + i * 4096] for i in range(17))
    assert len(fake.calls) == 2
    assert [c["params"]["arguments"]["size"] for c in fake.calls] == [65536, 4096]

    # 3. Unsorted + non-adjacent distant ranges preserve exact original result alignment!
    fake.calls.clear()
    mixed = [
        (0x70003000, 4096),
        (0x50000000, 4096),
        (0x70001000, 4096),
        (0x70000000, 4096),
    ]
    res_mixed = bridge.read_mem_batch(mixed)
    assert res_mixed[0] == base_pages[0x70003000]
    assert res_mixed[1] == base_pages[0x50000000]
    assert res_mixed[2] == base_pages[0x70001000]
    assert res_mixed[3] == base_pages[0x70000000]
    # Distant 0x50000000 = 1 RPC; nearby 0x70000000..0x70003000 (gap 4 KiB bridged) = 1 RPC -> 2 RPCs total!
    assert len(fake.calls) == 2

    # 4. Partial failure inside coalesced group falls back cleanly to per-range reads!
    fake.calls.clear()
    unmapped_pages.add(0x70002000)
    res_partial = bridge.read_mem_batch(four_ranges)
    assert res_partial[0] == base_pages[0x70000000]
    assert res_partial[1] == base_pages[0x70001000]
    assert res_partial[2] is None
    assert res_partial[3] == base_pages[0x70003000]


def test_list_maps_pagination_and_mode0_oop_maps_fallback() -> None:
    page0 = [
        {"start": "0x70000000", "end": "0x70010000", "perms": "r--p", "offset": "0x0", "path": "/apex/com.android.runtime/lib64/bionic/libc.so"},
        {"start": "0x70010000", "end": "0x70090000", "perms": "r-xp", "offset": "0x10000", "path": "/apex/com.android.runtime/lib64/bionic/libc.so"},
    ]
    page1 = [
        {"start": "0x71000000", "end": "0x71020000", "perms": "r-xp", "offset": "0x0", "path": "/data/app/demo/lib/arm64/libtarget.so"},
    ]
    oop_lines_p0 = [
        "70000000-70010000 r--p 00000000 fd:01 101 /apex/com.android.runtime/lib64/bionic/libc.so",
    ]
    oop_lines_p1 = [
        "71000000-71020000 r-xp 00000000 fd:02 202 /data/app/demo/lib/arm64/libtarget.so",
    ]
    fail_memory_maps = [False]

    def handler(req: dict[str, Any]) -> dict[str, Any]:
        params = req["params"]
        name = params["name"]
        args = params["arguments"]
        if name == "memory_maps":
            if fail_memory_maps[0]:
                return _err_tool({"ok": False, "error": "agent offline"}, req["id"])
            assert args.get("summary") is False
            assert args.get("limit") == 512
            if args.get("offset", 0) == 0:
                return _ok_tool({"ok": True, "regions": page0, "truncated": True, "nextOffset": 2}, req["id"])
            return _ok_tool({"ok": True, "regions": page1, "truncated": False}, req["id"])
        if name == "runtime_diagnostics" and args.get("action") == "oop_maps":
            if args.get("offset", 0) == 0:
                return _ok_tool({"via": "device-oop", "lines": oop_lines_p0, "truncated": True, "nextOffset": 1}, req["id"])
            return _ok_tool({"via": "device-oop", "lines": oop_lines_p1, "truncated": False}, req["id"])
        raise AssertionError(f"unexpected tool call: {req}")

    proxy, fake = _make_proxy(handler)
    bridge = proxy._build_live_bridge({"session": "s-maps"})
    assert bridge.list_maps is not None

    # 1. Paginated memory_maps primary path
    rows = bridge.list_maps()
    assert len(rows) == 3
    assert rows[0] == {
        "start": 0x70000000,
        "end": 0x70010000,
        "perms": "r--p",
        "offset": 0,
        "path": "/apex/com.android.runtime/lib64/bionic/libc.so",
    }
    assert rows[2]["path"] == "/data/app/demo/lib/arm64/libtarget.so"
    assert [c["params"]["arguments"]["offset"] for c in fake.calls] == [0, 2]

    # 2. Mode-0 oop_maps fallback (with raw /proc/<pid>/maps line parsing + pagination)
    fake.calls.clear()
    fail_memory_maps[0] = True
    oop_rows = bridge.list_maps()
    assert len(oop_rows) == 2
    assert oop_rows[0]["start"] == 0x70000000
    assert oop_rows[0]["path"] == "/apex/com.android.runtime/lib64/bionic/libc.so"
    assert oop_rows[1]["start"] == 0x71000000
    assert oop_rows[1]["perms"] == "r-xp"
    assert [c["params"]["name"] for c in fake.calls] == ["memory_maps", "runtime_diagnostics", "runtime_diagnostics"]


def test_rpc_call_native_java_jni_and_live_oracle() -> None:
    def handler(req: dict[str, Any]) -> dict[str, Any]:
        params = req["params"]
        name = params["name"]
        args = params["arguments"]
        if name == "script_eval":
            assert args.get("allowCall") is True
            assert args.get("confirm") is True
            s_args = args.get("args") or {}
            # Legacy live_oracle path
            if "payloadHex" in s_args:
                return _ok_tool({"ok": True, "result": {"outHex": "11223344"}}, req["id"])
            # Generic native rpc_call path
            assert s_args["module"] == "libsign.so"
            assert s_args["symbol"] == "native_hmac"
            assert s_args["callArgs"] == [
                {"type": "bytes", "hex": "68656c6c6f"},
                5,
                {"type": "cstr", "value": "dev-1"},
                {"type": "outbuf", "size": 16},
            ]
            return _ok_tool(
                {
                    "ok": True,
                    "result": {
                        "ret": 16,
                        "retHex": "0x10",
                        "outBufs": [{"hex": "aabbccdd" * 4}],
                    },
                },
                req["id"],
            )
        if name == "java_call":
            if args["method"] == "getSecret":
                assert args["className"] == "com.example.SignUtil"
                assert args["params"] == "java.lang.String,byte[],int"
                assert args["args"] == ["uid1", {"$bytesHex": "deadbeef"}, 7]
                return _ok_tool({"ok": True, "result": "LIVE_SIG_OK"}, req["id"])
            return _ok_tool({"ok": True, "result": 42}, req["id"])
        if name == "object_invoke":
            assert args["className"] == "com.example.AppCtx"
            assert args["field"] == "INSTANCE"
            assert args["method"] == "getDeviceToken"
            return _ok_tool({"ok": True, "result": "OBJ_TOK_99"}, req["id"])
        raise AssertionError(f"unexpected tool call: {req}")

    proxy, _ = _make_proxy(handler)
    bridge = proxy._build_live_bridge(
        {
            "session": "s-rpc",
            "use_live_oracle": True,
            "module": "libsign.so",
            "symbol": "sign_v1",
            "out_size": 4,
        }
    )
    assert bridge.rpc_call is not None
    assert bridge.live_oracle is not None

    # 1. Native rpc_call via script_eval adh.call
    nat_res = bridge.rpc_call(
        {
            "kind": "native",
            "module": "libsign.so",
            "symbol": "native_hmac",
            "args": [
                {"type": "bytes", "hex": b"hello".hex()},
                5,
                {"type": "cstr", "value": "dev-1"},
                {"type": "outbuf", "size": 16},
            ],
        }
    )
    assert nat_res["ok"] is True
    assert nat_res["ret"] == 16
    assert nat_res["retHex"] == "0x10"
    assert nat_res["outMemWrites"] == [{"argIndex": 3, "offset": 0, "hex": "aabbccdd" * 4}]

    # 2. JNI rpc_call with slash class name, JNI signature, bytes arg, and extra varargs register values
    jni_res = bridge.rpc_call(
        {
            "kind": "jni",
            "op": "CallStaticObjectMethod",
            "class": "com/example/SignUtil",
            "method": "getSecret",
            "sig": "(Ljava/lang/String;[BI)Ljava/lang/String;",
            "args": ["uid1", {"type": "bytes", "hex": "deadbeef"}, 7, 0x9999, 0x8888],
        }
    )
    assert jni_res == {"ok": True, "ret": "LIVE_SIG_OK", "result": "LIVE_SIG_OK", "outMemWrites": []}

    # 3. Instance no-arg Java method with static holder field -> object_invoke
    obj_res = bridge.rpc_call(
        {
            "kind": "java",
            "className": "com.example.AppCtx",
            "field": "INSTANCE",
            "method": "getDeviceToken",
        }
    )
    assert obj_res == {"ok": True, "ret": "OBJ_TOK_99", "result": "OBJ_TOK_99", "outMemWrites": []}

    # 4. End-to-end Arm64EmuWorkbench JNI Live RPC fallback integration
    wb = Arm64EmuWorkbench(rpc_call=bridge.rpc_call, enable_patch_overlay=False)
    env_ptr = wb.setup_jni_env()
    cls_h = wb.jni_register_object(("class", "com/example/SignUtil"))
    mid = wb.jni_register_object(("method", "com/example/SignUtil", "getSecret", "(Ljava/lang/String;[BI)Ljava/lang/String;"))
    s_arg = wb.jni_register_object("uid1")
    b_arg = wb.jni_register_object(bytearray(bytes.fromhex("deadbeef")))
    # Call (*env)->CallStaticObjectMethod(env, cls_h, mid, s_arg, b_arg, 7) -> slot 114 (offset 114*8 = 912 = 0x390)
    code_va = 0x22000000
    wb.uc.mem_map(code_va, 4096)
    # ldr x9, [x0]; ldr x9, [x9, #0x390]; br x9
    wb.uc.mem_write(code_va, struct.pack("<III", 0xF9400009, 0xF941C929, 0xD61F0120))
    run_res = wb.run_call(code_va, [env_ptr, cls_h, mid, s_arg, b_arg, 7], scan_aes_schedules=False)
    assert run_res["completed"] is True
    assert wb._jni_objects.get(run_res["returnX0"]) == "LIVE_SIG_OK"

    # 5. Legacy live_oracle remains 100% intact
    assert bridge.live_oracle(b"payload", 123, 456, "dev0") == bytes.fromhex("11223344")


def test_pull_module_canonical_apex_path_and_sysroot_cache(monkeypatch, tmp_path: Path) -> None:
    sysroot_dir = tmp_path / "sysroot_android"
    monkeypatch.setenv("DECRYPTHUB_SYSROOT_DIR", str(sysroot_dir))

    fake_libc = b"\x7fELF" + b"\x02\x01\x01\x00" + (b"\x55" * 120) + (b"\xAA" * 120)
    fake_sha = hashlib.sha256(fake_libc).hexdigest()
    fs_paths_seen: list[str] = []

    def handler(req: dict[str, Any]) -> dict[str, Any]:
        params = req["params"]
        name = params["name"]
        args = params["arguments"]
        if name == "memory_maps":
            return _ok_tool(
                {
                    "ok": True,
                    "truncated": False,
                    "regions": [
                        {
                            "start": "0x7f00000000",
                            "end": "0x7f00100000",
                            "perms": "r--p",
                            "offset": "0x0",
                            "path": "/apex/com.android.runtime/lib64/bionic/libc.so",
                        },
                        {
                            "start": "0x7f00200000",
                            "end": "0x7f00240000",
                            "perms": "r--p",
                            "offset": "0x0",
                            "path": "/apex/com.android.runtime/lib64/bionic/libm.so",
                        },
                    ],
                },
                req["id"],
            )
        if name == "fs_read":
            assert args["mode"] == "artifact"
            fs_paths_seen.append(args["path"])
            # Reject /system/lib64/libc.so symlink just like real O_NOFOLLOW on Android!
            if args["path"].startswith("/system/"):
                return _err_tool({"ok": False, "error": "ELOOP: O_NOFOLLOW refused symlink"}, req["id"])
            return _ok_tool(
                {
                    "ok": True,
                    "path": args["path"],
                    "size": len(fake_libc),
                    "truncated": False,
                    "base64Omitted": "full file is a Host artifact",
                    "artifact": {"sha256": fake_sha, "size": len(fake_libc), "complete": True},
                },
                req["id"],
            )
        if name == "artifact_read":
            assert args["sha"] == fake_sha
            off = int(args.get("offset", 0))
            chunk = fake_libc[off : off + 128]
            nxt = off + len(chunk)
            return _ok_tool(
                {
                    "ok": True,
                    "sha256": fake_sha,
                    "offset": off,
                    "length": len(chunk),
                    "nextOffset": nxt,
                    "more": nxt < len(fake_libc),
                    "format": "base64",
                    "data": base64.b64encode(chunk).decode(),
                },
                req["id"],
            )
        raise AssertionError(f"unexpected tool call: {req}")

    proxy, fake = _make_proxy(handler)
    bridge = proxy._build_live_bridge({"session": "s-pull"})
    assert bridge.pull_module is not None

    # 1. Request symlink path `/system/lib64/libc.so` -> must resolve canonical `/apex/.../libc.so` via list_maps()!
    pulled = bridge.pull_module("/system/lib64/libc.so")
    assert pulled == fake_libc
    assert fs_paths_seen == ["/apex/com.android.runtime/lib64/bionic/libc.so"]
    cached_file = sysroot_dir / "libc.so"
    assert cached_file.is_file()
    assert cached_file.read_bytes() == fake_libc

    # 2. Second pull (even completely offline with broken client!) serves from local sysroot cache with 0 RPCs!
    fake.calls.clear()

    def offline_handler(req: dict[str, Any]) -> dict[str, Any]:
        raise AssertionError(f"offline cache hit must not issue RPC: {req}")

    offline_proxy, _ = _make_proxy(offline_handler)
    offline_bridge = offline_proxy._build_live_bridge({"session": "s-pull"})
    assert offline_bridge.pull_module is not None
    assert offline_bridge.pull_module("libc.so") == fake_libc

    # 3. AndroidSysrootLinker integrates cleanly with LiveBridge.pull_module
    linker = AndroidSysrootLinker(api_level=34, pull_module=offline_bridge.pull_module)
    assert linker._find_library("libc.so") == cached_file.resolve()


def test_pull_module_http_module_dump_fallback(monkeypatch, tmp_path: Path) -> None:
    sysroot_dir = tmp_path / "sysroot_http"
    monkeypatch.setenv("DECRYPTHUB_SYSROOT_DIR", str(sysroot_dir))
    fake_libz = b"\x7fELF" + b"\x02\x01\x01\x00" + (b"\x77" * 96)
    fake_sha = hashlib.sha256(fake_libz).hexdigest()
    dump_requests: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            pass

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path == "/api/module/dump":
                dump_requests.append(body)
                payload = {"sha256": fake_sha, "size": len(fake_libz), "module": body["name"]}
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path == "/mcp":
                params = body.get("params") or {}
                tname = params.get("name")
                if tname == "artifact_read" and params["arguments"].get("sha") == fake_sha:
                    reply = _ok_tool(
                        {
                            "ok": True,
                            "format": "base64",
                            "data": base64.b64encode(fake_libz).decode(),
                            "more": False,
                        },
                        body["id"],
                    )
                else:
                    reply = _err_tool({"ok": False, "error": "fs_read unavailable"}, body["id"])
                raw = json.dumps(reply).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    th = Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        proxy = TransparentProxy(HostEndpoint.from_url(f"http://127.0.0.1:{srv.server_port}"))
        bridge = proxy._build_live_bridge({"session": "s-http"})
        assert bridge.pull_module is not None
        got = bridge.pull_module("libz.so")
        assert got == fake_libz
        assert dump_requests == [{"name": "libz.so", "session": "s-http"}]
        assert (sysroot_dir / "libz.so").read_bytes() == fake_libz
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(3)


def test_android_schema_isolation_9_tools_and_editable_selfupdate_guard(monkeypatch) -> None:
    # 1. Exact 9 VMP tools and zero iOS schema leakage on platform="android"
    assert len(VMP_TOOL_NAMES) == 9
    defs = vmp_tool_definitions(platform="android")
    assert len(defs) == 9
    assert {t["name"] for t in defs} == set(VMP_TOOL_NAMES)

    for tool in defs:
        props = (tool.get("inputSchema") or {}).get("properties") or {}
        assert "bundleId" not in props
        assert "processGeneration" not in props
        assert "pid" not in props

    by_name = {t["name"]: t for t in defs}
    assert "session" in by_name["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
    assert "session" in by_name["vmp_emu_run"]["inputSchema"]["properties"]

    # 2. Focused & Full TransparentProxy tools/list expose all 9 tools with Android schema isolation
    def fake_send(req: dict[str, Any]) -> dict[str, Any]:
        if req.get("method") == "tools/list":
            return {"jsonrpc": "2.0", "id": req["id"], "result": {"tools": [{"name": "quick_triage", "description": "Triage", "inputSchema": {"type": "object"}}]}}
        return _ok_tool({"ok": True}, req.get("id"))

    for prof in ("full", "focused"):
        proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:18088"), profile=prof)
        proxy._client = _FakeClient(fake_send)  # type: ignore[assignment]
        listed = proxy.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
        vmp_listed = {t["name"]: t for t in listed if t["name"] in VMP_TOOL_NAMES}
        assert set(vmp_listed) == set(VMP_TOOL_NAMES)
        for vtool in vmp_listed.values():
            props = (vtool.get("inputSchema") or {}).get("properties") or {}
            assert "bundleId" not in props
            assert "processGeneration" not in props
            assert "pid" not in props

    # 3. adh/selfupdate.py respects editable install protection from pkg_updater.py
    ran_subproc = [False]
    monkeypatch.setattr(selfupdate.subprocess, "run", lambda *a, **kw: ran_subproc.__setitem__(0, True))
    ok, msg = selfupdate.run_upgrade("editable")
    assert ok is False
    assert "editable" in msg.lower()
    assert ran_subproc[0] is False
