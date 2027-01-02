"""Wave-4 regression tests for Android LiveBridge JNI RPC coercion and _live_oracle VA/arg_template."""
from __future__ import annotations

import json
import struct
from typing import Any

from adh.endpoint import HostEndpoint
from adh.stdio import TransparentProxy
from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench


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


def _make_proxy(handler) -> tuple[TransparentProxy, _FakeClient]:
    proxy = TransparentProxy(HostEndpoint.from_url("http://127.0.0.1:18088"), auto_control=False, profile="focused")
    fake = _FakeClient(handler)
    proxy._client = fake  # type: ignore[assignment]
    return proxy, fake


def test_rpc_call_java_coerces_primitive_args_and_typed_return_values() -> None:
    seen_calls: list[dict[str, Any]] = []

    def handler(req: dict[str, Any]) -> dict[str, Any]:
        args = req["params"]["arguments"]
        seen_calls.append(args)
        m = args["method"]
        if m == "checkFlag":
            # Real synchronous java_call nested envelope returning Java boolean false
            return _ok_tool(
                {
                    "ok": True,
                    "result": {
                        "className": args["className"],
                        "method": m,
                        "returnType": "boolean",
                        "result": "false",
                    },
                },
                req["id"],
            )
        if m == "signBytes":
            # Real synchronous java_call nested envelope returning byte[] with resultHex + $bytesHex:
            return _ok_tool(
                {
                    "ok": True,
                    "result": {
                        "className": args["className"],
                        "method": m,
                        "returnType": "[B",
                        "result": "$bytesHex:deadbeef0102",
                        "resultHex": "deadbeef0102",
                        "resultBytes": 6,
                    },
                },
                req["id"],
            )
        if m == "signEmpty":
            # Detached java_call returning empty byte[]
            return _ok_tool(
                {
                    "ok": True,
                    "call": {
                        "state": "done",
                        "result": {
                            "returnType": "[B",
                            "result": "$bytesHex:",
                            "resultHex": "",
                            "resultBytes": 0,
                        },
                    },
                },
                req["id"],
            )
        if m == "getOptional":
            # Non-String return type returning "null" -> must coerce to None
            return _ok_tool(
                {
                    "ok": True,
                    "result": {
                        "returnType": "[B",
                        "result": "null",
                    },
                },
                req["id"],
            )
        if m == "getLiteralNullString":
            # String return type returning "null" stays "null"
            return _ok_tool(
                {
                    "ok": True,
                    "result": {
                        "returnType": "java.lang.String",
                        "result": "null",
                    },
                },
                req["id"],
            )
        if m == "computeInt":
            return _ok_tool(
                {
                    "ok": True,
                    "result": {
                        "returnType": "int",
                        "result": "-42",
                    },
                },
                req["id"],
            )
        raise AssertionError(f"unexpected method {m}")

    proxy, _ = _make_proxy(handler)
    bridge = proxy._build_live_bridge({"session": "s-jni"})
    assert bridge.rpc_call is not None

    # 1. Input coercion: raw ARM64 unsigned 64-bit register values -> boolean, signed int/short/byte/long, char, NULL ref
    r_flag = bridge.rpc_call(
        {
            "kind": "jni",
            "class": "com/demo/Guard",
            "method": "checkFlag",
            "sig": "(ZISBJCLjava/lang/String;)Z",
            "args": [
                1,                      # boolean -> True
                0xFFFFFFFF,             # int -> -1
                0xFFFF,                 # short -> -1
                0xFF,                   # byte -> -1
                0xFFFFFFFFFFFFFFFE,     # long -> -2
                0x41,                   # char -> 'A'
                0,                      # NULL jobject handle -> None
                0xDEADBEEF,             # extra vararg reg truncated by param_list
            ],
        }
    )
    assert seen_calls[0]["params"] == "boolean,int,short,byte,long,char,java.lang.String"
    assert seen_calls[0]["args"] == [True, -1, -1, -1, -2, "A", None]
    # Return coercion: Java "false" must become Python False (not truthy string "false"!)
    assert r_flag["ok"] is True
    assert r_flag["ret"] is False
    assert r_flag["result"] is False

    # 2. byte[] return via nested resultHex + $bytesHex:
    r_bytes = bridge.rpc_call(
        {
            "kind": "jni",
            "class": "com/demo/Guard",
            "method": "signBytes",
            "sig": "([B)[B",
            "args": [{"type": "bytes", "hex": "010203"}],
        }
    )
    assert r_bytes["ok"] is True
    assert r_bytes["result"] == {"type": "bytes", "hex": "deadbeef0102"}

    # 3. Empty byte[] via detached call
    r_empty = bridge.rpc_call(
        {
            "kind": "jni",
            "class": "com/demo/Guard",
            "method": "signEmpty",
            "sig": "()[B",
            "detach": True,
            "args": [],
        }
    )
    assert r_empty["ok"] is True
    assert r_empty["result"] == {"type": "bytes", "hex": ""}

    # 4. "null" return on non-String returnType -> None; on java.lang.String -> "null"
    r_null = bridge.rpc_call(
        {"kind": "jni", "class": "com/demo/Guard", "method": "getOptional", "sig": "()[B", "args": []}
    )
    assert r_null["ok"] is True
    assert r_null["result"] is None

    r_str_null = bridge.rpc_call(
        {"kind": "jni", "class": "com/demo/Guard", "method": "getLiteralNullString", "sig": "()Ljava/lang/String;", "args": []}
    )
    assert r_str_null["ok"] is True
    assert r_str_null["result"] == "null"

    # 5. int return coerced from "-42" -> -42
    r_int = bridge.rpc_call(
        {"kind": "jni", "class": "com/demo/Guard", "method": "computeInt", "sig": "()I", "args": []}
    )
    assert r_int["ok"] is True
    assert r_int["result"] == -42


def test_emu_workbench_jni_boolean_false_and_byte_array_end_to_end() -> None:
    def handler(req: dict[str, Any]) -> dict[str, Any]:
        args = req["params"]["arguments"]
        if args["method"] == "isDebug":
            assert args["args"] == [False, -5]
            return _ok_tool(
                {"ok": True, "result": {"returnType": "boolean", "result": "false"}},
                req["id"],
            )
        if args["method"] == "getKey":
            return _ok_tool(
                {
                    "ok": True,
                    "result": {
                        "returnType": "[B",
                        "result": "$bytesHex:00112233",
                        "resultHex": "00112233",
                        "resultBytes": 4,
                    },
                },
                req["id"],
            )
        raise AssertionError(f"unexpected call {req}")

    proxy, _ = _make_proxy(handler)
    bridge = proxy._build_live_bridge({"session": "s-emu"})
    wb = Arm64EmuWorkbench(rpc_call=bridge.rpc_call, enable_patch_overlay=False)
    env_ptr = wb.setup_jni_env()
    cls_h = wb.jni_register_object(("class", "com/demo/Sec"))

    # CallStaticBooleanMethod (slot 117, offset 117*8 = 0x3a8) with (false=0, -5=0xFFFFFFFFFFFFFFFB)
    mid_bool = wb.jni_register_object(("method", "com/demo/Sec", "isDebug", "(ZI)Z"))
    code_va = 0x23000000
    wb.uc.mem_map(code_va, 4096)
    # ldr x9, [x0]; ldr x9, [x9, #0x3a8]; br x9
    wb.uc.mem_write(code_va, struct.pack("<III", 0xF9400009, 0xF941D529, 0xD61F0120))
    res_bool = wb.run_call(code_va, [env_ptr, cls_h, mid_bool, 0, 0xFFFFFFFFFFFFFFFB], scan_aes_schedules=False)
    assert res_bool["completed"] is True
    assert res_bool["returnX0"] == 0, "Java boolean false MUST marshal to x0=0, not 1!"

    # CallStaticObjectMethod (slot 114, offset 114*8 = 0x390) returning byte[]
    mid_bytes = wb.jni_register_object(("method", "com/demo/Sec", "getKey", "()[B"))
    code_va2 = 0x23001000
    wb.uc.mem_map(code_va2, 4096)
    wb.uc.mem_write(code_va2, struct.pack("<III", 0xF9400009, 0xF941C929, 0xD61F0120))
    res_bytes = wb.run_call(code_va2, [env_ptr, cls_h, mid_bytes], scan_aes_schedules=False)
    assert res_bytes["completed"] is True
    assert wb._jni_objects.get(res_bytes["returnX0"]) == bytearray(bytes.fromhex("00112233"))


def test_live_oracle_supports_hex_va_symbol_and_custom_arg_template() -> None:
    seen: list[dict[str, Any]] = []

    def handler(req: dict[str, Any]) -> dict[str, Any]:
        assert req["params"]["name"] == "script_eval"
        args = req["params"]["arguments"]
        seen.append(args)
        return _ok_tool({"ok": True, "result": {"outHex": "aabbccdd"}}, req["id"])

    # 1. Module-relative hex VA offset + custom 4-arg template
    proxy, _ = _make_proxy(handler)
    bridge = proxy._build_live_bridge(
        {
            "session": "s-ora",
            "use_live_oracle": True,
            "module": "libvmp.so",
            "symbol": "0x12340",
            "out_size": 4,
            "arg_template": [
                {"type": "int", "value": 7},
                "$payload_ptr",
                "$payload_len",
                "$out_ptr",
            ],
        }
    )
    assert bridge.live_oracle is not None
    out = bridge.live_oracle(b"ABC", 1700000000, 99, "dev-x")
    assert out == bytes.fromhex("aabbccdd")
    assert len(seen) == 1
    code = seen[0]["code"]
    s_args = seen[0]["args"]
    assert "adh.mod.base" in code
    assert "adh.ptr.add" in code
    assert s_args["symbolIsAddr"] is True
    assert s_args["symbolAddr"] == "0x12340"
    assert s_args["module"] == "libvmp.so"
    assert s_args["callArgs"] == [
        7,
        {"type": "bytes", "hex": "414243"},
        3,
        {"type": "outbuf", "size": 4},
    ]
    assert s_args["outBufIdx"] == 0

    # 2. Integer absolute 64-bit VA without module + placeholder dict syntax
    seen.clear()
    bridge_abs = proxy._build_live_bridge(
        {
            "session": "s-ora",
            "use_live_oracle": True,
            "symbol": 0x7000012340,
            "out_size": 16,
            "arg_template": [
                {"placeholder": "$device_id"},
                {"placeholder": "$ts"},
                {"placeholder": "$nonce"},
                {"placeholder": "$out_ptr"},
            ],
        }
    )
    assert bridge_abs.live_oracle is not None
    out2 = bridge_abs.live_oracle(b"hi", 12345, 67890, "dev-z")
    assert out2 == bytes.fromhex("aabbccdd")
    assert seen[0]["args"]["symbolIsAddr"] is True
    assert seen[0]["args"]["symbolAddr"] == "0x7000012340"
    assert seen[0]["args"]["callArgs"] == [
        {"type": "cstr", "value": "dev-z"},
        12345,
        67890,
        {"type": "outbuf", "size": 16},
    ]
