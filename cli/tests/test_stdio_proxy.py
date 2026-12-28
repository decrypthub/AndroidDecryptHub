"""Stdio concurrency and transport failures, exercised against real local HTTP."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
from http.client import HTTPException, IncompleteRead
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Barrier, Event, Lock, Thread
from types import SimpleNamespace
from urllib.error import HTTPError

import pytest

import adh
from adh.endpoint import HostEndpoint
from adh.http_mcp import MCPHTTPClient, MCPTransportError, probe_endpoint
from adh.stdio import TransparentProxy, serve_stdio


@pytest.fixture
def host():
    state = SimpleNamespace(started=Event(), cancelled=Event(), release=Event(), finished=Event(),
                            calls=[], gets=[], mcp_path="/mcp", health_status=200)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def reply(self, status, value, *, session=None, truncated=False):
            body = json.dumps(value).encode() if value is not None else b""
            self.send_response(status)
            self.send_header("Content-Length", str(len(body) + (10 if truncated else 0)))
            if session:
                self.send_header("Mcp-Session-Id", session)
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def do_GET(self):
            state.gets.append(self.path)
            expected = state.mcp_path.rsplit("/", 1)[0] + "/health"
            # Root is deliberately healthy: a mounted 404 must never fall back here.
            status = state.health_status if self.path == expected else (200 if self.path == "/health" else 404)
            self.reply(status, {"ok": True, "service": "adhd", "version": "fixture"})

        def do_POST(self):
            message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state.calls.append((message, dict(self.headers)))
            if self.path != state.mcp_path:
                self.reply(404, {})
                return
            method = message.get("method")
            if method == "notifications/cancelled":
                state.cancelled.set()
                self.reply(202, None)
                return
            name = message.get("params", {}).get("name")
            if name == "slow":
                state.started.set()
                state.release.wait(5)
                state.finished.set()
            self.reply(200, {"jsonrpc": "2.0", "id": message.get("id"), "result": {"ok": True}},
                       session="fixture-session" if method == "initialize" else None,
                       truncated=name == "truncated")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()
    state.url = f"http://127.0.0.1:{server.server_port}"
    try:
        yield state
    finally:
        state.release.set()
        server.shutdown()
        server.server_close()
        thread.join(3)


def rpc(request_id=1, name="fixture"):
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": name}}


def run_stdio(handler, lines, output, **kwargs):
    failures = []

    def run():
        try:
            serve_stdio(handler, input_stream=lines, output_stream=output, **kwargs)
        except BaseException as exc:
            failures.append(exc)

    thread = Thread(target=run, daemon=True)
    thread.start()
    return thread, failures


def test_cancelled_reaches_http_while_tools_call_is_still_in_flight(host):
    proxy = TransparentProxy(HostEndpoint.from_url(host.url))
    proxy.handle({"jsonrpc": "2.0", "id": "init", "method": "initialize"})
    cancellation = {"jsonrpc": "2.0", "method": "notifications/cancelled",
                    "params": {"requestId": "slow-call", "reason": "fixture"}}

    def lines():
        yield json.dumps(rpc("slow-call", "slow")) + "\n"
        assert host.started.wait(2), "HTTP tools/call did not start"
        yield json.dumps(cancellation) + "\n"

    output = io.StringIO()
    thread, failures = run_stdio(proxy.handle, lines(), output)
    try:
        assert host.cancelled.wait(2), "cancellation was blocked behind tools/call"
        assert not host.finished.is_set(), "cancellation must reach Host before tools/call completes"
    finally:
        host.release.set()
        thread.join(3)
    assert not thread.is_alive() and not failures
    responses = [json.loads(line) for line in output.getvalue().splitlines()]
    assert responses == [{"jsonrpc": "2.0", "id": "slow-call", "result": {"ok": True}}]
    assert [call[0]["method"] for call in host.calls] == ["initialize", "tools/call", "notifications/cancelled"]
    headers = [call[1] for call in host.calls]
    assert len({header["X-Adh-Client-Id"] for header in headers}) == 1
    assert [header.get("Mcp-Session-Id") for header in headers] == [None, "fixture-session", "fixture-session"]


def test_request_saturation_is_bounded_without_blocking_cancellation():
    release, both_started, cancelled = Event(), Event(), Event()
    lock = Lock()
    active = []

    def handler(message):
        if message.get("method") == "notifications/cancelled":
            cancelled.set()
            return None
        with lock:
            active.append(message["id"])
            if len(active) == 2:
                both_started.set()
        release.wait(5)
        return {"jsonrpc": "2.0", "id": message["id"], "result": {}}

    def lines():
        yield json.dumps(rpc(1)) + "\n"
        yield json.dumps(rpc(2)) + "\n"
        assert both_started.wait(2)
        yield json.dumps(rpc("overload")) + "\n"
        yield json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}) + "\n"

    output = io.StringIO()
    thread, failures = run_stdio(handler, lines(), output, max_workers=2)
    try:
        assert cancelled.wait(2), "cancellation lane must be independent of saturated request workers"
        assert sorted(active) == [1, 2]
    finally:
        release.set()
        thread.join(3)
    assert not thread.is_alive() and not failures
    responses = {value["id"]: value for value in map(json.loads, output.getvalue().splitlines())}
    assert set(responses) == {1, 2, "overload"}
    assert responses["overload"]["error"]["code"] == -32000
    assert "not forwarded" in responses["overload"]["error"]["message"]


def test_concurrent_responses_and_parse_errors_use_one_stdout_lock():
    ready = Barrier(8)

    class GuardedOutput(io.StringIO):
        writing = False

        def write(self, value):
            assert not self.writing, "concurrent stdout writers"
            self.writing = True
            try:
                time.sleep(0.002)
                return super().write(value)
            finally:
                self.writing = False

    def handler(message):
        ready.wait(3)
        return {"jsonrpc": "2.0", "id": message["id"], "result": {"text": "中文"}}

    output = GuardedOutput()
    lines = [json.dumps(rpc(i)) + "\n" for i in range(8)] + ["{\n"]
    serve_stdio(handler, input_stream=iter(lines), output_stream=output)
    responses = list(map(json.loads, output.getvalue().splitlines()))
    assert len(responses) == 9
    assert {r["id"] for r in responses if "result" in r} == set(range(8))
    assert [r for r in responses if "error" in r] == [
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}]


def test_truncated_http_body_returns_transport_error_with_original_stdio_request_id(host):
    proxy = TransparentProxy(HostEndpoint.from_url(host.url))
    output = io.StringIO()
    serve_stdio(proxy.handle, input_stream=io.StringIO(json.dumps(rpc("original-id", "truncated")) + "\n"),
                output_stream=output)
    response = json.loads(output.getvalue())
    assert response["id"] == "original-id"
    assert response["error"]["code"] == -32000
    assert "IncompleteRead" in response["error"]["message"]
    assert "execution may continue" in response["error"]["message"]
    assert len(host.calls) == 1, "truncated writes must never be automatically replayed"


@pytest.mark.parametrize("request_id", [0, "unicode-中文", 12.5, None])
@pytest.mark.parametrize("transport_error", [False, True])
@pytest.mark.parametrize("through_proxy", [False, True])
def test_all_error_paths_preserve_valid_request_id(monkeypatch, request_id, transport_error, through_proxy):
    def fail(_message):
        raise MCPTransportError("transport fixture") if transport_error else RuntimeError("unexpected fixture")

    handler = fail
    if through_proxy:
        proxy = TransparentProxy(HostEndpoint.from_url("127.0.0.1:1"))
        monkeypatch.setattr(proxy._client, "send", fail)
        handler = proxy.handle
        direct = handler(rpc(request_id))
        assert direct["id"] == request_id
    output = io.StringIO()
    serve_stdio(handler, input_stream=io.StringIO(json.dumps(rpc(request_id)) + "\n"), output_stream=output)
    response = json.loads(output.getvalue())
    assert response["id"] == request_id
    assert response["error"]["code"] == (-32000 if transport_error else -32603)


def test_failed_notifications_only_report_on_stderr(monkeypatch, capsys):
    proxy = TransparentProxy(HostEndpoint.from_url("127.0.0.1:1"))

    def fail(_message):
        raise RuntimeError("notification fixture")

    monkeypatch.setattr(proxy._client, "send", fail)
    output = io.StringIO()
    serve_stdio(proxy.handle, input_stream=io.StringIO('{"jsonrpc":"2.0","method":"notifications/cancelled"}\n'),
                output_stream=output)
    assert output.getvalue() == ""
    assert "notification fixture" in capsys.readouterr().err


def test_response_serialization_failure_is_correlated():
    output = io.StringIO()
    serve_stdio(lambda _message: {"result": object()},
                input_stream=io.StringIO(json.dumps(rpc("serialization")) + "\n"), output_stream=output)
    response = json.loads(output.getvalue())
    assert response["id"] == "serialization"
    assert response["error"]["code"] == -32603


class Response(io.BytesIO):
    status = 200

    def __init__(self, payload=b'{"jsonrpc":"2.0","id":1,"result":{}}', session=None):
        super().__init__(payload)
        self.headers = {"Mcp-Session-Id": session} if session else {}

    def geturl(self):
        return "http://127.0.0.1:1/mcp"


@pytest.mark.parametrize("error", [IncompleteRead(b"partial", 10), HTTPException("malformed HTTP")])
def test_http_protocol_exceptions_are_normalized(monkeypatch, error):
    def fail(*_args, **_kwargs):
        raise error

    monkeypatch.setattr("adh.http_mcp.urlopen", fail)
    with pytest.raises(MCPTransportError, match="execution may continue") as exc:
        MCPHTTPClient(HostEndpoint.from_url("127.0.0.1:1")).send(rpc())
    assert exc.value.__cause__ is error


def test_truncated_http_error_body_is_also_normalized(monkeypatch):
    class TruncatedBody(io.BytesIO):
        def read(self, *_args):
            raise IncompleteRead(b"partial error", 10)

    def fail(*_args, **_kwargs):
        raise HTTPError("http://127.0.0.1:1/mcp", 502, "fixture", {}, TruncatedBody())

    monkeypatch.setattr("adh.http_mcp.urlopen", fail)
    with pytest.raises(MCPTransportError, match="IncompleteRead"):
        MCPHTTPClient(HostEndpoint.from_url("127.0.0.1:1")).send(rpc())


@pytest.mark.parametrize("payload", [b"not JSON", b'\xff'])
def test_response_decode_errors_are_normalized(monkeypatch, payload):
    monkeypatch.setattr("adh.http_mcp.urlopen", lambda *_a, **_kw: Response(payload))
    with pytest.raises(MCPTransportError, match="invalid JSON"):
        MCPHTTPClient(HostEndpoint.from_url("127.0.0.1:1")).send(rpc())


def test_late_response_cannot_restore_session_after_endpoint_changes(monkeypatch):
    entered, release = Event(), Event()
    client = MCPHTTPClient(HostEndpoint.from_url("127.0.0.1:1"))

    def urlopen(*_args, **_kwargs):
        entered.set()
        assert release.wait(3)
        return Response(session="stale-session")

    monkeypatch.setattr("adh.http_mcp.urlopen", urlopen)
    thread = Thread(target=lambda: client.send(rpc()), daemon=True)
    thread.start()
    try:
        assert entered.wait(2)
        client.update_endpoint(HostEndpoint.from_url("127.0.0.1:2"))
        client.update_endpoint(HostEndpoint.from_url("127.0.0.1:1"))
    finally:
        release.set()
        thread.join(3)
    assert not thread.is_alive()
    assert client.session_id is None


def test_late_response_cannot_overwrite_a_newer_session(monkeypatch):
    entered, release = Event(), Event()
    client = MCPHTTPClient(HostEndpoint.from_url("127.0.0.1:1"))
    client.session_id = "initial-session"

    def urlopen(request, **_kwargs):
        req_id = json.loads(request.data)["id"]
        payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}).encode()
        if req_id == "late":
            entered.set()
            assert release.wait(3)
            return Response(payload=payload, session="stale-session")
        return Response(payload=payload, session="new-session")

    monkeypatch.setattr("adh.http_mcp.urlopen", urlopen)
    thread = Thread(target=lambda: client.send(rpc("late")), daemon=True)
    thread.start()
    try:
        assert entered.wait(2)
        client.send(rpc("new"))
        assert client.session_id == "new-session"
    finally:
        release.set()
        thread.join(3)
    assert not thread.is_alive()
    assert client.session_id == "new-session"


@pytest.mark.parametrize("suffix", ["", "/mcp", "/adh/mcp", "/adh/", "/adh/mcp/", "/nested/adh/mcp"])
def test_health_url_preserves_mcp_mount_prefix(suffix):
    endpoint = HostEndpoint.from_url("http://127.0.0.1:8088" + suffix)
    prefix = "/nested/adh" if suffix.startswith("/nested") else ("/adh" if suffix.startswith("/adh") else "")
    assert endpoint.health_url == "http://127.0.0.1:8088" + prefix + "/health"


def cli_run(tmp_path, *args, input_text=None):
    env = {**os.environ, "ADH_CONFIG_PATH": str(tmp_path / "connections.json"),
           "PYTHONPATH": str(Path(adh.__file__).resolve().parent.parent), "PYTHONIOENCODING": "utf-8"}
    return subprocess.run([sys.executable, "-m", "adh", *args], input=input_text, capture_output=True,
                          text=True, encoding="utf-8", env=env, timeout=10)


@pytest.mark.parametrize("suffix", ["/adh/mcp", "/adh/"])
def test_prefix_mounted_health_passes_connect_and_saved_mcp_startup_gate(host, tmp_path, suffix):
    host.mcp_path = "/adh/mcp"
    result = cli_run(tmp_path, "connect", host.url + suffix, "--json")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["url"] == host.url + "/adh/mcp"
    assert json.loads(result.stdout)["status"] == "online"
    result = cli_run(tmp_path, "mcp", input_text=json.dumps(rpc("mounted")) + "\n")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["id"] == "mounted"
    assert "result" in json.loads(result.stdout)
    assert host.gets == ["/adh/health", "/adh/health"]
    assert len(host.calls) == 1


def test_prefix_failure_never_probes_unrelated_root_health(host, tmp_path):
    host.mcp_path, host.health_status = "/adh/mcp", 404
    endpoint = HostEndpoint.from_url(host.url + "/adh/mcp")
    assert probe_endpoint(endpoint).properties["status"] == "unreachable"
    result = cli_run(tmp_path, "connect", endpoint.mcp_url, "--json")
    assert result.returncode == 1
    assert endpoint.health_url in result.stderr
    assert not (tmp_path / "connections.json").exists()
    result = cli_run(tmp_path, "mcp", "--endpoint", endpoint.mcp_url, input_text="")
    assert result.returncode == 1
    assert endpoint.health_url in result.stderr
    assert host.gets == ["/adh/health"] * 3
    assert host.calls == []


@pytest.mark.parametrize("payload", [b'\xff', b'{"ok":'])
def test_health_decode_failures_report_unreachable(monkeypatch, payload):
    monkeypatch.setattr("adh.http_mcp.urlopen", lambda *_a, **_kw: Response(payload))
    assert probe_endpoint(HostEndpoint.from_url("127.0.0.1:1")).properties["status"] == "unreachable"
