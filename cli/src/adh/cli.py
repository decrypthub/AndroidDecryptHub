from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import uuid
from collections.abc import Sequence

from . import __version__
from .config import clear_endpoints, config_path, load_saved_endpoints, remove_endpoint, save_endpoint
from .endpoint import DEFAULT_PORT, HostEndpoint
from .host_manager import (
    find_host_layout,
    host_status,
    mcp_client_config,
    read_host_logs,
    start_host,
    stop_host,
    update_host,
)
from .http_mcp import MCPHTTPClient, MCPTransportError, probe_endpoint
from .selfupdate import (
    cached_update_status,
    check_for_update,
    current_vmp_core_version,
    detect_install_method,
    maybe_auto_update,
    mcp_update_notice,
    run_upgrade,
)
from .stdio import (
    TransparentProxy,
    _vmp_core_runtime_info,
    configure_stdio_utf8,
    serve_stdio,
)
from .status import inventory
from decrypthub_vmp_core.mcp_tools import VMP_TOOL_NAMES, vmp_tool_definitions

PROBE_TIMEOUT = 3.0
DEFAULT_CONNECT = f"127.0.0.1:{DEFAULT_PORT}"


def build_parser() -> argparse.ArgumentParser:
    # Disable argparse prefix abbreviation (`allow_abbrev=False`) across root and every subparser:
    # otherwise `--host http://127.0.0.1:18088` silently abbreviates to `--host-dir=...` on `adh mcp`
    # and falls back to the default `:8088` endpoint!
    parser = argparse.ArgumentParser(
        prog="adh",
        description="AndroidDecryptHub connection & MCP gateway for Host ADH Daemon",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"adh {__version__}")
    sub = parser.add_subparsers(dest="command")

    def add_sub(name: str, **kwargs: object) -> argparse.ArgumentParser:
        kwargs.setdefault("allow_abbrev", False)
        return sub.add_parser(name, **kwargs)

    connect = add_sub("connect", help="save and probe a Host ADH Daemon address")
    connect.add_argument("endpoint", nargs="?", default=DEFAULT_CONNECT, help=f"host address (default {DEFAULT_CONNECT})")
    connect.add_argument("--timeout", type=float, default=PROBE_TIMEOUT)
    connect.add_argument("--force", action="store_true", help="save even when unreachable")
    connect.add_argument("--json", action="store_true")

    disconnect = add_sub("disconnect", help="remove a saved Host address")
    disconnect.add_argument("endpoint", nargs="?")
    disconnect.add_argument("--all", action="store_true")

    devices = add_sub("devices", help="list saved Host daemons")
    devices.add_argument("--json", action="store_true")
    devices.add_argument("--endpoint", "--host", dest="endpoint", action="append", default=[])

    status = add_sub("status", help="read-only service and target inventory for desktop Agents")
    status.add_argument("--endpoint", "--host", dest="endpoint", action="append", default=[])
    status.add_argument("--timeout", type=float, default=PROBE_TIMEOUT)
    status.add_argument("--json", action="store_true")

    tools = add_sub("tools", help="list the Host's real MCP tools and argument schemas")
    tools.add_argument("--endpoint", "--host", dest="endpoint")
    tools.add_argument("--json", action="store_true")

    mcp = add_sub("mcp", help="stdio MCP proxy to Host POST /mcp")
    mcp.add_argument("--endpoint", "--host", dest="endpoint", help="override saved Host address for this run")
    mcp.add_argument("--auto-start", action="store_true", help="start a local Host ADH Daemon automatically if unreachable")
    mcp.add_argument("--host-dir", help="explicit Host directory when using --auto-start")
    mcp.add_argument("--data-dir", help="explicit ADH_DATA_DIR when using --auto-start")
    mcp.add_argument("--lan-only", action="store_true", help="start local Host with ADH_LAN_ONLY=1 when using --auto-start")
    mcp.add_argument("--focused", action="store_true", help="expose curated core tools + adh_find_tools to reduce LLM tool context overhead")
    mcp.add_argument("--profile", choices=["full", "focused"], help="MCP tool exposure profile (overrides ADH_MCP_PROFILE)")
    mcp.add_argument("--no-auto-control", action="store_true", help="disable automatic single-agent snapshot injection on CONTROL_REQUIRED")
    mcp.add_argument("--no-auto-update", action="store_true", help="skip background PyPI/mirror update check during MCP startup")

    update_p = add_sub("update", help="check or upgrade adh CLI and decrypthub-vmp-core via PyPI/mirrors")
    update_p.add_argument("--check-only", action="store_true", help="only check for newer versions without installing")
    update_p.add_argument("--yes", "-y", action="store_true", help="upgrade without interactive confirmation")
    update_p.add_argument("--json", action="store_true")

    host = add_sub("host", help="manage a local Host ADH Daemon (start/stop/status/logs/restart-target/update)")
    host.add_argument("action", choices=["start", "stop", "status", "logs", "restart-target", "update"])
    host.add_argument("--check", action="store_true", help="for `host update`, only check for a newer Host release")
    host.add_argument("--no-restart", action="store_true", help="for `host update`, stage the new Host without restarting")
    host.add_argument("--port", type=int, default=None, help=f"local Host port (default {DEFAULT_PORT}; `host stop`/`status` reuse the managed port from host-state.json when omitted)")
    host.add_argument("--host-dir", help="path to extracted Host bundle or AndroidDecryptHub repo")
    host.add_argument("--data-dir", help="override ADH_DATA_DIR")
    host.add_argument("--lan-only", action="store_true", help="start Host with ADH_LAN_ONLY=1")
    host.add_argument("--force", action="store_true", help="for `host stop`, stop a verified unmanaged ADH Daemon listening on --port")
    host.add_argument("--reconnect", metavar="SERIAL", help="for `host start`, explicitly reconnect ADB device SERIAL after Host is online")
    host.add_argument("--package", metavar="PKG", help="for `host restart-target`, package name to cold-restart and wait for injected session")
    host.add_argument("--device-id", dest="device_id", metavar="UUID", help="for `host restart-target`, pin target authenticated deviceId (fail-closed on multi-device hosts)")
    host.add_argument("--connection-id", dest="connection_id", metavar="ID", help="for `host restart-target`, pin target active connectionId")
    host.add_argument("--serial", metavar="SERIAL", help="for `host restart-target`, pin target connected ADB serial (fail-closed on multi-device hosts)")
    host.add_argument("--endpoint", "--host", dest="endpoint", help="for `host restart-target`, override saved Host endpoint")
    host.add_argument("--operator", action="store_true", help="for `host restart-target`, send ADH_OPERATOR_TOKEN")
    host.add_argument("--release", action="store_true", help="for `host restart-target --operator`, release host control back to AI after restart (before --claim)")
    host.add_argument("--claim", action="store_true", help="for `host restart-target`, also claim Runtime controller on the fresh session")
    host.add_argument("--timeout", type=float, default=15.0)
    host.add_argument("--lines", type=int, default=50, help="log lines for `host logs`")
    host.add_argument("--json", action="store_true")

    doctor = add_sub("doctor", help="check local Host, CLI, updates, and print ready-to-paste MCP client config")
    doctor.add_argument("--endpoint", "--host", dest="endpoint", action="append", default=[])
    doctor.add_argument("--port", type=int, default=DEFAULT_PORT)
    doctor.add_argument("--host-dir", help="explicit Host directory to inspect")
    doctor.add_argument("--mcp-config", action="store_true", help="print only the ready-to-paste mcpServers JSON")
    doctor.add_argument("--auto-start", action="store_true", help="include --auto-start in generated MCP config")
    doctor.add_argument("--focused", action="store_true", help="include --focused in generated MCP config for compact core tool listing")
    doctor.add_argument("--json", action="store_true")

    call = add_sub("call", help="call one Host MCP tool")
    call.add_argument("tool_name")
    call.add_argument("--arguments", default="{}", metavar="JSON")
    call.add_argument("--endpoint", "--host", dest="endpoint")
    call.add_argument("--json", action="store_true")
    call.add_argument("--unwrap", "-u", action="store_true", help="unwrap MCP content[0].text and print the parsed tool JSON directly")
    call.add_argument("--operation", help="explicit operation control metadata as JSON")
    call.add_argument("--auto-control", action="store_true", help="fetch current control snapshot once and attach _operation automatically for write tools")
    call.add_argument("--operator", action="store_true", help="use ADH_OPERATOR_TOKEN explicitly")

    run = add_sub("run", help="observe current control once and submit a durable tool operation")
    run.add_argument("tool_name")
    run.add_argument("--arguments", default="{}")
    run.add_argument("--task-id")
    run.add_argument("--idempotency-key")
    run.add_argument("--timeout-ms", type=int, default=120000)
    run.add_argument("--endpoint", "--host", dest="endpoint")
    run.add_argument("--operator", action="store_true")
    run.add_argument("--json", action="store_true")

    tasks = add_sub("tasks", help="query/control persistent Host tasks and operations")
    tasks.add_argument("action", choices=["create", "list", "get", "pause", "resume", "cancel", "complete"])
    tasks.add_argument("id", nargs="?")
    tasks.add_argument("--task-id")
    tasks.add_argument("--title", default="analysis")
    tasks.add_argument("--include-result", action="store_true")
    tasks.add_argument("--limit", type=int, default=50)
    tasks.add_argument("--offset", type=int, default=0)
    tasks.add_argument("--endpoint", "--host", dest="endpoint")
    tasks.add_argument("--operator", action="store_true")
    tasks.add_argument("--json", action="store_true")

    control = add_sub("control", help="read state versions, recover an expired Runtime lease, or transfer operator control")
    control.add_argument("action", choices=["snapshot", "takeover", "release", "resolve", "hold", "recover"])
    control.add_argument("--session")
    control.add_argument("--resource")
    control.add_argument("--device", dest="device_id", help="for `control recover`: one-shot resolve unresolved device/Host resources on this deviceId")
    control.add_argument("--all", dest="recover_all", action="store_true", help="for `control recover`: inspect and resolve all uncertain/held Host & device resources in one shot")
    control.add_argument("--disposition", choices=["retain", "cleanup"], default="retain",
                         help="for `control recover`: retain existing hooks/evidence (default) or cleanup")
    control.add_argument("--revision", type=int)
    control.add_argument("--epoch", type=int)
    control.add_argument("--host-epoch", type=int)
    control.add_argument("--acknowledge", action="store_true")
    control.add_argument("--endpoint", "--host", dest="endpoint")
    control.add_argument("--operator", action="store_true")
    control.add_argument("--release", action="store_true",
                         help="for `control recover --operator`: after recover completes, release target control back to AI and establish a fresh AI recover lease (avoids CONTROL_HELD then STALE_CONTROL)")
    control.add_argument("--json", action="store_true")

    analyze_bin = add_sub("analyze-binary", help="run local PC-side offline ELF/Mach-O VMP & crypto static indexer (x30 dispatchers, white-box LUTs, syscalls)")
    analyze_bin.add_argument("path", help="local ELF (.so) or Mach-O ARM64 binary path")
    analyze_bin.add_argument("--json", action="store_true")

    analyze_trace = add_sub("analyze-trace", help="run local PC-side VMP trace analysis (dispatcher/LUT folding, memory-aware backward slice, or diff)")
    analyze_trace.add_argument("path", help="local JSONL/JSON trace path")
    analyze_trace.add_argument("--mode", choices=["vmp", "slice", "diff"], default="vmp")
    analyze_trace.add_argument("--other", dest="other_path", help="second trace path for --mode diff")
    analyze_trace.add_argument("--register", help="seed register (x0..x30/sp or v0..v31 with --track-simd) for --mode slice")
    analyze_trace.add_argument("--mem-addr", help="seed memory address (hex) for --mode slice")
    analyze_trace.add_argument("--mem-size", type=int, default=8)
    analyze_trace.add_argument("--before-seq", type=int)
    analyze_trace.add_argument("--max-scan", type=int, default=16384)
    analyze_trace.add_argument("--include-address-deps", action="store_true")
    analyze_trace.add_argument("--track-simd", action="store_true", help="track NEON/ARMv8-crypto vector registers in --mode slice")
    analyze_trace.add_argument("--json", action="store_true")

    emu_run = add_sub("emu-run", help="execute an ARM64 function offline in Unicorn with optional VMP trace & live AES key-schedule scanning")
    emu_run.add_argument("path", help="local ELF (.so) or Mach-O ARM64 binary path")
    emu_run.add_argument("target", help="symbol name or hex address to invoke")
    emu_run.add_argument("--args", default="[]", help="JSON list of integer register args x0..x7")
    emu_run.add_argument("--max-insns", type=int, default=2000000)
    emu_run.add_argument("--va-space", choices=["auto", "runtime", "file"], default="auto",
                         help="address space for hex target when imageSlide != 0 (default: auto)")
    emu_run.add_argument("--trace-out", help="optional JSONL output path for recorded instructions")
    emu_run.add_argument("--record-mem", action="store_true", help="record memory reads/writes in --trace-out")
    emu_run.add_argument("--tracer-pid", type=int, default=0)
    emu_run.add_argument("--json", action="store_true")
    return parser


def _resolve_saved(override: str | None) -> HostEndpoint:
    if override:
        return HostEndpoint.from_url(override)
    saved = load_saved_endpoints()
    if len(saved) == 1:
        return saved[0]
    if not saved:
        raise SystemExit("adh: no saved host; run `adh connect 127.0.0.1:8088`")
    raise SystemExit(
        "adh: multiple saved hosts; pass --endpoint <url>\n"
        + "\n".join(f"  {item.mcp_url}" for item in saved)
    )


def _format_update_notice(probed: HostEndpoint) -> str | None:
    update = probed.properties.get("update")
    if not isinstance(update, dict) or update.get("available") is not True:
        return None
    latest = update.get("latest")
    if not latest:
        return None
    current = update.get("current") or probed.properties.get("version") or "unknown"
    url = update.get("releaseUrl") or "https://github.com/decrypthub/AndroidDecryptHub/releases/latest"
    return f"adh: Host update available ({current} -> {latest}): {url}"


def _cmd_connect(args: argparse.Namespace) -> int:
    endpoint = HostEndpoint.from_url(args.endpoint)
    probed = probe_endpoint(endpoint, timeout=args.timeout)
    status = probed.properties.get("status")
    if status != "online" and not args.force:
        print(f"adh: unreachable {probed.health_url} (need Host ADH Daemon on :{DEFAULT_PORT})", file=sys.stderr)
        return 1
    added = save_endpoint(endpoint)
    payload = {
        "url": probed.mcp_url,
        "status": status,
        "saved": True,
        "added": added,
        "config": str(config_path()),
        "service": probed.properties.get("service"),
        "version": probed.properties.get("version"),
        "agents": probed.properties.get("agents"),
        "mcp_tools": probed.properties.get("mcp_tools"),
    }
    if probed.properties.get("update"):
        payload["update"] = probed.properties["update"]
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        state = "online" if status == "online" else "saved (offline)"
        print(f"adh: {state} {probed.base_url}")
        print(f"  mcp {probed.mcp_url}")
        print(f"  config {config_path()}")
        notice = _format_update_notice(probed)
        if notice:
            print(f"  {notice}")
    return 0


def _cmd_disconnect(args: argparse.Namespace) -> int:
    if args.all:
        n = clear_endpoints()
        print(f"adh: removed {n} saved host(s)")
        return 0
    if not args.endpoint:
        print("adh: disconnect needs an address or --all", file=sys.stderr)
        return 2
    if remove_endpoint(args.endpoint):
        print(f"adh: removed {HostEndpoint.from_url(args.endpoint).mcp_url}")
        return 0
    print("adh: address not saved", file=sys.stderr)
    return 1


def _cmd_devices(args: argparse.Namespace) -> int:
    saved = [HostEndpoint.from_url(value) for value in args.endpoint] if args.endpoint else load_saved_endpoints()
    rows = [probe_endpoint(item) for item in saved]
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "url": item.mcp_url,
                        "status": item.properties.get("status"),
                        "service": item.properties.get("service"),
                        "version": item.properties.get("version"),
                        "agents": item.properties.get("agents"),
                    }
                    for item in rows
                ],
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    if not rows:
        print("adh: no saved hosts. `adh connect 127.0.0.1:8088`")
        return 0
    for item in rows:
        status = item.properties.get("status") or "unknown"
        extra = item.properties.get("service") or ""
        print(f"{status:12} {item.base_url}  {extra}".rstrip())
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    endpoints = [HostEndpoint.from_url(value) for value in args.endpoint] if args.endpoint else load_saved_endpoints()
    data = inventory(endpoints, timeout=args.timeout, source="explicit" if args.endpoint else "saved")
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def _cmd_tools(args: argparse.Namespace) -> int:
    endpoint = _resolve_saved(args.endpoint)
    try:
        response = MCPHTTPClient(endpoint, timeout=10.0).send({"jsonrpc": "2.0", "id": "adh-tools", "method": "tools/list", "params": {}})
        result = response.get("result") if isinstance(response, dict) and "error" not in response else None
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            print("adh: invalid tools/list response", file=sys.stderr)
            return 1
        host_tools = TransparentProxy._merge_vmp_tools(list(result["tools"]))
        merged = {**result, "tools": host_tools}
        print(json.dumps(merged, ensure_ascii=False, indent=2))
        return 0
    except MCPTransportError as exc:
        print(f"adh: {exc}", file=sys.stderr)
        return 1


def _cmd_mcp(args: argparse.Namespace) -> int:
    endpoint = _resolve_saved(args.endpoint)
    probed = probe_endpoint(endpoint)
    if probed.properties.get("status") != "online" and getattr(args, "auto_start", False):
        if endpoint.host in ("127.0.0.1", "localhost", "::1"):
            started = start_host(
                port=endpoint.port,
                host_dir=getattr(args, "host_dir", None),
                data_dir=getattr(args, "data_dir", None),
                lan_only=bool(getattr(args, "lan_only", False)),
            )
            if started.get("ok"):
                print(
                    f"adh: started local Host on {started.get('endpoint')} (pid={started.get('pid')})",
                    file=sys.stderr,
                )
                probed = probe_endpoint(endpoint)
            else:
                print(f"adh: auto-start failed: {started.get('error')}", file=sys.stderr)
    if probed.properties.get("status") != "online":
        print(f"adh: host unreachable {endpoint.health_url}", file=sys.stderr)
        return 1
    notice = _format_update_notice(probed)
    if notice:
        print(notice, file=sys.stderr)
    if not getattr(args, "no_auto_update", False) and not os.environ.get("PYTEST_CURRENT_TEST"):
        threading.Thread(
            target=maybe_auto_update,
            kwargs={"force": False, "allow_upgrade": False, "stream": sys.stderr},
            daemon=True,
        ).start()
    env_profile = os.environ.get("ADH_MCP_PROFILE", "").strip().lower()
    if getattr(args, "profile", None):
        profile = args.profile
    elif getattr(args, "focused", False):
        profile = "focused"
    elif env_profile in ("full", "focused"):
        profile = env_profile
    else:
        profile = "full"
    auto_control = not bool(getattr(args, "no_auto_control", False))
    serve_stdio(TransparentProxy(endpoint, auto_control=auto_control, profile=profile).handle)
    return 0


def _cmd_host(args: argparse.Namespace) -> int:
    if args.action == "start":
        result = start_host(
            port=args.port if args.port is not None else DEFAULT_PORT,
            host_dir=args.host_dir,
            data_dir=args.data_dir,
            lan_only=args.lan_only,
            timeout=args.timeout,
        )
        if result.get("ok") and args.reconnect:
            ep = HostEndpoint.from_url(result["endpoint"])
            try:
                client = MCPHTTPClient(ep)
                resp = client.send(
                    {
                        "jsonrpc": "2.0",
                        "id": "adh-host-reconnect",
                        "method": "tools/call",
                        "params": {
                            "name": "devices",
                            "arguments": {"action": "connect", "transport": "adb", "serial": args.reconnect},
                        },
                    }
                )
                text = (resp or {}).get("result", {}).get("content", [{}])[0].get("text", "")
                parsed = json.loads(text) if text else {}
                result["reconnect"] = parsed if isinstance(parsed, dict) else {"raw": text}
            except Exception as exc:
                result["reconnect"] = {"ok": False, "serial": args.reconnect, "error": str(exc)}
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif result.get("ok"):
            if result.get("alreadyRunning"):
                print(f"adh: Host already running on {result['endpoint']} (v{result.get('version') or '?'})")
            else:
                print(
                    f"adh: Host started on {result['endpoint']} (pid={result.get('pid')}, "
                    f"v{result.get('version') or '?'}, tools={result.get('mcpTools')})"
                )
                print(f"  data {result.get('dataDir')}")
                print(f"  log  {result.get('logFile')}")
            if args.reconnect:
                rc = result.get("reconnect") or {}
                if rc.get("ok"):
                    print(f"  device connected: {args.reconnect} (deviceId={rc.get('deviceId') or '?'})")
                else:
                    print(f"  device reconnect failed ({args.reconnect}): {rc.get('error') or 'unknown'}", file=sys.stderr)
            elif not result.get("alreadyRunning"):
                print("  note devices do not auto-reconnect; pass `--reconnect <serial>` or run `devices(action=\"connect\")`")
        else:
            print(f"adh: {result.get('error')}", file=sys.stderr)
            if result.get("logTail"):
                print(result["logTail"], file=sys.stderr)
        return 0 if result.get("ok") else 1

    if args.action == "stop":
        result = stop_host(port=args.port, force=args.force)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif result.get("stopped"):
            kind = "unmanaged Host (--force)" if result.get("unmanaged") else "managed Host"
            print(f"adh: stopped {kind} (pid={result.get('pid')})")
        else:
            print(f"adh: {result.get('message') or result.get('error')}", file=sys.stderr if not result.get("ok") else sys.stdout)
        return 0 if result.get("ok") else 1

    if args.action == "restart-target":
        pkg = (args.package or "").strip()
        if not pkg:
            print("adh: `host restart-target` requires --package <packageName>", file=sys.stderr)
            return 2
        endpoint = _resolve_saved(args.endpoint)
        timeout_ms = max(5000, int(args.timeout * 1000)) if args.timeout > 15.0 else 60000
        try:
            client = MCPHTTPClient(endpoint, timeout=max(30.0, timeout_ms / 1000.0 + 15.0), operator=bool(args.operator))
            tool_args = {"package": pkg, "forceRestart": True, "autoScope": True, "triage": False, "timeoutMs": timeout_ms}
            if getattr(args, "device_id", None):
                tool_args["deviceId"] = args.device_id.strip()
            if getattr(args, "connection_id", None):
                tool_args["connectionId"] = args.connection_id.strip()
            if getattr(args, "serial", None):
                tool_args["serial"] = args.serial.strip()
            snapshot = _operation_rpc(client, {"action": "snapshot", "tool": "analyze_app", "arguments": tool_args})
            if snapshot.get("ok") is False:
                print(json.dumps(snapshot, ensure_ascii=False, indent=2))
                return 1
            snapshot_resource = snapshot.get("resource") or "host"
            call_args = {
                **tool_args,
                "_operation": {
                    "expectedRevision": snapshot["revision"],
                    "controlEpoch": snapshot["epoch"],
                    "hostEpoch": snapshot["hostEpoch"],
                },
            }
            resp = client.send(
                {
                    "jsonrpc": "2.0",
                    "id": "adh-restart-target",
                    "method": "tools/call",
                    "params": {"name": "analyze_app", "arguments": call_args},
                }
            )
            text = (resp or {}).get("result", {}).get("content", [{}])[0].get("text", "")
            parsed = json.loads(text) if text else {"ok": False, "error": "empty analyze_app reply"}
            if not isinstance(parsed, dict):
                parsed = {"ok": False, "error": str(parsed)}

            warnings: list[str] = []
            restart_ok = bool(parsed.get("ok"))
            phases = parsed.get("phases") if isinstance(parsed.get("phases"), dict) else {}
            if not restart_ok and parsed.get("session"):
                launch_ok = isinstance(phases.get("launch"), dict) and phases["launch"].get("ok") is True
                scope_ok = not isinstance(phases.get("scope"), dict) or phases["scope"].get("ok") is not False
                failed_core = [k for k in ("scope", "launch") if isinstance(phases.get(k), dict) and phases[k].get("ok") is False]
                if launch_ok and scope_ok and not failed_core:
                    restart_ok = True
                    non_fatal = [k for k, v in phases.items() if k not in ("scope", "launch") and isinstance(v, dict) and v.get("ok") is False]
                    for name in non_fatal:
                        detail = phases[name].get("error") or phases[name].get("detail")
                        warnings.append(f"non-fatal {name} phase failed after target restart: {detail}")

            steps: dict[str, dict] = {
                "restart": {
                    "ok": restart_ok,
                    **({"session": parsed.get("session")} if parsed.get("session") else {}),
                    **({"pid": parsed.get("pid")} if parsed.get("pid") is not None else {}),
                    **({"process": parsed.get("process")} if parsed.get("process") else {}),
                    **({"elapsedMs": parsed.get("elapsedMs")} if parsed.get("elapsedMs") is not None else {}),
                    **({"error": parsed.get("error")} if not restart_ok and parsed.get("error") else {}),
                }
            }
            release_ok = True
            if restart_ok and args.operator and getattr(args, "release", False):
                r_snap = _operation_rpc(client, {"action": "snapshot", "resource": snapshot_resource})
                if r_snap.get("ok") is False:
                    parsed["release"] = r_snap
                    release_ok = False
                else:
                    rel = _operation_rpc(
                        client,
                        {
                            "action": "release",
                            "resource": snapshot_resource,
                            "_operation": {
                                "expectedRevision": r_snap["revision"],
                                "controlEpoch": r_snap["epoch"],
                                "hostEpoch": r_snap["hostEpoch"],
                            },
                        },
                    )
                    parsed["release"] = rel
                    release_ok = isinstance(rel, dict) and rel.get("ok") is True
                    if release_ok and isinstance(rel.get("staleControllers"), list) and rel["staleControllers"]:
                        stale_hint = rel.get("hint") or "active runtime session(s) have stale handles after release; run capture_controls(action='recover')"
                        warnings.append(str(stale_hint))
                steps["release"] = {
                    "ok": release_ok,
                    **({"resource": snapshot_resource} if snapshot_resource else {}),
                    **({"error": parsed["release"].get("error")} if isinstance(parsed.get("release"), dict) and not release_ok and parsed["release"].get("error") else {}),
                }
            elif restart_ok and args.operator and not getattr(args, "release", False):
                warnings.append(f"control ({snapshot_resource}) was taken over by --operator (paused for AI); pass --release or run `adh control release --resource {snapshot_resource} --operator` to resume AI writes")

            claim_ok = True
            if restart_ok and release_ok and parsed.get("session") and args.claim:
                sid = parsed["session"]
                claim_client = (
                    MCPHTTPClient(endpoint, timeout=max(30.0, timeout_ms / 1000.0 + 15.0), operator=False)
                    if (args.operator and getattr(args, "release", False))
                    else client
                )
                c_args = {"action": "claim", "session": sid}
                c_snap = _operation_rpc(claim_client, {"action": "snapshot", "tool": "capture_controls", "arguments": c_args})
                if c_snap.get("ok") is False:
                    parsed["claim"] = c_snap
                    claim_ok = False
                else:
                    c_resp = claim_client.send(
                        {
                            "jsonrpc": "2.0",
                            "id": "adh-restart-claim",
                            "method": "tools/call",
                            "params": {
                                "name": "capture_controls",
                                "arguments": {
                                    **c_args,
                                    "_operation": {
                                        "expectedRevision": c_snap["revision"],
                                        "controlEpoch": c_snap["epoch"],
                                        "hostEpoch": c_snap["hostEpoch"],
                                    },
                                },
                            },
                        }
                    )
                    ctext = (c_resp or {}).get("result", {}).get("content", [{}])[0].get("text", "")
                    claim_parsed = json.loads(ctext) if ctext else {"ok": False, "error": "empty claim reply"}
                    parsed["claim"] = claim_parsed
                    claim_ok = isinstance(claim_parsed, dict) and claim_parsed.get("ok") is True
                steps["claim"] = {
                    "ok": claim_ok,
                    **({"error": parsed["claim"].get("error")} if isinstance(parsed.get("claim"), dict) and not claim_ok and parsed["claim"].get("error") else {}),
                }
            parsed["steps"] = steps
            if warnings:
                parsed["warnings"] = warnings
            parsed["ok"] = bool(restart_ok and release_ok and claim_ok)
            if not parsed["ok"] and not parsed.get("error"):
                if not restart_ok:
                    parsed["error"] = steps["restart"].get("error") or "target restart failed"
                elif not release_ok:
                    parsed["error"] = steps.get("release", {}).get("error") or "host control release failed after restart"
                elif not claim_ok:
                    parsed["error"] = steps.get("claim", {}).get("error") or "controller claim failed after restart"
        except (MCPTransportError, json.JSONDecodeError) as exc:
            print(f"adh: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(parsed, ensure_ascii=False, indent=2))
        elif isinstance(parsed, dict) and parsed.get("ok"):
            print(
                f"adh: restarted {pkg} -> session={parsed.get('session')} "
                f"pid={parsed.get('pid')} process={parsed.get('process')} ({parsed.get('elapsedMs')}ms)"
            )
            for warn in parsed.get("warnings") or []:
                print(f"  warning: {warn}", file=sys.stderr)
        else:
            err = parsed.get("error") if isinstance(parsed, dict) else str(parsed)
            print(f"adh: restart-target failed for {pkg}: {err or 'unknown error'}", file=sys.stderr)
        return 0 if isinstance(parsed, dict) and parsed.get("ok") else 1

    if args.action == "update":
        result = update_host(
            port=args.port,
            host_dir=args.host_dir,
            check_only=bool(getattr(args, "check", False)),
            force=bool(getattr(args, "force", False)),
            restart=not bool(getattr(args, "no_restart", False)),
            timeout=args.timeout,
        )
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif not result.get("ok"):
            print(f"adh: host update failed: {result.get('error')}", file=sys.stderr)
        elif result.get("upToDate") and not result.get("updated"):
            print(f"adh: Host is already up to date ({result.get('current') or result.get('latest')})")
        elif result.get("checkedOnly"):
            print(f"adh: Host update available: {result.get('current') or '?'} -> {result.get('latest')} ({result.get('asset')})")
            print(f"  release {result.get('releaseUrl')}")
        else:
            print(f"adh: Host v{result.get('latest')} installed to {result.get('hostDir')} (sha256 verified)")
            if result.get("restarted"):
                print("  restarted local Host daemon")
            elif result.get("restartDeferredReason"):
                print(f"  note: {result['restartDeferredReason']}")
        return 0 if result.get("ok") else 1

    if args.action == "logs":
        result = read_host_logs(lines=args.lines)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            if not result.get("ok"):
                print(f"adh: no host log at {result.get('logFile')}", file=sys.stderr)
                return 1
            print(result.get("content", ""))
        return 0 if result.get("ok") else 1

    result = host_status(port=args.port)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        state = "online" if result["online"] else "offline"
        managed = f" managed pid={result['managedPid']}" if result["managed"] else ""
        ver = f" v{result['version']} ({result['mcpTools']} MCP tools)" if result["online"] else ""
        print(f"adh: Host {state} at {result['endpoint']}{ver}{managed}")
        print(f"  log  {result['logFile']}")
    return 0 if result["online"] else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    saved = load_saved_endpoints()
    explicit = [HostEndpoint.from_url(v) for v in args.endpoint] if args.endpoint else []
    target_url = explicit[0].base_url if explicit else (saved[0].base_url if len(saved) == 1 else None)
    cfg = mcp_client_config(
        target_url if explicit else None,
        auto_start=args.auto_start,
        focused=bool(getattr(args, "focused", False)),
    )
    if args.mcp_config:
        print(json.dumps(cfg, ensure_ascii=False, indent=2))
        return 0

    local_host = host_status(port=args.port)
    layout = find_host_layout(args.host_dir)
    inv_targets = explicit if explicit else saved
    inv_source = "explicit" if explicit else "saved"
    inv = inventory(inv_targets, timeout=PROBE_TIMEOUT, source=inv_source)
    cli_upd = cached_update_status()
    host_upd = local_host.get("update") if isinstance(local_host.get("update"), dict) else {}
    upd_notice = mcp_update_notice(
        host_version=local_host.get("version"),
        host_latest=host_upd.get("latest") if host_upd.get("available") else None,
        host_release_url=host_upd.get("releaseUrl"),
    )
    vmp_info = _vmp_core_runtime_info()
    report = {
        "cliVersion": __version__,
        "vmpCoreVersion": current_vmp_core_version(),
        "vmpCore": {
            "coreSourceDir": vmp_info["coreSourceDir"],
            "coreVersion": vmp_info["coreVersion"],
            "nativeAvailable": vmp_info["nativeAvailable"],
            **({"nativeLibPath": vmp_info["nativeLibPath"]} if vmp_info.get("nativeLibPath") else {}),
            **({"nativeHint": vmp_info["nativeHint"]} if vmp_info.get("nativeHint") else {}),
        },
        "cliUpdate": cli_upd,
        **({"updateNotice": upd_notice} if upd_notice is not None else {}),
        "configFile": str(config_path()),
        "savedHosts": [item.mcp_url for item in saved],
        "localHost": local_host,
        "detectedHostLayout": (
            {
                "nodeBin": str(layout.node_bin),
                "daemonDir": str(layout.daemon_dir),
                "source": layout.source,
            }
            if layout
            else None
        ),
        "inventory": inv,
        "mcpConfig": cfg,
    }
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    print(f"adh doctor — CLI v{__version__} · decrypthub-vmp-core v{current_vmp_core_version()}")
    print(f"  local Host : {'online' if local_host['online'] else 'offline'} ({local_host['endpoint']})"
          + (f" v{local_host['version']} · {local_host['mcpTools']} MCP tools" if local_host['online'] else ""))
    if layout:
        print(f"  Host files : {layout.daemon_dir} ({layout.source})")
    else:
        print("  Host files : not detected (set ADH_HOST_DIR or run `adh host update`)")
    print(f"  saved Host : {', '.join(item.mcp_url for item in saved) or '(none — run `adh connect 127.0.0.1:8088`)'}")
    print(f"  live apps  : {len(inv.get('targets', []))}")
    if isinstance(local_host.get("update"), dict) and local_host["update"].get("available"):
        upd = local_host["update"]
        print(f"  host update: {upd.get('current')} -> {upd.get('latest')} (run `adh host update` · {upd.get('releaseUrl')})")
    if upd_notice is not None:
        print(f"  notice     : {upd_notice['summary']}")
    print("\nMCP client config (Cursor / Claude Desktop / Codex):")
    print(json.dumps(cfg, ensure_ascii=False, indent=2))
    return 0


def _cmd_call(args: argparse.Namespace) -> int:
    try:
        arguments = json.loads(args.arguments)
    except json.JSONDecodeError as exc:
        print(f"adh: --arguments must be a JSON object: {exc}", file=sys.stderr)
        return 2
    if not isinstance(arguments, dict):
        print("adh: --arguments must be a JSON object", file=sys.stderr)
        return 2
    has_local_batch = (
        args.tool_name == "batch_ops"
        and isinstance(arguments.get("steps"), list)
        and any(
            isinstance(st, dict)
            and isinstance(st.get("tool"), str)
            and (st["tool"].strip() in VMP_TOOL_NAMES or st["tool"].strip() == "adh_find_tools")
            for st in arguments["steps"]
        )
    )
    if args.tool_name in VMP_TOOL_NAMES or has_local_batch:
        try:
            endpoint = _resolve_saved(args.endpoint)
        except SystemExit:
            endpoint = HostEndpoint.from_url(DEFAULT_CONNECT)
        proxy = TransparentProxy(endpoint, auto_control=True)
        req_msg = {
            "jsonrpc": "2.0",
            "id": "adh-call",
            "method": "tools/call",
            "params": {"name": args.tool_name, "arguments": arguments},
        }
        response = proxy._handle_vmp_tool(req_msg, args.tool_name) if args.tool_name in VMP_TOOL_NAMES else proxy.handle(req_msg)
        result = response.get("result") if isinstance(response, dict) else None
        if getattr(args, "unwrap", False):
            unwrapped: object = result.get("structuredContent") if isinstance(result, dict) and "structuredContent" in result else result
            if isinstance(unwrapped, str):
                print(unwrapped)
            else:
                print(json.dumps(unwrapped, ensure_ascii=False, indent=2))
            inner_failed = isinstance(unwrapped, dict) and unwrapped.get("ok") is False
            return 1 if not isinstance(result, dict) or result.get("isError") or inner_failed else 0
        if args.json:
            print(json.dumps(response, ensure_ascii=False, indent=2))
        else:
            print(json.dumps(result if result is not None else response, ensure_ascii=False, indent=2))
        return 1 if not isinstance(result, dict) or result.get("isError") else 0

    endpoint = _resolve_saved(args.endpoint)
    if args.operation:
        try:
            metadata = json.loads(args.operation)
            if not isinstance(metadata, dict) or "_operation" in arguments:
                raise ValueError("use one operation metadata object")
            arguments["_operation"] = metadata
        except (ValueError, json.JSONDecodeError) as exc:
            print(f"adh: invalid --operation: {exc}", file=sys.stderr)
            return 2
    try:
        client = MCPHTTPClient(endpoint, operator=True) if args.operator else MCPHTTPClient(endpoint)
        if getattr(args, "auto_control", False) and "_operation" not in arguments:
            snapshot = _operation_rpc(client, {"action": "snapshot", "tool": args.tool_name, "arguments": arguments})
            if snapshot.get("ok") is False:
                print(json.dumps(snapshot, ensure_ascii=False, indent=2))
                return 1
            arguments["_operation"] = {
                "expectedRevision": snapshot["revision"],
                "controlEpoch": snapshot["epoch"],
                "hostEpoch": snapshot["hostEpoch"],
            }
        response = client.send(
            {
                "jsonrpc": "2.0",
                "id": "adh-call",
                "method": "tools/call",
                "params": {"name": args.tool_name, "arguments": arguments},
            }
        )
    except MCPTransportError as exc:
        print(f"adh: {exc}", file=sys.stderr)
        return 1
    result = response.get("result") if isinstance(response, dict) else None
    if getattr(args, "unwrap", False):
        unwrapped: object = result if result is not None else response
        if isinstance(result, dict):
            content = result.get("content")
            if isinstance(content, list) and content and isinstance(content[0], dict) and isinstance(content[0].get("text"), str):
                text = content[0]["text"]
                try:
                    unwrapped = json.loads(text)
                except json.JSONDecodeError:
                    unwrapped = text
        if isinstance(unwrapped, str):
            print(unwrapped)
        else:
            print(json.dumps(unwrapped, ensure_ascii=False, indent=2))
        inner_failed = isinstance(unwrapped, dict) and unwrapped.get("ok") is False
        return 1 if not isinstance(result, dict) or result.get("isError") or inner_failed else 0
    if args.json:
        print(json.dumps(response, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(result if result is not None else response, ensure_ascii=False, indent=2))
    return 1 if not isinstance(result, dict) or result.get("isError") else 0


def _tool_call(client: MCPHTTPClient, name: str, arguments: dict) -> dict:
    """Direct synchronous tools/call (Host waits for execute() to settle) returning the inner tool dict."""
    response = client.send({"jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": "tools/call",
                            "params": {"name": name, "arguments": arguments}})
    if not isinstance(response, dict):
        return {"ok": False, "code": "MCP_ERROR", "error": "invalid Host MCP response"}
    if "error" in response:
        err = response["error"]
        msg = err.get("message") if isinstance(err, dict) else str(err)
        return {"ok": False, "code": "MCP_ERROR", "error": msg or "Host rejected tool call", "mcpError": err}
    result = response.get("result", {})
    content = result.get("content") if isinstance(result, dict) else None
    text = content[0].get("text", "") if isinstance(content, list) and content and isinstance(content[0], dict) else ""
    try:
        value = json.loads(text) if text else None
    except json.JSONDecodeError:
        value = None
    is_err = isinstance(result, dict) and result.get("isError") is True
    if isinstance(value, dict):
        if is_err and value.get("ok") is not False:
            return {**value, "ok": False}
        return value
    return {"ok": not is_err, "value": value if value is not None else text}


def _operation_rpc(client: MCPHTTPClient, arguments: dict) -> dict:
    response = client.send({"jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": "tools/call",
                            "params": {"name": "operations", "arguments": arguments}})
    if not isinstance(response, dict) or "error" in response:
        raise MCPTransportError("Host rejected operation management request")
    result = response.get("result", {})
    try:
        value = json.loads(result["content"][0]["text"])
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
        raise MCPTransportError("Host does not support P1 operation management") from exc
    if not isinstance(value, dict):
        raise MCPTransportError("invalid operation response")
    return value


def _cmd_operations(args: argparse.Namespace) -> int:
    try:
        endpoint = _resolve_saved(args.endpoint)
        client = MCPHTTPClient(endpoint, operator=True) if args.operator else MCPHTTPClient(endpoint)
        if args.command == "run":
            values = json.loads(args.arguments)
            if not isinstance(values, dict) or "_operation" in values:
                raise ValueError("--arguments must be an object without _operation; use call for explicit versions")
            snapshot = _operation_rpc(client, {"action": "snapshot", "tool": args.tool_name, "arguments": values})
            if snapshot.get("ok") is False:
                value = snapshot
            else:
                metadata = {"expectedRevision": snapshot["revision"], "controlEpoch": snapshot["epoch"],
                            "hostEpoch": snapshot["hostEpoch"], "idempotencyKey": args.idempotency_key or uuid.uuid4().hex,
                            "timeoutMs": args.timeout_ms}
                if args.task_id:
                    metadata["taskId"] = args.task_id
                value = _operation_rpc(client, {"action": "submit", "tool": args.tool_name, "arguments": values, "_operation": metadata})
        elif args.command == "control":
            def _is_target_offline(payload: object) -> bool:
                if not isinstance(payload, dict):
                    return False
                code = str(payload.get("code") or "").upper()
                if code in ("TARGET_OFFLINE", "TARGET_NOT_FOUND", "SESSION_OFFLINE"):
                    return True
                err = str(payload.get("error") or "").lower()
                return "offline" in err or "explicit online session required" in err or "exited before dispatch" in err

            def _fmt_err(payload: object, fallback: str) -> str:
                if isinstance(payload, dict):
                    code = str(payload.get("code") or "").strip()
                    msg = str(payload.get("error") or "").strip()
                    if code and msg and code not in msg:
                        return f"{code}: {msg}"
                    if msg:
                        return msg
                    if code:
                        return code
                return fallback

            if args.action == "recover" and (
                getattr(args, "device_id", None)
                or getattr(args, "recover_all", False)
                or getattr(args, "resource", None)
            ):
                if not args.operator:
                    raise ValueError(
                        "`control recover --device/--all/--resource` requires --operator and ADH_OPERATOR_TOKEN "
                        "(hint: read `operatorKey` from <ADH_DATA_DIR>/operations/operator-access.json)"
                    )
                dev_ids: list[str] = []
                if getattr(args, "device_id", None):
                    dev_ids.append(args.device_id.strip())
                elif getattr(args, "recover_all", False):
                    dev_list = _tool_call(client, "devices", {"action": "list"})
                    for d in (dev_list.get("devices") or []) if isinstance(dev_list, dict) else []:
                        if isinstance(d, dict) and d.get("deviceId"):
                            dev_ids.append(str(d["deviceId"]))
                elif isinstance(args.resource, str) and args.resource.startswith("device:"):
                    dev_ids.append(args.resource[len("device:"):].strip())

                resolved_device_ops: list[dict] = []
                resolved_host_resources: list[dict] = []
                released_resources: list[dict] = []
                warnings: list[str] = []
                overall_ok = True

                def _extract_device_info_fields(payload: object) -> tuple[list, object, object, object]:
                    layers: list[dict] = []
                    cur = payload
                    for _ in range(3):
                        if isinstance(cur, dict):
                            layers.append(cur)
                            cur = cur.get("result")
                        else:
                            break
                    unresolved_list: list = []
                    rev_val = None
                    boot_val = None
                    daemon_val = None
                    for layer in layers:
                        if not unresolved_list and isinstance(layer.get("unresolvedOperations"), list):
                            unresolved_list = layer["unresolvedOperations"]
                        if rev_val is None and layer.get("stateRevision") is not None:
                            rev_val = layer.get("stateRevision")
                        if boot_val is None and layer.get("bootId"):
                            boot_val = layer.get("bootId")
                        if daemon_val is None and layer.get("daemonInstanceId"):
                            daemon_val = layer.get("daemonInstanceId")
                    return unresolved_list, rev_val, boot_val, daemon_val

                # 1) Collect and resolve Host uncertain ops FIRST so Host quarantines (e.g. device:<id>)
                #    do not reject Device operations.resolve writes in Step 2.
                resources_to_check: list[str] = []
                if args.resource:
                    resources_to_check.append(args.resource)
                for dev_id in dev_ids:
                    rname = f"device:{dev_id}"
                    if rname not in resources_to_check:
                        resources_to_check.append(rname)
                if getattr(args, "recover_all", False):
                    if "host" not in resources_to_check:
                        resources_to_check.append("host")
                    host_snap = _operation_rpc(client, {"action": "snapshot", "resource": "host"})
                    if isinstance(host_snap, dict):
                        for entry in (host_snap.get("uncertainResources") or []) + (host_snap.get("holders") or []):
                            rn = entry.get("resource") if isinstance(entry, dict) else None
                            if rn and str(rn) not in resources_to_check:
                                resources_to_check.append(str(rn))
                    ops_list = _operation_rpc(client, {"action": "list", "limit": 100})
                    for op_row in (ops_list.get("operations") or []) if isinstance(ops_list, dict) else []:
                        if isinstance(op_row, dict) and op_row.get("resource"):
                            rn = str(op_row["resource"])
                            if rn not in resources_to_check and (op_row.get("state") == "unknown" or op_row.get("uncertain") is True):
                                resources_to_check.append(rn)
                if args.session:
                    s_snap = _operation_rpc(client, {"action": "snapshot", "session": args.session})
                    if isinstance(s_snap, dict) and s_snap.get("resource") and s_snap["resource"] not in resources_to_check:
                        resources_to_check.append(str(s_snap["resource"]))

                for rname in resources_to_check:
                    snap = _operation_rpc(client, {"action": "snapshot", "resource": rname})
                    if snap.get("ok") is False:
                        continue
                    is_uncertain = bool(snap.get("quarantined") or snap.get("uncertainOperations") or snap.get("unknown"))
                    if is_uncertain:
                        r_res = _operation_rpc(client, {
                            "action": "resolve",
                            "resource": rname,
                            "acknowledge": True,
                            "_operation": {
                                "expectedRevision": snap["revision"],
                                "controlEpoch": snap["epoch"],
                                "hostEpoch": snap["hostEpoch"],
                            },
                        })
                        r_ok = isinstance(r_res, dict) and r_res.get("ok") is not False
                        resolved_host_resources.append({
                            "resource": rname,
                            "ok": r_ok,
                            **({"code": r_res.get("code")} if not r_ok and isinstance(r_res, dict) and r_res.get("code") else {}),
                            **({"error": _fmt_err(r_res, "host resolve failed")} if not r_ok else {}),
                        })
                        if not r_ok:
                            overall_ok = False

                # 2) Resolve every unresolved device-ledger operation SECOND using fresh live device.info revisions.
                for dev_id in dev_ids:
                    info = _tool_call(client, "devices", {"action": "info", "deviceId": dev_id})
                    if isinstance(info, dict) and info.get("ok") is False:
                        warnings.append(f"devices(info) failed for {dev_id}: {_fmt_err(info, 'device info failed')}")
                        continue
                    unresolved, _, _, _ = _extract_device_info_fields(info)
                    for item in unresolved:
                        op_id = item.get("operationId") if isinstance(item, dict) else str(item)
                        if not op_id:
                            continue
                        live_info = _tool_call(client, "devices", {"action": "info", "deviceId": dev_id})
                        _, rev, boot_id, daemon_id = _extract_device_info_fields(live_info)
                        call_args = {
                            "action": "call",
                            "method": "operations.resolve",
                            "deviceId": dev_id,
                            "bootId": boot_id,
                            "daemonInstanceId": daemon_id,
                            "expectedDeviceRevision": rev,
                            "params": {"operationId": op_id, "acknowledge": True},
                        }
                        dsnap = _operation_rpc(client, {"action": "snapshot", "resource": f"device:{dev_id}"})
                        if dsnap.get("ok") is False:
                            resolved_device_ops.append({
                                "deviceId": dev_id,
                                "operationId": op_id,
                                "ok": False,
                                **({"code": dsnap.get("code")} if dsnap.get("code") else {}),
                                "error": _fmt_err(dsnap, "device resource snapshot failed"),
                            })
                            overall_ok = False
                            continue
                        dres = _tool_call(client, "devices", {
                            **call_args,
                            "_operation": {
                                "expectedRevision": dsnap["revision"],
                                "controlEpoch": dsnap["epoch"],
                                "hostEpoch": dsnap["hostEpoch"],
                            },
                        })
                        ok_one = isinstance(dres, dict) and dres.get("ok") is not False
                        resolved_device_ops.append({
                            "deviceId": dev_id,
                            "operationId": op_id,
                            "ok": ok_one,
                            **({"code": dres.get("code")} if not ok_one and isinstance(dres, dict) and dres.get("code") else {}),
                            **({"error": _fmt_err(dres, "device operations.resolve failed")} if not ok_one else {}),
                        })
                        if not ok_one:
                            overall_ok = False

                # 3) Optional --release THIRD (after both Host & Device uncertain ops are resolved).
                if getattr(args, "release", False):
                    if getattr(args, "recover_all", False):
                        host_snap_after = _operation_rpc(client, {"action": "snapshot", "resource": "host"})
                        if isinstance(host_snap_after, dict):
                            for entry in (host_snap_after.get("holders") or []):
                                rn = entry.get("resource") if isinstance(entry, dict) else None
                                if rn and str(rn) not in resources_to_check:
                                    resources_to_check.append(str(rn))
                    for rname in resources_to_check:
                        snap = _operation_rpc(client, {"action": "snapshot", "resource": rname})
                        if snap.get("ok") is False:
                            continue
                        if snap.get("owner") == "operator" or snap.get("held") is True or snap.get("paused") is True:
                            rel = _operation_rpc(client, {
                                "action": "release",
                                "resource": rname,
                                "_operation": {
                                    "expectedRevision": snap["revision"],
                                    "controlEpoch": snap["epoch"],
                                    "hostEpoch": snap["hostEpoch"],
                                },
                            })
                            rel_ok = isinstance(rel, dict) and rel.get("ok") is not False
                            released_resources.append({
                                "resource": rname,
                                "ok": rel_ok,
                                **({"code": rel.get("code")} if not rel_ok and isinstance(rel, dict) and rel.get("code") else {}),
                                **({"error": _fmt_err(rel, "resource release failed")} if not rel_ok else {}),
                            })
                            if not rel_ok:
                                overall_ok = False

                # 4) Optional AI runtime controller rebind FOURTH (gracefully handle dead/offline targets).
                ai_recover = None
                if args.session and getattr(args, "release", False) and overall_ok:
                    ai_client = MCPHTTPClient(endpoint, timeout=120.0, operator=False)
                    rebind_args = {"action": "recover", "session": args.session, "disposition": args.disposition}
                    ai_snap = _operation_rpc(ai_client, {"action": "snapshot", "tool": "capture_controls", "arguments": rebind_args})
                    if ai_snap.get("ok") is False:
                        if _is_target_offline(ai_snap):
                            ai_recover = {
                                "ok": True,
                                "alreadyOffline": True,
                                "code": ai_snap.get("code") or "TARGET_OFFLINE",
                                "note": "target process is already offline; nothing to release or rebind on a dead PID",
                            }
                            warnings.append(f"session {args.session} is already offline ({ai_snap.get('code') or 'TARGET_OFFLINE'}); skipped runtime controller rebind")
                        else:
                            ai_recover = ai_snap
                            overall_ok = False
                    else:
                        ai_recover = _tool_call(ai_client, "capture_controls", {
                            **rebind_args,
                            "_operation": {
                                "expectedRevision": ai_snap["revision"],
                                "controlEpoch": ai_snap["epoch"],
                                "hostEpoch": ai_snap["hostEpoch"],
                            },
                        })
                        if not (isinstance(ai_recover, dict) and ai_recover.get("ok") is True):
                            if _is_target_offline(ai_recover):
                                ai_recover = {
                                    **(ai_recover if isinstance(ai_recover, dict) else {}),
                                    "ok": True,
                                    "alreadyOffline": True,
                                    "note": "target process is already offline; nothing to release or rebind on a dead PID",
                                }
                                warnings.append(f"session {args.session} is already offline; skipped runtime controller rebind")
                            else:
                                overall_ok = False
                elif not getattr(args, "release", False) and (resolved_device_ops or resolved_host_resources):
                    warnings.append("resolved resources remain operator-held until released; pass --release to hand control back to AI")

                step_errors: list[str] = []
                for item in resolved_host_resources:
                    if not item.get("ok"):
                        step_errors.append(f"host resolve {item.get('resource')}: {_fmt_err(item, 'failed')}")
                for item in resolved_device_ops:
                    if not item.get("ok"):
                        step_errors.append(f"device resolve {item.get('deviceId')}/{item.get('operationId')}: {_fmt_err(item, 'failed')}")
                for item in released_resources:
                    if not item.get("ok"):
                        step_errors.append(f"release {item.get('resource')}: {_fmt_err(item, 'failed')}")
                if isinstance(ai_recover, dict) and ai_recover.get("ok") is False:
                    step_errors.append(f"aiRecover: {_fmt_err(ai_recover, 'capture_controls recover failed')}")

                scope_label = "all" if getattr(args, "recover_all", False) else ("device" if getattr(args, "device_id", None) else "resource")
                value = {
                    "ok": overall_ok,
                    "action": "recover",
                    "scope": scope_label,
                    "devicesChecked": dev_ids,
                    "resourcesChecked": resources_to_check,
                    "resolvedHostResources": resolved_host_resources,
                    "resolvedDeviceOps": resolved_device_ops,
                    "releasedResources": released_resources,
                    **({"aiRecover": ai_recover} if ai_recover is not None else {}),
                    **({"alreadyOffline": True} if isinstance(ai_recover, dict) and ai_recover.get("alreadyOffline") is True else {}),
                    **({"error": "; ".join(step_errors)} if not overall_ok and step_errors else {}),
                    **({"warnings": warnings} if warnings else {}),
                }
            elif args.action == "recover":
                if not args.session:
                    raise ValueError("`control recover` requires --session <sessionId>, --resource <resource>, --device <deviceId>, or --all")
                tool_args = {"action": "recover", "session": args.session, "disposition": args.disposition}
                numbers = [args.revision, args.epoch, args.host_epoch]
                if any(n is not None for n in numbers) and not all(n is not None for n in numbers):
                    raise ValueError("supply --revision, --epoch and --host-epoch together")
                snapshot = _operation_rpc(client, {"action": "snapshot", "tool": "capture_controls", "arguments": tool_args}) if numbers[0] is None else None
                already_offline = False
                warnings: list[str] = []
                steps: dict[str, dict] = {}
                if snapshot and snapshot.get("ok") is False:
                    if _is_target_offline(snapshot) and args.operator and getattr(args, "release", False):
                        already_offline = True
                        first: dict = {"ok": True, "alreadyOffline": True, "code": snapshot.get("code") or "TARGET_OFFLINE", "note": "target process is already offline"}
                        first_ok = True
                        steps["recover"] = {"ok": True, "alreadyOffline": True}
                        warnings.append(f"session {args.session} is already offline; resolving/releasing Host resource only")
                    else:
                        print(f"adh: control recover failed: {_fmt_err(snapshot, 'snapshot failed')}", file=sys.stderr)
                        print(json.dumps(snapshot, ensure_ascii=False, indent=2))
                        return 1
                else:
                    metadata = {
                        "expectedRevision": snapshot["revision"] if snapshot else args.revision,
                        "controlEpoch": snapshot["epoch"] if snapshot else args.epoch,
                        "hostEpoch": snapshot["hostEpoch"] if snapshot else args.host_epoch,
                    }
                    # Synchronous direct call (Host engine.execute waits until recover settles), never an
                    # unwaited async submit that reports ok:true while recover is still queued or later fails.
                    first = _tool_call(client, "capture_controls", {**tool_args, "_operation": metadata})
                    first_ok = isinstance(first, dict) and first.get("ok") is True
                    if not first_ok and _is_target_offline(first) and args.operator and getattr(args, "release", False):
                        already_offline = True
                        first_ok = True
                        first = {**(first if isinstance(first, dict) else {}), "ok": True, "alreadyOffline": True}
                        steps["recover"] = {"ok": True, "alreadyOffline": True}
                        warnings.append(f"session {args.session} is already offline; releasing Host resource only")
                    else:
                        steps["recover"] = {
                            "ok": first_ok,
                            **({"code": first.get("code")} if not first_ok and isinstance(first, dict) and first.get("code") else {}),
                            **({"error": _fmt_err(first, "capture_controls recover failed")} if not first_ok else {}),
                        }
                parsed: dict = {
                    **(first if isinstance(first, dict) else {"value": first}),
                    "ok": first_ok,
                    "action": "recover",
                    "session": args.session,
                    "disposition": args.disposition,
                    **({"alreadyOffline": True} if already_offline else {}),
                    "steps": steps,
                }
                if not first_ok and not parsed.get("error"):
                    parsed["error"] = _fmt_err(first, "capture_controls recover failed")
                release_ok = True
                ai_recover_ok = True
                if first_ok and args.operator and getattr(args, "release", False):
                    r_snap = _operation_rpc(client, {"action": "snapshot", "session": args.session})
                    if r_snap.get("ok") is False:
                        parsed["release"] = r_snap
                        release_ok = False
                        steps["release"] = {"ok": False, "error": _fmt_err(r_snap, "release snapshot failed")}
                    else:
                        rel_resource = r_snap.get("resource")
                        if bool(r_snap.get("quarantined") or r_snap.get("uncertainOperations") or r_snap.get("unknown")):
                            res_op = _operation_rpc(client, {
                                "action": "resolve",
                                **({"resource": rel_resource} if rel_resource else {"session": args.session}),
                                "acknowledge": True,
                                "_operation": {
                                    "expectedRevision": r_snap["revision"],
                                    "controlEpoch": r_snap["epoch"],
                                    "hostEpoch": r_snap["hostEpoch"],
                                },
                            })
                            parsed["resolve"] = res_op
                            if isinstance(res_op, dict) and res_op.get("ok") is False:
                                release_ok = False
                                steps["resolve"] = {"ok": False, "error": _fmt_err(res_op, "resolve failed")}
                            else:
                                steps["resolve"] = {"ok": True}
                                r_snap = _operation_rpc(client, {"action": "snapshot", "session": args.session})
                        if release_ok and (r_snap.get("owner") == "operator" or r_snap.get("held") is True or r_snap.get("paused") is True):
                            rel_args = {
                                "action": "release",
                                **({"resource": rel_resource} if rel_resource else {"session": args.session}),
                                "_operation": {
                                    "expectedRevision": r_snap["revision"],
                                    "controlEpoch": r_snap["epoch"],
                                    "hostEpoch": r_snap["hostEpoch"],
                                },
                            }
                            rel = _operation_rpc(client, rel_args)
                            parsed["release"] = rel
                            release_ok = isinstance(rel, dict) and rel.get("ok") is True
                            steps["release"] = {
                                "ok": release_ok,
                                **({"error": _fmt_err(rel, "release failed")} if not release_ok else {}),
                            }
                        else:
                            steps["release"] = {"ok": True, "alreadyReleased": True}
                    if release_ok and not already_offline:
                        # release bumped controlEpoch, invalidating the operator-bound cached runtime handle;
                        # recover again as AI (non-operator client) so the final lease belongs to AI and current epoch.
                        ai_client = MCPHTTPClient(endpoint, timeout=120.0, operator=False)
                        rebind_args = {"action": "recover", "session": args.session, "disposition": "retain"}
                        ai_snap = _operation_rpc(ai_client, {"action": "snapshot", "tool": "capture_controls", "arguments": rebind_args})
                        if ai_snap.get("ok") is False:
                            if _is_target_offline(ai_snap):
                                already_offline = True
                                ai_rec = {"ok": True, "alreadyOffline": True, "code": ai_snap.get("code") or "TARGET_OFFLINE", "note": "target process is already offline"}
                                ai_recover_ok = True
                                parsed["alreadyOffline"] = True
                                warnings.append(f"session {args.session} went offline before AI rebind; skipped runtime controller rebind")
                            else:
                                ai_rec = ai_snap
                                ai_recover_ok = False
                        else:
                            ai_rec = _tool_call(ai_client, "capture_controls", {
                                **rebind_args,
                                "_operation": {
                                    "expectedRevision": ai_snap["revision"],
                                    "controlEpoch": ai_snap["epoch"],
                                    "hostEpoch": ai_snap["hostEpoch"],
                                },
                            })
                            ai_recover_ok = isinstance(ai_rec, dict) and ai_rec.get("ok") is True
                            if not ai_recover_ok and _is_target_offline(ai_rec):
                                already_offline = True
                                ai_recover_ok = True
                                ai_rec = {**(ai_rec if isinstance(ai_rec, dict) else {}), "ok": True, "alreadyOffline": True}
                                parsed["alreadyOffline"] = True
                                warnings.append(f"session {args.session} went offline before AI rebind; skipped runtime controller rebind")
                        parsed["aiRecover"] = ai_rec
                        steps["aiRecover"] = {
                            "ok": ai_recover_ok,
                            **({"alreadyOffline": True} if already_offline else {}),
                            **({"error": _fmt_err(ai_rec, "AI controller recover failed")} if not ai_recover_ok else {}),
                        }
                    elif release_ok and already_offline:
                        parsed["aiRecover"] = {"ok": True, "alreadyOffline": True, "note": "target process is already offline; nothing to rebind on a dead PID"}
                        steps["aiRecover"] = {"ok": True, "alreadyOffline": True}
                elif first_ok and args.operator and not getattr(args, "release", False):
                    warnings.append(
                        f"target control is held by operator after --operator recover (AI writes stay paused); pass --release for automatic handoff, "
                        f"or run `adh control release --session {args.session} --operator` followed by AI `capture_controls(action='recover', session='{args.session}', disposition='retain')` "
                        "(release bumps controlEpoch, so an AI-side recover/claim is required afterwards)"
                    )
                if warnings:
                    parsed["warnings"] = warnings
                if not (first_ok and release_ok and ai_recover_ok):
                    parsed["ok"] = False
                    if not parsed.get("error"):
                        if not release_ok:
                            parsed["error"] = steps.get("release", {}).get("error") or "release after recover failed"
                        else:
                            parsed["error"] = steps.get("aiRecover", {}).get("error") or "AI controller recover after release failed"
                value = parsed
            else:
                target = {key: val for key, val in {"session": args.session, "resource": args.resource}.items() if val}
                values = {"action": args.action, **target}
                if args.action != "snapshot":
                    numbers = [args.revision, args.epoch, args.host_epoch]
                    if any(n is not None for n in numbers) and not all(n is not None for n in numbers):
                        raise ValueError("supply --revision, --epoch and --host-epoch together")
                    if args.acknowledge and args.action != "resolve":
                        raise ValueError(f"--acknowledge only applies to `adh control resolve --acknowledge` (not `{args.action}`)")
                    snapshot = _operation_rpc(client, {"action": "snapshot", **target}) if numbers[0] is None else None
                    if snapshot and snapshot.get("ok") is False:
                        print(json.dumps(snapshot, ensure_ascii=False, indent=2))
                        return 1
                    values["_operation"] = {"expectedRevision": snapshot["revision"] if snapshot else args.revision,
                                             "controlEpoch": snapshot["epoch"] if snapshot else args.epoch,
                                             "hostEpoch": snapshot["hostEpoch"] if snapshot else args.host_epoch}
                    values["acknowledge"] = args.acknowledge
                value = _operation_rpc(client, values)
        else:
            values = {"action": args.action, "limit": args.limit, "offset":args.offset, "includeResult": args.include_result}
            if args.action == "create":
                values["title"] = args.title
            if args.task_id:
                values["taskId"] = args.task_id
            elif args.id:
                values["taskId" if args.action in ["pause", "resume", "complete"] else "id"] = args.id
            if args.action not in ["create", "list"] and not (args.id or args.task_id):
                raise ValueError("a task/operation id is required")
            value = _operation_rpc(client, values)
            if (
                args.action == "get"
                and not args.task_id
                and args.id
                and value.get("ok") is False
                and value.get("code") == "OPERATION_NOT_FOUND"
                and "is a taskId" in str(value.get("error") or "")
            ):
                retry_values = {
                    "action": "get",
                    "taskId": args.id,
                    "limit": args.limit,
                    "offset": args.offset,
                    "includeResult": args.include_result,
                }
                value = _operation_rpc(client, retry_values)
        if args.command == "control" and args.action == "recover" and isinstance(value, dict):
            for warn in value.get("warnings") or []:
                print(f"adh: warning: {warn}", file=sys.stderr)
            if value.get("ok") is False:
                print(f"adh: control recover failed: {value.get('error') or value.get('code') or 'unknown error'}", file=sys.stderr)
        print(json.dumps(value, ensure_ascii=False, indent=2 if args.json else None))
        # Queued/running acknowledges acceptance, never claims analysis succeeded.
        return 0 if value.get("ok") is not False else 1
    except (MCPTransportError, ValueError, KeyError) as exc:
        print(f"adh: {exc}", file=sys.stderr)
        return 1


def _cmd_analyze_binary(args: argparse.Namespace) -> int:
    try:
        from .binary_vmp import analyze_binary_vmp
        res = {"ok": True, **analyze_binary_vmp(args.path)}
        print(json.dumps(res, ensure_ascii=False, indent=2 if args.json else None))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        return 1


def _cmd_analyze_trace(args: argparse.Namespace) -> int:
    try:
        from .trace_analysis import analyze_vmp_rows, diff_trace_rows, load_trace_file, slice_trace_rows
        rows = load_trace_file(args.path)
        if args.mode == "vmp":
            res = {"ok": True, "mode": "vmp", "path": str(args.path), **analyze_vmp_rows(rows)}
        elif args.mode == "slice":
            res = {
                "ok": True,
                "mode": "slice",
                "path": str(args.path),
                **slice_trace_rows(
                    rows,
                    register=args.register,
                    mem_addr=args.mem_addr,
                    mem_size=args.mem_size,
                    before_seq=args.before_seq,
                    max_scan=args.max_scan,
                    include_address_deps=bool(args.include_address_deps),
                    track_simd=bool(args.track_simd),
                ),
            }
        else:
            if not args.other_path:
                raise ValueError("mode='diff' requires --other <path>")
            rows_b = load_trace_file(args.other_path)
            res = {"ok": True, "mode": "diff", "path": str(args.path), "otherPath": str(args.other_path), **diff_trace_rows(rows, rows_b)}
        print(json.dumps(res, ensure_ascii=False, indent=2 if args.json else None))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        return 1


def _cmd_emu_run(args: argparse.Namespace) -> int:
    try:
        import inspect
        from pathlib import Path
        from .emu_workbench import Arm64EmuWorkbench
        parsed_args = json.loads(args.args)
        if not isinstance(parsed_args, list):
            raise ValueError("--args must be a JSON array of integers")
        emu = Arm64EmuWorkbench(args.path, tracer_pid=args.tracer_pid)
        run_kwargs: dict[str, object] = {
            "max_insns": args.max_insns,
            "record_trace": bool(args.trace_out),
            "record_mem": bool(args.record_mem),
        }
        if "va_space" in inspect.signature(emu.run_call).parameters:
            run_kwargs["va_space"] = getattr(args, "va_space", "auto")
        res = emu.run_call(
            args.target,
            [int(x, 0) if isinstance(x, str) else int(x) for x in parsed_args],
            **run_kwargs,
        )
        rows = res.pop("traceRows", [])
        if args.trace_out:
            out_p = Path(args.trace_out).expanduser()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + ("\n" if rows else ""), encoding="utf-8")
            res["tracePath"] = str(out_p)
            res["traceCount"] = len(rows)
        vmp_info = _vmp_core_runtime_info()
        out_obj: dict[str, object] = {
            "ok": True,
            "coreSourceDir": vmp_info["coreSourceDir"],
            "coreVersion": vmp_info["coreVersion"],
            **({"nativeHint": vmp_info["nativeHint"]} if vmp_info.get("nativeHint") else {}),
            **res,
        }
        print(json.dumps(out_obj, ensure_ascii=False, indent=2 if args.json else None))
        return 0
    except Exception as exc:
        vmp_info = _vmp_core_runtime_info()
        print(json.dumps({
            "ok": False,
            "error": str(exc),
            "coreSourceDir": vmp_info["coreSourceDir"],
            "coreVersion": vmp_info["coreVersion"],
            **({"nativeHint": vmp_info["nativeHint"]} if vmp_info.get("nativeHint") else {}),
        }, ensure_ascii=False, indent=2))
        return 1


def _cmd_update(args: argparse.Namespace) -> int:
    info = check_for_update()
    cli_avail = bool(info.get("update_available"))
    core_avail = bool(info.get("core_update_available"))
    if not info.get("latest") and not info.get("core_latest"):
        if args.json:
            print(json.dumps({"ok": False, "error": "cannot reach PyPI or mirrors", **info}, ensure_ascii=False, indent=2))
        else:
            print("adh: cannot check PyPI or mirrors (network unreachable)", file=sys.stderr)
        return 1
    if not (cli_avail or core_avail):
        if args.json:
            print(json.dumps({"ok": True, "upToDate": True, **info}, ensure_ascii=False, indent=2))
        else:
            print(f"adh is already up to date ({info['current']}, decrypthub-vmp-core {info['core_current']})")
        return 0
    method = info.get("install_method") or detect_install_method()
    if args.check_only:
        if args.json:
            print(json.dumps({"ok": True, "checkedOnly": True, **info}, ensure_ascii=False, indent=2))
        else:
            if cli_avail:
                print(f"new adh version available: {info['current']} -> {info['latest']}")
            if core_avail:
                print(f"new decrypthub-vmp-core available: {info['core_current']} -> {info['core_latest']}")
            print(f"install method: {method}")
        return 0
    if not args.yes and not args.json:
        if cli_avail:
            print(f"new adh version available: {info['current']} -> {info['latest']}")
        if core_avail:
            print(f"new decrypthub-vmp-core available: {info['core_current']} -> {info['core_latest']}")
        print(f"install method: {method}")
        try:
            confirm = input("upgrade now? [y/N] ")
        except EOFError:
            confirm = ""
        if confirm.strip().lower() != "y":
            print("cancelled")
            return 0
    ok, output = run_upgrade(method, capture=True)
    if args.json:
        print(json.dumps({"ok": ok, "upgraded": ok, "method": method, "output": output, **info}, ensure_ascii=False, indent=2))
        return 0 if ok else 1
    if output:
        print(output)
    if not ok:
        print(f"adh: upgrade failed ({method}): {output}", file=sys.stderr)
        return 1
    print("adh: upgrade complete; restart any active `adh mcp` session to load the new version.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    configure_stdio_utf8()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not args.command:
        parser.print_help()
        return 2
    commands = {
        "connect": _cmd_connect,
        "disconnect": _cmd_disconnect,
        "devices": _cmd_devices,
        "status": _cmd_status,
        "tools": _cmd_tools,
        "mcp": _cmd_mcp,
        "update": _cmd_update,
        "host": _cmd_host,
        "doctor": _cmd_doctor,
        "call": _cmd_call,
        "run": _cmd_operations,
        "tasks": _cmd_operations,
        "control": _cmd_operations,
        "analyze-binary": _cmd_analyze_binary,
        "analyze-trace": _cmd_analyze_trace,
        "emu-run": _cmd_emu_run,
    }
    return commands[args.command](args)
