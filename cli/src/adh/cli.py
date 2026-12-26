from __future__ import annotations

import argparse
import json
import os
import sys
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
)
from .http_mcp import MCPHTTPClient, MCPTransportError, probe_endpoint
from .stdio import TransparentProxy, configure_stdio_utf8, serve_stdio
from .status import inventory

PROBE_TIMEOUT = 3.0
DEFAULT_CONNECT = f"127.0.0.1:{DEFAULT_PORT}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adh",
        description="AndroidDecryptHub connection & MCP gateway for Host ADH Daemon",
    )
    parser.add_argument("--version", action="version", version=f"adh {__version__}")
    sub = parser.add_subparsers(dest="command")

    connect = sub.add_parser("connect", help="save and probe a Host ADH Daemon address")
    connect.add_argument("endpoint", nargs="?", default=DEFAULT_CONNECT, help=f"host address (default {DEFAULT_CONNECT})")
    connect.add_argument("--timeout", type=float, default=PROBE_TIMEOUT)
    connect.add_argument("--force", action="store_true", help="save even when unreachable")
    connect.add_argument("--json", action="store_true")

    disconnect = sub.add_parser("disconnect", help="remove a saved Host address")
    disconnect.add_argument("endpoint", nargs="?")
    disconnect.add_argument("--all", action="store_true")

    devices = sub.add_parser("devices", help="list saved Host daemons")
    devices.add_argument("--json", action="store_true")
    devices.add_argument("--endpoint", action="append", default=[])

    status = sub.add_parser("status", help="read-only service and target inventory for desktop Agents")
    status.add_argument("--endpoint", action="append", default=[])
    status.add_argument("--timeout", type=float, default=PROBE_TIMEOUT)
    status.add_argument("--json", action="store_true")

    tools = sub.add_parser("tools", help="list the Host's real MCP tools and argument schemas")
    tools.add_argument("--endpoint")
    tools.add_argument("--json", action="store_true")

    mcp = sub.add_parser("mcp", help="stdio MCP proxy to Host POST /mcp")
    mcp.add_argument("--endpoint", help="override saved address for this run")
    mcp.add_argument("--auto-start", action="store_true", help="start a local Host ADH Daemon automatically if unreachable")
    mcp.add_argument("--host-dir", help="explicit Host directory when using --auto-start")
    mcp.add_argument("--data-dir", help="explicit ADH_DATA_DIR when using --auto-start")
    mcp.add_argument("--lan-only", action="store_true", help="start local Host with ADH_LAN_ONLY=1 when using --auto-start")
    mcp.add_argument("--focused", action="store_true", help="expose curated core tools + adh_find_tools to reduce LLM tool context overhead")
    mcp.add_argument("--profile", choices=["full", "focused"], help="MCP tool exposure profile (overrides ADH_MCP_PROFILE)")
    mcp.add_argument("--no-auto-control", action="store_true", help="disable automatic single-agent snapshot injection on CONTROL_REQUIRED")

    host = sub.add_parser("host", help="manage a local Host ADH Daemon (start/stop/status/logs/restart-target)")
    host.add_argument("action", choices=["start", "stop", "status", "logs", "restart-target"])
    host.add_argument("--port", type=int, default=DEFAULT_PORT)
    host.add_argument("--host-dir", help="path to extracted Host bundle or AndroidDecryptHub repo")
    host.add_argument("--data-dir", help="override ADH_DATA_DIR")
    host.add_argument("--lan-only", action="store_true", help="start Host with ADH_LAN_ONLY=1")
    host.add_argument("--force", action="store_true", help="for `host stop`, stop a verified unmanaged ADH Daemon listening on --port")
    host.add_argument("--reconnect", metavar="SERIAL", help="for `host start`, explicitly reconnect ADB device SERIAL after Host is online")
    host.add_argument("--package", metavar="PKG", help="for `host restart-target`, package name to cold-restart and wait for injected session")
    host.add_argument("--endpoint", help="for `host restart-target`, override saved Host endpoint")
    host.add_argument("--operator", action="store_true", help="for `host restart-target`, send ADH_OPERATOR_TOKEN")
    host.add_argument("--release", action="store_true", help="for `host restart-target --operator`, release host control back to AI after restart (before --claim)")
    host.add_argument("--claim", action="store_true", help="for `host restart-target`, also claim Runtime controller on the fresh session")
    host.add_argument("--timeout", type=float, default=15.0)
    host.add_argument("--lines", type=int, default=50, help="log lines for `host logs`")
    host.add_argument("--json", action="store_true")

    doctor = sub.add_parser("doctor", help="check local Host, CLI, updates, and print ready-to-paste MCP client config")
    doctor.add_argument("--endpoint", action="append", default=[])
    doctor.add_argument("--port", type=int, default=DEFAULT_PORT)
    doctor.add_argument("--host-dir", help="explicit Host directory to inspect")
    doctor.add_argument("--mcp-config", action="store_true", help="print only the ready-to-paste mcpServers JSON")
    doctor.add_argument("--auto-start", action="store_true", help="include --auto-start in generated MCP config")
    doctor.add_argument("--focused", action="store_true", help="include --focused in generated MCP config for compact core tool listing")
    doctor.add_argument("--json", action="store_true")

    call = sub.add_parser("call", help="call one Host MCP tool")
    call.add_argument("tool_name")
    call.add_argument("--arguments", default="{}", metavar="JSON")
    call.add_argument("--endpoint")
    call.add_argument("--json", action="store_true")
    call.add_argument("--unwrap", "-u", action="store_true", help="unwrap MCP content[0].text and print the parsed tool JSON directly")
    call.add_argument("--operation", help="explicit operation control metadata as JSON")
    call.add_argument("--auto-control", action="store_true", help="fetch current control snapshot once and attach _operation automatically for write tools")
    call.add_argument("--operator", action="store_true", help="use ADH_OPERATOR_TOKEN explicitly")

    run = sub.add_parser("run", help="observe current control once and submit a durable tool operation")
    run.add_argument("tool_name")
    run.add_argument("--arguments", default="{}")
    run.add_argument("--task-id")
    run.add_argument("--idempotency-key")
    run.add_argument("--timeout-ms", type=int, default=120000)
    run.add_argument("--endpoint")
    run.add_argument("--operator", action="store_true")
    run.add_argument("--json", action="store_true")

    tasks = sub.add_parser("tasks", help="query/control persistent Host tasks and operations")
    tasks.add_argument("action", choices=["create", "list", "get", "pause", "resume", "cancel", "complete"])
    tasks.add_argument("id", nargs="?")
    tasks.add_argument("--task-id")
    tasks.add_argument("--title", default="analysis")
    tasks.add_argument("--include-result", action="store_true")
    tasks.add_argument("--limit", type=int, default=50)
    tasks.add_argument("--offset", type=int, default=0)
    tasks.add_argument("--endpoint")
    tasks.add_argument("--operator", action="store_true")
    tasks.add_argument("--json", action="store_true")

    control = sub.add_parser("control", help="read state versions, recover an expired Runtime lease, or transfer operator control")
    control.add_argument("action", choices=["snapshot", "takeover", "release", "resolve", "hold", "recover"])
    control.add_argument("--session")
    control.add_argument("--resource")
    control.add_argument("--disposition", choices=["retain", "cleanup"], default="retain",
                         help="for `control recover`: retain existing hooks/evidence (default) or cleanup")
    control.add_argument("--revision", type=int)
    control.add_argument("--epoch", type=int)
    control.add_argument("--host-epoch", type=int)
    control.add_argument("--acknowledge", action="store_true")
    control.add_argument("--endpoint")
    control.add_argument("--operator", action="store_true")
    control.add_argument("--json", action="store_true")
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
        print(json.dumps(result, ensure_ascii=False, indent=2))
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
            port=args.port,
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
            snapshot = _operation_rpc(client, {"action": "snapshot", "tool": "analyze_app", "arguments": tool_args})
            if snapshot.get("ok") is False:
                print(json.dumps(snapshot, ensure_ascii=False, indent=2))
                return 1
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
                r_snap = _operation_rpc(client, {"action": "snapshot", "resource": "host"})
                if r_snap.get("ok") is False:
                    parsed["release"] = r_snap
                    release_ok = False
                else:
                    rel = _operation_rpc(
                        client,
                        {
                            "action": "release",
                            "resource": "host",
                            "_operation": {
                                "expectedRevision": r_snap["revision"],
                                "controlEpoch": r_snap["epoch"],
                                "hostEpoch": r_snap["hostEpoch"],
                            },
                        },
                    )
                    parsed["release"] = rel
                    release_ok = isinstance(rel, dict) and rel.get("ok") is True
                steps["release"] = {
                    "ok": release_ok,
                    **({"error": parsed["release"].get("error")} if isinstance(parsed.get("release"), dict) and not release_ok and parsed["release"].get("error") else {}),
                }
            elif restart_ok and args.operator and not getattr(args, "release", False):
                warnings.append("host control was taken over by --operator (paused for AI); pass --release or run `adh control release --resource host --operator` to resume AI writes")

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
    report = {
        "cliVersion": __version__,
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

    print(f"adh doctor — CLI v{__version__}")
    print(f"  local Host : {'online' if local_host['online'] else 'offline'} ({local_host['endpoint']})"
          + (f" v{local_host['version']} · {local_host['mcpTools']} MCP tools" if local_host['online'] else ""))
    if layout:
        print(f"  Host files : {layout.daemon_dir} ({layout.source})")
    else:
        print("  Host files : not detected (set ADH_HOST_DIR or download adh-host-* from GitHub Releases)")
    print(f"  saved Host : {', '.join(item.mcp_url for item in saved) or '(none — run `adh connect 127.0.0.1:8088`)'}")
    print(f"  live apps  : {len(inv.get('targets', []))}")
    if isinstance(local_host.get("update"), dict) and local_host["update"].get("available"):
        upd = local_host["update"]
        print(f"  update     : {upd.get('current')} -> {upd.get('latest')} ({upd.get('releaseUrl')})")
    print("\nMCP client config (Cursor / Claude Desktop / Codex):")
    print(json.dumps(cfg, ensure_ascii=False, indent=2))
    return 0


def _cmd_call(args: argparse.Namespace) -> int:
    endpoint = _resolve_saved(args.endpoint)
    try:
        arguments = json.loads(args.arguments)
    except json.JSONDecodeError as exc:
        print(f"adh: --arguments must be a JSON object: {exc}", file=sys.stderr)
        return 2
    if not isinstance(arguments, dict):
        print("adh: --arguments must be a JSON object", file=sys.stderr)
        return 2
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
            if args.action == "recover":
                if not args.session:
                    raise ValueError("`control recover` requires --session <sessionId>")
                tool_args = {"action": "recover", "session": args.session, "disposition": args.disposition}
                numbers = [args.revision, args.epoch, args.host_epoch]
                if any(n is not None for n in numbers) and not all(n is not None for n in numbers):
                    raise ValueError("supply --revision, --epoch and --host-epoch together")
                snapshot = _operation_rpc(client, {"action": "snapshot", "tool": "capture_controls", "arguments": tool_args}) if numbers[0] is None else None
                if snapshot and snapshot.get("ok") is False:
                    print(json.dumps(snapshot, ensure_ascii=False, indent=2))
                    return 1
                metadata = {
                    "expectedRevision": snapshot["revision"] if snapshot else args.revision,
                    "controlEpoch": snapshot["epoch"] if snapshot else args.epoch,
                    "hostEpoch": snapshot["hostEpoch"] if snapshot else args.host_epoch,
                    "idempotencyKey": uuid.uuid4().hex,
                }
                value = _operation_rpc(client, {"action": "submit", "tool": "capture_controls", "arguments": tool_args, "_operation": metadata})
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
        print(json.dumps(value, ensure_ascii=False, indent=2 if args.json else None))
        # Queued/running acknowledges acceptance, never claims analysis succeeded.
        return 0 if value.get("ok") is not False else 1
    except (MCPTransportError, ValueError, KeyError) as exc:
        print(f"adh: {exc}", file=sys.stderr)
        return 1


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
        "host": _cmd_host,
        "doctor": _cmd_doctor,
        "call": _cmd_call,
        "run": _cmd_operations,
        "tasks": _cmd_operations,
        "control": _cmd_operations,
    }
    return commands[args.command](args)
