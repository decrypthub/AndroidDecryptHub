from __future__ import annotations

import ctypes
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import config_path
from .endpoint import DEFAULT_PORT, HostEndpoint
from .http_mcp import probe_endpoint


@dataclass(frozen=True)
class HostLayout:
    node_bin: Path
    daemon_dir: Path
    entry_file: Path
    adb_dir: Path | None = None
    source: str = "detected"


def _state_dir() -> Path:
    return config_path().parent


def host_state_path() -> Path:
    return _state_dir() / "host-state.json"


def host_prefs_path() -> Path:
    return _state_dir() / "host.json"


def host_log_path() -> Path:
    return _state_dir() / "host.log"


def default_data_dir() -> Path:
    env_data = os.environ.get("ADH_DATA_DIR", "").strip()
    if env_data:
        return Path(env_data).expanduser()
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return Path(local_app) / "AndroidDecryptHub" / "data"
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg).expanduser() / "android-decrypt-hub" / "data"
    return Path.home() / ".local" / "share" / "android-decrypt-hub" / "data"


def _node_candidates(base: Path) -> list[Path]:
    names = ["node.exe", "node"] if os.name == "nt" else ["node", "node.exe"]
    out: list[Path] = []
    for sub in ("runtime", "runtime/bin", "bin"):
        for n in names:
            out.append(base / sub / n)
    return out


def _find_node(base: Path) -> Path | None:
    for cand in _node_candidates(base):
        if cand.is_file():
            return cand
    found = shutil.which("node")
    return Path(found) if found else None


def _probe_host_root(root: Path, source: str) -> HostLayout | None:
    root = root.expanduser().resolve()
    entry = root / "daemon" / "src" / "index.ts"
    daemon_dir = root / "daemon"
    if not entry.is_file():
        if (root / "src" / "index.ts").is_file() and root.name == "daemon":
            entry = root / "src" / "index.ts"
            daemon_dir = root
            root = root.parent
        else:
            return None
    node_bin = _find_node(root)
    if not node_bin:
        return None
    adb_dir = root / "bin" if (root / "bin").is_dir() else None
    return HostLayout(node_bin=node_bin, daemon_dir=daemon_dir, entry_file=entry, adb_dir=adb_dir, source=source)


def find_host_layout(explicit_dir: str | None = None) -> HostLayout | None:
    """Locate trust-anchored Host files: explicit flag, env, portable install, or saved prefs.

    Deliberately does NOT probe the current working directory (or sibling repo folders).
    `adh host start` / `adh mcp --auto-start` must never execute an arbitrary
    `daemon/src/index.ts` (or an untrusted bundled `bin/node`) merely because the CLI was
    launched from that directory. Users who want a working tree must pass `--host-dir` or
    set `ADH_HOST_DIR` once (which is then persisted to `host.json` by a successful start).
    """
    candidates: list[tuple[Path, str]] = []
    if explicit_dir:
        candidates.append((Path(explicit_dir), "flag"))
    env_dir = os.environ.get("ADH_HOST_DIR", "").strip()
    if env_dir:
        candidates.append((Path(env_dir), "env:ADH_HOST_DIR"))

    # Portable Host bundle layout: adh(.exe) sits right next to runtime/ and daemon/
    exe_dir = Path(sys.executable).resolve().parent
    candidates.append((exe_dir, "portable-sibling"))
    candidates.append((exe_dir.parent, "portable-parent"))

    # Reuse previously saved hostDir/daemonDir from ~/.config/adh/host.json (and active host-state.json)
    # so `adh host start` works from any working directory after an initial `--host-dir`.
    for saved_path, src in (
        (_read_saved_host_dir(host_prefs_path()), "saved:host.json"),
        (_read_saved_host_dir(host_state_path()), "saved:host-state.json"),
    ):
        if saved_path:
            candidates.append((Path(saved_path), src))

    seen: set[str] = set()
    for path, src in candidates:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        layout = _probe_host_root(path, src)
        if layout:
            return layout
    return None


def _read_saved_host_dir(path: Path) -> str | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        for key in ("hostDir", "host_dir", "daemonDir", "daemon_dir"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return None
    except (OSError, json.JSONDecodeError):
        return None


def _save_host_prefs(layout: HostLayout, data_dir: Path, port: int) -> None:
    p = host_prefs_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        existing: dict[str, Any] = {}
        if p.is_file():
            try:
                loaded = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except (OSError, json.JSONDecodeError):
                existing = {}
        existing.update(
            {
                "hostDir": str(layout.daemon_dir.parent),
                "daemonDir": str(layout.daemon_dir),
                "dataDir": str(data_dir),
                "port": port,
                "updatedAt": datetime.now(timezone.utc).isoformat(),
            }
        )
        p.write_text(json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


def _read_state() -> dict[str, Any] | None:
    p = host_state_path()
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _write_state(payload: dict[str, Any]) -> None:
    p = host_state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _clear_state() -> None:
    try:
        host_state_path().unlink(missing_ok=True)
    except OSError:
        pass


def _is_valid_pid(pid: Any) -> bool:
    """PID must be a positive int; JSON booleans are not PIDs."""
    return isinstance(pid, int) and not isinstance(pid, bool) and pid > 0


def _read_boot_id() -> str | None:
    """Return a stable identifier for the current OS boot (used to reject PID reuse)."""
    if os.name == "nt":
        # Creation FILETIME (per-process) is already unique across reboots; no boot id needed.
        return None
    if sys.platform.startswith("linux"):
        try:
            value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
            return value or None
        except OSError:
            return None
    try:
        r = subprocess.run(
            ["sysctl", "-n", "kern.boottime"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        value = (r.stdout or "").strip()
        return value or None
    except Exception:
        return None


def _process_identity(pid: int) -> dict[str, Any]:
    """Capture a best-effort, post-exec process identity for a verified PID.

    Linux: boot id + /proc/<pid>/stat starttime ticks + exe + cmdline.
    Windows: process creation FILETIME + executable path (QueryFullProcessImageNameW;
    no slow WMI/PowerShell command-line lookup). Limits: Windows does not compare the
    command line, but creation time + image path still detect PID reuse across boots.
    Other POSIX: no /proc, so only an empty/weak identity is available and stop_host
    fails closed rather than killing an unverified PID.
    """
    if not _is_valid_pid(pid):
        return {}
    if os.name == "nt":
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_bool, ctypes.c_ulong]
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.GetProcessTimes.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_ulonglong),
                ctypes.POINTER(ctypes.c_ulonglong),
                ctypes.POINTER(ctypes.c_ulonglong),
                ctypes.POINTER(ctypes.c_ulonglong),
            ]
            kernel32.GetProcessTimes.restype = ctypes.c_int
            kernel32.QueryFullProcessImageNameW.argtypes = [
                ctypes.c_void_p,
                ctypes.c_ulong,
                ctypes.c_wchar_p,
                ctypes.POINTER(ctypes.c_ulong),
            ]
            kernel32.QueryFullProcessImageNameW.restype = ctypes.c_int
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_int
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return {}
            try:
                creation = ctypes.c_ulonglong(0)
                exit_time = ctypes.c_ulonglong(0)
                kernel_time = ctypes.c_ulonglong(0)
                user_time = ctypes.c_ulonglong(0)
                if not kernel32.GetProcessTimes(
                    handle,
                    ctypes.byref(creation),
                    ctypes.byref(exit_time),
                    ctypes.byref(kernel_time),
                    ctypes.byref(user_time),
                ):
                    return {}
                ident: dict[str, Any] = {"creationTime": int(creation.value)}
                buf = ctypes.create_unicode_buffer(32768)
                size = ctypes.c_ulong(len(buf))
                try:
                    if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                        if buf.value:
                            ident["exe"] = buf.value
                except Exception:
                    pass
                return ident
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return {}

    ident = {}
    boot = _read_boot_id()
    if boot:
        ident["bootId"] = boot
    try:
        txt = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="ignore")
        rparen = txt.rfind(")")
        if rparen != -1:
            fields = txt[rparen + 1:].split()
            # Field 22 (starttime ticks) is index 19 after the comm field.
            if len(fields) > 19 and fields[19].isdigit():
                ident["startTicks"] = int(fields[19])
    except OSError:
        pass
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        if exe:
            ident["exe"] = exe
    except OSError:
        pass
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        if raw:
            argv = [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]
            if argv:
                ident["cmdline"] = argv
    except OSError:
        pass
    return ident


_IDENTITY_KEYS = ("bootId", "startTicks", "creationTime", "exe", "cmdline")
_IDENTITY_ALIASES = {
    "boot_id": "bootId",
    "start_ticks": "startTicks",
    "creation_time": "creationTime",
    "exePath": "exe",
    "exe_path": "exe",
    "commandLine": "cmdline",
    "command_line": "cmdline",
}


def _state_identity(state: dict[str, Any] | None) -> dict[str, Any]:
    """Extract stored process identity from nested `identity` and/or top-level state keys."""
    if not isinstance(state, dict):
        return {}
    out: dict[str, Any] = {}
    nested = state.get("identity")
    if isinstance(nested, dict):
        for key, value in nested.items():
            canonical = _IDENTITY_ALIASES.get(key, key)
            if canonical in _IDENTITY_KEYS:
                out[canonical] = value
    for key, value in state.items():
        canonical = _IDENTITY_ALIASES.get(key, key)
        if canonical in _IDENTITY_KEYS and canonical not in out:
            out[canonical] = value
    return out


def _normalize_identity_value(key: str, value: Any) -> Any:
    if key == "exe" and isinstance(value, str):
        return os.path.normcase(os.path.normpath(value))
    if key == "cmdline":
        if isinstance(value, list):
            return [str(part) for part in value]
        if isinstance(value, str):
            return [value]
    return value


def _verify_pid_identity(pid: Any, expected: dict[str, Any]) -> tuple[bool, str]:
    """Return (verified, reason). Fails closed on missing/partial identity or mismatch."""
    if not _is_valid_pid(pid):
        return False, f"invalid pid {pid!r}"
    if not isinstance(expected, dict) or not expected:
        return False, "process identity missing from state"
    expected = {
        key: _normalize_identity_value(key, expected[key])
        for key in _IDENTITY_KEYS
        if expected.get(key) not in (None, "", [])
    }
    if not expected:
        return False, "process identity has no usable fields"
    # Require a real reuse-resistant anchor, not only e.g. a boot id or exe path.
    if not any(expected.get(k) not in (None, "", []) for k in ("startTicks", "creationTime", "cmdline", "exe")):
        return False, "process identity lacks start time/cmdline/exe"
    current_raw = _process_identity(int(pid))
    if not current_raw:
        return False, "could not read current process identity"
    for key, expected_value in expected.items():
        if key not in current_raw:
            return False, f"current process has no {key} to verify"
        current_value = _normalize_identity_value(key, current_raw[key])
        if current_value != expected_value:
            return False, f"process identity mismatch on {key}"
    return True, ""


def _pid_alive(pid: int | None) -> bool:
    if not _is_valid_pid(pid):
        return False
    if os.name == "nt":
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED => process exists
            try:
                exit_code = ctypes.c_ulong(0)
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return exit_code.value == STILL_ACTIVE
                return False
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            pass
        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
            )
            return f'"{pid}"' in r.stdout
        except Exception:
            return False
    try:
        wpid, _status = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            return False
    except ChildProcessError:
        pass
    except OSError:
        pass
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    # On Linux, an unreaped zombie process ('Z'/'X') still responds to kill(pid, 0)
    try:
        stat_p = Path(f"/proc/{pid}/stat")
        if stat_p.is_file():
            txt = stat_p.read_text(encoding="ascii", errors="ignore")
            rparen = txt.rfind(")")
            if rparen != -1:
                fields = txt[rparen + 1:].split()
                if fields and fields[0] in ("Z", "X", "x"):
                    return False
    except OSError:
        pass
    return True


def _tail_log(lines: int = 20) -> str:
    p = host_log_path()
    if not p.is_file():
        return ""
    try:
        text = p.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(text[-max(1, lines) :])
    except OSError:
        return ""


def host_status(port: int | None = None, *, timeout: float = 2.0) -> dict[str, Any]:
    state = _read_state()
    state_pid = state.get("pid") if state and _is_valid_pid(state.get("pid")) else None
    state_port = int(state["port"]) if state and isinstance(state.get("port"), int) else None
    state_alive = _pid_alive(state_pid) if state_pid else False
    if port is None:
        effective_port = state_port if (state_alive and state_port) else DEFAULT_PORT
    else:
        effective_port = port
    endpoint = HostEndpoint.from_url(f"http://127.0.0.1:{effective_port}")
    probed = probe_endpoint(endpoint, timeout=timeout)
    online = probed.properties.get("status") == "online"
    state_matches_port = bool(state and (state.get("port") is None or state.get("port") == effective_port))
    managed_pid = state_pid if state_matches_port else None
    managed_alive = False
    if _is_valid_pid(managed_pid) and _pid_alive(managed_pid):
        managed_alive, _why = _verify_pid_identity(managed_pid, _state_identity(state))
    return {
        "online": online,
        "endpoint": endpoint.base_url,
        "mcpUrl": endpoint.mcp_url,
        "version": probed.properties.get("version") if online else None,
        "service": probed.properties.get("service") if online else None,
        "mcpTools": probed.properties.get("mcp_tools") if online else None,
        "agents": probed.properties.get("agents") if online else None,
        "update": probed.properties.get("update") if online else None,
        "managed": bool(state_matches_port and managed_alive),
        "managedPid": managed_pid if managed_alive else None,
        "dataDir": state.get("dataDir") if state_matches_port else str(default_data_dir()),
        "logFile": str(host_log_path()),
        "stateFile": str(host_state_path()),
    }


def start_host(
    *,
    port: int = DEFAULT_PORT,
    host_dir: str | None = None,
    data_dir: str | None = None,
    lan_only: bool = False,
    timeout: float = 15.0,
) -> dict[str, Any]:
    endpoint = HostEndpoint.from_url(f"http://127.0.0.1:{port}")
    existing = probe_endpoint(endpoint, timeout=1.5)
    if existing.properties.get("status") == "online":
        return {
            "ok": True,
            "started": False,
            "alreadyRunning": True,
            "endpoint": endpoint.base_url,
            "mcpUrl": endpoint.mcp_url,
            "version": existing.properties.get("version"),
            "mcpTools": existing.properties.get("mcp_tools"),
            "logFile": str(host_log_path()),
        }

    layout = find_host_layout(host_dir)
    if layout is None:
        return {
            "ok": False,
            "error": "Host ADH Daemon files not found. Set ADH_HOST_DIR or pass --host-dir <path>, "
            "or download the portable Host bundle from https://github.com/decrypthub/AndroidDecryptHub/releases/latest",
        }

    resolved_data = Path(data_dir).expanduser() if data_dir else default_data_dir()
    resolved_data.mkdir(parents=True, exist_ok=True)
    log_file = host_log_path()
    log_file.parent.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["ADH_HTTP_PORT"] = str(port)
    env["ADH_DATA_DIR"] = str(resolved_data)
    if lan_only:
        env["ADH_LAN_ONLY"] = "1"
    if layout.adb_dir:
        env["PATH"] = str(layout.adb_dir) + os.pathsep + env.get("PATH", "")

    cmd = [str(layout.node_bin), "--env-file-if-exists=.env.local", str(layout.entry_file)]
    # Fallback when custom stub binaries (e.g. Python in tests) do not accept Node flags:
    if not layout.node_bin.name.lower().startswith("node"):
        cmd = [str(layout.node_bin), str(layout.entry_file)]

    popen_kwargs: dict[str, Any] = {
        "cwd": str(layout.daemon_dir),
        "env": env,
        "stdin": subprocess.DEVNULL,
    }
    if os.name == "nt":
        creation_flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
        popen_kwargs["creationflags"] = creation_flags
    else:
        popen_kwargs["start_new_session"] = True

    with log_file.open("ab") as log_handle:
        popen_kwargs["stdout"] = log_handle
        popen_kwargs["stderr"] = subprocess.STDOUT
        proc = subprocess.Popen(cmd, **popen_kwargs)

    identity = _process_identity(proc.pid)
    state_payload = {
        "pid": proc.pid,
        "port": port,
        "hostDir": str(layout.daemon_dir.parent),
        "daemonDir": str(layout.daemon_dir),
        "nodeBin": str(layout.node_bin),
        "dataDir": str(resolved_data),
        "logFile": str(log_file),
        "startedAt": datetime.now(timezone.utc).isoformat(),
        "identity": identity,
        **identity,
    }
    _write_state(state_payload)

    deadline = time.monotonic() + max(1.0, timeout)
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            _clear_state()
            return {
                "ok": False,
                "error": f"Host exited immediately with code {rc}",
                "logFile": str(log_file),
                "logTail": _tail_log(20),
            }
        probed = probe_endpoint(endpoint, timeout=1.0)
        if probed.properties.get("status") == "online":
            _write_state(state_payload)
            _save_host_prefs(layout, resolved_data, port)
            return {
                "ok": True,
                "started": True,
                "alreadyRunning": False,
                "pid": proc.pid,
                "endpoint": endpoint.base_url,
                "mcpUrl": endpoint.mcp_url,
                "version": probed.properties.get("version"),
                "mcpTools": probed.properties.get("mcp_tools"),
                "dataDir": str(resolved_data),
                "logFile": str(log_file),
                "layoutSource": layout.source,
            }
        time.sleep(0.25)

    return {
        "ok": False,
        "error": f"Host did not become ready on {endpoint.health_url} within {timeout:.1f}s (pid={proc.pid} still running; check log before retrying)",
        "pid": proc.pid,
        "logFile": str(log_file),
        "logTail": _tail_log(20),
    }


def _find_listening_pid_win32(port: int) -> int | None:
    """Query Win32 GetExtendedTcpTable (IPv4 + IPv6 listeners) without spawning netstat."""
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi")
        iphlpapi.GetExtendedTcpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.c_bool,
            ctypes.c_ulong,
            ctypes.c_int,
            ctypes.c_ulong,
        ]
        iphlpapi.GetExtendedTcpTable.restype = ctypes.c_ulong
    except Exception:
        return None
    TCP_TABLE_OWNER_PID_LISTENER = 3
    ERROR_INSUFFICIENT_BUFFER = 122
    for family, row_size, port_off, pid_off in (
        (socket.AF_INET, 24, 8, 20),
        (socket.AF_INET6, 56, 20, 52),
    ):
        size = ctypes.c_ulong(0)
        rc = iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_LISTENER, 0)
        if rc != ERROR_INSUFFICIENT_BUFFER or size.value < 4:
            continue
        buf = (ctypes.c_ubyte * size.value)()
        rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_LISTENER, 0)
        if rc != 0:
            continue
        raw = bytes(buf)
        count = struct.unpack_from("<I", raw, 0)[0]
        offset = 4
        for _ in range(count):
            if offset + row_size > len(raw):
                break
            local_port_raw = struct.unpack_from("<I", raw, offset + port_off)[0]
            local_port = socket.ntohs(local_port_raw & 0xFFFF)
            if local_port == port:
                pid = struct.unpack_from("<I", raw, offset + pid_off)[0]
                if pid > 0:
                    return int(pid)
            offset += row_size
    return None


def _find_listening_pid(port: int) -> int | None:
    """Return the PID listening on TCP `port` on this machine, or None if unavailable."""
    if os.name == "nt":
        win_pid = _find_listening_pid_win32(port)
        if win_pid is not None:
            return win_pid
        try:
            r = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                check=False,
            )
            suffix = f":{port}"
            for line in r.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0].upper() in ("TCP", "TCPV6") and parts[3].upper() == "LISTENING":
                    if parts[1].endswith(suffix):
                        try:
                            pid = int(parts[4])
                            if pid > 0:
                                return pid
                        except ValueError:
                            pass
        except Exception:
            return None
        return None
    for cmd in (
        ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t"],
        ["fuser", f"{port}/tcp"],
    ):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            for tok in r.stdout.split():
                tok = tok.strip().rstrip("m")
                if tok.isdigit() and int(tok) > 0:
                    return int(tok)
        except Exception:
            continue
    return None


def _terminate_pid(pid: int, *, expected_identity: dict[str, Any] | None = None) -> str | None:
    """Terminate a verified process by PID. Returns error string on failure, or None.

    When `expected_identity` is provided it is checked before the first signal and
    re-checked before any escalation (SIGKILL / TerminateProcess) so a recycled PID is
    never signalled.
    """
    if not _is_valid_pid(pid):
        return f"refusing to terminate invalid pid {pid!r}"
    if expected_identity is not None:
        ok, why = _verify_pid_identity(pid, expected_identity)
        if not ok:
            return f"refusing to terminate pid {pid}: {why}"
    try:
        if os.name == "nt":
            r = subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            if r.returncode != 0 and _pid_alive(pid):
                if expected_identity is not None:
                    ok, why = _verify_pid_identity(pid, expected_identity)
                    if not ok:
                        return f"refusing TerminateProcess for pid {pid}: {why}"
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                PROCESS_TERMINATE = 0x0001
                handle = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
                if not handle:
                    return (r.stderr or r.stdout or f"failed to terminate pid {pid}").strip()
                try:
                    if not kernel32.TerminateProcess(handle, 1):
                        return f"TerminateProcess failed for pid {pid} (err={ctypes.get_last_error()})"
                finally:
                    kernel32.CloseHandle(handle)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and _pid_alive(pid):
                time.sleep(0.1)
            if _pid_alive(pid):
                return f"process {pid} is still alive after termination attempt"
        else:
            os.kill(pid, signal.SIGTERM)
            for _ in range(25):
                if not _pid_alive(pid):
                    break
                time.sleep(0.2)
            if _pid_alive(pid):
                if expected_identity is not None:
                    ok, why = _verify_pid_identity(pid, expected_identity)
                    if not ok:
                        return f"refusing SIGKILL for pid {pid}: {why}"
                os.kill(pid, signal.SIGKILL)
                for _ in range(15):
                    if not _pid_alive(pid):
                        break
                    time.sleep(0.1)
            if _pid_alive(pid):
                return f"process {pid} is still alive after SIGKILL"
    except OSError as exc:
        return str(exc)
    return None


def stop_host(*, port: int | None = None, force: bool = False) -> dict[str, Any]:
    state = _read_state()
    state_matches_port = bool(
        state and (port is None or state.get("port") is None or state.get("port") == port)
    )
    if state_matches_port and state is not None and "pid" in state and state.get("pid") is not None:
        pid = state.get("pid")
        if not _is_valid_pid(pid):
            return {
                "ok": False,
                "stopped": False,
                "managed": False,
                "port": state.get("port"),
                "error": f"invalid managed Host PID in {host_state_path()}: {pid!r}; refusing to signal",
            }
        if _pid_alive(pid):
            identity = _state_identity(state)
            ok, why = _verify_pid_identity(pid, identity)
            if not ok:
                return {
                    "ok": False,
                    "stopped": False,
                    "managed": False,
                    "pid": pid,
                    "port": state.get("port"),
                    "error": f"refusing to stop pid {pid}: {why}",
                }
            err = _terminate_pid(pid, expected_identity=identity)
            if err:
                return {"ok": False, "stopped": False, "pid": pid, "port": state.get("port"), "error": err}
            _clear_state()
            return {"ok": True, "stopped": True, "pid": pid, "port": state.get("port")}
        _clear_state()

    # Check whether an unmanaged ADH Daemon is listening on `target_port`.
    target_port = port if port is not None else DEFAULT_PORT
    endpoint = HostEndpoint.from_url(f"127.0.0.1:{target_port}")
    probed = probe_endpoint(endpoint, timeout=1.5)
    service = str(probed.properties.get("service") or "")
    if probed.properties.get("status") == "online" and service in ("adhd", "ADH Daemon"):
        detected_pid = _find_listening_pid(target_port)
        if not force:
            pid_hint = f" (pid={detected_pid})" if detected_pid else ""
            return {
                "ok": False,
                "stopped": False,
                "unmanaged": True,
                "port": target_port,
                "endpoint": endpoint.base_url,
                "pid": detected_pid,
                "error": f"Host on :{target_port} is running outside CLI management{pid_hint}; re-run with `adh host stop --force` to stop it",
            }
        if not detected_pid:
            return {
                "ok": False,
                "stopped": False,
                "unmanaged": True,
                "port": target_port,
                "endpoint": endpoint.base_url,
                "error": f"Verified ADH Daemon on :{target_port}, but could not resolve its listening PID to stop it",
            }
        detected_identity = _process_identity(detected_pid)
        err = _terminate_pid(detected_pid, expected_identity=detected_identity if detected_identity else None)
        if err:
            return {"ok": False, "stopped": False, "unmanaged": True, "pid": detected_pid, "port": target_port, "error": err}
        still_online = True
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if probe_endpoint(endpoint, timeout=0.5).properties.get("status") != "online":
                still_online = False
                break
            time.sleep(0.2)
        if still_online:
            return {
                "ok": False,
                "stopped": False,
                "unmanaged": True,
                "pid": detected_pid,
                "port": target_port,
                "error": f"Host on :{target_port} remained online after terminating pid={detected_pid}",
            }
        if state_matches_port:
            _clear_state()
        return {"ok": True, "stopped": True, "forced": True, "unmanaged": True, "pid": detected_pid, "port": target_port}

    return {"ok": True, "stopped": False, "message": "No managed Host process recorded"}


def read_host_logs(lines: int = 50) -> dict[str, Any]:
    p = host_log_path()
    return {
        "ok": p.is_file(),
        "logFile": str(p),
        "content": _tail_log(lines),
    }


def mcp_client_config(
    endpoint_url: str | None = None,
    *,
    auto_start: bool = False,
    focused: bool = False,
) -> dict[str, Any]:
    args = ["mcp"]
    if endpoint_url:
        args.extend(["--endpoint", endpoint_url])
    if auto_start:
        args.append("--auto-start")
    if focused:
        args.append("--focused")
    return {
        "mcpServers": {
            "adh": {
                "command": "adh",
                "args": args,
            }
        }
    }
