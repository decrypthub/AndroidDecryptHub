from __future__ import annotations

import json
import os
import shutil
import signal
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

    cwd = Path.cwd()
    candidates.append((cwd, "cwd"))
    candidates.append((cwd / "AndroidDecryptHub", "cwd-subdir"))
    candidates.append((cwd.parent / "AndroidDecryptHub", "sibling-repo"))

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


def _pid_alive(pid: int | None) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            return f'"{pid}"' in r.stdout
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _tail_log(lines: int = 20) -> str:
    p = host_log_path()
    if not p.is_file():
        return ""
    try:
        text = p.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(text[-max(1, lines) :])
    except OSError:
        return ""


def host_status(port: int = DEFAULT_PORT, *, timeout: float = 2.0) -> dict[str, Any]:
    state = _read_state()
    effective_port = port or (int(state["port"]) if state and isinstance(state.get("port"), int) else DEFAULT_PORT)
    endpoint = HostEndpoint.from_url(f"http://127.0.0.1:{effective_port}")
    probed = probe_endpoint(endpoint, timeout=timeout)
    online = probed.properties.get("status") == "online"
    managed_pid = state.get("pid") if state else None
    managed_alive = _pid_alive(managed_pid) if managed_pid else False
    return {
        "online": online,
        "endpoint": endpoint.base_url,
        "mcpUrl": endpoint.mcp_url,
        "version": probed.properties.get("version") if online else None,
        "service": probed.properties.get("service") if online else None,
        "mcpTools": probed.properties.get("mcp_tools") if online else None,
        "agents": probed.properties.get("agents") if online else None,
        "update": probed.properties.get("update") if online else None,
        "managed": bool(state and managed_alive),
        "managedPid": managed_pid if managed_alive else None,
        "dataDir": state.get("dataDir") if state else str(default_data_dir()),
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

    deadline = time.monotonic() + max(1.0, timeout)
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            return {
                "ok": False,
                "error": f"Host exited immediately with code {rc}",
                "logFile": str(log_file),
                "logTail": _tail_log(20),
            }
        probed = probe_endpoint(endpoint, timeout=1.0)
        if probed.properties.get("status") == "online":
            _write_state(
                {
                    "pid": proc.pid,
                    "port": port,
                    "hostDir": str(layout.daemon_dir.parent),
                    "daemonDir": str(layout.daemon_dir),
                    "nodeBin": str(layout.node_bin),
                    "dataDir": str(resolved_data),
                    "logFile": str(log_file),
                    "startedAt": datetime.now(timezone.utc).isoformat(),
                }
            )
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


def _find_listening_pid(port: int) -> int | None:
    """Return the PID listening on TCP `port` on this machine, or None if unavailable."""
    if os.name == "nt":
        try:
            r = subprocess.run(
                ["netstat", "-ano", "-p", "tcp"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            suffix = f":{port}"
            for line in r.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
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


def _terminate_pid(pid: int) -> str | None:
    """Terminate a process by PID. Returns error string on OS failure, or None."""
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=10, check=False)
        else:
            os.kill(pid, signal.SIGTERM)
            for _ in range(25):
                if not _pid_alive(pid):
                    break
                time.sleep(0.2)
            if _pid_alive(pid):
                os.kill(pid, signal.SIGKILL)
    except OSError as exc:
        return str(exc)
    return None


def stop_host(*, port: int = DEFAULT_PORT, force: bool = False) -> dict[str, Any]:
    state = _read_state()
    if state and isinstance(state.get("pid"), int):
        pid = int(state["pid"])
        if _pid_alive(pid):
            err = _terminate_pid(pid)
            if err:
                return {"ok": False, "pid": pid, "error": err}
            _clear_state()
            return {"ok": True, "stopped": True, "pid": pid, "port": state.get("port")}
        _clear_state()

    # Check whether an unmanaged ADH Daemon is listening on `port`.
    endpoint = HostEndpoint.from_url(f"127.0.0.1:{port}")
    probed = probe_endpoint(endpoint, timeout=1.5)
    service = str(probed.properties.get("service") or "")
    if probed.properties.get("status") == "online" and service in ("adhd", "ADH Daemon"):
        detected_pid = _find_listening_pid(port)
        if not force:
            pid_hint = f" (pid={detected_pid})" if detected_pid else ""
            return {
                "ok": False,
                "stopped": False,
                "unmanaged": True,
                "port": port,
                "endpoint": endpoint.base_url,
                "pid": detected_pid,
                "error": f"Host on :{port} is running outside CLI management{pid_hint}; re-run with `adh host stop --force` to stop it",
            }
        if not detected_pid:
            return {
                "ok": False,
                "stopped": False,
                "unmanaged": True,
                "port": port,
                "endpoint": endpoint.base_url,
                "error": f"Verified ADH Daemon on :{port}, but could not resolve its listening PID to stop it",
            }
        err = _terminate_pid(detected_pid)
        if err:
            return {"ok": False, "stopped": False, "unmanaged": True, "pid": detected_pid, "port": port, "error": err}
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if probe_endpoint(endpoint, timeout=0.5).properties.get("status") != "online":
                break
            time.sleep(0.2)
        _clear_state()
        return {"ok": True, "stopped": True, "forced": True, "unmanaged": True, "pid": detected_pid, "port": port}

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
