"""adh self-update: dual-package (android-decrypt-hub + decrypthub-vmp-core) PyPI/mirror check & upgrade."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import __version__
from .config import config_path

PACKAGE_NAME = "android-decrypt-hub"
CORE_PACKAGE_NAME = "decrypthub-vmp-core"
DEFAULT_UPDATE_INTERVAL = 24 * 3600

try:
    from decrypthub_vmp_core import pkg_updater as _core_updater  # type: ignore[attr-defined]
except Exception:  # pragma: no cover - graceful fallback on decrypthub-vmp-core < 0.4.0
    _core_updater = None

_FALLBACK_SOURCES = (
    "https://pypi.org/pypi/{package}/json",
    "https://pypi.tuna.tsinghua.edu.cn/simple/{package}/",
    "https://mirrors.aliyun.com/pypi/simple/{package}/",
)
_PEP503_RE = re.compile(
    r"(?:^|[\s/>\"'=])([a-z0-9][a-z0-9._-]*?)-(\d+\.\d+(?:\.\d+)*)(?:-py\d|\.tar\.gz|\.whl)",
    re.IGNORECASE | re.MULTILINE,
)

_STATE_DEFAULTS: dict[str, Any] = {
    "auto_update": True,
    "update_interval": DEFAULT_UPDATE_INTERVAL,
    "last_update_check": 0.0,
    "last_update_version": "",
    "last_vmp_core_version": "",
}


def update_state_path() -> Path:
    override = os.environ.get("ADH_UPDATE_STATE_PATH", "").strip()
    if override:
        return Path(override).expanduser()
    return config_path().parent / "update-state.json"


def current_vmp_core_version() -> str:
    try:
        from decrypthub_vmp_core import __version__ as core_ver
        return str(core_ver)
    except Exception:
        return "0.0.0"


def version_tuple(value: str | None) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", str(value or ""))]
    return tuple(nums) if nums else (0,)


def is_newer(latest: str | None, current: str | None) -> bool:
    if not latest or not current:
        return False
    left = version_tuple(latest)
    right = version_tuple(current)
    n = max(len(left), len(right))
    left = left + (0,) * (n - len(left))
    right = right + (0,) * (n - len(right))
    return left > right


def _env_bool(name: str) -> bool | None:
    raw = os.environ.get(name)
    if raw is None:
        return None
    norm = raw.strip().casefold()
    if norm in {"1", "true", "yes", "on"}:
        return True
    if norm in {"0", "false", "no", "off"}:
        return False
    return None


def load_update_state(path: Path | None = None) -> dict[str, Any]:
    target = path or update_state_path()
    state = dict(_STATE_DEFAULTS)
    if target.is_file():
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raw = {}
        if isinstance(raw, dict):
            for key, default in _STATE_DEFAULTS.items():
                val = raw.get(key, default)
                if isinstance(default, bool):
                    state[key] = bool(val)
                elif isinstance(default, float):
                    try:
                        state[key] = float(val)
                    except (TypeError, ValueError):
                        state[key] = default
                elif isinstance(default, int):
                    try:
                        state[key] = int(val)
                    except (TypeError, ValueError):
                        state[key] = default
                elif isinstance(val, str):
                    state[key] = val
    auto_env = _env_bool("ADH_AUTO_UPDATE")
    if auto_env is not None:
        state["auto_update"] = auto_env
    return state


def save_update_state(state: dict[str, Any], path: Path | None = None) -> None:
    target = path or update_state_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {k: state.get(k, d) for k, d in _STATE_DEFAULTS.items()}
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(tmp_name, target)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)


def update_state(path: Path | None = None, **changes: Any) -> dict[str, Any]:
    st = load_update_state(path)
    for k, v in changes.items():
        if k in _STATE_DEFAULTS:
            st[k] = v
    with contextlib.suppress(OSError):
        save_update_state(st, path)
    return st


def _fetch_package_version(package: str, timeout: float = 4.0) -> str | None:
    if _core_updater is not None and hasattr(_core_updater, "fetch_latest_package_version"):
        return _core_updater.fetch_latest_package_version(package, timeout=timeout)
    want = re.sub(r"[-_.]+", "_", package.strip().lower())
    for tmpl in _FALLBACK_SOURCES:
        url = tmpl.format(package=package)
        try:
            req = urllib.request.Request(
                url,
                headers={"Accept": "application/vnd.pypi.simple.v1+json, application/json;q=0.9, text/html;q=0.8"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        text = raw.strip()
        if text.startswith("{"):
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                obj = None
            if isinstance(obj, dict):
                info = obj.get("info")
                if isinstance(info, dict) and isinstance(info.get("version"), str) and info["version"]:
                    return info["version"].strip()
                files = obj.get("files")
                if isinstance(files, list):
                    text = "\n".join(str(f.get("filename") or "") for f in files if isinstance(f, dict))
        best: str | None = None
        for m in _PEP503_RE.finditer(text):
            if re.sub(r"[-_.]+", "_", m.group(1).lower()) == want:
                if best is None or is_newer(m.group(2), best):
                    best = m.group(2)
        if best:
            return best
    return None


def latest_pypi_version(timeout: float = 4.0) -> str | None:
    return _fetch_package_version(PACKAGE_NAME, timeout=timeout)


def latest_vmp_core_version(timeout: float = 4.0) -> str | None:
    return _fetch_package_version(CORE_PACKAGE_NAME, timeout=timeout)


_DEFAULT_LATEST_PYPI = latest_pypi_version
_DEFAULT_LATEST_CORE = latest_vmp_core_version


def detect_install_method() -> str:
    override = os.environ.get("ADH_INSTALL_METHOD", "").strip()
    if override:
        return override.casefold()
    if _core_updater is not None and hasattr(_core_updater, "detect_cli_install_method"):
        return _core_updater.detect_cli_install_method("adh", env_var="ADH_INSTALL_METHOD")
    candidates = [Path(sys.executable).resolve()]
    script = shutil.which("adh")
    if script:
        candidates.append(Path(script).resolve())
    for cand in candidates:
        low = str(cand).casefold()
        if "uv" in low and "tools" in low:
            return "uv"
        if "pipx" in low:
            return "pipx"
    return "pip"


def upgrade_commands(method: str, *, upgrade_core: bool = True) -> list[list[str]]:
    if _core_updater is not None and hasattr(_core_updater, "build_dual_upgrade_commands"):
        return _core_updater.build_dual_upgrade_commands(
            method,
            PACKAGE_NAME,
            upgrade_core=upgrade_core,
            core_package=CORE_PACKAGE_NAME,
            python_executable=sys.executable,
        )
    if method == "uv":
        cmd = ["uv", "tool", "upgrade", PACKAGE_NAME]
        if upgrade_core:
            cmd.extend(["--reinstall-package", CORE_PACKAGE_NAME])
        return [cmd]
    if method == "pipx":
        cmds = [["pipx", "upgrade", PACKAGE_NAME]]
        if upgrade_core:
            cmds.append(["pipx", "runpip", PACKAGE_NAME, "install", "--upgrade", CORE_PACKAGE_NAME])
        return cmds
    pkgs = [PACKAGE_NAME, CORE_PACKAGE_NAME] if upgrade_core else [PACKAGE_NAME]
    return [[sys.executable, "-m", "pip", "install", "--upgrade", *pkgs]]


def run_upgrade(
    method: str,
    *,
    capture: bool = True,
    upgrade_core: bool = True,
    force: bool = False,
    uv_tool_dir: str | Path | None = None,
) -> tuple[bool, str]:
    if _core_updater is not None and hasattr(_core_updater, "run_dual_upgrade"):
        kwargs: dict[str, Any] = {
            "upgrade_core": upgrade_core,
            "core_package": CORE_PACKAGE_NAME,
            "capture": capture,
            "python_executable": sys.executable,
            "force": force,
        }
        if uv_tool_dir is not None:
            kwargs["uv_tool_dir"] = uv_tool_dir
        try:
            return _core_updater.run_dual_upgrade(method, PACKAGE_NAME, **kwargs)
        except TypeError:
            kwargs.pop("uv_tool_dir", None)
            return _core_updater.run_dual_upgrade(method, PACKAGE_NAME, **kwargs)
    if _core_updater is not None and hasattr(_core_updater, "should_allow_auto_upgrade"):
        allowed, reason = _core_updater.should_allow_auto_upgrade(method, package_name=PACKAGE_NAME, force=force)
        if not allowed:
            return False, reason
    elif (method or "").strip().casefold() == "editable" and not force:
        return (
            False,
            f"Auto-upgrade blocked: '{PACKAGE_NAME}' is installed in editable (source-checkout) mode. "
            "Pull/update your local git repository directly (or pass force=True) so local edits are not overwritten.",
        )
    commands = upgrade_commands(method, upgrade_core=upgrade_core)
    outputs: list[str] = []
    for cmd in commands:
        try:
            res = subprocess.run(cmd, check=False, capture_output=capture, text=True)
        except OSError as exc:
            return False, str(exc)
        if capture:
            out = ((res.stdout or "") + (res.stderr or "")).strip()
            if out:
                outputs.append(out)
        if res.returncode != 0:
            return False, "\n".join(outputs).strip() or f"command failed: {' '.join(cmd)}"
    return True, "\n".join(outputs).strip()


@contextlib.contextmanager
def _update_lock() -> Iterator[bool]:
    lock_path = update_state_path().with_suffix(".lock")
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(lock_path, "w", encoding="utf-8")  # noqa: SIM115
    except OSError:
        yield True
        return
    with handle:
        try:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            backend = "fcntl"
        except ImportError:
            try:
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                backend = "msvcrt"
            except (ImportError, OSError):
                yield False
                return
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            with contextlib.suppress(OSError):
                if backend == "fcntl":
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                elif backend == "msvcrt":
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def cached_update_status() -> dict[str, Any]:
    st = load_update_state()
    cli_latest = str(st.get("last_update_version") or "").strip() or None
    if cli_latest and is_newer(__version__, cli_latest):
        cli_latest = __version__
    core_cur = current_vmp_core_version()
    core_latest = str(st.get("last_vmp_core_version") or "").strip() or None
    if core_latest and is_newer(core_cur, core_latest):
        core_latest = core_cur
    cli_avail = is_newer(cli_latest, __version__)
    core_avail = is_newer(core_latest, core_cur)
    return {
        "cli": {"name": PACKAGE_NAME, "current": __version__, "latest": cli_latest, "updateAvailable": cli_avail},
        "vmpCore": {"name": CORE_PACKAGE_NAME, "current": core_cur, "latest": core_latest, "updateAvailable": core_avail},
        "anyUpdateAvailable": bool(cli_avail or core_avail),
        "autoUpdate": bool(st.get("auto_update", True)),
    }


def mcp_update_notice(
    *,
    host_version: str | None = None,
    host_latest: str | None = None,
    host_release_url: str | None = None,
    device_version: str | None = None,
) -> dict[str, Any] | None:
    """Zero-network structured `updateNotice` builder for MCP `initialize` / `quick_triage` / `status`."""
    cached = cached_update_status()
    cli_st = cached["cli"]
    core_st = cached["vmpCore"]
    if _core_updater is not None and hasattr(_core_updater, "build_mcp_update_notice"):
        return _core_updater.build_mcp_update_notice(
            cli_name="adh",
            cli_version=cli_st["current"],
            core_version=core_st["current"],
            cached_cli_latest=cli_st["latest"],
            cached_core_latest=core_st["latest"],
            device_version=device_version,
            host_version=host_version,
            host_latest=host_latest,
            host_release_url=host_release_url,
        )
    host_avail = bool(host_latest and host_version and is_newer(host_latest, host_version))
    skew: str | None = None
    if device_version and host_version:
        if is_newer(device_version, host_version):
            skew = "host_behind_device"
        elif is_newer(host_version, device_version):
            skew = "device_behind_host"
    if not (cli_st["updateAvailable"] or core_st["updateAvailable"] or host_avail or skew):
        return None
    parts: list[str] = []
    cmds: list[str] = []
    if cli_st["updateAvailable"] or core_st["updateAvailable"]:
        parts.append("Desktop Python update available (run `adh update`).")
        cmds.append("adh update")
    if skew == "host_behind_device" or host_avail:
        parts.append("PC Host update available (run `adh host update`).")
        cmds.append("adh host update")
    elif skew == "device_behind_host":
        parts.append(f"Phone module ({device_version}) is older than PC Host ({host_version}).")
    return {
        "updateAvailable": True,
        "cli": cli_st,
        "vmpCore": core_st,
        **({"deviceVersion": device_version} if device_version else {}),
        **({"versionSkew": skew} if skew else {}),
        "summary": " ".join(parts),
        "recommendedCommands": cmds,
    }


def _should_query_core() -> bool:
    if latest_pypi_version is not _DEFAULT_LATEST_PYPI and latest_vmp_core_version is _DEFAULT_LATEST_CORE:
        return False
    return True


def check_for_update(timeout: float = 4.0) -> dict[str, Any]:
    latest = latest_pypi_version(timeout=timeout)
    core_cur = current_vmp_core_version()
    core_latest = latest_vmp_core_version(timeout=timeout) if _should_query_core() else None
    changes: dict[str, Any] = {}
    if latest:
        changes["last_update_check"] = time.time()
        changes["last_update_version"] = latest
    if core_latest:
        changes["last_update_check"] = time.time()
        changes["last_vmp_core_version"] = core_latest
    if changes:
        update_state(**changes)
    cli_avail = is_newer(latest, __version__)
    core_avail = is_newer(core_latest, core_cur)
    return {
        "current": __version__,
        "latest": latest,
        "update_available": cli_avail,
        "core_current": core_cur,
        "core_latest": core_latest,
        "core_update_available": core_avail,
        "any_update_available": bool(cli_avail or core_avail),
        "install_method": detect_install_method(),
    }


def maybe_auto_update(
    *,
    force: bool = False,
    allow_upgrade: bool = False,
    stream: Any = None,
) -> dict[str, Any]:
    """Throttled background version check (and optional upgrade). Never touches stdout."""
    if stream is None:
        stream = sys.stderr
    st = load_update_state()
    if not st.get("auto_update", True) and not force:
        return {"status": "disabled"}
    now = time.time()
    last_check = float(st.get("last_update_check") or 0.0)
    interval = float(st.get("update_interval") or DEFAULT_UPDATE_INTERVAL)
    if not force and last_check and (now - last_check) < interval:
        return {"status": "throttled", "last_check": last_check}
    info = check_for_update(timeout=4.0)
    if not info["latest"] and not info["core_latest"]:
        return {"status": "network-error"}
    if not info["any_update_available"]:
        return {"status": "up-to-date", **info}
    if info["update_available"]:
        print(f"adh: CLI update available ({info['current']} -> {info['latest']}); run `adh update`", file=stream)
    if info["core_update_available"]:
        print(
            f"adh: {CORE_PACKAGE_NAME} update available ({info['core_current']} -> {info['core_latest']}); run `adh update`",
            file=stream,
        )
    if not allow_upgrade:
        return {"status": "available", **info}
    with _update_lock() as locked:
        if not locked:
            return {"status": "locked", **info}
        method = detect_install_method()
        ok, output = run_upgrade(method, capture=True)
    if ok:
        print("adh: upgraded Python packages; restart active `adh mcp` sessions to load the new version", file=stream)
        return {"status": "upgraded", "method": method, **info}
    print(f"adh: auto-update failed ({method}): {output}", file=stream)
    return {"status": "failed", "method": method, "error": output, **info}
