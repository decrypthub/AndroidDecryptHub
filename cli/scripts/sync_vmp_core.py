#!/usr/bin/env python3
"""Sync & verify byte-for-byte parity of the shared PC-side `vmp_core/` package across ADH and IDH.

By default only files inside this repository are accessed. An external IDH sibling directory or
multi-repo workspace must be explicitly authorized via `--workspace` / `ADH_VMP_WORKSPACE` or
`ADH_IDH_VMP_DIR`.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ADH_REPO_REL = Path("cli/src/adh/vmp_core")
WORKSPACE_ADH_REL = Path("ADH/AndroidDecryptHub/cli/src/adh/vmp_core")
WORKSPACE_IDH_REL = Path("IDH/IOSDecryptHub/cli/src/idh/vmp_core")
ENV_WORKSPACE = "ADH_VMP_WORKSPACE"
ENV_WORKSPACE_ALIASES = (ENV_WORKSPACE, "VMP_WORKSPACE", "ADH_WORKSPACE")
ENV_IDH_DIR = "ADH_IDH_VMP_DIR"
ENV_IDH_DIR_ALIASES = (ENV_IDH_DIR, "IDH_VMP_DIR")


def _env_first(names: tuple[str, ...]) -> str | None:
    for name in names:
        value = os.environ.get(name)
        if value:
            return value
    return None


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _checked_path(path: Path, root: Path, what: str) -> Path:
    root_res = root.expanduser().resolve()
    resolved = path.expanduser().resolve()
    try:
        resolved.relative_to(root_res)
    except ValueError:
        raise ValueError(f"refusing {what} outside allowed root {root_res}: {resolved}") from None
    return resolved


def resolve_paths(workspace: str | None = None) -> tuple[Path, Path, Path, Path]:
    """Return `(source_dir, destination_dir, source_allowed_root, dest_allowed_root)`."""
    ws = workspace if workspace is not None else _env_first(ENV_WORKSPACE_ALIASES)
    if ws:
        root = Path(ws).expanduser().resolve()
        if not root.is_dir():
            raise ValueError(f"workspace is not a directory: {root}")
        adh = _checked_path(root / WORKSPACE_ADH_REL, root, "ADH vmp_core source")
        idh = _checked_path(root / WORKSPACE_IDH_REL, root, "IDH vmp_core destination")
        return adh, idh, root, root

    adh = _checked_path(REPO_ROOT / ADH_REPO_REL, REPO_ROOT, "ADH vmp_core source")
    env_idh = _env_first(ENV_IDH_DIR_ALIASES)
    if env_idh:
        idh = Path(env_idh).expanduser().resolve()
        return adh, idh, REPO_ROOT, idh

    legacy_sibling = (
        REPO_ROOT.parents[1] / WORKSPACE_IDH_REL
        if len(REPO_ROOT.parents) > 1
        else REPO_ROOT / WORKSPACE_IDH_REL
    )
    try:
        idh = _checked_path(legacy_sibling, REPO_ROOT, "IDH vmp_core destination")
    except ValueError:
        raise ValueError(
            f"refusing to access IDH vmp_core outside repository ({legacy_sibling.expanduser().resolve()}); "
            "pass --workspace <multi-repo-root> or set ADH_IDH_VMP_DIR explicitly"
        ) from None
    return adh, idh, REPO_ROOT, REPO_ROOT


def _py_files(base: Path, allowed_root: Path, what: str) -> dict[str, Path]:
    base_checked = _checked_path(base, allowed_root, what)
    if not base_checked.is_dir():
        return {}
    out: dict[str, Path] = {}
    for p in sorted(base_checked.rglob("*.py")):
        if "__pycache__" in p.parts:
            continue
        checked = _checked_path(p, allowed_root, f"{what} file")
        out[str(checked.relative_to(base_checked)).replace("\\", "/")] = checked
    return out


def sync(workspace: str | None = None) -> int:
    try:
        adh_vmp, idh_vmp, adh_root, idh_root = resolve_paths(workspace)
        adh_vmp = _checked_path(adh_vmp, adh_root, "ADH vmp_core source")
        idh_vmp = _checked_path(idh_vmp, idh_root, "IDH vmp_core destination")
        src_files = _py_files(adh_vmp, adh_root, "ADH vmp_core source")
        if not src_files:
            print(f"ERROR: source directory empty: {adh_vmp}", file=sys.stderr)
            return 2
        idh_vmp.mkdir(parents=True, exist_ok=True)
        _checked_path(idh_vmp, idh_root, "IDH vmp_core destination")
        # Remove stale files in destination (path-checked inside allowed root)
        for rel, dst in _py_files(idh_vmp, idh_root, "IDH vmp_core destination").items():
            if rel not in src_files:
                _checked_path(dst, idh_root, "stale destination file").unlink()
        copied = 0
        for rel, src in src_files.items():
            dst = idh_vmp / rel
            _checked_path(dst, idh_root, "IDH destination file")
            dst.parent.mkdir(parents=True, exist_ok=True)
            _checked_path(dst, idh_root, "IDH destination file")
            if not dst.is_file() or _sha(src) != _sha(dst):
                shutil.copy2(src, dst)
                copied += 1
        print(f"SYNC_OK files={len(src_files)} updated={copied}")
        return 0
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def check(workspace: str | None = None) -> int:
    try:
        adh_vmp, idh_vmp, adh_root, idh_root = resolve_paths(workspace)
        src_files = _py_files(adh_vmp, adh_root, "ADH vmp_core source")
        if not src_files:
            print(f"ERROR: source directory empty: {adh_vmp}", file=sys.stderr)
            return 2
        dst_files = _py_files(idh_vmp, idh_root, "IDH vmp_core destination")
        diffs: list[str] = []
        for rel in sorted(set(src_files) | set(dst_files)):
            if rel not in src_files:
                diffs.append(f"EXTRA_IN_IDH:{rel}")
            elif rel not in dst_files:
                diffs.append(f"MISSING_IN_IDH:{rel}")
            elif _sha(src_files[rel]) != _sha(dst_files[rel]):
                diffs.append(f"SHA_MISMATCH:{rel}")
        if diffs:
            print("PARITY_FAIL " + " ".join(diffs), file=sys.stderr)
            return 1
        print(f"PARITY_OK files={len(src_files)}")
        return 0
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check", action="store_true", help="Verify parity without modifying files")
    p.add_argument(
        "--workspace",
        help="explicit multi-repo workspace root containing ADH/AndroidDecryptHub and IDH/IOSDecryptHub",
    )
    a = p.parse_args(argv)
    try:
        return check(a.workspace) if a.check else sync(a.workspace)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
