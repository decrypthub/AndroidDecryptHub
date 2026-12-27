#!/usr/bin/env python3
"""Sync & verify byte-for-byte parity of the shared PC-side `vmp_core/` package across ADH and IDH."""
from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]  # DecryptHub-all/
ADH_VMP = ROOT / "ADH/AndroidDecryptHub/cli/src/adh/vmp_core"
IDH_VMP = ROOT / "IDH/IOSDecryptHub/cli/src/idh/vmp_core"


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _py_files(base: Path) -> dict[str, Path]:
    if not base.is_dir():
        return {}
    return {
        str(p.relative_to(base)).replace("\\", "/"): p
        for p in sorted(base.rglob("*.py"))
        if "__pycache__" not in p.parts
    }


def sync() -> int:
    src_files = _py_files(ADH_VMP)
    if not src_files:
        print(f"ERROR: source directory empty: {ADH_VMP}", file=sys.stderr)
        return 2
    IDH_VMP.mkdir(parents=True, exist_ok=True)
    # Remove stale files in destination
    for rel, dst in _py_files(IDH_VMP).items():
        if rel not in src_files:
            dst.unlink()
    copied = 0
    for rel, src in src_files.items():
        dst = IDH_VMP / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.is_file() or _sha(src) != _sha(dst):
            shutil.copy2(src, dst)
            copied += 1
    print(f"SYNC_OK files={len(src_files)} updated={copied}")
    return 0


def check() -> int:
    src_files = _py_files(ADH_VMP)
    dst_files = _py_files(IDH_VMP)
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


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check", action="store_true", help="Verify parity without modifying files")
    a = p.parse_args()
    return check() if a.check else sync()


if __name__ == "__main__":
    raise SystemExit(main())
