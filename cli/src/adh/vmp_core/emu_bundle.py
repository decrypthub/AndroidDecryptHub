"""Standardized cross-platform Live-to-Offline Emulation Snapshot Bundle (`emu_bundle/`).

Format:
  <bundle_dir>/
    manifest.json         # schemaVersion, platform, arch, imagePath, imageBase, segments[], meta
    regs.json             # x0..x30, sp, pc, nzcv, tpidr_el0
    segments/
      seg_000_<hex>.bin   # raw mapped memory slices (stack, heap objects, module images, bytecode)
    lazy_pages/
      page_<hex>.bin      # 4KB pages fetched on-the-fly via Lazy Live-Fetch and cached locally
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any, Callable


SCHEMA_VERSION = 1


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_bundle_path(root: str | Path, rel: Any, *, what: str = "bundle path") -> Path:
    """Resolve a bundle-relative path, rejecting absolute paths, `..`, and escapes.

    Both lexical `..` components and symlink escapes (checked after `Path.resolve()`)
    are rejected. The resolved path must stay inside the resolved bundle root.
    """
    root_res = Path(root).resolve()
    if not isinstance(rel, str) or not rel.strip():
        raise ValueError(f"{what} must be a non-empty relative path")
    if "\x00" in rel:
        raise ValueError(f"{what} contains a NUL byte")
    win = PureWindowsPath(rel)
    path = Path(rel)
    if (
        path.is_absolute()
        or win.is_absolute()
        or bool(win.drive)
        or rel.startswith(("/", "\\"))
    ):
        raise ValueError(f"{what} must be relative to the bundle root: {rel!r}")
    if any(part == ".." for part in path.parts) or any(part == ".." for part in win.parts):
        raise ValueError(f"{what} may not traverse outside the bundle root: {rel!r}")
    target = (root_res / path).resolve()
    try:
        target.relative_to(root_res)
    except ValueError:
        raise ValueError(f"{what} escapes the bundle root: {rel!r}") from None
    return target


def _bundle_int(value: Any, what: str, *, minimum: int = 0, maximum: int = (1 << 64) - 1) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{what} must be an integer, not bool")
    if isinstance(value, str):
        try:
            parsed = int(value, 0)
        except ValueError:
            raise ValueError(f"{what} is not a valid integer: {value!r}") from None
    elif isinstance(value, int):
        parsed = value
    else:
        raise ValueError(f"{what} must be an integer")
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"{what} out of range: {parsed}")
    return parsed


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _atomic_write_json(path: Path, obj: Any) -> None:
    _atomic_write_bytes(path, (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


@dataclass
class BundleSegment:
    va: int
    size: int
    file: str
    perms: str = "rw-"
    label: str = ""
    sha256: str = ""


@dataclass
class EmuBundle:
    root: Path
    platform: str = "android"
    arch: str = "arm64"
    image_path: str | None = None
    image_base: int = 0x1_0000_0000
    regs: dict[str, int] = field(default_factory=dict)
    segments: list[BundleSegment] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        out_dir: str | Path,
        *,
        platform: str = "android",
        arch: str = "arm64",
        image_path: str | Path | None = None,
        image_base: int = 0x1_0000_0000,
        regs: dict[str, int] | None = None,
        raw_segments: list[dict[str, Any]] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> "EmuBundle":
        root = Path(out_dir).resolve()
        seg_dir = root / "segments"
        lazy_dir = root / "lazy_pages"
        seg_dir.mkdir(parents=True, exist_ok=True)
        lazy_dir.mkdir(parents=True, exist_ok=True)

        norm_regs: dict[str, int] = {}
        for k, v in (regs or {}).items():
            norm_regs[str(k).lower()] = _bundle_int(v, f"register {k}")

        stored_image: str | None = None
        if image_path:
            src_image = Path(image_path).expanduser().resolve()
            if not src_image.is_file():
                raise ValueError(f"image path is not a file: {image_path}")
            try:
                stored_image = src_image.relative_to(root).as_posix()
                resolve_bundle_path(root, stored_image, what="imagePath")
            except ValueError:
                # Keep the bundle self-contained: copy external images inside `image/`
                # instead of recording an arbitrary host path in manifest.json.
                image_dir = root / "image"
                image_dir.mkdir(parents=True, exist_ok=True)
                safe_name = src_image.name or "image.bin"
                dest = resolve_bundle_path(root, f"image/{safe_name}", what="imagePath")
                dest.parent.mkdir(parents=True, exist_ok=True)
                if dest != src_image:
                    shutil.copyfile(src_image, dest)
                stored_image = f"image/{safe_name}"
                resolve_bundle_path(root, stored_image, what="imagePath")

        seg_entries: list[BundleSegment] = []
        for idx, item in enumerate(raw_segments or []):
            va = int(item["va"], 0) if isinstance(item["va"], str) else int(item["va"])
            data = item["data"]
            if isinstance(data, str):
                data = bytes.fromhex(data)
            if not isinstance(data, (bytes, bytearray)):
                raise ValueError(f"segment {idx} data must be bytes or hex string")
            blob = bytes(data)
            rel = f"segments/seg_{idx:03d}_{va:016x}.bin"
            _atomic_write_bytes(root / rel, blob)
            seg_entries.append(
                BundleSegment(
                    va=va,
                    size=len(blob),
                    file=rel,
                    perms=str(item.get("perms") or "rw-"),
                    label=str(item.get("label") or ""),
                    sha256=_sha256_bytes(blob),
                )
            )

        manifest = {
            "schemaVersion": SCHEMA_VERSION,
            "createdAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "platform": platform,
            "arch": arch,
            "imagePath": stored_image,
            "imageBase": hex(_bundle_int(image_base, "imageBase")),
            "segments": [
                {
                    "va": hex(s.va),
                    "size": s.size,
                    "file": s.file,
                    "perms": s.perms,
                    "label": s.label,
                    "sha256": s.sha256,
                }
                for s in seg_entries
            ],
            "meta": dict(meta or {}),
        }
        _atomic_write_json(root / "manifest.json", manifest)
        _atomic_write_json(root / "regs.json", {k: hex(v) for k, v in norm_regs.items()})
        return cls(
            root=root,
            platform=platform,
            arch=arch,
            image_path=stored_image,
            image_base=_bundle_int(image_base, "imageBase"),
            regs=norm_regs,
            segments=seg_entries,
            meta=dict(meta or {}),
        )

    @classmethod
    def load(cls, bundle_dir: str | Path) -> "EmuBundle":
        root = Path(bundle_dir).resolve()
        manifest_path = resolve_bundle_path(root, "manifest.json", what="manifest.json")
        if not manifest_path.is_file():
            raise ValueError(f"emu_bundle manifest not found: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("emu_bundle manifest.json must be a JSON object")
        if "schemaVersion" in manifest:
            schema_ver = manifest.get("schemaVersion")
            if isinstance(schema_ver, bool) or not isinstance(schema_ver, int):
                raise ValueError(f"invalid emu_bundle schemaVersion: {schema_ver!r}")
            if schema_ver != SCHEMA_VERSION:
                raise ValueError(
                    f"unsupported emu_bundle schemaVersion {schema_ver} (expected {SCHEMA_VERSION})"
                )
        regs_path = resolve_bundle_path(root, "regs.json", what="regs.json")
        regs_raw = json.loads(regs_path.read_text(encoding="utf-8")) if regs_path.is_file() else {}
        if not isinstance(regs_raw, dict):
            raise ValueError("emu_bundle regs.json must be a JSON object")
        regs = {
            str(k).lower(): _bundle_int(v, f"register {k}")
            for k, v in regs_raw.items()
        }
        raw_segments = manifest.get("segments", [])
        if not isinstance(raw_segments, list):
            raise ValueError("emu_bundle manifest segments must be an array")
        segs: list[BundleSegment] = []
        for idx, s in enumerate(raw_segments):
            if not isinstance(s, dict):
                raise ValueError(f"emu_bundle segment[{idx}] must be an object")
            if "va" not in s or "file" not in s:
                raise ValueError(f"emu_bundle segment[{idx}] missing va or file")
            seg_file = s.get("file")
            resolve_bundle_path(root, seg_file, what=f"segment[{idx}].file")
            size = _bundle_int(s.get("size", 0), f"segment[{idx}].size")
            segs.append(
                BundleSegment(
                    va=_bundle_int(s["va"], f"segment[{idx}].va"),
                    size=size,
                    file=seg_file,
                    perms=str(s.get("perms") or "rw-"),
                    label=str(s.get("label") or ""),
                    sha256=str(s.get("sha256") or ""),
                )
            )
        img_raw = manifest.get("imagePath")
        image_path: str | None = None
        if img_raw is not None:
            if not isinstance(img_raw, str):
                raise ValueError("emu_bundle imagePath must be a string")
            resolve_bundle_path(root, img_raw, what="imagePath")
            image_path = img_raw
        img_base = _bundle_int(manifest.get("imageBase", 0x1_0000_0000), "imageBase")
        meta_raw = manifest.get("meta")
        if meta_raw is not None and not isinstance(meta_raw, dict):
            raise ValueError("emu_bundle meta must be an object")
        return cls(
            root=root,
            platform=str(manifest.get("platform") or "android"),
            arch=str(manifest.get("arch") or "arm64"),
            image_path=image_path,
            image_base=img_base,
            regs=regs,
            segments=segs,
            meta=dict(meta_raw or {}),
        )

    def resolve_image_path(self) -> Path | None:
        if not self.image_path:
            return None
        p = resolve_bundle_path(self.root, self.image_path, what="imagePath")
        return p if p.is_file() else None

    def read_segment_bytes(self, seg: BundleSegment) -> bytes:
        p = resolve_bundle_path(self.root, seg.file, what="segment file")
        blob = p.read_bytes()
        if seg.size and len(blob) != seg.size:
            raise ValueError(
                f"emu_bundle segment size mismatch for {seg.file}: declared {seg.size}, actual {len(blob)}"
            )
        if seg.sha256 and _sha256_bytes(blob) != seg.sha256:
            raise ValueError(f"emu_bundle segment corrupted: {seg.file}")
        return blob

    def _lazy_page_path(self, page_va: int) -> Path:
        rel = f"lazy_pages/page_{page_va & ~0xFFF:016x}.bin"
        return resolve_bundle_path(self.root, rel, what="lazy page")

    def get_lazy_page(self, page_va: int) -> bytes | None:
        p = self._lazy_page_path(page_va)
        if p.is_file():
            return p.read_bytes()
        return None

    def cache_lazy_page(self, page_va: int, data: bytes) -> Path:
        p = self._lazy_page_path(page_va)
        _atomic_write_bytes(p, data)
        return p

    def list_lazy_pages(self) -> list[tuple[int, bytes]]:
        lazy_dir = resolve_bundle_path(self.root, "lazy_pages", what="lazy_pages directory")
        if not lazy_dir.is_dir():
            return []
        out: list[tuple[int, bytes]] = []
        for p in sorted(lazy_dir.glob("page_*.bin")):
            try:
                va = int(p.stem.split("_", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            safe_p = resolve_bundle_path(self.root, f"lazy_pages/{p.name}", what="lazy page")
            out.append((va, safe_p.read_bytes()))
        return out

    def summary(self) -> dict[str, Any]:
        return {
            "bundleDir": str(self.root),
            "platform": self.platform,
            "arch": self.arch,
            "imagePath": self.image_path,
            "imageBase": hex(self.image_base),
            "registerCount": len(self.regs),
            "segmentCount": len(self.segments),
            "totalSegmentBytes": sum(s.size for s in self.segments),
            "cachedLazyPages": len(self.list_lazy_pages()),
            "meta": self.meta,
        }


def snapshot_bundle_via_reader(
    out_dir: str | Path,
    *,
    platform: str,
    regs: dict[str, int],
    read_mem: Callable[[int, int], bytes | None],
    image_path: str | Path | None = None,
    image_base: int = 0x1_0000_0000,
    stack_bytes: int = 32768,
    pointer_window_bytes: int = 4096,
    extra_ranges: list[tuple[int, int, str]] | None = None,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an EmuBundle by reading stack, register-pointed memory pages, and explicit ranges
    from a live target via a platform-agnostic `read_mem(va, size) -> bytes | None` callback.
    """
    def _bounded_int(value: Any, what: str, minimum: int, maximum: int) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"INVALID_ARGUMENT: {what} must be an integer")
        if value < minimum or value > maximum:
            raise ValueError(f"INVALID_ARGUMENT: {what} must be between {minimum} and {maximum}")
        return value

    if not callable(read_mem):
        raise ValueError("INVALID_ARGUMENT: read_mem must be callable")
    _bounded_int(stack_bytes, "stack_bytes", 4096, 262144)
    _bounded_int(pointer_window_bytes, "pointer_window_bytes", 4096, 65536)
    _bounded_int(image_base, "image_base", 0, (1 << 64) - 1)
    if not isinstance(regs, dict) or len(regs) > 64:
        raise ValueError("INVALID_ARGUMENT: regs must be an object with at most 64 registers")
    for rk, rv in regs.items():
        if not isinstance(rk, str) or not rk or len(rk) > 32:
            raise ValueError("INVALID_ARGUMENT: register names must be short strings")
        if isinstance(rv, bool) or not isinstance(rv, (int, str)):
            raise ValueError(f"INVALID_ARGUMENT: regs.{rk} must be an integer or hex string")
        try:
            parsed = int(rv, 0) if isinstance(rv, str) else rv
        except ValueError:
            raise ValueError(f"INVALID_ARGUMENT: regs.{rk} is not a valid integer") from None
        if not 0 <= parsed <= (1 << 64) - 1:
            raise ValueError(f"INVALID_ARGUMENT: regs.{rk} out of 64-bit range")
    raw_extra_ranges = list(extra_ranges or [])
    if len(raw_extra_ranges) > 32:
        raise ValueError("INVALID_ARGUMENT: extra_ranges supports at most 32 entries")
    checked_ranges: list[tuple[int, int, str]] = []
    for idx, entry in enumerate(raw_extra_ranges):
        if not isinstance(entry, (tuple, list)) or len(entry) != 3:
            raise ValueError(f"INVALID_ARGUMENT: extra_ranges[{idx}] must be (va, size, label)")
        va_raw, sz_raw, label_raw = entry
        if isinstance(va_raw, bool) or not isinstance(va_raw, (int, str)):
            raise ValueError(f"INVALID_ARGUMENT: extra_ranges[{idx}].va must be an integer or hex string")
        try:
            va_val = int(va_raw, 0) if isinstance(va_raw, str) else va_raw
        except ValueError:
            raise ValueError(f"INVALID_ARGUMENT: extra_ranges[{idx}].va is not valid") from None
        if not 0 <= va_val <= (1 << 64) - 1:
            raise ValueError(f"INVALID_ARGUMENT: extra_ranges[{idx}].va out of range")
        sz_val = _bounded_int(sz_raw, f"extra_ranges[{idx}].size", 1, 1048576)
        checked_ranges.append((va_val, sz_val, str(label_raw or "extra")))

    raw_segments: list[dict[str, Any]] = []
    captured_ranges: list[tuple[int, int]] = []
    errors: list[str] = []

    def _overlaps(va: int, sz: int) -> bool:
        for lo, hi in captured_ranges:
            if va >= lo and va + sz <= hi:
                return True
        return False

    def _capture(va: int, sz: int, label: str, perms: str = "rw-") -> None:
        if va < 0x10000 or sz <= 0:
            return
        aligned_va = va & ~0xFFF
        aligned_end = (va + sz + 0xFFF) & ~0xFFF
        span = aligned_end - aligned_va
        if _overlaps(aligned_va, span):
            return
        blob = read_mem(aligned_va, span)
        if not blob:
            errors.append(f"unreadable:{label}@{hex(aligned_va)}+{span}")
            return
        raw_segments.append({"va": aligned_va, "data": blob, "label": label, "perms": perms})
        captured_ranges.append((aligned_va, aligned_va + len(blob)))

    # 1. Capture stack around SP (fall back to sp page-aligned if sp-4096 hits stack guard page)
    sp = regs.get("sp")
    if sp and sp >= 0x10000:
        before = len(raw_segments)
        lo = max(0x10000, (sp - 4096) & ~0xFFF)
        _capture(lo, stack_bytes, "stack", "rw-")
        if len(raw_segments) == before:
            _capture(sp & ~0xFFF, stack_bytes, "stack", "rw-")

    # 2. Capture memory windows around plausible user pointers in x0..x28
    for i in range(29):
        val = regs.get(f"x{i}")
        if val and 0x10000000 <= (val & 0x0000FFFFFFFFFFFF) < 0x0000800000000000:
            clean = val & 0x0000FFFFFFFFFFFF
            _capture(clean, pointer_window_bytes, f"reg_x{i}", "rw-")

    # 3. Capture explicit caller-requested memory ranges (e.g., anonymous heap bytecode / white-box tables)
    for va, sz, label in checked_ranges:
        _capture(va, sz, label, "rw-")

    bundle = EmuBundle.create(
        out_dir,
        platform=platform,
        image_path=image_path,
        image_base=image_base,
        regs=regs,
        raw_segments=raw_segments,
        meta={**(meta or {}), "captureErrors": errors[:32]},
    )
    out = bundle.summary()
    out["captureErrors"] = errors[:32]
    return out
