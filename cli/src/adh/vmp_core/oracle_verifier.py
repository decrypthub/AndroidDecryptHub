"""Stage-4 Closed-Loop Algorithm Parity & Anti-Tamper Oracle Verifier.

Verifies a candidate re-implementation (Python script / module / CLI command) byte-for-byte
against:
  1. Local Unicorn ARM64 emulation oracle over an ELF/Mach-O or `emu_bundle/`
  2. Optional live device RPC oracle (ADH `native_call`/`java_call` or IDH `objc_call`)
  3. Optional inline-tamper poison probe (verifies clean vs inline-patched divergence)
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import queue
import random
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable


def generate_test_vectors(count: int = 100, *, seed: int = 20261227) -> list[dict[str, Any]]:
    """Deterministic pseudo-random vector generator for reproducible 100/100 parity checks."""
    rng = random.Random(seed)
    vectors: list[dict[str, Any]] = []
    for i in range(max(1, min(count, 1000))):
        plen = rng.randint(1, 96) if i > 0 else 16
        payload = bytes(rng.getrandbits(8) for _ in range(plen))
        ts = 1798300000 + rng.randint(0, 86400 * 30)
        nonce = rng.getrandbits(32)
        dev = f"dev_{i:03d}_{rng.getrandbits(32):08x}"
        vectors.append({
            "index": i,
            "payloadHex": payload.hex(),
            "ts": ts,
            "nonce": nonce,
            "deviceId": dev,
        })
    return vectors


def _load_candidate_fn(script_path: Path, func_name: str) -> Callable[..., Any]:
    spec = importlib.util.spec_from_file_location(
        f"dh_candidate_{hashlib.md5(str(script_path).encode()).hexdigest()[:8]}", str(script_path)
    )
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot import candidate script: {script_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, func_name, None)
    if not callable(fn):
        raise ValueError(f"candidate function {func_name!r} not found in {script_path}")
    return fn


def _candidate_worker_main(script_path: str, func_name: str) -> int:
    """Isolated worker process entry point: candidate output/exit cannot touch gateway stdio."""
    # Keep a private protocol stream on a duplicated fd, then point fd 1 at stderr so any
    # candidate print()/writes (including at import time) never reach the parent's stdout.
    try:
        sys.stdout.flush()
    except Exception:
        pass
    proto = os.fdopen(os.dup(1), "w", encoding="utf-8", buffering=1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    sys.__stdout__ = sys.stderr

    def _emit(obj: dict[str, Any]) -> None:
        proto.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        proto.flush()

    try:
        fn = _load_candidate_fn(Path(script_path).resolve(), func_name)
    except BaseException as exc:  # noqa: BLE001 — report SystemExit/etc. as protocol error
        _emit({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        return 1
    _emit({"ok": True})

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("worker request must be an object")
            payload = bytes.fromhex(str(req.get("payloadHex", "")))
            ts = int(req.get("ts", 0))
            nonce = int(req.get("nonce", 0))
            device_id = str(req.get("deviceId", ""))
            try:
                res = fn(payload, ts, nonce, device_id)
            except TypeError:
                res = fn(payload, ts, nonce, device_id.encode("utf-8"))
            if isinstance(res, str):
                out = bytes.fromhex(res)
            else:
                out = bytes(res)
            _emit({"ok": True, "outputHex": out.hex()})
        except BaseException as exc:  # noqa: BLE001 — keep worker alive across candidate failures
            _emit({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
    return 0


class _PythonCandidateCallable:
    """Callable proxy around an isolated candidate worker subprocess."""

    def __init__(self, script_path: str | Path, func_name: str) -> None:
        p = Path(script_path).expanduser().resolve()
        if not p.is_file():
            raise ValueError(f"candidate script not found: {p}")
        self.script_path = p
        self.func_name = func_name
        self._lock = threading.Lock()
        self._lines: queue.Queue[str | None] = queue.Queue()
        env = os.environ.copy()
        existing = env.get("PYTHONPATH")
        paths = [entry for entry in sys.path if entry]
        if existing:
            paths.append(existing)
        env["PYTHONPATH"] = os.pathsep.join(paths)
        self._proc: subprocess.Popen[str] | None = subprocess.Popen(
            [sys.executable, "-u", str(Path(__file__).resolve()), "--adh-candidate-worker", str(p), func_name],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            bufsize=1,
            env=env,
        )
        self._reader = threading.Thread(target=self._read_loop, name="adh-candidate-reader", daemon=True)
        self._reader.start()
        try:
            hello = self._read_response(20.0)
        except BaseException:
            self.close()
            raise
        if hello.get("ok") is not True:
            detail = hello.get("error") or "unknown import error"
            self.close()
            raise ValueError(f"cannot load candidate function {func_name!r} from {p}: {detail}")

    def _read_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            self._lines.put(None)
            return
        try:
            for line in proc.stdout:
                self._lines.put(line)
        except BaseException:
            pass
        finally:
            self._lines.put(None)

    def _read_response(self, timeout: float) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.close()
                raise RuntimeError("candidate worker timed out")
            try:
                line = self._lines.get(timeout=remaining)
            except queue.Empty:
                self.close()
                raise RuntimeError("candidate worker timed out") from None
            if line is None:
                proc = self._proc
                rc = proc.poll() if proc is not None else None
                self.close()
                raise RuntimeError(f"candidate worker exited unexpectedly (code {rc})")
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                self.close()
                raise RuntimeError("candidate worker returned invalid protocol data") from exc
            if isinstance(obj, dict):
                return obj

    def __call__(self, payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:
        with self._lock:
            proc = self._proc
            if proc is None or proc.poll() is not None:
                raise RuntimeError("candidate worker is not running")
            request = {
                "payloadHex": bytes(payload).hex(),
                "ts": int(ts),
                "nonce": int(nonce),
                "deviceId": str(device_id),
            }
            try:
                assert proc.stdin is not None
                proc.stdin.write(json.dumps(request, separators=(",", ":")) + "\n")
                proc.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                self.close()
                raise RuntimeError(f"candidate worker pipe closed: {exc}") from exc
            response = self._read_response(15.0)
            if response.get("ok") is not True:
                raise RuntimeError(response.get("error") or "candidate execution failed")
            try:
                return bytes.fromhex(str(response.get("outputHex", "")))
            except ValueError as exc:
                raise RuntimeError("candidate worker returned invalid output hex") from exc

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


def load_python_candidate(script_path: str | Path, func_name: str) -> Callable[[bytes, int, int, str], bytes]:
    """Load a Python callable `fn(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes | str`
    inside an isolated subprocess so imports/calls cannot corrupt gateway stdout or kill workers.
    """
    return _PythonCandidateCallable(script_path, func_name)


def make_subprocess_candidate(command: list[str]) -> Callable[[bytes, int, int, str], bytes]:
    """Wrap an external executable/script taking JSON on stdin and printing hex/JSON on stdout."""
    def _wrapped(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:
        inp = json.dumps({"payloadHex": payload.hex(), "ts": ts, "nonce": nonce, "deviceId": device_id})
        proc = subprocess.run(command, input=inp, text=True, capture_output=True, timeout=15)
        if proc.returncode != 0:
            raise RuntimeError(f"candidate exited {proc.returncode}: {proc.stderr.strip()}")
        out = proc.stdout.strip()
        if out.startswith("{"):
            obj = json.loads(out)
            out = obj.get("outputHex") or obj.get("sigHex") or obj.get("result") or ""
        return bytes.fromhex(out)

    return _wrapped


def verify_oracle_parity(
    candidate_fn: Callable[[bytes, int, int, str], bytes],
    oracle_fn: Callable[[bytes, int, int, str], bytes],
    vectors: list[dict[str, Any]],
    *,
    secondary_oracle_fn: Callable[[bytes, int, int, str], bytes] | None = None,
    secondary_label: str = "live-device",
) -> dict[str, Any]:
    """Compare candidate output against primary oracle (and optional live-device oracle) on all vectors."""
    passed = 0
    secondary_passed = 0
    mismatches: list[dict[str, Any]] = []

    for v in vectors:
        payload = bytes.fromhex(v["payloadHex"])
        ts = int(v["ts"])
        nonce = int(v["nonce"])
        dev = str(v["deviceId"])
        try:
            expected = oracle_fn(payload, ts, nonce, dev)
            actual = candidate_fn(payload, ts, nonce, dev)
        except BaseException as exc:
            detail = str(exc) if isinstance(exc, Exception) else f"{type(exc).__name__}: {exc}"
            mismatches.append({"index": v["index"], "error": detail})
            continue
        ok = actual == expected
        if ok:
            passed += 1
        elif len(mismatches) < 10:
            first_diff = next((i for i in range(min(len(expected), len(actual))) if expected[i] != actual[i]), min(len(expected), len(actual)))
            mismatches.append({
                "index": v["index"],
                "expectedHex": expected.hex(),
                "actualHex": actual.hex(),
                "firstDiffByte": first_diff,
                "vector": v,
            })
        if secondary_oracle_fn is not None:
            try:
                sec_exp = secondary_oracle_fn(payload, ts, nonce, dev)
                if actual == sec_exp:
                    secondary_passed += 1
                elif len(mismatches) < 10:
                    mismatches.append({
                        "index": v["index"],
                        "source": secondary_label,
                        "expectedHex": sec_exp.hex(),
                        "actualHex": actual.hex(),
                    })
            except BaseException as exc:
                if len(mismatches) < 10:
                    detail = str(exc) if isinstance(exc, Exception) else f"{type(exc).__name__}: {exc}"
                    mismatches.append({"index": v["index"], "source": secondary_label, "error": detail})

    total = len(vectors)
    out: dict[str, Any] = {
        "ok": passed == total and (secondary_oracle_fn is None or secondary_passed == total),
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "parityRate": round(passed / total, 4) if total else 0.0,
        "mismatches": mismatches,
    }
    if secondary_oracle_fn is not None:
        out["secondaryOracle"] = {
            "label": secondary_label,
            "passed": secondary_passed,
            "total": total,
            "parityRate": round(secondary_passed / total, 4) if total else 0.0,
        }
    return out


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "--adh-candidate-worker":
        raise SystemExit(_candidate_worker_main(sys.argv[2], sys.argv[3]))
    raise SystemExit("oracle_verifier is a library module")
