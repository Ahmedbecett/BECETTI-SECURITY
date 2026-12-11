"""Discovery + execution of the real engine binaries on the host.

Every helper here answers one question honestly: *is this engine actually here,
and what does it print when we run it?* Findings downstream depend on those
answers, so nothing is guessed.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from .config import SETTINGS


@dataclass
class ToolProbe:
    tool_id: str
    name: str
    path: str | None
    version: str = ""
    available: bool = False
    detail: str = ""
    install_hint: str = ""
    searched: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "tool_id": self.tool_id,
            "name": self.name,
            "path": self.path,
            "version": self.version,
            "available": self.available,
            "detail": self.detail,
            "install_hint": self.install_hint,
            "searched": list(self.searched),
        }


IS_WINDOWS = os.name == "nt" or platform.system().lower().startswith("win")


def _candidate_names(tool_id: str) -> list[str]:
    mapping = {
        "defender": ["MpCmdRun.exe", "mpcmdrun.exe"],
        "clamav": ["clamscan.exe", "clamscan", "clamdscan.exe", "clamdscan"],
        "freshclam": ["freshclam.exe", "freshclam"],
        "osquery": ["osqueryi.exe", "osqueryi", "osqueryd.exe"],
        "zeek": ["zeek.exe", "zeek"],
        "wevtutil": ["wevtutil.exe", "wevtutil"],
        "yara": ["yara64.exe", "yara.exe", "yara"],
        "sigcheck": ["sigcheck64.exe", "sigcheck.exe"],
    }
    return mapping.get(tool_id, [tool_id])


def _extra_search_dirs() -> list[Path]:
    dirs: list[Path] = [Path(p) for p in SETTINGS.extra_bin_dirs]
    # Engine tree laid down by the Windows installer / manual install.
    for rel in ("C:/Program Files/ClamAV", "C:/Program Files/osquery", "C:/Program Files/Zeek/bin",
                "C:/Tools/ClamAV", "C:/Tools/osquery", "C:/Tools/Zeek/bin"):
        dirs.append(Path(rel))
    # The app's own bundled tool tree (relative to the repo when run from source).
    bundled = Path(__file__).resolve().parent.parent / "bin"
    if bundled.exists():
        for child in bundled.iterdir():
            if child.is_dir():
                dirs.append(child)
    return [d for d in dirs if d.exists()]


def _mpcmdrun_windows_path() -> Path | None:
    """Defender ships inside the Defender platform folder, not on PATH."""
    base = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft" / "Windows Defender" / "Platform"
    if not base.exists():
        return None
    best: tuple[tuple[int, ...], Path] | None = None
    for child in base.iterdir():
        exe = child / "MpCmdRun.exe"
        if not exe.exists():
            continue
        try:
            key = tuple(int(p) for p in child.name.split(".")[:4] if p.isdigit())
        except ValueError:
            key = (0,)
        candidate = (key, exe)
        if best is None or candidate[0] > best[0]:
            best = candidate
    return best[1] if best else None


def find_tool(tool_id: str) -> str | None:
    """Return an absolute path to a real executable, or ``None``."""
    if tool_id == "defender":
        if not IS_WINDOWS:
            return None
        p = _mpcmdrun_windows_path()
        if p:
            return str(p)
        return shutil.which("MpCmdRun.exe")

    searched: list[str] = []
    for name in _candidate_names(tool_id):
        hit = shutil.which(name)
        searched.append(name)
        if hit:
            return hit
        for d in _extra_search_dirs():
            for candidate in (d / name,):
                if candidate.exists():
                    return str(candidate)
    return None


def run_tool(args: Sequence[str], timeout: int | None = None, stdin_text: str | None = None) -> dict:
    """Run a real process and capture everything about the invocation."""
    timeout = timeout or SETTINGS.engine_timeout
    cmdline = " ".join(args)
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
            list(args),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            input=stdin_text,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        return {
            "ok": proc.returncode == 0,
            "exit_code": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "command": cmdline,
            "error": "" if proc.returncode == 0 else (proc.stderr or f"exit {proc.returncode}").strip()[:2000],
        }
    except FileNotFoundError as exc:
        return {"ok": False, "exit_code": None, "stdout": "", "stderr": "", "command": cmdline,
                "error": f"executable not found: {exc}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "exit_code": None, "stdout": "", "stderr": "", "command": cmdline,
                "error": f"timed out after {timeout}s"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "exit_code": None, "stdout": "", "stderr": "", "command": cmdline,
                "error": str(exc)[:2000]}


def probe_version(tool_id: str, path: str | None) -> str:
    """Read the real version banner. Never invents a number."""
    if not path:
        return ""
    args: dict[str, list[list[str]]] = {
        "defender": [["-Version"], ["-h"]],
        "clamav": [["--version"], ["-V"]],
        "freshclam": [["--version"], ["-V"]],
        "osquery": [["--version"], ["-version"]],
        "zeek": [["-v"], ["--version"], ["version"]],
        "wevtutil": [["/?"], []],
        "yara": [["--version"], ["-v"]],
    }
    for candidate in args.get(tool_id, [["--version"]]):
        res = run_tool([path, *candidate], timeout=45)
        text = (res["stdout"] or "") + "\n" + (res["stderr"] or "")
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            low = line.lower()
            if any(k in low for k in ("version", "clamav", "osquery", "yara", "zeek", "defender", "antivirus")):
                return line[:200]
        if res["ok"] and text.strip():
            return text.strip().splitlines()[0][:200]
    return ""


def probe(tool_id: str, name: str, install_hint: str = "") -> ToolProbe:
    path = find_tool(tool_id)
    if not path:
        return ToolProbe(tool_id, name, None, available=False,
                         detail="Executable not found on this host.",
                         install_hint=install_hint, searched=tuple(_candidate_names(tool_id)))
    version = probe_version(tool_id, path)
    return ToolProbe(tool_id, name, path, version=version, available=True,
                     detail="Executable present and responding.", install_hint=install_hint,
                     searched=tuple(_candidate_names(tool_id)))


def python_module_available(module: str) -> bool:
    try:
        __import__(module)
        return True
    except Exception:  # noqa: BLE001
        return False


def pip_hint(package: str) -> str:
    return f"{sys.executable} -m pip install {package}"
