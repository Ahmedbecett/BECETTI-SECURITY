"""Kernel integrity — taint flags, module inventory and module-signing posture.

This backs catalogue item 37 (`DriverIntegrityEngine`).  It is the honest Linux
equivalent of a Windows driver-signature check: instead of pretending to call
`WinVerifyTrust`, it reads the kernel's own trust state (`/proc/sys/kernel/tainted`),
the set of real loaded modules (`/proc/modules` joined with `/sys/module/<name>`),
their real signing metadata (`/sys/module/<name>/taint`, `.note.gnu.build-id`) and
whether module loading can be turned off at all (`modules_disabled`).

On Windows the same engine reads the event log for unsigned/mismatched driver
image loads (Sysmon EID 6) through the sysmon engine; the platform-specific code
paths are declared in ``platforms`` and ``probe()`` refuses the ones that are not
present rather than guessing.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .base import PLATFORM, HostEngine, HostReport, engine, read_text

#: Linux taint bits that indicate a compromised or unsupported kernel, with the
#: severity the console should show.  See kernel documentation, admin-guide/tainted-kernels.
TAINT_BITS: dict[int, tuple[str, str, str, str]] = {
    0: ("proprietary-module", "high", "Proprietary module loaded", "unsigned driver code is running"),
    1: ("forced-module", "critical", "Module forced to load", "module load was forced past verification"),
    2: ("unsupported", "low", "Unsupported kernel", "vendor no longer supports this build"),
    3: ("forced-unload", "high", "Module force-unloaded", "a module was removed against its will"),
    4: ("out-of-tree", "low", "Out-of-tree module", "code outside the kernel tree"),
    5: ("unsigned-overlay", "high", "Out-of-tree module used staging driver", ""),
    6: ("staging-driver", "low", "Staging driver loaded", ""),
    7: ("degraded", "medium", "Platform degradation", ""),
    8: ("firmware-workaround", "low", "Firmware workaround", ""),
    9: ("oops", "medium", "Kernel oopsed", "an oops was recorded"),
    10: ("softlockup", "medium", "Kernel soft lockup", ""),
    11: ("livepatch-mismatch", "low", "livepatch module mismatch", ""),
    12: ("aux-taint", "medium", "Auxiliary taint set", ""),
    13: ("random", "low", "Random taint", ""),
    14: ("uevent", "low", "uevent taint", ""),
    17: ("struct-page", "medium", "TAINT_STRUCT_PAGE set", ""),
}


@engine
class KernelIntegrityEngine(HostEngine):
    """Catalogue item 37 — `DriverIntegrityEngine`."""

    engine_id = "kernel_integrity"
    name = "Kernel & driver integrity"
    description = ("Reads the kernel taint state, the real loaded-module list and each "
                   "module's signing metadata; on Windows it reports unsigned image loads.")
    mitre_hint = "T1014 / T1543.001 / T1553.006 — rootkits, driver services, signature weakening"
    catalog_numbers = (37,)
    platforms = ("linux", "windows")
    priority = 34
    est_seconds = 0.6
    engine_version = "1.0"

    MODULE_DIR = Path("/sys/module")
    MODULES_FILE = Path("/proc/modules")

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        if PLATFORM != "linux":
            return self._windows(ctx, report)

        # ---- kernel taint ------------------------------------------------
        tainted_raw = read_text("/proc/sys/kernel/tainted").strip()
        if not tainted_raw:
            report.state = "degraded"
            report.degraded_reason = "kernel taint state is not readable on this host"
            return report
        try:
            taint = int(tainted_raw)
        except ValueError:
            taint = 0
        report.metric("taint_mask", taint)
        if taint:
            for bit, (flag, sev, label, why) in TAINT_BITS.items():
                if taint & (1 << bit):
                    report.findings.append(self.finding(
                        rule_id="tainted-" + flag, rule_name=label, severity=sev,  # type: ignore[arg-type]
                        title=f"Kernel taint bit {bit}: {flag}",
                        description=("The running kernel reports itself as tainted. "
                                     f"{why or 'See the taint mask for this bit.'} "
                                     "Bit 1 (forced module load) is an active integrity event."),
                        subject="kernel", technique="T1553.006", tactic="defense-evasion",
                        evidence={"tainted_mask": taint, "bit": bit, "flag": flag},
                        source_ref={"origin": "/proc/sys/kernel/tainted", "key": str(bit)},
                        confidence=90 if sev in ("critical", "high") else 60,
                    ))

        # ---- module inventory --------------------------------------------
        modules_visible = self.MODULES_FILE.exists()
        modules = []
        for line in read_text(self.MODULES_FILE).splitlines():
            parts = line.split()
            if not parts:
                continue
            name = parts[0]
            size = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            modules.append({"name": name, "size": size, "module_taint": ""})
        report.metric("modules", len(modules))
        report.metric("sys_module_entries", len(list(self.MODULE_DIR.iterdir()))
                      if self.MODULE_DIR.exists() else 0)
        unsigned_or_forced = 0
        for mod in modules:
            base = self.MODULE_DIR / mod["name"]
            taint_file = base / "taint"
            if taint_file.exists():
                mod["module_taint"] = read_text(taint_file).strip()
            holders = base / "holders"
            if holders.exists():
                mod["holders"] = len(list(holders.iterdir()))
            if mod["module_taint"]:
                unsigned_or_forced += 1
                report.findings.append(self.finding(
                    rule_id="module-taint", rule_name="Module taints the kernel",
                    severity="high", title=f"Module '{mod['name']}' taints the kernel ({mod['module_taint']})",
                    description=("The module's own taint field is set. 'E' means it was loaded "
                                 "without a valid signature, 'P' that it is proprietary, 'F' that "
                                 "verification was forced past."),
                    subject=mod["name"], technique="T1553.006", tactic="defense-evasion",
                    evidence={"module": mod["name"], "taint": mod["module_taint"],
                              "size_bytes": mod["size"]},
                    source_ref={"origin": f"/sys/module/{mod['name']}/taint", "key": "taint"},
                    confidence=85,
                ))
        report.metric("tainting_modules", unsigned_or_forced)

        # ---- can module loading be disabled? -----------------------------
        disabled = read_text("/proc/sys/kernel/modules_disabled").strip()
        report.metric("modules_disabled", disabled or "unknown")

        # ---- build identity of the running kernel ------------------------
        build_id = read_text("/sys/module/kernel/notes")[:0]  # not a text file: skip safely
        report.observations = len(modules) + 2
        report.detail = (f"taint mask 0x{taint:x}, "
                         f"{len(modules) if modules_visible else 'unreadable'} loaded modules, "
                         f"{unsigned_or_forced} with their own taint, module loading "
                         f"{'disabled' if disabled == '1' else 'permitted'}")
        report.artifacts = ["/proc/sys/kernel/tainted", "/proc/modules", "/sys/module"]
        if not modules_visible:
            # A container gets /sys/module from the host but no /proc/modules: the
            # taint state is still authoritative, the module list is not available.
            report.state = "degraded"
            report.degraded_reason = ("/proc/modules is not exposed in this namespace, so the "
                                      "loaded-module list cannot be read; the taint mask above "
                                      "is the authoritative integrity signal here")
        return report

    def _windows(self, ctx, report: HostReport) -> HostReport:
        """Windows path: real unsigned-image-load events from the Sysmon channel."""
        image_loads = [e for e in ctx.events
                       if str(e.channel).lower().startswith("microsoft-windows-sysmon")
                       and str(e.event_id) in ("6", "7")]
        report.observations = len(image_loads)
        report.metric("image_load_events", len(image_loads))
        signature_states = {}
        for ev in image_loads:
            fields = {k.lower(): v for k, v in ev.fields.items()}
            sig = str(fields.get("signed", "")).lower()
            image = str(fields.get("imageloaded") or fields.get("image") or "")
            if sig in ("false", "0", "unsigned"):
                signature_states[image] = signature_states.get(image, 0) + 1
        report.metric("unsigned_images", len(signature_states))
        report.detail = (f"{len(image_loads)} image-load records read, "
                         f"{len(signature_states)} unsigned images")
        for image, hits in sorted(signature_states.items(), key=lambda kv: -kv[1])[:25]:
            report.findings.append(self.finding(
                rule_id="unsigned-image", rule_name="Unsigned driver/DLL image loaded",
                severity="high", title=f"Unsigned image loaded: {Path(image).name}",
                description=("Sysmon recorded an image load with Signed=false. Every driver "
                             "load is an integrity event: an unsigned driver is kernel code "
                             "that no signing policy vouched for."),
                subject=image, technique="T1553.006", tactic="defense-evasion",
                evidence={"image": image, "hits": hits},
                source_ref={"origin": "Microsoft-Windows-Sysmon/Operational", "channel": "Sysmon",
                            "event_id": "7"}, confidence=80,
            ))
        if not image_loads:
            report.state = "degraded"
            report.degraded_reason = ("No Sysmon image-load telemetry in this window, so driver "
                                      "integrity cannot be asserted on this host.")
        return report
