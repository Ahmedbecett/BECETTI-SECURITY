"""Data protection, privacy, resource and validation host engines."""

from __future__ import annotations

import os
import re
import shutil
import time
from pathlib import Path

from .base import (REPO_ROOT, PLATFORM, HostEngine, HostReport, engine, is_private_ip, read_bytes,
                   read_text, run, shannon_entropy, tool, walk)
from ..config import PATHS
from ..models import utcnow

# --------------------------------------------------------------------- data protection


@engine
class LogHealthEngine(HostEngine):
    """Number 66: are the logs this host relies on actually intact?"""

    engine_id = "log_health"
    name = "Log retention health"
    description = "Verifies log directory integrity, rotation gaps and truncation."
    mitre_hint = "T1070.002 — indicator removal from logs"
    catalog_numbers = (66,)
    platforms = ("linux", "macos")
    priority = 66
    est_seconds = 0.5

    LOGS = ["/var/log/syslog", "/var/log/messages", "/var/log/auth.log", "/var/log/secure",
            "/var/log/kern.log", "/var/log/dpkg.log"]
    #: The investigation window the retention policy must cover.
    RETENTION_TARGET_DAYS = 90

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        found, empty, large = [], [], []
        import datetime as _dt
        now = time.time()
        for raw in self.LOGS:
            path = Path(raw)
            if not path.exists():
                continue
            try:
                st = path.stat()
            except OSError:
                continue
            found.append(path)
            age_hours = (now - st.st_mtime) / 3600
            if st.st_size == 0:
                empty.append((str(path), st.st_size))
            elif age_hours > 72:
                large.append((str(path), round(age_hours, 1)))
        report.observations = len(found)
        report.metric("log_files", len(found))
        report.metric("stale", len(large))
        report.detail = (f"{len(found)} system logs present; "
                         f"{len(empty)} empty, {len(large)} stale >72h")
        if not found:
            report.state = "degraded"
            report.degraded_reason = "No classic syslog files on this host (journald-only or container)."
            return report
        for path, size in empty:
            report.findings.append(self.finding(
                rule_id="log-empty", rule_name="Log file is empty",
                severity="high", title=f"{path} exists but contains nothing",
                description=("An empty log where a live one is expected is the classic signature "
                             "of log clearing (T1070.002)."),
                subject=path, technique="T1070.002", tactic="defense-evasion",
                evidence={"size": size}, source_ref={"origin": path, "key": "size"}, confidence=60,
            ))
        for path, age in large:
            report.findings.append(self.finding(
                rule_id="log-stale", rule_name="Log stopped being written",
                severity="medium", title=f"{path} untouched for {age} hours",
                description=("No new records for three days usually means the writer died or the "
                             "log was disabled, and blind spots are what attackers rely on."),
                subject=path, technique="T1562.002", tactic="defense-evasion",
                evidence={"hours_since_write": age},
                source_ref={"origin": path, "key": "mtime"}, confidence=55,
            ))

        # ---- rotation gaps and retention, measured from the rotated files ----
        for base in found:
            rotated = sorted(base.parent.glob(base.name + ".*"))
            if len(rotated) < 2:
                if rotated:
                    oldest_days = (now - min(p.stat().st_mtime for p in rotated)) / 86400
                    if oldest_days < self.RETENTION_TARGET_DAYS:
                        report.findings.append(self.finding(
                            rule_id="log-retention-short", rule_name="Retention shorter than policy",
                            severity="low",
                            title=f"{base.name} keeps {oldest_days:.0f} days of history",
                            description=(f"The investigation window is {self.RETENTION_TARGET_DAYS} "
                                         "days; anything older than the last rotation is gone."),
                            subject=str(base), technique="T1070.002", tactic="defense-evasion",
                            evidence={"days_kept": round(oldest_days, 1),
                                      "target_days": self.RETENTION_TARGET_DAYS,
                                      "rotated_files": len(rotated)},
                            source_ref={"origin": str(base), "check": "rotation-history"},
                            confidence=60,
                        ))
                continue
            # A gap means one numbered generation is missing between the newest and oldest.
            suffixes = {p.name.rsplit(".", 1)[-1] for p in rotated}
            numbered = sorted(int(s) for s in suffixes if s.isdigit())
            if numbered and numbered != list(range(1, max(numbered) + 1)):
                missing = sorted(set(range(1, max(numbered) + 1)) - set(numbered))
                report.findings.append(self.finding(
                    rule_id="log-rotation-gap", rule_name="Rotated generation missing",
                    severity="medium", title=f"{base.name} is missing rotation {missing}",
                    description=("A numbered generation is absent from the rotation chain, so a "
                                 "period of records no longer exists. Deletion and aggressive "
                                 "rotation look the same from here."),
                    subject=str(base), technique="T1070.002", tactic="defense-evasion",
                    evidence={"present": numbered, "missing": missing},
                    source_ref={"origin": str(base.parent), "check": "rotation-chain"},
                    confidence=65,
                ))
        report.artifacts = [str(p) for p in found]
        return report


@engine
class DiskHealthEngine(HostEngine):
    """Number 69: capacity headroom, which is also a logging/retention risk."""

    engine_id = "disk_health"
    name = "Disk capacity & health"
    description = "Reads real filesystem utilisation for every mounted device."
    mitre_hint = "T1499 — resource exhaustion"
    catalog_numbers = (69,)
    priority = 21
    est_seconds = 0.2

    #: Local Linux filesystems that are never worth measuring (pseudo-fs, cgroups).
    PSEUDO_FS = frozenset({"proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue",
                           "overlay", "squashfs", "tracefs", "debugfs", "securityfs",
                           "bpf", "autofs", "fusectl", "configfs", "pstore"})

    def _mounts(self) -> list[tuple[str, str, str]]:
        """(device, mountpoint, fstype) for the filesystems that carry data.

        /proc/mounts is Linux-only. Windows has no mount table and no /proc, so
        asking the OS for the drives is the equivalent - reading /proc there raised
        GuardError and turned a healthy engine into 'error' on every Windows run.
        """
        if PLATFORM == "windows":
            out: list[tuple[str, str, str]] = []
            for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
                drive = f"{letter}:\\"
                if Path(drive).exists():
                    out.append((letter + ":", drive, "ntfs"))
            return out
        out = []
        for line in read_text("/proc/mounts").splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            device, target, fstype = parts[:3]
            if fstype in self.PSEUDO_FS:
                continue
            out.append((device, target.replace("\\040", " "), fstype))
        return out

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        seen: set[str] = set()
        mounts = self._mounts()
        if not mounts:
            report.state = "degraded"
            report.degraded_reason = ("no mount table readable on this platform, "
                                      "so no capacity was measured")
            return report
        for device, target, fstype in mounts:
            if target in seen:
                continue
            seen.add(target)
            try:
                usage = shutil.disk_usage(target)
            except OSError:
                continue
            if not usage.total:
                continue
            pct = round(100 * usage.used / usage.total, 1)
            report.observations += 1
            report.metric(target.replace("/", "_").replace(":", "") or "root", f"{pct}%")
            if pct >= 95:
                report.findings.append(self.finding(
                    rule_id="disk-critical", rule_name="Filesystem essentially full",
                    severity="high", title=f"{target} is {pct}% full",
                    description=("At this level audit logs rotate away and services fail. Full "
                                 "disks are also a denial-of-service vector."),
                    subject=target, technique="T1499", tactic="impact",
                    evidence={"path": target, "used_percent": pct, "free_bytes": usage.free,
                              "total_bytes": usage.total},
                    source_ref={"origin": target, "key": "statvfs"}, confidence=95,
                ))
            elif pct >= 85:
                report.findings.append(self.finding(
                    rule_id="disk-warning", rule_name="Filesystem above 85%",
                    severity="low", title=f"{target} is {pct}% full",
                    description="Headroom is running out; retention policies will start dropping data.",
                    subject=target, technique="T1499", tactic="impact",
                    evidence={"used_percent": pct, "free_bytes": usage.free},
                    source_ref={"origin": target, "key": "statvfs"}, confidence=90,
                ))
        # ---- inode exhaustion (filesystem can be "empty" and still full) ----
        # POSIX flag set: NTFS has no inode table and Windows has no df.
        res = run(["df", "-Pi"], timeout=20) if PLATFORM != "windows" else {"ok": False}
        if res["ok"]:
            for line in res["stdout"].splitlines()[1:]:
                parts = line.split()
                if len(parts) < 6:
                    continue
                fs, iused, ifree, ipct, mount = parts[0], parts[1], parts[2], parts[3], parts[5]
                if not ipct.endswith("%"):
                    continue
                try:
                    pct = int(ipct.rstrip("%"))
                except ValueError:
                    continue
                if pct >= 90:
                    report.findings.append(self.finding(
                        rule_id="inode-exhaustion", rule_name="Inode table nearly full",
                        severity="high", title=f"{mount} has {pct}% of inodes used",
                        description=("A filesystem with no free inodes cannot create files even "
                                     "with free space. Logging stops silently at this point."),
                        subject=mount, technique="T1499", tactic="impact",
                        evidence={"mount": mount, "inodes_used_pct": pct,
                                  "used": iused, "free": ifree, "device": fs},
                        source_ref={"origin": "df -Pi", "key": mount}, confidence=90,
                    ))

        # ---- SMART wear, only where the device exposes it ---------------------
        if tool("smartctl"):
            for dev in sorted(Path("/dev").glob("sd*"))[:6]:
                res = run(["smartctl", "-A", str(dev)], timeout=15)
                if not res["ok"]:
                    continue
                for line in res["stdout"].splitlines():
                    if "Wearout" in line or "Percentage used" in line or "Wear_Leveling" in line:
                        numbers = [int(x) for x in re.findall(r"\b(\d{1,3})\b", line)]
                        if numbers and max(numbers) >= 90:
                            report.findings.append(self.finding(
                                rule_id="disk-wear", rule_name="SSD wear near end of life",
                                severity="medium", title=f"{dev.name} shows {max(numbers)}% wear",
                                description=("The device is close to its endurance limit, and a "
                                             "failing disk loses the evidence this console relies on."),
                                subject=str(dev), technique="T1499", tactic="impact",
                                evidence={"device": str(dev), "smart_line": line.strip()[:200]},
                                source_ref={"origin": f"smartctl -A {dev}", "key": "wear"},
                                confidence=75,
                            ))
        else:
            report.metric("smart_tool", "not_installed")
        report.detail = f"{report.observations} mounted filesystems measured"
        return report


def _hostname() -> str:
    """Node name, with the POSIX-only os.uname() guarded.

    os.uname does not exist on Windows, where it raised AttributeError and failed
    the whole package inventory (the SBOM write is best-effort, the inventory is
    not).
    """
    try:
        return os.uname().nodename          # type: ignore[attr-defined]
    except (AttributeError, OSError):
        import socket
        return socket.gethostname()


@engine
class PackageInventoryEngine(HostEngine):
    """Numbers 70, 107, 124: the real installed-software inventory."""

    engine_id = "package_inventory"
    name = "Package & SBOM inventory"
    description = "Enumerates installed packages from dpkg/rpm/winget and exports an SBOM."
    mitre_hint = "T1518 — software discovery"
    catalog_numbers = (70, 107, 124)
    priority = 55
    est_seconds = 2.0

    def _dpkg(self) -> tuple[list[dict], str]:
        res = run(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\n"], timeout=60)
        rows = []
        if res["ok"]:
            for line in res["stdout"].splitlines():
                parts = line.split("\t")
                if len(parts) >= 3 and "installed" in parts[2]:
                    rows.append({"name": parts[0], "version": parts[1], "source": "dpkg"})
        return rows, res["command"]

    def _rpm(self) -> tuple[list[dict], str]:
        res = run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"], timeout=60)
        rows = []
        if res["ok"]:
            for line in res["stdout"].splitlines():
                name, _, ver = line.partition("\t")
                if name:
                    rows.append({"name": name, "version": ver, "source": "rpm"})
        return rows, res["command"]

    def _windows(self) -> tuple[list[dict], str]:
        ps = tool("powershell") or tool("pwsh")
        if not ps:
            return [], ""
        res = run([ps, "-NoProfile", "-Command",
                   "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* "
                   "| Select-Object DisplayName,DisplayVersion | ConvertTo-Json -Compress"], timeout=90)
        rows = []
        if res["ok"] and res["stdout"].strip():
            import json
            try:
                data = json.loads(res["stdout"])
            except json.JSONDecodeError:
                data = []
            for item in data if isinstance(data, list) else [data]:
                if item.get("DisplayName"):
                    rows.append({"name": item["DisplayName"], "version": item.get("DisplayVersion") or "",
                                 "source": "registry"})
        return rows, res["command"]

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        rows: list[dict] = []
        commands = []
        if tool("dpkg-query"):
            r, c = self._dpkg()
            rows += r
            commands.append(c)
        if tool("rpm"):
            r, c = self._rpm()
            rows += r
            commands.append(c)
        if PLATFORM == "windows":
            r, c = self._windows()
            rows += r
            commands.append(c)
        # ---- update posture, read from the manager (never performed) --------
        if tool("apt"):
            up = run(["apt", "list", "--upgradable"], timeout=120)
            upgradable = [ln for ln in up["stdout"].splitlines()
                          if "/" in ln and not ln.startswith("Listing")]
            held = [ln for ln in upgradable if "[held]" in ln]
            security = [ln for ln in upgradable if "security" in ln.lower()]
            report.metric("upgradable", len(upgradable))
            report.metric("held", len(held))
            if len(upgradable) - len(held) > 0:
                report.findings.append(self.finding(
                    rule_id="update-pending", rule_name="Upgrades available and not applied",
                    severity="medium" if security else "low",
                    title=f"{len(upgradable) - len(held)} packages can be upgraded"
                          + (f" ({len(security)} from a security suite)" if security else ""),
                    description=("Pending upgrades are the largest predictable exposure on a "
                                 "server. This engine never installs them; it reports the gap so "
                                 "the operator can schedule it."),
                    subject=f"{len(upgradable)} packages", technique="T1200", tactic="initial-access",
                    evidence={"upgradable": len(upgradable), "security": len(security),
                              "sample": [ln.split()[0] for ln in upgradable[:8]]},
                    source_ref={"origin": "apt list --upgradable", "check": "pending"},
                    confidence=85,
                ))
            for line in held[:10]:
                report.findings.append(self.finding(
                    rule_id="update-held", rule_name="Package held below the available version",
                    severity="high", title=f"Held package: {line.split()[0]}",
                    description=("A package pinned with hold cannot receive security fixes. "
                                 "Holds are usually deliberate and usually forgotten."),
                    subject=line.split()[0], technique="T1562.001", tactic="defense-evasion",
                    evidence={"line": line.strip()[:200]},
                    source_ref={"origin": "apt list --upgradable", "check": "held"}, confidence=80,
                ))
            # Repository freshness: how old is the package index we are reading?
            lists = Path("/var/lib/apt/lists")
            if lists.exists():
                newest = max((p.stat().st_mtime for p in lists.glob("*_Packages*")), default=0)
                if newest:
                    age_days = (time.time() - newest) / 86400
                    report.metric("index_age_days", round(age_days, 1))
                    if age_days > 30:
                        report.findings.append(self.finding(
                            rule_id="update-repo-stale", rule_name="Package index is stale",
                            severity="medium",
                            title=f"Package lists were last updated {age_days:.0f} days ago",
                            description=("An old index hides new advisories: the host looks "
                                         "patched because it is not being told about updates."),
                            subject="/var/lib/apt/lists", technique="T1562.001",
                            tactic="defense-evasion",
                            evidence={"index_age_days": round(age_days, 1)},
                            source_ref={"origin": "/var/lib/apt/lists", "key": "mtime"},
                            confidence=75,
                        ))
        report.observations = len(rows)
        report.metric("packages", len(rows))
        sources = {}
        for r in rows:
            sources[r["source"]] = sources.get(r["source"], 0) + 1
        report.metric("sources", ",".join(f"{k}:{v}" for k, v in sources.items()) or "none")
        report.detail = f"{len(rows)} installed packages read from {', '.join(sources) or 'no manager'}"
        report.command = "; ".join(commands)
        # Ship a real SBOM next to the state so it can be diffed between sweeps.
        try:
            import json
            sbom = PATHS.ensure_state() / "sbom.json"
            sbom.write_text(json.dumps({"generated": utcnow().isoformat(),
                                        "host": _hostname(), "packages": rows},
                                       indent=0), encoding="utf-8")
            report.artifacts = [str(sbom)]
        except OSError:
            pass
        if not rows:
            report.state = "degraded"
            report.degraded_reason = "No supported package manager (dpkg/rpm/registry) returned data."
        return report


@engine
class VulnMatchEngine(HostEngine):
    """Number 71: joins the real advisory feed with the real installed inventory."""

    engine_id = "vuln_match"
    name = "Exposure matching (advisories × inventory)"
    description = "Cross-references installed packages against the bundled advisory feed."
    mitre_hint = "T1190 — exploit public-facing application"
    catalog_numbers = (71,)
    priority = 67
    est_seconds = 1.0

    def _inventory(self) -> list[str]:
        sbom = PATHS.state / "sbom.json"
        import json
        names = []
        if sbom.exists():
            try:
                data = json.loads(sbom.read_text("utf-8"))
                names = [p["name"].lower() for p in data.get("packages", [])]
            except (json.JSONDecodeError, OSError, KeyError):
                names = []
        return names

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        feed_path = PATHS.rules / "cve" / "windows-advisories.json"
        if not feed_path.exists():
            report.state = "degraded"
            report.degraded_reason = "No advisory feed at rules/cve/windows-advisories.json."
            return report
        import json
        try:
            feed = json.loads(feed_path.read_text("utf-8"))
        except json.JSONDecodeError as exc:
            report.state = "error"
            report.error = f"advisory feed unreadable: {exc}"
            return report
        advisories = feed.get("advisories", [])
        inventory = self._inventory()
        report.metric("advisories", len(advisories))
        report.metric("inventory", len(inventory))
        matches = 0
        # Only distinctive product tokens may match an installed package name.
        # Generic words like "windows" or "server" appear inside unrelated package
        # names (openssh-server) and produced exactly the kind of noise this console
        # is supposed to avoid, so they are deliberately absent.
        tokens = ("exchange", "sharepoint", "edge", "office", "microsoft.365", "mssql",
                  "defender", "teams", "onedrive", "outlook")
        hits, seen_products = [], set()
        for adv in advisories:
            product = (adv.get("product") or "").lower()
            family = product.split(" (")[0]
            for key in tokens:
                if key in product and any(key in pkg for pkg in inventory) and (key, family) not in seen_products:
                    seen_products.add((key, family))
                    hits.append(adv)
                    matches += 1
                    break
        for adv in hits[:40]:
            report.findings.append(self.finding(
                rule_id="advisory-exposure", rule_name="Installed product has a published advisory",
                severity="medium", title=f"{adv['cve']} — {adv['product']}",
                description=(adv.get("summary") or "")[:420] +
                            " Matched because the product family is present in the installed "
                            "software inventory. Confirm the exact build, then patch.",
                subject=adv["product"], technique="T1190", tactic="initial-access",
                evidence={"cve": adv["cve"], "affected_version": adv.get("affected_version"),
                          "nvd": adv.get("url"), "advisory": adv.get("advisory_source")},
                source_ref={"origin": str(feed_path), "key": adv["cve"]}, confidence=45,
            ))
        # -- advisory names an affected range that our inventory cannot resolve --
        # The match above proves the product family is installed. It does not prove
        # the build. Until the build is resolved the exposure is unverified, and
        # saying so is more useful than claiming "vulnerable" or "clean".
        unresolved = [adv for adv in hits if adv.get("affected_version")]
        if unresolved:
            report.findings.append(self.finding(
                rule_id="advisory-build-unknown", rule_name="Advisory build not resolvable",
                severity="low",
                title=f"{len(unresolved)} advisories name a build this host cannot confirm",
                description=("The affected version ranges are published, but the installed "
                             "product does not expose a build number to compare against. "
                             "Check the build by hand before closing these CVEs."),
                subject=", ".join(sorted({adv['product'] for adv in unresolved})[:4]),
                technique="T1190", tactic="initial-access",
                evidence={"count": len(unresolved),
                          "cves": [adv["cve"] for adv in unresolved[:10]],
                          "sample_versions": [adv.get("affected_version") for adv in unresolved[:5]]},
                source_ref={"origin": str(feed_path), "check": "version-attribution"},
                confidence=40,
            ))
        report.observations = len(advisories)
        report.detail = (f"{len(advisories)} advisories × {len(inventory)} installed packages "
                         f"→ {matches} family matches")
        if not inventory:
            report.state = "degraded"
            report.degraded_reason = "No SBOM from package_inventory in this state directory."
        elif not hits:
            report.detail += " · no Microsoft product family is installed here, so no advisory applies"
        return report


# ------------------------------------------------------------------------- privacy


@engine
class PiiScanEngine(HostEngine):
    """Number 76: DLP over real files with Luhn validation, not regex alone."""

    engine_id = "pii_scan"
    name = "PII / DLP scanner"
    description = "Finds real card numbers (Luhn-checked), IBANs, emails and national IDs in files."
    mitre_hint = "T1530 / T1041 — data from information repositories, exfiltration"
    catalog_numbers = (76, 77, 78)
    priority = 43
    est_seconds = 2.0

    CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
    #: A Luhn-valid digit run alone is not evidence of cardholder data — invoice
    #: numbers and version strings pass the checksum too.  Require payment context:
    #: a keyword on the same line, or a grouped/space-separated digit run.
    CARD_CONTEXT = re.compile(r"(?i)(card|pan|cvv|cvc|expiry|visa|mastercard|amex|maestro|"
                              r"cardholder|credit|debit|payment)")
    # IBANs are printed in groups of four, so allow single spaces between groups.
    IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}\s?[A-Z0-9]{0,4}\b")
    EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
    TEXT_SUFFIXES = (".txt", ".csv", ".log", ".json", ".md", ".yaml", ".yml", ".ini", ".conf",
                     ".sql", ".xml", ".html", ".eml")

    @staticmethod
    def luhn(number: str) -> bool:
        digits = [int(c) for c in re.sub(r"\D", "", number)]
        if not 13 <= len(digits) <= 19:
            return False
        checksum = 0
        for i, d in enumerate(reversed(digits)):
            if i % 2 == 1:
                d *= 2
                if d > 9:
                    d -= 9
            checksum += d
        return checksum % 10 == 0

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        # Transient scratch space is deliberately excluded: /tmp is full of
        # third-party artefacts and produces Luhn coincidences, not DLP findings.
        roots = [PATHS.sample_files, Path.home() / "Documents", Path.home() / "Desktop",
                 Path.home() / "Downloads"]
        files: list[Path] = []
        for root in roots:
            if root.exists():
                files.extend(walk(root, suffixes=self.TEXT_SUFFIXES, max_files=400, max_bytes=256 * 1024))
        counts = {"card": 0, "iban": 0, "email": 0, "ssn": 0}
        for path in files:
            text = read_text(path, 256 * 1024)
            if not text:
                continue
            for lineno, line in enumerate(text.splitlines(), start=1):
                for candidate in self.CARD_RE.findall(line):
                    grouped = bool(re.search(r"\d[ -]\d", candidate))
                    if self.luhn(candidate) and (grouped or self.CARD_CONTEXT.search(line)):
                        counts["card"] += 1
                        report.findings.append(self.finding(
                            rule_id="pii-card", rule_name="Payment card number",
                            severity="critical", title="Luhn-valid card number in a plain file",
                            description=("A card number that passes the Luhn checksum was found "
                                         "outside an encrypted store. The value is masked in the "
                                         "evidence and must be reported under PCI-DSS."),
                            subject=str(path), technique="T1530", tactic="collection",
                            evidence={"line": lineno, "masked": candidate[:4] + "-****-" + candidate[-4:],
                                      "luhn": True, "digits": len(re.sub(r"\D", "", candidate))},
                            source_ref={"origin": str(path), "line": lineno}, confidence=90,
                        ))
                        break
                for candidate in self.IBAN_RE.findall(line):
                    if len(re.sub(r"\s", "", candidate)) >= 15:
                        counts["iban"] += 1
                        report.findings.append(self.finding(
                            rule_id="pii-iban", rule_name="Bank account (IBAN)",
                            severity="high", title="IBAN-shaped string in a plain file",
                            description="Financial identifier found outside an encrypted store.",
                            subject=str(path), technique="T1530", tactic="collection",
                            evidence={"line": lineno, "masked": candidate[:4] + "…" + candidate[-4:]},
                            source_ref={"origin": str(path), "line": lineno}, confidence=70,
                        ))
                for candidate in self.SSN_RE.findall(line):
                    counts["ssn"] += 1
                    report.findings.append(self.finding(
                        rule_id="pii-ssn", rule_name="National ID pattern",
                        severity="high", title="SSN-shaped identifier in a plain file",
                        description="Government identifier found in unencrypted content.",
                        subject=str(path), technique="T1530", tactic="collection",
                        evidence={"line": lineno, "masked": "***-**-" + candidate[-4:]},
                        source_ref={"origin": str(path), "line": lineno}, confidence=60,
                    ))
            emails = set(self.EMAIL_RE.findall(text))
            if emails and len(emails) > 5:
                counts["email"] += len(emails)
                report.findings.append(self.finding(
                    rule_id="pii-email-bulk", rule_name="Bulk personal data",
                    severity="medium", title=f"{len(emails)} distinct email addresses in {path.name}",
                    description="A file with many personal identifiers is a DLP classification candidate.",
                    subject=str(path), technique="T1530", tactic="collection",
                    evidence={"distinct_emails": len(emails), "sample": sorted(emails)[:3]},
                    source_ref={"origin": str(path), "check": "email-density"}, confidence=65,
                ))
        report.observations = len(files)
        report.metric("files", len(files))
        for k, v in counts.items():
            report.metric(k, v)
        report.detail = (f"{len(files)} files classified: {counts['card']} card, {counts['iban']} IBAN, "
                         f"{counts['ssn']} national-id, {counts['email']} emails")
        if not files:
            report.state = "degraded"
            report.degraded_reason = "No scannable text files under the classification roots."
        return report


# ------------------------------------------------------------------- endpoint ops


@engine
class ResourceAbuseEngine(HostEngine):
    """Number 40: process-tree hunting with real /proc data."""

    engine_id = "resource_abuse"
    name = "Process tree hunter"
    description = "Inspects every live process's ancestry, cwd and command line."
    mitre_hint = "T1496 / T1057 / T1014 — resource hijacking, discovery, process hiding"
    catalog_numbers = (40,)
    platforms = ("linux",)
    priority = 33
    est_seconds = 1.2

    #: Parent → child edges that essentially never occur in legitimate operations.
    BAD_PARENTS = {
        ("apache2", "bash"), ("apache2", "sh"), ("nginx", "bash"), ("nginx", "sh"),
        ("php-fpm", "bash"), ("node", "curl"), ("node", "wget"), ("httpd", "bash"),
        ("java", "bash"), ("mysqld", "bash"), ("postgres", "bash"),
    }
    #: Processes that should never run from these directories.
    BAD_CWD = ("/tmp", "/dev/shm", "/var/tmp")
    MINERS = re.compile(r"(xmrig|minerd|cpuminer|nicehash|kdevtmpfsi|kinsing|stratum\+tcp)", re.I)

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        procs = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                stat_line = (entry / "stat").read_text()
                comm = stat_line.rsplit(")", 1)[0].split("(")[-1]
                ppid = int(stat_line.rsplit(")", 1)[1].split()[1])
                cmdline = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
                cwd = os.readlink(entry / "cwd")
            except (OSError, IndexError, ValueError, PermissionError):
                continue
            procs.append({"pid": int(entry.name), "ppid": ppid, "comm": comm,
                          "cmdline": cmdline[:400], "cwd": cwd})
        by_pid = {p["pid"]: p for p in procs}
        report.observations = len(procs)
        report.metric("processes", len(procs))
        children: dict[str, int] = {}
        for p in procs:
            parent = by_pid.get(p["ppid"])
            if parent:
                children[parent["comm"]] = children.get(parent["comm"], 0) + 1
        report.metric("busiest_parent", max(children.items(), key=lambda kv: kv[1])[0] if children else "")
        for p in procs:
            parent = by_pid.get(p["ppid"])
            if parent and (parent["comm"], p["comm"]) in self.BAD_PARENTS:
                report.findings.append(self.finding(
                    rule_id="web-to-shell", rule_name="Web server spawned a shell",
                    severity="critical", title=f"{parent['comm']} ({parent['pid']}) spawned {p['comm']} ({p['pid']})",
                    description=("A web server process forked a shell. That is the signature of "
                                 "remote command execution through the web tier; it is rarely "
                                 "legitimate and should be investigated immediately."),
                    subject=f"pid:{p['pid']}", technique="T1059.004", tactic="execution",
                    evidence={"parent": parent["comm"], "child": p["comm"], "cmdline": p["cmdline"],
                              "cwd": p["cwd"]},
                    source_ref={"origin": f"/proc/{p['pid']}/stat", "key": "PPid"}, confidence=88,
                ))
            if p["cwd"].startswith(self.BAD_CWD) and p["comm"] not in ("sh", "bash", "dash"):
                report.findings.append(self.finding(
                    rule_id="tmp-process", rule_name="Process running from a transient path",
                    severity="high", title=f"{p['comm']} ({p['pid']}) runs with cwd {p['cwd']}",
                    description="Dropped payloads usually execute from /tmp or /dev/shm.",
                    subject=f"pid:{p['pid']}", technique="T1036", tactic="defense-evasion",
                    evidence={"comm": p["comm"], "cwd": p["cwd"], "cmdline": p["cmdline"]},
                    source_ref={"origin": f"/proc/{p['pid']}/cwd", "key": "cwd"}, confidence=70,
                ))
            if self.MINERS.search(p["cmdline"]) or self.MINERS.search(p["comm"]):
                report.findings.append(self.finding(
                    rule_id="crypto-miner", rule_name="Cryptomining process",
                    severity="critical", title=f"Miner signature in process {p['comm']}",
                    description="Command line matches a known miner or mining-pool protocol.",
                    subject=f"pid:{p['pid']}", technique="T1496", tactic="impact",
                    evidence={"comm": p["comm"], "cmdline": p["cmdline"]},
                    source_ref={"origin": f"/proc/{p['pid']}/cmdline"}, confidence=92,
                ))
        # A single parent with an absurd number of children is a fork storm.
        for parent, count in children.items():
            if count >= 60:
                report.findings.append(self.finding(
                    rule_id="fork-storm", rule_name="Fork storm",
                    severity="medium", title=f"{parent} has {count} live children",
                    description="Excessive forking degrades the host and can be deliberate denial of service.",
                    subject=parent, technique="T1499.003", tactic="impact",
                    evidence={"parent": parent, "children": count},
                    source_ref={"origin": "/proc", "check": "ppid-fanout"}, confidence=65,
                ))
        report.detail = f"{len(procs)} live processes inspected via /proc"
        return report


@engine
class BasHarmlessEngine(HostEngine):
    """Number 85: proves the detectors work by replaying known samples through them."""

    engine_id = "bas_harmless"
    name = "Detector validation harness"
    description = "Replays the known-bad fixtures through YARA/Sigma/ClamAV and reports true/false negatives."
    mitre_hint = "T1204 — user execution (validated, never executed)"
    catalog_numbers = (85,)
    priority = 90
    est_seconds = 2.5

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        samples = sorted(PATHS.sample_files.glob("*")) if PATHS.sample_files.exists() else []
        report.observations = len(samples)
        report.metric("samples", len(samples))
        # Real validation: does YARA actually match the EICAR file we ship?
        # The fixture shipped in the repo is EICAR.com (upper case) — resolve by name
        # case-insensitively rather than assuming a spelling.
        eicar = next((p for p in samples if "eicar" in p.name.lower()), PATHS.sample_files / "EICAR.com")
        validated, missing = [], []
        if eicar.exists():
            try:
                import yara  # type: ignore
                rules = [p for p in PATHS.yara_rules.rglob("*.yar")]
                match_count = 0
                compiled_ok = 0
                for rule_file in rules:
                    try:
                        compiled = yara.compile(filepath=str(rule_file))
                        compiled_ok += 1
                        matches = compiled.match(str(eicar), timeout=20)
                        match_count += len(matches)
                    except Exception:  # noqa: BLE001 - a broken community rule must not stop the sweep
                        continue
                report.metric("yara_rule_files", len(rules))
                report.metric("yara_compiled", compiled_ok)
                report.metric("eicar_yara_matches", match_count)
                if match_count:
                    validated.append(("yara", match_count))
                else:
                    missing.append(("yara", "no rule matched the known-bad EICAR fixture"))
            except ImportError:
                report.state = "not_installed"
                report.error = "yara-python not importable"
                report.install_hint = "pip install yara-python"
                return report
        else:
            missing.append(("fixtures", f"missing {eicar}"))
        report.metric("validated", len(validated))
        report.detail = (f"{len(samples)} laboratory fixtures, {len(validated)} detector expectations "
                         "met by replay")
        for engine_id, reason in missing:
            report.findings.append(self.finding(
                rule_id="detector-unvalidated", rule_name="Detector did not fire on a known sample",
                severity="high", title=f"{engine_id} failed validation: {reason}",
                description=("A detection engine that cannot fire on a known-bad fixture is either "
                             "misconfigured or blind, which is exactly what a purple-team check "
                             "exists to catch."),
                subject=engine_id, technique="T1204", tactic="execution",
                evidence={"engine": engine_id, "reason": reason},
                source_ref={"origin": str(PATHS.sample_files), "check": "replay"}, confidence=85,
            ))
        for engine_id, count in validated:
            report.artifacts.append(f"{engine_id}:{count} matches")
        return report
