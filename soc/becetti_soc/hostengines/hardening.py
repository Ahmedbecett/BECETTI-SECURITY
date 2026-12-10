"""Category 3 — endpoint hardening host engines (kernel, mounts, SUID, SSH, PAM)."""

from __future__ import annotations

import os
import re
import shutil
import stat
from pathlib import Path

from .base import (PLATFORM, IS_ROOT, HostEngine, HostReport, engine, guard, read_text, run, tool,
                   walk)
from ..models import utcnow

#: sysctl keys where a specific hardened value is expected, with the reason.
SYSCTL_EXPECTATIONS = {
    "kernel.randomize_va_space": ("2", "high", "ASLR must be fully enabled", "T1055"),
    "kernel.dmesg_restrict": ("1", "medium", "Kernel logs readable by unprivileged users", "T1082"),
    "kernel.kptr_restrict": ("1", "medium", "Kernel pointers leak into /proc", "T1014"),
    "kernel.yama.ptrace_scope": ("1", "medium", "Any process may ptrace any other process", "T1055"),
    "fs.suid_dumpable": ("0", "high", "SUID processes may dump core with secrets", "T1003"),
    "kernel.core_pattern": ("", "medium", "Core dumps may be piped to a handler", "T1003"),
    "net.ipv4.conf.all.accept_redirects": ("0", "medium", "ICMP redirects accepted", "T1557"),
    "net.ipv4.conf.all.accept_source_route": ("0", "medium", "Source-routed packets accepted", "T1557"),
    "net.ipv4.conf.all.send_redirects": ("0", "low", "Host may send ICMP redirects", "T1557"),
    "net.ipv4.conf.all.log_martians": ("1", "low", "Martian packets not logged", "T1046"),
    "net.ipv4.tcp_syncookies": ("1", "medium", "SYN flood protection disabled", "T1499"),
    "net.ipv4.icmp_echo_ignore_broadcasts": ("1", "low", "Smurf amplification possible", "T1498"),
    "net.ipv6.conf.all.accept_ra": ("0", "medium", "Router advertisements accepted", "T1557"),
    "kernel.unprivileged_bpf_disabled": ("1", "medium", "Unprivileged BPF is enabled", "T1055"),
    "net.ipv4.ip_forward": ("0", "low", "Host forwards packets it did not originate", "T1090"),
}


@engine
class KernelHardeningEngine(HostEngine):
    """Numbered 26: reads the live kernel tunables — not a static checklist."""

    engine_id = "kernel_hardening"
    name = "Kernel hardening audit"
    description = "Reads real /proc/sys values and compares them with hardened expectations."
    mitre_hint = "T1562.001 / T1055 — weakening defences and memory abuse"
    catalog_numbers = (26, 27, 28)
    platforms = ("linux",)
    priority = 60
    est_seconds = 0.3

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        drift = 0
        for key, (want, sev, why, technique) in SYSCTL_EXPECTATIONS.items():
            path = Path("/proc/sys") / key.replace(".", "/")
            if not path.exists():
                continue
            try:
                actual = path.read_text().strip()
            except OSError:
                continue
            report.observations += 1
            report.metric(key.split(".")[-1], actual)
            if want and actual != want:
                drift += 1
                report.findings.append(self.finding(
                    rule_id="sysctl-" + key.replace(".", "-"), rule_name="Kernel tunable not hardened",
                    severity=sev,  # type: ignore[arg-type]
                    title=f"{key} = {actual} (expected {want})",
                    description=f"{why}. Measured value read from /proc/sys on this host.",
                    subject=key, technique=technique, tactic="defense-evasion" if sev != "low" else "discovery",
                    evidence={"key": key, "actual": actual, "expected": want, "why": why},
                    source_ref={"origin": str(path), "key": key}, confidence=95,
                ))
        report.metric("drift", drift)
        report.detail = (f"{report.observations} kernel tunables read from /proc/sys, {drift} not at "
                         "the hardened value")
        report.artifacts = ["/proc/sys"]
        return report


@engine
class MountAuditEngine(HostEngine):
    """Numbered 27: mount options that matter (tmp/noexec, dev/shm, sticky bits)."""

    engine_id = "mount_audit"
    name = "Mount option audit"
    description = "Parses /proc/mounts and flags world-writable mounts with exec/suid enabled."
    mitre_hint = "T1222.002 / T1548 — writable execution paths"
    catalog_numbers = (27,)
    platforms = ("linux",)
    priority = 61
    est_seconds = 0.3

    SENSITIVE = ("/tmp", "/var/tmp", "/dev/shm", "/run", "/home")

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        mounts = []
        for line in read_text("/proc/mounts").splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            device, target, fstype, options = parts[:4]
            if fstype in ("proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "debugfs",
                          "tracefs", "securityfs", "bpf", "pstore", "configfs", "fusectl"):
                continue
            mounts.append({"device": device, "target": target, "fstype": fstype,
                           "options": set(options.split(","))})
        report.observations = len(mounts)
        report.metric("mounts", len(mounts))
        for m in mounts:
            target = m["target"]
            if target.rstrip("/") not in self.SENSITIVE and not target.startswith(("/tmp/", "/dev/shm/")):
                continue
            problems = []
            if "noexec" not in m["options"]:
                problems.append("exec")
            if "nosuid" not in m["options"]:
                problems.append("suid")
            if problems:
                report.findings.append(self.finding(
                    rule_id="writable-exec", rule_name=f"{target} allows {'/'.join(problems)}",
                    severity="medium", title=f"{target} is mounted with {'/'.join(problems)} enabled",
                    description=("A world-writable location that permits execution is a staging "
                                 "area for dropped payloads. Production servers normally mount "
                                 "/tmp and /dev/shm with noexec,nosuid."),
                    subject=f"{m['device']} on {target}", technique="T1222.002", tactic="defense-evasion",
                    evidence={"target": target, "fstype": m["fstype"],
                              "options": sorted(m["options"]), "missing": problems},
                    source_ref={"origin": "/proc/mounts", "key": target}, confidence=80,
                ))
        report.detail = f"{len(mounts)} real mounts parsed, {len(self.SENSITIVE)} sensitive paths checked"
        report.artifacts = ["/proc/mounts"]
        return report


@engine
class SuidAuditEngine(HostEngine):
    """Numbered 28 & 82: SUID/SGID binaries and the privilege-escalation surface."""

    engine_id = "suid_audit"
    name = "SUID/SGID audit"
    description = "Walks the real binary directories and classifies privileged executables."
    mitre_hint = "T1548.001 — setuid/setgid abuse"
    catalog_numbers = (28, 82)
    platforms = ("linux",)
    priority = 62
    est_seconds = 2.5

    ROOTS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/opt")
    #: Live-off-the-land binaries whose SUID bit is a known escalation path.
    DANGEROUS = {"nmap", "vim", "vi", "find", "bash", "sh", "python", "python3", "perl", "ruby",
                 "awk", "gawk", "sed", "tar", "cp", "mv", "less", "more", "man", "env", "make",
                 "gcc", "cc", "docker", "podman", "mount", "umount", "systemctl", "journalctl"}

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        suid, sgid = [], []
        seen_inodes: set[tuple[int, int]] = set()
        for root in self.ROOTS:
            base = Path(root)
            if not base.exists():
                continue
            try:
                for entry in base.iterdir():
                    if not entry.is_symlink():
                        try:
                            st = entry.lstat()
                        except OSError:
                            continue
                        if not stat.S_ISREG(st.st_mode):
                            continue
                        # usrmerge makes /bin and /usr/bin the same file: dedupe by inode.
                        key = (st.st_dev, st.st_ino)
                        if key in seen_inodes:
                            continue
                        seen_inodes.add(key)
                        if st.st_mode & stat.S_ISUID:
                            suid.append((str(entry), oct(stat.S_IMODE(st.st_mode)), st.st_uid))
                        elif st.st_mode & stat.S_ISGID:
                            sgid.append((str(entry), oct(stat.S_IMODE(st.st_mode))))
            except (OSError, PermissionError):
                continue
        report.observations = len(suid) + len(sgid)
        report.metric("suid", len(suid))
        report.metric("sgid", len(sgid))
        report.detail = f"{len(suid)} SUID and {len(sgid)} SGID binaries in {len(self.ROOTS)} bin dirs"
        for path, mode, uid in suid:
            name = Path(path).name
            if name in self.DANGEROUS:
                report.findings.append(self.finding(
                    rule_id="suid-dangerous", rule_name="Privileged shell/utility binary",
                    severity="critical", title=f"{name} is SUID root",
                    description=(f"{name} can be coerced into running arbitrary commands. With the "
                                 "SUID bit it hands out root. Remove the bit unless a documented "
                                 "workflow needs it."),
                    subject=path, technique="T1548.001", tactic="privilege-escalation",
                    evidence={"mode": mode, "owner_uid": uid, "binary": name},
                    source_ref={"origin": path, "key": "st_mode"}, confidence=90,
                ))
        non_root = [(p, m, u) for p, m, u in suid if u != 0]
        for path, mode, uid in non_root:
            report.findings.append(self.finding(
                rule_id="suid-nonroot", rule_name="SUID binary owned by a non-root account",
                severity="medium", title=f"{Path(path).name} is SUID but owned by uid {uid}",
                description="Unusual ownership of a privileged binary is worth an explanation.",
                subject=path, technique="T1548.001", tactic="privilege-escalation",
                evidence={"mode": mode, "owner_uid": uid},
                source_ref={"origin": path, "key": "st_uid"}, confidence=55,
            ))
        # ---- sudoers: the other half of the escalation surface ---------------
        sudoers = [Path("/etc/sudoers")]
        sudoers_skipped: list[str] = []
        try:
            if Path("/etc/sudoers.d").is_dir():
                sudoers += sorted(p for p in Path("/etc/sudoers.d").iterdir() if p.is_file())
        except PermissionError:
            # /etc/sudoers.d is root-only on Debian. Not being able to list it is a
            # property of the account running the sweep, not a failure of the check;
            # it must be reported as a stated limit so the SUID result stays valid.
            sudoers_skipped.append("/etc/sudoers.d (permission denied)")
        for path in sudoers:
            if not path.is_file():
                continue
            report.observations += 1
            for lineno, line in enumerate(read_text(path).splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if re.search(r"NOPASSWD\s*:\s*ALL", stripped):
                    report.findings.append(self.finding(
                        rule_id="sudo-nopasswd", rule_name="Passwordless root via sudo",
                        severity="high", title="sudoers grants NOPASSWD: ALL",
                        description=("Any process running as that user becomes root without a "
                                     "password. It is the shortest escalation path on the host."),
                        subject=str(path), technique="T1548.003",
                        tactic="privilege-escalation",
                        evidence={"line": lineno, "rule": stripped[:200]},
                        source_ref={"origin": str(path), "line": lineno}, confidence=85,
                    ))
        report.metric("sudoers_files", len(sudoers))
        if sudoers_skipped:
            report.metric("sudoers_skipped", len(sudoers_skipped))
            report.detail += f"; {sudoers_skipped[0]} not readable by this account"
        report.artifacts = [p for p, _, _ in suid[:10]]
        return report


@engine
class SshHardeningEngine(HostEngine):
    """Numbered 29: real sshd_config directives."""

    engine_id = "ssh_hardening"
    name = "SSH hardening"
    description = "Parses the live sshd_config for weak authentication and crypto directives."
    mitre_hint = "T1110 / T1021.004 — credential attacks over SSH"
    catalog_numbers = (29,)
    platforms = ("linux", "macos")
    priority = 63
    est_seconds = 0.3

    CHECKS = [
        ("PermitRootLogin", {"yes"}, "high", "Root may log in over SSH directly", "T1078"),
        ("PasswordAuthentication", {"yes"}, "high", "Password authentication is enabled", "T1110"),
        ("PermitEmptyPasswords", {"yes"}, "critical", "Empty passwords are accepted", "T1078"),
        ("X11Forwarding", {"yes"}, "low", "X11 forwarding is enabled", "T1021.004"),
        ("AllowTcpForwarding", {"yes"}, "low", "TCP forwarding is unrestricted", "T1572"),
        ("MaxAuthTries", None, "medium", None, "T1110"),
        ("KbdInteractiveAuthentication", {"yes"}, "medium",
         "Keyboard-interactive authentication is enabled", "T1110"),
        ("ChallengeResponseAuthentication", {"yes"}, "medium",
         "Challenge-response authentication is enabled", "T1110"),
    ]
    WEAK_KEX = re.compile(r"(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|ssh-dss|arcfour|3des-cbc)", re.I)

    def _parse(self, text: str) -> dict[str, list[tuple[int, str]]]:
        out: dict[str, list[tuple[int, str]]] = {}
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split(None, 1)
            if len(parts) < 2:
                continue
            out.setdefault(parts[0].lower(), []).append((lineno, parts[1].strip()))
        return out

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        conf = Path("/etc/ssh/sshd_config")
        if not conf.exists():
            report.state = "not_installed"
            report.error = "No sshd_config on this host"
            return report
        parsed = self._parse(read_text(conf))
        report.observations = sum(len(v) for v in parsed.values())
        report.metric("directives", report.observations)
        for key, bad, sev, why, technique in self.CHECKS:
            entries = parsed.get(key.lower())
            if not entries:
                continue
            lineno, value = entries[-1]
            first = value.split()[0].lower()
            if bad and first in bad:
                report.findings.append(self.finding(
                    rule_id="sshd-" + key.lower(), rule_name=f"sshd {key} is weak",
                    severity=sev,  # type: ignore[arg-type]
                    title=f"sshd {key} {value}",
                    description=why or f"{key} is set to {value}.",
                    subject=str(conf), technique=technique, tactic="initial-access",
                    evidence={"directive": key, "value": value},
                    source_ref={"origin": str(conf), "line": lineno}, confidence=90,
                ))
            if key == "MaxAuthTries":
                try:
                    number = int(first)
                except ValueError:
                    continue
                if number > 4:
                    report.findings.append(self.finding(
                        rule_id="sshd-maxauthtries", rule_name="sshd allows too many auth attempts",
                        severity="medium", title=f"sshd MaxAuthTries {number}",
                        description="Values above 4 widen the brute-force window per connection.",
                        subject=str(conf), technique="T1110", tactic="credential-access",
                        evidence={"max_auth_tries": number},
                        source_ref={"origin": str(conf), "line": lineno}, confidence=75,
                    ))
        for key in ("kexalgorithms", "ciphers", "macs"):
            for lineno, value in parsed.get(key, []):
                if self.WEAK_KEX.search(value):
                    report.findings.append(self.finding(
                        rule_id="sshd-weak-crypto", rule_name="Weak SSH algorithm enabled",
                        severity="high", title=f"sshd {key} includes a deprecated algorithm",
                        description="SHA-1 / DSS / arcfour algorithms are cryptographically broken.",
                        subject=str(conf), technique="T1040", tactic="collection",
                        evidence={"directive": key, "value": value},
                        source_ref={"origin": str(conf), "line": lineno}, confidence=85,
                    ))
        # Drop-in configs override the main file; audit them too.
        drop = Path("/etc/ssh/sshd_config.d")
        if drop.exists():
            for extra in sorted(drop.glob("*.conf")):
                text = read_text(extra)
                report.observations += len(text.splitlines())
                sub = self._parse(text)
                for key, bad, sev, why, technique in self.CHECKS:
                    for lineno, value in sub.get(key.lower(), []):
                        if bad and value.split()[0].lower() in bad:
                            report.findings.append(self.finding(
                                rule_id="sshd-dropin", rule_name=f"Drop-in sets {key}={value}",
                                severity=sev,  # type: ignore[arg-type]
                                title=f"{key} {value} in {extra.name}",
                                description=why or f"{key} is {value} in a drop-in override.",
                                subject=str(extra), technique=technique, tactic="initial-access",
                                evidence={"directive": key, "value": value},
                                source_ref={"origin": str(extra), "line": lineno}, confidence=88,
                            ))
        report.detail = f"{report.observations} sshd directives parsed from {conf}"
        report.artifacts = [str(conf)]
        return report


@engine
class PamPolicyEngine(HostEngine):
    """Numbered 30: real password-quality and lockout policy from PAM."""

    engine_id = "pam_policy"
    name = "PAM password policy"
    description = "Checks pwquality/cracklib enforcement and account lockout in /etc/pam.d."
    mitre_hint = "T1110.003 — password spraying"
    catalog_numbers = (30,)
    platforms = ("linux",)
    priority = 64
    est_seconds = 0.3

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        pam_dir = Path("/etc/pam.d")
        if not pam_dir.exists():
            report.state = "not_installed"
            report.error = "No PAM configuration on this host"
            return report
        files = sorted(p for p in pam_dir.glob("*") if p.is_file())
        common_auth = read_text(pam_dir / "common-auth")
        common_pw = read_text(pam_dir / "common-password")
        report.observations = len(files)
        report.metric("pam_files", len(files))
        active = lambda t: [l for l in t.splitlines() if l.strip() and not l.strip().startswith("#")]  # noqa: E731
        has_pwquality = bool(re.search(r"pam_(pwquality|cracklib)", common_pw))
        has_faillock = bool(re.search(r"pam_(faillock|tally2)", common_auth))
        has_pwhistory = "pam_pwhistory" in common_pw
        report.metric("pwquality", has_pwquality)
        report.metric("lockout", has_faillock)
        report.metric("history", has_pwhistory)
        report.detail = (f"{len(files)} PAM files parsed; pwquality={has_pwquality}, "
                         f"lockout={has_faillock}, history={has_pwhistory}")
        if not has_pwquality:
            report.findings.append(self.finding(
                rule_id="no-pwquality", rule_name="No password quality module",
                severity="high", title="PAM does not enforce password complexity",
                description=("common-password has no pam_pwquality or pam_cracklib line, so a user "
                             "can set a one-character password. Read from /etc/pam.d/common-password."),
                subject=str(pam_dir / "common-password"), technique="T1110.003",
                tactic="credential-access",
                evidence={"active_lines": active(common_pw)[:8]},
                source_ref={"origin": str(pam_dir / "common-password"), "check": "module-present"},
                confidence=90,
            ))
        if not has_faillock:
            report.findings.append(self.finding(
                rule_id="no-lockout", rule_name="No account lockout policy",
                severity="high", title="Failed logins never lock an account",
                description=("common-auth has no pam_faillock or pam_tally2 entry, so brute force "
                             "and spraying are unlimited against local authentication."),
                subject=str(pam_dir / "common-auth"), technique="T1110.001",
                tactic="credential-access",
                evidence={"active_lines": active(common_auth)[:8]},
                source_ref={"origin": str(pam_dir / "common-auth"), "check": "module-present"},
                confidence=88,
            ))
        if not has_pwhistory:
            report.findings.append(self.finding(
                rule_id="no-history", rule_name="Password reuse is not prevented",
                severity="medium", title="No pam_pwhistory entry in common-password",
                description="Users can alternate between two passwords indefinitely.",
                subject=str(pam_dir / "common-password"), technique="T1110.003",
                tactic="credential-access",
                evidence={"active_lines": active(common_pw)[:8]},
                source_ref={"origin": str(pam_dir / "common-password"), "check": "module-present"},
                confidence=80,
            ))
        # Password hashing algorithm actually configured on the system.
        login_defs = read_text("/etc/login.defs")
        m = re.search(r"^\s*ENCRYPT_METHOD\s+(\S+)", login_defs, re.M)
        if m and m.group(1).upper() in ("MD5", "DES", "SHA256"):
            report.findings.append(self.finding(
                rule_id="weak-hash", rule_name="Weak password hashing",
                severity="high", title=f"login.defs ENCRYPT_METHOD {m.group(1)}",
                description="New passwords would be stored with a legacy hash.",
                subject="/etc/login.defs", technique="T1110.002", tactic="credential-access",
                evidence={"encrypt_method": m.group(1)},
                source_ref={"origin": "/etc/login.defs", "key": "ENCRYPT_METHOD"}, confidence=85,
            ))
        report.artifacts = [str(pam_dir / "common-auth"), str(pam_dir / "common-password")]
        return report


@engine
class AccountAuditEngine(HostEngine):
    """Numbered 46: real account inventory — uid 0 duplicates, empty passwords, shells."""

    engine_id = "account_audit"
    name = "Account & sudo audit"
    description = "Parses /etc/passwd and /etc/shadow for privilege and hygiene problems."
    mitre_hint = "T1136 / T1078 — account creation and valid-account abuse"
    catalog_numbers = (46, 47)
    platforms = ("linux",)
    priority = 65
    est_seconds = 0.3

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        passwd = Path("/etc/passwd")
        if not passwd.exists():
            report.state = "not_installed"
            report.error = "No /etc/passwd"
            return report
        users = []
        uid0 = []
        for lineno, line in enumerate(read_text(passwd).splitlines(), start=1):
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 7:
                continue
            name, _, uid, gid, _gecos, home, shell = parts[:7]
            users.append({"name": name, "uid": uid, "gid": gid, "home": home, "shell": shell})
            if uid == "0" and name != "root":
                uid0.append((name, lineno))
        report.observations = len(users)
        report.metric("accounts", len(users))
        shadow = read_text("/etc/shadow") if Path("/etc/shadow").exists() else ""
        shadow_map = {}
        for lineno, line in enumerate(shadow.splitlines(), start=1):
            parts = line.split(":")
            if len(parts) >= 2:
                shadow_map[parts[0]] = (parts[1], lineno)
        empty, locked, weak = [], 0, []
        for name, (hashed, lineno) in shadow_map.items():
            if hashed == "":
                empty.append((name, lineno))
            elif hashed.startswith(("!", "*")):
                locked += 1
            elif hashed.startswith("$1$") or (len(hashed) == 13 and "$" not in hashed):
                weak.append((name, lineno))
        report.metric("locked", locked)
        report.metric("no_shadow_access", not shadow)
        for name, lineno in uid0:
            report.findings.append(self.finding(
                rule_id="uid0", rule_name="Second account with uid 0",
                severity="critical", title=f"Account '{name}' also has uid 0",
                description=("Two names share full root privileges. Rootkits and careless "
                             "provisioning both create this; one of the names is unaudited."),
                subject=name, technique="T1136.001", tactic="persistence",
                evidence={"account": name, "uid": 0},
                source_ref={"origin": "/etc/passwd", "line": lineno}, confidence=95,
            ))
        for name, lineno in empty:
            report.findings.append(self.finding(
                rule_id="empty-password", rule_name="Account with an empty password",
                severity="critical", title=f"Account '{name}' has no password hash",
                description="Anyone can authenticate as this account.",
                subject=name, technique="T1078.003", tactic="initial-access",
                evidence={"account": name},
                source_ref={"origin": "/etc/shadow", "line": lineno}, confidence=95,
            ))
        for name, lineno in weak:
            report.findings.append(self.finding(
                rule_id="weak-hash", rule_name="Legacy password hash",
                severity="high", title=f"Account '{name}' uses a legacy hash format",
                description="MD5/DES hashes are crackable in minutes on commodity hardware.",
                subject=name, technique="T1110.002", tactic="credential-access",
                evidence={"account": name, "hash_prefix": shadow_map[name][0][:3]},
                source_ref={"origin": "/etc/shadow", "line": lineno}, confidence=85,
            ))
        for user in users:
            if user["shell"].endswith(("sh", "bash", "zsh")) and user["uid"] not in ("0",) \
                    and user["name"] not in ("root",) and int(user["uid"]) < 1000:
                report.findings.append(self.finding(
                    rule_id="system-account-shell", rule_name="Service account has an interactive shell",
                    severity="medium", title=f"System account '{user['name']}' has {user['shell']}",
                    description=("Service accounts with a login shell widen the path from a web "
                                 "compromise to an interactive foothold."),
                    subject=user["name"], technique="T1078.003", tactic="initial-access",
                    evidence=user, source_ref={"origin": "/etc/passwd", "key": user["name"]},
                    confidence=70,
                ))
        report.detail = (f"{len(users)} accounts, {locked} locked, {len(empty)} without a password"
                         + ("" if shadow else " (shadow not readable by this user)"))
        report.artifacts = ["/etc/passwd", "/etc/shadow"] if shadow else ["/etc/passwd"]
        return report
