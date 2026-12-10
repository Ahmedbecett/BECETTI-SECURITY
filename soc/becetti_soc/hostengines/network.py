"""Category 2 — network and filtering host engines."""

from __future__ import annotations

import os
import re
import socket
import struct
import time
from datetime import datetime, timezone
from pathlib import Path

from ..config import PATHS
from .base import (PLATFORM, IS_ROOT, HostEngine, HostReport, engine, is_private_ip, read_text,
                   run, tool)
from ..models import utcnow

TCP_STATES = {1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1", 5: "FIN_WAIT2",
              6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN",
              11: "CLOSING", 12: "NEW_SYN_RECV"}

#: Ports that are exposed to the network and are high risk when bound to 0.0.0.0.
HIGH_RISK_PORTS = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 111: "rpcbind", 135: "MSRPC", 139: "NetBIOS",
    445: "SMB", 1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 2375: "Docker API (plaintext)",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}


def _decode_proc_addr(hexaddr: str, v6: bool = False) -> str:
    """Decode the kernel's /proc/net/{tcp,udp} address encoding."""
    if v6:
        raw = bytes.fromhex(hexaddr)
        # Kernel exposes four little-endian 32-bit words.
        words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
        packed = b"".join(words)
        try:
            return socket.inet_ntop(socket.AF_INET6, packed)
        except OSError:
            return hexaddr
    return socket.inet_ntoa(struct.pack("<I", int(hexaddr, 16)))


def _pid_for_inode(inode: str) -> tuple[int, str] | None:
    """Resolve a socket inode to (pid, process name) by scanning /proc/*/fd."""
    if not inode or inode == "0":
        return None
    needle = f"socket:[{inode}]"
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        fd_dir = proc / "fd"
        try:
            for fd in fd_dir.iterdir():
                try:
                    if os.readlink(fd) == needle:
                        try:
                            name = (proc / "comm").read_text().strip()
                        except OSError:
                            name = "?"
                        return int(proc.name), name
                except OSError:
                    continue
        except (OSError, PermissionError):
            continue
    return None


@engine
class SocketInventoryEngine(HostEngine):
    """Numbered 16: real listening sockets with owning process and exposure."""

    engine_id = "socket_inventory"
    name = "Listening socket inventory"
    description = "Parses /proc/net for real listeners, resolves owners, flags exposed services."
    mitre_hint = "T1049 / T1135 — network discovery and service exposure"
    catalog_numbers = (16,)
    platforms = ("linux",)
    priority = 50
    est_seconds = 1.0

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        listeners = []
        for name, proto, v6 in (("tcp", "tcp", False), ("tcp6", "tcp", True),
                                ("udp", "udp", False), ("udp6", "udp", True)):
            path = Path("/proc/net") / name
            if not path.exists():
                continue
            for line in read_text(path).splitlines()[1:]:
                parts = line.split()
                if len(parts) < 10:
                    continue
                local, state, inode = parts[1], parts[3], parts[9]
                addr_hex, _, port_hex = local.partition(":")
                try:
                    port = int(port_hex, 16)
                except ValueError:
                    continue
                if proto == "tcp" and state != "0A":
                    continue
                if proto == "udp" and port == 0:
                    continue
                addr = _decode_proc_addr(addr_hex, v6)
                owner = _pid_for_inode(inode)
                listeners.append({
                    "proto": proto, "addr": addr, "port": port,
                    "exposed": addr in ("0.0.0.0", "::"), "inode": inode,
                    "pid": owner[0] if owner else None,
                    "process": owner[1] if owner else "",
                })
        report.observations = len(listeners)
        report.metric("listeners", len(listeners))
        exposed = [l for l in listeners if l["exposed"] and l["port"] not in (0,)]
        report.metric("exposed", len(exposed))
        report.detail = (f"{len(listeners)} live sockets from /proc/net, {len(exposed)} bound to all "
                         f"interfaces")
        for l in exposed:
            risk = HIGH_RISK_PORTS.get(l["port"])
            if risk:
                report.findings.append(self.finding(
                    rule_id="risky-listener", rule_name="High-risk service exposed",
                    severity="high" if l["port"] in (445, 3389, 2375, 6379, 11211) else "medium",
                    title=f"{risk} listening on {l['addr']}:{l['port']}",
                    description=(f"{risk} is reachable on every interface. Bind it to localhost or "
                                 "put it behind a firewall unless it is genuinely required."),
                    subject=f"{l['proto']}:{l['port']}", technique="T1135", tactic="discovery",
                    evidence=l, source_ref={"origin": "/proc/net/tcp", "key": "local_address"},
                    confidence=85,
                ))
        unresolved = [l for l in exposed if not l["process"]]
        if unresolved and not IS_ROOT:
            # Attributing a socket needs read access to /proc/<pid>/fd of the owner.
            # Without root this is an observation gap, not a finding: say so once.
            report.state = "degraded"
            report.degraded_reason = (f"{len(unresolved)} of {len(exposed)} exposed sockets have no "
                                      "resolvable owner because the agent is not root")
        elif unresolved:
            for l in unresolved:
                report.findings.append(self.finding(
                    rule_id="unowned-listener", rule_name="Listener with no resolvable owner",
                    severity="low", title=f"Unattributed listener on port {l['port']}",
                    description=("The socket is open and this agent runs as root, yet no process "
                                 "in /proc/*/fd owns it. That is worth explaining."),
                    subject=f"{l['proto']}:{l['port']}", technique="T1049", tactic="discovery",
                    evidence=l, source_ref={"origin": "/proc/net/tcp", "key": "inode"},
                    confidence=60,
                ))
        report.artifacts = ["/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp"]
        return report


@engine
class ArpGuardEngine(HostEngine):
    """Numbered 18: neighbour table analysis — duplicate MACs and gateway drift."""

    engine_id = "arp_guard"
    name = "ARP / neighbour guard"
    description = "Reads the live neighbour table; flags duplicate MACs and incomplete gateways."
    mitre_hint = "T1557.002 — ARP cache poisoning"
    catalog_numbers = (18,)
    platforms = ("linux",)
    priority = 52
    est_seconds = 0.2

    #: Virtual interfaces whose MAC/IP pairs legitimately repeat.
    VIRTUAL = ("docker", "veth", "br-", "virbr", "tun", "tap", "lxc", "lo")

    def _gateway(self) -> tuple[str, str]:
        """Default gateway IP from /proc/net/route and its MAC from the neigh table."""
        res = run(["ip", "route", "show", "default"], timeout=8)
        gw = ""
        m = re.search(r"default\s+via\s+([0-9.]+)", res["stdout"])
        if m:
            gw = m.group(1)
        return gw, ""

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        entries = []
        by_mac: dict[str, list[str]] = {}
        gw_ip, _ = self._gateway()
        gw_mac = ""
        gw_flags = ""
        for line in read_text("/proc/net/arp").splitlines()[1:]:
            parts = line.split()
            if len(parts) < 6:
                continue
            ip, _, flags, mac, _, device = parts[:6]
            if mac == "00:00:00:00:00:00":
                continue
            if any(device.startswith(v) for v in self.VIRTUAL):
                continue
            entries.append({"ip": ip, "mac": mac, "device": device, "flags": flags})
            by_mac.setdefault(mac.lower(), []).append(ip)
            if ip == gw_ip:
                gw_mac, gw_flags = mac, flags
        report.observations = len(entries)
        report.metric("neighbours", len(entries))
        report.metric("devices", len({e["device"] for e in entries}))
        for mac, ips in by_mac.items():
            if len(ips) > 1:
                report.findings.append(self.finding(
                    rule_id="duplicate-mac", rule_name="One MAC claims several IPs",
                    severity="high", title=f"Duplicate MAC address {mac}",
                    description=("A single hardware address answers for multiple IP addresses. "
                                 "That is how an ARP-spoofing attacker positions itself between "
                                 "the host and its gateway; virtual interfaces can also cause it."),
                    subject=mac, technique="T1557.002", tactic="collection",
                    evidence={"mac": mac, "ips": ips},
                    source_ref={"origin": "/proc/net/arp", "key": "HW address"}, confidence=65,
                ))
        # ---- gateway churn: proved against the previous observation ----------
        import json
        state_file = PATHS.ensure_state() / "arp-gateway.json"
        previous = {}
        if state_file.exists():
            try:
                previous = json.loads(state_file.read_text("utf-8"))
            except (json.JSONDecodeError, OSError):
                previous = {}
        if gw_ip and gw_mac:
            if previous.get(gw_ip) and previous[gw_ip] != gw_mac:
                report.findings.append(self.finding(
                    rule_id="gateway-flap", rule_name="Default gateway MAC changed",
                    severity="high",
                    title=f"Gateway {gw_ip} changed MAC {previous[gw_ip]} → {gw_mac}",
                    description=("The hardware address answering for the default gateway changed "
                                 "between sweeps. Failover routers and MAC randomisation do this; "
                                 "ARP poisoning also does, and it looks identical from here."),
                    subject=gw_ip, technique="T1557.002", tactic="collection",
                    evidence={"gateway": gw_ip, "previous_mac": previous[gw_ip],
                              "current_mac": gw_mac},
                    source_ref={"origin": "/proc/net/arp", "key": gw_ip}, confidence=75,
                ))
            previous[gw_ip] = gw_mac
            state_file.write_text(json.dumps(previous, indent=1), encoding="utf-8")
        elif gw_ip and gw_flags == "0x0":
            report.findings.append(self.finding(
                rule_id="gateway-incomplete", rule_name="Gateway entry is incomplete",
                severity="medium", title=f"Default gateway {gw_ip} has no resolved MAC",
                description=("The route exists but the neighbour entry is unused/incomplete, so "
                             "traffic to the gateway is not being answered."),
                subject=gw_ip, technique="T1557.002", tactic="collection",
                evidence={"gateway": gw_ip, "flags": gw_flags},
                source_ref={"origin": "/proc/net/arp", "key": gw_ip}, confidence=70,
            ))
        report.metric("gateway", gw_ip or "none")
        if not entries:
            report.state = "degraded"
            report.degraded_reason = "Neighbour table is empty (isolated network namespace)."
        report.detail = f"{len(entries)} neighbours across {len({e['device'] for e in entries})} interfaces"
        report.artifacts = ["/proc/net/arp"]
        return report


@engine
class DnsGuardEngine(HostEngine):
    """Numbered 19: resolver configuration and hosts-file tampering."""

    engine_id = "dns_guard"
    name = "DNS resolver guard"
    description = "Audits resolv.conf and /etc/hosts for hijack, pinning and blocklist breakage."
    mitre_hint = "T1557 / T1565.002 — adversary-in-the-middle and data manipulation"
    catalog_numbers = (19, 72)
    platforms = ("linux", "macos")
    priority = 53
    est_seconds = 0.3

    #: Resolvers that bypass local filtering (public DNS) when used on a managed host.
    PUBLIC_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
                        "208.67.222.222", "208.67.220.220", "64.6.64.6"}
    #: Names that must never be pinned in hosts unless the admin did it on purpose.
    SINKHOLED = ("microsoft.com", "windowsupdate.com", "defender.microsoft.com", "github.com",
                 "pypi.org", "clamav.net", "virustotal.com")

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        resolv = read_text("/etc/resolv.conf")
        nameservers = re.findall(r"^\s*nameserver\s+(\S+)", resolv, re.M)
        options = [ln.strip() for ln in resolv.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        hosts = read_text("/etc/hosts")
        host_entries = []
        for lineno, line in enumerate(hosts.splitlines(), start=1):
            stripped = line.split("#")[0].strip()
            if not stripped:
                continue
            parts = stripped.split()
            if len(parts) >= 2:
                host_entries.append((lineno, parts[0], parts[1:]))
        report.observations = len(nameservers) + len(host_entries)
        report.metric("nameservers", len(nameservers))
        report.metric("hosts_entries", len(host_entries))
        report.detail = (f"{len(nameservers)} resolvers ({', '.join(nameservers) or 'none'}), "
                         f"{len(host_entries)} hosts entries")
        if not nameservers:
            report.findings.append(self.finding(
                rule_id="no-resolver", rule_name="No DNS resolver configured",
                severity="medium", title="resolv.conf declares no nameserver",
                description="Name resolution falls back to the libc default, which bypasses policy.",
                subject="/etc/resolv.conf", technique="T1557", tactic="collection",
                evidence={"content": resolv[:300]},
                source_ref={"origin": "/etc/resolv.conf", "line": 1}, confidence=70,
            ))
        public = [ns for ns in nameservers if ns in self.PUBLIC_RESOLVERS]
        if public and len(public) == len(nameservers):
            report.findings.append(self.finding(
                rule_id="public-resolver", rule_name="Only public DNS resolvers configured",
                severity="low", title="All resolvers are public DNS services",
                description=("Every query leaves this host for a third-party resolver, so the "
                             "local blocklists and any DNS filtering are bypassed."),
                subject=", ".join(public), technique="T1557", tactic="collection",
                evidence={"nameservers": nameservers, "options": options[:6]},
                source_ref={"origin": "/etc/resolv.conf", "key": "nameserver"}, confidence=55,
            ))
        for lineno, ip, names in host_entries:
            for name in names:
                if any(name.endswith(s) for s in self.SINKHOLED) and ip in ("0.0.0.0", "127.0.0.1", "::1"):
                    report.findings.append(self.finding(
                        rule_id="hosts-sinkhole", rule_name="Security vendor domain sinkholed",
                        severity="high", title=f"/etc/hosts redirects {name} to {ip}",
                        description=("A security-related domain is pinned to a non-routable "
                                     "address, which silently breaks update and reputation "
                                     "lookups. Malware families do this to disable protection."),
                        subject=f"/etc/hosts:{lineno}", technique="T1565.002", tactic="impact",
                        evidence={"ip": ip, "name": name, "line": lineno},
                        source_ref={"origin": "/etc/hosts", "line": lineno}, confidence=75,
                    ))
                elif ip not in ("127.0.0.1", "::1") and is_private_ip(ip) and name.count(".") >= 2 \
                        and name.endswith((".com", ".net", ".org", ".io")):
                    report.findings.append(self.finding(
                        rule_id="hosts-pinned", rule_name="Public domain pinned to a private IP",
                        severity="medium", title=f"/etc/hosts overrides {name} -> {ip}",
                        description="A public name resolves to an internal address; verify ownership.",
                        subject=f"/etc/hosts:{lineno}", technique="T1557", tactic="collection",
                        evidence={"ip": ip, "name": name},
                        source_ref={"origin": "/etc/hosts", "line": lineno}, confidence=45,
                    ))
        report.artifacts = ["/etc/resolv.conf", "/etc/hosts"]
        return report


@engine
class FirewallAuditEngine(HostEngine):
    """Numbered 23: the host firewall must actually exist and be loaded."""

    engine_id = "firewall_audit"
    name = "Host firewall audit"
    description = "Detects nftables/iptables/ufw/firewalld policy and default-drop posture."
    mitre_hint = "T1562.004 — disable or modify system firewall"
    catalog_numbers = (23,)
    platforms = ("linux",)
    priority = 54
    est_seconds = 1.2

    def _has(self, name: str) -> bool:
        return tool(name) is not None

    def probe(self):
        result = super().probe()
        if result.state == "ok" and not (self._has("nft") or self._has("iptables") or self._has("ufw")):
            result.state = "not_installed"
            result.detail = ("No nftables, iptables, ufw or firewalld binary is present on PATH, so "
                             "this host has no inspectable packet filter.")
            result.install_hint = "Install nftables (Debian: apt-get install nftables) or enable ufw."
        return result

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        if self._has("nft"):
            res = run(["nft", "list", "ruleset"], timeout=20)
            report.command = res["command"]
            report.exit_code = res["exit_code"]
            text = res["stdout"]
            rules = len(re.findall(r"^\s+(tcp|udp|ip|ip6|ct|meta)\b", text, re.M))
            policies = re.findall(r"policy\s+(\w+)\s*;", text)
            report.observations = rules
            report.metric("rules", rules)
            report.metric("policies", ",".join(policies) or "unset")
            report.detail = f"nftables ruleset read: {rules} rules, base-chain policies {policies or 'unset'}"
            if not res["ok"]:
                report.state = "degraded"
                report.degraded_reason = res["error"] or "nft list failed (needs CAP_NET_ADMIN)"
                return report
            if all(p == "accept" for p in policies) and policies:
                report.findings.append(self.finding(
                    rule_id="fw-accept-all", rule_name="Firewall default policy is accept",
                    severity="high", title="Every nftables base chain accepts by default",
                    description="The ruleset exists but denies nothing by default.",
                    subject="nftables", technique="T1562.004", tactic="defense-evasion",
                    evidence={"policies": policies, "rules": rules},
                    source_ref={"origin": "nft list ruleset", "key": "policy"}, confidence=80,
                ))
            if rules == 0:
                report.findings.append(self.finding(
                    rule_id="fw-empty", rule_name="Empty firewall ruleset",
                    severity="high", title="nftables is installed but no rules are loaded",
                    description="A loaded-but-empty ruleset means no filtering at all.",
                    subject="nftables", technique="T1562.004", tactic="defense-evasion",
                    evidence={"raw_head": text[:300]},
                    source_ref={"origin": "nft list ruleset"}, confidence=85,
                ))
            return report
        if self._has("iptables"):
            res = run(["iptables", "-S"], timeout=20)
            report.command, report.exit_code = res["command"], res["exit_code"]
            lines = [l for l in res["stdout"].splitlines() if l.startswith("-A") or l.startswith("-P")]
            report.observations = len(lines)
            report.metric("rules", len(lines))
            report.detail = f"iptables policy read: {len(lines)} rules"
            if not res["ok"]:
                report.state = "degraded"
                report.degraded_reason = res["error"] or "iptables -S needs privileges"
            return report
        report.state = "not_installed"
        report.error = "No firewall tooling present"
        return report


@engine
class WfpFilterEngine(HostEngine):
    """Numbered 17: Windows Filtering Platform filters, read from the real provider."""

    engine_id = "wfp_filter"
    name = "Windows Filtering Platform"
    description = "Enumerates live WFP filters and block/allow decisions via netsh."
    mitre_hint = "T1562.004 — host firewall tampering"
    catalog_numbers = (17,)
    platforms = ("windows",)
    priority = 56
    requires = ("netsh",)
    install_hint = "WFP is part of Windows; run the host on Windows with BFE running."
    est_seconds = 2.0

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        res = run(["netsh", "wfp", "show", "state", "file="], timeout=45)
        report.command = res["command"]
        report.exit_code = res["exit_code"]
        text = res["stdout"]
        if not res["ok"]:
            report.state = "degraded"
            report.degraded_reason = res["error"] or "netsh wfp requires elevation"
            return report
        filters = text.count("FilterId") or text.count("filterId")
        report.observations = filters
        report.metric("filters", filters)
        report.detail = f"{filters} WFP filter records read from the Base Filtering Engine"
        if filters == 0:
            report.findings.append(self.finding(
                rule_id="wfp-empty", rule_name="No WFP filters",
                severity="critical", title="Windows Filtering Platform has no filters",
                description="Every network decision is unfiltered on this host.",
                subject="WFP", technique="T1562.004", tactic="defense-evasion",
                source_ref={"origin": "netsh wfp show state"}, confidence=90,
            ))
        return report


@engine
class TlsAuditEngine(HostEngine):
    """Numbered 22 & 87: host keys, certificates and expiry, read from real files."""

    engine_id = "tls_audit"
    name = "TLS & key audit"
    description = "Checks SSH host-key permissions, certificate expiry and weak key material."
    mitre_hint = "T1552.004 / T1606 — private key exposure"
    catalog_numbers = (22, 87)
    priority = 57
    est_seconds = 1.4

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        checked = 0
        now = datetime.now(timezone.utc)
        for key in sorted(Path("/etc/ssh").glob("ssh_host_*_key")):
            checked += 1
            st = key.stat()
            mode = oct(st.st_mode & 0o777)
            if st.st_mode & 0o077:
                report.findings.append(self.finding(
                    rule_id="key-perms", rule_name="Private host key is world/group readable",
                    severity="critical", title=f"{key.name} has mode {mode}",
                    description=("A private SSH host key readable by other accounts lets any local "
                                 "user impersonate this host to every client that trusts it."),
                    subject=str(key), technique="T1552.004", tactic="credential-access",
                    evidence={"mode": mode, "owner_uid": st.st_uid, "size": st.st_size},
                    source_ref={"origin": str(key), "key": "st_mode"}, confidence=95,
                ))
            # Per-algorithm minimum size: an ed25519 private key really is ~400 bytes,
            # an RSA 3072 key is ~2.4 KB. One global threshold would flag valid keys.
            minimum = 300 if "ed25519" in key.name else 1200 if "ecdsa" in key.name else 1600
            if st.st_size < minimum:
                report.findings.append(self.finding(
                    rule_id="tiny-key", rule_name="Suspiciously small host key",
                    severity="medium",
                    title=f"{key.name} is {st.st_size} bytes (expected >= {minimum})",
                    description="A truncated or placeholder key cannot be the real one.",
                    subject=str(key), technique="T1552.004", tactic="credential-access",
                    evidence={"size": st.st_size, "expected_min": minimum},
                    source_ref={"origin": str(key), "key": "size"}, confidence=60,
                ))
        # Certificate expiry, using the real openssl parser.
        cert_dir = Path("/etc/ssl/certs")
        expiring = []
        if cert_dir.exists() and tool("openssl"):
            for cert in sorted(cert_dir.glob("*.pem"))[:60]:
                res = run(["openssl", "x509", "-enddate", "-noout", "-in", str(cert)], timeout=8)
                if not res["ok"]:
                    continue
                checked += 1
                m = re.search(r"notAfter=(\w{3}\s+\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})", res["stdout"])
                if not m:
                    continue
                try:
                    expiry = datetime.strptime(" ".join(m.group(1).split()), "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
                except ValueError:
                    continue
                days = (expiry - now).days
                if days < 30:
                    expiring.append((str(cert), days))
        for path, days in expiring:
            report.findings.append(self.finding(
                rule_id="cert-expiring", rule_name="Certificate near expiry",
                severity="high" if days < 0 else "medium",
                title=f"{'Expired' if days < 0 else 'Expiring'} certificate {Path(path).name} ({days} days)",
                description="An expired trust anchor breaks TLS verification across the host.",
                subject=path, technique="T1606", tactic="impact",
                evidence={"days_remaining": days},
                source_ref={"origin": path, "check": "openssl x509 -enddate"}, confidence=90,
            ))
        # ---- trust store: a CA the distribution did not ship ------------------
        bundle = Path("/etc/ssl/certs/ca-certificates.crt")
        local_dir = Path("/usr/local/share/ca-certificates")
        if local_dir.is_dir():
            for extra in sorted(p for p in local_dir.rglob("*") if p.is_file()):
                checked += 1
                report.findings.append(self.finding(
                    rule_id="root-injected", rule_name="Locally installed root CA",
                    severity="high" if not bundle.exists() else "medium",
                    title=f"Custom root CA present: {extra.name}",
                    description=("A certificate in the local trust store is not part of the "
                                 "distribution bundle. Legitimate for an internal PKI, and the "
                                 "standard way to intercept TLS. Verify who added it."),
                    subject=str(extra), technique="T1553.004", tactic="defense-evasion",
                    evidence={"path": str(extra), "size": extra.stat().st_size,
                              "vendor_bundle_present": bundle.exists()},
                    source_ref={"origin": str(local_dir), "key": extra.name}, confidence=70,
                ))
        report.observations = checked
        report.metric("artefacts", checked)
        report.metric("expiring", len(expiring))
        report.detail = f"{checked} keys/certificates inspected, {len(expiring)} near expiry"
        report.artifacts = [str(p) for p in Path("/etc/ssh").glob("ssh_host_*_key.pub")][:4]
        return report


@engine
class PortScanEngine(HostEngine):
    """Numbered 24: horizontal/vertical port scanning from real Zeek connection records."""

    engine_id = "portscan"
    name = "Port-scan detection"
    description = "Counts distinct destination ports per source in the Zeek window."
    mitre_hint = "T1046 — network service discovery"
    catalog_numbers = (24,)
    priority = 58
    est_seconds = 0.4
    #: Distinct destination ports one source may touch before it counts as a scan.
    PORT_THRESHOLD = 40

    def collect(self, ctx) -> HostReport:
        report = HostReport()
        per_src: dict[str, set] = {}
        events = 0
        for ev in ctx.events:
            if not str(ev.channel).startswith("zeek:conn"):
                continue
            events += 1
            f = ev.fields
            src = f.get("id.orig_h") or f.get("id_orig_h") or f.get("src_ip")
            dst_port = f.get("id.resp_p") or f.get("id_resp_p") or f.get("dst_port")
            if not src or dst_port is None:
                continue
            per_src.setdefault(str(src), set()).add(str(dst_port))
        if not events:
            report.state = "degraded"
            report.degraded_reason = "No zeek:conn records in the current telemetry window."
            return report
        for src, ports in sorted(per_src.items(), key=lambda kv: -len(kv[1]))[:20]:
            if len(ports) >= self.PORT_THRESHOLD:
                report.findings.append(self.finding(
                    rule_id="port-sweep", rule_name="Port sweep from one source",
                    severity="high", title=f"{src} touched {len(ports)} distinct ports",
                    description=("A single source contacted an unusually wide set of ports. "
                                 "Inventory scans from a known scanner are the benign case."),
                    subject=src, technique="T1046", tactic="discovery",
                    evidence={"distinct_ports": len(ports), "sample": sorted(ports)[:25]},
                    source_ref={"origin": "zeek:conn", "key": "id.resp_p"}, confidence=70,
                ))
        report.observations = events
        report.metric("sources", len(per_src))
        report.metric("max_ports", max((len(v) for v in per_src.values()), default=0))
        report.detail = f"{len(per_src)} sources, widest sweep {max((len(v) for v in per_src.values()), default=0)} ports"
        return report
