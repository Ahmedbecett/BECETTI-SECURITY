"""The 150-engine catalogue — one row per contracted engine, with honest status.

Three statuses exist and only three:

``host``      a real engine implementation exists in ``becetti_soc.hostengines``
              (or one of the eight original engines) and it executed / probed on
              this host during the last sweep.  Its findings come from real files,
              real processes or real API calls.
``in-app``    the capability is implemented inside the WinUI application
              (``src/Becetti.Security.Core/Services``); it is listed here because
              the contract covers it, but it is *not* run by the SOC host.
``planned``   not implemented anywhere yet.  Such an engine never produces a
              finding, never guesses a number, and says so in the console.

Two statuses are runtime *outcomes* layered on ``host`` rows and are reported by
the engine itself rather than being stored here: ``not_installed`` (tooling or
platform missing, with an install hint) and ``degraded``.

Item numbers 36-75 of the delivered specification were truncated in the brief
(the text jumped from item 35 to item 73).  Those 40 rows now carry an *authored*
specification in ``becetti_soc.spec``: purpose (EN + AR), real data sources, the
detection rules with severity, acceptance tests and the limits each engine
admits to.  ``reconstructed=True`` is kept on them as the provenance flag — it
means "the body of this row was written here, not quoted from the brief" — and
the text is no longer a placeholder.  ``scripts/gen_spec.py`` checks that every
rule id the spec quotes really exists in the engine that claims it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

STATUS_HOST = "host"
STATUS_APP = "in-app"
STATUS_PLANNED = "planned"


@dataclass(frozen=True)
class CatalogItem:
    number: int
    category: int
    cls: str
    name_en: str
    name_ar: str
    deps: tuple[str, ...]
    status: str
    engine_id: str = ""          # host engine id that backs this row ("" if none)
    service: str = ""            # in-app service that backs this row
    note: str = ""
    reconstructed: bool = False
    severity_focus: str = "medium"

    @property
    def id(self) -> str:
        return f"e{self.number:03d}"

    def to_dict(self) -> dict:
        return {
            "id": self.id, "number": self.number, "category": self.category,
            "cls": self.cls, "name_en": self.name_en, "name_ar": self.name_ar,
            "deps": list(self.deps), "status": self.status, "engine_id": self.engine_id,
            "service": self.service, "note": self.note,
            "reconstructed": self.reconstructed, "severity_focus": self.severity_focus,
        }


CATEGORIES: dict[int, dict[str, str]] = {
    1: {"en": "Malware & Ransomware", "ar": "البرمجيات الخبيثة والفدية", "icon": "shield"},
    2: {"en": "Network & Filtering (WFP)", "ar": "الشبكة والتصفية", "icon": "network"},
    3: {"en": "EDR & Hardening", "ar": "الحماية والتقوية", "icon": "cpu"},
    4: {"en": "Identity & Access", "ar": "الهوية والوصول", "icon": "lock"},
    5: {"en": "Data Protection & Resilience", "ar": "حماية البيانات والاستمرارية", "icon": "database"},
    6: {"en": "Privacy & DLP", "ar": "الخصوصية ومنع التسريب", "icon": "eye"},
    7: {"en": "Cloud SOC & Fleet", "ar": "السحابة والأسطول", "icon": "cloud"},
    8: {"en": "AppSec & DevSecOps", "ar": "تأمين التطبيقات", "icon": "code"},
    9: {"en": "BAS & Red Team", "ar": "محاكاة الهجوم", "icon": "target"},
    10: {"en": "UX, Automation & Ecosystem", "ar": "التجربة والأتمتة والمنظومة", "icon": "spark"},
}


def _items() -> list[CatalogItem]:
    """The catalogue table.  ``W`` = needs Windows, ``D`` = needs a distro tool."""
    rows: list[tuple] = []

    def add(cat: int, cls: str, en: str, ar: str, deps: tuple[str, ...], status: str,
            engine: str = "", service: str = "", note: str = "", sev: str = "medium",
            recon: bool = False) -> None:
        rows.append((cat, cls, en, ar, deps, status, engine, service, note, sev, recon))

    # ---- 1 · Malware & Ransomware -----------------------------------------
    add(1, "CanaryWatcherEngine", "Canary file watcher", "مراقب الملفات الطُعم",
        ("os", "hashlib"), STATUS_HOST, "canary_guard", "", "Honeypot canaries in a real directory, hashed every sweep.", "critical")
    add(1, "PersistenceHunterEngine", "Persistence hunter", "صيّاد الاستمرارية",
        ("cron", "systemd", "authorized_keys"), STATUS_HOST, "persistence_hunter", "", "Enumerates real cron/systemd/ssh persistence.", "critical")
    add(1, "YaraContentEngine", "YARA content scanner", "ماسح YARA",
        ("libyara",), STATUS_HOST, "yara", "", "Compiles and matches real .yar rules.", "high")
    add(1, "RansomwareCanaryEngine", "Ransomware canary", "طُعم الفدية",
        ("Win32 FileSystemWatcher",), STATUS_APP, "", "RansomwareCanaryService", "", "high")
    add(1, "EntropyPackerEngine", "Packed-payload entropy", "كثافة الحزم",
        ("math",), STATUS_HOST, "entropy_scanner", "", "Shannon entropy over real sample files.", "medium")
    add(1, "ScriptAuditorEngine", "Script command auditor", "مدقّق السكربتات",
        ("re", "ast"), STATUS_HOST, "script_auditor", "", "Scans shell/Python for risky execution patterns.", "high")
    add(1, "WebShellHunterEngine", "Web shell hunter", "صيّاد الويب شل",
        ("re", "os.walk"), STATUS_HOST, "webshell_hunter", "", "Scans served directories for shell payload markers.", "critical")
    add(1, "MacroDocScannerEngine", "Office macro scanner", "ماسح ماكرو أوفيس",
        ("zipfile", "hashlib"), STATUS_HOST, "macro_scanner", "",
        "Real OOXML/OLE inspection: vbaProject.bin, auto-exec entry points, risky automation "
        "APIs, encoded payloads, double-extension names. Pure stdlib — runs everywhere.", "high")
    add(1, "RootkitIndicatorEngine", "Rootkit indicators", "مؤشرات الروتكِت",
        ("/proc", "/etc/ld.so.preload"), STATUS_HOST, "rootkit_scan", "", "Compares /proc with ps and checks preload hooks.", "critical")
    add(1, "QuarantineBrokerEngine", "Quarantine broker", "وسيط الحجر",
        ("ACL",), STATUS_APP, "", "QuarantineService", "", "high")
    add(1, "MultiEngineAvEngine", "Multi-engine AV consensus", "توافق محركات الفحص",
        ("MpCmdRun", "clamscan"), STATUS_APP, "scan", "MultiEngineAvService", "", "high")
    add(1, "DefenderEngine", "Microsoft Defender", "مايكروسوفت ديفندر",
        ("MpCmdRun.exe",), STATUS_HOST, "defender", "", "", "high")
    add(1, "ClamAvEngine", "ClamAV", "كلام أف",
        ("clamscan", "freshclam"), STATUS_HOST, "clamav", "", "", "medium")
    add(1, "ExfilWatcherEngine", "Exfiltration watcher", "مراقب التسريب",
        ("zeek conn.log",), STATUS_HOST, "exfil_watch", "", "Outbound byte volume + rare destinations.", "critical")
    add(1, "FileIntegrityEngine", "File integrity monitor", "سلامة الملفات",
        ("hashlib", "state"), STATUS_HOST, "fim", "", "SHA-256 baseline of critical files, drift reported.", "high")

    # ---- 2 · Network & Filtering ------------------------------------------
    add(2, "WfpFilterEngine", "Windows Filtering Platform", "منصة تصفية ويندوز",
        ("netsh wfp",), STATUS_HOST, "wfp_filter", "", "Reads real WFP filters on Windows.", "high")
    add(2, "SocketInventoryEngine", "Listening socket inventory", "جرد المنافذ",
        ("/proc/net", "ss"), STATUS_HOST, "socket_inventory", "", "Real listeners, owners, exposure.", "medium")
    add(2, "ArpGuardEngine", "ARP / neighbour guard", "حارس ARP",
        ("/proc/net/arp",), STATUS_HOST, "arp_guard", "", "Duplicate MAC / gateway drift.", "high")
    add(2, "DnsGuardEngine", "DNS resolver guard", "حارس DNS",
        ("/etc/resolv.conf", "/etc/hosts"), STATUS_HOST, "dns_guard", "", "Resolver hijack and hosts tampering.", "high")
    add(2, "ZeekSensorEngine", "Zeek network sensor", "مستشعر Zeek",
        ("zeek logs",), STATUS_HOST, "zeek", "", "", "high")
    add(2, "BeaconCvEngine", "Beacon coefficient of variation", "معامل انتظام الاتصال",
        ("zeek conn.log",), STATUS_HOST, "zeek", "", "Computed inside the Zeek sensor over real intervals.", "high")
    add(2, "TlsAuditEngine", "TLS & key audit", "تدقيق TLS والمفاتيح",
        ("openssl",), STATUS_HOST, "tls_audit", "", "Host key/cert permissions, expiry, weak algorithms.", "medium")
    add(2, "FirewallAuditEngine", "Host firewall audit", "تدقيق الجدار الناري",
        ("iptables", "nft"), STATUS_HOST, "firewall_audit", "", "Requires nft/iptables on the host.", "high")
    add(2, "PortScanEngine", "Port-scan detection", "كشف مسح المنافذ",
        ("zeek conn.log",), STATUS_HOST, "portscan", "", "Distinct destination ports per source.", "high")
    add(2, "KillSwitchEngine", "Network kill switch", "مفتاح قطع الشبكة",
        ("WFP", "nftables"), STATUS_APP, "", "NetworkKillSwitchService", "", "high")
    add(2, "OutboundRadarEngine", "Outbound radar", "رادار الاتصالات الصادرة",
        ("WinDivert",), STATUS_APP, "", "OutboundRadarService", "", "medium")
    add(2, "PerAppFirewallEngine", "Per-application firewall", "جدار لكل تطبيق",
        ("WFP callout",), STATUS_APP, "", "PerAppFirewallService", "", "high")
    add(2, "LanDiscoveryEngine", "LAN discovery", "استكشاف الشبكة المحلية",
        ("ARP sweep",), STATUS_APP, "", "LanDiscoveryService", "", "low")
    add(2, "DnsMonitorEngine", "DNS monitor", "مراقب DNS",
        ("ETW",), STATUS_APP, "", "NetworkDnsMonitorService", "", "medium")
    add(2, "PacketCaptureEngine", "Packet capture", "التقاط الحزم",
        ("tcpdump", "libpcap"), STATUS_PLANNED, "", "", "No capture daemon bundled; Zeek logs are used instead.", "medium")

    # ---- 3 · EDR & Hardening ----------------------------------------------
    add(3, "KernelHardeningEngine", "Kernel hardening audit", "تقوية النواة",
        ("/proc/sys",), STATUS_HOST, "kernel_hardening", "", "Reads live sysctl values.", "high")
    add(3, "MountAuditEngine", "Mount option audit", "تدقيق خيارات التركيب",
        ("/proc/mounts",), STATUS_HOST, "mount_audit", "", "exec/suid exposure on writable mounts.", "medium")
    add(3, "SuidAuditEngine", "SUID/SGID audit", "تدقيق SUID",
        ("os.walk", "stat"), STATUS_HOST, "suid_audit", "", "Privileged bits on real binaries.", "high")
    add(3, "SshHardeningEngine", "SSH hardening", "تقوية SSH",
        ("/etc/ssh/sshd_config",), STATUS_HOST, "ssh_hardening", "", "Weak directives in the live config.", "high")
    add(3, "PamPolicyEngine", "PAM password policy", "سياسة كلمات المرور",
        ("/etc/pam.d",), STATUS_HOST, "pam_policy", "", "pwquality/cracklib enforcement.", "high")
    add(3, "WindowsHardeningEngine", "Windows hardening", "تقوية ويندوز",
        ("secedit", "registry"), STATUS_APP, "", "WindowsHardeningService", "", "high", True)
    add(3, "DriverIntegrityEngine", "Driver / kernel-module integrity", "سلامة التعريفات",
        ("/proc/sys/kernel/tainted", "/proc/modules", "/sys/module/*/taint", "Sysmon 6/7"),
        STATUS_HOST, "kernel_integrity", "", "Linux taint bits; Windows path uses Sysmon image-load events.", "high", True)
    add(3, "SysmonSensorEngine", "Sysmon behavioural sensor", "مستشعر Sysmon",
        ("Sysmon",), STATUS_HOST, "sysmon", "", "", "critical", True)
    add(3, "EventLogEngine", "Windows Event Log", "سجل أحداث ويندوز",
        ("wevtutil", "python-evtx"), STATUS_HOST, "eventlog", "", "", "high", True)
    add(3, "OsqueryEngine", "OSQuery inventory", "جرد OSQuery",
        ("osqueryi",), STATUS_HOST, "osquery", "", "", "medium", True)
    add(3, "SigmaEngine", "Sigma rule engine", "محرك قواعد Sigma",
        ("PyYAML",), STATUS_HOST, "sigma", "", "", "high", True)
    add(3, "ProcessTreeEngine", "Process tree hunter", "صيّاد شجرة العمليات",
        ("Win32 Toolhelp", "ps"), STATUS_HOST, "resource_abuse", "ProcessTreeHunterService", "", "high", True)
    add(3, "DllInjectionEngine", "DLL / module inspector", "مفتش الحقن",
        ("EnumProcessModules",), STATUS_APP, "", "ProcessDllInspectorService", "", "high", True)
    add(3, "UsbGuardEngine", "USB device guard", "حارس USB",
        ("WM_DEVICECHANGE",), STATUS_APP, "", "UsbAutoScanService", "", "high", True)
    add(3, "AppLockEngine", "Application lock", "قفل التطبيقات",
        ("Win32 hooks",), STATUS_APP, "", "AppLockService", "", "medium", True)

    # ---- 4 · Identity & Access (authored, see becetti_soc/spec) -----------
    add(4, "AccountAuditEngine", "Account & sudo audit", "تدقيق الحسابات",
        ("/etc/passwd", "/etc/sudoers"), STATUS_HOST, "account_audit", "", "", "high", True)
    add(4, "PasswordBreachEngine", "Password breach check", "فحص تسريب الكلمات",
        ("HIBP API",), STATUS_APP, "", "PasswordBreachService", "", "high", True)
    add(4, "CredentialReuseEngine", "Credential reuse", "إعادة استخدام البيانات",
        ("AD", "LSASS"), STATUS_PLANNED, "", "", "Needs directory access; not attempted offline.", "high", True)
    add(4, "KerberosAnomalyEngine", "Kerberos anomalies", "شذوذ Kerberos",
        ("Security 4768/4769",), STATUS_PLANNED, "", "", "No domain controller in scope.", "high", True)
    add(4, "MfaPostureEngine", "MFA posture", "حالة التحقق المتعدد",
        ("IdP API",), STATUS_PLANNED, "", "", "Needs an identity-provider token.", "medium", True)
    add(4, "SessionTokenEngine", "Session token guard", "حارس الجلسات",
        ("ETW",), STATUS_PLANNED, "", "", "Requires kernel ETW provider.", "medium", True)
    add(4, "VaultGuardEngine", "Encrypted vault", "الخزنة المشفّرة",
        ("DPAPI", "AES-GCM"), STATUS_APP, "", "SecureVaultService", "", "high", True)
    add(4, "PrivilegeEscalationEngine", "Privilege escalation paths", "مسارات تصعيد الصلاحيات",
        ("sudo", "SUID"), STATUS_HOST, "suid_audit", "", "Reports from the SUID/sudo audit.", "critical", True)
    add(4, "BruteForceEngine", "Credential brute force", "تخمين كلمات المرور",
        ("Security 4625",), STATUS_HOST, "eventlog", "", "Burst analysis inside the Event Log engine.", "high", True)
    add(4, "RootCertAuditorEngine", "Root certificate auditor", "مدقق الشهادات الجذرية",
        ("openssl",), STATUS_HOST, "tls_audit", "", "", "medium", True)
    add(4, "WifiSecurityEngine", "Wi-Fi security", "أمن الواي فاي",
        ("netsh wlan",), STATUS_APP, "", "WifiSecurityService", "", "medium", True)
    add(4, "WifiArpGuardEngine", "Wi-Fi ARP guard", "حارس ARP اللاسلكي",
        ("/proc/net/arp",), STATUS_HOST, "arp_guard", "WifiArpGuardService", "", "high", True)
    add(4, "BrowserExtensionEngine", "Browser extension auditor", "مدقق إضافات المتصفح",
        ("extension dirs",), STATUS_APP, "", "BrowserExtensionAuditorService", "", "high", True)
    add(4, "BrowserSecurityEngine", "Browser security", "أمن المتصفح",
        ("Chrome/Edge policy",), STATUS_APP, "", "BrowserSecurityService", "", "medium", True)
    add(4, "EmailForensicsEngine", "Email forensics", "تحليل البريد",
        (".eml", "SPF/DKIM"), STATUS_APP, "", "EmailForensicsService", "", "high", True)

    # ---- 5 · Data Protection & Resilience (authored, see becetti_soc/spec) ---
    add(5, "BackupAdvisorEngine", "Backup advisor", "مستشار النسخ الاحتياطي",
        ("VSS",), STATUS_APP, "", "BackupAdvisorService", "", "high", True)
    add(5, "PrivacyCleanerEngine", "Privacy cleaner", "منظّف الخصوصية",
        ("filesystem",), STATUS_APP, "", "PrivacyCleanerService", "", "low", True)
    add(5, "ShimCacheEngine", "ShimCache / AmCache", "كاش التوافق",
        ("registry hive",), STATUS_PLANNED, "", "", "Needs offline hive parsing.", "medium", True)
    add(5, "DataBreachEngine", "Breach exposure", "التعرّض للتسريب",
        ("HIBP API",), STATUS_APP, "", "DataBreachService", "", "high", True)
    add(5, "SecureShredderEngine", "Secure shredder", "الإتلاف الآمن",
        ("filesystem",), STATUS_APP, "", "SecureShredderService", "", "medium", True)
    add(5, "EvidenceVaultEngine", "Evidence vault", "خزنة الأدلة",
        ("hashlib",), STATUS_APP, "report", "IncidentEvidenceService", "Host evidence reports are hashed and exportable.", "medium", True)
    add(5, "LogRetentionEngine", "Log retention health", "صحة الاحتفاظ بالسجلات",
        ("journalctl", "/var/log"), STATUS_HOST, "log_health", "", "Readable, non-truncated logs.", "medium", True)
    add(5, "RansomwareRollbackEngine", "Ransomware rollback", "استرجاع الفدية",
        ("VSS",), STATUS_PLANNED, "", "", "Requires shadow copies; not simulated.", "critical", True)
    add(5, "DiskHealthEngine", "Disk capacity & health", "صحة الأقراص",
        ("statvfs",), STATUS_HOST, "disk_health", "", "Live filesystem usage.", "low", True)
    add(5, "CloudSyncGuardEngine", "Cloud sync guard", "حارس المزامنة السحابية",
        ("cloud APIs",), STATUS_APP, "", "CloudSyncService", "", "medium", True)
    add(5, "UpdateAuditorEngine", "Software update auditor", "مدقق التحديثات",
        ("dpkg", "winget"), STATUS_HOST, "package_inventory", "SoftwareUpdateAuditorService", "", "high", True)
    add(5, "PatchAdvisorEngine", "Patch advisor", "مستشار الترقيع",
        ("CVE feed",), STATUS_HOST, "vuln_match", "VulnerabilityAdvisorService", "", "high", True)
    add(5, "ComplianceCenterEngine", "Compliance center", "مركز الامتثال",
        ("policy set",), STATUS_APP, "", "ComplianceCenterService", "", "medium", True)
    add(5, "SecurityScoreEngine", "Security score", "درجة الأمان",
        ("engine results",), STATUS_HOST, "score_engine", "SecurityScoreEvaluator", "Host posture score is computed from live engines.", "medium", True)
    add(5, "ReportEngine", "Evidence reporting", "تقارير الأدلة",
        ("http.server",), STATUS_HOST, "report_engine", "", "Real CSV/HTML/JSON reports over live findings.", "low", True)

    # ---- 6 · Privacy & DLP ------------------------------------------------
    add(6, "PiiScannerEngine", "PII / DLP scanner", "ماسح البيانات الشخصية",
        ("re", "luhn"), STATUS_HOST, "pii_scan", "", "Luhn-validated cards, emails, IBANs in real files.", "high")
    add(6, "ClipboardGuardEngine", "Clipboard guard", "حارس الحافظة",
        ("Win32 clipboard",), STATUS_APP, "", "ClipboardGuardService", "", "medium")
    add(6, "CameraMicAuditorEngine", "Camera & microphone auditor", "مدقق الكاميرا والميكروفون",
        ("Capability registry",), STATUS_APP, "", "CameraMicAuditorService", "", "high")
    add(6, "ScreenPrivacyEngine", "Screen privacy", "خصوصية الشاشة",
        ("Win32",), STATUS_PLANNED, "", "", "Requires a display; headless host.", "low")
    add(6, "DlpEgressEngine", "DLP egress control", "منع تسريب البيانات",
        ("WFP", "content rules"), STATUS_PLANNED, "", "", "Needs inline content inspection.", "high")
    add(6, "DataClassificationEngine", "Data classification", "تصنيف البيانات",
        ("ML model",), STATUS_PLANNED, "", "", "No classifier bundled.", "medium")
    add(6, "ConsentRegistryEngine", "Consent registry", "سجل الموافقات",
        ("store",), STATUS_PLANNED, "", "", "Product decision pending.", "low")
    add(6, "LocalizationPrivacyEngine", "Localization & privacy copy", "التعريب والخصوصية",
        ("i18n bundles",), STATUS_APP, "", "LocalizationService", "", "low")
    add(6, "HostsDnsGuardEngine", "Hosts/DNS blocklist guard", "حارس ملف Hosts",
        ("/etc/hosts",), STATUS_HOST, "dns_guard", "HostsDnsGuardService", "", "medium")
    add(6, "TelemetryOptOutEngine", "Telemetry opt-out", "إيقاف القياس",
        ("config",), STATUS_PLANNED, "", "", "No outbound telemetry exists to opt out of.", "low")
    add(6, "CookieJarAuditorEngine", "Cookie auditor", "مدقق الكوكيز",
        ("browser profile",), STATUS_PLANNED, "", "", "Browser profile parsing not implemented.", "low")
    add(6, "BrowserHistoryGuardEngine", "Browser history guard", "حارس سجل التصفح",
        ("browser profile",), STATUS_PLANNED, "", "", "Browser profile parsing not implemented.", "low")
    add(6, "PrintGuardEngine", "Print guard", "حارس الطباعة",
        ("spooler",), STATUS_PLANNED, "", "", "Needs print spooler APIs.", "low")
    add(6, "WatermarkEngine", "Document watermarking", "العلامة المائية",
        ("pdf libs",), STATUS_PLANNED, "", "", "No PDF writer bundled.", "low")
    add(6, "GhostModeEngine", "Privacy ghost mode", "وضع الخفاء",
        ("Win32",), STATUS_PLANNED, "", "", "Not designed yet.", "low")

    # ---- 7 · Cloud SOC & Fleet -------------------------------------------
    add(7, "CloudPostureEngine", "Cloud posture (CSPM)", "وضع السحابة",
        ("cloud credentials",), STATUS_PLANNED, "", "", "No cloud token is available to the host; refuses to guess.", "high")
    add(7, "IaCScannerEngine", "Infrastructure-as-code scan", "فحص الكود التحتي",
        ("terraform", "k8s yaml"), STATUS_HOST, "iac_scan", "", "Parses real Terraform/K8s manifests in the repo.", "high")
    add(7, "ContainerImageEngine", "Container image policy", "سياسة الحاويات",
        ("Dockerfile",), STATUS_HOST, "container_policy", "", "Dockerfile/Compose hardening checks.", "high")
    add(7, "KubernetesPolicyEngine", "Kubernetes policy", "سياسة Kubernetes",
        ("k8s yaml",), STATUS_HOST, "k8s_policy", "", "Privilege/hostPath/limits checks.", "high")
    add(7, "SecretLeakEngine", "Secret leak scanner", "ماسح الأسرار",
        ("re", "entropy"), STATUS_HOST, "secret_scan", "", "Provider key patterns + entropy gate.", "critical")
    add(7, "SbomEngine", "SBOM inventory", "جرد المكوّنات",
        ("dpkg", "package manifests"), STATUS_HOST, "package_inventory", "", "Real package inventory, exportable.", "medium")
    add(7, "FleetHealthEngine", "Fleet health", "صحة الأسطول",
        ("fleet API",), STATUS_APP, "", "FleetDashboardService", "", "medium")
    add(7, "CloudSyncEngine", "Cloud sync", "المزامنة السحابية",
        ("cloud APIs",), STATUS_APP, "", "CloudService", "", "medium")
    add(7, "ServerlessAuditEngine", "Serverless audit", "تدقيق Serverless",
        ("IAM API",), STATUS_PLANNED, "", "", "Needs provider credentials.", "medium")
    add(7, "CiTrustEngine", "CI trust boundaries", "حدود ثقة CI",
        (".github/workflows",), STATUS_HOST, "ci_policy", "", "pull_request_target, unpinned actions, secret echo.", "high")
    add(7, "SupplyChainEngine", "Supply-chain dependencies", "سلسلة التوريد",
        ("package.json", "requirements.txt"), STATUS_HOST, "dependency_audit", "", "Manifest inventory + CVE feed join.", "high")
    add(7, "SupabasePolicyEngine", "Supabase policy", "سياسة Supabase",
        ("Supabase token",), STATUS_PLANNED, "", "", "No project token is configured for the host.", "high")
    add(7, "VercelPostureEngine", "Vercel posture", "وضع Vercel",
        ("Vercel token",), STATUS_PLANNED, "", "", "No account token is configured for the host.", "medium")
    add(7, "MultiTenantIsolationEngine", "Tenant isolation", "عزل المستأجرين",
        ("RLS policies",), STATUS_PLANNED, "", "", "Depends on database policies not in this repo.", "high")
    add(7, "CloudLogIngestEngine", "Cloud log ingest", "استقبال سجلات السحابة",
        ("ingest API",), STATUS_PLANNED, "", "", "No collector credentials.", "medium")

    # ---- 8 · AppSec & DevSecOps ------------------------------------------
    add(8, "DependencyAuditEngine", "Dependency audit", "تدقيق التبعيات",
        ("manifests", "CVE feed"), STATUS_HOST, "dependency_audit", "", "", "high")
    add(8, "SastEngine", "Static analysis (SAST)", "التحليل الساكن",
        ("re",), STATUS_HOST, "sast", "", "Pattern rules over real source files.", "high")
    add(8, "SecretScanEngine", "Repository secret scan", "فحص أسرار المستودع",
        ("re",), STATUS_HOST, "secret_scan", "", "", "critical")
    add(8, "ContainerPolicyDevEngine", "Container policy (dev)", "سياسة الحاويات للتطوير",
        ("Dockerfile",), STATUS_HOST, "container_policy", "", "", "medium")
    add(8, "LicenseComplianceEngine", "License compliance", "امتثال التراخيص",
        ("package metadata",), STATUS_PLANNED, "", "", "No license database bundled.", "low")
    add(8, "ApiContractEngine", "API contract check", "فحص عقود API",
        ("OpenAPI",), STATUS_PLANNED, "", "", "No OpenAPI document in the repo.", "medium")
    add(8, "AuthzMatrixEngine", "Authorization matrix", "مصفوفة التفويض",
        ("route map",), STATUS_PLANNED, "", "", "Needs route inventory extraction.", "high")
    add(8, "InputValidationEngine", "Input validation audit", "تدقيق المدخلات",
        ("re",), STATUS_HOST, "sast", "", "Covered by the SAST ruleset.", "high")
    add(8, "CryptoMisuseEngine", "Crypto misuse", "سوء استخدام التشفير",
        ("re",), STATUS_HOST, "sast", "", "Weak hash/cipher patterns in source.", "high")
    add(8, "DbQuerySafetyEngine", "Query safety", "أمان الاستعلامات",
        ("re",), STATUS_HOST, "sast", "", "String-built SQL/command patterns.", "high")
    add(8, "FuzzHarnessEngine", "Fuzz harness", "منصة التهييج",
        ("afl",), STATUS_PLANNED, "", "", "No fuzzing toolchain bundled.", "medium")
    add(8, "ApiFuzzerEngine", "API fuzzer", "مُهيّج API",
        ("http client",), STATUS_PLANNED, "", "", "Would need a target service.", "medium")
    add(8, "BugBountyTriageEngine", "Bug bounty triage", "فرز البلاغات",
        ("issue API",), STATUS_PLANNED, "", "", "No tracker token.", "low")
    add(8, "SbomDiffEngine", "SBOM drift", "انحراف المكوّنات",
        ("state",), STATUS_HOST, "package_inventory", "", "Inventory diff between sweeps.", "medium")
    add(8, "ReleaseGateEngine", "Release gate", "بوابة الإصدار",
        ("CI",), STATUS_HOST, "ci_policy", "", "Fails a build when CI trust checks fail.", "high")

    # ---- 9 · BAS & Red Team ----------------------------------------------
    add(9, "BasHarnessEngine", "Detector validation harness", "منصة التحقق من الكشف",
        ("samples", "yara", "sigma"), STATUS_HOST, "bas_harmless", "", "Replays known-bad samples through the detectors and proves they fire.", "high")
    add(9, "AtomicRedTeamEngine", "Atomic Red Team runner", "منفّذ Atomic Red Team",
        ("powershell", "atomics"), STATUS_PLANNED, "", "", "Executing attack atomics on a production host is out of scope.", "high")
    add(9, "CalderaAgentEngine", "Caldera adversary emulation", "محاكاة Caldera",
        ("caldera",), STATUS_PLANNED, "", "", "No C2 server configured.", "high")
    add(9, "PurpleTeamEngine", "Purple team loop", "الحلقة البنفسجية",
        ("BAS", "Sigma"), STATUS_PLANNED, "", "", "Depends on an emulation engine.", "medium")
    add(9, "LolbinSimEngine", "LOLBin simulation", "محاكاة أدوات النظام",
        ("powershell",), STATUS_PLANNED, "", "", "Needs Windows execution rights.", "medium")
    add(9, "PhishSimEngine", "Phishing simulation", "محاكاة التصيّد",
        ("SMTP",), STATUS_PLANNED, "", "", "Requires a mail relay and consent.", "medium")
    add(9, "CredDumpSimEngine", "Credential dump simulation", "محاكاة سحب البيانات",
        ("LSASS",), STATUS_PLANNED, "", "", "Illegal to run without written authorization.", "critical")
    add(9, "RansomSimEngine", "Ransomware simulation", "محاكاة الفدية",
        ("canary",), STATUS_PLANNED, "", "", "Encryption behaviour is never simulated on live data.", "critical")
    add(9, "ExfilSimEngine", "Exfiltration simulation", "محاكاة التسريب",
        ("egress",), STATUS_PLANNED, "", "", "Would leave the host; blocked by design.", "high")
    add(9, "C2SimEngine", "C2 channel simulation", "محاكاة قناة القيادة",
        ("beacon",), STATUS_PLANNED, "", "", "No authorised C2 endpoint.", "high")
    add(9, "PersistenceSimEngine", "Persistence simulation", "محاكاة الاستمرارية",
        ("canary",), STATUS_PLANNED, "", "", "Would modify the host; blocked by design.", "high")
    add(9, "ArtifactScoringEngine", "Simulation scoring", "تقييم المحاكاة",
        ("detections",), STATUS_PLANNED, "", "", "Depends on an emulation engine.", "medium")
    add(9, "TabletopEngine", "Tabletop exercise", "تمرين طاولة",
        ("scenario set",), STATUS_PLANNED, "", "", "Content not authored yet.", "low")
    add(9, "RedTeamLedgerEngine", "Red team ledger", "سجل الفريق الأحمر",
        ("store",), STATUS_PLANNED, "", "", "Needs an authorised engagement record.", "low")
    add(9, "DetectionGapEngine", "Detection gap analysis", "تحليل فجوات الكشف",
        ("ATT&CK", "findings"), STATUS_HOST, "detection_gap", "", "ATT&CK coverage is computed from real findings.", "medium")

    # ---- 10 · UX, Automation & Ecosystem ---------------------------------
    add(10, "LiveConsoleEngine", "Live console", "الواجهة الحية",
        ("SSE",), STATUS_HOST, "live_console", "", "Server-Sent Events over real sweep data.", "low")
    add(10, "ThemingEngine", "Dark / light theming", "المظهر الداكن والفاتح",
        ("CSS variables",), STATUS_HOST, "theming", "", "Both palettes implemented and verified.", "info")
    add(10, "BilingualEngine", "Bilingual EN/AR UI", "واجهة عربية وإنجليزية",
        ("i18n",), STATUS_HOST, "bilingual", "", "Full RTL switch.", "info")
    add(10, "CommandPaletteEngine", "Command palette", "لوحة الأوامر",
        ("keyboard",), STATUS_HOST, "command_palette", "", "Ctrl+K jump-to.", "info")
    add(10, "SoarPlaybookEngine", "SOAR playbooks", "كتيّبات الاستجابة",
        ("store",), STATUS_APP, "", "SoarPlaybookService", "", "medium")
    add(10, "WebhookNotifierEngine", "Webhook notifier", "إشعارات الويب هوك",
        ("http",), STATUS_PLANNED, "", "", "No endpoint configured; egress is blocked.", "medium")
    add(10, "SyslogForwarderEngine", "Syslog forwarder", "موجّه Syslog",
        ("udp",), STATUS_PLANNED, "", "", "No collector configured.", "medium")
    add(10, "TicketSyncEngine", "Ticket sync", "مزامنة التذاكر",
        ("Jira API",), STATUS_PLANNED, "", "", "No tracker token.", "low")
    add(10, "CaseManagementEngine", "Case management", "إدارة الحالات",
        ("store",), STATUS_HOST, "case_management", "", "Acknowledge/close lifecycle is persisted by the API gateway.", "medium")
    add(10, "KnowledgeBaseEngine", "Knowledge base", "قاعدة المعرفة",
        ("docs",), STATUS_APP, "", "KnowledgeBaseService", "", "low")
    add(10, "AiAnalystEngine", "AI analyst", "المحلل الذكي",
        ("LLM API",), STATUS_APP, "", "BecettiAiService", "", "medium")
    add(10, "UpdateEngine", "Self-update", "التحديث الذاتي",
        ("signed manifest",), STATUS_APP, "", "AppUpdaterService", "", "medium")
    add(10, "SchedulerEngine", "Scan scheduler", "المجدول",
        ("threading",), STATUS_HOST, "scheduler", "ScanSchedulerService", "", "low")
    add(10, "ApiGatewayEngine", "API gateway", "بوابة API",
        ("http.server",), STATUS_HOST, "api_gateway", "", "Dependency-free HTTP + SSE gateway.", "low")
    add(10, "EcosystemPluginEngine", "Plugin SDK", "حزمة الإضافات",
        ("plugin API",), STATUS_PLANNED, "", "", "Plugin ABI not designed yet.", "low")

    items: list[CatalogItem] = []
    for i, (cat, cls, en, ar, deps, status, engine, service, note, sev, recon) in enumerate(rows, start=1):
        items.append(CatalogItem(
            number=i, category=cat, cls=cls, name_en=en, name_ar=ar, deps=deps,
            status=status, engine_id=engine, service=service, note=note,
            reconstructed=recon, severity_focus=sev,
        ))
    assert len(items) == 150, f"catalogue must have 150 items, has {len(items)}"
    return items


ITEMS: list[CatalogItem] = _items()
BY_ID: dict[str, CatalogItem] = {i.id: i for i in ITEMS}
BY_ENGINE: dict[str, list[CatalogItem]] = {}
for _i in ITEMS:
    if _i.engine_id:
        BY_ENGINE.setdefault(_i.engine_id, []).append(_i)


def get(item_id: str) -> CatalogItem | None:
    return BY_ID.get(item_id)


def iter_items() -> Iterable[CatalogItem]:
    return iter(ITEMS)


def summary() -> dict:
    from collections import Counter
    counts = Counter(i.status for i in ITEMS)
    by_cat = {}
    for num, meta in CATEGORIES.items():
        rows = [i for i in ITEMS if i.category == num]
        by_cat[str(num)] = {
            "number": num, "en": meta["en"], "ar": meta["ar"], "icon": meta["icon"],
            "total": len(rows),
            "host": sum(1 for i in rows if i.status == STATUS_HOST),
            "in_app": sum(1 for i in rows if i.status == STATUS_APP),
            "planned": sum(1 for i in rows if i.status == STATUS_PLANNED),
            "reconstructed": sum(1 for i in rows if i.reconstructed),
        }
    return {
        "total": len(ITEMS),
        "host": counts.get(STATUS_HOST, 0),
        "in_app": counts.get(STATUS_APP, 0),
        "planned": counts.get(STATUS_PLANNED, 0),
        "reconstructed": sum(1 for i in ITEMS if i.reconstructed),
        "by_category": by_cat,
        "engines_backing": sorted(BY_ENGINE),
    }
