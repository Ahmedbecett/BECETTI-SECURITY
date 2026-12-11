"""Authored specification text for items 36-55 (the range the brief omitted).

Each entry is a *contract*, not prose: what the engine reads, which signals it
emits, what must be true for it to be accepted, and what it deliberately refuses
to do.  ``scripts/gen_spec.py`` renders these into ``ENGINE-SPEC.md`` and asserts
that every ``detections`` rule id quoted for a running engine really exists in
that engine's source, and that every non-running engine is declared as such.
"""

from __future__ import annotations

SPEC: dict[int, dict] = {}

# ---------------------------------------------------------------------------
# Category 3 — EDR & Hardening (items 36-45)
# ---------------------------------------------------------------------------
SPEC[36] = dict(
    cls="WindowsHardeningEngine",
    category=3,
    platform="windows",
    purpose=(
        "Applies and verifies the CIS/Microsoft baseline for the local Windows machine: "
        "SMB signing, LLMNR/NBT-NS, WDigest credential caching, PowerShell script-block "
        "logging and the ASR rule set."
    ),
    purpose_ar=(
        "يطبّق ويتحقق من خط أساس CIS لماكينة ويندوز المحلية: توقيع SMB، تعطيل LLMNR/NBT-NS، "
        "منع تخزين WDigest، تشغيل تسجيل PowerShell، وقواعد ASR."
    ),
    inputs=[
        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\RequireSecuritySignature",
        "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules",
        "secedit /export (local security policy)",
        "Get-MpPreference -AttackSurfaceReductionRules_Ids",
    ],
    detections=[
        ("hardening-smb-signing", "high", "RequireSecuritySignature != 1 or EnableSecuritySignature != 1"),
        ("hardening-llmnr", "medium", "EnableMulticast (LLMNR) != 0"),
        ("hardening-wdigest", "critical", "UseLogonCredential == 1 in WDigest"),
        ("hardening-asr-missing", "medium", "an ASR rule from the baseline set is absent"),
    ],
    acceptance=[
        "each signal is read from the live registry/policy store, never from a template",
        "a key that does not exist is reported as 'not configured', not as compliant",
        "remediation requires an explicit operator action; the SOC host never writes to the registry",
    ],
    limits="Read-only from the SOC host. Applying values is an in-app action with elevation.",
)

SPEC[37] = dict(
    cls="DriverIntegrityEngine",
    category=3,
    platform="linux + windows",
    purpose=(
        "Proves whether the kernel and the code it is running can be trusted: taint flags, "
        "loaded module inventory, per-module signature/taint state and module-loading policy; "
        "on Windows, unsigned image loads from the Sysmon channel."
    ),
    purpose_ar=(
        "يثبت مدى الثقة بالنواة والشيفرة التي تشغّلها: أعلام التلويث، جرد الوحدات المحمّلة، "
        "حالة التوقيع لكل وحدة، وسياسة تحميل الوحدات؛ وعلى ويندوز يكشف تحميل صور غير موقّعة."
    ),
    inputs=[
        "/proc/sys/kernel/tainted  (bitmask, kernel-documented)",
        "/proc/modules + /sys/module/<name>/{taint,holders,notes}",
        "/proc/sys/kernel/modules_disabled",
        "Windows: Microsoft-Windows-Sysmon/Operational EID 6/7 (Signed=false)",
    ],
    detections=[
        ("tainted-forced-module", "critical", "taint bit 1 set: a module was force-loaded"),
        ("tainted-proprietary-module", "high", "taint bit 0 set: proprietary code in kernel"),
        ("module-taint", "high", "a module's own taint field is non-empty (E/P/F)"),
        ("unsigned-image", "high", "Sysmon image load with Signed=false"),
    ],
    acceptance=[
        "a taint mask of 0 produces zero findings on Linux",
        "each finding names the exact bit and its documented meaning",
        "when /proc/modules is not exposed the engine degrades with that reason instead of claiming clean",
        "on Windows without Sysmon image-load telemetry the engine degrades rather than assume",
    ],
    limits="Signature verification itself is delegated to the kernel/WinVerifyTrust; this engine reads the verdict, it does not re-implement crypto.",
)

SPEC[38] = dict(
    cls="SysmonSensorEngine",
    category=3,
    platform="windows + captured telemetry",
    purpose=(
        "Behavioural endpoint sensor: parses Microsoft-Windows-Sysmon/Operational records "
        "(EID 1/3/7/8/10/11/12-14/22/25) and applies ten process, injection, persistence and "
        "network analytics."
    ),
    purpose_ar=(
        "مستشعر سلوكي للمضيف: يحلّل سجلات Sysmon ويطبّق عشرة تحليلات للعمليات والحقن "
        "والاستمرارية والشبكة."
    ),
    inputs=["Sysmon EID 1 ProcessCreate", "EID 3 NetworkConnect", "EID 7/8 ImageLoad/CreateRemoteThread",
            "EID 10 ProcessAccess", "EID 11 FileCreate", "EID 12-14 RegistryEvent", "EID 22 DNSQuery"],
    detections=[
        ("sysmon:lsass-access", "critical", "GrantedAccess includes 0x1010/0x1410 targeting lsass.exe"),
        ("sysmon:remote-thread", "high", "CreateRemoteThread into a system process"),
        ("sysmon:encoded-powershell", "high", "-enc / FromBase64String in a PowerShell command line"),
        ("sysmon:office-spawn", "high", "WINWORD/EXCEL/OUTLOOK spawning a script host"),
        ("sysmon:lolbin-remote", "medium", "certutil/bitsadmin/mshta retrieving a remote payload"),
        ("sysmon:registry-persistence", "high", "Run key / IFEO / services value written"),
        ("sysmon:dns-suspicious-tld", "medium", "query to a TLD over-represented in malware"),
    ],
    acceptance=[
        "evidence carries the originating record and its line offset",
        "a benign notepad.exe process-create produces zero findings (negative test)",
        "records_in counts only records that were actually parsed",
    ],
    limits="Requires Sysmon installed, or a captured JSONL corpus as used by the bundled fixtures.",
)

SPEC[39] = dict(
    cls="EventLogEngine",
    category=3,
    platform="windows + .evtx images",
    purpose=(
        "Windows audit analysis with real statistics rather than keyword search: log clearing, "
        "failed-logon bursts per (account, source IP), explicit-credential use, privileged "
        "logon, account and group creation, and service installation."
    ),
    purpose_ar=(
        "تحليل سجلات التدقيق بإحصاء حقيقي: مسح السجل، رشقات فشل الدخول لكل حساب/مصدر، "
        "استخدام بيانات اعتماد صريحة، إنشاء الحسابات والمجموعات، وتثبيت الخدمات."
    ),
    inputs=["wevtutil qe Security/System/Application /f:xml (live)",
            "binary .evtx parsing through python-evtx (offline images)"],
    detections=[
        ("eventlog:log-cleared:", "critical", "EID 1102 or 104"),
        ("eventlog:bruteforce-4625", "high", ">= 8 failed logons (4625) for one account in 10 minutes"),
        ("eventlog:mass-account-creation", "high", ">= 3 account creations (4720) in 30 minutes"),
        ("eventlog:service-install:", "high", "EID 7045/4697 with a binary outside System32"),
        ("eventlog:explicit-credentials", "medium", "EID 4648 to a remote host"),
    ],
    acceptance=[
        "the brute-force threshold and window are module constants, quoted in the finding",
        "an .evtx image that cannot be parsed is an error with the parser message, not a silent skip",
        "findings carry channel + record id so they can be reopened in Event Viewer",
    ],
    limits="Live mode is Windows-only; offline .evtx works everywhere python-evtx is installed.",
)

SPEC[40] = dict(
    cls="OsqueryEngine",
    category=3,
    platform="cross-platform",
    purpose=(
        "Endpoint state inventory: evaluates the bundled osquery pack (processes, listening "
        "ports, services, users, patches) and raises findings for user-writable service "
        "binaries, unexpected listeners, credential-dumping command lines and missing patches."
    ),
    purpose_ar=(
        "جرد حالة الجهاز: ينفّذ حزمة osquery المضمّنة ويصدر اكتشافات للخدمات القابلة للكتابة من "
        "قِبل المستخدم، والمنافذ غير المتوقعة، وأوامر سحب بيانات الاعتماد، والترقيعات الناقصة."
    ),
    inputs=["osqueryi --json \"<pack SQL>\" (live)", "captured table rows under samples/telemetry/osquery"],
    detections=[
        ("osquery:userwritable-service", "high", "service binary path under a user-writable directory"),
        ("osquery:suspicious_process", "critical", "command line matches a credential-dump pattern"),
        ("osquery:unexpected-listener", "medium", "listening port outside the baseline set"),
        ("osquery:admin-group", "high", "non-standard account in the administrators group"),
        ("osquery:patch-inventory", "medium", "a security patch missing from the inventory"),
    ],
    acceptance=[
        "with no osqueryi binary the engine runs the captured rows and says so (degraded)",
        "with no rows at all it produces zero findings and reports not_installed",
        "every finding quotes the table row that produced it",
    ],
    limits="Live querying needs the osquery agent; otherwise the analysis is replay-only.",
)

SPEC[41] = dict(
    cls="SigmaEngine",
    category=3,
    platform="cross-platform",
    purpose=(
        "Executes the SigmaHQ rule corpus against normalised telemetry through a real Sigma "
        "compiler (field modifiers, condition trees, logsource gating), so community detection "
        "content runs unmodified."
    ),
    purpose_ar=(
        "ينفّذ قواعد SigmaHQ على البيانات الموحّدة عبر مترجم Sigma حقيقي، فتعمل قواعد المجتمع "
        "دون تعديل."
    ),
    inputs=["rules/sigma/**/*.yml (1,458 SigmaHQ rules, DRL 1.1)", "normalised Event.flat() view"],
    detections=[("sigma:<rule-uuid>", "from-rule", "compiled condition matches")],
    acceptance=[
        "selection modifiers (contains, startswith, re, all, |base64) are compiled, not translated by hand",
        "rules whose logsource is absent never match and are counted as skipped",
        "a rule that fails to compile is reported with its path and error, never silently dropped",
    ],
    limits="Only log sources present in the telemetry can fire; coverage is reported per logsource.",
)

SPEC[42] = dict(
    cls="ProcessTreeEngine",
    category=3,
    platform="linux + windows",
    purpose=(
        "Builds the live process tree from /proc (ppid, comm, cmdline, cwd) and flags "
        "web-server-to-shell edges, execution from /tmp or /dev/shm, cryptominer signatures "
        "and fork storms."
    ),
    purpose_ar=(
        "يبني شجرة العمليات الحية من /proc ويرصد انتقال خادم ويب إلى صدفة، والتنفيذ من "
        "/tmp، وتوقيعات تعدين العملات، وعواصف التفريع."
    ),
    inputs=["/proc/<pid>/{stat,cmdline,cwd}", "ps -eo pid,comm (cross-check)"],
    detections=[
        ("web-to-shell", "critical", "apache2/nginx/php-fpm/java spawned sh/bash"),
        ("tmp-process", "high", "cwd is /tmp, /dev/shm or /var/tmp"),
        ("crypto-miner", "critical", "xmrig/kdevtmpfsi/kinsing/stratum+tcp signature"),
        ("fork-storm", "medium", ">= 60 live children under one parent"),
    ],
    acceptance=[
        "zero findings on a host with no web tier and no transient-path execution",
        "a process that exits during collection is not reported as malicious",
        "read failures on /proc/<pid> are skipped per process, never abort the sweep",
    ],
    limits="Read-only. It never sends signals to the processes it inspects.",
)

SPEC[43] = dict(
    cls="DllInjectionEngine",
    category=3,
    platform="windows",
    purpose=(
        "Detects classic DLL injection by comparing each process's real module list against the "
        "image on disk, and by reporting private executable memory in processes that should not "
        "have any."
    ),
    purpose_ar=(
        "يكشف حقن مكتبات DLL بمقارنة قائمة الوحدات الحقيقية لكل عملية مع الصورة على القرص، "
        "وبتحديد الذاكرة الخاصة القابلة للتنفيذ في عمليات لا يفترض فيها ذلك."
    ),
    inputs=["EnumProcessModulesEx(LIST_MODULES_ALL)", "GetModuleFileNameExW",
            "VirtualQueryEx / MEM_PRIVATE + PAGE_EXECUTE_*", "CodeIntegrity blocklist"],
    detections=[
        ("injection-unknown-module", "high", "module path missing on disk or outside trusted roots"),
        ("injection-private-rx", "high", "PAGE_EXECUTE_READWRITE private allocation > 64 KB"),
        ("injection-mismatch", "critical", "on-disk hash of a loaded module differs from memory"),
    ],
    acceptance=[
        "needs PROCESS_VM_READ; without it the engine reports the missing privilege, not a clean host",
        "system-critical processes are skipped by name and the skip list is logged",
        "no byte of another process's memory is ever written or read beyond the headers",
    ],
    limits="Userland only; kernel-mode injection needs item 37.",
)

SPEC[44] = dict(
    cls="UsbGuardEngine",
    category=3,
    platform="windows",
    purpose=(
        "Controls and audits removable media: identifies the device class on attach, scans the "
        "mounted volume with the content engines before permitting use, and records every "
        "attach with the device serial."
    ),
    purpose_ar=(
        "يراقب ويضبط الوسائط القابلة للإزالة: يحدد صنف الجهاز عند التوصيل، ويفحص الوحدة "
        "بمحركات المحتوى قبل السماح، ويسجّل كل توصيل مع الرقم التسلسلي."
    ),
    inputs=["WM_DEVICECHANGE / DBT_DEVICEARRIVAL", "SetupAPI device instance id + serial",
            "GetLogicalDrives + GetDriveType(DRIVE_REMOVABLE)"],
    detections=[
        ("usb-new-device", "medium", "device class not seen before on this host"),
        ("usb-blocked-device", "high", "device matches the blocked class/HID policy"),
        ("usb-scan-hit", "critical", "content engine returned malicious on the volume"),
    ],
    acceptance=[
        "the serial number, not the drive letter, is the identity used for allow-listing",
        "a scan that could not run is reported as unknown, never as clean",
        "policy changes are audit-logged with the operator identity",
    ],
    limits="Blocking a class requires a driver-level filter (WFP/UDMF); this engine audits and scans.",
)

SPEC[45] = dict(
    cls="AppLockEngine",
    category=3,
    platform="windows",
    purpose=(
        "Binds an application to a verified identity: the executing image must match an "
        "allow-listed path+hash pair, otherwise the launch is blocked before the process starts, "
        "not killed after it has run."
    ),
    purpose_ar=(
        "يربط التطبيق بهوية موثّقة: يجب أن تطابق الصورة المنفذة مسارًا وبصمة مسموح بهما، وإلا "
        "يُمنع التشغيل قبل بدء العملية لا بعده."
    ),
    inputs=["WinEventHook EVENT_OBJECT_SHOW", "CreateProcess hook / minifilter",
            "Authenticode publisher + file SHA-256"],
    detections=[
        ("applock-unsigned", "medium", "image has no valid Authenticode signature"),
        ("applock-hash-drift", "high", "hash differs from the recorded allow-list entry"),
        ("applock-blocked", "high", "launch denied by policy"),
    ],
    acceptance=[
        "a re-signed legitimate update triggers hash drift with a clear 'accept new version' action",
        "the allow-list stores publisher + hash, never just the file name",
        "every block is recorded with the user, the path and the policy id",
    ],
    limits="Tamper protection is the job of the service, not this check; bypass attempts are logged.",
)

# ---------------------------------------------------------------------------
# Category 4 — Identity & Access (items 46-55)
# ---------------------------------------------------------------------------
SPEC[46] = dict(
    cls="AccountAuditEngine",
    category=4,
    platform="linux",
    purpose=(
        "Authoritative account inventory from /etc/passwd and /etc/shadow: duplicate uid 0, "
        "accounts without a password hash, legacy hash formats, and service accounts that were "
        "given an interactive shell."
    ),
    purpose_ar=(
        "جرد الحسابات من /etc/passwd و /etc/shadow: تكرار uid 0، حسابات بلا كلمة مرور، صيغ "
        "تجزئة قديمة، وحسابات خدمة لها صدفة تفاعلية."
    ),
    inputs=["/etc/passwd", "/etc/shadow (may be unreadable → declared)", "/etc/group"],
    detections=[
        ("uid0", "critical", "an account other than root has uid 0"),
        ("empty-password", "critical", "the hash field is empty"),
        ("weak-hash", "high", "hash starts with $1$ or is 13-char DES"),
        ("system-account-shell", "medium", "uid < 1000 with /bin/bash, /bin/sh, /bin/zsh"),
    ],
    acceptance=[
        "an unreadable shadow file is stated in the detail, never treated as 'all passwords fine'",
        "no hash is ever copied into a finding; only its prefix and length",
        "account count equals the number of parsed lines (observations)",
    ],
    limits="Linux only; Windows local accounts are covered by the identity engines (items 48-51).",
)

SPEC[47] = dict(
    cls="PasswordBreachEngine",
    category=4,
    platform="windows",
    purpose=(
        "Checks whether an account's password appears in a known breach corpus using k-anonymity: "
        "only the first five hex characters of the SHA-1 leave the machine, so the password itself "
        "is never transmitted."
    ),
    purpose_ar=(
        "يتحقق من ظهور كلمة مرور الحساب في تسريبات معروفة بأسلوب k-anonymity: لا يُرسل سوى أول "
        "خمسة أحرف من SHA-1، فلا تغادر كلمة المرور الجهاز."
    ),
    inputs=["Have I Been Pwned range API (SHA-1 prefix, 5 chars)", "local DPAPI-protected store"],
    detections=[
        ("breach-password", "critical", "the full hash suffix is present in the range response"),
        ("breach-reuse", "high", "the same password is used by more than one account"),
    ],
    acceptance=[
        "the raw password never leaves the process; the request carries only the prefix",
        "a network failure is reported as 'not checked', never as 'not breached'",
        "the count from the corpus is shown so the user can judge severity",
    ],
    limits="Requires network access and explicit user consent; results are advisory.",
)

SPEC[48] = dict(
    cls="CredentialReuseEngine",
    category=4,
    platform="windows (Active Directory)",
    purpose=(
        "Detects credentials valid on more than one endpoint: local administrator password reuse "
        "across the fleet, and service accounts sharing a password with an interactive account."
    ),
    purpose_ar=(
        "يكشف بيانات الاعتماد الصالحة على أكثر من جهاز: تكرار كلمة مرور المدير المحلي عبر "
        "الأجهزة، وحسابات خدمة تشترك في كلمة المرور مع حساب تفاعلي."
    ),
    inputs=["NetLocalGroupAdministrators over the managed fleet", "LSA secret policy blob hash",
            "optional: password filter hook (notification package)"],
    detections=[
        ("reuse-local-admin", "critical", "identical local-admin credential material on >= 2 endpoints"),
        ("reuse-service-account", "high", "service account password equals an interactive user's"),
    ],
    acceptance=[
        "comparison uses a salted digest, never the plaintext",
        "the finding lists host names, never the password or its hash",
        "requires fleet enrolment; with zero enrolled hosts it reports not_installed",
    ],
    limits="Not attempted offline, and no password is ever cracked.",
)

SPEC[49] = dict(
    cls="KerberosAnomalyEngine",
    category=4,
    platform="windows (domain controller)",
    purpose=(
        "Domain-side Kerberos abuse detection: Kerberoasting (4769 with RC4 or unusual SPN "
        "requests), AS-REP roasting (4768 without pre-authentication), golden/silver ticket "
        "indicators (mismatched encryption types, absurd ticket lifetimes, 4769 without a "
        "preceding 4768)."
    ),
    purpose_ar=(
        "كشف إساءة Kerberos من جهة النطاق: Kerberoasting، و AS-REP roasting، ومؤشرات التذاكر "
        "الذهبية/الفضية."
    ),
    inputs=["Security 4768/4769/4770/4771", "encryption type field (0x17 RC4 = suspicious for 4769)",
            "ticket lifetime and service name fields"],
    detections=[
        ("kerb-kerberoast", "high", "4769 with etype RC4 and a user SPN"),
        ("kerb-asrep", "high", "4768 with PreAuthType 0"),
        ("kerb-golden", "critical", "ticket lifetime > 10 h or etype inconsistent with policy"),
    ],
    acceptance=[
        "needs DC audit logs; without them the engine reports not_installed with the audit-policy command",
        "baseline of normal etype per SPN is learned, not hard-coded",
        "a single 4769 is not a finding; the threshold is per (account, SPN) within the window",
    ],
    limits="No domain controller is in scope for the shipped deployment.",
)

SPEC[50] = dict(
    cls="MfaPostureEngine",
    category=4,
    platform="cloud identity provider",
    purpose=(
        "Reports which accounts can authenticate without a second factor and which are still "
        "using SMS, by reading the identity provider's real enrolment state."
    ),
    purpose_ar=(
        "يوضّح الحسابات التي يمكنها الدخول بلا عامل ثانٍ، وتلك التي تستخدم SMS، بقراءة حالة "
        "التسجيل الحقيقية لدى مزوّد الهوية."
    ),
    inputs=["Microsoft Graph authenticationMethods (or IdP equivalent)", "conditional-access policy list"],
    detections=[
        ("mfa-missing", "high", "account with no registered strong method"),
        ("mfa-sms-only", "medium", "only phone/SMS registered"),
        ("mfa-legacy-auth", "high", "legacy authentication still permitted by policy"),
    ],
    acceptance=[
        "needs a token with policy read scope; without it the engine reports not_installed",
        "accounts are counted, never listed with personal identifiers in the finding text",
        "the policy that permits the state is named in the evidence",
    ],
    limits="Requires an identity-provider token, which this host does not hold.",
)

SPEC[51] = dict(
    cls="SessionTokenEngine",
    category=4,
    platform="windows",
    purpose=(
        "Detects token theft and misuse: a logon session used from two source addresses, an "
        "elevated token in a non-elevated parent chain, and impersonation tokens left in "
        "processes that never requested them."
    ),
    purpose_ar=(
        "يكشف سرقة الرموز وإساءة استخدامها: جلسة دخول من مصدرين مختلفين، ورمز مرفّع داخل سلسلة "
        "آباء غير مرفّعة، ورموز انتحال في عمليات لم تطلبها."
    ),
    inputs=["ETW Microsoft-Windows-Kernel-Process / Security-Auditing 4624 with LogonId",
            "OpenProcessToken + TokenStatistics (AuthenticationId, TokenType, Elevation)"],
    detections=[
        ("token-reuse-remote", "critical", "same LogonId from two source IPs"),
        ("token-elevation-mismatch", "high", "elevated token with a medium-integrity parent"),
        ("token-impersonation-idle", "medium", "impersonation token in a process that never calls SetThreadToken"),
    ],
    acceptance=[
        "requires a kernel ETW session; without it the engine reports not_installed",
        "LogonId correlation windows are explicit constants",
        "no token is duplicated or used — read-only metadata only",
    ],
    limits="Needs an ETW consumer with SeSystemProfilePrivilege, unavailable in this host.",
)

SPEC[52] = dict(
    cls="VaultGuardEngine",
    category=4,
    platform="windows",
    purpose=(
        "Protects the application's secret store: DPAPI-scoped per user, AES-256-GCM at rest, "
        "authentication required on every unlock, and a tamper check over the ciphertext "
        "metadata."
    ),
    purpose_ar=(
        "يحمي خزنة أسرار التطبيق: مرتبطة بـ DPAPI للمستخدم، تشفير AES-256-GCM، مصادقة عند كل "
        "فتح، وفحص عبث ببيانات التعريف."
    ),
    inputs=["DPAPI ProtectedData (CurrentUser scope)", "AES-GCM key derived via PBKDF2-SHA256 (600k iters)",
            "monotonic unlock counter in the local store"],
    detections=[
        ("vault-tamper", "critical", "GCM authentication tag fails on decrypt"),
        ("vault-weak-kdf", "high", "iteration count below the policy minimum"),
        ("vault-offline-copy", "medium", "vault file modified while the app was not running"),
    ],
    acceptance=[
        "a wrong password and a tampered vault produce different errors",
        "the key never exists in managed memory longer than the operation",
        "vault metadata is authenticated as GCM AAD",
    ],
    limits="If the user's DPAPI master key is compromised the vault is compromised; stated plainly.",
)

SPEC[53] = dict(
    cls="PrivilegeEscalationEngine",
    category=4,
    platform="linux",
    purpose=(
        "Maps the local privilege-escalation surface: SUID/SGID binaries, sudo rules, group "
        "membership that implies root, and writable paths inside privileged processes' search "
        "order."
    ),
    purpose_ar=(
        "يرسم سطح تصعيد الصلاحيات المحلي: ملفات SUID/SGID، قواعد sudo، العضوية التي تعني "
        "الجذر، والمسارات القابلة للكتابة داخل ترتيب بحث العمليات المرفّعة."
    ),
    inputs=["/usr/bin,/usr/sbin,/bin,/sbin,/usr/local/*,/opt (lstat st_mode)",
            "/etc/sudoers + /etc/sudoers.d/*", "/etc/group", "the $PATH of privileged services"],
    detections=[
        ("suid-dangerous", "critical", "SUID on a shell-capable binary (bash, find, vim, python, tar)"),
        ("suid-nonroot", "medium", "SUID binary owned by a non-root uid"),
        ("sudo-nopasswd", "high", "NOPASSWD: ALL for a non-root user or group"),
    ],
    acceptance=[
        "classification list of dangerous binaries is a reviewed constant, quoted in the finding",
        "SGID and SUID are counted separately",
        "a symlink is never followed during the scan",
    ],
    limits="Reads the surface; it does not attempt exploitation (that is category 9, and refused here).",
)

SPEC[54] = dict(
    cls="BruteForceEngine",
    category=4,
    platform="windows + .evtx",
    purpose=(
        "Credential attack detection on real authentication events: per-account and per-source "
        "failed-logon bursts, password spraying (many accounts, one password, few tries each), "
        "and success immediately after a burst."
    ),
    purpose_ar=(
        "كشف هجمات بيانات الاعتماد على أحداث مصادقة حقيقية: رشقات فشل لكل حساب ومصدر، والرش "
        "بكلمات المرور، والنجاح مباشرة بعد الرشقة."
    ),
    inputs=["Security 4625 (failure, with LogonType and IpAddress)", "Security 4624 (success)",
            "4771/4776 where present"],
    detections=[
        ("eventlog:bruteforce-4625", "high", ">= 8 failures for one account in 10 minutes"),
        ("eventlog:bruteforce-spray", "high", ">= 10 distinct accounts from one source, <= 3 tries each"),
        ("eventlog:bruteforce-success", "critical", "a 4624 for the attacked account within 15 minutes of a burst"),
    ],
    acceptance=[
        "thresholds and windows are module constants and appear in the evidence",
        "source-IP comparison uses the field, never the message text",
        "a burst that ends in success is escalated, not counted twice",
    ],
    limits="Success detection depends on both channels being ingested for the same window.",
)

SPEC[55] = dict(
    cls="RootCertAuditorEngine",
    category=4,
    platform="linux + windows",
    purpose=(
        "Audits the trust store as an attack surface: private keys readable by non-owners, "
        "certificates near or past expiry, weak key sizes and a diff against the vendor baseline "
        "so an injected root CA is visible."
    ),
    purpose_ar=(
        "يدقّق مخزن الثقة كسطح هجوم: مفاتيح خاصة مقروءة من غير مالكها، شهادات قاربت الانتهاء، "
        "أحجام مفاتيح ضعيفة، ومقارنة مع خط الأساس لكشف جذر مُدسوس."
    ),
    inputs=["/etc/ssh/ssh_host_*_key (st_mode, size)", "/etc/ssl/certs/*.pem via `openssl x509 -enddate`",
            "Windows: certlm.msc store via Get-ChildItem Cert:\\LocalMachine\\Root"],
    detections=[
        ("key-perms", "critical", "private key mode includes group/other bits"),
        ("cert-expiring", "high", "days_remaining < 0, medium when < 30"),
        ("root-injected", "high", "root certificate absent from the vendor baseline"),
    ],
    acceptance=[
        "permissions are read from st_mode, not inferred from ownership",
        "expiry comes from the parser, never from a filename",
        "the baseline diff is only emitted when a baseline exists",
    ],
    limits="Trust-store writes are never performed by this engine.",
)
