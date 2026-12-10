"""Authored specification text for items 56-75 (the range the brief omitted)."""

from __future__ import annotations

SPEC: dict[int, dict] = {}

# ---------------------------------------------------------------------------
# Category 4 (cont.) — items 56-60
# ---------------------------------------------------------------------------
SPEC[56] = dict(
    cls="WifiSecurityEngine",
    category=4,
    platform="windows",
    purpose=(
        "Audits every saved wireless profile: the authentication suite actually configured, "
        "whether the PSK is stored in cleartext, and whether the host auto-connects to "
        "open or spoofable networks."
    ),
    purpose_ar=(
        "يدقّق كل شبكة لاسلكية محفوظة: نوع المصادقة الفعلي، وهل المفتاح مخزّن بصيغة مقروءة، "
        "وهل يتصل الجهاز تلقائيًا بشبكات مفتوحة قابلة للانتحال."
    ),
    inputs=["netsh wlan show profiles", "netsh wlan show profile name=<x> key=clear",
            "WlanAPI WlanGetProfile (WLAN_PROFILE_INFO)"],
    detections=[
        ("wifi-open", "high", "authentication=open"),
        ("wifi-wep", "critical", "encryption=WEP"),
        ("wifi-psk-cleartext", "medium", "key material readable without DPAPI scope"),
        ("wifi-autoconnect-open", "medium", "profile connects automatically to an open SSID"),
    ],
    acceptance=[
        "each profile is reported individually with its SSID and suite",
        "a profile that cannot be read is listed as unreadable, not skipped",
        "no key material appears in the finding text",
    ],
    limits="Requires Windows WLAN AutoConfig service.",
)

SPEC[57] = dict(
    cls="WifiArpGuardEngine",
    category=4,
    platform="linux",
    purpose=(
        "Detects neighbour-table poisoning from the host's own view: one hardware address "
        "answering for several IPs, gateway churn, and incomplete entries for the default "
        "gateway."
    ),
    purpose_ar=(
        "يكشف تسميم جدول الجيران من منظور الجهاز نفسه: عنوان عتاد واحد لعدة عناوين IP، وتغيّر "
        "البوابة، ومدخلات ناقصة للبوابة الافتراضية."
    ),
    inputs=["/proc/net/arp", "`ip route show default`", "/sys/class/net/*/address"],
    detections=[
        ("duplicate-mac", "high", "one MAC maps to >= 2 IPs"),
        ("gateway-flap", "high", "default gateway MAC changed inside the observation window"),
        ("gateway-incomplete", "medium", "gateway entry with flags 0x0"),
    ],
    acceptance=[
        "virtual interfaces (veth, bridges, docker0) are excluded by name and the exclusion is listed",
        "a single NIC with aliases is not reported as poisoning",
        "the previous gateway mapping is kept in state to make 'changed' provable",
    ],
    limits="Reads the host view only; switch-side dynamic ARP inspection is out of scope.",
)

SPEC[58] = dict(
    cls="BrowserExtensionEngine",
    category=4,
    platform="windows",
    purpose=(
        "Inventories every installed browser extension and flags the ones that can read all "
        "sites, inject scripts, or were side-loaded outside the store, with the exact permission "
        "set that grants it."
    ),
    purpose_ar=(
        "يجرد كل إضافة متصفح مثبّتة ويرصد ما يمكنه قراءة كل المواقع أو حقن سكربتات أو ثُبّت "
        "خارج المتجر، مع قائمة الأذونات المانحة."
    ),
    inputs=["%LOCALAPPDATA%/**/{Chrome,Edge,Firefox}/User Data/*/Extensions/*/manifest.json",
            "Secure Preferences / extension settings (store vs side-loaded)",
            "CRX3 signature presence"],
    detections=[
        ("ext-broad-host", "high", "<all_urls> or *://*/* in host_permissions"),
        ("ext-sideloaded", "high", "extension installed outside the store channel"),
        ("ext-unsigned", "critical", "CRX header without a valid signature"),
        ("ext-permission-creep", "medium", "permission set grew after an update"),
    ],
    acceptance=[
        "permission strings are read from the manifest, never inferred from the name",
        "built-in vendor extensions are recognised by id and excluded",
        "the finding names the profile directory it came from",
    ],
    limits="Chromium and Firefox layouts differ; each is parsed separately.",
)

SPEC[59] = dict(
    cls="BrowserSecurityEngine",
    category=4,
    platform="windows",
    purpose=(
        "Verifies the browser is configured as a managed, hardened client: safe-browsing "
        "enforcement, HTTPS-only mode, deprecated-protocol disablement, extension install "
        "allow-list and the enterprise policy source."
    ),
    purpose_ar=(
        "يتحقق من تهيئة المتصفح كعميل مُدار ومُحصّن: إنفاذ التصفح الآمن، ووضع HTTPS فقط، وتعطيل "
        "البروتوكولات المهملة، وقائمة السماح بالإضافة، ومصدر السياسة."
    ),
    inputs=["HKLM\\SOFTWARE\\Policies\\Google\\Chrome (and \\Microsoft\\Edge)",
            "chrome://policy export", "SafeBrowsingProtectionLevel, HttpsOnlyMode, ExtensionInstallAllowlist"],
    detections=[
        ("browser-safe-browsing-off", "high", "SafeBrowsingProtectionLevel = 0"),
        ("browser-https-only-off", "medium", "HttpsOnlyMode not forced"),
        ("browser-unmanaged", "medium", "no enterprise policy source present"),
        ("browser-extension-nopolicy", "medium", "no ExtensionInstallAllowlist"),
    ],
    acceptance=[
        "values are read from the policy hive, not from the UI",
        "a browser that is not installed is reported as such, not as non-compliant",
        "policy provenance (GPO vs cloud) is part of the evidence",
    ],
    limits="Applies to Chromium-family browsers; Firefox uses policies.json.",
)

SPEC[60] = dict(
    cls="EmailForensicsEngine",
    category=4,
    platform="cross-platform",
    purpose=(
        "Header forensics for reported phishing: real SPF/DKIM/DMARC verdicts as recorded by the "
        "receiving MTA, Return-Path vs From mismatch, reply-to divergence, lookalike sender "
        "domains and attachment type/hash."
    ),
    purpose_ar=(
        "تحليل ترويسات البريد المُبلَّغ عنه: نتائج SPF/DKIM/DMARC كما سجّلها خادم الاستقبال، "
        "واختلاف Return-Path عن From، ونطاقات مشابهة، ونوع المرفق وبصمته."
    ),
    inputs=[".eml message (headers + MIME structure)", "Authentication-Results header",
            "attachment bytes for hashing", "optional reputation lookup of the sender domain"],
    detections=[
        ("mail-auth-fail", "high", "dmarc=fail or spf=softfail with a failing DMARC policy"),
        ("mail-from-mismatch", "medium", "Return-Path domain != From domain"),
        ("mail-replyto-divergence", "medium", "Reply-To domain differs and is newer than 30 days"),
        ("mail-dangerous-attachment", "high", ".iso/.lnk/.hta/.js/.docm attachment"),
    ],
    acceptance=[
        "the verdict is taken from the Authentication-Results header, never recomputed here",
        "the attachment hash is included so it can be pivoted in the file engines",
        "no message body content is stored, only structural facts",
    ],
    limits="Does not deliver, delete or quarantine mail; that is a mail-gateway action.",
)

# ---------------------------------------------------------------------------
# Category 5 — Data Protection & Resilience (items 61-75)
# ---------------------------------------------------------------------------
SPEC[61] = dict(
    cls="BackupAdvisorEngine",
    category=5,
    platform="windows",
    purpose=(
        "Answers one question with evidence: if this host were encrypted now, how much would be "
        "lost? It inspects shadow-copy configuration, last successful backup time, coverage of "
        "user data paths, and whether the backup target is reachable and offline-capable."
    ),
    purpose_ar=(
        "يجيب بدليل: لو تعرّض الجهاز للتشفير الآن، كم سيُفقد؟ يفحص إعداد نسخ الظل، ووقت آخر "
        "نسخة ناجحة، وتغطية مجلدات المستخدم، وإمكانية الوصول إلى هدف النسخ."
    ),
    inputs=["vssadmin list shadowstorage / list shadows", "Get-WBSummary (Windows Backup)",
            "last-write timestamps of the configured backup target", "Volume snapshot policy"],
    detections=[
        ("backup-none", "critical", "no successful backup inside the RPO window"),
        ("backup-shadow-disabled", "high", "shadow storage disabled or 0 bytes"),
        ("backup-target-online-only", "medium", "the only target is a mapped network drive"),
        ("backup-uncovered-path", "high", "a user data path is outside every protected set"),
    ],
    acceptance=[
        "RPO/RTO come from policy and are quoted in the finding",
        "a backup that exists but cannot be restored is not counted as a backup",
        "restore verification requires an operator action; the engine reports readiness only",
    ],
    limits="Windows Backup/VSS integration; third-party agents are detected by service name only.",
)

SPEC[62] = dict(
    cls="PrivacyCleanerEngine",
    category=5,
    platform="windows",
    purpose=(
        "Removes privacy residue without destroying evidence: temp files, browser caches, "
        "recent-item lists and crash dumps, while explicitly preserving everything the SOC and "
        "forensics engines need."
    ),
    purpose_ar=(
        "يزيل آثار الخصوصية دون إتلاف الأدلة: الملفات المؤقتة، وذاكرة المتصفح، وقوائم الأحدث، "
        "وتقارير الأعطال، مع الحفاظ صراحة على ما يحتاجه التحليل الجنائي."
    ),
    inputs=["%TEMP%, %LOCALAPPDATA%\\Temp", "browser cache directories",
            "Recent/JumpLists", "WER report queue"],
    detections=[
        ("cleaner-preserved-evidence", "info", "a targeted path was skipped because it is evidence"),
        ("cleaner-locked-file", "low", "file in use, deferred to next run"),
    ],
    acceptance=[
        "a fixed exclusion list (soc/.state, quarantine, event logs) is enforced in code",
        "every deletion is logged with path, size and hash, so the action itself is auditable",
        "dry-run mode is the default for the first pass",
    ],
    limits="Deletes user-scope data only; never touches system logs.",
)

SPEC[63] = dict(
    cls="ShimCacheEngine",
    category=5,
    platform="windows",
    purpose=(
        "Execution evidence from offline artefacts when live telemetry is missing: ShimCache "
        "(AppCompatCache) and AmCache entries, with the registry provenance and the last-modified "
        "timestamp each entry proves."
    ),
    purpose_ar=(
        "أدلة تنفيذ من آثار غير حيّة عند غياب القياس الحيّ: مدخلات ShimCache و AmCache مع مصدرها "
        "في السجل والوقت الذي تثبته."
    ),
    inputs=["SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
            "Amcache.hve Root\\File entries", "offline hive parsing (regipy/construct)"],
    detections=[
        ("shim-executed", "info", "path present in AppCompatCache"),
        ("amcache-sha1", "info", "executable with recorded SHA-1 in Amcache"),
        ("shim-suspicious-path", "medium", "entry under /tmp, %APPDATA% or a user-writable path"),
    ],
    acceptance=[
        "must work against a copied hive, not only a live registry",
        "timestamps are reported with their source field name (LastModified vs LastUpdate)",
        "the parser version is recorded so results are reproducible",
    ],
    limits="Offline hive parsing is not implemented in the shipped host; the row is planned.",
)

SPEC[64] = dict(
    cls="DataBreachEngine",
    category=5,
    platform="windows",
    purpose=(
        "Tells the user whether their identity — not a password — is exposed: which breach "
        "corpora contain the account address, what data classes were involved, and whether the "
        "exposed password is still in use."
    ),
    purpose_ar=(
        "يخبر المستخدم هل هويته (لا كلمة مروره) مكشوفة: أي التسريبات تحوي بريده، وأي أصناف "
        "بيانات، وهل كلمة المرور المكشوفة ما زالت مستخدمة."
    ),
    inputs=["Have I Been Pwned breachedaccount API (email)", "local vault state to compare password reuse"],
    detections=[
        ("breach-account", "high", "account address appears in >= 1 breach corpus"),
        ("breach-sensitive-class", "critical", "corpus includes passwords or financial data"),
        ("breach-password-live", "critical", "an exposed password is still the current one"),
    ],
    acceptance=[
        "only the account address is queried; no other identifier is sent",
        "results are advisory and never auto-remediate",
        "an offline run reports 'not checked' with the reason",
    ],
    limits="Requires network access and consent.",
)

SPEC[65] = dict(
    cls="SecureShredderEngine",
    category=5,
    platform="windows",
    purpose=(
        "Destroys a file beyond recovery on the storage it actually lives on: overwrite passes "
        "sized to the medium, verification of the final pass, and explicit refusal on SSDs where "
        "overwriting is not meaningful."
    ),
    purpose_ar=(
        "يتلف الملف إتلافًا لا يمكن استعادته على الوسط الفعلي: تمريرات كتابة بحجم الوسط، "
        "وتحقق من التمريرة الأخيرة، ورفض صريح على أقراص SSD حيث الكتابة فوق البيانات بلا معنى."
    ),
    inputs=["Get-PhysicalDisk MediaType (SSD/HDD)", "CreateFile + SetFileValidData + FlushFileBuffers",
            "file cluster layout via FSCTL_GET_RETRIEVAL_POINTERS"],
    detections=[
        ("shred-unsupported-medium", "high", "target is on an SSD: overwrite cannot guarantee erasure"),
        ("shred-verification-failed", "critical", "the final pass did not read back as zeros"),
        ("shred-partial", "medium", "the file was larger than the free-space guarantee"),
    ],
    acceptance=[
        "refuses to run on the system volume or on evidence paths",
        "each pass is recorded with its pattern and byte count",
        "the finding states the medium type that justified the method",
    ],
    limits="For SSDs the honest answer is crypto-erase or physical destruction, and the engine says so.",
)

SPEC[66] = dict(
    cls="EvidenceVaultEngine",
    category=5,
    platform="cross-platform",
    purpose=(
        "Keeps every exported artefact defensible: content hash at capture, append-only manifest "
        "with the hash chain, author and timestamp, and a verification command that re-hashes and "
        "detects any later edit."
    ),
    purpose_ar=(
        "يجعل كل دليل مُصدَّر قابلًا للدفاع: بصمة عند الالتقاط، وسجل إضافي فقط بسلسلة بصمات، "
        "والكاتب والوقت، وأمر تحقق يعيد الحساب ويكشف أي تعديل لاحق."
    ),
    inputs=["SHA-256 of each evidence file", "manifest.jsonl (append-only)", "chain head anchor in state"],
    detections=[
        ("evidence-hash-mismatch", "critical", "re-hash differs from the manifest"),
        ("evidence-chain-broken", "critical", "manifest entry does not chain to its predecessor"),
        ("evidence-missing", "high", "a manifest entry has no file on disk"),
    ],
    acceptance=[
        "the manifest is append-only and each line includes the previous line's hash",
        "verification runs on every sweep, not only on demand",
        "the chain head is included in the HTML report so an external party can check it",
    ],
    limits="Protects integrity, not confidentiality — encryption of at-rest evidence is item 52.",
)

SPEC[67] = dict(
    cls="LogRetentionEngine",
    category=5,
    platform="linux",
    purpose=(
        "Detects the blind spots that make every other engine unreliable: a log that exists but "
        "is empty, a log that stopped being written, rotation gaps, and retention shorter than the "
        "investigation window."
    ),
    purpose_ar=(
        "يكشف النقاط العمياء التي تجعل بقية المحركات غير موثوقة: سجل فارغ، وسجل توقف عن "
        "الكتابة، وفجوات في التدوير، واحتفاظ أقصر من نافذة التحقيق."
    ),
    inputs=["/var/log/{syslog,messages,auth.log,secure,kern.log,dpkg.log}", "journalctl --disk-usage",
            "logrotate configuration and rotated-file mtimes"],
    detections=[
        ("log-empty", "high", "size == 0 on a log that should be live"),
        ("log-stale", "medium", "mtime older than 72 h"),
        ("log-rotation-gap", "medium", "rotated files skip a period"),
        ("log-retention-short", "low", "retention < the 90-day investigation window"),
    ],
    acceptance=[
        "container or journald-only hosts degrade with that reason instead of failing",
        "retention is computed from real rotated filenames, not from configuration intent",
        "an unreadable log is reported as unreadable",
    ],
    limits="Read-only.",
)

SPEC[68] = dict(
    cls="RansomwareRollbackEngine",
    category=5,
    platform="windows",
    purpose=(
        "Restores what encryption destroyed, from snapshots the attacker did not reach: shadow "
        "copies on a protected volume, with a pre-restore integrity check so a rollback cannot "
        "reintroduce the encryptor."
    ),
    purpose_ar=(
        "يسترجع ما أتلفه التشفير من نسخ لم يطالها المهاجم: نسخ الظل على وحدة محمية، مع فحص سلامة "
        "قبل الاسترجاع حتى لا يُعاد إدخال برنامج الفدية."
    ),
    inputs=["vssadmin list shadows", "Volume Shadow Copy Service writer status",
            "canary hashes before and after a restore"],
    detections=[
        ("rollback-shadow-deleted", "critical", "shadow copies were deleted (vssadmin delete shadows)"),
        ("rollback-no-snapshot", "critical", "no snapshot older than the encryption event"),
        ("rollback-integrity-fail", "high", "post-restore canary hash still wrong"),
    ],
    acceptance=[
        "refuses to restore over a live encryption process — containment first",
        "the snapshot id used is recorded and the restore is reversible",
        "shadow deletion is itself a top-severity detection",
    ],
    limits="Requires shadow copies to exist; the row stays planned until VSS integration ships.",
)

SPEC[69] = dict(
    cls="DiskHealthEngine",
    category=5,
    platform="cross-platform",
    purpose=(
        "Capacity and wear telemetry that also protects logging: per-filesystem usage, inode "
        "exhaustion, and SMART wear indicators where the device exposes them."
    ),
    purpose_ar=(
        "قياس السعة والاستهلاك بما يحمي السجلات أيضًا: استخدام كل نظام ملفات، ونفاد الـinodes، "
        "ومؤشرات استهلاك SMART حيث تتوفر."
    ),
    inputs=["statvfs per /proc/mounts entry (excluding pseudo filesystems)", "df -i", "smartctl -A where present"],
    detections=[
        ("disk-critical", "high", "used >= 95 %"),
        ("disk-warning", "low", "used >= 85 %"),
        ("inode-exhaustion", "high", "inode usage >= 90 %"),
        ("disk-wear", "medium", "SMART wear indicator above the vendor threshold"),
    ],
    acceptance=[
        "pseudo filesystems are excluded by fstype list",
        "a mount that cannot be stat'd is skipped and counted",
        "the exact free byte count is included, not just the percentage",
    ],
    limits="SMART needs smartctl and device access; without it the note says so.",
)

SPEC[70] = dict(
    cls="CloudSyncGuardEngine",
    category=5,
    platform="windows",
    purpose=(
        "Prevents confidential data from leaving through a sync client: watches sync roots for "
        "classified content (item 76 signals) and blocks or quarantines the file before the client "
        "uploads it."
    ),
    purpose_ar=(
        "يمنع خروج البيانات السرية عبر عميل مزامنة: يراقب مجلدات المزامنة للمحتوى المصنّف "
        "ويمنع أو يعزل الملف قبل رفعه."
    ),
    inputs=["FileSystemWatcher on the configured sync roots", "sync client process tree",
            "classification result from the PII/DLP engine"],
    detections=[
        ("sync-sensitive-upload", "critical", "classified file about to be uploaded"),
        ("sync-new-root", "medium", "a sync client added a new root directory"),
        ("sync-unauthorised-client", "high", "a non-approved sync client is running"),
    ],
    acceptance=[
        "detection precedes upload (the file is held, not deleted)",
        "an approved client with an approved root is silent",
        "the hold is reversible and logged with the classifier verdict",
    ],
    limits="Needs the sync client's local DB or a filesystem filter to truly pre-empt upload.",
)

SPEC[71] = dict(
    cls="UpdateAuditorEngine",
    category=5,
    platform="cross-platform",
    purpose=(
        "Answers 'is this host actually patched?' from the package manager's own state: installed "
        "versions, pending upgrades, packages held back, and repositories that have stopped "
        "publishing."
    ),
    purpose_ar=(
        "يجيب: هل هذا الجهاز مُرقّع فعلًا؟ من حالة مدير الحزم نفسه: النسخ المثبّتة، والتحديثات "
        "المعلّقة، والحزم المحجوزة، والمستودعات التي توقفت."
    ),
    inputs=["dpkg-query -W -f='${Package}\\t${Version}\\t${Status}'", "apt list --upgradable (read-only)",
            "rpm -qa on RHEL-family", "registry uninstall keys on Windows"],
    detections=[
        ("update-pending", "medium", "security-relevant upgrades available"),
        ("update-held", "high", "a package is pinned below the available version"),
        ("update-repo-stale", "medium", "no repository index update inside 30 days"),
    ],
    acceptance=[
        "the inventory is exported as an SBOM so the claim can be audited later",
        "held packages are distinguished from available ones",
        "no upgrade is performed by this engine",
    ],
    limits="Read-only; upgrading is an explicit operator action.",
)

SPEC[72] = dict(
    cls="PatchAdvisorEngine",
    category=5,
    platform="cross-platform",
    purpose=(
        "Joins the installed-software inventory with a real advisory feed to rank the exposure "
        "this host actually has, and states the confidence of each match."
    ),
    purpose_ar=(
        "يربط جرد البرمجيات المثبّتة بتغذية استشارات حقيقية لترتيب التعرّض الفعلي لهذا الجهاز، "
        "ويصرّح بدرجة الثقة في كل مطابقة."
    ),
    inputs=["rules/cve/*.json (92 NVD advisories, MIT mirror)", "soc/.state/sbom.json",
            "product-family token map"],
    detections=[
        ("advisory-exposure", "medium", "an installed product family has a published advisory"),
        ("advisory-build-unknown", "info", "the exact build could not be determined"),
    ],
    acceptance=[
        "only distinctive product tokens are matched (no generic words like 'server')",
        "each finding carries the NVD URL and the affected version range",
        "with no SBOM the engine degrades instead of guessing",
    ],
    limits="Family-level matching is a triage signal, not a vulnerability scan of the binary.",
)

SPEC[73] = dict(
    cls="ComplianceCenterEngine",
    category=5,
    platform="windows",
    purpose=(
        "Maps the live technical controls to the framework a customer actually audits against "
        "(CIS benchmark, ISO 27001 Annex A, or the Microsoft security baseline) and exports the "
        "evidence per control."
    ),
    purpose_ar=(
        "يربط الضوابط التقنية الحيّة بالإطار الذي يُدقَّق فعليًا (CIS أو ISO 27001 أو خط أساس "
        "مايكروسوفت) ويصدّر الدليل لكل ضابط."
    ),
    inputs=["engine results and findings (live)", "control-to-engine mapping table", "framework metadata"],
    detections=[
        ("compliance-control-failed", "high", "a mapped control has an open finding"),
        ("compliance-no-evidence", "medium", "a control has no engine that can evidence it"),
    ],
    acceptance=[
        "a control with no technical evidence is reported as 'not evidenced', never as passed",
        "the mapping table is versioned and the version appears in the export",
        "the export is the same artefact the auditor receives, not a summary of it",
    ],
    limits="Advisory mapping; certification remains a human process.",
)

SPEC[74] = dict(
    cls="SecurityScoreEngine",
    category=5,
    platform="cross-platform",
    purpose=(
        "Recomputes the risk index and the posture grade from the live engine results and open "
        "findings, and explains the score factor by factor so it can be argued with."
    ),
    purpose_ar=(
        "يعيد حساب مؤشر المخاطر ودرجة الوضع من نتائج المحركات الحقيقية والاكتشافات المفتوحة، "
        "ويشرح الدرجة عاملًا بعامل."
    ),
    inputs=["engine results (state, findings_out, duration)", "open findings with severity and confidence",
            "host metrics (disk headroom)"],
    detections=[("posture-below-c", "high", "posture score < 62"),
                ("score-driver-missing", "medium", "an expected sensor contributes zero")],
    acceptance=[
        "diminishing returns per severity: 200 medium findings cannot outrank one critical",
        "blind engines raise risk instead of lowering it",
        "every point of the score traces to a named factor",
    ],
    limits="A score is a summary of measurements, never a replacement for them.",
)

SPEC[75] = dict(
    cls="ReportEngine",
    category=5,
    platform="cross-platform",
    purpose=(
        "Serialises the live evidence into CSV and HTML with the artifact path, the source offset "
        "and the command that produced each row, so a recipient can reproduce it."
    ),
    purpose_ar=(
        "يُصدّر الأدلة الحيّة إلى CSV و HTML مع مسار الأصل وإزاحته والأمر الذي أنتج كل صف، "
        "ليتمكن المتلقي من إعادة إنتاجه."
    ),
    inputs=["in-memory findings + engine results (STORE)", "evidence manifest chain (item 66)"],
    detections=[("empty-report", "medium", "a report with a header and zero rows")],
    acceptance=[
        "the report is generated from the same objects the console shows (no second code path)",
        "an empty report is a finding, not a success",
        "the file is written under soc/.state/reports and its size is reported",
    ],
    limits="Formatting only; it never invents a field.",
)
