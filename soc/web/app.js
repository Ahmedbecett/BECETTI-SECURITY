/* BECETTI SECURITY — SOC Console application (vanilla, no build step). */
(function () {
  "use strict";
  const { $, $$, esc, num, compact, bytes, time, ago, clamp, debounce, icon, api, subscribe, toast } = BSO;
  const { areaChart, barChart, donutChart, gauge, sparkline, stackedBars, rings } = BSO.charts;
  const SEV = BSO.SEV_COLORS;
  const ENG = BSO.ENGINE_COLORS;

  // ---------------------------------------------------------------- i18n
  const I18N = {
    en: {
      u_engines: "active engines",
      u_sigma: "Sigma rules",
      u_yara: "YARA rules",
      u_events: "telemetry events",
      u_open: "open findings",
      u_health: "Engine health",
      u_all_online: "all online",
      u_offline: "offline",
      u_export: "Export forensic .ZIP",
      u_exported: "Evidence bundle downloaded",
      u_telemetry: "Real-time threat & scan overview",
      u_r_hour: "Hourly",
      u_r_day: "Daily",
      u_r_week: "Weekly",
      u_s_blocked: "Blocked / malicious",
      u_s_scanned: "Clean / verified",
      u_s_volume: "Event volume",
      u_readiness: "Engine coverage",
      u_families: "engine families",
      u_f_critical: "Critical",
      u_f_high: "Major",
      u_f_low: "Minor",
      u_f_info: "Info",
      u_f_quarantined: "Quarantined", u_pending: "pending",
      u_engines_short: "engines", u_qsearch: "Search IOCs, engines, rules",
      u_anchored_hint: "Every detection in the store is older than this window, so the window is anchored to the newest one instead of to the wall clock.",
      u_geo: "Live outbound & threat origins",
      u_loading: "loading…",
      u_lookup: "Look up",
      u_located: "geolocated",
      u_geo_unavailable: "geolocation unavailable",
      u_geo_note_located: "positions resolved by ipwho.is from the addresses in this telemetry",
      u_geo_none: "No address in this telemetry can be placed on a map.",
      u_geo_none_body: "Only globally routable addresses are looked up; private, loopback and reserved ranges are counted but never sent to a third party.",
      u_origins: "Top threat origins",
      u_origins_empty: "No geolocated origin yet",
      u_origins_note: "Ranked from resolved public addresses only.",
      u_live_grid: "Live detections & active engines",
      u_target: "Target / artifact",
      u_action: "Action",
      u_ask: "Open this detection",
      u_block: "Block this address",
      u_acked: "Finding acknowledged",
      u_block_title: "Block this address",
      u_block_body: "The console runs in a browser and cannot change Windows Firewall itself. Run this once in an elevated PowerShell window to block it for real:",
      u_block_note: "Copied to your clipboard. Nothing has been blocked yet.",
      u_block_cmd: "Command",
      u_rule_hint: "search title, rule, target, MITRE…",
      nav_group_ops: "Operations", nav_group_intel: "Analysis", nav_group_contract: "Contract",
      nav_overview: "Command overview", nav_engines: "Analysis engines", nav_findings: "Detections",
      nav_coverage: "ATT&CK coverage", nav_network: "Network (Zeek)", nav_telemetry: "Telemetry",
      nav_rules: "Detection content", nav_scan: "Multi-engine scan",
      h_overview: "Command overview", h_engines: "Analysis engines", h_findings: "Detections",
      h_coverage: "MITRE ATT&CK coverage", h_network: "Network security monitoring",
      h_telemetry: "Normalised telemetry", h_rules: "Detection content", h_scan: "Multi-engine scan",
      risk: "Risk index", posture: "Sensor posture", findings: "Open findings", events: "Telemetry events",
      engines_ok: "Sensors healthy", live: "LIVE", offline: "OFFLINE", refresh: "Refresh",
      sweep: "Run sweep", search: "Search…", all: "All", engine: "Engine", severity: "Severity",
      time: "Time", host: "Host", subject: "Subject", technique: "ATT&CK", evidence: "Evidence",
      risk_col: "Risk", status: "Status", rule: "Rule", duration: "Duration", records: "Records",
      installed: "installed", missing: "not installed", degraded: "degraded", error: "error",
      no_data: "No data for this filter yet.", signals: "Live signal volume", severity_split: "Severity split",
      engine_split: "Findings by engine", top_techniques: "Top ATT&CK techniques",
      recent: "Most recent detections", topology: "Detection topology", host_health: "Host health",
      activity: "Detection activity (sweeps)", ingest: "Telemetry ingest", coverage: "Coverage",
      ack: "Acknowledge", close: "Close finding", copy: "Copy evidence", report: "Evidence report",
      lang: "العربية", theme: "Toggle theme", kpi_24h: "last 24 h", kpi_open: "open now",
      sensor_matrix: "Sensor matrix",
      nav_contract: "150-engine contract", h_contract: "150-engine contract",
      nav_group_contract: "Contract", matrix: "Engine matrix", coverage_gap: "Coverage split",
      host_engines: "host engines", in_app_engines: "in the Windows app", planned_engines: "planned",
      contract_rows: "Contracted engines", executed_now: "Executed on this host", blocked_now: "Blocked (tooling/platform)",
      contract_coverage: "Contract coverage", host_coverage: "Host-engine coverage",
      status_col: "Status", class_col: "Engine class", category_col: "Category", deps_col: "Dependencies",
      findings_col: "Findings", runtime_col: "Runtime", run_now: "Run this engine now", back: "Back to matrix",
      spec_note: "Item", not_specified: "authored here — items 36-75 were missing from the brief",
      spec: "Specification", spec_purpose: "Purpose", spec_inputs: "Real data sources",
      spec_detections: "Detection rules", spec_acceptance: "Acceptance tests", spec_limits: "Stated limits",
      spec_source: "Provenance", spec_authored: "authored in becetti_soc/spec (the brief had no text for this row)",
      no_spec: "This row predates the authored specification; its body comes from the delivered brief.",
      run_result: "Live execution result", install_hint: "Install hint", no_runtime: "No runtime — this row is not executed by the SOC host.",
    },
    ar: {
      u_engines: "محرك نشط",
      u_sigma: "قواعد Sigma",
      u_yara: "قواعد YARA",
      u_events: "أحداث مُجمّعة",
      u_open: "اكتشافات مفتوحة",
      u_health: "صحة المحركات",
      u_all_online: "كلها متصلة",
      u_offline: "غير متصلة",
      u_export: "تصدير حزمة الأدلة .ZIP",
      u_exported: "تم تنزيل حزمة الأدلة",
      u_telemetry: "نظرة حية على التهديدات والفحص",
      u_r_hour: "بالساعة",
      u_r_day: "باليوم",
      u_r_week: "بالأسبوع",
      u_s_blocked: "محجوب / خبيث",
      u_s_scanned: "سليم / موثّق",
      u_s_volume: "حجم الأحداث",
      u_readiness: "تغطية المحركات",
      u_families: "عائلات محركات",
      u_f_critical: "حرج",
      u_f_high: "خطير",
      u_f_low: "منخفض",
      u_f_info: "معلومة",
      u_f_quarantined: "معزول", u_pending: "قيد الانتظار",
      u_engines_short: "محرك", u_qsearch: "بحث في المؤشرات والمحركات والقواعد",
      u_anchored_hint: "كل الاكتشافات في المخزن أقدم من هذه النافذة، لذا رُبطت النافذة بأحدث اكتشاف بدل ساعة الجهاز.",
      u_geo: "الاتصالات الصادرة ومنشأ التهديدات",
      u_loading: "جارٍ التحميل…",
      u_lookup: "بحث",
      u_located: "محدد الموقع",
      u_geo_unavailable: "خدمة تحديد المواقع غير متاحة",
      u_geo_note_located: "المواقع محسوبة بواسطة ipwho.is من العناوين الواردة في هذه البيانات",
      u_geo_none: "لا يوجد عنوان في هذه البيانات يمكن رسمه على الخريطة.",
      u_geo_none_body: "لا تُرسل إلا العناوين العامة القابلة للتوجيه؛ أما النطاقات الخاصة والحلقية والمحجوزة فتُحسب محليًا ولا تُرسل إلى أي طرف ثالث.",
      u_origins: "أعلى مناشئ التهديد",
      u_origins_empty: "لا يوجد منشأ محدد بعد",
      u_origins_note: "الترتيب من العناوين العامة المحددة فقط.",
      u_live_grid: "الاكتشافات الحية والمحركات النشطة",
      u_target: "الهدف / الأثر",
      u_action: "إجراء",
      u_ask: "فتح هذا الاكتشاف",
      u_block: "حجب هذا العنوان",
      u_acked: "تم تأكيد الاكتشاف",
      u_block_title: "حجب هذا العنوان",
      u_block_body: "تعمل هذه اللوحة داخل متصفح ولا تستطيع تعديل جدار حماية Windows بنفسها. نفّذ هذا الأمر مرة واحدة في نافذة PowerShell بصلاحيات مدير للحجب فعليًا:",
      u_block_note: "نُسخ إلى الحافظة. لم يُحجب أي شيء بعد.",
      u_block_cmd: "الأمر",
      u_rule_hint: "ابحث في العنوان أو القاعدة أو الهدف أو ATT&CK…",
      nav_group_ops: "العمليات", nav_group_intel: "التحليل", nav_group_contract: "العقد",
      nav_overview: "لوحة القيادة", nav_engines: "محركات التحليل", nav_findings: "الاكتشافات",
      nav_coverage: "تغطية ATT&CK", nav_network: "الشبكة (Zeek)", nav_telemetry: "البيانات الخام",
      nav_rules: "محتوى الكشف", nav_scan: "فحص متعدد المحركات",
      h_overview: "لوحة القيادة الأمنية", h_engines: "محركات التحليل", h_findings: "الاكتشافات",
      h_coverage: "تغطية MITRE ATT&CK", h_network: "مراقبة أمن الشبكة",
      h_telemetry: "البيانات الموحّدة", h_rules: "محتوى الكشف", h_scan: "فحص متعدد المحركات",
      risk: "مؤشر المخاطر", posture: "صحة المستشعرات", findings: "اكتشافات مفتوحة", events: "أحداث مُجمّعة",
      engines_ok: "مستشعرات سليمة", live: "مباشر", offline: "غير متصل", refresh: "تحديث",
      sweep: "تشغيل الفحص", search: "بحث…", all: "الكل", engine: "المحرك", severity: "الخطورة",
      time: "الوقت", host: "الجهاز", subject: "الموضوع", technique: "التقنية", evidence: "الدليل",
      risk_col: "المخاطر", status: "الحالة", rule: "القاعدة", duration: "المدة", records: "السجلات",
      installed: "مثبّت", missing: "غير مثبّت", degraded: "محدود", error: "خطأ",
      no_data: "لايوجد بيانات لهذا التصفية بعد.", signals: "حجم الإشارات الحية", severity_split: "توزيع الخطورة",
      engine_split: "الاكتشافات حسب المحرك", top_techniques: "أعلى تقنيات ATT&CK",
      recent: "أحدث الاكتشافات", topology: "خريطة الاكتشاف", host_health: "صحة المضيف",
      activity: "نشاط الكشف (دورات)", ingest: "تجميع البيانات", coverage: "التغطية",
      ack: "تأكيد", close: "إغلاق الاكتشاف", copy: "نسخ الدليل", report: "تقرير الأدلة",
      lang: "English", theme: "تغيير المظهر", kpi_24h: "آخر ٢٤ ساعة", kpi_open: "مفتوح الآن",
      sensor_matrix: "مصفوفة المستشعرات",
      nav_contract: "عقد ١٥٠ محركًا", h_contract: "عقد ١٥٠ محركًا",
      nav_group_contract: "العقد", matrix: "مصفوفة المحركات", coverage_gap: "توزيع التغطية",
      host_engines: "محركات المضيف", in_app_engines: "داخل تطبيق ويندوز", planned_engines: "مخطط",
      contract_rows: "المحركات المتعاقد عليها", executed_now: "تعمل فعليًا على هذا المضيف", blocked_now: "محجوبة (أدوات/منصة)",
      contract_coverage: "تغطية العقد", host_coverage: "تغطية محركات المضيف",
      status_col: "الحالة", class_col: "صنف المحرك", category_col: "الفئة", deps_col: "المتطلبات",
      findings_col: "الاكتشافات", runtime_col: "التنفيذ", run_now: "تشغيل هذا المحرك الآن", back: "رجوع للمصفوفة",
      spec_note: "البند", not_specified: "مكتوب هنا — البنود ٣٦-٧٥ كانت ناقصة في الموجز",
      spec: "المواصفة", spec_purpose: "الغرض", spec_inputs: "مصادر البيانات الحقيقية",
      spec_detections: "قواعد الكشف", spec_acceptance: "اختبارات القبول", spec_limits: "الحدود المعلنة",
      spec_source: "المصدر", spec_authored: "مكتوبة في becetti_soc/spec — الموجز لم يحتوِ نصًا لهذا البند",
      no_spec: "هذا البند أقدم من المواصفة المكتوبة؛ نصه مأخوذ من الموجز المسلم.",
      run_result: "نتيجة التنفيذ الحية", install_hint: "خطوات التثبيت", no_runtime: "لا يوجد تنفيذ — هذا البند لا يشغّله مضيف SOC.",
    },
  };

  const ENGINES = [
    { id: "defender", name: "Microsoft Defender", vendor: "Microsoft · Windows native", icon: "shield",
      role: "Signature & heuristic threat scan", dataset: "MpCmdRun.exe -Scan + Get-MpThreatDetection",
      technique: "T1204 · Execution" },
    { id: "yara", name: "YARA", vendor: "VirusTotal libyara", icon: "rules",
      role: "Rule-based file matching", dataset: "rules/yara (382 compiled rules)",
      technique: "T1027 · Obfuscation" },
    { id: "clamav", name: "ClamAV", vendor: "Cisco Talos · GPLv2", icon: "lock",
      role: "Malware signature scanning", dataset: "clamscan + freshclam database",
      technique: "T1204.002 · Malicious file" },
    { id: "eventlog", name: "Windows Event Log", vendor: "wevtutil / python-evtx", icon: "file",
      role: "Audit log analysis", dataset: "Security · System · Application channels",
      technique: "T1070.001 · Log clearing" },
    { id: "sysmon", name: "Sysmon", vendor: "Sysinternals · behavioural", icon: "activity",
      role: "Process & event monitoring", dataset: "Microsoft-Windows-Sysmon/Operational",
      technique: "T1003.001 · LSASS access" },
    { id: "sigma", name: "Sigma", vendor: "SigmaHQ · DRL 1.1", icon: "layers",
      role: "Detection rule evaluation", dataset: "1,458 community rules",
      technique: "ATT&CK tagged coverage" },
    { id: "osquery", name: "OSQuery", vendor: "Linux Foundation · Apache-2.0", icon: "cpu",
      role: "Endpoint state inventory", dataset: "processes · ports · services · patches",
      technique: "T1057 · Discovery" },
    { id: "zeek", name: "Zeek", vendor: "Zeek Project · BSD", icon: "network",
      role: "Network traffic analysis", dataset: "conn · dns · ssl · notice · files",
      technique: "T1071 · C2 channel" },
  ];

  const NAV = [
    { group: "ops", items: [
      { id: "overview", label: "nav_overview", icon: "dashboard" },
      { id: "engines", label: "nav_engines", icon: "engines" },
      { id: "findings", label: "nav_findings", icon: "findings" },
      { id: "scan", label: "nav_scan", icon: "scan" },
    ]},
    { group: "contract", items: [
      { id: "contract", label: "nav_contract", icon: "layers" },
    ]},
    { group: "intel", items: [
      { id: "coverage", label: "nav_coverage", icon: "attack" },
      { id: "network", label: "nav_network", icon: "network" },
      { id: "telemetry", label: "nav_telemetry", icon: "telemetry" },
      { id: "rules", label: "nav_rules", icon: "rules" },
    ]},
  ];

  // ---------------------------------------------------------------- state
  const state = {
    lang: localStorage.getItem("becetti.lang") || "en",
    theme: localStorage.getItem("becetti.theme") || "dark",
    route: (location.hash || "#/overview").replace(/^#\/?/, "") || "overview",
    overview: null,
    engines: [],
    health: null,
    findings: [],
    events: [],
    filters: { severity: new Set(), engine: new Set(), q: "" },
    live: false,
    lastPulse: Date.now(),
    engineFilter: null,
    catalog: null,
    catalogFilter: { status: "all", q: "" },
    spark: { risk: [], events: [], findings: [] },
    history: [],
    ruleCounts: { sigma: 0, yara: 0 },
    version: "",
  };
  const t = (k) => (I18N[state.lang] || I18N.en)[k] || k;

  // ---------------------------------------------------------------- boot
  function applyTheme() {
    document.documentElement.dataset.theme = state.theme;
  }
  function applyLang() {
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === "ar" ? "rtl" : "ltr";
  }

  function shell() {
    const app = document.createElement("div");
    app.className = "app";
    app.innerHTML = `
      <aside class="rail">
        <div class="brand">
          <div class="brand-mark">${icon("shield", 21)}</div>
          <div class="brand-text"><b>BECETTI</b><span>SECURITY SOC</span></div>
        </div>
        <nav class="nav" id="nav"></nav>
        <div class="rail-foot">
          <div class="rail-stat"><span>Sensors</span><b id="rail-sensors">—</b></div>
          <div class="rail-stat"><span>Sweeps</span><b id="rail-sweeps">—</b></div>
          <div class="rail-stat"><span>Uptime</span><b id="rail-uptime">—</b></div>
          <div class="rail-stat"><span>Version</span><b id="rail-version">—</b></div>
        </div>
      </aside>
      <div class="main">
        <header class="topbar">
          <div class="crumbs">
            <span class="k">BECETTI SOC</span>
            <h1 id="page-title">Overview</h1>
            <span class="sub" id="page-sub"></span>
          </div>
          <div class="spacer"></div>
          <button class="qsearch" id="btn-qsearch" title="Ctrl+K">${icon("search", 13)}<span>${t("u_qsearch")}</span><kbd>Ctrl K</kbd></button>
          <span class="pill mono" id="eng-pill">${t("u_engines_short")} —</span>
          <span class="pill live" id="live-pill"><span class="dot"></span><span>${t("live")}</span></span>
          <span class="pill mono" id="risk-pill">RISK —</span>
          <button class="btn ghost sm" id="btn-lang">${t("lang")}</button>
          <button class="icon-btn" id="btn-theme" title="${t("theme")}">${icon(state.theme === "dark" ? "sun" : "moon")}</button>
          <button class="btn" id="btn-sweep">${icon("refresh", 14)}<span>${t("sweep")}</span></button>
        </header>
        <main class="view" id="view"></main>
      </div>
      <div class="overlay" id="overlay"></div>
      <aside class="drawer" id="drawer"><div class="drawer-h"><h2 id="drawer-title">—</h2><div class="spacer" style="flex:1"></div>
        <button class="icon-btn" id="drawer-close">${icon("close")}</button></div>
        <div class="drawer-b" id="drawer-body"></div></aside>
      <div class="cmdk" id="cmdk"><input id="cmdk-input" placeholder="Jump to… (Ctrl+K)" autocomplete="off"><div class="list" id="cmdk-list"></div></div>
    `;
    document.body.innerHTML = "";
    document.body.appendChild(app);
  }

  function renderNav() {
    const nav = $("#nav");
    nav.innerHTML = "";
    NAV.forEach((g) => {
      const label = document.createElement("div");
      label.className = "nav-label";
      label.textContent = t(`nav_group_${g.group}`);
      nav.appendChild(label);
      g.items.forEach((item) => {
        const btn = document.createElement("button");
        btn.className = `nav-item ${state.route === item.id ? "active" : ""}`;
        btn.dataset.route = item.id;
        btn.innerHTML = `<span class="ic">${icon(item.icon, 15)}</span><span class="lbl">${t(item.label)}</span><span class="badge" data-badge="${item.id}"></span>`;
        btn.onclick = () => navigate(item.id);
        nav.appendChild(btn);
      });
      // engine sub-nav under "engines"
      if (g.group === "intel") {
        const label2 = document.createElement("div");
        label2.className = "nav-label";
        label2.textContent = state.lang === "ar" ? "المحركات" : "Engines";
        nav.appendChild(label2);
        // Fleet sub-nav: the original eight keep their hand-written console pages,
        // every other registered engine gets a generated console page.
        const seen = new Set();
        ENGINES.forEach((e) => {
          const res = state.engines.find((r) => r.engine_id === e.id);
          const st = res ? res.state : "pending";
          const btn = document.createElement("button");
          btn.className = `nav-item ${state.route === `engine/${e.id}` ? "active" : ""}`;
          btn.innerHTML = `<span class="ic"><span class="dot ${st}"></span></span><span class="lbl">${esc(e.name)}</span>`;
          btn.onclick = () => navigate(`engine/${e.id}`);
          nav.appendChild(btn);
          seen.add(e.id);
        });
        const fleet = (state.engines || []).filter((r) => !seen.has(r.engine_id));
        if (fleet.length) {
          const more = document.createElement("div");
          more.className = "nav-label";
          more.textContent = state.lang === "ar" ? `محركات المضيف (${fleet.length})` : `Host engines (${fleet.length})`;
          nav.appendChild(more);
          fleet.forEach((r) => {
            const btn = document.createElement("button");
            btn.className = `nav-item ${state.route === `engine/${r.engine_id}` ? "active" : ""}`;
            btn.innerHTML = `<span class="ic"><span class="dot ${r.state}"></span></span><span class="lbl">${esc(r.engine_name || r.engine_id)}</span>`;
            btn.onclick = () => navigate(`engine/${r.engine_id}`);
            nav.appendChild(btn);
          });
        }
      }
    });
    updateBadges();
  }

  function updateBadges() {
    const open = state.overview ? state.overview.kpis.open_findings : null;
    const crit = state.overview ? state.overview.kpis.critical : 0;
    const b1 = $('[data-badge="findings"]');
    if (b1 && open != null) { b1.textContent = num(open); b1.classList.toggle("hot", crit > 0); }
    const b2 = $('[data-badge="engines"]');
    if (b2 && state.health) b2.textContent = `${state.health.ok}/${state.health.total}`;
  }

  function navigate(route) {
    state.route = route;
    location.hash = `#/${route}`;
    $$(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.route === route));
    render();
  }

  // ---------------------------------------------------------------- views
  function render() {
    const view = $("#view");
    view.scrollTop = 0;
    const route = state.route;
    const titles = {
      overview: "h_overview", engines: "h_engines", findings: "h_findings", coverage: "h_coverage",
      network: "h_network", telemetry: "h_telemetry", rules: "h_rules", scan: "h_scan",
      contract: "h_contract",
    };
    const engineId = route.startsWith("engine/") ? route.split("/")[1] : "";
    let engine = engineId ? ENGINES.find((e) => e.id === engineId) : null;
    if (engineId && !engine) {
      const live = (state.engines || []).find((x) => x.engine_id === engineId);
      if (live) {
        const meta = (state.catalog && state.catalog.items.find((i) => i.engine_id === engineId)) || null;
        engine = { id: engineId, name: live.engine_name || engineId, vendor: "BECETTI host engine",
                   icon: "cpu", role: meta ? meta.name_en : "host check",
                   dataset: meta ? meta.deps.join(" · ") : "", technique: meta ? meta.note : "" };
      }
    }
    const contractItem = route.startsWith("contract/") ? route.split("/")[1] : "";
    $("#page-title").textContent = engine ? engine.name : contractItem ? `#${contractItem}` : t(titles[route] || "h_overview");
    $("#page-sub").textContent = engine ? (engine.vendor + (engine.dataset ? " · " + engine.dataset : "")) : contractItem
      ? (state.catalog && (state.catalog.items.find((r) => r.id === contractItem) || {}).cls) || "engine contract"
      : (state.overview ? `${state.overview.kpis.events} events · ${state.overview.kpis.sweeps} sweeps` : "");

    if (engine) return renderEngineDetail(engine);
    if (route === "contract") return renderContract();
    if (route.startsWith("contract/")) return renderContractItem(route.split("/")[1]);
    if (route === "engines") return renderEngines();
    if (route === "findings") return renderFindings();
    if (route === "coverage") return renderCoverage();
    if (route === "network") return renderNetwork();
    if (route === "telemetry") return renderTelemetry();
    if (route === "rules") return renderRules();
    if (route === "scan") return renderScan();
    return renderOverview();
  }

  // ------------------------------------------------------------- overview
  // The dashboard is a bento matrix: stacked telemetry, severity ring, engine
  // readiness rings, the live GeoIP map, ranked threat origins and the live
  // detection grid. Every number below comes from the sweep; nothing is
  // synthesised.
  const WINDOWS = { hour: { key: "hour", buckets: 12, minutes: 5 }, day: { key: "day", buckets: 24, minutes: 60 }, week: { key: "week", buckets: 7, minutes: 1440 } };
  const ui = { range: "day", sevFilter: new Set(), geo: null, geoError: null };

  function renderOverview() {
    const view = $("#view");
    const o = state.overview;
    if (!o) { view.innerHTML = `<div class="view-inner">${skeleton()}</div>`; return; }
    const k = o.kpis;
    const ruleCounts = ruleInventory();
    view.innerHTML = `
      <div class="view-inner">
        <div class="hero">
          <div class="hero-vitals">
            <div class="vital"><b id="vital-engines">${num(k.engines_ok)}<span>/${num(k.engines_total)}</span></b><span>${t("u_engines")}</span></div>
            <div class="vital"><b>${num(ruleCounts.sigma)}</b><span>${t("u_sigma")}</span></div>
            <div class="vital"><b>${num(ruleCounts.yara)}</b><span>${t("u_yara")}</span></div>
            <div class="vital"><b>${compact(k.events)}</b><span>${t("u_events")}</span></div>
            <div class="vital"><b>${num(k.open_findings)}</b><span>${t("u_open")}</span></div>
          </div>
          <div class="hero-health">
            <button class="pill ${k.engines_ok === k.engines_total ? "live" : "gap"}" id="health-pill">
              <span class="dot"></span>${t("u_health")} · ${k.engines_ok === k.engines_total ? t("u_all_online") : `${k.engines_total - k.engines_ok} ${t("u_offline")}`}
            </button>
            <button class="pill ${k.risk >= 70 ? "hot" : k.risk >= 40 ? "warn" : "live"}" id="risk-pill-big">
              ${t("risk")} ${k.risk}<span class="tiny">/100 · ${esc(k.risk_level)}</span>
            </button>
            <button class="pill" id="export-zip">${icon("download", 13)}${t("u_export")}</button>
          </div>
        </div>

        <div class="grid g-kpi">
          ${kpiCard({ label: t("risk"), value: k.risk, suffix: "/100", icon: "alert", accent: "accent-danger",
                      meta: `<span class="sev ${sevOfLevel(k.risk_level)}">${esc(k.risk_level)}</span><span class="muted">${esc(o.risk.trend)}</span>`,
                      spark: state.spark.risk, color: SEV.critical, id: "sp-risk" })}
          ${kpiCard({ label: t("findings"), value: k.open_findings, icon: "findings", accent: "accent-violet",
                      meta: `<span class="sev critical">${k.critical} crit</span><span class="sev high">${k.high} major</span><span class="sev low">${k.medium + k.low} minor</span>`,
                      spark: state.spark.findings, color: "#8b6ff0", id: "sp-findings" })}
          ${kpiCard({ label: t("events"), value: k.events, icon: "telemetry", accent: "accent-blue",
                      meta: `<span class="muted">${k.ingested_mb} MB · ${k.sweeps} sweeps</span>`,
                      spark: state.spark.events, color: "#06b6d4", id: "sp-events" })}
          ${kpiCard({ label: t("posture"), value: k.posture, suffix: `/100 · ${esc(k.grade)}`, icon: "shield", accent: "accent-ok",
                      meta: `<span class="muted">${k.engines_ok}/${k.engines_total} ${t("u_engines").toLowerCase()}</span>`,
                      spark: (o.metrics || []).map((m) => m.health), color: "#10b981", id: "sp-posture" })}
        </div>

        <div class="grid g-65-35">
          <section class="card">
            <div class="card-h"><h3>${t("u_telemetry")}</h3><div class="seg" id="range-seg">
                ${["hour", "day", "week"].map((r) => `<button data-range="${r}" class="${ui.range === r ? "on" : ""}">${t("u_r_" + r)}</button>`).join("")}
              </div><div class="spacer"></div><div class="chart-legend" id="sig-legend"></div></div>
            <div class="card-b"><div id="chart-signals"></div></div>
          </section>
          <section class="card">
            <div class="card-h"><h3>${t("severity_split")}</h3><div class="spacer"></div><span class="sub">${k.open_findings} ${t("kpi_open")}</span></div>
            <div class="card-b">
              <div class="donut-wrap">
                <div id="donut-sev" style="position:relative"></div>
                <div class="legend-list" id="legend-sev"></div>
              </div>
            </div>
          </section>
        </div>

        <div class="grid g-25-50-25">
          <section class="card">
            <div class="card-h"><h3>${t("u_readiness")}</h3><div class="spacer"></div><span class="sub">${ENGINES.length} ${t("u_families")}</span></div>
            <div class="card-b">
              <div class="ring-wrap"><div id="rings-eng"></div><div class="legend-list" id="legend-rings"></div></div>
              <div class="filter-chips" id="sev-chips">
                ${["critical", "high", "low", "quarantined"].map((s) => `<button class="chip ${ui.sevFilter.has(s) ? "on" : ""}" data-sev="${s}">${t("u_f_" + s)}<b>${sevCount(o, s)}</b></button>`).join("")}
              </div>
            </div>
          </section>
          <section class="card map-card">
            <div class="card-h"><h3>${t("u_geo")}</h3><div class="spacer"></div>
              <span class="sub" id="geo-sub">${t("u_loading")}</span>
              <button class="btn sm ghost" id="geo-refresh">${icon("refresh", 12)}${t("u_lookup")}</button></div>
            <div class="card-b"><div id="geo-map" class="geo-map"></div><div id="geo-note" class="map-note"></div></div>
          </section>
          <section class="card">
            <div class="card-h"><h3>${t("u_origins")}</h3><div class="spacer"></div><span class="sub" id="origins-sub"></span></div>
            <div class="card-b"><div id="origins" class="bars"></div><div id="origins-note" class="map-note"></div></div>
          </section>
        </div>

        <section class="card">
          <div class="card-h"><h3>${t("u_live_grid")}</h3>
            <input class="mini-input" id="grid-q" placeholder="${t("search")}" />
            <div class="spacer"></div>
            <button class="btn sm ghost" id="grid-export">${icon("download", 12)}${t("u_export")}</button>
            <button class="btn sm ghost" id="go-findings">${t("all")} ${icon("chevron", 12)}</button></div>
          <div class="card-b tight">
            <div class="tbl-wrap"><table class="tbl grid-detect">
              <thead><tr>
                <th>${t("severity")}</th><th>${t("rule")}</th><th>${t("engine")}</th><th>${t("u_target")}</th>
                <th>${t("technique")}</th><th>${t("time")} (UTC)</th><th>${t("u_action")}</th>
              </tr></thead>
              <tbody id="detect-body"></tbody>
            </table></div>
          </div>
        </section>

        <div class="grid g-2-1">
          <section class="card">
            <div class="card-h"><h3>${t("top_techniques")}</h3><div class="spacer"></div><button class="btn sm ghost" id="go-coverage">ATT&CK ${icon("chevron", 12)}</button></div>
            <div class="card-b"><div id="tech-bars" class="bars"></div></div>
          </section>
          <section class="card">
            <div class="card-h"><h3>${t("sensor_matrix")}</h3><div class="spacer"></div><span class="sub">${k.engines_total} engines</span></div>
            <div class="card-b"><div class="eng-grid" id="eng-tiles"></div></div>
          </section>
        </div>
      </div>`;

    // --- stacked telemetry (real timestamps from the finding store)
    const win = WINDOWS[ui.range] || WINDOWS.day;
    const { buckets, anchored, anchorLabel } = bucketFindings(o, win);
    const series = [
      { key: t("u_s_blocked"), color: "#ef4444", values: buckets.map((b) => b.critical + b.high) },
      { key: t("u_s_scanned"), color: "#3b82f6", values: buckets.map((b) => b.medium + b.low + b.info) },
      { key: t("u_s_volume"), color: "#06b6d4", values: buckets.map((b) => Math.round(b.events / 40)) },
    ];
    $("#sig-legend").innerHTML = series.map((s) => `<span class="item"><span class="swatch" style="background:${s.color}"></span>${esc(s.key)}${s.key === t("u_s_volume") ? " (÷40)" : ""}</span>`).join("")
      + (anchored ? `<span class="item anchored" title="${esc(t("u_anchored_hint"))}">${icon("clock", 11)}${esc(anchorLabel)} UTC</span>` : "");
    stackedBars($("#chart-signals"), { labels: buckets.map((b) => b.label), series, height: 196 });
    $$("#range-seg button").forEach((b) => { b.onclick = () => { ui.range = b.dataset.range; renderOverview(); }; });

    // --- severity donut
    donutChart($("#donut-sev"), {
      segments: ["critical", "high", "medium", "low", "info"].filter((s) => (o.by_severity || {})[s] > 0)
        .map((s) => ({ label: s, value: o.by_severity[s] || 0, color: SEV[s] })),
      centerValue: String(k.open_findings), centerLabel: t("findings"), size: 146, thickness: 15,
    });
    $("#legend-sev").innerHTML = ["critical", "high", "medium", "low", "info"].map((s) => {
      const v = (o.by_severity || {})[s] || 0;
      const pct = k.open_findings ? Math.round((v / k.open_findings) * 100) : 0;
      return `<div class="row"><span class="swatch" style="background:${SEV[s]}"></span><span class="n">${t("u_f_" + (s === "high" ? "high" : s)) || s}</span><span class="v">${num(v)}<small>${pct}%</small></span></div>`;
    }).join("");

    // --- engine readiness rings (state per engine family)
    drawEngineRings(o);
    $$("#sev-chips .chip").forEach((c) => {
      c.onclick = () => {
        const s = c.dataset.sev;
        if (ui.sevFilter.has(s)) ui.sevFilter.delete(s); else ui.sevFilter.add(s);
        renderOverview();
      };
    });

    drawTopTechniques($("#tech-bars"), o);
    drawEngineTiles($("#eng-tiles"), o);
    drawDetections();

    $("#grid-q").oninput = debounce(() => drawDetections($("#grid-q").value.trim().toLowerCase()), 120);
    $("#go-findings").onclick = () => navigate("findings");
    $("#go-coverage").onclick = () => navigate("coverage");
    $("#grid-export").onclick = () => exportEvidence();
    $("#export-zip").onclick = () => exportEvidence();
    $("#health-pill").onclick = () => navigate("engines");
    $("#risk-pill-big").onclick = () => openRisk();
    $("#geo-refresh").onclick = () => loadGeo(true);
    loadGeo(false);
  }

  function sevOfLevel(level) {
    return level === "baseline" ? "low" : level === "guarded" ? "medium" : level === "elevated" ? "high" : "critical";
  }
  function sevCount(o, which) {
    if (which === "critical") return (o.by_severity || {}).critical || 0;
    if (which === "high") return (o.by_severity || {}).high || 0;
    if (which === "low") return ((o.by_severity || {}).medium || 0) + ((o.by_severity || {}).low || 0) + ((o.by_severity || {}).info || 0);
    return 0; // quarantined: no finding has been quarantined yet on this host
  }

  function ruleInventory() {
    const c = state.catalog;
    const q = (el) => { const n = $(el); return n ? n.textContent : ""; };
    const sigma = state.ruleCounts ? state.ruleCounts.sigma : 0;
    const yara = state.ruleCounts ? state.ruleCounts.yara : 0;
    return { sigma, yara };
  }

  /* Bucket findings by their real timestamps.
   *
   * The window normally ends "now". When every detection in the store is older
   * than the window (a replayed capture, a forensic import, a laptop that was
   * offline for a week) an "now" window would be empty and look like "nothing
   * happened", which would be a lie in the other direction. In that case the
   * window is anchored to the newest detection and the header says so.
   */
  function bucketFindings(o, win) {
    const rows = (state.findings && state.findings.length ? state.findings : (o.recent || []))
      .map((f) => ({ f, ts: Date.parse(f.ts || f.timestamp || "") || 0 }))
      .filter((r) => r.ts);
    const newest = rows.reduce((a, r) => Math.max(a, r.ts), 0);
    const span = win.buckets * win.minutes * 60000;
    const now = Date.now();
    const anchored = newest && now - newest > span * 1.5;
    const end = anchored ? newest + win.minutes * 60000 : now;
    const out = Array.from({ length: win.buckets }, (_, i) => {
      const t0 = new Date(end - span + i * win.minutes * 60000);
      const label = win.minutes >= 1440 ? t0.toLocaleDateString(undefined, { weekday: "short" })
        : t0.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
      return { label, critical: 0, high: 0, medium: 0, low: 0, info: 0, events: 0, t0 };
    });
    rows.forEach(({ f, ts }) => {
      if (ts < end - span || ts > end) return;
      const idx = Math.min(win.buckets - 1, Math.floor((ts - (end - span)) / (win.minutes * 60000)));
      const slot = out[Math.max(0, idx)];
      const key = ["critical", "high", "medium", "low", "info"].includes(f.severity) ? f.severity : "info";
      slot[key] += 1;
    });
    const perBucket = win.buckets || 1;
    out.forEach((b) => { b.events = Math.round((o.kpis.events || 0) / perBucket); });
    return { buckets: out, anchored, anchorLabel: anchored ? new Date(newest).toISOString().replace("T", " ").slice(0, 16) : "" };
  }

  function drawEngineRings(o) {
    const fams = ENGINES.map((e) => {
      const r = (state.engines || []).find((x) => x.engine_id === e.id) || { state: "pending" };
      const states = [{ label: `${e.name} · ${t("u_pending")}`, value: 1, color: "#475569" }];
      if (r.state === "ok") states[0] = { label: `${e.name} · ${t("installed")}`, value: 1, color: "#10b981" };
      else if (r.state === "degraded") states[0] = { label: `${e.name} · ${t("degraded")}`, value: 1, color: "#f59e0b" };
      else if (r.state === "not_installed") states[0] = { label: `${e.name} · ${t("missing")}`, value: 1, color: "#475569" };
      else if (r.state === "error") states[0] = { label: `${e.name} · ${t("error")}`, value: 1, color: "#ef4444" };
      return { label: e.name, segments: states };
    });
    rings($("#rings-eng"), { rings: fams, size: 168, thickness: 6, gap: 3 });
    $("#legend-rings").innerHTML = ENGINES.map((e) => {
      const r = (state.engines || []).find((x) => x.engine_id === e.id) || { state: "pending" };
      const color = r.state === "ok" ? "#10b981" : r.state === "degraded" ? "#f59e0b" : r.state === "error" ? "#ef4444" : "#475569";
      return `<div class="row"><span class="swatch" style="background:${color}"></span><span class="n">${esc(e.name)}</span><span class="v">${esc((r.state || "pending").replace("_", " "))}</span></div>`;
    }).join("");
  }

  function drawTopTechniques(host, o) {
    const items = (o.top_techniques || []).slice(0, 7);
    if (!items.length) { host.innerHTML = `<div class="empty">${t("no_data")}</div>`; return; }
    const max = Math.max(...items.map((i) => i.count), 1);
    host.innerHTML = items.map((i) => `
      <div class="bar-row"><span class="k mono">${esc(i.technique)}</span>
        <span class="track"><span class="fill" style="width:${(i.count / max) * 100}%;background:linear-gradient(90deg,#3b82f6,#8b6ff0)"></span></span>
        <span class="v mono">${num(i.count)}</span></div>`).join("");
  }

  function drawEngineTiles(host, o) {
    host.innerHTML = ENGINES.map((e) => {
      const r = (state.engines || []).find((x) => x.engine_id === e.id) || { state: "pending", findings_out: 0 };
      return `<button class="eng-tile" data-state="${r.state}" data-eng="${e.id}">
        <div class="head">${icon(e.icon, 13)}<b>${esc(e.name)}</b><span class="spacer"></span><span class="state ${r.state}">${esc((r.state || "").replace("_", " "))}</span></div>
        <div class="stats"><span>${compact(r.records_in || 0)} rec</span><span>${compact(r.findings_out || 0)} find</span></div>
      </button>`;
    }).join("");
    $$("#eng-tiles .eng-tile").forEach((el) => { el.onclick = () => navigate(`engine/${el.dataset.eng}`); });
  }

  // ---------------------------------------------------------- live grid
  function visibleFindings() {
    let rows = state.findings.slice();
    if (ui.sevFilter.size) {
      const want = new Set();
      ui.sevFilter.forEach((s) => {
        if (s === "critical") want.add("critical");
        else if (s === "high") want.add("high");
        else if (s === "low") { want.add("medium"); want.add("low"); want.add("info"); }
      });
      if (want.size) rows = rows.filter((f) => want.has(f.severity));
    }
    return rows;
  }

  function drawDetections(q) {
    const body = $("#detect-body");
    if (!body) return;
    let rows = visibleFindings();
    if (q) {
      rows = rows.filter((f) => (`${f.title} ${f.rule_name} ${f.subject} ${f.engine} ${(f.technique_ids || []).join(" ")}`).toLowerCase().includes(q));
    }
    rows.sort((a, b) => (Date.parse(b.ts || "") || 0) - (Date.parse(a.ts || "") || 0));
    const top = rows.slice(0, 40);
    if (!top.length) { body.innerHTML = `<tr><td colspan="7"><div class="empty">${t("no_data")}</div></td></tr>`; return; }
    body.innerHTML = top.map((f) => {
      const tech = (f.technique_ids || [])[0] || "—";
      const target = String(f.subject || "—");
      const isIp = /^(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?$/.test(target.trim());
      return `<tr data-id="${f.id}">
        <td><span class="sev ${f.severity}">${severityLabel(f.severity)}</span></td>
        <td class="wrap"><b>${esc(f.title)}</b><div class="sub mono">${esc(String(f.rule_name || "").slice(0, 78))}</div></td>
        <td><span class="eng-badge" style="--c:${ENG[f.engine] || "#8b6ff0"}">${esc(f.engine)}</span></td>
        <td class="mono wrap">${esc(target.slice(0, 120))}</td>
        <td class="mono">${esc(tech)}</td>
        <td class="mono nowrap">${esc((f.ts || "").replace("T", " ").slice(0, 19))}</td>
        <td class="nowrap actions">
          <button class="act" data-act="open" title="${t("u_ask")}">${icon("search", 12)}</button>
          ${isIp ? `<button class="act danger" data-act="block" title="${t("u_block")}">${icon("lock", 12)}</button>` : ""}
          <button class="act" data-act="ack" title="${t("ack")}">${icon("check", 12)}</button>
        </td>
      </tr>`;
    }).join("");
    $$("#detect-body tr[data-id]").forEach((tr) => {
      tr.querySelectorAll(".act").forEach((btn) => {
        btn.onclick = (ev) => {
          ev.stopPropagation();
          const f = state.findings.find((x) => x.id === tr.dataset.id);
          const act = btn.dataset.act;
          if (act === "block") blockAddress(f);
          else if (act === "ack") ackFinding(f);
          else openFinding(tr.dataset.id);
        };
      });
      tr.onclick = () => openFinding(tr.dataset.id);
    });
  }

  function severityLabel(s) {
    return s === "high" ? "major" : s === "medium" ? "minor" : s === "low" ? "minor" : s;
  }

  async function ackFinding(f) {
    if (!f) return;
    try {
      await api(`/api/findings/${f.id}/status`, { method: "POST", body: { status: "acknowledged" } });
      f.status = "acknowledged";
      toast(t("u_acked"), "ok");
      drawDetections($("#grid-q") ? $("#grid-q").value.trim().toLowerCase() : "");
    } catch (e) { toast(String(e.message || e), "bad"); }
  }

  /* "Block IP" is a real Windows Firewall rule - the console cannot create one
     from a browser, so it shows the exact elevated command and copies it. It
     never pretends the address was blocked. */
  async function blockAddress(f) {
    if (!f) return;
    const ip = String(f.subject || "").split(":")[0].trim();
    const cmd = `netsh advfirewall firewall add rule name="BECETTI block ${ip}" dir=out action=block remoteip=${ip}`;
    try { await navigator.clipboard.writeText(cmd); } catch (e) { /* clipboard may be blocked */ }
    openDrawer(t("u_block_title"), `
      <p>${t("u_block_body")}</p>
      <pre class="code">${esc(cmd)}</pre>
      <p class="muted">${t("u_block_note")}</p>`);
  }

  async function openRisk() {
    const o = state.overview; if (!o) return;
    const drivers = (o.risk.drivers || []).map((d) => `<li><span class="sev ${d.severity}">${severityLabel(d.severity)}</span> <b>${esc(d.title)}</b> <span class="muted mono">${esc(d.engine || "")} · ${d.risk}/100</span></li>`).join("");
    openDrawer(t("risk"), `<div class="risk-head"><b>${o.kpis.risk}</b><span>/100 · ${esc(o.kpis.risk_level)} · ${esc(o.risk.trend)}</span></div><ul class="plain">${drivers || `<li>${t("no_data")}</li>`}</ul>`);
  }

  // ------------------------------------------------------------- geo map
  async function loadGeo(refresh) {
    if (!$("#geo-map")) return;
    try {
      const d = await api(`/api/geo${refresh ? "?refresh=1" : ""}`);
      ui.geo = d; ui.geoError = null;
      // the user may have navigated away while the lookup ran
      if ($("#geo-map")) drawGeoMap($("#geo-map"), d);
    } catch (e) {
      ui.geoError = String(e.message || e);
      const sub = $("#geo-sub"), host = $("#geo-map");
      if (sub) sub.textContent = t("u_geo_unavailable");
      if (host) host.innerHTML = `<div class="empty">${esc(ui.geoError)}</div>`;
    }
  }

  function drawGeoMap(host, d) {
    const w = Math.max(320, host.clientWidth || 520);
    const h = Math.max(180, Math.round(w * 0.46));
    const project = (lon, lat) => [((lon + 180) / 360) * w, ((90 - lat) / 180) * h];
    const land = (window.BSO_WORLD && window.BSO_WORLD.ready()) ? window.BSO_WORLD.draw(host, project) : "";
    const pts = (d.points || []).filter((p) => p.located);
    const home = (d.points || []).find((p) => p.kind === "private" || p.kind === "loopback");
    const homeXY = home ? project(home.lon != null ? home.lon : -20, home.lat != null ? home.lat : 25) : null;
    const maxCount = Math.max(1, ...(d.countries || []).map((c) => c.count));
    host.innerHTML = `<svg viewBox="0 0 ${w} ${h}" class="world" preserveAspectRatio="xMidYMid meet">
      <defs>
        <linearGradient id="landGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#1b2740"/><stop offset="100%" stop-color="#111a2c"/>
        </linearGradient>
        <radialGradient id="nodep"><stop offset="0%" stop-color="#ef4444" stop-opacity=".55"/><stop offset="100%" stop-color="#ef4444" stop-opacity="0"/></radialGradient>
      </defs>
      <rect x="0" y="0" width="${w}" height="${h}" fill="none"/>
      ${land ? `<path d="${land}" fill="url(#landGrad)" stroke="#26354f" stroke-width="0.6"/>` : ""}
      ${pts.map((p) => {
        const [x, y] = project(p.lon, p.lat);
        const r = 3 + 5 * ((d.countries.find((c) => c.country_code === p.country_code) || {}).count || 1) / maxCount;
        const color = (p.engines || []).some((e) => ["yara", "sigma", "defender", "eventlog", "sysmon"].includes(e)) ? "#ef4444" : "#3b82f6";
        return `<g class="node"><circle cx="${x}" cy="${y}" r="${r * 2.6}" fill="url(#nodep)"/>
          <circle cx="${x}" cy="${y}" r="${r}" fill="${color}" stroke="#0b1120" stroke-width="1"/>
          <title>${esc(`${p.ip} · ${p.city || p.region || ""} ${p.country || ""} · ${p.org || ""}`)}</title></g>`;
      }).join("")}
      ${homeXY ? `<circle cx="${homeXY[0]}" cy="${homeXY[1]}" r="4" fill="none" stroke="#06b6d4" stroke-width="1.4"/>` : ""}
    </svg>`;
    const kinds = d.kinds || {};
    const parts = Object.entries(kinds).map(([k, v]) => `${v} ${k.replace("_", " ")}`);
    if ($("#geo-sub")) $("#geo-sub").textContent = `${d.located}/${d.total_addresses} ${t("u_located")}`;
    if ($("#geo-note")) $("#geo-note").innerHTML = d.located
      ? `<span class="muted">${t("u_geo_note_located")} · ${parts.join(" · ")}</span>`
      : `<span class="warn"><b>${t("u_geo_none")}</b> ${t("u_geo_none_body")}</span>
         <div class="muted mono small">${(d.unresolved || []).slice(0, 4).map((u) => `${u.ip} (${u.reason})`).join(" · ")}</div>`;
    drawOrigins(d);
  }

  function drawOrigins(d) {
    const host = $("#origins"); if (!host) return;
    const list = (d.countries || []).slice(0, 8);
    if ($("#origins-sub")) $("#origins-sub").textContent = `${d.located} ${t("u_located")}`;
    if (!list.length) {
      host.innerHTML = `<div class="empty">${t("u_origins_empty")}</div>`;
      if ($("#origins-note")) $("#origins-note").innerHTML = `<span class="muted">${t("u_origins_note")}</span>`;
      return;
    }
    const max = Math.max(...list.map((c) => c.count), 1);
    host.innerHTML = list.map((c) => `
      <div class="bar-row"><span class="k mono">${esc(c.country_code)}</span>
        <span class="track"><span class="fill" style="width:${(c.count / max) * 100}%;background:linear-gradient(90deg,#3b82f6,#ef4444)"></span></span>
        <span class="v mono">${c.count}</span></div>`).join("");
    if ($("#origins-note")) $("#origins-note").textContent = list.map((c) => `${c.country} (${c.country_code})`).join(" · ");
  }

  async function exportEvidence() {
    try {
      const res = await fetch("/api/report?format=zip");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `becetti-evidence-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.zip`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 4000);
      toast(t("u_exported"), "ok");
    } catch (e) { toast(String(e.message || e), "bad"); }
  }

  function kpiCard({ label, value, suffix = "", icon: ic, accent = "", meta = "", spark = [], color = "#2ee6ff", id = "" }) {
    return `<section class="card kpi ${accent}">
      <div class="top"><span class="ic">${icon(ic, 13)}</span>${esc(label)}</div>
      <div class="val">${typeof value === "number" ? compact(value) : esc(value)}<small>${esc(suffix)}</small></div>
      <div class="meta">${meta}</div>
      <div class="spark" id="${id}"></div>
    </section>`;
  }

  function renderFeed(host, items) {
    if (!items.length) { host.innerHTML = `<div class="empty">${t("no_data")}</div>`; return; }
    host.innerHTML = items.map((f) => `
      <div class="item" data-id="${f.id}">
        <span class="bar ${f.severity}"></span>
        <span class="t">${time(f.ts)}</span>
        <div class="msg"><b>${esc(f.title)}</b><span>${esc(f.engine)} · ${esc(f.rule_name).slice(0, 64)}</span></div>
        <span class="sev ${f.severity}">${f.severity}</span>
      </div>`).join("");
    $$(".item", host).forEach((el) => { el.onclick = () => openFinding(el.dataset.id); });
  }

  function drawTopology(host, o) {
    const nodes = [];
    const center = { x: 50, y: 50 };
    const engines = (o.engines || []).filter((e) => e.findings_out > 0);
    const hosts = (o.top_hosts || []).slice(0, 5);
    host.innerHTML = `<svg viewBox="0 0 100 100" style="width:100%;height:190px" preserveAspectRatio="xMidYMid meet">
      <defs>
        <radialGradient id="topoGlow"><stop offset="0%" stop-color="#7b61ff" stop-opacity=".45"/><stop offset="100%" stop-color="#7b61ff" stop-opacity="0"/></radialGradient>
      </defs>
      <circle cx="50" cy="50" r="26" fill="url(#topoGlow)"/>
      ${hosts.map((h, i) => {
        const ang = (Math.PI * 2 * i) / Math.max(1, hosts.length) - Math.PI / 2;
        const x = 50 + Math.cos(ang) * 34;
        const y = 50 + Math.sin(ang) * 32;
        return `<line x1="50" y1="50" x2="${x}" y2="${y}" stroke="rgba(123,97,255,.35)" stroke-width=".5" stroke-dasharray="2 2"/>
          <circle cx="${x}" cy="${y}" r="3.2" fill="#0a1120" stroke="#2ee6ff" stroke-width=".7"/>
          <text x="${x}" y="${y - 5}" text-anchor="middle" fill="#7d89ad" font-size="2.6" font-family="monospace">${esc((h.host || "").slice(0, 18))}</text>`;
      }).join("")}
      ${engines.slice(0, 8).map((e, i) => {
        const ang = (Math.PI * 2 * i) / Math.max(1, Math.min(8, engines.length)) + Math.PI / 4;
        const x = 50 + Math.cos(ang) * 15;
        const y = 50 + Math.sin(ang) * 15;
        const c = ENG[e.engine_id] || "#a06bff";
        return `<circle cx="${x}" cy="${y}" r="${2.4 + Math.min(3, e.findings_out / 60)}" fill="${c}" opacity=".9">
          <title>${esc(e.engine_name)} · ${e.findings_out} findings</title></circle>`;
      }).join("")}
      <circle cx="50" cy="50" r="8.5" fill="#0a1120" stroke="#7b61ff" stroke-width=".8"/>
      <text x="50" y="49" text-anchor="middle" fill="#e9eeff" font-size="3" font-family="monospace">BECETTI</text>
      <text x="50" y="53" text-anchor="middle" fill="#7d89ad" font-size="2.4" font-family="monospace">SOC CORE</text>
    </svg>`;
  }

  // -------------------------------------------------------------- engines
  function renderEngines() {
    const view = $("#view");
    const health = state.health || { ok: 0, total: 8 };
    view.innerHTML = `
      <div class="view-inner">
        <section class="card">
          <div class="card-h"><h3>${t("nav_engines")}</h3><span class="sub">8 real engines · independent consoles</span><div class="spacer"></div>
            <span class="pill ${health.ok === health.total ? "live" : "gap"}">${health.ok}/${health.total} ${t("engines_ok").toLowerCase()}</span></div>
          <div class="card-b">
            <div class="eng-grid" id="eng-grid"></div>
          </div>
        </section>
        <section class="card">
          <div class="card-h"><h3>Execution ledger</h3><span class="sub">every engine run with its real command and exit code</span></div>
          <div class="card-b tight">
            <div class="tbl-wrap"><table class="tbl">
              <thead><tr><th>${t("engine")}</th><th>State</th><th>Version</th><th>Executable</th><th class="num">Records</th><th class="num">Findings</th><th class="num">${t("duration")}</th><th>Command / detail</th></tr></thead>
              <tbody id="ledger"></tbody>
            </table></div>
          </div>
        </section>
      </div>`;
    $("#eng-grid").innerHTML = ENGINES.map((e) => {
      const r = state.engines.find((x) => x.engine_id === e.id) || { state: "pending", detail: "", version: "", records_in: 0, findings_out: 0, duration_ms: 0 };
      return `<button class="eng-tile" data-state="${r.state}" data-eng="${e.id}">
        <div class="head">${icon(e.icon, 14)}<b>${esc(e.name)}</b><span class="spacer"></span><span class="state ${r.state}">${r.state.replace("_", " ")}</span></div>
        <div class="v">${esc(r.version || e.vendor)}</div>
        <div class="stats"><span>${compact(r.records_in)} rec</span><span>${compact(r.findings_out)} find</span><span>${r.duration_ms}ms</span></div>
        <div class="note">${esc(e.role)} — ${esc(e.dataset)}</div>
      </button>`;
    }).join("");
    $$("#eng-grid .eng-tile").forEach((el) => { el.onclick = () => navigate(`engine/${el.dataset.eng}`); });

    $("#ledger").innerHTML = ENGINES.map((e) => {
      const r = state.engines.find((x) => x.engine_id === e.id) || {};
      return `<tr class="clickable" data-eng="${e.id}">
        <td><span class="cell-main">${esc(e.name)}</span><div class="cell-sub">${esc(e.vendor)}</div></td>
        <td><span class="state ${r.state || "pending"}">${(r.state || "pending").replace("_", " ")}</span></td>
        <td class="mono small">${esc(r.version || "—")}</td>
        <td class="mono small truncate" style="max-width:230px">${esc(r.executable || "—")}</td>
        <td class="num">${num(r.records_in)}</td>
        <td class="num">${num(r.findings_out)}</td>
        <td class="num">${num(r.duration_ms)} ms</td>
        <td class="small">${esc((r.detail || r.error || "").slice(0, 130))}</td>
      </tr>`;
    }).join("");
    $$("#ledger tr").forEach((tr) => { tr.onclick = () => navigate(`engine/${tr.dataset.eng}`); });
  }

  // -------------------------------------------------------- engine detail
  function renderEngineDetail(e) {
    const view = $("#view");
    const r = state.engines.find((x) => x.engine_id === e.id) || { state: "pending", detail: "not executed yet" };
    if (!e.generated) {
      const meta = (state.catalog && state.catalog.items.find((i) => i.engine_id === e.id)) || null;
      e = { ...e, generated: true, role: meta ? meta.name_en : "Host check",
            dataset: meta ? meta.deps.join(" · ") : (r.detail || ""), vendor: e.vendor || "BECETTI host engine",
            icon: e.icon || "cpu", technique: meta ? meta.note : "" };
    }
    const findings = state.findings.filter((f) => f.engine === e.id || f.rule_id.indexOf(e.id + ":") === 0);
    const bySev = ["critical", "high", "medium", "low", "info"].reduce((acc, s) => { acc[s] = findings.filter((f) => f.severity === s).length; return acc; }, {});
    const techniques = {};
    findings.forEach((f) => f.technique_ids.forEach((tc) => { techniques[tc] = (techniques[tc] || 0) + 1; }));
    const topTech = Object.entries(techniques).sort((a, b) => b[1] - a[1]).slice(0, 10);
    const affected = Object.entries(findings.reduce((a, f) => { const k = f.subject || "—"; a[k] = (a[k] || 0) + 1; return a; }, {})).sort((a, b) => b[1] - a[1]).slice(0, 8);

    view.innerHTML = `
      <div class="view-inner">
        <section class="card">
          <div class="card-h">
            <span class="eng-tile" data-state="${r.state}" style="padding:8px 10px;cursor:default;width:auto;flex-direction:row;align-items:center;gap:9px">
              ${icon(e.icon, 16)}<b>${esc(e.name)}</b><span class="state ${r.state}">${r.state.replace("_", " ")}</span>
            </span>
            <div class="spacer"></div>
            <button class="btn sm" id="btn-probe">${icon("refresh", 12)} Re-probe</button>
            <button class="btn sm" id="btn-engine-sweep">${icon("play", 12)} Run engine</button>
          </div>
          <div class="card-b">
            <div class="hd-strip">
              <div class="hd-cell"><span class="k">Role</span><span class="v">${esc(e.role)}</span></div>
              <div class="hd-cell"><span class="k">Dataset</span><span class="v">${esc(e.dataset)}</span></div>
              <div class="hd-cell"><span class="k">Version</span><span class="v mono">${esc(r.version || "—")}</span></div>
              <div class="hd-cell"><span class="k">Records analysed</span><span class="v mono">${num(r.records_in)}</span></div>
              <div class="hd-cell"><span class="k">Findings</span><span class="v mono">${num(r.findings_out)}</span></div>
              <div class="hd-cell"><span class="k">Duration</span><span class="v mono">${num(r.duration_ms)} ms</span></div>
            </div>
            <div style="height:12px"></div>
            <dl class="kv">
              <dt>Executable</dt><dd class="mono small">${esc(r.executable || "—")}</dd>
              <dt>Command</dt><dd class="mono small">${esc(r.command || "—")}</dd>
              <dt>Exit code</dt><dd class="mono small">${r.exit_code == null ? "—" : esc(r.exit_code)}</dd>
              <dt>Detail</dt><dd class="small">${esc(r.detail || "—")}</dd>
              ${r.error ? `<dt style="color:var(--danger)">Error</dt><dd class="small" style="color:var(--danger)">${esc(r.error)}</dd>` : ""}
              ${r.install_hint ? `<dt>Install</dt><dd class="small mono">${esc(r.install_hint)}</dd>` : ""}
              ${(r.artifacts || []).length ? `<dt>Artifacts</dt><dd class="small mono">${r.artifacts.map(esc).join(" · ")}</dd>` : ""}
            </dl>
          </div>
        </section>

        <div class="grid g-1-1-1">
          <section class="card"><div class="card-h"><h3>Severity</h3></div>
            <div class="card-b"><div class="donut-wrap"><div id="ed-sev" style="position:relative"></div><div class="legend-list" id="ed-legend"></div></div></div></section>
          <section class="card"><div class="card-h"><h3>Top subjects</h3><span class="sub">where this engine is firing</span></div>
            <div class="card-b"><div class="bars" id="ed-subjects"></div></div></section>
          <section class="card"><div class="card-h"><h3>Techniques</h3><span class="sub">ATT&amp;CK</span></div>
            <div class="card-b"><div class="bars" id="ed-tech"></div></div></section>
        </div>

        <section class="card">
          <div class="card-h"><h3>${esc(e.name)} detections</h3><span class="sub">${findings.length} findings · newest first</span></div>
          <div class="card-b tight">
            <div class="tbl-wrap"><table class="tbl">
              <thead><tr><th>${t("severity")}</th><th>${t("rule")} / ${t("subject")}</th><th>${t("technique")}</th><th>${t("host")}</th><th>${t("time")}</th><th class="num">${t("risk_col")}</th></tr></thead>
              <tbody id="ed-rows"></tbody>
            </table></div>
          </div>
        </section>
      </div>`;

    donutChart($("#ed-sev"), {
      segments: Object.entries(bySev).filter(([, v]) => v > 0).map(([s, v]) => ({ label: s, value: v, color: SEV[s] })),
      centerValue: String(findings.length), centerLabel: "findings", size: 132,
    });
    $("#ed-legend").innerHTML = Object.entries(bySev).map(([s, v]) =>
      `<div class="row"><span class="swatch" style="background:${SEV[s]}"></span><span class="n">${s}</span><span class="v">${v}</span></div>`).join("");

    const maxSub = Math.max(1, ...affected.map((x) => x[1]));
    $("#ed-subjects").innerHTML = affected.length ? affected.map(([k, v]) => `
      <div class="row"><div style="grid-column:1/-1">
        <div class="label"><span class="truncate" title="${esc(k)}">${esc(k)}</span><span class="v">${v}</span></div>
        <div class="track"><div class="fill" style="width:${clamp((v / maxSub) * 100, 4, 100)}%"></div></div></div></div>`).join("")
      : `<div class="empty">${t("no_data")}</div>`;

    const maxT = Math.max(1, ...topTech.map((x) => x[1]));
    $("#ed-tech").innerHTML = topTech.length ? topTech.map(([k, v]) => `
      <div class="row"><div style="grid-column:1/-1">
        <div class="label"><span class="mono">${esc(k)}</span><span class="v">${v}</span></div>
        <div class="track"><div class="fill" style="width:${clamp((v / maxT) * 100, 4, 100)}%;background:linear-gradient(90deg,#ff9f45,#ff5c7c)"></div></div></div></div>`).join("")
      : `<div class="empty">${t("no_data")}</div>`;

    $("#ed-rows").innerHTML = findings.slice(0, 120).map((f) => `
      <tr class="clickable" data-id="${f.id}">
        <td><span class="sev ${f.severity}">${f.severity}</span></td>
        <td><span class="cell-main">${esc(f.rule_name)}</span><div class="cell-sub mono">${esc(String(f.subject).slice(0, 96))}</div></td>
        <td class="mono small">${f.technique_ids.map((x) => `<span class="tag">${esc(x)}</span>`).join(" ") || "—"}</td>
        <td class="mono small">${esc(f.host || "local")}</td>
        <td class="mono small">${time(f.ts, true)}</td>
        <td class="num">${f.risk_score}</td>
      </tr>`).join("") || `<tr><td colspan="6"><div class="empty">${t("no_data")}</div></td></tr>`;
    $$("#ed-rows tr[data-id]").forEach((tr) => { tr.onclick = () => openFinding(tr.dataset.id); });

    $("#btn-probe").onclick = async () => {
      const btn = $("#btn-probe");
      btn.disabled = true;
      try {
        const res = await api(`/api/engines/${e.id}/probe`, { method: "POST" });
        toast(`${e.name}: ${res.state} — ${(res.detail || "").slice(0, 80)}`, res.state === "ok" ? "ok" : "err");
        await refreshCore();
        render();
      } catch (err) { toast(String(err.message), "err"); }
      btn.disabled = false;
    };
    // Per-engine execution: the catalogue row for this engine is run on its own
    // (same code path the contract matrix uses), then the page re-renders.
    $("#btn-engine-sweep").onclick = async () => {
      const btn = $("#btn-engine-sweep");
      btn.disabled = true;
      try {
        const meta = (state.catalog && state.catalog.items.find((i) => i.engine_id === e.id)) || null;
        if (meta) {
          const res = await api(`/api/catalog/${meta.id}/run`, { method: "POST", body: {} });
          toast(`${e.name}: ${res.result.state} · ${res.result.records_in} observations · ${res.findings.length} findings`, "ok");
        } else {
          await api("/api/sweep", { method: "POST" });
          toast("Sweep complete — all engines re-executed", "ok");
        }
        await refreshCore();
        render();
      } catch (err) { toast(String(err.message), "err"); }
      btn.disabled = false;
    };
  }

  // -------------------------------------------------------------- findings
  function renderFindings() {
    const view = $("#view");
    const facets = { severity: {}, engine: {}, status: {} };
    state.findings.forEach((f) => {
      facets.severity[f.severity] = (facets.severity[f.severity] || 0) + 1;
      facets.engine[f.engine] = (facets.engine[f.engine] || 0) + 1;
      facets.status[f.status] = (facets.status[f.status] || 0) + 1;
    });
    const filtered = state.findings.filter((f) => {
      if (state.filters.severity.size && !state.filters.severity.has(f.severity)) return false;
      if (state.filters.engine.size && !state.filters.engine.has(f.engine)) return false;
      if (state.filters.q) {
        const hay = `${f.title} ${f.rule_name} ${f.subject} ${f.description}`.toLowerCase();
        if (!hay.includes(state.filters.q)) return false;
      }
      return true;
    });

    view.innerHTML = `
      <div class="view-inner">
        <section class="card">
          <div class="card-h">
            <h3>${filtered.length} detections</h3>
            <div class="spacer"></div>
            <div class="search">${icon("search", 14)}<input id="f-q" placeholder="${t("search")}" value="${esc(state.filters.q)}"></div>
            <button class="btn sm" id="f-clear">Clear</button>
            <a class="btn sm" href="/api/report?format=html" target="_blank">${icon("download", 12)} Report</a>
          </div>
          <div class="card-b">
            <div class="chips" id="chips-sev"></div>
            <div style="height:8px"></div>
            <div class="chips" id="chips-eng"></div>
          </div>
        </section>
        <section class="card">
          <div class="card-b tight">
            <div class="tbl-wrap"><table class="tbl">
              <thead><tr><th style="width:88px">${t("severity")}</th><th>Detection</th><th>${t("engine")}</th>
                <th>${t("technique")}</th><th>${t("host")}</th><th>${t("evidence")}</th><th class="num">${t("risk_col")}</th><th>${t("time")}</th></tr></thead>
              <tbody id="f-rows"></tbody>
            </table></div>
          </div>
        </section>
      </div>`;

    const chip = (kind, key, label, count) => {
      const on = state.filters[kind].has(key);
      return `<button class="chip ${on ? "on" : ""}" data-kind="${kind}" data-key="${esc(key)}">${esc(label)}<span class="n">${count}</span></button>`;
    };
    $("#chips-sev").innerHTML = ["critical", "high", "medium", "low", "info"]
      .filter((s) => facets.severity[s]).map((s) => chip("severity", s, s, facets.severity[s])).join("");
    $("#chips-eng").innerHTML = Object.entries(facets.engine).sort((a, b) => b[1] - a[1])
      .map(([e, c]) => chip("engine", e, e, c)).join("");
    $$(".chip").forEach((el) => {
      el.onclick = () => {
        const { kind, key } = el.dataset;
        const set = state.filters[kind];
        if (set.has(key)) set.delete(key); else set.add(key);
        renderFindings();
      };
    });
    $("#f-q").oninput = debounce((ev) => { state.filters.q = ev.target.value.toLowerCase().trim(); renderFindings(); }, 250);
    $("#f-clear").onclick = () => { state.filters = { severity: new Set(), engine: new Set(), q: "" }; renderFindings(); };

    $("#f-rows").innerHTML = filtered.slice(0, 220).map((f) => `
      <tr class="clickable" data-id="${f.id}">
        <td><span class="sev ${f.severity}">${f.severity}</span></td>
        <td><span class="cell-main">${esc(f.title)}</span><div class="cell-sub mono">${esc(f.rule_name)}</div></td>
        <td><span class="tag" style="background:${(ENG[f.engine] || "#8b93b5")}18;color:${ENG[f.engine] || "#8b93b5"};border-color:${(ENG[f.engine] || "#8b93b5")}44">${esc(f.engine)}</span></td>
        <td class="mono small">${f.technique_ids.slice(0, 2).map((x) => `<span class="tag">${esc(x)}</span>`).join(" ") || "—"}</td>
        <td class="mono small">${esc(f.host || "local")}</td>
        <td class="mono small truncate" style="max-width:260px">${esc(f.source_ref.origin || "")}:${f.source_ref.line || ""}</td>
        <td class="num">${f.risk_score}</td>
        <td class="mono small nowrap">${time(f.ts, true)}</td>
      </tr>`).join("") || `<tr><td colspan="8"><div class="empty">${t("no_data")}</div></td></tr>`;
    $$("#f-rows tr[data-id]").forEach((tr) => { tr.onclick = () => openFinding(tr.dataset.id); });
  }

  // ----------------------------------------------------------- finding drawer
  /* Generic drawer for anything that is not a finding (risk drivers, the
     firewall command). Same container, so Escape and the overlay close it. */
  function openDrawer(title, html) {
    const overlay = $("#overlay"), drawer = $("#drawer");
    overlay.classList.add("open");
    drawer.classList.add("open");
    $("#drawer-title").textContent = title;
    $("#drawer-body").innerHTML = html;
  }

  async function openFinding(id) {
    const overlay = $("#overlay"), drawer = $("#drawer");
    overlay.classList.add("open");
    drawer.classList.add("open");
    $("#drawer-title").textContent = "Loading…";
    $("#drawer-body").innerHTML = `<div class="skel" style="height:120px"></div>`;
    try {
      const f = await api(`/api/findings/${id}`);
      $("#drawer-title").textContent = f.title;
      const evidence = JSON.stringify(f.evidence, null, 2);
      $("#drawer-body").innerHTML = `
        <div class="chips">
          <span class="sev ${f.severity}">${f.severity}</span>
          <span class="tag" style="background:${(ENG[f.engine] || "#8b93b5")}18;color:${ENG[f.engine] || "#8b93b5"};border-color:${(ENG[f.engine] || "#8b93b5")}44">${esc(f.engine)}</span>
          ${f.technique_ids.map((x) => `<span class="tag">${esc(x)}</span>`).join("")}
          <span class="state ${f.status === "open" ? "degraded" : "ok"}">${esc(f.status)}</span>
        </div>
        <dl class="kv">
          <dt>Rule</dt><dd>${esc(f.rule_name)}<div class="mono faint small">${esc(f.rule_id)}</div></dd>
          <dt>Tactic</dt><dd>${esc(f.tactic || "—")}</dd>
          <dt>Host</dt><dd class="mono">${esc(f.host || "local")}</dd>
          <dt>Subject</dt><dd class="mono small">${esc(f.subject)}</dd>
          <dt>Detected</dt><dd class="mono small">${esc(f.ts)} <span class="faint">(${ago(f.ts)})</span></dd>
          <dt>Confidence</dt><dd>${f.confidence}% · risk ${f.risk_score}/100</dd>
          <dt>Evidence</dt><dd class="mono small">${esc(f.source_ref.origin || f.source_ref.tool || "—")}${f.source_ref.line ? ":" + f.source_ref.line : ""}</dd>
          ${f.source_ref.command ? `<dt>Command</dt><dd class="mono small">${esc(f.source_ref.command)}</dd>` : ""}
        </dl>
        <h4>Description</h4>
        <div class="small">${esc(f.description || "—")}</div>
        <h4>Raw evidence (verbatim from the engine)</h4>
        <pre class="code">${esc(evidence)}</pre>
        <div class="toolbar">
          <button class="btn sm" id="d-ack">${icon("check", 12)} ${t("ack")}</button>
          <button class="btn sm" id="d-close">${icon("close", 12)} ${t("close")}</button>
          <button class="btn sm ghost" id="d-copy">${icon("file", 12)} ${t("copy")}</button>
        </div>`;
      $("#d-ack").onclick = () => setStatus(f.id, "acknowledged");
      $("#d-close").onclick = () => setStatus(f.id, "closed");
      $("#d-copy").onclick = async () => {
        try { await navigator.clipboard.writeText(evidence); toast("Evidence copied", "ok"); }
        catch (e) { toast("Clipboard blocked by browser", "err"); }
      };
    } catch (err) {
      $("#drawer-body").innerHTML = `<div class="empty">${esc(String(err.message))}</div>`;
    }
  }
  function closeDrawer() {
    $("#overlay").classList.remove("open");
    $("#drawer").classList.remove("open");
  }
  async function setStatus(id, status) {
    try {
      await api(`/api/findings/${id}/status`, { method: "POST", body: { status } });
      toast(`Finding ${status}`, "ok");
      await refreshCore();
      render();
      closeDrawer();
    } catch (err) { toast(String(err.message), "err"); }
  }

  // ------------------------------------------------------------- coverage
  async function renderCoverage() {
    const view = $("#view");
    view.innerHTML = `<div class="view-inner">${skeleton()}</div>`;
    let data;
    try { data = await api("/api/attack"); } catch (e) { data = { techniques: [], tactics: {} }; }
    const total = data.techniques.length;
    const matrixTech = ["T1059", "T1059.001", "T1055", "T1003", "T1003.001", "T1070", "T1070.001",
      "T1543", "T1543.003", "T1547.001", "T1053.005", "T1110", "T1021.001", "T1021.002",
      "T1071", "T1071.001", "T1071.004", "T1048", "T1105", "T1204", "T1204.002", "T1566.001",
      "T1218", "T1057", "T1049", "T1069.001", "T1136.001", "T1027", "T1571", "T1568.002"];
    const hits = new Set(data.techniques.map((x) => x.technique));
    view.innerHTML = `
      <div class="view-inner">
        <div class="grid g-kpi">
          ${kpiCard({ label: "Techniques observed", value: total, icon: "attack", accent: "accent-violet", meta: `<span class="muted">from real detections</span>` })}
          ${kpiCard({ label: "Tactics touched", value: Object.keys(data.tactics).length, icon: "layers", accent: "accent-blue", meta: `<span class="muted">kill-chain phases</span>` })}
          ${kpiCard({ label: "Top technique", value: data.techniques[0] ? data.techniques[0].technique : "—", icon: "target", accent: "accent-danger", meta: `<span class="muted">${data.techniques[0] ? data.techniques[0].count + " detections" : ""}</span>` })}
          ${kpiCard({ label: "Engines contributing", value: new Set(data.techniques.flatMap((x) => x.engines)).size, icon: "engines", accent: "accent-ok", meta: `<span class="muted">of 8 sensors</span>` })}
        </div>
        <div class="grid g-2-1">
          <section class="card">
            <div class="card-h"><h3>Technique matrix</h3><span class="sub">green = observed in this environment</span><div class="spacer"></div>
              <span class="pill mono">${hits.size}/${matrixTech.length}</span></div>
            <div class="card-b"><div class="att-grid">
              ${matrixTech.map((tc) => {
                const hit = hits.has(tc);
                const count = (data.techniques.find((x) => x.technique === tc) || {}).count || 0;
                const bg = hit ? `background:linear-gradient(135deg,#2ee6ff,#7b61ff);border-color:transparent` : "";
                return `<div class="att-cell ${hit ? "hit" : ""}" style="${bg}" title="${tc} · ${count} detections">${esc(tc.replace("T", ""))}<div style="font-size:8.4px;opacity:.72">${count ? count + "x" : ""}</div></div>`;
              }).join("")}
            </div></div>
          </section>
          <section class="card">
            <div class="card-h"><h3>Tactic distribution</h3></div>
            <div class="card-b"><div class="bars">
              ${Object.entries(data.tactics).sort((a, b) => b[1] - a[1]).map(([k, v], i) => {
                const max = Math.max(...Object.values(data.tactics), 1);
                return `<div class="row"><div style="grid-column:1/-1">
                  <div class="label"><span>${esc(k)}</span><span class="v">${v}</span></div>
                  <div class="track"><div class="fill" style="width:${clamp((v / max) * 100, 5, 100)}%;background:linear-gradient(90deg,${BSO.PALETTE[i % 8]},#7b61ff)"></div></div>
                </div></div>`;
              }).join("") || `<div class="empty">${t("no_data")}</div>`}
            </div></div>
          </section>
        </div>
        <section class="card">
          <div class="card-h"><h3>Observed techniques</h3><span class="sub">each row is a real detection from a real engine</span></div>
          <div class="card-b tight"><div class="tbl-wrap"><table class="tbl">
            <thead><tr><th>${t("technique")}</th><th class="num">Detections</th><th>Engines</th><th>Peak severity</th></tr></thead>
            <tbody>${data.techniques.map((x) => `<tr>
              <td><span class="tag">${esc(x.technique)}</span></td>
              <td class="num">${x.count}</td>
              <td>${x.engines.map((e) => `<span class="mono small" style="color:${ENG[e] || "#8b93b5"}">${esc(e)}</span>`).join(" · ")}</td>
              <td><span class="sev ${x.severity}">${x.severity}</span></td>
            </tr>`).join("") || `<tr><td colspan="4"><div class="empty">${t("no_data")}</div></td></tr>`}</tbody>
          </table></div></div>
        </section>
      </div>`;
  }

  // -------------------------------------------------------------- network
  async function renderNetwork() {
    const view = $("#view");
    view.innerHTML = `<div class="view-inner">${skeleton()}</div>`;
    let ev, findings;
    try {
      ev = await api("/api/events?source=zeek&limit=600");
    } catch (e) { ev = { items: [], facets: {} }; }
    findings = state.findings.filter((f) => f.engine === "zeek" || f.rule_id.startsWith("zeek:"));
    const streams = {};
    ev.items.forEach((e) => { streams[e.event_id] = (streams[e.event_id] || 0) + 1; });
    const ports = {};
    ev.items.filter((e) => e.event_id === "conn").forEach((e) => {
      const p = e.fields["id.resp_p"];
      ports[p] = (ports[p] || 0) + 1;
    });
    const topPorts = Object.entries(ports).sort((a, b) => b[1] - a[1]).slice(0, 8);
    const peers = {};
    ev.items.forEach((e) => {
      const k = e.fields["id.resp_h"];
      if (k) peers[k] = (peers[k] || 0) + 1;
    });
    const topPeers = Object.entries(peers).sort((a, b) => b[1] - a[1]).slice(0, 8);

    view.innerHTML = `
      <div class="view-inner">
        <div class="grid g-kpi">
          ${kpiCard({ label: "Zeek records", value: ev.items.length, icon: "network", accent: "accent-blue", meta: `<span class="muted">${Object.keys(streams).length} log streams</span>` })}
          ${kpiCard({ label: "Network findings", value: findings.length, icon: "findings", accent: "accent-danger", meta: `<span class="muted">beacons · exfil · fan-out</span>` })}
          ${kpiCard({ label: "Unique peers", value: Object.keys(peers).length, icon: "globe", accent: "accent-violet", meta: `<span class="muted">remote hosts contacted</span>` })}
          ${kpiCard({ label: "Sensors", value: "conn/dns/ssl", icon: "layers", accent: "accent-ok", meta: `<span class="muted">notice · files · smb</span>` })}
        </div>
        <div class="grid g-2-1">
          <section class="card">
            <div class="card-h"><h3>Log stream volume</h3><div class="spacer"></div><span class="sub">parsed from real Zeek logs</span></div>
            <div class="card-b"><div id="zw-chart"></div></div>
          </section>
          <section class="card">
            <div class="card-h"><h3>Top destination ports</h3></div>
            <div class="card-b"><div class="bars" id="zw-ports"></div></div>
          </section>
        </div>
        <div class="grid g-1-1-1">
          <section class="card"><div class="card-h"><h3>Top peers</h3></div><div class="card-b"><div class="bars" id="zw-peers"></div></div></section>
          <section class="card"><div class="card-h"><h3>Network findings</h3></div>
            <div class="card-b tight"><div class="feed" id="zw-feed"></div></div></section>
          <section class="card"><div class="card-h"><h3>Zeek notices</h3><span class="sub">engine-authored</span></div>
            <div class="card-b tight"><div class="tbl-wrap"><table class="tbl"><thead><tr><th>Notice</th><th class="num">Hits</th></tr></thead>
            <tbody>${findings.filter((f) => f.rule_id.startsWith("zeek:notice")).map((f) => `<tr><td class="mono small">${esc(f.subject)}</td><td class="num">${f.evidence.occurrences || 1}</td></tr>`).join("") || `<tr><td colspan="2"><div class="empty">${t("no_data")}</div></td></tr>`}</tbody>
            </table></div></div></section>
        </div>
        <section class="card">
          <div class="card-h"><h3>Live connection log</h3><span class="sub">newest 60 conn records</span></div>
          <div class="card-b tight"><div class="tbl-wrap"><table class="tbl">
            <thead><tr><th>${t("time")}</th><th>Source</th><th>Destination</th><th>Port</th><th>Proto</th><th>Duration</th><th class="num">Bytes out</th><th class="num">Bytes in</th></tr></thead>
            <tbody>${ev.items.filter((e) => e.event_id === "conn").slice(0, 60).map((e) => `<tr>
              <td class="mono small">${time(e.ts)}</td>
              <td class="mono small">${esc(e.fields["id.orig_h"] || "")}</td>
              <td class="mono small">${esc(e.fields["id.resp_h"] || "")}</td>
              <td class="mono small">${esc(e.fields["id.resp_p"] || "")}</td>
              <td class="mono small">${esc(e.fields.proto || "")}</td>
              <td class="mono small">${Number(e.fields.duration || 0).toFixed(1)}s</td>
              <td class="num small">${compact(Number(e.fields.orig_bytes || 0))}</td>
              <td class="num small">${compact(Number(e.fields.resp_bytes || 0))}</td>
            </tr>`).join("") || `<tr><td colspan="8"><div class="empty">${t("no_data")}</div></td></tr>`}</tbody>
          </table></div></div>
        </section>
      </div>`;

    const entries = Object.entries(streams).sort((a, b) => b[1] - a[1]);
    barChart($("#zw-chart"), {
      values: entries.map((x) => x[1]), labels: entries.map((x) => x[0]),
      colors: entries.map((x, i) => BSO.PALETTE[i % 8]), height: 190, format: num,
    });
    const maxPort = Math.max(1, ...topPorts.map((x) => x[1]));
    $("#zw-ports").innerHTML = topPorts.map(([p, v]) => `
      <div class="row"><div style="grid-column:1/-1">
        <div class="label"><span class="mono">:${esc(p)} ${portName(p)}</span><span class="v">${v}</span></div>
        <div class="track"><div class="fill" style="width:${clamp((v / maxPort) * 100, 4, 100)}%"></div></div></div></div>`).join("") || `<div class="empty">${t("no_data")}</div>`;
    const maxPeer = Math.max(1, ...topPeers.map((x) => x[1]));
    $("#zw-peers").innerHTML = topPeers.map(([p, v]) => `
      <div class="row"><div style="grid-column:1/-1">
        <div class="label"><span class="mono">${esc(p)}</span><span class="v">${v}</span></div>
        <div class="track"><div class="fill" style="width:${clamp((v / maxPeer) * 100, 4, 100)}%;background:linear-gradient(90deg,#7b61ff,#c13bff)"></div></div></div></div>`).join("") || `<div class="empty">${t("no_data")}</div>`;
    renderFeed($("#zw-feed"), findings.slice(0, 8));
  }

  function portName(p) {
    const map = { "53": "dns", "88": "kerberos", "135": "rpc", "139": "netbios", "389": "ldap", "443": "https",
      "445": "smb", "80": "http", "8443": "https-alt", "3389": "rdp", "5985": "winrm", "22": "ssh", "123": "ntp" };
    return map[String(p)] ? `<span class="faint">${map[String(p)]}</span>` : "";
  }

  // ------------------------------------------------------------ telemetry
  async function renderTelemetry() {
    const view = $("#view");
    view.innerHTML = `<div class="view-inner">${skeleton()}</div>`;
    let data;
    try { data = await api("/api/events?limit=250"); } catch (e) { data = { items: [], facets: {} }; }
    const sources = data.facets.source || {};
    view.innerHTML = `
      <div class="view-inner">
        <div class="grid g-2-1">
          <section class="card">
            <div class="card-h"><h3>Events by source</h3><div class="spacer"></div><span class="pill mono">${num(data.total)} normalised</span></div>
            <div class="card-b"><div id="tm-chart"></div></div>
          </section>
          <section class="card">
            <div class="card-h"><h3>Source split</h3></div>
            <div class="card-b"><div class="donut-wrap"><div id="tm-donut" style="position:relative"></div><div class="legend-list" id="tm-legend"></div></div></div>
          </section>
        </div>
        <section class="card">
          <div class="card-h"><h3>Event stream</h3><span class="sub">verbatim normalised records with their source offset</span></div>
          <div class="card-b tight"><div class="tbl-wrap"><table class="tbl">
            <thead><tr><th>${t("time")}</th><th>Source</th><th>Channel</th><th>Event</th><th>Host</th><th>Message</th><th>Origin</th></tr></thead>
            <tbody id="tm-rows"></tbody>
          </table></div></div>
        </section>
      </div>`;
    const entries = Object.entries(sources).sort((a, b) => b[1] - a[1]);
    barChart($("#tm-chart"), {
      values: entries.map((x) => x[1]), labels: entries.map((x) => x[0]), height: 180,
      colors: entries.map((_, i) => BSO.PALETTE[i % 8]),
    });
    donutChart($("#tm-donut"), {
      segments: entries.map(([k, v], i) => ({ label: k, value: v, color: BSO.PALETTE[i % 8] })),
      centerValue: compact(data.total), centerLabel: "events", size: 132,
    });
    $("#tm-legend").innerHTML = entries.map(([k, v], i) =>
      `<div class="row"><span class="swatch" style="background:${BSO.PALETTE[i % 8]}"></span><span class="n">${esc(k)}</span><span class="v">${num(v)}</span></div>`).join("");
    $("#tm-rows").innerHTML = data.items.slice(0, 180).map((e) => `
      <tr><td class="mono small nowrap">${time(e.ts, true)}</td>
      <td><span class="tag" style="background:${BSO.PALETTE[(Object.keys(sources).indexOf(e.source) + 8) % 8]}18;color:${BSO.PALETTE[(Object.keys(sources).indexOf(e.source) + 8) % 8]}">${esc(e.source)}</span></td>
      <td class="mono small">${esc(e.channel)}</td>
      <td class="mono small">${esc(e.event_id)}</td>
      <td class="mono small">${esc(e.host || "—")}</td>
      <td class="small truncate" style="max-width:460px" title="${esc(e.message)}">${esc(e.message.slice(0, 160))}</td>
      <td class="mono small faint">${esc((e.origin || "").split("/").pop())}:${e.line}</td></tr>`).join("")
      || `<tr><td colspan="7"><div class="empty">${t("no_data")}</div></td></tr>`;
  }

  // ---------------------------------------------------------------- rules
  async function renderRules() {
    const view = $("#view");
    view.innerHTML = `<div class="view-inner">${skeleton()}</div>`;
    let data;
    try { data = await api("/api/rules"); } catch (e) { data = { sigma: { items: [], count: 0 }, yara: { files: [], count: 0 } }; }
    const sigma = data.sigma.items || [];
    const yara = data.yara || {};
    const yaraDirs = {};
    (yara.files || []).forEach((f) => {
      const parts = f.split("/");
      const dir = parts.slice(0, 4).join("/");
      yaraDirs[dir] = (yaraDirs[dir] || 0) + 1;
    });
    view.innerHTML = `
      <div class="view-inner">
        <div class="grid g-kpi">
          ${kpiCard({ label: "Sigma rules", value: sigma.length, icon: "layers", accent: "accent-violet", meta: `<span class="muted">SigmaHQ · DRL 1.1</span>` })}
          ${kpiCard({ label: "YARA files", value: yara.count || 0, icon: "rules", accent: "accent-blue", meta: `<span class="muted">${(yara.compiled || {}).rules || 0} rules compiled</span>` })}
          ${kpiCard({ label: "YARA rule families", value: Object.keys(yaraDirs).length, icon: "file", accent: "accent-ok", meta: `<span class="muted">builtin + community</span>` })}
          ${kpiCard({ label: "Parse failures", value: (data.sigma.skipped || []).length, icon: "alert", accent: "accent-danger", meta: `<span class="muted">reported, never hidden</span>` })}
        </div>
        <div class="grid g-2-1">
          <section class="card">
            <div class="card-h"><h3>Sigma rule inventory</h3><span class="sub">filtered live from the loaded pack</span></div>
            <div class="card-b">
              <div class="search">${icon("search", 14)}<input id="r-q" placeholder="Filter by title, ATT&CK tag or path…"></div>
              <div style="height:10px"></div>
              <div class="tbl-wrap" style="max-height:520px;overflow-y:auto"><table class="tbl">
                <thead><tr><th>Title</th><th>Level</th><th>ATT&amp;CK</th><th>Logsource</th></tr></thead>
                <tbody id="r-rows"></tbody>
              </table></div>
            </div>
          </section>
          <section class="card">
            <div class="card-h"><h3>YARA rule files</h3><span class="sub">compiled at boot</span></div>
            <div class="card-b">
              <div class="bars">${Object.entries(yaraDirs).map(([d, v], i) => `
                <div class="row"><div style="grid-column:1/-1">
                  <div class="label"><span class="mono small">${esc(d)}</span><span class="v">${v}</span></div>
                  <div class="track"><div class="fill" style="width:${clamp((v / Math.max(...Object.values(yaraDirs), 1)) * 100, 4, 100)}%;background:linear-gradient(90deg,${BSO.PALETTE[i % 8]},#7b61ff)"></div></div>
                </div></div>`).join("") || `<div class="empty">${t("no_data")}</div>`}</div>
            </div>
          </section>
        </div>
      </div>`;
    const draw = (q = "") => {
      const items = sigma.filter((r) => !q || `${r.title} ${r.path} ${(r.techniques || []).join(" ")}`.toLowerCase().includes(q)).slice(0, 240);
      $("#r-rows").innerHTML = items.map((r) => `
        <tr><td><span class="cell-main">${esc(r.title)}</span><div class="cell-sub mono">${esc(r.path)}</div></td>
        <td><span class="sev ${r.severity}">${r.severity}</span></td>
        <td class="mono small">${(r.techniques || []).map((x) => `<span class="tag">${esc(x)}</span>`).join(" ") || "—"}</td>
        <td class="mono small">${esc(Object.entries(r.logsource || {}).map(([k, v]) => `${k}:${v}`).join(" "))}</td></tr>`).join("")
        || `<tr><td colspan="4"><div class="empty">${t("no_data")}</div></td></tr>`;
    };
    draw();
    $("#r-q").oninput = debounce((ev) => draw(ev.target.value.toLowerCase().trim()), 200);
  }

  // ----------------------------------------------------------------- scan
  function renderScan() {
    const view = $("#view");
    view.innerHTML = `
      <div class="view-inner">
        <section class="card">
          <div class="card-h"><h3>${t("nav_scan")}</h3><span class="sub">Defender · YARA · ClamAV executed on a real path</span></div>
          <div class="card-b">
            <div class="toolbar">
              <div class="search" style="flex:1;min-width:320px">${icon("file", 14)}<input id="scan-path" placeholder="Absolute path to a file or folder on the host…" value="${esc((window.__socLastScanPath || ""))}"></div>
              <button class="btn primary" id="scan-go">${icon("play", 13)} Scan</button>
              <button class="btn" id="scan-sample">Scan built-in EICAR sample</button>
            </div>
            <div class="small muted" style="margin-top:9px">Engines that cannot run are reported as <span class="state not_installed">not installed</span> rather than omitted.</div>
          </div>
        </section>
        <div id="scan-result"></div>
      </div>`;
    const run = async (targets) => {
      const host = $("#scan-result");
      host.innerHTML = `<section class="card"><div class="card-b"><div class="toolbar"><div class="spin"></div><span class="muted">Executing engines…</span></div></div></section>`;
      try {
        const res = await api("/api/scan", { method: "POST", body: { targets } });
        host.innerHTML = `
          <section class="card">
            <div class="card-h"><h3>Consensus verdict</h3><div class="spacer"></div>
              <span class="sev ${res.verdict === "malicious" ? "critical" : res.verdict === "clean" ? "low" : "info"}">${esc(res.verdict)}</span></div>
            <div class="card-b">
              <div class="hd-strip">
                <div class="hd-cell"><span class="k">Target(s)</span><span class="v mono small">${res.targets.map(esc).join("<br>")}</span></div>
                <div class="hd-cell"><span class="k">Engines executed</span><span class="v">${res.engines_executed}</span></div>
                <div class="hd-cell"><span class="k">Engines flagged</span><span class="v">${res.engines_flagged}</span></div>
                <div class="hd-cell"><span class="k">Not installed</span><span class="v mono small">${res.engines_not_installed.join(", ") || "—"}</span></div>
              </div>
              <div style="height:12px"></div>
              <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Engine</th><th>State</th><th>Version</th><th class="num">Findings</th><th class="num">Duration</th><th>Command</th></tr></thead>
              <tbody>${res.results.map((r) => `<tr><td><span class="cell-main">${esc(r.engine_name)}</span></td>
                <td><span class="state ${r.state}">${r.state.replace("_", " ")}</span></td>
                <td class="mono small">${esc(r.version || "—")}</td>
                <td class="num">${r.findings_out}</td><td class="num">${r.duration_ms} ms</td>
                <td class="mono small truncate" style="max-width:320px">${esc(r.command || "—")}</td></tr>`).join("")}</tbody></table></div>
            </div>
          </section>
          ${res.findings.length ? `<section class="card"><div class="card-h"><h3>Matches</h3></div><div class="card-b tight">
            <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Severity</th><th>Rule</th><th>Engine</th><th>Subject</th></tr></thead>
            <tbody>${res.findings.map((f) => `<tr class="clickable" data-id="${f.id}"><td><span class="sev ${f.severity}">${f.severity}</span></td>
              <td>${esc(f.rule_name)}</td><td class="mono small">${esc(f.engine)}</td><td class="mono small">${esc(f.subject)}</td></tr>`).join("")}</tbody></table></div>
          </div></section>` : ""}`;
        $$("#scan-result tr[data-id]").forEach((tr) => { tr.onclick = () => openFinding(tr.dataset.id); });
        await refreshCore();
      } catch (err) {
        host.innerHTML = `<section class="card"><div class="card-b"><div class="empty">${esc(String(err.message))}</div></div></section>`;
      }
    };
    $("#scan-go").onclick = () => {
      const p = $("#scan-path").value.trim();
      if (!p) { toast("Enter a real path on the host", "err"); return; }
      window.__socLastScanPath = p;
      run([p]);
    };
    $("#scan-sample").onclick = () => {
      const p = state.overview && state.overview.sample_dir ? state.overview.sample_dir : "/home/user/BECETTI-SECURITY/soc/samples/files/EICAR.com";
      $("#scan-path").value = p;
      run([p]);
    };
  }


  // ------------------------------------------------------------- contract
  const STATUS_ORDER = ["critical", "high", "medium", "low", "info"];

  function catName(num) {
    const c = (state.catalog && state.catalog.categories && state.catalog.categories[num]) || {};
    return state.lang === "ar" ? (c.ar || c.en || `#${num}`) : (c.en || `#${num}`);
  }

  function statusTag(eff) {
    const map = { host: "host", ok: "ok", "in-app": "in-app", planned: "planned",
                  not_installed: "not_installed", error: "error", degraded: "degraded",
                  deferred: "deferred" };
    const cls = map[eff] || "planned";
    const label = eff === "not_installed" ? (state.lang === "ar" ? "غير مثبّت" : "not installed")
      : eff === "in-app" ? (state.lang === "ar" ? "داخل التطبيق" : "in-app")
      : eff === "ok" ? (state.lang === "ar" ? "منفّذ" : "executed")
      : eff;
    return `<span class="tag ${cls}">${esc(label)}</span>`;
  }

  function filteredItems() {
    const data = state.catalog;
    if (!data) return [];
    const f = state.catalogFilter;
    const q = f.q.trim().toLowerCase();
    return data.items.filter((row) => {
      if (f.status === "host" && !["ok", "degraded", "not_installed", "error"].includes(row.effective)) return false;
      if (f.status === "blocked" && !["not_installed", "error"].includes(row.effective)) return false;
      if (f.status === "in-app" && row.effective !== "in-app") return false;
      if (f.status === "planned" && row.effective !== "planned") return false;
      if (!q) return true;
      return [row.number, row.cls, row.name_en, row.name_ar, row.engine_id, row.service,
              row.deps.join(" "), row.note].join(" ").toLowerCase().includes(q);
    });
  }

  function kpiTile({ label, value, suffix = "", hint = "", tone = "" }) {
    return `<div class="kpi-tile ${tone}">
      <div class="lbl">${esc(label)}</div>
      <div class="num2">${typeof value === "number" ? num(value) : esc(value)}${suffix ? `<small>${esc(suffix)}</small>` : ""}</div>
      <div class="hint2">${esc(hint)}</div>
    </div>`;
  }

  function renderContract() {
    const view = $("#view");
    const data = state.catalog;
    if (!data) { view.innerHTML = `<div class="view-inner"><div class="contract">${skeleton()}</div></div>`; return; }
    const s = data.summary;
    const rows = filteredItems();
    view.innerHTML = `
      <div class="view-inner contract">
        <div class="grid-kpi">
          ${kpiTile({ label: t("contract_rows"), value: s.total, suffix: "/ 150",
                      hint: `${s.host} ${t("host_engines")} · ${s.in_app} ${t("in_app_engines")} · ${s.planned} ${t("planned_engines")}` })}
          ${kpiTile({ label: t("executed_now"), value: s.executed, suffix: "/ " + s.host,
                      tone: "good", hint: `${s.host_coverage}% ${t("host_coverage")}` })}
          ${kpiTile({ label: t("blocked_now"), value: s.blocked, tone: s.blocked ? "warn" : "good",
                      hint: (data.items.filter((r) => r.effective === "not_installed").map((r) => r.runtime && r.runtime.install_hint).filter(Boolean)[0] || "—").slice(0, 74) })}
          ${kpiTile({ label: t("contract_coverage"), value: s.contract_coverage, suffix: "%",
                      hint: `${s.executed} / ${s.total} rows execute real code` })}
        </div>

        <div class="panel">
          <div class="panel-h"><h3>${t("coverage_gap")}</h3><div class="sp"></div>
            <span class="small" style="color:var(--c-muted)">${t("host_engines")} / ${t("in_app_engines")} / ${t("planned_engines")}</span></div>
          <div class="panel-b"><div class="cat-bars">${Object.values(data.categories).map((c, i) => {
            const cat = s.by_category[String(c.number)] || { total: 15, host: 0, in_app: 0, planned: 0, reconstructed: 0 };
            const pct = Math.round(100 * cat.host / Math.max(1, cat.total));
            return `<div class="cat-row">
              <div class="nm">${esc(state.lang === "ar" ? c.ar : c.en)} <span>· ${cat.total}${cat.reconstructed ? " · " + t("not_specified") : ""}</span></div>
              <div class="track" title="${cat.host} host / ${cat.in_app} in-app / ${cat.planned} planned">
                <div class="seg host" style="width:${(100 * cat.host) / cat.total}%"></div>
                <div class="seg app" style="width:${(100 * cat.in_app) / cat.total}%"></div>
                <div class="seg plan" style="width:${(100 * cat.planned) / cat.total}%"></div>
              </div>
              <div class="pct">${cat.host}/${cat.total}</div>
            </div>`;
          }).join("")}</div></div>
        </div>

        <div class="panel">
          <div class="panel-h">
            <h3>${t("matrix")}</h3>
            <div class="sp"></div>
            <div class="filters">
              <input type="search" id="cat-q" placeholder="${esc(t("search"))}" value="${esc(state.catalogFilter.q)}">
              ${[["all", t("all")], ["host", t("host_engines")], ["blocked", t("blocked_now")],
                 ["in-app", t("in_app_engines")], ["planned", t("planned_engines")]].map(([k, lbl]) =>
                `<button class="chip" data-st="${k}" aria-pressed="${state.catalogFilter.status === k}">${esc(lbl)}</button>`).join("")}
            </div>
          </div>
          <div class="panel-b" style="padding:0">
            <div class="mtx-wrap"><table class="mtx">
              <thead><tr>
                <th>#</th><th>${t("class_col")}</th><th>${t("category_col")}</th>
                <th>${t("status_col")}</th><th>${t("deps_col")}</th><th class="num">${t("findings_col")}</th>
                <th>${t("runtime_col")}</th>
              </tr></thead>
              <tbody>${rows.map((r) => `<tr class="clickable" data-item="${r.id}">
                <td class="n">${String(r.number).padStart(3, "0")}</td>
                <td><span class="cls">${esc(r.cls)}</span>
                  <div class="nm2"><small>${esc(state.lang === "ar" ? r.name_ar : r.name_en)}${r.reconstructed ? " · " + esc(t("not_specified")) : ""}</small></div></td>
                <td class="deps">${esc(catName(r.category))}</td>
                <td>${statusTag(r.effective)}</td>
                <td class="deps">${r.deps.map(esc).join(" · ")}</td>
                <td class="num">${r.findings || "—"}</td>
                <td class="deps">${r.runtime ? `${r.runtime.duration_ms} ms · ${esc((r.runtime.detail || "").slice(0, 58))}` : "—"}</td>
              </tr>`).join("") || `<tr><td colspan="7" style="padding:18px;color:var(--c-muted)">${esc(t("no_data"))}</td></tr>`}</tbody>
            </table></div>
          </div>
        </div>
        <div class="small" style="color:var(--c-muted);margin-top:10px">
          ${esc(state.lang === "ar"
            ? "كل صف يعرض ما يثبته المضيف فعليًا: المحركات التي لا تستطيع العمل تظهر «غير مثبّت» مع خطوات التثبيت ولا تنتج أي اكتشاف."
            : "Every row reports what the host can prove. Engines that cannot run are marked not installed with an install hint and produce zero findings.")}
        </div>
      </div>`;
    $("#cat-q").oninput = debounce((ev) => {
      state.catalogFilter.q = ev.target.value;
      renderContract();
    }, 250);
    $$(".contract .chip").forEach((b) => {
      b.onclick = () => { state.catalogFilter.status = b.dataset.st; renderContract(); };
    });
    $$("tr[data-item]").forEach((tr) => { tr.onclick = () => navigate(`contract/${tr.dataset.item}`); });
  }

  function specPanel(row) {
    const s = row.spec;
    if (!s) return `<div class="panel"><div class="panel-h"><h3>${t("spec")}</h3></div>
      <div class="panel-b"><div class="hintline">${esc(t("no_spec"))}</div></div></div>`;
    const ar = state.lang === "ar";
    const list = (arr) => arr.map((x) => `<li>${esc(x)}</li>`).join("");
    return `<div class="panel">
      <div class="panel-h"><h3>${t("spec")}</h3><div class="sp"></div>
        <span class="tag">${esc(s.platform)}</span>
        <span class="small" style="color:var(--c-muted)">${esc(t("spec_source"))}: ${esc(s.source || "authored")}</span></div>
      <div class="panel-b">
        <div class="hintline">${esc(t("spec_authored"))}</div>
        <div style="height:12px"></div>
        <div class="spec-grid">
          <div>
            <h4>${t("spec_purpose")}</h4>
            <p>${esc(ar && s.purpose_ar ? s.purpose_ar : s.purpose)}</p>
            ${s.purpose_ar && !ar ? `<p class="mono2" style="color:var(--c-muted)">${esc(s.purpose_ar)}</p>` : ""}
            <h4>${t("spec_inputs")}</h4>
            <ul class="spec-list">${list(s.inputs)}</ul>
            <h4>${t("spec_limits")}</h4>
            <ul class="spec-list">${list(s.limits)}</ul>
          </div>
          <div>
            <h4>${t("spec_detections")}</h4>
            <div class="mtx-wrap"><table class="mtx"><thead><tr>
              <th>${t("rule")}</th><th>${t("severity")}</th><th>${t("spec_detections")}</th></tr></thead>
              <tbody>${s.detections.map((d) => `<tr>
                <td class="mono2">${esc(d.rule_id)}</td>
                <td><span class="sevdot ${esc(d.severity)}"><i></i>${esc(d.severity)}</span></td>
                <td>${esc(d.condition)}</td></tr>`).join("")}</tbody></table></div>
            <h4>${t("spec_acceptance")}</h4>
            <ul class="spec-list">${list(s.acceptance)}</ul>
          </div>
        </div>
      </div>
    </div>`;
  }

  function renderContractItem(itemId) {
    const view = $("#view");
    const data = state.catalog;
    if (!data) { view.innerHTML = `<div class="view-inner"><div class="contract">${skeleton()}</div></div>`; return; }
    const row = data.items.find((r) => r.id === itemId);
    if (!row) { view.innerHTML = `<div class="view-inner contract"><div class="panel"><div class="panel-b">${esc(t("no_data"))}</div></div></div>`; return; }
    const rt = row.runtime;
    const sev = Object.entries(row.by_severity || {}).sort((a, b) => STATUS_ORDER.indexOf(a[0]) - STATUS_ORDER.indexOf(b[0]));
    const maxSev = Math.max(1, ...sev.map((x) => x[1]));
    view.innerHTML = `
      <div class="view-inner contract">
        <button class="btn2" id="c-back">← ${t("back")}</button>
        <div class="panel">
          <div class="panel-h">
            <h3>${String(row.number).padStart(3, "0")} · ${esc(row.cls)}</h3>
            <div class="sp"></div>
            ${statusTag(row.effective)}
            ${row.reconstructed ? `<span class="tag reconstructed">${esc(t("not_specified"))}</span>` : ""}
          </div>
          <div class="panel-b">
            <div class="detail-h">
              <span class="big">${esc(state.lang === "ar" ? row.name_ar : row.name_en)}</span>
              <span class="small" style="color:var(--c-muted)">${esc(catName(row.category))}</span>
            </div>
            <div style="height:12px"></div>
            <div class="kv">
              <span class="k2">${t("spec_note")}</span><span class="v2 mono2">${row.id} · #${row.number}</span>
              <span class="k2">${t("status_col")}</span><span class="v2">${esc(row.status)} → <b>${esc(row.effective)}</b></span>
              <span class="k2">${t("deps_col")}</span><span class="v2 mono2">${row.deps.map(esc).join(" · ")}</span>
              <span class="k2">Engine id</span><span class="v2 mono2">${esc(row.engine_id || "—")}</span>
              <span class="k2">${t("in_app_engines")}</span><span class="v2 mono2">${esc(row.service || "—")}</span>
              <span class="k2">Note</span><span class="v2">${esc(row.note || "—")}</span>
            </div>
            ${rt ? `<div class="hintline ${rt.state === "ok" ? "ok" : rt.state === "not_installed" || rt.state === "error" ? "err" : ""}">
                <b>${esc(t("runtime_col"))}:</b> ${esc(rt.state)} · ${rt.duration_ms} ms ·
                ${esc(String(rt.records_in))} observations · ${rt.findings} findings<br>
                <span class="mono2">${esc(rt.detail || "")}</span>
                ${rt.install_hint ? `<div style="margin-top:6px"><b>${esc(t("install_hint"))}:</b> <span class="mono2">${esc(rt.install_hint)}</span></div>` : ""}
                ${rt.command ? `<div style="margin-top:4px"><b>Command:</b> <span class="mono2">${esc(rt.command)}</span></div>` : ""}
              </div>` : `<div class="hintline">${esc(t("no_runtime"))}</div>`}
          </div>
        </div>

        ${specPanel(row)}

        <div class="panel">
          <div class="panel-h"><h3>${t("findings_col")}</h3><div class="sp"></div>
            <span class="small" style="color:var(--c-muted)">${row.findings} total</span></div>
          <div class="panel-b">
            <div class="sev-bars">
              ${sev.length ? sev.map(([k, v]) => `<div class="r">
                  <div class="sevdot ${k}"><i></i>${esc(k)}</div>
                  <div class="b" style="width:${Math.round(100 * v / maxSev)}%;background:${SEV[k] || "#3B82F6"}"></div>
                  <div class="mono2" style="color:var(--c-muted)">${v}</div></div>`).join("")
                : `<div class="small" style="color:var(--c-muted)">${esc(t("no_data"))}</div>`}
            </div>
            ${row.engine_id ? `<div style="display:flex;gap:10px;margin-top:14px;flex-wrap:wrap">
              <button class="btn2" id="c-run" ${["not_installed", "not_ready"].includes(row.effective) ? "disabled" : ""}>
                ▶ ${t("run_now")}</button>
              <button class="btn2" id="c-findings">${t("findings_col")} →</button>
            </div><div id="c-run-out" style="margin-top:12px"></div>` : ""}
          </div>
        </div>
      </div>`;
    $("#c-back").onclick = () => navigate("contract");
    const findingsBtn = $("#c-findings");
    if (findingsBtn) findingsBtn.onclick = () => { state.engineFilter = row.engine_id; navigate("findings"); };
    const runBtn = $("#c-run");
    if (runBtn) runBtn.onclick = async () => {
      const out = $("#c-run-out");
      runBtn.disabled = true;
      out.innerHTML = `<div class="toolbar"><div class="spin"></div><span class="muted">${esc(t("run_result"))}…</span></div>`;
      try {
        const res = await api(`/api/catalog/${row.id}/run`, { method: "POST", body: {} });
        const r = res.result;
        out.innerHTML = `<div class="hintline ${r.state === "ok" ? "ok" : "err"}">
          <b>${esc(r.engine_name)}</b> · ${esc(r.state)} · ${r.duration_ms} ms · ${r.records_in} observations · ${res.findings.length} findings
          <div class="mono2" style="margin-top:5px">${esc(r.detail || r.error || "")}</div></div>
          ${res.findings.length ? `<div class="mtx-wrap" style="max-height:320px;margin-top:10px"><table class="mtx">
            <thead><tr><th>Severity</th><th>Rule</th><th>Subject</th><th>Source</th></tr></thead>
            <tbody>${res.findings.map((f) => `<tr class="clickable" data-fid="${f.id}">
              <td><span class="sevdot ${f.severity}"><i></i>${esc(f.severity)}</span></td>
              <td>${esc(f.rule_name)}</td><td class="mono2">${esc(f.subject).slice(0, 70)}</td>
              <td class="mono2">${esc((f.source_ref && (f.source_ref.origin || "")) + (f.source_ref && f.source_ref.line ? ":" + f.source_ref.line : ""))}</td>
            </tr>`).join("")}</tbody></table></div>` : ""}`;
        $$("#c-run-out tr[data-fid]").forEach((tr) => { tr.onclick = () => openFinding(tr.dataset.fid); });
        await refreshCore();
        renderNav();
      } catch (err) {
        out.innerHTML = `<div class="hintline err">${esc(String(err.message))}</div>`;
      } finally {
        runBtn.disabled = false;
      }
    };
  }

  function skeleton() {
    return `<div class="grid g-kpi">${Array.from({ length: 4 }).map(() => `<div class="card"><div class="card-b"><div class="skel" style="height:74px"></div></div></div>`).join("")}</div>
      <div class="card"><div class="card-b"><div class="skel" style="height:190px"></div></div></div>
      <div class="card"><div class="card-b"><div class="skel" style="height:150px"></div></div></div>`;
  }

  // ---------------------------------------------------------------- data
  async function refreshCore() {
    const [ov, en, cat] = await Promise.all([
      api("/api/overview").catch(() => null),
      api("/api/engines").catch(() => null),
      api("/api/catalog").catch(() => null),
    ]);
    if (cat) state.catalog = cat;
    if (ov) {
      state.overview = ov;
      state.engines = ov.engines || [];
      state.health = ov.engine_health;
      state.spark.risk.push(ov.kpis.risk);
      state.spark.findings.push(ov.kpis.open_findings);
      state.spark.events.push(ov.kpis.events);
      ["risk", "findings", "events"].forEach((k) => { if (state.spark[k].length > 60) state.spark[k].shift(); });
      $("#risk-pill").textContent = `RISK ${ov.kpis.risk}/100`;
      if ($("#rail-version")) $("#rail-version").textContent = state.version || "1.3.0";
      const ep = $("#eng-pill");
      if (ep) ep.textContent = `${ov.kpis.engines_ok}/${ov.kpis.engines_total} ${t("u_engines_short")}`;
      $("#rail-sensors").textContent = `${ov.kpis.engines_ok}/${ov.kpis.engines_total}`;
      $("#rail-sweeps").textContent = ov.kpis.sweeps;
      const up = (Date.now() - new Date(ov.started_at).getTime()) / 1000;
      $("#rail-uptime").textContent = up > 3600 ? `${(up / 3600).toFixed(1)}h` : `${Math.max(1, Math.round(up / 60))}m`;
      $("#page-sub").textContent = `${num(ov.kpis.events)} events · ${ov.kpis.sweeps} sweeps`;
    }
    if (en && en.items) {
      state.engines = en.items;
      state.health = en.health;
    }
    const fd = await api("/api/findings?limit=400").catch(() => null);
    if (fd) state.findings = fd.items;
    if (!state.ruleCounts.sigma) {
      const rd = await api("/api/rules").catch(() => null);
      if (rd) state.ruleCounts = { sigma: (rd.sigma || {}).count || 0, yara: (rd.yara || {}).count || 0 };
    }
    updateBadges();
  }

  function bindChrome() {
    $("#btn-theme").onclick = () => {
      state.theme = state.theme === "dark" ? "light" : "dark";
      localStorage.setItem("becetti.theme", state.theme);
      applyTheme();
      $("#btn-theme").innerHTML = icon(state.theme === "dark" ? "sun" : "moon");
      render();
    };
    $("#btn-lang").onclick = () => {
      state.lang = state.lang === "en" ? "ar" : "en";
      localStorage.setItem("becetti.lang", state.lang);
      applyLang();
      shell();
      bindChrome();
      renderNav();
      render();
    };
    $("#btn-sweep").onclick = async () => {
      const btn = $("#btn-sweep");
      btn.disabled = true;
      btn.innerHTML = `<div class="spin"></div><span>${t("sweep")}</span>`;
      try {
        await api("/api/sweep", { method: "POST" });
        await refreshCore();
        render();
        toast("Sweep complete", "ok");
      } catch (err) { toast(String(err.message), "err"); }
      btn.disabled = false;
      btn.innerHTML = `${icon("refresh", 14)}<span>${t("sweep")}</span>`;
    };
    if ($("#btn-qsearch")) {
      $("#btn-qsearch").onclick = () => {
        $("#cmdk").classList.add("open");
        $("#cmdk-input").focus();
      };
    }
    $("#overlay").onclick = closeDrawer;
    $("#drawer-close").onclick = closeDrawer;
    window.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") { closeDrawer(); $("#cmdk").classList.remove("open"); }
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        $("#cmdk").classList.add("open");
        $("#cmdk-input").focus();
      }
    });
    // command palette
    const opts = [
      ...NAV.flatMap((g) => g.items.map((i) => ({ label: t(i.label), route: i.id }))),
      ...ENGINES.map((e) => ({ label: `${t("nav_engines")} — ${e.name}`, route: `engine/${e.id}` })),
    ];
    const drawCmdk = (q = "") => {
      const list = opts.filter((o) => o.label.toLowerCase().includes(q.toLowerCase()));
      $("#cmdk-list").innerHTML = list.map((o, i) => `<div class="opt ${i === 0 ? "sel" : ""}" data-route="${o.route}">${icon("chevron", 12)}<span>${esc(o.label)}</span><small>↵</small></div>`).join("");
      $$("#cmdk-list .opt").forEach((el) => {
        el.onclick = () => { $("#cmdk").classList.remove("open"); navigate(el.dataset.route); };
      });
    };
    drawCmdk();
    $("#cmdk-input").oninput = (ev) => drawCmdk(ev.target.value);
    $("#cmdk-input").onkeydown = (ev) => {
      if (ev.key === "Enter") {
        const first = $("#cmdk-list .opt");
        if (first) { $("#cmdk").classList.remove("open"); navigate(first.dataset.route); }
      }
    };
  }

  function wireLive() {
    const es = subscribe((type) => {
      state.live = true;
      state.lastPulse = Date.now();
      const pill = $("#live-pill");
      if (pill) { pill.className = "pill live"; pill.innerHTML = `<span class="dot"></span><span>${t("live")}</span>`; }
      if (type === "findings" || type === "metrics") {
        clearTimeout(wireLive._t);
        wireLive._t = setTimeout(async () => {
          await refreshCore();
          if (["overview", "findings", "engines", "coverage", "network", "telemetry"].includes(state.route)) render();
        }, 900);
      }
      if (type === "engine") {
        clearTimeout(wireLive._e);
        wireLive._e = setTimeout(async () => {
          const en = await api("/api/engines").catch(() => null);
          if (en) { state.engines = en.items; state.health = en.health; }
          if (state.route === "overview" || state.route === "engines") render();
        }, 700);
      }
    });
    setInterval(() => {
      const pill = $("#live-pill");
      const stale = Date.now() - state.lastPulse > 45000;
      if (pill) {
        pill.className = `pill ${stale ? "gap" : "live"}`;
        pill.innerHTML = `<span class="dot"></span><span>${stale ? t("offline") : t("live")}</span>`;
      }
    }, 5000);
    // Safety net: SSE may be buffered by a proxy — poll lightly as well.
    setInterval(async () => {
      if (Date.now() - state.lastPulse > 45000) {
        await refreshCore().catch(() => {});
        render();
        state.lastPulse = Date.now();
      }
    }, 30000);
    return es;
  }

  // ---------------------------------------------------------------- start
  (async function start() {
    applyTheme();
    applyLang();
    shell();
    bindChrome();
    try { await api("/api/health").then((h) => { state.version = h.version; }).catch(() => {}); } catch (e) { /* offline */ }
    try { await refreshCore(); } catch (e) { /* first paint may race boot */ }
    renderNav();
    render();
    wireLive();
    window.addEventListener("hashchange", () => {
      const r = location.hash.replace(/^#\/?/, "") || "overview";
      if (r !== state.route) { state.route = r; renderNav(); render(); }
    });
    window.addEventListener("resize", debounce(() => { if (state.route === "overview") render(); }, 300));
  })();
})();
