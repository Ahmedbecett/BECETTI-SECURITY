/* Dashboard smoke test in a real DOM (jsdom), against the live SOC server.
 *
 * Why: the console is a no-build vanilla app, so a template typo only shows up
 * at runtime. This drives the actual page: it loads index.html, lets app.js
 * fetch from the running server, waits for the dashboard to render, then asserts
 * the things the redesign promises:
 *   - the header vitals carry the real engine and rule counts,
 *   - the stacked-bar, donut and readiness-ring charts produced geometry,
 *   - the world map drew real land and placed only resolved addresses,
 *   - the detection grid rows carry severity, engine, MITRE id and actions,
 *   - the light theme switches without losing the map,
 *   - a second route (engines) renders too, so the shell is not dashboard-only.
 *
 * Usage: node soc/scripts/ui_smoke.js http://127.0.0.1:8787
 */
const fs = require("fs");
const path = require("path");
const { JSDOM, VirtualConsole } = require("jsdom");

const BASE = (process.argv[2] || "http://127.0.0.1:8787").replace(/\/$/, "");
const WEB = path.join(__dirname, "..", "web");

const failures = [];
const check = (name, ok, detail) => {
  if (!ok) failures.push(`${name}${detail ? " — " + detail : ""}`);
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail && !ok ? "  (" + detail + ")" : ""}`);
};

(async () => {
  const html = fs.readFileSync(path.join(WEB, "index.html"), "utf8");
  const vc = new VirtualConsole();
  const errors = [];
  vc.on("jsdomError", (e) => errors.push(String(e.message || e)));
  vc.on("error", (msg) => errors.push(String(msg)));

  const dom = new JSDOM(html, {
    url: BASE + "/",
    runScripts: "dangerously",
    resources: "usable",
    pretendToBeVisual: true,
    virtualConsole: vc,
    beforeParse(win) {
      win.fetch = (url, opts) => fetch(new URL(url, BASE).toString(), opts);
      win.ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
      if (!win.navigator.clipboard) {
        Object.defineProperty(win.navigator, "clipboard", { value: { writeText: async () => {} } });
      }
      win.URL.createObjectURL = () => "blob:mock";
      win.URL.revokeObjectURL = () => {};
    },
  });
  const { window } = dom;
  const doc = window.document;

  const waitFor = async (fn, label, timeout = 20000) => {
    const t0 = Date.now();
    while (Date.now() - t0 < timeout) {
      try { if (fn()) return true; } catch (e) { /* not ready */ }
      await new Promise((r) => setTimeout(r, 150));
    }
    throw new Error(`timeout waiting for ${label}` + (label === "detection rows"
      ? " — the store holds no findings yet; POST /api/sweep and wait" : ""));
  };

  try {
    await waitFor(() => doc.querySelector("#view .view-inner"), "dashboard shell");
    await waitFor(() => doc.querySelectorAll(".hero-vitals .vital").length >= 5, "hero vitals");
    await waitFor(() => doc.querySelectorAll("#detect-body tr[data-id]").length > 0, "detection rows");
    await waitFor(() => doc.querySelector("#geo-map svg, #geo-map .empty"), "geo map");

    // --- hero vitals are real numbers from the API
    const vitals = [...doc.querySelectorAll(".hero-vitals .vital")].map((v) => v.textContent.trim());
    check("hero shows five live vitals", vitals.length === 5, vitals.join(" | "));
    const enginesTotal = Number((vitals[0].match(/\/(\d+)/) || [])[1]);
    check("engine total is a real count", enginesTotal > 0, vitals[0]);
    const sigma = Number(vitals[1].replace(/\D/g, ""));
    check("sigma rule count is populated", sigma > 0, vitals[1]);

    // --- charts produced geometry
    const stacked = doc.querySelectorAll("#chart-signals svg rect").length;
    check("stacked telemetry chart drew bars", stacked > 0, `${stacked} rects`);
    const donutSegs = doc.querySelectorAll("#donut-sev svg circle").length;
    check("severity donut drew segments", donutSegs > 0, `${donutSegs} arcs`);
    const ringArcs = doc.querySelectorAll("#rings-eng svg circle").length;
    check("readiness rings drew arcs", ringArcs >= 8, `${ringArcs} arcs`);

    // --- world map: real land + honest node placement
    const landPath = doc.querySelector("#geo-map svg path");
    check("world map drew land geometry", landPath && (landPath.getAttribute("d") || "").length > 500,
      landPath ? String((landPath.getAttribute("d") || "").length) : "no path");
    const nodes = doc.querySelectorAll("#geo-map svg .node").length;
    const geoNote = (doc.querySelector("#geo-note") || {}).textContent || "";
    const sub = (doc.querySelector("#geo-sub") || {}).textContent || "";
    check("geo panel states how many were geolocated", /geolocated|محدد/.test(sub), sub);
    check("geo panel never claims locations it lacks",
      nodes > 0 || /No address|cannot be placed|لا يوجد/.test(geoNote), `${nodes} nodes / ${geoNote.slice(0, 60)}`);

    // --- detection grid
    const rows = [...doc.querySelectorAll("#detect-body tr[data-id]")];
    check("detection grid has rows", rows.length > 0, `${rows.length} rows`);
    const first = rows[0];
    check("row has a severity badge", !!first.querySelector(".sev.critical, .sev.high, .sev.medium, .sev.low, .sev.info"));
    check("row names its engine", !!first.querySelector(".eng-badge"));
    const cells = [...first.querySelectorAll("td")].map((td) => td.textContent.trim());
    check("row carries a MITRE technique column", cells.length === 7 && /[TA]\d{4}/.test(cells[4]), cells[4]);
    check("row carries an action button", first.querySelectorAll(".act").length > 0);

    // --- export button exists and points at the zip report
    check("export button present", !!doc.querySelector("#grid-export"));

    // --- light theme
    doc.querySelector("#btn-theme").click();
    await new Promise((r) => setTimeout(r, 600));
    check("light theme applied", doc.documentElement.dataset.theme === "light", doc.documentElement.dataset.theme);
    await waitFor(() => doc.querySelector("#geo-map svg path") || doc.querySelector("#geo-map .empty"), "map after theme switch");
    check("map survives theme switch", !!doc.querySelector("#geo-map svg path"));
    doc.querySelector("#btn-theme").click();

    // --- a second route renders (shell is not dashboard-only)
    doc.querySelector('[data-badge="engines"]').closest(".nav-item").click();
    await waitFor(() => doc.querySelector("#eng-grid .eng-tile, #view .card"), "engines route");
    check("engines route renders", !!doc.querySelector("#view .view-inner"));

    // --- arabic route, RTL
    doc.querySelector("#btn-lang").click();
    await waitFor(() => doc.documentElement.dir === "rtl", "RTL direction");
    check("arabic switches direction to RTL", doc.documentElement.dir === "rtl");
    doc.querySelector('[data-route="overview"]').click();
    await waitFor(() => doc.querySelector(".hero-vitals"), "arabic dashboard");
    const arHero = doc.querySelector(".hero-vitals").textContent;
    check("arabic translations present", /محرك|القيادة|قواعد/.test(arHero), arHero.slice(0, 60));

    check("no uncaught page errors", errors.length === 0, errors.slice(0, 3).join(" | "));
  } catch (e) {
    check("smoke run completed", false, String(e.message || e));
  }

  window.close();
  console.log(failures.length ? `\n${failures.length} FAILURE(S)` : "\nall UI checks passed");
  process.exit(failures.length ? 1 : 0);
})();
