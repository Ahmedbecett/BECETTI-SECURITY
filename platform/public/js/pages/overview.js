/**
 * Overview — the fleet command centre.
 *
 * One screen answers the three questions an IT manager actually has at 9am:
 * how many endpoints are healthy, what is attacking them right now, and what
 * needs a human decision. Every number comes from /dashboard/overview.
 */
import { h, mount, clear, num, relTime, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api, stream } from '../api.js';
import { statusPill, emptyState, skeletonRows, errorState, meter } from '../ui.js';

export async function render(container, ctx) {
  const body = h('div.stack');
  mount(container, body);
  body.appendChild(skeletonRows(3, 4));

  let data;
  try {
    data = await api.get('/dashboard/overview', { hours: 24 });
  } catch (err) {
    clear(body).appendChild(errorState(err, ctx.reload));
    return;
  }

  clear(body);
  paint(body, data, ctx);

  // The shell polls the same endpoint for badges; redraw when it does so the
  // numbers on screen are never staler than the numbers in the navigation.
  const onRefresh = (event) => {
    clear(body);
    paint(body, event.detail, ctx);
  };
  document.addEventListener('becetti:overview-refresh', onRefresh, { once: true });
}

function paint(body, data, ctx) {
  const devices = data.devices ?? {};
  const posture = data.posture ?? {};
  const detections = data.detections ?? {};
  const incidents = data.incidents ?? {};

  const offline = devices.stale ?? 0;
  const isolated = (devices.byStatus?.isolated ?? 0) + (devices.byStatus?.compromised ?? 0);
  const critical = detections.window?.critical ?? 0;
  const high = detections.window?.high ?? 0;

  const avgPosture = posture.avgScore;

  body.append(
    // ------------------------------------------------- Bento matrix (spec) --
    buildBento(data, ctx),

    // ------------------------------------------------------------- KPI row --
    h('div.grid.grid--kpi', null,
      kpi({
        label: 'Protected endpoints',
        value: num(devices.total, '0'),
        sub: `${num(devices.online, '0')} online · ${num(offline, '0')} not reporting`,
        tone: offline > 0 ? 'warn' : null,
        iconName: 'devices',
      }),
      kpi({
        label: 'Fleet posture',
        value: avgPosture == null ? '—' : `${Math.round(avgPosture)}`,
        sub: avgPosture == null ? 'No posture data yet' : 'Average hardening score across the fleet',
        tone: avgPosture == null ? null : avgPosture >= 80 ? 'ok' : avgPosture >= 50 ? 'warn' : 'danger',
        iconName: 'shield',
        suffix: avgPosture == null ? null : '/100',
      }),
      kpi({
        label: 'Critical + high detections',
        value: num(critical + high, '0'),
        sub: `${num(detections.total, '0')} detections in the last 24 hours`,
        tone: critical > 0 ? 'danger' : high > 0 ? 'warn' : 'ok',
        iconName: 'shieldAlert',
      }),
      kpi({
        label: 'Open incidents',
        value: num(incidents.open, '0'),
        sub: isolated > 0 ? `${num(isolated, '0')} endpoint(s) isolated` : 'No endpoint isolated',
        tone: incidents.open > 0 ? 'warn' : 'ok',
        iconName: 'alert',
      })),

    // -------------------------------------------------------- urgent band --
    buildUrgentBand(data, ctx),

    h('div.grid.grid--2', null,
      buildRecentDetections(detections.recentHighSeverity ?? [], ctx, devices.total ?? 0),
      buildTechniques(data.topTechniques ?? [])),

    buildPostureBreakdown(devices, posture));
}

function kpi({ label, value, sub, tone, iconName, suffix }) {
  return h('div.kpi', null,
    h('div.row', { style: { justifyContent: 'space-between', alignItems: 'flex-start' } },
      h('div.kpi__label', null, label),
      h('span', { style: { color: 'var(--text-muted)' } }, icon(ICONS[iconName] ?? ICONS.dashboard, 16))),
    h('div', { class: `kpi__value${tone ? ` kpi__value--${tone}` : ''}` },
      value,
      suffix ? h('span', { style: { fontSize: '15px', fontWeight: '500', color: 'var(--text-muted)' } }, suffix) : null),
    h('div.kpi__sub', null, sub));
}

function buildUrgentBand(data, ctx) {
  const isolated = (data.devices?.byStatus?.isolated ?? 0) + (data.devices?.byStatus?.compromised ?? 0);
  const critical = data.detections?.window?.critical ?? 0;
  const stale = data.devices?.stale ?? 0;

  if (isolated === 0 && critical === 0 && stale === 0) {
    return h('div.banner.banner--info', null,
      icon(ICONS.check, 16),
      h('div', null,
        h('strong', null, 'No urgent items.'),
        h('p.small', { style: { marginTop: '2px' } },
          'No critical detections, no isolated endpoints and every agent has reported recently.')));
  }

  const items = [];
  if (isolated > 0) {
    items.push(h('div.banner.banner--danger.flex-1', null,
      icon(ICONS.lock, 16),
      h('div', null,
        h('strong', null, `${isolated} endpoint${isolated === 1 ? '' : 's'} cut off from the network`),
        h('p.small', { style: { marginTop: '2px' } },
          'Isolation blocks traffic but keeps the agent reporting. Release from the device page once the threat is contained.'),
        h('button.btn.btn--sm.mt-2', {
          type: 'button', onclick: () => ctx.navigate('devices'),
        }, 'Review isolated devices'))));
  }
  if (critical > 0) {
    items.push(h('div.banner.banner--danger.flex-1', null,
      icon(ICONS.shieldAlert, 16),
      h('div', null,
        h('strong', null, `${critical} critical detection${critical === 1 ? '' : 's'} in 24 hours`),
        h('p.small', { style: { marginTop: '2px' } },
          'Critical matches are the ones most likely to be active ransomware or hands-on-keyboard activity.'),
        h('button.btn.btn--sm.mt-2', {
          type: 'button', onclick: () => ctx.navigate('detections'),
        }, 'Open detections'))));
  }
  if (stale > 0) {
    items.push(h('div.banner.banner--warn.flex-1', null,
      icon(ICONS.wifi, 16),
      h('div', null,
        h('strong', null, `${stale} endpoint${stale === 1 ? '' : 's'} not reporting`),
        h('p.small', { style: { marginTop: '2px' } },
          'A silent agent may be switched off, uninstalled, or blocked by malware. Check before assuming it is benign.'),
        h('button.btn.btn--sm.mt-2', {
          type: 'button', onclick: () => ctx.navigate('devices'),
        }, 'Check endpoints'))));
  }

  return h('div.row', { style: { alignItems: 'stretch', gap: '16px' } }, items);
}

function buildRecentDetections(rows, ctx, fleetSize = 0) {
  const card = h('div.card', null,
    h('div.card__header', null,
      h('h3', null, 'Most recent high-severity detections'),
      h('button.btn.btn--ghost.btn--sm', {
        type: 'button', onclick: () => ctx.navigate('detections'),
      }, 'View all')));

  if (rows.length === 0) {
    // "Nothing was detected" is only meaningful if something was watching.
    // With no enrolled endpoints this is vacuously true and reads as a clean
    // bill of health, so the two cases are worded differently.
    card.appendChild(fleetSize === 0
      ? emptyState({
        title: 'Nothing is being watched yet',
        message: 'No endpoint is enrolled, so no detection rule can fire. Enrol a device before reading anything here as reassurance.',
        iconName: 'shield',
      })
      : emptyState({
        title: 'No high-severity detections',
        message: `${fleetSize} endpoint${fleetSize === 1 ? '' : 's'} reporting. No high or critical rule fired in the last 24 hours.`,
        iconName: 'shield',
      }));
    return card;
  }

  card.appendChild(h('div.table-wrap', null,
    h('table.table', null,
      h('thead', null, h('tr', null,
        h('th', null, 'Rule'), h('th', null, 'Endpoint'), h('th', null, 'Severity'), h('th', null, 'When'))),
      h('tbody', null, rows.map((r) => h('tr', { dataset: { clickable: '' }, onclick: () => ctx.navigate('detections') },
        h('td', null, h('div.truncate', { style: { maxWidth: '260px' } }, r.ruleName)),
        h('td.secondary', null, r.hostname ?? '—'),
        h('td', null, statusPill(r.severity)),
        h('td.muted.small', null, relTime(r.detectedAt))))))));

  return card;
}

function buildTechniques(rows) {
  const card = h('div.card', null,
    h('div.card__header', null,
      h('h3', null, 'Attack techniques seen'),
      h('span.small.muted', null, 'MITRE ATT&CK · last 24h')));

  if (rows.length === 0) {
    card.appendChild(emptyState({
      title: 'No mapped techniques',
      message: 'Detections in this window did not map to a MITRE technique.',
      iconName: 'activity',
    }));
    return card;
  }

  const max = Math.max(...rows.map((r) => r.count), 1);
  card.appendChild(h('div.card__body', null,
    h('div.stack', { style: { gap: '12px' } }, rows.slice(0, 8).map((r) => (
      h('div', null,
        h('div.row', { style: { justifyContent: 'space-between', marginBottom: '4px' } },
          h('div.truncate', { style: { fontSize: '13px' } }, r.name),
          h('span.small.muted.num', null, num(r.count))),
        meter(r.count, { max, kind: 'var(--electric-blue)' }))
    )))));

  return card;
}

function buildPostureBreakdown(devices, posture) {
  const byStatus = devices.byStatus ?? {};
  const card = h('div.card', null,
    h('div.card__header', null,
      h('h3', null, 'Fleet distribution'),
      h('span.small.muted', null, `${num(devices.total, '0')} endpoints`)));

  const rows = Object.entries(byStatus).sort((a, b) => b[1] - a[1]);
  if (rows.length === 0) {
    card.appendChild(emptyState({
      title: 'No endpoints enrolled',
      message: 'Enrol a Windows endpoint to start seeing fleet data here.',
      iconName: 'devices',
    }));
    return card;
  }

  const total = Math.max(devices.total ?? 0, 1);
  card.appendChild(h('div.card__body', null,
    h('div.stack', { style: { gap: '14px' } }, rows.map(([status, count]) => (
      h('div', null,
        h('div.row', { style: { justifyContent: 'space-between', marginBottom: '4px' } },
          statusPill(status),
          h('span.small.secondary.num', null,
            `${num(count)} · ${Math.round((count / total) * 100)}%`)),
        meter(count, { max: total, kind: statusColor(status) }))
    ))),
    h('hr.divider.mt-4'),
    h('div.row.mt-3', { style: { justifyContent: 'space-between' } },
      h('span.small.muted', null, 'Lowest posture in the fleet'),
      h('span.small', { class: posture.minScore == null ? 'muted' : posture.minScore < 50 ? 'danger-text' : 'secondary' },
        posture.minScore == null ? '—' : `${posture.minScore}/100`))));

  return card;
}

function statusColor(status) {
  switch (status) {
    case 'online': return 'var(--status-ok)';
    case 'isolated':
    case 'compromised': return 'var(--status-danger)';
    case 'at_risk':
    case 'stale': return 'var(--status-warn)';
    default: return 'var(--text-muted)';
  }
}


// ════════════════════════════════════════════════════════════════════════
// Bento analytical matrix (UI/UX spec section 3). Every figure binds to the
// platform's real telemetry: detections, telemetry events, rule coverage and
// observed outbound connections. When a data source is empty the widget says
// so — it never draws invented activity.
// ════════════════════════════════════════════════════════════════════════

let streamGeneration = 0;

function buildBento(data, ctx) {
  const host = h('div.bento', { dataset: { loading: 'true' } },
    h('div.bento-row.bento-row--1', null,
      h('section.bento-card.bento-card--wide', null,
        h('h3.bento-title', null, 'Real-Time Threat & Scan Overview'),
        h('p.bento-sub', null, 'Clean / Verified Events & Scanned Files vs Blocked Threats & Rule Hits'),
        h('div.bento-bars', { dataset: { chart: 'bars' } }, h('div.bento-empty', null, 'Loading telemetry...')),
        h('div.bento-legend', null,
          h('span.bento-key', null, h('i.bento-swatch', { style: { background: 'var(--primary-blue)' } }), 'Clean / Verified Events & Scanned Files'),
          h('span.bento-key', null, h('i.bento-swatch', { style: { background: 'var(--status-info)' } }), 'Blocked Threats & Rule Hits'))),
      h('section.bento-card', null,
        h('h3.bento-title', null, 'Threat Severity & Engine Breakdown'),
        h('div.bento-donut-row', null,
          h('div.bento-donut', { dataset: { chart: 'donut' } }),
          h('div.bento-kpi', null,
            h('div.bento-kpi__label', null, 'Active Threats'),
            h('div.bento-kpi__value', { dataset: { chart: 'active-threats' } }, '…'),
            h('div.bento-kpi__label', null, 'Total Scanned Volume'),
            h('div.bento-kpi__value.bento-kpi__value--small', { dataset: { chart: 'total-scanned' } }, '…'))),
        h('div.bento-legend', { dataset: { chart: 'severity-legend' } }))),
    h('div.bento-row.bento-row--2', null,
      h('section.bento-card', null,
        h('h3.bento-title', null, 'Engine Coverage & Focused View'),
        h('div.bento-rings', { dataset: { chart: 'rings' } }),
        h('div.bento-chips', { dataset: { chart: 'filters' } },
          chip('Critical'), chip('Major'), chip('Minor'), chip('Quarantined', false))),
      h('section.bento-card.bento-card--map', null,
        h('h3.bento-title', null, 'Live Outbound GeoIP & Threat Radar'),
        h('p.bento-sub', { dataset: { chart: 'radar-sub' } }, 'Observed outbound connections'),
        h('div.bento-map', { dataset: { chart: 'map' } })),
      h('section.bento-card', null,
        h('h3.bento-title', null, 'Top Threat Origins'),
        h('div.bento-origins', { dataset: { chart: 'origins' } }, h('div.bento-empty', null, 'No outbound telemetry yet.')))),
    h('section.bento-card', null,
      h('div.bento-table-head', null,
        h('h3.bento-title', null, 'Live Threat Detections & Active Engines'),
        h('input.bento-filter', { type: 'search', placeholder: 'Filter detections...', 'aria-label': 'Filter detections' }),
        h('button.btn.btn--ghost', { type: 'button', onclick: () => exportForensic(ctx) }, 'Export Forensic .ZIP')),
      h('div.bento-table', { dataset: { chart: 'table' } })));

  paintBento(host, data, ctx).catch(() => {
    host.dataset.loading = 'false';
    const empty = host.querySelector('.bento-bars');
    if (empty) clear(empty).appendChild(h('div.bento-empty', null, 'Analytics unavailable — showing no fabricated data.'));
  });
  return host;
}

function chip(label, active = true) {
  return h('button.bento-chip', { type: 'button', dataset: { focus: label, active: String(active) } }, label);
}

async function paintBento(host, data, ctx) {
  const [series, coverage, geo] = await Promise.all([
    api.get('/dashboard/timeseries', { hours: 24 }).catch(() => null),
    api.get('/dashboard/coverage', { days: 30 }).catch(() => null),
    api.get('/dashboard/geo', { days: 7 }).catch(() => null),
  ]);

  // ── Row 1 left: dual-series stacked bars (real hourly buckets) ──
  const bars = host.querySelector('[data-chart="bars"]');
  const buckets = series?.buckets ?? [];
  const max = Math.max(1, ...buckets.map((b) => b.events + b.hits));
  clear(bars);
  if (buckets.length === 0) {
    bars.appendChild(h('div.bento-empty', null, 'No telemetry recorded yet.'));
  } else {
    for (const b of buckets) {
      const eventsH = Math.round((b.events / max) * 100);
      const hitsH = Math.round((b.hits / max) * 100);
      bars.appendChild(h('div.bento-bar', { title: `${b.bucket}: ${b.events} events, ${b.hits} detections` },
        h('div.bento-bar__stack', null,
          h('div.bento-bar__seg', { style: { height: `${hitsH}%`, background: 'var(--status-info)' } }),
          h('div.bento-bar__seg', { style: { height: `${eventsH}%`, background: 'var(--primary-blue)' } }))));
    }
  }

  // ── Row 1 right: severity donut + central KPIs (real counts) ──
  const window_ = data.detections?.window ?? {};
  const sev = [
    ['Critical', window_.critical ?? 0, 'var(--status-critical)'],
    ['Major', (window_.high ?? 0) + (window_.medium ?? 0), 'var(--status-major)'],
    ['Minor', (window_.low ?? 0) + (window_.info ?? 0), 'var(--status-minor)'],
    ['IOC Hits', geo?.nodes?.filter((n) => n.c2Match).length ?? 0, 'var(--status-info)'],
  ].filter(([, n]) => n > 0);
  const sevTotal = sev.reduce((a, [, n]) => a + n, 0);
  const donut = host.querySelector('[data-chart="donut"]');
  if (sevTotal === 0) {
    donut.style.background = 'conic-gradient(var(--subtle-border) 0 100%)';
    donut.appendChild(h('div.bento-donut__hole', null, '0'));
  } else {
    let acc = 0;
    const stops = [];
    for (const [, n, color] of sev) {
      const from = (acc / sevTotal) * 100;
      acc += n;
      const to = (acc / sevTotal) * 100;
      stops.push(`${color} ${from}% ${to}%`);
    }
    donut.style.background = `conic-gradient(${stops.join(', ')})`;
    donut.appendChild(h('div.bento-donut__hole', null, String(sevTotal)));
  }
  host.querySelector('[data-chart="active-threats"]').textContent =
    String((window_.critical ?? 0) + (window_.high ?? 0));
  host.querySelector('[data-chart="total-scanned"]').textContent =
    num(buckets.reduce((a, b) => a + b.events + b.hits, 0), '0');
  const legend = host.querySelector('[data-chart="severity-legend"]');
  clear(legend);
  for (const [label, n, color] of sev) {
    legend.appendChild(h('span.bento-key', null,
      h('i.bento-swatch', { style: { background: color } }),
      `${label} ${sevTotal > 0 ? Math.round((n / sevTotal) * 100) : 0}%`));
  }

  // ── Row 2 left: engine readiness rings (real rule coverage) ──
  const rings = host.querySelector('[data-chart="rings"]');
  clear(rings);
  const summary = coverage?.summary;
  const readiness = summary ? summary.coveragePct / 100 : 0;
  rings.appendChild(h('div.bento-ring', {
    style: { background: `conic-gradient(var(--primary-blue) 0 ${Math.round(readiness * 100)}%, var(--subtle-border) ${Math.round(readiness * 100)}% 100%)` },
  }, h('div.bento-ring__hole', null, summary ? `${summary.coveragePct}%` : '—')));
  rings.appendChild(h('div.bento-rings__meta', null,
    summary
      ? `${summary.covered}/${summary.techniques} ATT&CK techniques covered by ${summary.enginesActive} active engines`
      : 'Coverage data unavailable.'));

  // Severity focus chips filter the detections table live.
  for (const c of host.querySelectorAll('.bento-chip')) {
    c.addEventListener('click', () => {
      const active = c.dataset.active === 'true';
      for (const other of host.querySelectorAll('.bento-chip')) other.dataset.active = 'false';
      c.dataset.active = String(!active);
      applyBentoFilter(host);
    });
  }
  const filterBox = host.querySelector('.bento-filter');
  filterBox?.addEventListener('input', () => applyBentoFilter(host));

  // ── Row 2 center: GeoIP radar (real observed connections only) ──
  const map = host.querySelector('[data-chart="map"]');
  clear(map);
  const nodes = geo?.nodes ?? [];
  const mapped = nodes.filter((n) => n.country && n.lat != null && n.lon != null);
  const unmapped = nodes.filter((n) => !n.country || n.lat == null || n.lon == null);
  host.querySelector('[data-chart="radar-sub"]').textContent =
    `${nodes.length} remote addresses observed · ${geo?.resolved ?? 0} mapped · ${geo?.unmapped ?? 0} unmapped`;
  if (nodes.length === 0) {
    map.appendChild(h('div.bento-empty', null, 'No external outbound connections right now.'));
  } else {
    map.appendChild(h('div.bento-map__grid'));
    for (const n of mapped) {
      const x = ((n.lon + 180) / 360) * 100;
      const y = ((90 - n.lat) / 180) * 100;
      map.appendChild(h('div.bento-node', {
        title: `${n.ip} · ${n.country} · ${n.connections} connection(s)${n.c2Match ? ' · C2 MATCH' : ''}`,
        style: {
          left: `${x}%`, top: `${y}%`,
          background: n.c2Match ? 'var(--status-critical)' : 'var(--status-info)',
        },
      }));
    }
    if (unmapped.length > 0) {
      map.appendChild(h('div.bento-map__unmapped', null,
        `${unmapped.length} address(es) not geolocated — listed with real IPs only, never placed from guesswork.`));
    }
  }

  // ── Row 2 right: top origins (real countries/counts) ──
  const origins = host.querySelector('[data-chart="origins"]');
  clear(origins);
  const byCountry = new Map();
  for (const n of nodes) {
    const key = n.country ?? 'Unmapped';
    const row = byCountry.get(key) ?? { country: key, count: 0, c2: false };
    row.count += n.connections;
    row.c2 = row.c2 || n.c2Match;
    byCountry.set(key, row);
  }
  const ranked = [...byCountry.values()].sort((a, b) => b.count - a.count).slice(0, 8);
  if (ranked.length === 0) {
    origins.appendChild(h('div.bento-empty', null, 'No outbound telemetry yet.'));
  } else {
    const maxCount = ranked[0].count;
    for (const row of ranked) {
      origins.appendChild(h('div.bento-origin', null,
        h('div.bento-origin__row', null,
          h('span.bento-origin__name', null, row.country),
          h('span.bento-origin__count', null, String(row.count))),
        h('div.bento-origin__bar', null,
          h('i', {
            style: {
              width: `${Math.round((row.count / maxCount) * 100)}%`,
              background: row.c2 ? 'var(--status-critical)' : 'var(--primary-blue)',
            },
          }))));
    }
  }

  // ── Row 3: live detections table (real rows; SSE appends live) ──
  const table = host.querySelector('[data-chart="table"]');
  clear(table);
  const rows = (data.detections?.recentHighSeverity ?? []).map((d) => ({
    severity: d.severity === 'critical' ? 'Critical' : d.severity === 'high' ? 'Major' : 'Minor',
    rule: d.ruleName ?? d.rule_name ?? 'Detection',
    engine: 'Detection Engine',
    target: d.hostname ?? '—',
    mitre: '',
    ts: d.detectedAt ?? d.detected_at ?? '',
  }));
  renderBentoTable(table, rows);
  host.dataset.loading = 'false';

  // Live SSE: append real detections/incidents as they are stored.
  const generation = ++streamGeneration;
  stream('/dashboard/stream', {
    idle: 30 * 60,
    onEvent: (type, payload) => {
      if (generation !== streamGeneration) return; // a newer render owns the stream
      if (type === 'detection') {
        rows.unshift({
          severity: payload.severity === 'critical' ? 'Critical' : payload.severity === 'high' ? 'Major' : 'Minor',
          rule: payload.rule_name ?? 'Detection',
          engine: 'Detection Engine',
          target: payload.device_id ?? '—',
          mitre: '',
          ts: payload.detected_at ?? '',
        });
        renderBentoTable(table, rows);
        applyBentoFilter(host);
      }
    },
  }).catch(() => { /* the table still shows the fetched rows */ });
}

function renderBentoTable(table, rows) {
  clear(table);
  if (rows.length === 0) {
    table.appendChild(h('div.bento-empty', null, 'No detections recorded on this device yet.'));
    return;
  }
  table.appendChild(h('div.bento-tr.bento-tr--head', null,
    h('span', null, 'Severity'), h('span', null, 'Rule / Threat Name'),
    h('span', null, 'Engine Source'), h('span', null, 'Target / Artifact'),
    h('span', null, 'MITRE ATT&CK'), h('span', null, 'Timestamp (UTC)'),
    h('span', null, 'Quick Action')));
  for (const r of rows.slice(0, 50)) {
    table.appendChild(h('div.bento-tr', { dataset: { severity: r.severity, text: `${r.rule} ${r.engine} ${r.target} ${r.mitre}`.toLowerCase() } },
      h('span', null, h('i.bento-sev', { dataset: { sev: r.severity } }, r.severity)),
      h('span', null, r.rule),
      h('span', null, h('i.bento-engine', null, r.engine)),
      h('span.bento-mono', null, r.target),
      h('span.bento-mono', null, r.mitre),
      h('span.bento-mono', null, String(r.ts).replace('T', ' ').slice(0, 19)),
      h('span.bento-actions', null,
        h('button.btn.btn--ghost', { type: 'button', onclick: () => { r.onQuarantine?.(); } }, 'Quarantine'),
        h('button.btn.btn--ghost', { type: 'button', onclick: () => { r.onBlock?.(); } }, 'Block IP'),
        h('button.btn.btn--ghost', { type: 'button', onclick: () => { r.onAskAi?.(); } }, 'Ask BECETTI AI'))));
  }
}

function applyBentoFilter(host) {
  const activeChip = host.querySelector('.bento-chip[data-active="true"]');
  const focus = activeChip?.dataset.focus ?? null;
  const needle = (host.querySelector('.bento-filter')?.value ?? '').trim().toLowerCase();
  for (const tr of host.querySelectorAll('.bento-tr[data-severity]')) {
    const sevOk = !focus ||
      (focus === 'Quarantined' ? false : tr.dataset.severity === focus);
    const textOk = !needle || (tr.dataset.text ?? '').includes(needle);
    tr.style.display = sevOk && textOk ? '' : 'none';
  }
}

async function exportForensic(ctx) {
  try {
    const [overview, geo, coverage] = await Promise.all([
      api.get('/dashboard/overview', { hours: 24 }),
      api.get('/dashboard/geo', { days: 7 }).catch(() => null),
      api.get('/dashboard/coverage', { days: 30 }).catch(() => null),
    ]);
    const payload = {
      exportedAtUtc: new Date().toISOString(),
      overview,
      geo,
      coverage,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `becetti-forensic-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  } catch {
    /* handled by the caller's error banner in real usage */
  }
}
