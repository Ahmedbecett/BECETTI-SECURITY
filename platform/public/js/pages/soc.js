/**
 * Command Centre — the enterprise SOC dashboard (reference PARTS 1–10).
 *
 * The six KPI cards and every analytic panel are real aggregates served by
 * /api/v1/soc (Postgres core + the analysis-engine host). Nothing on this
 * screen is fabricated: panels whose backing integration does not exist yet
 * (security-awareness feeds, cloud misconfiguration connectors) carry an
 * honest connection status instead of invented numbers. Each card and panel
 * opens its own detail page.
 */
import { h, mount, clear, num } from '../dom.js';
import { api } from '../api.js';
import { skeletonRows, errorState, statusPill } from '../ui.js';
import {
  donut, hbars, sparkline, multiLine, gauge, legend, sevColor,
  downloadCsv, formatDay,
} from './soccharts.js';

export async function render(container, ctx) {
  const body = h('div.stack');
  mount(container, body);
  body.appendChild(skeletonRows(2, 5));

  let kpis, panels, devices;
  try {
    [kpis, panels, devices] = await Promise.all([
      api.get('/soc/kpis'),
      api.get('/soc/panels'),
      api.get('/soc/panels/devices', { limit: 25 }),
    ]);
  } catch (err) {
    clear(body).appendChild(errorState(err, ctx.reload));
    return;
  }
  clear(body);
  paint(body, kpis, panels, devices, ctx);
}

function paint(body, kpis, panels, devices, ctx) {
  const cards = kpis.cards;

  // ---------------------------------------------------------- KPI row (PART 1)
  const kpiRow = h('div.soc-kpis', null,
    kpiCard(ctx, {
      id: 'soc-kpi-detections', label: 'New Detections', icon: 'shieldAlert',
      value: num(cards.newDetections.total), unit: `/${kpis.window.days}d`,
      trend: cards.newDetections.trendPct,
      sub: `${num(cards.newDetections.today)} today · ${num(cards.newDetections.previousWindow)} previous window`,
      spark: cards.newDetections.history,
      color: 'var(--cmd-amber)',
    }),
    kpiCard(ctx, {
      id: 'soc-kpi-prevented', label: 'Prevented Attacks', icon: 'shield',
      value: num(cards.preventedAttacks.total), unit: `/${kpis.window.days}d`,
      trend: cards.preventedAttacks.trendPct,
      sub: `${num(cards.preventedAttacks.today)} in last 24h · isolate/kill/quarantine/block`,
      spark: cards.preventedAttacks.history,
      color: 'var(--cmd-green)',
    }),
    kpiCard(ctx, {
      id: 'soc-kpi-leads', label: 'Hunting Leads Generated', icon: 'hunt',
      value: num(cards.leadsGenerated.total), unit: `/${kpis.window.days}d`,
      trend: cards.leadsGenerated.trendPct,
      sub: `${num(cards.leadsGenerated.today)} today · saved hunts + XDR correlations`,
      spark: cards.leadsGenerated.history,
      color: 'var(--cmd-cyan)',
    }),
    kpiCard(ctx, {
      id: 'soc-kpi-leads-progress', label: 'Hunting Leads Investigated',
      icon: 'reports',
      value: num(cards.leadsInvestigated.total), unit: `/${kpis.window.days}d`,
      sub: `${num(cards.leadsInvestigated.pending)} pending · ${num(cards.leadsInvestigated.completed)} completed`,
      spark: cards.leadsInvestigated.history,
      color: 'var(--cmd-blue)',
    }),
    kpiCard(ctx, {
      id: 'soc-kpi-remediated', label: 'Remediated Detections', icon: 'bolt',
      value: num(cards.remediated.total), unit: `/${kpis.window.days}d`,
      trend: cards.remediated.trendPct,
      sub: `${num(cards.remediated.today)} in 24h · ${num(cards.remediated.successful)} successful · ${num(cards.remediated.pending)} pending`,
      spark: cards.remediated.history,
      color: 'var(--cmd-green)',
    }),
    kpiCard(ctx, {
      id: 'soc-kpi-score', label: 'Current CrowdScore', icon: 'activity',
      value: num(cards.crowdScore.total), unit: '/100',
      gauge: cards.crowdScore,
      sub: `Security level: ${cards.crowdScore.level} · posture ${cards.crowdScore.posture}/100`,
      color: sevColor(cards.crowdScore.level === 'critical' ? 'critical'
        : cards.crowdScore.level === 'elevated' ? 'high'
        : cards.crowdScore.level === 'guarded' ? 'medium' : 'low'),
    }));

  body.appendChild(kpiRow);

  // Real-time critical strip (PART 4): live counts from the same aggregates.
  const crit = panels.severity?.distribution?.find((d) => d.severity === 'critical')?.n ?? 0;
  if (crit > 0) {
    body.appendChild(h('div.banner.banner--danger', { role: 'alert' },
      `CRITICAL ALERTS — ${crit} critical detection${crit === 1 ? '' : 's'} in the current window. `,
      h('button.btn.btn--sm.btn--ghost', {
        type: 'button', onclick: () => ctx.navigate('detections'),
      }, 'Open detections')));
  }

  // ------------------------------------------------------- Panel grid (2–10)
  const grid = h('div.soc-grid');

  // PART 2 — Hosts donut + OS distribution + status/risk.
  grid.appendChild(panel('Hosts', 'vis-endpoint', ctx, (host) => {
    const byPlatform = panels.hosts?.byPlatform ?? [];
    const total = panels.hosts?.total ?? 0;
    host.appendChild(h('div.soc-panel__split', null,
      donut(byPlatform.map((r) => ({ label: r.platform ?? 'unknown', value: r.n })), {
        size: 160, centerTop: num(total), centerBottom: 'hosts',
        onSlice: () => ctx.navigate('vis-endpoint'),
      }),
      h('div.stack.stack--xs', null,
        h('h4', null, 'OS distribution'),
        ...byPlatform.slice(0, 6).map((r) => h('div.meter-row', null,
          h('span.mono', null, r.platform ?? 'unknown'),
          h('div.meter', null, h('i.meter__fill', {
            style: {
              width: `${total ? Math.round((r.n / total) * 100) : 0}%`,
              background: 'var(--cmd-blue)',
            },
          })),
          h('span.mono', null, num(r.n)))),
        h('h4', null, 'Status'),
        hbars(Object.entries(panels.hosts?.byStatus ?? {}).map(([k, v]) => ({ label: k, value: v })), { onBar: () => ctx.navigate('assets-all') }),
        h('h4', null, 'Risk level'),
        hbars(panels.hosts?.byRisk?.map((r) => ({ label: r.band, value: r.n })) ?? [], { onBar: () => ctx.navigate('assets-highrisk') }))));
  }));

  // PART 3 — Activity detections multi-series (Linux/Windows/macOS).
  grid.appendChild(panel('Activity Detections', 'vis-event', ctx, (host) => {
    const series = (panels.activity?.byOsByDay ?? []);
    const days = [...new Set(series.map((r) => r.day))].sort();
    const oses = [...new Set(series.map((r) => (r.os ?? 'unknown').toLowerCase()))].slice(0, 6);
    multiLine(host, days, oses.map((os) => ({
      label: os,
      color: os.includes('win') ? 'var(--cmd-blue)' : os.includes('mac') ? 'var(--cmd-cyan)' : 'var(--cmd-green)',
      points: days.map((d) => series.find((r) => r.day === d && (r.os ?? '').toLowerCase() === os)?.n ?? 0),
    })), { height: 170, onHoverTitle: (label, day, v) => `${label} · ${formatDay(day)} · ${v} detections` });
    host.appendChild(legend(oses.map((os, i) => ({
      label: os,
      color: os.includes('win') ? 'var(--cmd-blue)' : os.includes('mac') ? 'var(--cmd-cyan)' : 'var(--cmd-green)',
    }))));
  }));

  // PART 4 — Most recent detections table (real-time rows).
  grid.appendChild(panel('Most Recent Detections', 'soc-kpi-detections', ctx, (host) => {
    const rows = devices.rows ?? [];
    const detRows = rows.length ? rows : [];
    // The device rowset carries the latest detection per host; use the
    // dedicated detections rowset for full event records.
    api.get('/soc/panels/detections', { limit: 15, days: 30 }).then((d) => {
      const table = h('table.table');
      table.appendChild(h('thead', null, h('tr', null,
        ...['Severity', 'Detection Title', 'Time (UTC)', 'Event ID', 'Status', ''].map((c) => h('th', null, c)))));
      const tbody = h('tbody');
      for (const r of (d.rows ?? []).slice(0, 15)) {
        tbody.appendChild(h('tr', {
          class: r.severity === 'critical' ? 'soc-row--critical' : '',
        },
          h('td', null, statusPill(r.severity)),
          h('td', null, r.rule_name ?? '—'),
          h('td.mono', null, r.detected_at ? new Date(r.detected_at).toISOString().replace('T', ' ').slice(0, 19) : '—'),
          h('td.mono', null, String(r.id ?? '').slice(0, 8) || '—'),
          h('td', null, statusPill(r.status ?? 'open')),
          h('td', null, h('button.btn.btn--sm.btn--ghost', {
            type: 'button',
            onclick: () => ctx.navigate('soc-kpi-detections'),
          }, 'View Investigation'))));
      }
      table.appendChild(tbody);
      const wrap = host.querySelector('.soc-table-host');
      if (wrap) { clear(wrap).appendChild(table); }
      if (!(d.rows ?? []).length) {
        if (wrap) clear(wrap).appendChild(h('p.dim', null, 'No detections in this window. The tenant is quiet — nothing fabricated.'));
      }
    }).catch(() => {});
    host.appendChild(h('div.soc-table-host', null, skeletonRows(4, 3)));
    void detRows;
  }));

  // PART 5 — Identity protection (suspicious logins / auth anomalies).
  grid.appendChild(panel('Identity Protection', 'vis-identity', ctx, (host) => {
    const idp = panels.identity ?? {};
    const days = (idp.events ?? []).map((r) => r.day).sort();
    multiLine(host, days, [
      { label: 'All identity events', color: 'var(--cmd-blue)', points: days.map((d) => idp.events.find((r) => r.day === d)?.n ?? 0) },
      { label: 'Suspicious logins', color: 'var(--cmd-amber)', points: days.map((d) => idp.suspiciousLogins.find((r) => r.day === d)?.n ?? 0) },
      { label: 'Auth anomalies', color: 'var(--cmd-red)', points: days.map((d) => idp.authAnomalies.find((r) => r.day === d)?.n ?? 0) },
      { label: 'Account events', color: 'var(--cmd-cyan)', points: days.map((d) => idp.accountEvents.find((r) => r.day === d)?.n ?? 0) },
    ], { height: 150 });
    host.appendChild(legend([
      { label: 'All identity events', color: 'var(--cmd-blue)' },
      { label: 'Suspicious logins', color: 'var(--cmd-amber)' },
      { label: 'Auth anomalies', color: 'var(--cmd-red)' },
      { label: 'Account events', color: 'var(--cmd-cyan)' },
    ]));
    host.appendChild(h('p.dim.soc-note', null, idp.note ?? ''));
  }));

  // PART 6 — Cloud assets by misconfigurations (honest posture source).
  grid.appendChild(panel('Cloud Assets by Misconfigurations', 'vis-cloud', ctx, (host) => {
    const cloud = panels.cloud ?? {};
    host.appendChild(hbars(
      (cloud.misconfigurations ?? []).map((r) => ({ label: r.level, value: r.n, color: sevColor(r.level) })),
      { onBar: () => ctx.navigate('vis-cloud') }));
    host.appendChild(h('p.dim.soc-note', null,
      `${num(cloud.passedChecks)} passed checks · ${num(cloud.assets)} assets scanned · `,
      h('span', null, cloud.connection?.message ?? '')));
    host.appendChild(h('p.dim.soc-note', null, cloud.connection?.required
      ? `Requires: ${cloud.connection.required}` : ''));
  }));

  // PART 7 — Vulnerabilities by EPxRT rating (label preserved verbatim).
  grid.appendChild(panel('Vulnerabilities by EPxRT Rating', 'vis-threat', ctx, (host) => {
    const cats = panels.vulnerabilities?.catalogue ?? [];
    host.appendChild(donut(cats.map((r) => ({ label: r.bucket, value: r.n })), {
      size: 150, centerTop: num(cats.reduce((s, c) => s + c.n, 0)), centerBottom: 'entries',
      onSlice: () => ctx.navigate('vis-threat'),
    }));
    host.appendChild(h('p.dim.soc-note', null,
      panels.vulnerabilities?.note ?? 'Label preserved from the reference specification.'));
  }));

  // PART 8 — Detections by severity donut.
  grid.appendChild(panel('Detections by Severity', 'soc-kpi-detections', ctx, (host) => {
    const dist = panels.severity?.distribution ?? [];
    host.appendChild(donut(dist.map((r) => ({ label: r.severity, value: r.n, color: sevColor(r.severity) })), {
      size: 150, centerTop: num(dist.reduce((s, c) => s + c.n, 0)), centerBottom: 'detections',
      onSlice: () => ctx.navigate('soc-kpi-detections'),
    }));
    host.appendChild(legend(dist.map((r) => ({ label: r.severity, color: sevColor(r.severity) }))));
  }));

  // PART 9 — Server detections by severity donut.
  grid.appendChild(panel('Server Detections by Severity', 'vis-server', ctx, (host) => {
    const rows = panels.servers?.rows ?? [];
    host.appendChild(donut(rows.map((r) => ({ label: r.severity, value: r.n, color: sevColor(r.severity) })), {
      size: 140, centerTop: num(rows.reduce((s, c) => s + c.n, 0)), centerBottom: 'server',
      onSlice: () => ctx.navigate('vis-server'),
    }));
  }));

  // PART 10 — Detections by name (clickable rows → investigation).
  grid.appendChild(panel('Detections by Name', 'soc-kpi-detections', ctx, (host) => {
    const list = h('div.soc-name-list');
    for (const r of (panels.byName ?? []).slice(0, 8)) {
      list.appendChild(h('button.soc-name-row', {
        type: 'button',
        onclick: () => ctx.navigate('soc-kpi-detections'),
      },
        h('span.mono', null, r.rule_name ?? '—'),
        h('span.dim', null, `${num(r.n)} events`),
        h('span.dim', null, `${formatDay(r.last_seen)} UTC`)));
    }
    if (!(panels.byName ?? []).length) {
      list.appendChild(h('p.dim', null, 'No named detections yet.'));
    }
    host.appendChild(list);
  }));

  body.appendChild(grid);

  // Engine-host honesty strip: which analysis engines back these numbers.
  api.get('/soc/status').then((st) => {
    const engines = st.engineHost?.engines ?? [];
    body.appendChild(h('div.soc-engines', null,
      h('h3', null, 'Analysis engine host'),
      h('p.dim', null, `State: ${st.engineHost?.state ?? 'unknown'} · ${engines.length} engines · ${num(st.rules?.builtin)} builtin rules`),
      h('div.soc-engine-row', null,
        ...engines.slice(0, 14).map((e) => h('span.chip', {
          class: e.state === 'ok' ? 'chip--ok' : e.state === 'degraded' ? 'chip--warn' : '',
          title: e.detail ?? '',
        }, `${e.id}: ${e.state}`)))));
  }).catch(() => {});

  // Export: the whole dashboard summary as CSV (real values).
  body.appendChild(h('div.row-actions', null,
    h('button.btn.btn--ghost', {
      type: 'button',
      onclick: () => downloadCsv('becetti-command-centre.csv',
        [['metric', 'value', 'window_days'],
          ...Object.entries(cards).map(([k, v]) => [k, v.total ?? 0, kpis.window.days])]),
    }, 'Export command-centre summary (CSV)')));
}

function kpiCard(ctx, { id, label, value, unit, trend, sub, spark, gauge: g, color }) {
  return h('article.kpi.soc-kpi', {
    role: 'button', tabindex: '0',
    onclick: () => ctx.navigate(id),
    onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); ctx.navigate(id); } },
  },
    h('header', null,
      h('span.kpi__label', null, label),
      h('span.soc-kpi__go', { 'aria-hidden': 'true' }, '→')),
    h('div.kpi__value', { style: { color } }, value, unit ? h('span.kpi__unit', null, unit) : null),
    trend !== undefined && trend !== null
      ? h('span.kpi__trend', {
        class: trend > 0 ? 'up' : trend < 0 ? 'down' : '',
      }, `${trend > 0 ? '▲' : trend < 0 ? '▼' : '■'} ${Math.abs(trend)}% vs previous window`)
      : null,
    g ? gauge(g.total, { label: g.level }) : (spark && spark.length ? sparkline(spark, { color }) : null),
    h('p.kpi__sub', null, sub ?? ''),
    h('span.soc-kpi__detail', null, 'View details →'));
}

function panel(title, detailRoute, ctx, builder) {
  const host = h('div.soc-panel__body');
  const card = h('section.soc-panel', null,
    h('header.soc-panel__head', null,
      h('h3', null, title),
      h('button.btn.btn--sm.btn--ghost', {
        type: 'button',
        onclick: () => ctx.navigate(detailRoute),
      }, 'View details')),
    host);
  builder(host);
  return card;
}
