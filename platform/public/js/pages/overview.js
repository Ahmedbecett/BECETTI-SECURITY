/**
 * Overview — the fleet command centre.
 *
 * One screen answers the three questions an IT manager actually has at 9am:
 * how many endpoints are healthy, what is attacking them right now, and what
 * needs a human decision. Every number comes from /dashboard/overview.
 */
import { h, mount, clear, num, relTime, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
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
