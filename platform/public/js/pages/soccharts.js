/**
 * SOC chart primitives — dependency-free SVG (the platform ships no chart
 * library; the desktop agent does the same). Every helper renders REAL series
 * passed by the caller; nothing is generated inside.
 */
import { h, num } from '../dom.js';

export const SEV_COLORS = {
  critical: '#EF4444',
  high: '#F59E0B',
  major: '#F59E0B',
  medium: '#3B82F6',
  minor: '#3B82F6',
  low: '#10B981',
  info: '#06B6D4',
  eic: '#8B5CF6',
  unknown: '#64748B',
};

export const sevColor = (label) => SEV_COLORS[String(label ?? '').toLowerCase()] ?? '#64748B';

export function formatDay(day) {
  if (!day) return '—';
  const d = new Date(day);
  return Number.isNaN(d.getTime()) ? String(day) : d.toISOString().slice(0, 10);
}

/** Donut chart with a hole and centre labels; slices are clickable. */
export function donut(items, { size = 160, centerTop = '', centerBottom = '', onSlice } = {}) {
  const total = items.reduce((s, i) => s + (i.value ?? 0), 0);
  const r = size / 2 - 12;
  const cx = size / 2;
  const cy = size / 2;
  const circumference = 2 * Math.PI * r;
  let offset = 0;

  const svg = h('svg', {
    viewBox: `0 0 ${size} ${size}`,
    width: size, height: size,
    role: 'img',
    'aria-label': 'distribution donut',
    class: 'soc-chart',
  });

  // Track ring.
  svg.appendChild(h('circle', {
    cx, cy, r, fill: 'none', stroke: 'var(--surface-2, #1E293B)', 'stroke-width': 18,
  }));

  for (const item of items) {
    const frac = total ? (item.value ?? 0) / total : 0;
    const len = frac * circumference;
    const arc = h('circle', {
      cx, cy, r, fill: 'none',
      stroke: item.color ?? sevColor(item.label),
      'stroke-width': 18,
      'stroke-dasharray': `${len} ${circumference - len}`,
      'stroke-dashoffset': -offset,
      transform: `rotate(-90 ${cx} ${cy})`,
      class: onSlice ? 'soc-arc--click' : '',
      role: onSlice ? 'button' : 'img',
      tabindex: onSlice ? '0' : undefined,
      'aria-label': `${item.label}: ${item.value}`,
      onclick: onSlice ? () => onSlice(item) : undefined,
      onkeydown: onSlice
        ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSlice(item); } }
        : undefined,
    });
    arc.appendChild(h('title', null, `${item.label}: ${num(item.value)} (${Math.round(frac * 100)}%)`));
    svg.appendChild(arc);
    offset += len;
  }

  const g = h('div.soc-donut', null,
    h('div.soc-donut__chart', { style: { width: `${size}px`, height: `${size}px` } },
      svg,
      h('div.soc-donut__center', null,
        h('strong.mono', null, centerTop),
        h('span.dim', null, centerBottom))),
    h('div.soc-donut__legend', null,
      ...items.slice(0, 8).map((i) => h('button.soc-legend-row', {
        type: 'button',
        class: onSlice ? 'soc-arc--click' : '',
        onclick: onSlice ? () => onSlice(i) : undefined,
      },
        h('i', { style: { background: i.color ?? sevColor(i.label) } }),
        h('span', null, i.label),
        h('span.mono.dim', null, num(i.value))))));
  return g;
}

/** Horizontal bars with clickable rows. */
export function hbars(items, { onBar } = {}) {
  const max = Math.max(1, ...items.map((i) => i.value ?? 0));
  return h('div.soc-hbars', null,
    ...items.slice(0, 10).map((i) => h('button.soc-hbar', {
      type: 'button',
      class: onBar ? 'soc-arc--click' : '',
      onclick: onBar ? () => onBar(i) : undefined,
    },
      h('span.soc-hbar__label', null, i.label),
      h('span.soc-hbar__track', null,
        h('i.meter__fill', {
          style: {
            width: `${Math.round(((i.value ?? 0) / max) * 100)}%`,
            background: i.color ?? 'var(--cmd-blue)',
          },
        })),
      h('span.mono', null, num(i.value)))));
}

/** Compact sparkline for KPI cards. */
export function sparkline(history, { color = 'var(--cmd-cyan)', width = 220, height = 44 } = {}) {
  const values = (history ?? []).map((x) => x.count ?? 0);
  if (!values.length) return null;
  const max = Math.max(1, ...values);
  const step = values.length > 1 ? width / (values.length - 1) : width;
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${(height - 6 - (v / max) * (height - 12)).toFixed(1)}`).join(' ');
  return h('svg', {
    viewBox: `0 0 ${width} ${height}`,
    preserveAspectRatio: 'none',
    class: 'soc-spark',
    role: 'img',
    'aria-label': 'trend',
  },
    h('polyline', {
      points: pts,
      fill: 'none', stroke: color, 'stroke-width': 2,
    }));
}

/** Multi-series line chart with axis labels and hover titles. */
export function multiLine(host, days, series, { height = 170, onHoverTitle } = {}) {
  const width = 560;
  const pad = { l: 34, r: 8, t: 10, b: 22 };
  const all = series.flatMap((s) => s.points ?? []);
  const max = Math.max(1, ...all);
  const step = days.length > 1 ? (width - pad.l - pad.r) / (days.length - 1) : width - pad.l - pad.r;
  const x = (i) => pad.l + i * step;
  const y = (v) => pad.t + (1 - v / max) * (height - pad.t - pad.b);

  const svg = h('svg', {
    viewBox: `0 0 ${width} ${height}`,
    class: 'soc-chart soc-lines',
    role: 'img',
    'aria-label': 'time series',
  });

  // Y grid.
  for (let i = 0; i <= 3; i++) {
    const v = Math.round((max / 3) * i);
    svg.appendChild(h('line', {
      x1: pad.l, x2: width - pad.r, y1: y(v), y2: y(v),
      stroke: 'var(--surface-2, #1E293B)', 'stroke-width': 1,
    }));
    svg.appendChild(h('text', {
      x: 4, y: y(v) + 4, class: 'soc-axis', fill: '#64748B', 'font-size': 10,
    }, String(v)));
  }

  // X labels (first / mid / last).
  [0, Math.floor(days.length / 2), days.length - 1].filter((i) => i >= 0 && days[i]).forEach((i) => {
    svg.appendChild(h('text', {
      x: x(i), y: height - 6, class: 'soc-axis', fill: '#64748B', 'font-size': 10,
      'text-anchor': i === 0 ? 'start' : i === days.length - 1 ? 'end' : 'middle',
    }, formatDay(days[i])));
  });

  for (const s of series) {
    const pts = (s.points ?? []).map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(' ');
    svg.appendChild(h('polyline', {
      points: pts, fill: 'none',
      stroke: s.color ?? 'var(--cmd-blue)',
      'stroke-width': 2,
    }));
    (s.points ?? []).forEach((v, i) => {
      const dot = h('circle', {
        cx: x(i), cy: y(v), r: 3,
        fill: s.color ?? 'var(--cmd-blue)',
      });
      if (onHoverTitle) {
        dot.appendChild(h('title', null, onHoverTitle(s.label, days[i], v)));
      } else {
        dot.appendChild(h('title', null, `${s.label} · ${formatDay(days[i])} · ${v}`));
      }
      svg.appendChild(dot);
    });
  }

  clearHost(host);
  host.appendChild(svg);
  return svg;
}

/** Semicircle gauge for CrowdScore. */
export function gauge(value, { label = '' } = {}) {
  const v = Math.max(0, Math.min(100, value ?? 0));
  const width = 200;
  const height = 108;
  const cx = width / 2;
  const cy = height - 10;
  const r = 78;
  const arc = (from, to, color, w) => {
    const a0 = Math.PI * (1 - from / 100);
    const a1 = Math.PI * (1 - to / 100);
    const x0 = cx + r * Math.cos(a0);
    const y0 = cy - r * Math.sin(a0);
    const x1 = cx + r * Math.cos(a1);
    const y1 = cy - r * Math.sin(a1);
    const large = to - from > 50 ? 1 : 0;
    return h('path', {
      d: `M ${x0.toFixed(1)} ${y0.toFixed(1)} A ${r} ${r} 0 ${large} 1 ${x1.toFixed(1)} ${y1.toFixed(1)}`,
      fill: 'none', stroke: color, 'stroke-width': w ?? 12, 'stroke-linecap': 'round',
    });
  };
  return h('svg', {
    viewBox: `0 0 ${width} ${height}`,
    class: 'soc-chart',
    role: 'img',
    'aria-label': `score ${v} of 100, level ${label}`,
  },
    arc(0, 100, 'var(--surface-2, #1E293B)', 12),
    arc(0, v, v >= 80 ? '#10B981' : v >= 60 ? '#3B82F6' : v >= 40 ? '#F59E0B' : '#EF4444', 12),
    h('text', {
      x: cx, y: cy - 18, 'text-anchor': 'middle',
      fill: '#E2E8F0', 'font-size': 22, 'font-weight': 700,
    }, String(v)),
    h('text', {
      x: cx, y: cy - 2, 'text-anchor': 'middle',
      fill: '#94A3B8', 'font-size': 11,
    }, label));
}

export function legend(items) {
  return h('div.soc-legend', null,
    ...items.map((i) => h('span.soc-legend__item', null,
      h('i', { style: { background: i.color } }),
      i.label)));
}

/** CSV export via a client-side Blob (values are exactly what the UI shows). */
export function downloadCsv(filename, rows) {
  const csv = rows.map((r) => r.map((c) => {
    const s = c === null || c === undefined ? '' : String(c);
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }).join(',')).join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}

function clearHost(host) {
  while (host.firstChild) host.removeChild(host.firstChild);
}
