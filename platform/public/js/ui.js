/**
 * Shared UI primitives: toasts, modals, status pills, empty states.
 * Every screen uses these so error handling and destructive-confirmation look
 * identical everywhere — an admin should never have to re-learn a dialog.
 */
import { h, clear, trapFocus, icon } from './dom.js';
import { ICONS } from './icons.js';

const toastRoot = () => document.getElementById('toasts');

export function toast(title, message, kind = 'info', timeoutMs = 4500) {
  const root = toastRoot();
  if (!root) return () => {};
  const el = h(`div.toast.toast--${kind}`, { role: 'alert' },
    h('strong', null, title),
    message ? h('p', null, message) : null);
  root.appendChild(el);
  const remove = () => el.remove();
  const timer = setTimeout(remove, timeoutMs);
  el.addEventListener('click', () => { clearTimeout(timer); remove(); });
  return remove;
}

export const notifyOk = (title, message) => toast(title, message, 'ok');
export const notifyWarn = (title, message) => toast(title, message, 'warn', 6000);
export const notifyError = (title, message) => toast(title, message, 'danger', 8000);

/**
 * Show a modal. `render(close)` returns the content node; `footer(close)`
 * returns buttons. Resolves when closed.
 */
export function modal({ title, subtitle, render, footer, width, onClose }) {
  const root = document.getElementById('modal-root');
  if (!root) return Promise.resolve();

  const previousFocus = document.activeElement;
  let disposeTrap = null;

  return new Promise((resolve) => {
    const close = (value) => {
      disposeTrap?.();
      document.removeEventListener('keydown', onKey);
      backdrop.remove();
      if (previousFocus instanceof HTMLElement) previousFocus.focus();
      onClose?.();
      resolve(value);
    };

    const onKey = (event) => {
      if (event.key === 'Escape') { event.preventDefault(); close(undefined); }
    };

    const backdrop = h('div.modal-backdrop', {
      onclick: (event) => { if (event.target === backdrop) close(undefined); },
    });

    const dialog = h('div.modal', { role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('div.modal__header', null,
        h('h3', null, title),
        h('button.btn.btn--ghost.btn--icon', {
          type: 'button', 'aria-label': 'Close', onclick: () => close(undefined),
        }, icon(ICONS.close))),
      subtitle ? h('p.secondary.small', { style: { padding: '12px 24px 0' } }, subtitle) : null,
      h('div.modal__body', null, render(close)),
      footer ? h('div.modal__footer', null, footer(close)) : null);

    if (width) dialog.style.width = width;

    backdrop.appendChild(dialog);
    root.appendChild(backdrop);
    document.addEventListener('keydown', onKey);
    disposeTrap = trapFocus(dialog);

    const first = dialog.querySelector('input,select,textarea,button.btn--primary') ?? dialog.querySelector('button');
    first?.focus();
  });
}

/** A destructive-action confirmation requiring an explicit click. */
export function confirmDanger({ title, body, confirmLabel, onConfirm }) {
  return modal({
    title,
    render: () => h('div.stack', null,
      h('p.secondary', null, body)),
    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close(false) }, 'Cancel'),
      h('button.btn.btn--danger', {
        type: 'button',
        onclick: async () => {
          close(true);
          await onConfirm();
        },
      }, confirmLabel ?? 'Confirm'),
    ],
  });
}

const STATUS_STYLES = {
  online: ['ok', 'Online'],
  offline: ['muted', 'Offline'],
  stale: ['warn', 'Stale'],
  isolated: ['danger', 'Isolated'],
  compromised: ['danger', 'Compromised'],
  at_risk: ['warn', 'At risk'],
  decommissioned: ['muted', 'Decommissioned'],
  active: ['ok', 'Active'],
  pending: ['warn', 'Pending'],
  suspended: ['danger', 'Suspended'],
  critical: ['danger', 'Critical'],
  high: ['danger', 'High'],
  medium: ['warn', 'Medium'],
  low: ['info', 'Low'],
  informational: ['muted', 'Info'],
  open: ['danger', 'Open'],
  investigating: ['warn', 'Investigating'],
  contained: ['info', 'Contained'],
  resolved: ['ok', 'Resolved'],
  closed: ['muted', 'Closed'],
  false_positive: ['muted', 'False positive'],
  pending_approval: ['warn', 'Awaiting approval'],
  dispatched: ['info', 'Dispatched'],
  executing: ['info', 'Executing'],
  completed: ['ok', 'Completed'],
  succeeded: ['ok', 'Succeeded'],
  failed: ['danger', 'Failed'],
  rejected: ['danger', 'Rejected'],
  expired: ['muted', 'Expired'],
};

export function statusPill(status) {
  const key = String(status ?? '').toLowerCase();
  const [kind, label] = STATUS_STYLES[key] ?? ['muted', key ? key.replace(/_/g, ' ') : 'Unknown'];
  return h(`span.pill.pill--${kind}`, null, label);
}

export function emptyState({ title, message, action, iconName = 'devices' }) {
  return h('div.empty', null,
    icon(ICONS[iconName] ?? ICONS.devices, 32),
    h('h3', null, title),
    message ? h('p', null, message) : null,
    action ?? null);
}

export function skeletonRows(columns, rows = 5) {
  return h('div.card__body', null,
    h('div.stack', { style: { gap: '12px' } }, Array.from({ length: rows }, () => (
      h('div.row', null, Array.from({ length: columns }, (_, i) => (
        h('div.skeleton.flex-1', { style: { height: '14px', maxWidth: i === 0 ? '180px' : '120px' } })
      )))
    ))));
}

export function errorState(error, retry) {
  return emptyState({
    title: 'Could not load this view',
    message: error?.message ?? 'The console could not reach the API.',
    action: retry ? h('button.btn', { type: 'button', onclick: retry }, 'Retry') : null,
    iconName: 'alert',
  });
}

/** Small labelled progress meter used by posture/compliance screens. */
export function meter(value, { max = 100, kind } = {}) {
  const pct = Math.max(0, Math.min(100, max === 0 ? 0 : (value / max) * 100));
  const colour = kind ?? (pct >= 80 ? 'var(--status-ok)' : pct >= 50 ? 'var(--status-warn)' : 'var(--status-danger)');
  return h('div.meter', { role: 'progressbar', 'aria-valuenow': String(Math.round(value)), 'aria-valuemin': '0', 'aria-valuemax': String(max) },
    h('div.meter__fill', { style: { width: `${pct}%`, background: colour } }));
}

export { clear };
