/**
 * Console entry point. Decides between the login screen and the app shell,
 * and owns the single transition between them.
 */
import { h, mount, clear } from './dom.js';
import { resumeSession, onAuthLost, clearSession } from './api.js';
import { renderLogin } from './pages/login.js';
import { createShell } from './shell.js';
import { notifyWarn } from './ui.js';

const root = document.getElementById('app');
let shell = null;

function showLogin(notice) {
  shell = null;
  document.title = 'Sign in · BECETTI SECURITY';
  renderLogin(root, {
    notice,
    onSignedIn: () => showApp(),
  });
}

async function showApp() {
  clear(root);
  shell = createShell({
    container: root,
    onSignOut: () => {
      clearSession();
      showLogin();
    },
  });
  try {
    await shell.start();
  } catch (err) {
    // bootstrap() already threw; present a readable refusal rather than a
    // blank page.
    showLogin(err?.message ? String(err.message) : 'Your session has ended. Sign in again.');
  }
}

// A revoked or expired session drops the user back to login once, with an
// explanation — never a silent blank screen.
onAuthLost(() => {
  if (shell) {
    shell = null;
    showLogin('Your session has ended. Sign in again to continue.');
  }
});

async function boot() {
  mount(root, h('div.login', null,
    h('div.login__panel', null,
      h('div.login__brand', null,
        h('div.nav__mark', null, 'B'),
        h('div', null,
          h('strong', null, 'BECETTI SECURITY'),
          h('span', null, 'SOC Console · Fleet operations'))),
      h('div.row', { style: { gap: '12px', color: 'var(--text-muted)' } },
        h('span.spinner'), h('span', null, 'Restoring session…')))));

  const me = await resumeSession();
  if (me) {
    await showApp();
  } else {
    showLogin();
  }

  // Surface an offline state: a SOC console that silently stops updating is
  // worse than one that says so.
  window.addEventListener('offline', () => {
    notifyWarn('You are offline', 'Live data will resume when the connection returns.');
  });
}

boot().catch((err) => {
  showLogin(`Could not start the console: ${err.message}`);
});

// Restore the persisted theme and language before the shell paints so the
// first frame already matches the operator's choice (spec section 2).
try {
  const theme = localStorage.getItem('becetti.theme');
  if (theme) document.documentElement.dataset.theme = theme;
  const lang = localStorage.getItem('becetti.lang');
  if (lang) {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  }
} catch { /* private mode: defaults stand */ }
