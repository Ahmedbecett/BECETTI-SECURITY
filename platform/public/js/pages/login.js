/**
 * Login screen.
 *
 * Matches the desktop agent's dark shell so an administrator moving between the
 * app and the console sees one product. Handles the three real outcomes the
 * API can return: a session, an MFA challenge, or a refusal.
 */
import { h, mount, clear } from '../dom.js';
import { login, loginMfa, ApiError } from '../api.js';

export function renderLogin(container, { onSignedIn, notice } = {}) {
  clear(container);

  const errorSlot = h('div.login__error');
  const submit = h('button.btn.btn--primary', { type: 'submit' },
    h('span', null, 'Sign in'));
  const spinner = h('span.spinner', { style: { display: 'none' } });
  submit.appendChild(spinner);

  const email = h('input.input', {
    type: 'email', name: 'email', autocomplete: 'username',
    required: true, placeholder: 'you@company.com', id: 'login-email',
  });
  const password = h('input.input', {
    type: 'password', name: 'password', autocomplete: 'current-password',
    required: true, placeholder: 'Your password', id: 'login-password',
  });

  const form = h('form.login__form', { novalidate: true });
  let mfaToken = null;

  function setBusy(busy) {
    submit.disabled = busy;
    spinner.style.display = busy ? 'inline-block' : 'none';
    submit.firstChild.textContent = busy ? 'Signing in…' : 'Sign in';
  }

  function showError(message) {
    clear(errorSlot).appendChild(
      h('div.banner.banner--danger', { role: 'alert' }, message));
  }

  function buildCredentialsStep() {
    mfaToken = null;
    clear(form);
    form.append(
      h('div.field', null,
        h('label', { for: 'login-email' }, 'Work email'),
        email),
      h('div.field', null,
        h('label', { for: 'login-password' }, 'Password'),
        password),
      errorSlot,
      submit,
      h('p.small.muted', null,
        'Protected by audit logging. Every sign-in, workspace switch and ',
        'response action is recorded against your account.'));
    setTimeout(() => email.focus(), 0);
  }

  function buildMfaStep() {
    clear(form);
    const code = h('input.input', {
      type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code',
      maxlength: '6', placeholder: '000000', id: 'login-mfa',
    });
    form.append(
      h('div.banner.banner--info', null,
        'Two-factor authentication is enabled for this account. Enter the 6-digit code from your authenticator app.'),
      h('div.field', null,
        h('label', { for: 'login-mfa' }, 'Authentication code'),
        code),
      errorSlot,
      submit,
      h('button.btn.btn--ghost', {
        type: 'button',
        onclick: () => { buildCredentialsStep(); submit.firstChild.textContent = 'Sign in'; },
      }, 'Use a different account'));
    setTimeout(() => code.focus(), 0);

    form.onsubmit = async (event) => {
      event.preventDefault();
      setBusy(true);
      clear(errorSlot);
      try {
        await loginMfa({ mfaToken, code: code.value.trim() });
        onSignedIn?.();
      } catch (err) {
        showError(err instanceof ApiError ? err.message : 'Two-factor verification failed.');
      } finally {
        setBusy(false);
      }
    };
    submit.firstChild.textContent = 'Verify';
  }

  form.onsubmit = async (event) => {
    event.preventDefault();
    if (mfaToken) return;
    clear(errorSlot);

    if (!email.value.trim() || !password.value) {
      showError('Enter your work email and password.');
      return;
    }

    setBusy(true);
    try {
      const result = await login({ email: email.value.trim(), password: password.value });
      if (result.mfaRequired) {
        mfaToken = result.mfaToken;
        setBusy(false);
        buildMfaStep();
        return;
      }
      onSignedIn?.();
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        showError('Too many attempts. Wait a minute before trying again.');
      } else if (err instanceof ApiError && err.status === 401) {
        // Deliberately generic: the API does not reveal whether the address
        // exists, and neither does the console.
        showError('Email or password is incorrect.');
      } else {
        showError(err instanceof ApiError ? err.message : 'Could not reach the platform. Check your connection.');
      }
    } finally {
      setBusy(false);
    }
  };

  buildCredentialsStep();

  const panel = h('div.login__panel', null,
    h('div.login__brand', null,
      h('div.nav__mark', null, 'B'),
      h('div', null,
        h('strong', null, 'BECETTI SECURITY'),
        h('span', null, 'SOC Console · Fleet operations'))),
    h('div.login__card', null,
      h('h1', null, 'Sign in'),
      h('p', null, 'Manage every protected Windows endpoint from one place.'),
      notice ? h('div.banner.banner--warn.mb-4', null, notice) : null,
      form,
      h('p.login__footer', null,
        'BECETTI SECURITY · Authorised administrators only.')),
    h('p.login__footer', null,
      h('span', null, 'Desktop agent and console share one account, one policy and one audit trail.')));

  mount(container, h('div.login', null, panel));
}
