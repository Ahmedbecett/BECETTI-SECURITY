/**
 * Extended detection and response — correlation across sources.
 *
 * The point of XDR is not more data. It is that a phishing email delivered at
 * 09:14, clicked at 09:22, and a payload running on a laptop at 09:24 are one
 * event, not three unrelated alerts. An analyst who has to join those by hand
 * misses the third one.
 *
 * Correlation is deterministic and explainable: every correlation stores the
 * pivot (the email address or hostname that joined the events) and the ordered
 * story, so an analyst can see why the platform believes they belong together.
 * A heuristic that cannot explain itself is worse than no correlation at all,
 * because it teaches people to trust arbitrary groupings.
 */

/** Normalise a vendor payload into the platform's event shape. */
export function normalizeEvent(kind, payload) {
  const p = payload ?? {};
  const occurredAt = parseTime(
    p.occurredAt
    ?? p.timestamp
    ?? p.CreatedTime          // Microsoft 365 unified audit log
    ?? p.RecordCreationTime   // some M365 surfaces
    ?? p.published            // Okta System Log
    ?? p.time                 // generic / Google
    ?? p.createdDateTime,     // Microsoft Graph
  );

  switch (kind) {
    case 'microsoft365':
      return fromMicrosoft365(p, occurredAt);
    case 'google_workspace':
      return fromGoogleWorkspace(p, occurredAt);
    case 'linux_host':
      return fromLinuxHost(p, occurredAt);
    case 'aws_cloudtrail':
      return fromCloudTrail(p, occurredAt);
    case 'okta':
      return fromOkta(p, occurredAt);
    default:
      return fromGeneric(p, occurredAt);
  }
}

function parseTime(value) {
  if (!value) return new Date();
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? new Date() : d;
}

const lower = (v) => (v == null ? null : String(v).toLowerCase());
const truncate = (v, n) => (v == null ? null : String(v).length > n ? `${String(v).slice(0, n - 1)}…` : String(v));

/**
 * Microsoft 365 audit events.
 *
 * The `Operation` field is the only reliable discriminator in the M365 audit
 * schema — the payload shape changes per operation and there is no type field.
 * Routing on the operation name (rather than guessing from which keys happen to
 * be present) is what makes a `UserLoggedIn` event recognisable as a sign-in.
 * Guessing produced a silent failure: sign-ins landed in the generic bucket and
 * the credential-attack correlation never fired.
 */
const M365_OPERATIONS = {
  email: /^(message|threat|airinvestigation|quarantine|safelinks|click)/i,
  click: /^(clickurl|clicksafetytip|safelinksclick|atpclicks)/i,
  signin: /^(userloggedin|userloginfailed|userlogin|signin|logon|renewalsecuritytoken)/i,
  file: /^(fileaccessed|filedownloaded|filesync|filepreviewed|fileuploaded|filemodified)/i,
};

function m365Class(operation) {
  const op = String(operation ?? '');
  if (!op) return null;
  if (M365_OPERATIONS.click.test(op)) return 'click';
  for (const [cls, re] of Object.entries(M365_OPERATIONS)) {
    if (re.test(op)) return cls;
  }
  return null;
}

function fromMicrosoft365(p, occurredAt) {
  const operation = String(p.Operation ?? p.operation ?? '');
  const op = lower(operation);
  const cls = m365Class(operation);

  if (cls === 'click') {
    return {
      category: 'email_click',
      severity: 'high',
      actor: lower(p.UserId ?? p.OrganizationId),
      target: p.Url ?? p.TargetUrl ?? p.URL ?? null,
      userEmail: lower(p.UserId),
      hostname: null,
      sourceIp: p.ClientIP ?? p.IPAddress ?? null,
      detail: { operation, url: p.Url ?? p.TargetUrl ?? null, blocked: /blocked|denied/i.test(String(p.Action ?? p.Verdict ?? '')) },
      occurredAt,
    };
  }

  if (cls === 'email') {
    const threat = String(p.ThreatType ?? p.Verdict ?? p.FilterVerdict ?? '');
    const delivered = !/quarantine|block|spam|phish/i.test(threat)
      && !/quarantine|block/i.test(String(p.Action ?? ''));
    const suspicious = /phish|malware|malicious|spam/i.test(threat) || /threatintelligence|airinvestigation/i.test(operation);
    return {
      category: 'email_delivery',
      severity: suspicious ? 'high' : 'info',
      actor: p.SenderAddress ?? p.From ?? p.P1Sender ?? null,
      target: p.RecipientAddress ?? p.To ?? p.P2Recipient ?? null,
      userEmail: lower(p.RecipientAddress ?? p.To ?? p.P2Recipient),
      hostname: null,
      sourceIp: p.SenderIP ?? p.SenderIPv4 ?? null,
      detail: { subject: p.Subject ?? null, threatType: p.ThreatType ?? null, delivered, operation },
      occurredAt,
    };
  }

  if (cls === 'signin') {
    const failed = /failed/i.test(operation)
      || /fail/i.test(String(p.ResultStatus ?? p.Status ?? p.LogonType ?? ''))
      || /failure/i.test(String(p.Outcome ?? ''));
    return {
      category: 'identity_signin',
      severity: failed ? 'medium' : 'info',
      actor: lower(p.UserPrincipalName ?? p.UserId),
      target: p.ApplicationId ?? p.AppDisplayName ?? p.Application ?? null,
      userEmail: lower(p.UserPrincipalName ?? p.UserId),
      hostname: null,
      sourceIp: p.ClientIP ?? p.IPAddress ?? p.ActorIpAddress ?? null,
      // `result` keeps its raw value; correlate() and the UI both read it.
      detail: { result: failed ? 'failure' : 'success', rawResult: p.ResultStatus ?? p.Status ?? null, app: p.AppDisplayName ?? null, operation },
      occurredAt,
    };
  }

  if (cls === 'file') {
    return {
      category: 'endpoint_file',
      severity: 'info',
      actor: lower(p.UserId),
      target: p.ObjectId ?? p.SourceFileName ?? null,
      userEmail: lower(p.UserId),
      hostname: lower(p.DeviceName ?? p.HostName),
      sourceIp: p.ClientIP ?? null,
      detail: { operation, fileName: p.SourceFileName ?? null },
      occurredAt,
    };
  }

  return fromGeneric(p, occurredAt);
}

function fromGoogleWorkspace(p, occurredAt) {
  const name = lower(p.event_name ?? p.events?.[0]?.name);
  const actor = lower(p.actor?.email ?? p.actor_email);
  const params = p.events?.[0]?.parameters ?? {};

  if (name?.includes('gmail') || name?.includes('email')) {
    return {
      category: 'email_delivery',
      severity: /malware|phish/i.test(String(p.alert_type ?? '')) ? 'high' : 'info',
      actor: p.sender ?? null,
      target: actor,
      userEmail: actor,
      hostname: null,
      sourceIp: params.ip_address ?? null,
      detail: { eventName: name, alertType: p.alert_type ?? null },
      occurredAt,
    };
  }

  if (name?.includes('login')) {
    // Google reports the outcome in `login_type`; LOOKUP_ONLY and
    // PASSWORD_LEAK_DETECTED are emphatically not failures.
    const loginType = String(params.login_type ?? '');
    const failed = /login_failure|failed/i.test(loginType)
      || /login_failure|failed/i.test(String(p.event_name ?? p.events?.[0]?.name ?? ''));
    return {
      category: 'identity_signin',
      severity: failed ? 'medium' : 'info',
      actor,
      target: p.actor?.application ?? null,
      userEmail: actor,
      hostname: null,
      sourceIp: params.ip_address ?? null,
      detail: { result: failed ? 'failure' : 'success', rawResult: loginType || null, eventName: name },
      occurredAt,
    };
  }

  if (name?.includes('suspicious') || name?.includes('phishing')) {
    return {
      category: 'email_delivery',
      severity: 'high',
      actor: p.sender ?? null,
      target: actor,
      userEmail: actor,
      hostname: null,
      sourceIp: params.ip_address ?? null,
      detail: { eventName: name, alertType: p.alert_type ?? null },
      occurredAt,
    };
  }

  return fromGeneric(p, occurredAt);
}

function fromLinuxHost(p, occurredAt) {
  // A Linux server must be joinable to a narrative, or unifying it with M365
  // and Google Workspace is cosmetic: the process would be recorded and could
  // never be the "and then the payload ran" step of a phishing story.
  const user = p.userEmail ?? p.email ?? p.user ?? p.username ?? null;
  const looksLikeEmail = typeof user === 'string' && user.includes('@');
  return {
    category: 'linux_process',
    severity: p.severity ?? 'info',
    actor: lower(user),
    target: p.process ?? p.command ?? p.cmdline ?? null,
    userEmail: looksLikeEmail ? lower(user) : null,
    hostname: lower(p.hostname ?? p.host),
    sourceIp: p.src_ip ?? null,
    detail: { process: p.process ?? null, command: p.command ?? p.cmdline ?? null, user: lower(user) },
    occurredAt,
  };
}

function fromCloudTrail(p, occurredAt) {
  const error = Boolean(p.errorCode);
  return {
    category: 'cloud_api_call',
    severity: error ? 'medium' : /delete|put-bucket-policy|create-access-key/i.test(String(p.eventName ?? '')) ? 'high' : 'info',
    actor: lower(p.userIdentity?.userName ?? p.userIdentity?.arn),
    target: p.eventName ?? null,
    userEmail: null,
    hostname: null,
    sourceIp: p.sourceIPAddress ?? null,
    detail: { eventName: p.eventName ?? null, errorCode: p.errorCode ?? null, region: p.awsRegion ?? null },
    occurredAt,
  };
}

function fromOkta(p, occurredAt) {
  const outcome = String(p.outcome?.result ?? '');
  const failed = /FAILURE|DENY|CHALLENGE/i.test(outcome);
  return {
    category: p.eventType?.includes('mfa') ? 'identity_mfa' : 'identity_signin',
    severity: failed ? 'medium' : 'info',
    actor: lower(p.actor?.alternateId),
    target: p.target?.[0]?.displayName ?? null,
    userEmail: lower(p.actor?.alternateId),
    hostname: null,
    sourceIp: p.client?.ipAddress ?? null,
    // `result` is the shared field correlate() reads; `outcome` keeps Okta's
    // raw vocabulary for the audit view.
    detail: { result: failed ? 'failure' : 'success', outcome: outcome || null, eventType: p.eventType ?? null },
    occurredAt,
  };
}

function fromGeneric(p, occurredAt) {
  return {
    category: p.category ?? 'endpoint_process',
    severity: p.severity ?? 'info',
    actor: p.actor ?? null,
    target: p.target ?? null,
    userEmail: lower(p.userEmail),
    hostname: lower(p.hostname),
    sourceIp: p.sourceIp ?? null,
    detail: p.detail ?? {},
    occurredAt,
  };
}

/**
 * Correlate recent events into attack narratives.
 *
 * Three shapes are worth joining, and each needs a different pivot:
 *
 *  1. **Phishing → execution**: a suspicious email to an address, then a
 *     process on the machine that account uses, within the window. Pivot: the
 *     recipient's email address.
 *  2. **Impossible travel / credential stuffing → MFA**: failed sign-ins from
 *     several IPs, then a success. Pivot: the account.
 *  3. **Cloud key abuse**: an access key created, then API calls from a new IP.
 *     Pivot: the source IP.
 *
 * Anything that does not match one of these is deliberately *not* correlated.
 * Inventing narratives from proximity alone is how an alert feed becomes noise.
 */
export function correlate(events, { windowMinutes = 120 } = {}) {
  const correlations = [];
  const sorted = [...events].sort((a, b) => new Date(a.occurredAt) - new Date(b.occurredAt));
  const windowMs = windowMinutes * 60_000;

  // "The payload ran" looks the same on either platform. Restricting this to
  // endpoint_process silently excluded every Linux host from the narrative.
  const EXECUTION_CATEGORIES = new Set(['endpoint_process', 'linux_process']);

  // ---- 1. email delivery → click → endpoint execution ---------------------
  //
  // The click is optional and is treated as evidence, not as a requirement: an
  // employee may open a link in a client that never reports the click, and the
  // payload still runs. Requiring the click would mean missing the worse case.
  const suspiciousEmails = sorted.filter(
    (e) => e.category === 'email_delivery' && ['high', 'critical'].includes(e.severity) && e.userEmail,
  );

  for (const email of suspiciousEmails) {
    const emailAt = new Date(email.occurredAt);
    const elapsed = (e) => new Date(e.occurredAt) - emailAt;

    const clicks = sorted.filter(
      (e) => e.category === 'email_click'
        && e.userEmail === email.userEmail
        && elapsed(e) >= 0 && elapsed(e) <= windowMs,
    );

    const executions = sorted.filter(
      (e) => EXECUTION_CATEGORIES.has(e.category)
        && e.userEmail === email.userEmail
        && elapsed(e) >= 0 && elapsed(e) <= windowMs,
    );
    if (executions.length === 0 && clicks.length === 0) {
      // A blocked phish with nothing after it is still worth telling the
      // analyst about, but it is an email-security finding, not an XDR
      // narrative. It is left to the M365 source's own alerting.
      continue;
    }

    const firstExecution = executions[0];
    const firstClick = clicks[0];

    const story = [{ at: email.occurredAt, source: 'email', text: `Suspicious message reached ${email.userEmail}${email.detail?.threatType ? ` (${email.detail.threatType})` : ''}` }];
    if (firstClick) {
      story.push({ at: firstClick.occurredAt, source: 'email', text: `Link opened${firstClick.target ? `: ${truncate(firstClick.target, 80)}` : ''}` });
    }
    if (!firstExecution) {
      // Clicked but nothing ran yet: this is an intervention window, and the
      // severity reflects that a human action has already happened.
      correlations.push({
        kind: 'phishing_clicked',
        title: `Phishing link opened by ${email.userEmail}`,
        severity: 'high',
        pivot: email.userEmail,
        story,
        eventIds: [email.id, ...clicks.map((e) => e.id)].filter(Boolean),
        eventRefs: [email, ...clicks],
      });
      continue;
    }

    story.push({ at: firstExecution.occurredAt, source: 'endpoint', text: `${firstExecution.target ?? 'A process'} started on ${firstExecution.hostname ?? 'the endpoint'}` });

    correlations.push({
      kind: 'phishing_to_execution',
      title: `Likely phishing payload ran on ${firstExecution.hostname ?? 'an endpoint'}`,
      severity: 'critical',
      pivot: email.userEmail,
      story,
      eventIds: [email.id, ...clicks.map((e) => e.id), ...executions.map((e) => e.id)].filter(Boolean),
      eventRefs: [email, ...clicks, ...executions],
    });
  }

  // ---- 2. failed sign-ins → success --------------------------------------
  const byAccount = new Map();
  for (const event of sorted) {
    if (!['identity_signin', 'identity_mfa'].includes(event.category) || !event.userEmail) continue;
    if (!byAccount.has(event.userEmail)) byAccount.set(event.userEmail, []);
    byAccount.get(event.userEmail).push(event);
  }

  for (const [account, accountEvents] of byAccount) {
    const failures = accountEvents.filter((e) => e.detail?.result && /fail/i.test(String(e.detail.result)));
    const successes = accountEvents.filter((e) => !e.detail?.result || /success|succeed/i.test(String(e.detail.result)));
    if (failures.length < 3 || successes.length === 0) continue;

    const ips = new Set(failures.map((f) => f.sourceIp).filter(Boolean));
    if (ips.size < 2) continue; // one IP is a typo, many IPs is an attack

    const firstSuccess = successes.find((s) => new Date(s.occurredAt) >= new Date(failures[0].occurredAt));
    if (!firstSuccess) continue;

    correlations.push({
      kind: 'credential_attack',
      title: `Sign-in attack on ${account} followed by a success`,
      severity: 'high',
      pivot: account,
      story: [
        { at: failures[0].occurredAt, source: 'identity', text: `${failures.length} failed sign-ins from ${ips.size} addresses` },
        { at: firstSuccess.occurredAt, source: 'identity', text: `Successful sign-in${firstSuccess.sourceIp ? ` from ${firstSuccess.sourceIp}` : ''}` },
      ],
      eventIds: [...failures, firstSuccess].map((e) => e.id).filter(Boolean),
      eventRefs: [...failures, firstSuccess],
    });
  }

  // ---- 3. cloud key creation → calls from a new address -------------------
  const keyCreations = sorted.filter(
    (e) => e.category === 'cloud_api_call' && /createaccesskey|create-access-key/i.test(String(e.target ?? e.detail?.eventName ?? '')),
  );
  for (const creation of keyCreations) {
    const followUps = sorted.filter(
      (e) => e.category === 'cloud_api_call' && e.id !== creation.id
        && e.sourceIp && creation.sourceIp && e.sourceIp !== creation.sourceIp
        && new Date(e.occurredAt) > new Date(creation.occurredAt)
        && new Date(e.occurredAt) - new Date(creation.occurredAt) <= windowMs,
    );
    if (followUps.length === 0) continue;

    correlations.push({
      kind: 'cloud_key_abuse',
      title: 'Access key created, then used from a different address',
      severity: 'critical',
      pivot: followUps[0].sourceIp,
      story: [
        { at: creation.occurredAt, source: 'cloud', text: `Access key created${creation.actor ? ` by ${creation.actor}` : ''}` },
        { at: followUps[0].occurredAt, source: 'cloud', text: `${followUps.length} API call(s) from ${followUps[0].sourceIp}` },
      ],
      eventIds: [creation.id, ...followUps.map((e) => e.id)].filter(Boolean),
      eventRefs: [creation, ...followUps],
    });
  }

  // One event must not appear in two narratives of the same kind, or the
  // analyst investigates the same thing twice.
  const seen = new Set();
  return correlations.filter((c) => {
    const key = `${c.kind}:${c.eventIds.slice(0, 2).join(',')}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export const __test__ = { fromGeneric };
