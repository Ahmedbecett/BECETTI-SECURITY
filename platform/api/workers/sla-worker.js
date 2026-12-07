/**
 * SLA sweep: finds incidents past their resolution target and records a breach
 * marker exactly once (via incident_events), plus a notification delivery for
 * tenants with channels configured.
 */
export async function runSlaSweep({ db, log }) {
  const overdue = await db.query(
    `select i.id, i.tenant_id, i.number, i.title, i.severity, i.sla_resolve_due
     from incidents i
     where i.status not in ('closed','false_positive','recovered')
       and i.sla_resolve_due is not null and i.sla_resolve_due < now()
       and not exists (
         select 1 from incident_events e
         where e.incident_id = i.id and e.kind = 'sla_breached'
       )
     limit 200`
  );
  for (const inc of overdue.rows) {
    await db.query(
      `insert into incident_events (tenant_id, incident_id, kind, detail)
       values ($1,$2,'sla_breached',$3::jsonb)`,
      [inc.tenant_id, inc.id, JSON.stringify({ dueAt: inc.sla_resolve_due, severity: inc.severity })]
    );
    await db.query(
      `insert into webhook_deliveries (tenant_id, webhook_id, event, payload)
       select $1, w.id, 'incident.sla_breached', $2::jsonb
       from webhooks w where w.tenant_id = $1 and w.enabled and 'incident.created' = any(w.events)`,
      [inc.tenant_id, JSON.stringify({ incidentId: inc.id, number: Number(inc.number), title: inc.title, dueAt: inc.sla_resolve_due })]
    ).catch((err) => log?.warn?.({ err }, 'sla notification queue failed'));
  }
  return { processed: overdue.rows.length };
}
