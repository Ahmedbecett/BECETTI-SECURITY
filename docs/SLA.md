# Service level reporting

What the control plane measures about the service it delivers to a tenant, how it is exposed,
and what it deliberately does not claim. This module is a measurement report; it is not a
contract.

## Objectives

The plan of the organization decides the objectives. Every value can be overridden for the whole
server with the matching `Sla__*` environment variable (a value that is not a number in range is
ignored).

| Objective | Enterprise | Business | Pro | Free | Override |
| --- | --- | --- | --- | --- | --- |
| API availability | 99.9 % | 99.9 % | 99.5 % | 99.0 % | `Sla__ApiAvailabilityPercent` |
| Critical alert answered within | 15 min | 30 min | 60 min | 240 min | `Sla__CriticalResponseMinutes` |
| High alert answered within | 60 min | 240 min | 480 min | 1440 min | `Sla__HighResponseMinutes` |
| Critical alert resolved within | 8 h | 24 h | 48 h | 72 h | `Sla__CriticalResolutionHours` |
| Share of the three above that must be inside their limit | 99 % | 98 % | 95 % | 90 % | `Sla__ResponsePercent` |
| Enrolled endpoints reporting | 99 % | 97 % | 95 % | 90 % | `Sla__EndpointReportingPercent` |
| "Reporting" means a heartbeat within | 15 min | 15 min | 15 min | 15 min | `Sla__HeartbeatMinutes` |
| Response command completed within | 30 min | 60 min | 120 min | 240 min | `Sla__CommandCompletionMinutes` |

An organization without a subscription row is reported as `Free`.

## Rules of measurement

* **Answered** means acknowledged, or resolved without being acknowledged.
* An alert that is still waiting counts as "inside the limit" only while it is inside it. Once
  it is past the limit it is a breach in every report until it is answered.
* A suppressed alert is not measured. Low and Medium severities have no objective.
* A command that failed or expired never counts as completed. A cancelled command is not measured.
* A period that ends in the past is judged as of its end: an alert answered after the period
  closed was still unanswered when it closed.
* An objective with nothing to measure is reported as `measured: null, met: null` - never as met.
* The report lists at most 200 breaches (open ones first, then oldest); `breachCount` is the total.

## API

| Route | Role | What it returns |
| --- | --- | --- |
| `GET /api/v1/sla?days=30` | Viewer | The report as JSON. `from` and `to` may be given instead of `days`; the period cannot exceed 366 days. |
| `GET /api/v1/sla/export?format=csv\|pdf` | Admin | The same report as a file; audited as `sla.export`. |

The JSON report contains `plan`, `objectives`, `results` (one entry per objective: `key`, `title`,
`target`, `measured`, `met`, `sampleSize`, `detail`), `breaches` (`kind`, `subject`, `severity`,
`since`, `ageMinutes`, `allowedMinutes`, `open`, `detail`), `breachCount` and `compliant`.

## Prometheus

| Metric | Meaning |
| --- | --- |
| `becetti_sla_alerts_overdue{organization,severity}` | Alerts that have waited longer than the response time their plan promises. |
| `becetti_sla_oldest_unanswered_alert_seconds{organization}` | Age of the oldest alert nobody has answered. |

Both are computed from the open alerts only, so a scrape stays cheap. `observability/` ships the
alert rules `BecettiAlertsOverdue` and `BecettiAlertUnansweredTooLong` and two panels in the
"BECETTI service level" dashboard.

## What this does not claim

* **Availability is per process.** It is the share of requests handled by this API process that
  did not end in a 5xx, since the process started; a restart resets it, and a process that is
  down handles no requests at all. The 30-day figure is measured by Prometheus
  (`becetti:api_request_success_ratio:30d`) and still counts only requests that were made.
  Contractual uptime needs an external probe; none is part of this repository.
* **Endpoint reporting is "now".** Heartbeat history is not stored by the API. Prometheus keeps
  the history of `becetti_devices`.
* **No history is stored by the API.** A report is computed on demand from the tenant's rows;
  there is no table to edit afterwards, and no background job.
* **It is not a contract.** The objectives above are defaults in code; a legal SLA, a status
  page and any service credit are documents and processes, not code.

## Verification status

Not compiled, not run. The service, controller, tests, console view, metrics and rules were
written and syntax-checked in an environment without a .NET SDK, and CI has been blocked at the
account level since `afd40b1` (see [CI-WITHOUT-GITHUB-BILLING.md](CI-WITHOUT-GITHUB-BILLING.md)).
The console view was driven by a jsdom harness against a fixture report; the API tests in
`tests/Becetti.Security.Api.Tests/SlaTests.cs` have never executed.
