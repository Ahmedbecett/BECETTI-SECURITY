# Observability: Prometheus, alerting and Grafana

Everything in this folder is operator tooling for the control plane. None of it is part of the
product, and nothing here contains a secret.

## What the API exports

`GET /metrics` answers only when `Metrics:ApiKey` is set on the server. The key is sent either as
`X-Metrics-Key: <key>` or as `Authorization: Bearer <key>` (what Prometheus sends).

| Metric | Meaning |
| --- | --- |
| `becetti_up` | 1 while the process answers a scrape |
| `becetti_process_start_time_seconds` | Process start time (Unix epoch) |
| `becetti_api_requests_total{method,route,status}` | Requests by route template - never by raw path |
| `becetti_api_request_duration_seconds_{sum,count}{method,route}` | Request time by route template |
| `becetti_agent_heartbeats_total{organization}` | Heartbeats received |
| `becetti_agent_enrollments_total{organization}` | Enrollment tokens redeemed |
| `becetti_devices{organization,state}` | Enrolled endpoints, `online` (seen in 15 min) or `offline` |
| `becetti_alerts_open{organization,severity}` | Alerts that are new or acknowledged |
| `becetti_commands_pending{organization}` | Signed commands waiting for delivery |
| `becetti_subscription_seats{organization,status}` | Seats bought |
| `becetti_subscription_seats_used{organization}` | Enrolled endpoints (seats in use) |
| `becetti_subscription_active{organization,status}` | 1 when service is allowed, 0 when suspended |
| `becetti_build_info{version}` | Build version |

No tenant name, user, device identity, token or query string is ever a label.

## Run it

1. Put the server's `Metrics:ApiKey` into `secrets/becetti-metrics-key` (one line). The file is
   ignored by git.
2. Edit `prometheus/prometheus.yml` and replace `api.example.test` with the API address. Use
   `scheme: http` and `host.docker.internal:5080` when the API runs on the same machine.
3. Start it:

   ```
   docker compose -f observability/docker-compose.yml up -d
   ```

   Prometheus is on <http://localhost:9090>, Grafana on <http://localhost:3000> (admin / admin -
   change it before putting the machine on a network).

The three dashboards in `grafana/dashboards/` are provisioned automatically into the `BECETTI`
folder: control plane, fleet and service level.

## Alerts and the service level

`prometheus/alerts.yml` defines recording rules and alerts for availability, latency, fleet health
and billing. The "request success ratio" counts 5xx answers as failures:

```
1 - (sum(rate(becetti_api_requests_total{status=~"5.."}[30d])) / sum(rate(becetti_api_requests_total[30d])))
```

It is an operational indicator computed from requests, not a contractual uptime figure: a period
with no traffic at all has no ratio, and a proxy outage that never reaches the API is not counted.
The rules are not wired to a notification channel; point Alertmanager (or any Prometheus-compatible
alert receiver) at them.

## Not verified

The Prometheus rules and the Grafana dashboards were checked for syntax only. They have not been
loaded by a real Prometheus or Grafana, and no alert has fired in a live deployment.
