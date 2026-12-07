/**
 * Background workers.
 *
 * Each worker is an interval loop with its own error isolation: one failing job
 * can never take the others (or the API) down. Intervals are conservative by
 * default and configurable through environment variables.
 *
 *   webhook-delivery   retries queued webhook deliveries with backoff
 *   retention          enforces per-tenant data retention nightly
 *   rollups            precomputes hourly telemetry aggregates
 *   sla-sweep          flags overdue incidents and emits notifications
 *   playbook-dispatcher triggers playbooks on new critical detections
 */
import { deliverPending } from './webhook-worker.js';
import { runRollups } from './rollup-worker.js';
import { runRetentionSweep } from './retention-worker.js';
import { runSlaSweep } from './sla-worker.js';
import { runPlaybookDispatcher } from './playbook-worker.js';

export function startWorkers({ app, db, config, cryptoBox }) {
  const log = app.log;
  const timers = [];
  const running = new Set();

  const schedule = (name, intervalMs, fn) => {
    const tick = async () => {
      if (running.has(name)) return; // prevent overlap
      running.add(name);
      const started = Date.now();
      try {
        const result = await fn();
        if (result && (result.processed > 0 || result.deleted > 0)) {
          log.info({ worker: name, ...result, durationMs: Date.now() - started }, 'worker tick');
        }
      } catch (err) {
        log.error({ worker: name, err }, 'worker tick failed');
      } finally {
        running.delete(name);
      }
    };
    const timer = setInterval(tick, intervalMs);
    timer.unref?.();
    timers.push(timer);
    // Run once shortly after boot so the first results appear without waiting.
    setTimeout(tick, 1500 + Math.random() * 3000).unref?.();
    return timer;
  };

  schedule('webhook-delivery', intEnv('WORKER_WEBHOOK_MS', 15_000), () =>
    deliverPending({ db, cryptoBox, log, limit: 25 })
  );
  schedule('rollups', intEnv('WORKER_ROLLUP_MS', 10 * 60_000), () => runRollups({ db, log }));
  schedule('retention', intEnv('WORKER_RETENTION_MS', 6 * 3600_000), () =>
    runRetentionSweep({ db, config, log })
  );
  schedule('sla-sweep', intEnv('WORKER_SLA_MS', 5 * 60_000), () => runSlaSweep({ db, log }));
  schedule('playbooks', intEnv('WORKER_PLAYBOOK_MS', 30_000), () =>
    runPlaybookDispatcher({ db, app, log })
  );

  return {
    stop() {
      for (const t of timers) clearInterval(t);
      timers.length = 0;
    },
  };
}

function intEnv(name, fallback) {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n >= 1000 ? n : fallback;
}
