/**
 * Process entry point.
 *
 * Boots the HTTP server, applies migrations, optionally seeds the demo tenant,
 * and starts background workers. Graceful shutdown drains in-flight requests.
 */
import { loadConfig } from './lib/config.js';
import { createDb, migrate } from './lib/db.js';
import { createCryptoBox, devCryptoBox } from './lib/crypto-box.js';
import { buildApp } from './app.js';
import { startWorkers } from './workers/index.js';
import { seedDemo } from '../tools/seed.js';

const config = loadConfig();

const cryptoBox =
  config.security.encryptionKey ? createCryptoBox(config.security.encryptionKey)
  : config.production ? (() => { throw new Error('ENCRYPTION_KEY is required in production.'); })()
  : devCryptoBox();

const db = await createDb({ url: config.databaseUrl || ':memory:', poolMax: config.dbPoolMax });
const migration = await migrate(db, { includeOptional: process.env.ENABLE_SUPABASE_EXTRAS === '1' });

const app = await buildApp({ config, db, cryptoBox });
let workers;

if (config.seedDemo) {
  const seeded = await seedDemo({ db, config, cryptoBox, app });
  app.log.info({ tenant: seeded.tenantSlug, events: seeded.events }, 'demo data seeded');
}

if (config.workersEnabled) {
  workers = startWorkers({ app, db, config, cryptoBox });
}
// Readiness reports this; keep it on the instance alongside `deps`.
app.decorate('workersRunning', Boolean(workers));

if (migration.executed.length > 0) app.log.info({ applied: migration.executed }, 'migrations applied');

await app.listen({ port: config.port, host: config.host });
app.log.info(`BECETTI SOC API listening on http://${config.host}:${config.port} (env=${config.nodeEnv})`);

let shuttingDown = false;
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    app.log.info({ signal }, 'shutting down');
    try {
      workers?.stop();
      await app.close();
      await db.close();
      process.exit(0);
    } catch (err) {
      app.log.error({ err }, 'shutdown error');
      process.exit(1);
    }
  });
}
