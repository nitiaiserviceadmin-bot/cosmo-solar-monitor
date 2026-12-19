'use strict';
const config = require('./config');
const { createApp } = require('./app');
const alerts = require('./alerts');
const { pool } = require('./db');

const server = createApp().listen(config.port, () => console.log(`Cosmo Solar Monitor on :${config.port}`));
alerts.start(config.alertIntervalMs);

for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => server.close(() => pool.end().then(() => process.exit(0))));
}
