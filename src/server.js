import { config } from './config.js';
import { createApp } from './app.js';
import { closeDb } from './db.js';

const app = createApp();

const server = app.listen(config.port, config.host, () => {
  const displayHost = config.host === '0.0.0.0' ? 'localhost' : config.host;
  const lines = ['', '  Chaperone is running', `  Open:      ${config.publicUrl || `http://${displayHost}:${config.port}`}`, `  Data:      ${config.dataDir}`];
  if (!app.locals.isSetupComplete()) {
    lines.push('', `  Setup code: ${app.locals.setupCode}`, '  Type this on the setup screen to create your vault.');
  }
  if (!config.trustProxy && config.publicUrl.startsWith('https://')) {
    lines.push('', '  PUBLIC_URL uses https but TRUST_PROXY is off. Behind a reverse proxy, set', '  TRUST_PROXY=true so sign-in cookies get marked Secure.');
  }
  lines.push('');
  console.log(lines.join('\n'));
});

server.requestTimeout = 30000;
server.headersTimeout = 20000;
server.keepAliveTimeout = 5000;

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') console.error(`[chaperone] Port ${config.port} is already in use. Set PORT to another number.`);
  else console.error('[chaperone] Server error:', err.message);
  process.exit(1);
});

let stopping = false;
function shutdown(signal) {
  if (stopping) return;
  stopping = true;
  console.log(`[chaperone] ${signal} received, shutting down`);
  server.close(() => {
    closeDb();
    process.exit(0);
  });
  server.closeIdleConnections?.();
  setTimeout(() => {
    closeDb();
    process.exit(0);
  }, 8000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', (reason) => {
  console.error('[chaperone] Unhandled rejection:', reason?.message || reason);
});
