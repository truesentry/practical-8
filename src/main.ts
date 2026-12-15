import { createApp } from './bootstrap';
import { config } from './config';
import { SessionCleanupService } from './auth/session-cleanup.service';

async function main() {
  const app = await createApp();
  await app.listen(config().port, '127.0.0.1');
  app.get(SessionCleanupService).start();
}
main().catch(() => { console.error('Startup failed. Check database connection and environment configuration.'); process.exit(1); });
