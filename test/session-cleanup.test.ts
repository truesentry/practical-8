import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';
import { SessionCleanupService } from '../src/auth/session-cleanup.service';
import type { PrismaService } from '../src/prisma.service';

test('cleanup starts once, runs daily with configured retention and stops on shutdown', async t => {
  process.env.DATABASE_URL = 'postgresql://localhost/unused';
  process.env.JWT_SECRET = randomBytes(48).toString('base64url');
  process.env.SESSION_RETENTION_DAYS = '2';
  const day = 86_400_000;
  const now = Date.UTC(2026, 0, 15);
  t.mock.timers.enable({ apis: ['Date', 'setInterval'], now });
  const deleteMany = t.mock.fn(async (_args: unknown) => ({ count: 0 }));
  const db = { session: { deleteMany } } as unknown as PrismaService;
  const job = new SessionCleanupService(db);

  job.start();
  job.start();
  await setImmediate();
  t.mock.timers.tick(day - 1);
  assert.equal(deleteMany.mock.callCount(), 1);
  assert.deepEqual(deleteMany.mock.calls[0].arguments[0], { where: { expiresAt: { lte: new Date(now - 2 * day) } } });
  t.mock.timers.tick(1);
  assert.equal(deleteMany.mock.callCount(), 2);
  assert.deepEqual(deleteMany.mock.calls[1].arguments[0], { where: { expiresAt: { lte: new Date(now - day) } } });
  await job.onModuleDestroy();
  t.mock.timers.tick(day);
  assert.equal(deleteMany.mock.callCount(), 2);
});
