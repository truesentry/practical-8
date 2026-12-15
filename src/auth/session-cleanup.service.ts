import { Injectable, Logger, OnModuleDestroy } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { config } from '../config';
import { PrismaService } from '../prisma.service';

const DAY_MS = 24 * 60 * 60 * 1000;

export function deleteExpiredSessions(db: Prisma.TransactionClient, now = Date.now()) {
  const cutoff = new Date(now - config().sessionRetentionDays * DAY_MS);
  // The foreign key removes the session's refresh token history in the same statement.
  return db.session.deleteMany({ where: { expiresAt: { lte: cutoff } } });
}

@Injectable()
export class SessionCleanupService implements OnModuleDestroy {
  private readonly logger = new Logger(SessionCleanupService.name);
  private timer?: NodeJS.Timeout;
  private pending?: Promise<void>;

  constructor(private readonly db: PrismaService) {}

  start() {
    if (this.timer) return;
    const run = () => {
      if (this.pending) return;
      this.pending = this.cleanup().finally(() => { this.pending = undefined; });
    };
    this.timer = setInterval(run, DAY_MS).unref();
    run();
  }

  private async cleanup() {
    try {
      await deleteExpiredSessions(this.db);
    } catch {
      this.logger.error('Session cleanup failed. Will retry on the next daily run.');
    }
  }

  async onModuleDestroy() {
    clearInterval(this.timer);
    await this.pending;
  }
}
