import 'reflect-metadata';
import 'dotenv/config';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { createApp } from '../src/bootstrap';
import { hashToken } from '../src/auth/crypto';
import { deleteExpiredSessions } from '../src/auth/session-cleanup.service';
import { PrismaService } from '../src/prisma.service';
import { JwtService } from '@nestjs/jwt';
import { config } from '../src/config';

test('auth flow against PostgreSQL', { skip: !process.env.DATABASE_URL_TEST }, async (t) => {
  // Only run against the explicit test DB. Starting the API's daily job is left to main.ts.
  process.env.DATABASE_URL = process.env.DATABASE_URL_TEST;
  process.env.JWT_SECRET = randomBytes(48).toString('base64url');
  process.env.SESSION_RETENTION_DAYS = '30';
  const app = await createApp(); await app.listen(0, '127.0.0.1');
  const db = app.get(PrismaService);
  const url = await app.getUrl();
  const email = `test-${randomBytes(8).toString('hex')}@example.com`;
  const otherEmail = `test-${randomBytes(8).toString('hex')}@example.com`;
  const password = 'A long student test passphrase';
  const call = async (path: string, body?: unknown, cookie?: string, access?: string) => {
    const headers: Record<string, string> = { 'Content-Type': 'application/json', 'X-CSRF-Protection': '1' };
    if (cookie) headers.Cookie = cookie;
    if (access) headers.Authorization = `Bearer ${access}`;
    return fetch(`${url}/api/auth/${path}`, { method: body === undefined ? 'GET' : 'POST', headers,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  };
  const cookieOf = (res: Response) => res.headers.get('set-cookie')!.split(';')[0];
  const login = async (address = email) => {
    const r = await call('login', { email: address, password }); assert.equal(r.status, 200);
    return { cookie: cookieOf(r), body: await r.json() as { accessToken: string } };
  };
  try {
    await t.test('register stores only hash and rejects short password', async () => {
      assert.equal((await call('register', { email, password: 'short' })).status, 400);
      const r = await call('register', { email, password }); assert.equal(r.status, 201);
      const body = await r.json(); assert.equal('passwordHash' in body, false);
      const user = await db.user.findUniqueOrThrow({ where: { email } });
      assert.match(user.passwordHash, /^\$argon2id\$/);
      assert.equal((await call('register', { email, password })).status, 409);
    });
    await t.test('register and login reject unexpected body fields', async () => {
      for (const path of ['register', 'login']) {
        const r = await call(path, { email, password, role: 'admin' });
        assert.equal(r.status, 400);
        assert.ok((await r.json()).message.includes('property role should not exist'));
        assert.equal(r.headers.has('set-cookie'), false);
      }
    });
    await t.test('unknown email and wrong password have identical login errors', async () => {
      const wrong = await call('login', { email, password: 'wrong' });
      const unknown = await call('login', { email: `missing-${email}`, password });
      for (const r of [wrong, unknown]) {
        assert.equal(r.status, 401);
        assert.equal(r.headers.has('set-cookie'), false);
        assert.deepEqual(await r.json(), { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' });
      }
    });
    await t.test('protected routes require a valid Bearer token', async () => {
      assert.equal((await call('me')).status, 401);
      assert.equal((await call('me', undefined, undefined, 'broken')).status, 401);
      assert.equal((await call('sessions')).status, 401);
    });
    await t.test('login sets a cookie, stores only the refresh hash and authorizes me', async () => {
      const r = await call('login', { email, password }); assert.equal(r.status, 200);
      assert.match(r.headers.get('set-cookie')!, /HttpOnly/);
      assert.match(r.headers.get('set-cookie')!, /SameSite=Strict/);
      const body = await r.json() as { accessToken: string; refreshToken?: string };
      assert.equal(body.refreshToken, undefined);
      const me = await call('me', undefined, undefined, body.accessToken); assert.equal(me.status, 200);
      assert.equal((await me.json()).email, email);
      const { sid } = app.get(JwtService).decode(body.accessToken);
      const stored = await db.refreshToken.findFirstOrThrow({ where: { sessionId: sid } });
      assert.equal(stored.tokenHash, hashToken(cookieOf(r).split('=')[1]));
    });
    await t.test('valid signature and live session still require correct issuer, audience and exp', async () => {
      const { body } = await login();
      const jwt = app.get(JwtService);
      const { sub, sid } = jwt.decode(body.accessToken);
      const c = config();
      const check = async (issuer: string, audience: string, expiresIn: number) => {
        const token = await jwt.signAsync({ sub, sid, type: 'access' },
          { secret: c.secret, issuer, audience, algorithm: 'HS256', expiresIn });
        return (await call('me', undefined, undefined, token)).status;
      };
      assert.equal(await check(c.issuer, c.audience, 60), 200);
      assert.equal(await check(c.issuer + '-other', c.audience, 60), 401);
      assert.equal(await check(c.issuer, c.audience + '-other', 60), 401);
      assert.equal(await check(c.issuer, c.audience, -1), 401);
    });
    await t.test('sessions lists only the owner’s history with safe fields and one current login', async () => {
      assert.equal((await call('register', { email: otherEmail, password })).status, 201);
      const a = await login(otherEmail), b = await login(otherEmail);
      const jwt = app.get(JwtService);
      const sidA = jwt.decode(a.body.accessToken).sid, sidB = jwt.decode(b.body.accessToken).sid;
      assert.equal((await call('logout', {}, a.cookie)).status, 204);
      assert.equal((await call('sessions', undefined, undefined, a.body.accessToken)).status, 401);
      const result = await call('sessions', undefined, undefined, b.body.accessToken);
      assert.equal(result.status, 200);
      const sessions = await result.json() as { id: string; isCurrent: boolean; revokedAt: string | null }[];
      assert.equal(sessions.length, 2);
      for (const session of sessions) {
        assert.deepEqual(Object.keys(session).sort(), ['createdAt', 'expiresAt', 'id', 'isCurrent', 'revokedAt']);
      }
      const current = sessions.find(s => s.id === sidB);
      const previous = sessions.find(s => s.id === sidA);
      assert.ok(current?.isCurrent && current.revokedAt === null);
      assert.ok(previous && previous.isCurrent === false && previous.revokedAt);
    });
    await t.test('rotation, replay revokes session and newest token', async () => {
      const first = await login();
      const rotated = await call('refresh', {}, first.cookie); assert.equal(rotated.status, 200);
      const next = cookieOf(rotated); assert.notEqual(next, first.cookie);
      const replay = await call('refresh', {}, first.cookie);
      assert.equal(replay.status, 401);
      assert.equal((await replay.json()).code, 'REFRESH_REUSED');
      const blocked = await call('refresh', {}, next);
      assert.equal(blocked.status, 401);
      assert.equal((await blocked.json()).code, 'SESSION_INVALID');
      assert.equal((await call('me', undefined, undefined, first.body.accessToken)).status, 401);
      assert.equal((await call('me', undefined, undefined, (await rotated.json()).accessToken)).status, 401);
    });
    await t.test('expired refresh returns 401', async () => {
      const first = await login();
      const claims = app.get(JwtService).decode(first.body.accessToken);
      await db.refreshToken.updateMany({ where: { sessionId: claims.sid }, data: { expiresAt: new Date(0) } });
      assert.equal((await call('refresh', {}, first.cookie)).status, 401);
    });
    await t.test('logout revokes current session but not another login', async () => {
      const a = await login(), b = await login();
      assert.equal((await call('logout', {}, a.cookie)).status, 204);
      assert.equal((await call('refresh', {}, a.cookie)).status, 401);
      assert.equal((await call('me', undefined, undefined, a.body.accessToken)).status, 401);
      assert.equal((await call('me', undefined, undefined, b.body.accessToken)).status, 200);
    });
    await t.test('parallel refresh consumes token only once', async () => {
      const a = await login();
      const results = await Promise.all([call('refresh', {}, a.cookie), call('refresh', {}, a.cookie)]);
      assert.deepEqual(results.map(r => r.status).sort(), [200, 401]);
      // Strict replay policy revokes the whole session after the losing request.
      assert.equal((await call('me', undefined, undefined, a.body.accessToken)).status, 401);
    });
    await t.test('CSRF header and origin are required/checked', async () => {
      assert.equal((await fetch(`${url}/api/auth/logout`, { method: 'POST' })).status, 403);
      const r = await fetch(`${url}/api/auth/logout`, { method: 'POST', headers: {
        'X-CSRF-Protection': '1', Origin: 'https://evil.example',
      } }); assert.equal(r.status, 403);
    });
    await t.test('cleanup respects 30 days after expiry and cascades to refresh tokens', async () => {
      const user = await db.user.findUniqueOrThrow({ where: { email } });
      const now = Date.UTC(2000, 0, 31);
      const cutoff = Date.UTC(2000, 0, 1);
      const rollback = new Error('Roll back the cleanup fixture');
      // Keep even the cleanup query inside a transaction that never commits.
      await assert.rejects(db.$transaction(async tx => {
        const ids = [randomUUID(), randomUUID(), randomUUID(), randomUUID()];
        const expiries = [cutoff - 1, cutoff, cutoff + 1, now + 1];
        for (const [i, id] of ids.entries()) {
          const expiresAt = new Date(expiries[i]);
          await tx.session.create({ data: {
            id, userId: user.id, expiresAt, revokedAt: i === 2 ? new Date(cutoff) : null,
            tokens: { create: { tokenHash: hashToken(randomUUID()), expiresAt } },
          } });
        }
        await deleteExpiredSessions(tx, now);
        const kept = await tx.session.findMany({ where: { id: { in: ids } }, select: { id: true } });
        const tokens = await tx.refreshToken.findMany({ where: { sessionId: { in: ids } }, select: { sessionId: true } });
        assert.deepEqual(kept.map(s => s.id).sort(), ids.slice(2).sort());
        assert.deepEqual(tokens.map(t => t.sessionId).sort(), ids.slice(2).sort());
        throw rollback;
      }), error => error === rollback);
    });
  } finally {
    await db.user.deleteMany({ where: { email: { in: [email, otherEmail] } } });
    await app.close();
  }
});
