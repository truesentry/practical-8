import 'dotenv/config';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

const base = `http://127.0.0.1:${Number(process.env.PORT ?? 3000)}/api/auth`;
const email = `demo-${randomBytes(8).toString('hex')}@example.com`;
const credentials = { email, password: randomBytes(24).toString('base64url') };

async function check(label, path, status, { body, cookie, access, code } = {}) {
  const headers = {};
  if (body) {
    headers['Content-Type'] = 'application/json';
    headers['X-CSRF-Protection'] = '1';
  }
  if (cookie) headers.Cookie = cookie;
  if (access) headers.Authorization = `Bearer ${access}`;
  const res = await fetch(`${base}/${path}`, {
    method: body ? 'POST' : 'GET', headers, body: JSON.stringify(body), redirect: 'error',
  });
  assert.equal(res.status, status, label);
  const data = status === 204 ? null : await res.json();
  if (code) assert.equal(data.code, code, label);
  console.log(`${label} → ${res.status}${code ? ' ' + code : ''}`);
  return { access: data?.accessToken, cookie: res.headers.get('set-cookie')?.split(';')[0] };
}

await check('Вхід до реєстрації', 'login', 401, { body: credentials, code: 'INVALID_CREDENTIALS' });
await check('Зайве поле role', 'register', 400, { body: { ...credentials, role: 'admin' } });
await check('Реєстрація', 'register', 201, { body: credentials });
const first = await check('Вхід', 'login', 200, { body: credentials });
await check('Профіль', 'me', 200, { access: first.access });
await check('Сесії без JWT', 'sessions', 401);
await check('Власні сесії', 'sessions', 200, { access: first.access });
const rotated = await check('Оновлення', 'refresh', 200, { body: {}, cookie: first.cookie });
await check('Вихід', 'logout', 204, { body: {}, cookie: rotated.cookie });
await check('Профіль після виходу', 'me', 401, { access: rotated.access });

const second = await check('Повторний вхід', 'login', 200, { body: credentials });
const next = await check('Оновлення', 'refresh', 200, { body: {}, cookie: second.cookie });
await check('Повтор старої cookie', 'refresh', 401, { body: {}, cookie: second.cookie, code: 'REFRESH_REUSED' });
await check('Нова cookie після повтору', 'refresh', 401, { body: {}, cookie: next.cookie, code: 'SESSION_INVALID' });
await check('Профіль після повтору', 'me', 401, { access: next.access });
