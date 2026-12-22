import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { openDb, createApp } from '../server.js';

let server, base;
before(async () => {
  const app = createApp(openDb(':memory:'));
  server = http.createServer(app.handle);
  await new Promise((r) => server.listen(0, r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

function client() {
  let cookie = '';
  return async (method, path, body, headers = { 'X-Clickwise': '1' }) => {
    const res = await fetch(base + path, {
      method, headers: { 'Content-Type': 'application/json', ...headers, ...(cookie ? { Cookie: cookie } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return { status: res.status, body: await res.json().catch(() => null) };
  };
}

test('register, me, logout, login', async () => {
  const c = client();
  let r = await c('POST', '/api/register', { name: 'Asha K', email: 'Asha@Example.com', password: 'longenough1', lang: 'kn' });
  assert.equal(r.status, 200);
  assert.equal(r.body.user.email, 'asha@example.com');
  r = await c('GET', '/api/me');
  assert.equal(r.body.user.name, 'Asha K');
  assert.equal(r.body.user.lang, 'kn');
  await c('POST', '/api/logout');
  r = await c('GET', '/api/me');
  assert.equal(r.body.user, null);
  r = await c('POST', '/api/login', { email: 'asha@example.com', password: 'wrong-pass' });
  assert.equal(r.status, 401);
  assert.equal(r.body.error, 'bad_credentials');
  r = await c('POST', '/api/login', { email: 'nobody@example.com', password: 'longenough1' });
  assert.equal(r.body.error, 'no_account');
  r = await c('POST', '/api/login', { email: 'asha@example.com', password: 'longenough1' });
  assert.equal(r.status, 200);
});

test('validation and duplicates', async () => {
  const c = client();
  assert.equal((await c('POST', '/api/register', { name: 'B', email: 'b@x.io', password: 'longenough1' })).body.error, 'name_required');
  assert.equal((await c('POST', '/api/register', { name: 'Bo', email: 'nope', password: 'longenough1' })).body.error, 'email_invalid');
  assert.equal((await c('POST', '/api/register', { name: 'Bo', email: 'b@x.io', password: 'short' })).body.error, 'password_short');
  assert.equal((await c('POST', '/api/register', { name: 'Bo', email: 'b@x.io', password: 'longenough1' })).status, 200);
  assert.equal((await client()('POST', '/api/register', { name: 'Bo', email: 'B@x.io', password: 'longenough1' })).body.error, 'email_taken');
});

test('state-changing calls need the X-Clickwise header', async () => {
  const c = client();
  const r = await c('POST', '/api/login', { email: 'a@b.co', password: 'x' }, {});
  assert.equal(r.status, 403);
});

test('progress and scans require auth and are sanitised', async () => {
  const c = client();
  assert.equal((await c('GET', '/api/progress')).status, 401);
  await c('POST', '/api/register', { name: 'Ravi', email: 'ravi@x.io', password: 'longenough1' });
  assert.equal((await c('GET', '/api/progress')).body.progress, null);
  const put = await c('PUT', '/api/progress', { progress: { stars: { 0: 3, 1: 9, evil: 2 }, xp: 120, streak: 2, best: 1, lastDay: '2026-12-22' } });
  assert.deepEqual(put.body.progress, { stars: { 0: 3 }, xp: 120, streak: 2, best: 2, lastDay: '2026-12-22' });
  assert.equal((await c('POST', '/api/scans', { kind: 'sms', score: 91, level: 'critical', summary: 'parcel drugs' })).status, 200);
  assert.equal((await c('POST', '/api/scans', { kind: 'sms', score: 101, level: 'critical' })).status, 400);
  const s = await c('GET', '/api/scans');
  assert.equal(s.body.total, 1);
  assert.equal(s.body.dangerous, 1);
  assert.equal(s.body.scans[0].summary, 'parcel drugs');
});

test('leaderboard ranks players, hides emails and caps XP jumps', async () => {
  const mk = async (name, email, xp) => {
    const c = client();
    await c('POST', '/api/register', { name, email, password: 'longenough1' });
    await c('PUT', '/api/progress', { progress: { stars: {}, xp: 0, streak: 0, best: 0, lastDay: null } });
    // climb in legal steps
    for (let x = Math.min(xp, 100); ; x = Math.min(x + 100, xp)) {
      await c('PUT', '/api/progress', { progress: { stars: { 0: 3 }, xp: x, streak: 1, best: 1, lastDay: '2026-12-22' } });
      if (x === xp) break;
    }
    return c;
  };
  const a = await mk('Meera Rao', 'meera@x.io', 300);
  await mk('Kiran', 'kiran@x.io', 150);
  const c = await mk('Dev Patel', 'dev@x.io', 75);

  // cheating: a jump of +10000 is capped to +100, and XP can't go down
  let r = await c('PUT', '/api/progress', { progress: { stars: {}, xp: 10075, streak: 1, best: 1 } });
  assert.equal(r.body.progress.xp, 175);
  assert.deepEqual(r.body.progress.stars, { 0: 3 }, 'stars never decrease');
  r = await c('PUT', '/api/progress', { progress: { stars: {}, xp: 5, streak: 1, best: 1 } });
  assert.equal(r.body.progress.xp, 175);

  for (const period of ['week', 'all']) {
    const lb = await a('GET', `/api/leaderboard?period=${period}`);
    const names = lb.body.top.map((e) => e.name);
    assert.deepEqual(names.slice(0, 3), ['Meera R.', 'Dev P.', 'Kiran'], period);
    assert.ok(!JSON.stringify(lb.body).includes('@'), 'no emails exposed');
    assert.equal(lb.body.top[0].me, true);
    assert.equal(lb.body.me.rank, 1);
    assert.equal(lb.body.top[0].xp, 300);
  }
  // guests can view the board
  const g = await client()('GET', '/api/leaderboard?period=week');
  assert.equal(g.status, 200);
  assert.equal(g.body.me, null);
});

test('static files are served and traversal is blocked', async () => {
  const ok = await fetch(base + '/');
  assert.equal(ok.status, 200);
  assert.match(await ok.text(), /CLICKWISE/);
  const bad = await fetch(base + '/..%2fserver.js');
  assert.notEqual(bad.status, 200);
});
