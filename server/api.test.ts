import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createApiApp, seedInitialState } from './app';
import type { AppConfig } from './config';
import { MemoryDataStore } from './db';

function makeTestConfig(): AppConfig {
  return {
    port: 0,
    nodeEnv: 'test',
    isProd: false,
    appUrl: 'http://127.0.0.1',
    mongoUri: '',
    sessionSecret: 'test-session-secret-not-for-production',
    sessionTtlMs: 3600 * 1000,
    adminEmail: 'admin@test.example',
    adminPassword: 'StrongTestPassword123!',
    cronToken: 'test-cron-token-xyz',
    otxKey: '',
    abuseIpDbKey: '',
    virusTotalKey: '',
    shodanKey: '',
    greyNoiseKey: '',
    enableBackgroundScheduler: false,
    schedulerIntervalMs: 3600 * 1000,
    hasExplicitSessionSecret: true,
  };
}

class CookieClient {
  private cookie = '';
  csrf = '';
  constructor(private baseUrl: string) {}

  async req(path: string, init: RequestInit = {}, opts: { omitCsrf?: boolean } = {}) {
    const headers: Record<string, string> = {
      'X-Requested-With': 'SentinelGrid',
      ...((init.headers as Record<string, string>) || {}),
    };
    if (this.cookie) headers.Cookie = this.cookie;
    if (init.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    const method = (init.method || 'GET').toUpperCase();
    if (!opts.omitCsrf && method !== 'GET' && this.csrf) {
      headers['X-CSRF-Token'] = this.csrf;
    }
    const res = await fetch(`${this.baseUrl}${path}`, { ...init, method, headers });
    const setCookie = res.headers.get('set-cookie');
    if (setCookie) {
      this.cookie = setCookie.split(';')[0];
    }
    return res;
  }
}

test('auth, CSRF, RBAC, cron token, alerts, and PDF export work end-to-end', async () => {
  const store = new MemoryDataStore();
  const config = makeTestConfig();
  const model = await seedInitialState(store, config);
  const { app } = createApiApp(store, config, model);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    // 1. Health endpoint
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = (await healthRes.json()) as { status: string; adminInitialized: boolean };
    assert.equal(healthJson.status, 'ok');
    assert.equal(healthJson.adminInitialized, true);

    // 2. Unauthenticated access rejected
    const unauth = await fetch(`${baseUrl}/api/dashboard/summary`);
    assert.equal(unauth.status, 401);

    // 3. Cron endpoint requires CRON_TOKEN
    const badCron = await fetch(`${baseUrl}/api/collect`, { method: 'POST' });
    assert.equal(badCron.status, 401);
    const goodCron = await fetch(`${baseUrl}/api/collect`, {
      method: 'POST',
      headers: { 'X-Cron-Token': config.cronToken },
    });
    assert.equal(goodCron.status, 200);
    const cronSummary = (await goodCron.json()) as { newIndicators: number; newAlerts: number };
    assert.ok(cronSummary.newIndicators > 0);
    assert.ok(cronSummary.newAlerts > 0);

    // 4. Wrong password rejected
    const admin = new CookieClient(baseUrl);
    const badLogin = await admin.req('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: config.adminEmail, password: 'wrong' }),
    });
    assert.equal(badLogin.status, 401);

    // 5. Admin login succeeds & CSRF enforced
    const okLogin = await admin.req('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: config.adminEmail, password: config.adminPassword }),
    });
    assert.equal(okLogin.status, 200);
    const loginBody = (await okLogin.json()) as { csrfToken: string };
    admin.csrf = loginBody.csrfToken;

    const noCsrf = await admin.req('/api/feeds/collect', { method: 'POST' }, { omitCsrf: true });
    assert.equal(noCsrf.status, 403);

    // 6. Admin creates Analyst and Read-only accounts
    const mkAnalyst = await admin.req('/api/users', {
      method: 'POST',
      body: JSON.stringify({
        name: 'SOC Analyst',
        email: 'analyst@test.example',
        password: 'AnalystPassword123!',
        role: 'analyst',
      }),
    });
    assert.equal(mkAnalyst.status, 201);

    const mkReader = await admin.req('/api/users', {
      method: 'POST',
      body: JSON.stringify({
        name: 'Viewer',
        email: 'viewer@test.example',
        password: 'ViewerPassword123!',
        role: 'readonly',
      }),
    });
    assert.equal(mkReader.status, 201);

    // 7. Read-only RBAC enforced (can view & export PDF, cannot collect/manage users/ack alerts)
    const viewer = new CookieClient(baseUrl);
    const vLogin = await viewer.req('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: 'viewer@test.example', password: 'ViewerPassword123!' }),
    });
    viewer.csrf = ((await vLogin.json()) as { csrfToken: string }).csrfToken;

    assert.equal((await viewer.req('/api/indicators')).status, 200);
    assert.equal((await viewer.req('/api/feeds/collect', { method: 'POST' })).status, 403);
    assert.equal((await viewer.req('/api/users')).status, 403);

    const pdfRes = await viewer.req('/api/reports/pdf');
    assert.equal(pdfRes.status, 200);
    const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
    assert.equal(pdfBytes.subarray(0, 5).toString('utf8'), '%PDF-');

    // 8. Analyst can collect feeds and acknowledge/close alerts, cannot manage users
    const analyst = new CookieClient(baseUrl);
    const aLogin = await analyst.req('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: 'analyst@test.example', password: 'AnalystPassword123!' }),
    });
    analyst.csrf = ((await aLogin.json()) as { csrfToken: string }).csrfToken;

    assert.equal((await analyst.req('/api/users')).status, 403);
    const alertsRes = await analyst.req('/api/alerts');
    const { alerts } = (await alertsRes.json()) as { alerts: Array<{ id: string }> };
    assert.ok(alerts.length > 0);
    const ackRes = await analyst.req(`/api/alerts/${alerts[0].id}/acknowledge`, { method: 'POST' });
    assert.equal(ackRes.status, 200);
    const closeRes = await analyst.req(`/api/alerts/${alerts[0].id}/close`, { method: 'POST' });
    assert.equal(closeRes.status, 200);

    // 9. Real-time SSE stream requires auth and delivers welcome event
    const unauthStream = await fetch(`${baseUrl}/api/stream`);
    assert.equal(unauthStream.status, 401);

    const abortController = new AbortController();
    const streamRes = await analyst.req('/api/stream', { signal: abortController.signal });
    assert.equal(streamRes.status, 200);
    assert.ok((streamRes.headers.get('content-type') || '').includes('text/event-stream'));
    const reader = streamRes.body!.getReader();
    const firstChunk = await reader.read();
    assert.ok(firstChunk.value);
    const textChunk = Buffer.from(firstChunk.value).toString('utf8');
    assert.ok(textChunk.includes('event: connected'));
    abortController.abort();
    await reader.cancel().catch(() => {});
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await store.close();
  }
});
