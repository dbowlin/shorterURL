import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { hashPassword } from '../auth.js';
import type { AppConfig } from '../config.js';
import { ShorterDatabase } from '../db.js';
import { isPrivateIp } from '../security.js';
import { createApp } from '../server.js';

describe('ShorterURL end-to-end', () => {
  const adminPath = '/_secret-test-panel';
  const adminPassword = 'super-secure-test-password';
  let db: ShorterDatabase;
  let baseUrl = '';
  let closeServer: () => Promise<void>;

  before(async () => {
    db = new ShorterDatabase(':memory:');
    const config: AppConfig = {
      port: 0,
      host: '127.0.0.1',
      baseUrl: 'http://127.0.0.1',
      dataDir: ':memory:',
      trustProxy: true,
      adminPath,
      adminPasswordHash: hashPassword(adminPassword),
      sessionSecret: 'test-session-secret-0123456789abcdef',
      isHttps: false,
    };

    const { server } = createApp(config, db);
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
    closeServer = () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
  });

  after(async () => {
    await closeServer();
    db.close();
  });

  it('serves minimalist public page without any admin links', async () => {
    const res = await fetch(`${baseUrl}/`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(html.includes('ShorterURL'));
    assert.ok(!html.includes(adminPath));
    assert.ok(!html.toLowerCase().includes('admin login'));
  });

  it('shortens URLs, validates inputs, records creator IP, and redirects', async () => {
    const badRes = await fetch(`${baseUrl}/api/shorten`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'javascript:alert(1)' }),
    });
    assert.equal(badRes.status, 400);

    const reservedRes = await fetch(`${baseUrl}/api/shorten`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com', alias: 'api' }),
    });
    assert.equal(reservedRes.status, 400);

    const createRes = await fetch(`${baseUrl}/api/shorten`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '203.0.113.42',
      },
      body: JSON.stringify({ url: 'https://example.com/docs/intro', alias: 'my-docs' }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as { code: string; shortUrl: string };
    assert.equal(created.code, 'my-docs');

    const redirectRes = await fetch(`${baseUrl}/my-docs`, { redirect: 'manual' });
    assert.equal(redirectRes.status, 302);
    assert.equal(redirectRes.headers.get('location'), 'https://example.com/docs/intro');

    const stored = db.getLinkByCode('my-docs');
    assert.ok(stored);
    assert.equal(stored.creator_ip, '203.0.113.42');
    assert.equal(stored.clicks, 1);
  });

  it('protects admin APIs and enforces login, dead-link cleanup, and IP blocking', async () => {
    const unauthRes = await fetch(`${baseUrl}${adminPath}/api/links`);
    assert.equal(unauthRes.status, 401);

    const badLogin = await fetch(`${baseUrl}${adminPath}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'wrong-password' }),
    });
    assert.equal(badLogin.status, 401);

    const loginRes = await fetch(`${baseUrl}${adminPath}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: adminPassword }),
    });
    assert.equal(loginRes.status, 200);
    const setCookie = loginRes.headers.get('set-cookie') ?? '';
    assert.ok(setCookie.includes('HttpOnly'));
    assert.ok(setCookie.includes('SameSite=Strict'));
    const cookieHeader = setCookie.split(';')[0];

    // Mark a dead link in DB and test bulk dead-link removal
    const deadLink = db.createLink('dead1', 'https://example.com/gone', '198.51.100.7');
    db.updateLinkHealth(deadLink.id, 404, 'dead');

    const removeDeadRes = await fetch(`${baseUrl}${adminPath}/api/links-dead`, {
      method: 'DELETE',
      headers: { Cookie: cookieHeader },
    });
    assert.equal(removeDeadRes.status, 200);
    const removeDeadJson = (await removeDeadRes.json()) as { deleted: number };
    assert.equal(removeDeadJson.deleted, 1);
    assert.equal(db.getLinkByCode('dead1'), undefined);

    // Block 203.0.113.42 -> must delete 'my-docs' and reject future creations from that IP
    const blockRes = await fetch(`${baseUrl}${adminPath}/api/blocked-ips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieHeader },
      body: JSON.stringify({ ip: '203.0.113.42', reason: 'Spam test' }),
    });
    assert.equal(blockRes.status, 200);
    const blockJson = (await blockRes.json()) as { deletedLinks: number };
    assert.equal(blockJson.deletedLinks, 1);
    assert.equal(db.getLinkByCode('my-docs'), undefined);

    const blockedCreate = await fetch(`${baseUrl}/api/shorten`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '203.0.113.42',
      },
      body: JSON.stringify({ url: 'https://example.com/again' }),
    });
    assert.equal(blockedCreate.status, 403);

    // Unblock IP -> creation works again
    const unblockRes = await fetch(`${baseUrl}${adminPath}/api/blocked-ips/203.0.113.42`, {
      method: 'DELETE',
      headers: { Cookie: cookieHeader },
    });
    assert.equal(unblockRes.status, 200);
  });

  it('identifies private/SSRF IP ranges accurately', () => {
    assert.equal(isPrivateIp('127.0.0.1'), true);
    assert.equal(isPrivateIp('10.0.0.5'), true);
    assert.equal(isPrivateIp('192.168.1.1'), true);
    assert.equal(isPrivateIp('169.254.169.254'), true);
    assert.equal(isPrivateIp('::1'), true);
    assert.equal(isPrivateIp('1.1.1.1'), false);
    assert.equal(isPrivateIp('93.184.216.34'), false);
  });
});
