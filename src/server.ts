import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildClearSessionCookie,
  buildSessionCookie,
  parseCookies,
  SESSION_COOKIE_NAME,
  verifyPassword,
  verifySessionToken,
  createSessionToken,
} from './auth.js';
import { BulkVerifier, checkSingleUrl } from './checker.js';
import { loadConfig, type AppConfig } from './config.js';
import { ShorterDatabase } from './db.js';
import {
  generateShortCode,
  getClientIp,
  RateLimiter,
  validateAlias,
  validatePublicUrl,
} from './security.js';

const MAX_JSON_BODY_BYTES = 16 * 1024;

function resolvePublicDir(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.join(currentDir, 'public'),
    path.resolve(currentDir, '../src/public'),
    path.resolve(process.cwd(), 'src/public'),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'index.html'))) {
      return dir;
    }
  }
  return candidates[0];
}

function sendJson(res: http.ServerResponse, status: number, body: unknown, extraHeaders: Record<string, string> = {}): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(payload);
}

function sendText(res: http.ServerResponse, status: number, text: string, contentType = 'text/plain; charset=utf-8'): void {
  res.writeHead(status, {
    'Content-Type': contentType,
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(text);
}

function serveFile(
  res: http.ServerResponse,
  filePath: string,
  contentType: string,
  cacheControl = 'public, max-age=300'
): void {
  fs.readFile(filePath, (err, data) => {
    if (err) {
      sendText(res, 404, 'Not found');
      return;
    }
    res.writeHead(200, {
      'Content-Type': contentType,
      'Cache-Control': cacheControl,
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
    });
    res.end(data);
  });
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_JSON_BODY_BYTES) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          resolve(parsed as Record<string, unknown>);
        } else {
          reject(new Error('INVALID_JSON'));
        }
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

export function createApp(config: AppConfig, db: ShorterDatabase): { server: http.Server } {
  const publicDir = resolvePublicDir();
  const shortenLimiter = new RateLimiter(30, 10 * 60 * 1000);
  const loginLimiter = new RateLimiter(8, 15 * 60 * 1000);
  const verifier = new BulkVerifier();
  const adminPrefix = config.adminPath;

  const isAuthenticated = (req: http.IncomingMessage): boolean => {
    const cookies = parseCookies(req);
    return verifySessionToken(cookies[SESSION_COOKIE_NAME], config.sessionSecret);
  };

  const server = http.createServer(async (req, res) => {
    try {
      const method = req.method ?? 'GET';
      const parsedUrl = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
      const pathname = parsedUrl.pathname;
      const clientIp = getClientIp(req, config.trustProxy);

      // --- Public static routes ---
      if (method === 'GET' && pathname === '/') {
        serveFile(res, path.join(publicDir, 'index.html'), 'text/html; charset=utf-8', 'no-cache');
        return;
      }
      if (method === 'GET' && pathname === '/styles.css') {
        serveFile(res, path.join(publicDir, 'styles.css'), 'text/css; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/app.js') {
        serveFile(res, path.join(publicDir, 'app.js'), 'application/javascript; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/robots.txt') {
        sendText(res, 200, 'User-agent: *\nAllow: /\n');
        return;
      }
      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, { status: 'ok' });
        return;
      }

      // --- Public API: Shorten URL ---
      if (method === 'POST' && pathname === '/api/shorten') {
        if (db.isIpBlocked(clientIp)) {
          sendJson(res, 403, { error: 'Your IP address is blocked from creating links.' });
          return;
        }
        if (!shortenLimiter.allow(clientIp)) {
          sendJson(res, 429, { error: 'Too many requests. Please try again in a few minutes.' });
          return;
        }

        let body: Record<string, unknown>;
        try {
          body = await readJsonBody(req);
        } catch {
          sendJson(res, 400, { error: 'Invalid request payload.' });
          return;
        }

        const rawUrl = typeof body.url === 'string' ? body.url : '';
        const urlCheck = validatePublicUrl(rawUrl);
        if (!urlCheck.ok) {
          sendJson(res, 400, { error: urlCheck.error });
          return;
        }

        let code = '';
        const rawAlias = typeof body.alias === 'string' ? body.alias.trim() : '';
        if (rawAlias.length > 0) {
          const aliasCheck = validateAlias(rawAlias, config.adminPath);
          if (!aliasCheck.ok) {
            sendJson(res, 400, { error: aliasCheck.error });
            return;
          }
          if (db.getLinkByCode(aliasCheck.alias)) {
            sendJson(res, 409, { error: 'That custom alias is already in use.' });
            return;
          }
          code = aliasCheck.alias;
        } else {
          for (let attempt = 0; attempt < 6; attempt++) {
            const candidate = generateShortCode(6);
            if (!db.getLinkByCode(candidate)) {
              code = candidate;
              break;
            }
          }
          if (!code) {
            sendJson(res, 500, { error: 'Could not allocate a short code. Please retry.' });
            return;
          }
        }

        const created = db.createLink(code, urlCheck.url, clientIp);
        const requestOrigin =
          config.baseUrl !== 'http://localhost:8085' || !req.headers.host
            ? config.baseUrl
            : `${config.isHttps ? 'https' : 'http'}://${req.headers.host}`;

        sendJson(res, 201, {
          code: created.code,
          shortUrl: `${requestOrigin}/${created.code}`,
          targetUrl: created.target_url,
        });
        return;
      }

      // --- Hidden Admin Routes ---
      if (pathname === adminPrefix || pathname.startsWith(`${adminPrefix}/`)) {
        const subPath = pathname.slice(adminPrefix.length) || '/';

        if (method === 'GET' && subPath === '/') {
          serveFile(res, path.join(publicDir, 'admin.html'), 'text/html; charset=utf-8', 'no-store');
          return;
        }
        if (method === 'GET' && subPath === '/admin.js') {
          serveFile(res, path.join(publicDir, 'admin.js'), 'application/javascript; charset=utf-8', 'no-store');
          return;
        }
        if (method === 'GET' && subPath === '/api/session') {
          sendJson(res, 200, {
            authenticated: isAuthenticated(req),
            configured: config.adminPasswordHash.length > 0,
          });
          return;
        }
        if (method === 'POST' && subPath === '/api/login') {
          if (!config.adminPasswordHash) {
            sendJson(res, 503, { error: 'Admin password is not configured on the server.' });
            return;
          }
          if (!loginLimiter.allow(clientIp)) {
            sendJson(res, 429, { error: 'Too many login attempts. Please wait 15 minutes.' });
            return;
          }

          let body: Record<string, unknown>;
          try {
            body = await readJsonBody(req);
          } catch {
            sendJson(res, 400, { error: 'Invalid request payload.' });
            return;
          }

          const password = typeof body.password === 'string' ? body.password : '';
          if (!verifyPassword(password, config.adminPasswordHash)) {
            sendJson(res, 401, { error: 'Invalid password.' });
            return;
          }

          const token = createSessionToken(config.sessionSecret);
          sendJson(
            res,
            200,
            { ok: true },
            { 'Set-Cookie': buildSessionCookie(token, config.isHttps) }
          );
          return;
        }
        if (method === 'POST' && subPath === '/api/logout') {
          sendJson(
            res,
            200,
            { ok: true },
            { 'Set-Cookie': buildClearSessionCookie(config.isHttps) }
          );
          return;
        }

        // All remaining admin APIs require authentication
        if (!isAuthenticated(req)) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }

        if (method === 'GET' && subPath === '/api/links') {
          const search = parsedUrl.searchParams.get('search') ?? '';
          const status = parsedUrl.searchParams.get('status') ?? 'all';
          sendJson(res, 200, {
            stats: db.getStats(),
            links: db.listLinks(search, status),
            verifyingAll: verifier.isRunning,
          });
          return;
        }

        const verifyMatch = subPath.match(/^\/api\/links\/(\d+)\/verify$/);
        if (method === 'POST' && verifyMatch) {
          const id = Number(verifyMatch[1]);
          const link = db.getLinkById(id);
          if (!link) {
            sendJson(res, 404, { error: 'Link not found.' });
            return;
          }
          const result = await checkSingleUrl(link.target_url);
          db.updateLinkHealth(id, result.statusCode, result.healthStatus);
          sendJson(res, 200, {
            link: db.getLinkById(id),
            stats: db.getStats(),
          });
          return;
        }

        if (method === 'POST' && subPath === '/api/verify-all') {
          if (verifier.isRunning) {
            sendJson(res, 409, { error: 'Verification is already running.' });
            return;
          }
          const summary = await verifier.verifyAll(db);
          sendJson(res, 200, {
            ...summary,
            stats: db.getStats(),
          });
          return;
        }

        const deleteMatch = subPath.match(/^\/api\/links\/(\d+)$/);
        if (method === 'DELETE' && deleteMatch) {
          const id = Number(deleteMatch[1]);
          const deleted = db.deleteLink(id);
          if (!deleted) {
            sendJson(res, 404, { error: 'Link not found.' });
            return;
          }
          sendJson(res, 200, { ok: true, stats: db.getStats() });
          return;
        }

        if (method === 'DELETE' && subPath === '/api/links-dead') {
          const deleted = db.deleteDeadLinks();
          sendJson(res, 200, { deleted, stats: db.getStats() });
          return;
        }

        if (method === 'GET' && subPath === '/api/blocked-ips') {
          const search = parsedUrl.searchParams.get('search') ?? '';
          sendJson(res, 200, {
            blockedIps: db.listBlockedIps(search),
            stats: db.getStats(),
          });
          return;
        }

        if (method === 'POST' && subPath === '/api/blocked-ips') {
          let body: Record<string, unknown>;
          try {
            body = await readJsonBody(req);
          } catch {
            sendJson(res, 400, { error: 'Invalid request payload.' });
            return;
          }
          const ip = typeof body.ip === 'string' ? body.ip.trim() : '';
          const reason = typeof body.reason === 'string' ? body.reason.trim() : null;
          if (!ip || net.isIP(ip) === 0) {
            sendJson(res, 400, { error: 'Please provide a valid IPv4 or IPv6 address.' });
            return;
          }

          const { deletedLinks } = db.blockIp(ip, reason);
          sendJson(res, 200, {
            ok: true,
            ip,
            deletedLinks,
            stats: db.getStats(),
          });
          return;
        }

        const unblockMatch = subPath.match(/^\/api\/blocked-ips\/(.+)$/);
        if (method === 'DELETE' && unblockMatch) {
          const ip = decodeURIComponent(unblockMatch[1]);
          const removed = db.unblockIp(ip);
          if (!removed) {
            sendJson(res, 404, { error: 'IP not found in blocklist.' });
            return;
          }
          sendJson(res, 200, { ok: true, stats: db.getStats() });
          return;
        }

        sendJson(res, 404, { error: 'Not found' });
        return;
      }

      // --- Public Redirect Route (/:code) ---
      if (method === 'GET' && /^\/[a-zA-Z0-9_-]{1,64}$/.test(pathname)) {
        const code = pathname.slice(1);
        const link = db.getLinkByCode(code);
        if (link) {
          db.incrementClicks(code);
          res.writeHead(302, {
            Location: link.target_url,
            'Cache-Control': 'no-store',
          });
          res.end();
          return;
        }
      }

      // --- Minimalist 404 ---
      serveFile(res, path.join(publicDir, '404.html'), 'text/html; charset=utf-8', 'no-cache');
    } catch (err) {
      console.error('[ShorterURL] Unhandled request error:', err);
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'Internal server error.' });
      }
    }
  });

  return { server };
}

function isMainModule(): boolean {
  if (!process.argv[1]) return false;
  return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  const config = loadConfig();
  const dbPath = path.join(config.dataDir, 'shorterurl.db');
  const db = new ShorterDatabase(dbPath);
  const { server } = createApp(config, db);

  server.listen(config.port, config.host, () => {
    console.log(`[ShorterURL] Listening on http://${config.host}:${config.port}`);
    console.log(`[ShorterURL] Database: ${dbPath}`);
    console.log(`[ShorterURL] Admin panel mounted at ${config.adminPath}`);
  });

  const shutdown = () => {
    server.close(() => {
      db.close();
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
