import crypto from 'node:crypto';
import path from 'node:path';

export interface AppConfig {
  port: number;
  host: string;
  baseUrl: string;
  dataDir: string;
  trustProxy: boolean;
  adminPath: string;
  adminPasswordHash: string;
  sessionSecret: string;
  isHttps: boolean;
}

function normalizeAdminPath(raw: string | undefined): string {
  const trimmed = (raw ?? '/_manage-8f3a').trim();
  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  return withLeading.length > 1 ? withLeading.replace(/\/+$/, '') : '/_manage-8f3a';
}

export function loadConfig(): AppConfig {
  const baseUrl = (process.env.BASE_URL ?? 'http://localhost:8085').trim().replace(/\/+$/, '');
  const port = Number(process.env.PORT ?? 8085) || 8085;
  const host = (process.env.HOST ?? '127.0.0.1').trim();
  const dataDir = path.resolve(process.env.DATA_DIR ?? './data');
  const trustProxy = (process.env.TRUST_PROXY ?? 'false').toLowerCase() === 'true';
  const adminPath = normalizeAdminPath(process.env.ADMIN_PATH);
  const adminPasswordHash = (process.env.ADMIN_PASSWORD_HASH ?? '').trim();

  let sessionSecret = (process.env.SESSION_SECRET ?? '').trim();
  if (!sessionSecret || sessionSecret === 'change-me-to-a-long-random-hex-string') {
    sessionSecret = crypto.randomBytes(32).toString('hex');
    if (process.env.NODE_ENV !== 'test') {
      console.warn('[ShorterURL] SESSION_SECRET not set; using an ephemeral secret (sessions will reset on restart).');
    }
  }

  return {
    port,
    host,
    baseUrl,
    dataDir,
    trustProxy,
    adminPath,
    adminPasswordHash,
    sessionSecret,
    isHttps: baseUrl.startsWith('https://'),
  };
}
