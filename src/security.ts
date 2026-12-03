import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import type http from 'node:http';
import net from 'node:net';

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const ALIAS_REGEX = /^[a-zA-Z0-9_-]{3,32}$/;

export function getClientIp(req: http.IncomingMessage, trustProxy: boolean): string {
  let raw = req.socket.remoteAddress ?? '127.0.0.1';

  if (trustProxy) {
    const cfIp = req.headers['cf-connecting-ip'];
    const xff = req.headers['x-forwarded-for'];
    if (typeof cfIp === 'string' && cfIp.trim()) {
      raw = cfIp.trim();
    } else if (typeof xff === 'string' && xff.trim()) {
      raw = xff.split(',')[0].trim();
    } else if (Array.isArray(xff) && xff.length > 0) {
      raw = xff[0].split(',')[0].trim();
    }
  }

  return raw.startsWith('::ffff:') ? raw.slice(7) : raw;
}

export function generateShortCode(length = 6): string {
  const bytes = crypto.randomBytes(length);
  let code = '';
  for (let i = 0; i < length; i++) {
    code += BASE62[bytes[i] % BASE62.length];
  }
  return code;
}

export function validatePublicUrl(rawUrl: string): { ok: true; url: string } | { ok: false; error: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, error: 'Please enter a URL.' };
  }
  if (trimmed.length > 2048) {
    return { ok: false, error: 'URL is too long (max 2048 characters).' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Please enter a valid URL starting with http:// or https://.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only http:// and https:// URLs are supported.' };
  }

  if (!parsed.hostname || !parsed.hostname.includes('.')) {
    if (parsed.hostname !== 'localhost') {
      return { ok: false, error: 'Please enter a valid domain name.' };
    }
  }

  return { ok: true, url: parsed.toString() };
}

export function validateAlias(
  rawAlias: string,
  adminPath: string
): { ok: true; alias: string } | { ok: false; error: string } {
  const alias = rawAlias.trim();
  if (!ALIAS_REGEX.test(alias)) {
    return { ok: false, error: 'Custom alias must be 3–32 characters (letters, numbers, - or _).' };
  }

  const adminSegment = adminPath.replace(/^\/+/, '').split('/')[0]?.toLowerCase() ?? '';
  const reserved = new Set(['api', 'assets', 'health', 'robots.txt', 'favicon.ico', 'styles.css', 'app.js', adminSegment]);
  if (reserved.has(alias.toLowerCase())) {
    return { ok: false, error: 'That alias is reserved. Please choose another.' };
  }

  return { ok: true, alias };
}

export function isPrivateIp(ip: string): boolean {
  const normalized = ip.startsWith('::ffff:') ? ip.slice(7) : ip;
  const version = net.isIP(normalized);
  if (version === 4) {
    const parts = normalized.split('.').map(Number);
    if (parts.length !== 4) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
  }
  if (version === 6) {
    const lower = normalized.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA
    if (lower.startsWith('fe80:')) return true; // link-local
    return false;
  }
  return true;
}

export async function assertSafeExternalUrl(rawUrl: string): Promise<void> {
  const parsed = new URL(rawUrl);
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '');

  if (net.isIP(hostname) !== 0) {
    if (isPrivateIp(hostname)) {
      throw new Error('Private or loopback IP addresses are not permitted.');
    }
    return;
  }

  const records = await dns.lookup(hostname, { all: true });
  if (records.length === 0) {
    throw new Error('Hostname could not be resolved.');
  }
  for (const record of records) {
    if (isPrivateIp(record.address)) {
      throw new Error('Target resolves to a private or loopback IP address.');
    }
  }
}

export class RateLimiter {
  private hits = new Map<string, number[]>();

  constructor(private readonly maxRequests: number, private readonly windowMs: number) {}

  allow(key: string): boolean {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    const recent = (this.hits.get(key) ?? []).filter((ts) => ts > cutoff);

    if (recent.length >= this.maxRequests) {
      this.hits.set(key, recent);
      return false;
    }

    recent.push(now);
    this.hits.set(key, recent);

    if (this.hits.size > 5000) {
      this.prune(cutoff);
    }
    return true;
  }

  private prune(cutoff: number): void {
    for (const [key, timestamps] of this.hits.entries()) {
      const valid = timestamps.filter((ts) => ts > cutoff);
      if (valid.length === 0) {
        this.hits.delete(key);
      } else {
        this.hits.set(key, valid);
      }
    }
  }
}
