import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export type HealthStatus = 'unchecked' | 'healthy' | 'dead';

export interface LinkRecord {
  id: number;
  code: string;
  target_url: string;
  creator_ip: string;
  clicks: number;
  status_code: number | null;
  health_status: HealthStatus;
  last_checked_at: string | null;
  created_at: string;
}

export interface BlockedIpRecord {
  ip: string;
  reason: string | null;
  blocked_at: string;
}

export interface AdminStats {
  totalLinks: number;
  healthyLinks: number;
  deadLinks: number;
  uncheckedLinks: number;
  blockedIps: number;
}

export class ShorterDatabase {
  private db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.init();
  }

  private init(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS links (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        code            TEXT NOT NULL UNIQUE,
        target_url      TEXT NOT NULL,
        creator_ip      TEXT NOT NULL,
        clicks          INTEGER NOT NULL DEFAULT 0,
        status_code     INTEGER,
        health_status   TEXT NOT NULL DEFAULT 'unchecked',
        last_checked_at TEXT,
        created_at      TEXT NOT NULL DEFAULT (datetime('now'))
      );

      CREATE INDEX IF NOT EXISTS idx_links_code ON links(code);
      CREATE INDEX IF NOT EXISTS idx_links_creator_ip ON links(creator_ip);
      CREATE INDEX IF NOT EXISTS idx_links_health_status ON links(health_status);

      CREATE TABLE IF NOT EXISTS blocked_ips (
        ip          TEXT PRIMARY KEY,
        reason      TEXT,
        blocked_at  TEXT NOT NULL DEFAULT (datetime('now'))
      );
    `);
  }

  close(): void {
    this.db.close();
  }

  isIpBlocked(ip: string): boolean {
    const row = this.db.prepare('SELECT 1 FROM blocked_ips WHERE ip = ?').get(ip);
    return row !== undefined;
  }

  getLinkByCode(code: string): LinkRecord | undefined {
    return this.db.prepare('SELECT * FROM links WHERE code = ?').get(code) as LinkRecord | undefined;
  }

  getLinkById(id: number): LinkRecord | undefined {
    return this.db.prepare('SELECT * FROM links WHERE id = ?').get(id) as LinkRecord | undefined;
  }

  createLink(code: string, targetUrl: string, creatorIp: string): LinkRecord {
    const stmt = this.db.prepare(
      'INSERT INTO links (code, target_url, creator_ip) VALUES (?, ?, ?) RETURNING *'
    );
    return stmt.get(code, targetUrl, creatorIp) as unknown as LinkRecord;
  }

  incrementClicks(code: string): void {
    this.db.prepare('UPDATE links SET clicks = clicks + 1 WHERE code = ?').run(code);
  }

  getStats(): AdminStats {
    const counts = this.db
      .prepare(`
        SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN health_status = 'healthy' THEN 1 ELSE 0 END) AS healthy,
          SUM(CASE WHEN health_status = 'dead' THEN 1 ELSE 0 END) AS dead,
          SUM(CASE WHEN health_status = 'unchecked' THEN 1 ELSE 0 END) AS unchecked
        FROM links
      `)
      .get() as { total: number; healthy: number | null; dead: number | null; unchecked: number | null };

    const blocked = this.db.prepare('SELECT COUNT(*) AS count FROM blocked_ips').get() as { count: number };

    return {
      totalLinks: counts.total ?? 0,
      healthyLinks: counts.healthy ?? 0,
      deadLinks: counts.dead ?? 0,
      uncheckedLinks: counts.unchecked ?? 0,
      blockedIps: blocked.count ?? 0,
    };
  }

  listLinks(search = '', status = 'all'): LinkRecord[] {
    const conditions: string[] = [];
    const params: string[] = [];

    if (status && status !== 'all') {
      conditions.push('health_status = ?');
      params.push(status);
    }

    const q = search.trim();
    if (q.length > 0) {
      conditions.push('(code LIKE ? OR target_url LIKE ? OR creator_ip LIKE ?)');
      const like = `%${q}%`;
      params.push(like, like, like);
    }

    const where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    return this.db
      .prepare(`SELECT * FROM links ${where} ORDER BY id DESC LIMIT 500`)
      .all(...params) as unknown as LinkRecord[];
  }

  getAllLinks(): LinkRecord[] {
    return this.db.prepare('SELECT * FROM links ORDER BY id DESC').all() as unknown as LinkRecord[];
  }

  updateLinkHealth(id: number, statusCode: number | null, healthStatus: HealthStatus): void {
    this.db
      .prepare(
        `UPDATE links
         SET status_code = ?, health_status = ?, last_checked_at = datetime('now')
         WHERE id = ?`
      )
      .run(statusCode, healthStatus, id);
  }

  deleteLink(id: number): boolean {
    const res = this.db.prepare('DELETE FROM links WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  deleteDeadLinks(): number {
    const res = this.db.prepare("DELETE FROM links WHERE health_status = 'dead'").run();
    return Number(res.changes);
  }

  blockIp(ip: string, reason: string | null = null): { deletedLinks: number } {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(
          `INSERT INTO blocked_ips (ip, reason, blocked_at)
           VALUES (?, ?, datetime('now'))
           ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, blocked_at = excluded.blocked_at`
        )
        .run(ip, reason?.trim() || null);

      const res = this.db.prepare('DELETE FROM links WHERE creator_ip = ?').run(ip);
      this.db.exec('COMMIT');
      return { deletedLinks: Number(res.changes) };
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  unblockIp(ip: string): boolean {
    const res = this.db.prepare('DELETE FROM blocked_ips WHERE ip = ?').run(ip);
    return Number(res.changes) > 0;
  }

  listBlockedIps(search = ''): BlockedIpRecord[] {
    const q = search.trim();
    if (q.length > 0) {
      const like = `%${q}%`;
      return this.db
        .prepare('SELECT * FROM blocked_ips WHERE ip LIKE ? OR reason LIKE ? ORDER BY blocked_at DESC')
        .all(like, like) as unknown as BlockedIpRecord[];
    }
    return this.db.prepare('SELECT * FROM blocked_ips ORDER BY blocked_at DESC').all() as unknown as BlockedIpRecord[];
  }
}
