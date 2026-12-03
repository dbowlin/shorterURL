import type { HealthStatus, ShorterDatabase } from './db.js';
import { assertSafeExternalUrl } from './security.js';

export interface CheckResult {
  statusCode: number | null;
  healthStatus: HealthStatus;
}

const CHECK_TIMEOUT_MS = 7000;
const USER_AGENT = 'ShorterURL-LinkChecker/1.0';

async function probeUrl(url: string, method: 'HEAD' | 'GET'): Promise<Response> {
  return fetch(url, {
    method,
    redirect: 'follow',
    signal: AbortSignal.timeout(CHECK_TIMEOUT_MS),
    headers: {
      'user-agent': USER_AGENT,
      accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
    },
  });
}

export async function checkSingleUrl(targetUrl: string): Promise<CheckResult> {
  try {
    await assertSafeExternalUrl(targetUrl);
  } catch {
    return { statusCode: null, healthStatus: 'dead' };
  }

  try {
    let response = await probeUrl(targetUrl, 'HEAD');
    if (response.status === 405 || response.status === 403 || response.status === 501) {
      await response.body?.cancel().catch(() => undefined);
      response = await probeUrl(targetUrl, 'GET');
    }
    await response.body?.cancel().catch(() => undefined);

    const statusCode = response.status;
    const healthStatus: HealthStatus = statusCode >= 200 && statusCode < 400 ? 'healthy' : 'dead';
    return { statusCode, healthStatus };
  } catch {
    return { statusCode: null, healthStatus: 'dead' };
  }
}

export class BulkVerifier {
  private running = false;

  get isRunning(): boolean {
    return this.running;
  }

  async verifyAll(
    db: ShorterDatabase,
    concurrency = 8
  ): Promise<{ checked: number; healthy: number; dead: number }> {
    if (this.running) {
      throw new Error('Verification is already in progress.');
    }

    this.running = true;
    try {
      const links = db.getAllLinks();
      let idx = 0;
      let checked = 0;
      let healthy = 0;
      let dead = 0;

      const worker = async (): Promise<void> => {
        while (idx < links.length) {
          const current = links[idx++];
          const result = await checkSingleUrl(current.target_url);
          db.updateLinkHealth(current.id, result.statusCode, result.healthStatus);
          checked++;
          if (result.healthStatus === 'healthy') healthy++;
          else dead++;
        }
      };

      const workerCount = Math.min(concurrency, Math.max(1, links.length));
      await Promise.all(Array.from({ length: workerCount }, () => worker()));

      return { checked, healthy, dead };
    } finally {
      this.running = false;
    }
  }
}
