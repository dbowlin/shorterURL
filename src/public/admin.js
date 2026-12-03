(() => {
  const adminBase = window.location.pathname.replace(/\/+$/, '');

  const loginView = document.getElementById('login-view');
  const dashboardView = document.getElementById('dashboard-view');
  const loginForm = document.getElementById('login-form');
  const passwordInput = document.getElementById('password-input');
  const loginError = document.getElementById('login-error');

  const verifyAllBtn = document.getElementById('verify-all-btn');
  const removeDeadBtn = document.getElementById('remove-dead-btn');
  const logoutBtn = document.getElementById('logout-btn');
  const statusToast = document.getElementById('status-toast');

  const statTotal = document.getElementById('stat-total');
  const statHealthy = document.getElementById('stat-healthy');
  const statDead = document.getElementById('stat-dead');
  const statBlocked = document.getElementById('stat-blocked');

  const tabLinks = document.getElementById('tab-links');
  const tabBlocked = document.getElementById('tab-blocked');
  const linksPanel = document.getElementById('links-panel');
  const blockedPanel = document.getElementById('blocked-panel');
  const searchInput = document.getElementById('search-input');
  const statusFilter = document.getElementById('status-filter');

  const linksTbody = document.getElementById('links-tbody');
  const linksEmpty = document.getElementById('links-empty');
  const blockedTbody = document.getElementById('blocked-tbody');
  const blockedEmpty = document.getElementById('blocked-empty');

  const blockIpForm = document.getElementById('block-ip-form');
  const blockIpInput = document.getElementById('block-ip-input');
  const blockReasonInput = document.getElementById('block-reason-input');

  let activeTab = 'links';
  let searchTimer = null;

  function showToast(msg) {
    statusToast.textContent = msg;
    statusToast.classList.remove('hidden');
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function updateStats(stats) {
    if (!stats) return;
    statTotal.textContent = String(stats.totalLinks);
    statHealthy.textContent = String(stats.healthyLinks);
    statDead.textContent = String(stats.deadLinks);
    statBlocked.textContent = String(stats.blockedIps);
    removeDeadBtn.disabled = stats.deadLinks === 0;
  }

  function renderStatusBadge(link) {
    if (link.health_status === 'healthy') {
      const code = link.status_code ? `${link.status_code} OK` : 'Healthy';
      return `<span class="badge badge-healthy">${escapeHtml(code)}</span>`;
    }
    if (link.health_status === 'dead') {
      const code = link.status_code ? `${link.status_code} Dead` : 'Dead';
      return `<span class="badge badge-dead">${escapeHtml(code)}</span>`;
    }
    return '<span class="badge badge-unchecked">Unchecked</span>';
  }

  async function api(path, options = {}) {
    const res = await fetch(`${adminBase}${path}`, {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options,
    });
    if (res.status === 401) {
      showLogin();
      throw new Error('Unauthorized');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || 'Request failed');
    }
    return data;
  }

  async function loadLinks() {
    const q = encodeURIComponent(searchInput.value.trim());
    const st = encodeURIComponent(statusFilter.value);
    const data = await api(`/api/links?search=${q}&status=${st}`);
    updateStats(data.stats);

    if (data.links.length === 0) {
      linksTbody.innerHTML = '';
      linksEmpty.classList.remove('hidden');
      return;
    }

    linksEmpty.classList.add('hidden');
    linksTbody.innerHTML = data.links
      .map(
        (link) => `
      <tr data-id="${link.id}">
        <td><a class="code-pill" href="/${escapeHtml(link.code)}" target="_blank" rel="noopener noreferrer">${escapeHtml(link.code)}</a></td>
        <td class="url-cell" title="${escapeHtml(link.target_url)}">${escapeHtml(link.target_url)}</td>
        <td class="ip-cell">${escapeHtml(link.creator_ip)}</td>
        <td>${Number(link.clicks).toLocaleString()}</td>
        <td>${renderStatusBadge(link)}</td>
        <td>
          <div class="row-actions">
            <button type="button" class="btn-xs" data-action="verify" data-id="${link.id}">Verify</button>
            <button type="button" class="btn-xs" data-action="block-ip" data-ip="${escapeHtml(link.creator_ip)}">Block IP</button>
            <button type="button" class="btn-xs" data-action="delete" data-id="${link.id}">Delete</button>
          </div>
        </td>
      </tr>`
      )
      .join('');
  }

  async function loadBlockedIps() {
    const q = encodeURIComponent(searchInput.value.trim());
    const data = await api(`/api/blocked-ips?search=${q}`);
    updateStats(data.stats);

    if (data.blockedIps.length === 0) {
      blockedTbody.innerHTML = '';
      blockedEmpty.classList.remove('hidden');
      return;
    }

    blockedEmpty.classList.add('hidden');
    blockedTbody.innerHTML = data.blockedIps
      .map(
        (entry) => `
      <tr>
        <td class="ip-cell">${escapeHtml(entry.ip)}</td>
        <td>${escapeHtml(entry.reason || '—')}</td>
        <td>${escapeHtml(entry.blocked_at)}</td>
        <td>
          <button type="button" class="btn-xs" data-action="unblock-ip" data-ip="${escapeHtml(entry.ip)}">Unblock</button>
        </td>
      </tr>`
      )
      .join('');
  }

  async function refreshCurrentTab() {
    if (activeTab === 'links') {
      await loadLinks();
    } else {
      await loadBlockedIps();
    }
  }

  function showLogin() {
    dashboardView.classList.add('hidden');
    loginView.classList.remove('hidden');
    passwordInput.focus();
  }

  function showDashboard() {
    loginView.classList.add('hidden');
    dashboardView.classList.remove('hidden');
    refreshCurrentTab().catch(() => undefined);
  }

  async function checkSession() {
    const res = await fetch(`${adminBase}/api/session`);
    const data = await res.json();
    if (!data.configured) {
      loginError.textContent = 'ADMIN_PASSWORD_HASH is not set in .env on the server.';
      loginError.classList.remove('hidden');
    }
    if (data.authenticated) {
      showDashboard();
    } else {
      showLogin();
    }
  }

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    loginError.classList.add('hidden');
    try {
      const res = await fetch(`${adminBase}/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: passwordInput.value }),
      });
      const data = await res.json();
      if (!res.ok) {
        loginError.textContent = data.error || 'Invalid password.';
        loginError.classList.remove('hidden');
        return;
      }
      passwordInput.value = '';
      showDashboard();
    } catch {
      loginError.textContent = 'Network error.';
      loginError.classList.remove('hidden');
    }
  });

  logoutBtn.addEventListener('click', async () => {
    await fetch(`${adminBase}/api/logout`, { method: 'POST' });
    showLogin();
  });

  verifyAllBtn.addEventListener('click', async () => {
    verifyAllBtn.disabled = true;
    verifyAllBtn.textContent = 'Verifying...';
    showToast('Checking all URLs...');
    try {
      const data = await api('/api/verify-all', { method: 'POST' });
      updateStats(data.stats);
      showToast(`Verified ${data.checked} links: ${data.healthy} healthy, ${data.dead} dead.`);
      await refreshCurrentTab();
    } catch (err) {
      showToast(err.message);
    } finally {
      verifyAllBtn.disabled = false;
      verifyAllBtn.textContent = 'Verify All URLs';
    }
  });

  removeDeadBtn.addEventListener('click', async () => {
    const deadCount = Number(statDead.textContent || '0');
    if (deadCount === 0) return;
    if (!window.confirm(`Permanently delete all ${deadCount} broken/dead links?`)) return;

    try {
      const data = await api('/api/links-dead', { method: 'DELETE' });
      updateStats(data.stats);
      showToast(`Removed ${data.deleted} dead link(s).`);
      await refreshCurrentTab();
    } catch (err) {
      showToast(err.message);
    }
  });

  tabLinks.addEventListener('click', () => {
    activeTab = 'links';
    tabLinks.classList.add('active');
    tabBlocked.classList.remove('active');
    linksPanel.classList.remove('hidden');
    blockedPanel.classList.add('hidden');
    statusFilter.classList.remove('hidden');
    loadLinks().catch(() => undefined);
  });

  tabBlocked.addEventListener('click', () => {
    activeTab = 'blocked';
    tabBlocked.classList.add('active');
    tabLinks.classList.remove('active');
    blockedPanel.classList.remove('hidden');
    linksPanel.classList.add('hidden');
    statusFilter.classList.add('hidden');
    loadBlockedIps().catch(() => undefined);
  });

  searchInput.addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      refreshCurrentTab().catch(() => undefined);
    }, 200);
  });

  statusFilter.addEventListener('change', () => {
    loadLinks().catch(() => undefined);
  });

  linksTbody.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-action]');
    if (!btn) return;
    const action = btn.dataset.action;

    if (action === 'verify') {
      btn.disabled = true;
      btn.textContent = '...';
      try {
        await api(`/api/links/${btn.dataset.id}/verify`, { method: 'POST' });
        await loadLinks();
      } catch (err) {
        showToast(err.message);
      }
    } else if (action === 'delete') {
      if (!window.confirm('Delete this link?')) return;
      try {
        await api(`/api/links/${btn.dataset.id}`, { method: 'DELETE' });
        showToast('Link deleted.');
        await loadLinks();
      } catch (err) {
        showToast(err.message);
      }
    } else if (action === 'block-ip') {
      const ip = btn.dataset.ip;
      if (!window.confirm(`Block IP ${ip} and delete ALL links created by this IP?`)) return;
      try {
        const data = await api('/api/blocked-ips', {
          method: 'POST',
          body: JSON.stringify({ ip, reason: 'Blocked from admin link table' }),
        });
        showToast(`Blocked ${ip} and deleted ${data.deletedLinks} link(s).`);
        await loadLinks();
      } catch (err) {
        showToast(err.message);
      }
    }
  });

  blockIpForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const ip = blockIpInput.value.trim();
    const reason = blockReasonInput.value.trim();
    if (!ip) return;
    if (!window.confirm(`Block IP ${ip} and delete ALL existing links from this IP?`)) return;

    try {
      const data = await api('/api/blocked-ips', {
        method: 'POST',
        body: JSON.stringify({ ip, reason }),
      });
      blockIpInput.value = '';
      blockReasonInput.value = '';
      showToast(`Blocked ${ip} and deleted ${data.deletedLinks} link(s).`);
      await loadBlockedIps();
    } catch (err) {
      showToast(err.message);
    }
  });

  blockedTbody.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-action="unblock-ip"]');
    if (!btn) return;
    const ip = btn.dataset.ip;
    try {
      await api(`/api/blocked-ips/${encodeURIComponent(ip)}`, { method: 'DELETE' });
      showToast(`Unblocked ${ip}.`);
      await loadBlockedIps();
    } catch (err) {
      showToast(err.message);
    }
  });

  checkSession().catch(() => showLogin());
})();
