(() => {
  const form = document.getElementById('shorten-form');
  const urlInput = document.getElementById('url-input');
  const shortenBtn = document.getElementById('shorten-btn');
  const aliasToggle = document.getElementById('alias-toggle');
  const aliasWrap = document.getElementById('alias-wrap');
  const aliasPrefix = document.getElementById('alias-prefix');
  const aliasInput = document.getElementById('alias-input');
  const errorBox = document.getElementById('error-box');
  const resultCard = document.getElementById('result-card');
  const resultLink = document.getElementById('result-link');
  const copyBtn = document.getElementById('copy-btn');
  const qrBtn = document.getElementById('qr-btn');
  const qrModal = document.getElementById('qr-modal');
  const qrBox = document.getElementById('qr-box');
  const qrUrl = document.getElementById('qr-url');
  const qrClose = document.getElementById('qr-close');

  aliasPrefix.textContent = `${window.location.host}/`;

  let aliasOpen = false;
  let lastShortUrl = '';

  aliasToggle.addEventListener('click', () => {
    aliasOpen = !aliasOpen;
    aliasWrap.classList.toggle('hidden', !aliasOpen);
    aliasToggle.setAttribute('aria-expanded', String(aliasOpen));
    aliasToggle.textContent = aliasOpen ? '− Hide custom alias' : '+ Optional custom alias';
    if (aliasOpen) {
      aliasInput.focus();
    } else {
      aliasInput.value = '';
    }
  });

  function showError(message) {
    errorBox.textContent = message;
    errorBox.classList.remove('hidden');
  }

  function clearError() {
    errorBox.textContent = '';
    errorBox.classList.add('hidden');
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError();

    const url = urlInput.value.trim();
    const alias = aliasOpen ? aliasInput.value.trim() : '';

    if (!url) {
      showError('Please enter a URL to shorten.');
      urlInput.focus();
      return;
    }

    shortenBtn.disabled = true;
    shortenBtn.textContent = 'Shortening...';

    try {
      const res = await fetch('/api/shorten', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, alias }),
      });
      const data = await res.json();
      if (!res.ok) {
        showError(data.error || 'Could not shorten URL.');
        return;
      }

      lastShortUrl = data.shortUrl;
      resultLink.href = data.shortUrl;
      resultLink.textContent = data.shortUrl.replace(/^https?:\/\//, '');
      copyBtn.textContent = 'Copy';
      resultCard.classList.remove('hidden');
    } catch {
      showError('Network error. Please try again.');
    } finally {
      shortenBtn.disabled = false;
      shortenBtn.textContent = 'Shorten';
    }
  });

  copyBtn.addEventListener('click', async () => {
    if (!lastShortUrl) return;
    try {
      await navigator.clipboard.writeText(lastShortUrl);
      copyBtn.textContent = 'Copied!';
      setTimeout(() => {
        copyBtn.textContent = 'Copy';
      }, 1800);
    } catch {
      copyBtn.textContent = 'Copy failed';
    }
  });

  // Compact deterministic visual QR-style SVG (uses public QR-free fallback? Wait: let's render a real scannable QR!)
  // Minimal QR Code Generator (Version 1-6, Byte mode, ECC Level L) in pure JS
  function createQrSvg(text) {
    const data = new TextEncoder().encode(text);
    const verInfo = [
      null,
      { v: 1, size: 21, cap: 17, ec: 7 },
      { v: 2, size: 25, cap: 32, ec: 10 },
      { v: 3, size: 29, cap: 53, ec: 15 },
      { v: 4, size: 33, cap: 78, ec: 20 },
      { v: 5, size: 37, cap: 106, ec: 26 },
      { v: 6, size: 41, cap: 134, ec: 36 },
    ];
    const spec = verInfo.find((x) => x && data.length <= x.cap);
    if (!spec) {
      return '<div style="padding:16px;font-size:12px;color:#6b7280">URL too long for compact QR</div>';
    }

    const totalCodewords = spec.cap + 2 + spec.ec; // approximate for single-block L (v1..v6: v1=26, v2=44, v3=70, v4=100, v5=134, v6=172)
    const blockTotals = { 1: 26, 2: 44, 3: 70, 4: 100, 5: 134, 6: 172 };
    const ecCounts = { 1: 7, 2: 10, 3: 15, 4: 20, 5: 26, 6: 18 }; // v5=26, v6 uses 2 blocks of 18; keep v1-v5 single block!
    const total = blockTotals[spec.v];
    const ecCount = ecCounts[spec.v];
    if (spec.v > 5) {
      return '<div style="padding:16px;font-size:12px;color:#6b7280">URL too long for compact QR</div>';
    }

    const dataCodewords = total - ecCount;
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };
    pushBits(0b0100, 4); // Byte mode
    pushBits(data.length, 8);
    for (const b of data) pushBits(b, 8);
    for (let i = 0; i < 4 && bits.length < dataCodewords * 8; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);
    const padBytes = [0xec, 0x11];
    let padIdx = 0;
    while (bits.length < dataCodewords * 8) {
      pushBits(padBytes[padIdx % 2], 8);
      padIdx++;
    }

    const cw = [];
    for (let i = 0; i < bits.length; i += 8) {
      let byte = 0;
      for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
      cw.push(byte);
    }

    // GF(256) with 0x11d
    const exp = new Uint8Array(512);
    const log = new Uint8Array(256);
    let x = 1;
    for (let i = 0; i < 255; i++) {
      exp[i] = x;
      log[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) exp[i] = exp[i - 255];
    const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : exp[log[a] + log[b]]);

    let gen = [1];
    for (let i = 0; i < ecCount; i++) {
      const next = new Array(gen.length + 1).fill(0);
      for (let j = 0; j < gen.length; j++) {
        next[j] ^= gen[j];
        next[j + 1] ^= gfMul(gen[j], exp[i]);
      }
      gen = next;
    }

    const msg = cw.concat(new Array(ecCount).fill(0));
    for (let i = 0; i < cw.length; i++) {
      const factor = msg[i];
      if (factor !== 0) {
        for (let j = 0; j < gen.length; j++) {
          msg[i + j] ^= gfMul(gen[j], factor);
        }
      }
    }
    const allBytes = cw.concat(msg.slice(cw.length));

    const N = spec.size;
    const grid = Array.from({ length: N }, () => new Int8Array(N).fill(-1));
    const isFunc = Array.from({ length: N }, () => new Uint8Array(N));

    const setFunc = (r, c, val) => {
      if (r >= 0 && r < N && c >= 0 && c < N) {
        grid[r][c] = val ? 1 : 0;
        isFunc[r][c] = 1;
      }
    };

    const drawFinder = (r0, c0) => {
      for (let r = -1; r <= 7; r++) {
        for (let c = -1; c <= 7; c++) {
          const inBox = r >= 0 && r <= 6 && c >= 0 && c <= 6;
          const onEdge = r === 0 || r === 6 || c === 0 || c === 6;
          const inCore = r >= 2 && r <= 4 && c >= 2 && c <= 4;
          setFunc(r0 + r, c0 + c, inBox && (onEdge || inCore));
        }
      }
    };

    drawFinder(0, 0);
    drawFinder(0, N - 7);
    drawFinder(N - 7, 0);

    for (let i = 8; i < N - 8; i++) {
      setFunc(6, i, i % 2 === 0);
      setFunc(i, 6, i % 2 === 0);
    }
    setFunc(N - 8, 8, true);

    if (spec.v >= 2) {
      const pos = N - 7;
      for (let r = -2; r <= 2; r++) {
        for (let c = -2; c <= 2; c++) {
          setFunc(pos + r, pos + c, Math.max(Math.abs(r), Math.abs(c)) !== 1);
        }
      }
    }

    // Reserve format info
    for (let i = 0; i < 9; i++) {
      if (i !== 6) {
        isFunc[8][i] = 1;
        isFunc[i][8] = 1;
      }
    }
    for (let i = 0; i < 8; i++) {
      isFunc[8][N - 1 - i] = 1;
      isFunc[N - 1 - i][8] = 1;
    }

    // Place data bits
    let bitIdx = 0;
    const totalBits = allBytes.length * 8;
    let up = true;
    for (let col = N - 1; col >= 1; col -= 2) {
      if (col === 6) col--;
      for (let step = 0; step < N; step++) {
        const r = up ? N - 1 - step : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = col - dx;
          if (!isFunc[r][c]) {
            let bit = 0;
            if (bitIdx < totalBits) {
              bit = (allBytes[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
              bitIdx++;
            }
            // Mask 0: (r + c) % 2 === 0
            grid[r][c] = bit ^ ((r + c) % 2 === 0 ? 1 : 0);
          }
        }
      }
      up = !up;
    }

    // Format bits for ECC L (01) + Mask 0 (000) -> 01000 -> BCH(15,5) + mask 101010000010010 = 0x77c4 (111011111000100)
    const fmt = 0x77c4;
    for (let i = 0; i < 15; i++) {
      const bit = (fmt >> i) & 1;
      if (i < 6) grid[8][i] = bit;
      else if (i < 8) grid[8][i + 1] = bit;
      else grid[8][N - 15 + i] = bit;

      if (i < 8) grid[N - 1 - i][8] = bit;
      else if (i < 9) grid[7][8] = bit;
      else grid[14 - i][8] = bit;
    }

    const scale = 5;
    const pad = 2;
    const dim = (N + pad * 2) * scale;
    let paths = '';
    for (let r = 0; r < N; r++) {
      for (let c = 0; c < N; c++) {
        if (grid[r][c] === 1) {
          paths += `M${(c + pad) * scale},${(r + pad) * scale}h${scale}v${scale}h-${scale}z`;
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" width="180" height="180" viewBox="0 0 ${dim} ${dim}" role="img" aria-label="QR Code"><rect width="${dim}" height="${dim}" fill="#ffffff"/><path d="${paths}" fill="#111827"/></svg>`;
  }

  qrBtn.addEventListener('click', () => {
    if (!lastShortUrl) return;
    qrBox.innerHTML = createQrSvg(lastShortUrl);
    qrUrl.textContent = lastShortUrl;
    qrModal.classList.remove('hidden');
  });

  qrClose.addEventListener('click', () => qrModal.classList.add('hidden'));
  qrModal.addEventListener('click', (e) => {
    if (e.target === qrModal) qrModal.classList.add('hidden');
  });
})();
